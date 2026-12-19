use std::sync::Arc;

use crate::{
    config::egress::CommonArgs,
    tunnel::{
        attestation_result::AttestationResult,
        egress::{
            protocol::{
                common::transport::{
                    resolve_direct_forward_detector, MaybeDirectlyForward, TransportLayer,
                },
                ohttp::OHttpStreamDecoder,
                rats_tls::RatsTlsStreamDecoder,
            },
            stream_manager::NextStream,
        },
        ra_context::RaContext,
        service_metrics::AttestationMetrics,
        stream::CommonStreamTrait,
        utils::runtime::TokioRuntime,
    },
};
use anyhow::Context;
use anyhow::{bail, Result};
use async_stream::stream;
use async_trait::async_trait;
use futures::stream::BoxStream;
use futures::StreamExt;

use super::StreamManager;

pub type ProtocolStreamDecoderOutput =
    BoxStream<'static, Result<(Box<dyn CommonStreamTrait + Sync>, Option<AttestationResult>)>>;

#[async_trait]
pub trait ProtocolStreamDecoder {
    async fn decode_stream(
        &self,
        input: Box<dyn CommonStreamTrait + Sync + 'static>,
    ) -> Result<ProtocolStreamDecoderOutput>;
}

enum Decoder {
    OHttp(OHttpStreamDecoder),
    RatsTls(RatsTlsStreamDecoder),
}

pub struct TrustedStreamManager {
    transport_layer: TransportLayer,

    decoder: Decoder,

    runtime: TokioRuntime,
}

impl TrustedStreamManager {
    pub async fn new(
        common_args: &CommonArgs,
        attestation_metrics: AttestationMetrics,
        runtime: TokioRuntime,
    ) -> Result<Self> {
        if common_args.ohttp.is_some() && common_args.ra_args.verify.is_some() {
            bail!("'verify' is not supported with 'ohttp' on an egress: verifying clients over OHTTP is disabled, use 'rats_tls' instead (see the OHTTP section of docs/configuration.md)");
        }
        let ra_args = common_args.ra_args.clone().into_checked()?;
        let ra_context = Arc::new(
            RaContext::from_ra_args_with_metrics(&ra_args, attestation_metrics, &runtime).await?,
        );
        let direct_forward_detector = resolve_direct_forward_detector(
            common_args.direct_forward.clone(),
            common_args.ohttp.as_ref(),
        )?;

        let (transport_layer, decoder) = match &common_args.ohttp {
            // For OHTTP egress, evaluate direct_forward per HTTP request inside OhttpServer
            // instead of once per TCP connection so keep-alive / multiplexed connections cannot
            // bypass OHTTP or fail OHTTP handshakes after a direct-forwarded request.
            Some(ohttp) => (
                TransportLayer::new(None),
                Decoder::OHttp(
                    OHttpStreamDecoder::new(
                        ra_context,
                        ohttp.clone(),
                        direct_forward_detector,
                        runtime.clone(),
                    )
                    .await?,
                ),
            ),
            None => (
                TransportLayer::new(direct_forward_detector),
                Decoder::RatsTls(RatsTlsStreamDecoder::new(ra_context, runtime.clone()).await?),
            ),
        };

        Ok(Self {
            transport_layer,
            decoder,
            runtime,
        })
    }

    pub fn is_ohttp(&self) -> bool {
        matches!(self.decoder, Decoder::OHttp(_))
    }
}

impl StreamManager for TrustedStreamManager {
    async fn consume_stream(
        &self,
        in_stream: Box<dyn CommonStreamTrait + Sync + 'static>,
    ) -> Result<BoxStream<'static, Result<NextStream>>> {
        let maybe_direct_forward = self
            .transport_layer
            .check_direct_forward(in_stream, self.runtime.clone())
            .await
            .context("Failed to decode stream")?;

        match maybe_direct_forward {
            MaybeDirectlyForward::ContinueAsTngTraffic(stream) => match &self.decoder {
                Decoder::OHttp(decoder) => decoder
                    .decode_stream(stream)
                    .await
                    .context("Failed to decode stream"),
                Decoder::RatsTls(decoder) => {
                    let mut pending = decoder
                        .decode_stream(stream)
                        .await
                        .context("Failed to decode stream")?;
                    Ok(stream! {
                        while let Some(result) = pending.next().await {
                            yield result.map(|(stream, att)| NextStream::Secured(stream, att));
                        }
                    }
                    .boxed())
                }
            },
            MaybeDirectlyForward::DirectlyForward(stream) => Ok(stream! {
                yield Ok(NextStream::DirectlyForward(Box::new(stream)));
            }
            .boxed()),
        }
    }
}

#[cfg(test)]
mod tests {
    use http_body_util::{BodyExt as _, Empty};
    use hyper::body::Bytes;
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::AsyncWriteExt as _;

    use super::*;
    use crate::tests::run_test_with_tokio_runtime;
    use crate::tunnel::ohttp::protocol::header::OhttpApi;
    use crate::TokioIo;

    #[tokio::test]
    async fn verify_with_ohttp_is_rejected() -> Result<()> {
        run_test_with_tokio_runtime(|runtime| async move {
            let common_args: CommonArgs = serde_json::from_value(json!({
                "ohttp": {},
                "verify": {"as_addr": "http://127.0.0.1:8080/", "policy_ids": ["default"]}
            }))?;
            let Err(error) =
                TrustedStreamManager::new(&common_args, AttestationMetrics::noop(), runtime).await
            else {
                bail!("egress started with 'verify' and 'ohttp'");
            };
            assert!(
                error.to_string().contains("not supported with 'ohttp'"),
                "{error:#}"
            );
            Ok(())
        })
        .await
    }

    async fn spawn_ohttp_egress_manager(
        runtime: TokioRuntime,
    ) -> Result<(Arc<TrustedStreamManager>, Arc<AtomicUsize>)> {
        let common_args: CommonArgs = serde_json::from_value(json!({
            "direct_forward": [{"http_path": "^/(ping|health|metrics)$"}],
            "ohttp": {},
            "no_ra": true
        }))?;
        let manager = Arc::new(
            TrustedStreamManager::new(&common_args, AttestationMetrics::noop(), runtime).await?,
        );
        Ok((manager, Arc::new(AtomicUsize::new(0))))
    }

    /// Drives one keep-alive client connection through `TrustedStreamManager`, forwarding every
    /// yielded `NextStream` to a mock upstream that replies `200 OK` with `"upstream:<path>"`.
    async fn connect_keepalive(
        manager: Arc<TrustedStreamManager>,
        upstream_hits: Arc<AtomicUsize>,
        runtime: TokioRuntime,
    ) -> Result<hyper::client::conn::http1::SendRequest<Empty<Bytes>>> {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let mut pending = manager.consume_stream(Box::new(server_io)).await?;

        let task_runtime = runtime.clone();
        runtime.spawn_supervised_task_current_span(async move {
            while let Some(Ok(next_stream)) = pending.next().await {
                assert!(
                    !next_stream.is_secured(),
                    "only direct_forward requests should reach the mock upstream in this test"
                );
                upstream_hits.fetch_add(1, Ordering::SeqCst);
                let mut stream = next_stream.into_stream();
                task_runtime.spawn_supervised_task_current_span(async move {
                    let mut buf = [0u8; 4096];
                    let n = tokio::io::AsyncReadExt::read(&mut stream, &mut buf)
                        .await
                        .unwrap_or(0);
                    let req_line = String::from_utf8_lossy(&buf[..n]);
                    let path = req_line
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("");
                    let body = format!("upstream:{path}");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(client_io)).await?;
        runtime.spawn_supervised_task_current_span(async move {
            let _ = conn.await;
        });
        Ok(sender)
    }

    #[tokio::test]
    async fn ohttp_direct_forward_is_evaluated_per_request_on_keepalive() -> Result<()> {
        run_test_with_tokio_runtime(|runtime| async move {
            let (manager, upstream_hits) = spawn_ohttp_egress_manager(runtime.clone()).await?;
            let mut sender =
                connect_keepalive(manager.clone(), upstream_hits.clone(), runtime.clone()).await?;

            // 1. Direct-forwarded request arrives first on the keep-alive TCP connection.
            let resp = sender
                .send_request(
                    http::Request::builder()
                        .method("GET")
                        .uri("/metrics")
                        .header(http::header::HOST, "model:18080")
                        .body(Empty::<Bytes>::new())?,
                )
                .await?;
            assert_eq!(resp.status(), http::StatusCode::OK);
            let body = resp.into_body().collect().await?.to_bytes();
            assert_eq!(&body[..], b"upstream:/metrics");
            assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

            // 2. OHTTP key-config request on the SAME keep-alive connection must be handled by
            //    OhttpServer, not piped through direct_forward to the upstream server.
            let resp = sender
                .send_request(
                    http::Request::builder()
                        .method("POST")
                        .uri("/")
                        .header(http::header::HOST, "model:18080")
                        .header(OhttpApi::HEADER_NAME, OhttpApi::KEY_CONFIG)
                        .body(Empty::<Bytes>::new())?,
                )
                .await?;
            assert_eq!(resp.status(), http::StatusCode::OK);
            let body = resp.into_body().collect().await?.to_bytes();
            assert!(!body.is_empty());
            assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

            // 3. Unencrypted request to a non-direct_forward path on the SAME keep-alive
            //    connection must be rejected, not smuggled to upstream.
            let resp = sender
                .send_request(
                    http::Request::builder()
                        .method("GET")
                        .uri("/v1/models")
                        .header(http::header::HOST, "model:18080")
                        .body(Empty::<Bytes>::new())?,
                )
                .await?;
            assert_eq!(resp.status(), http::StatusCode::FORBIDDEN);
            let _ = resp.into_body().collect().await?;
            assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

            // 4. Reverse order on a new keep-alive connection: OHTTP request first, then
            //    direct_forward request on the same connection.
            let mut sender2 = connect_keepalive(manager, upstream_hits.clone(), runtime).await?;
            let resp = sender2
                .send_request(
                    http::Request::builder()
                        .method("POST")
                        .uri("/")
                        .header(http::header::HOST, "model:18080")
                        .header(OhttpApi::HEADER_NAME, OhttpApi::KEY_CONFIG)
                        .body(Empty::<Bytes>::new())?,
                )
                .await?;
            assert_eq!(resp.status(), http::StatusCode::OK);
            let _ = resp.into_body().collect().await?;
            assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

            let resp = sender2
                .send_request(
                    http::Request::builder()
                        .method("GET")
                        .uri("/ping")
                        .header(http::header::HOST, "model:18080")
                        .body(Empty::<Bytes>::new())?,
                )
                .await?;
            assert_eq!(resp.status(), http::StatusCode::OK);
            let body = resp.into_body().collect().await?.to_bytes();
            assert_eq!(&body[..], b"upstream:/ping");
            assert_eq!(upstream_hits.load(Ordering::SeqCst), 2);

            Ok(())
        })
        .await
    }
}
