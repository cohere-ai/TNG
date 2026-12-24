use std::sync::Arc;

use crate::{
    config::egress::CommonArgs,
    tunnel::{
        attestation_result::AttestationResult,
        egress::{
            protocol::{
                common::transport::{MaybeDirectlyForward, TransportLayer},
                ohttp::OHttpStreamDecoder,
                rats_tls::RatsTlsStreamDecoder,
            },
            stream_manager::NextStream,
        },
        ra_context::RaContext,
        service_metrics::{AttestationMetrics, OhttpMetrics},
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
        ohttp_metrics: OhttpMetrics,
        runtime: TokioRuntime,
    ) -> Result<Self> {
        if common_args.ohttp.is_some() && common_args.ra_args.verify.is_some() {
            bail!("'verify' is not supported with 'ohttp' on an egress: verifying clients over OHTTP is disabled, use 'rats_tls' instead (see the OHTTP section of docs/configuration.md)");
        }
        let ra_args = common_args.ra_args.clone().into_checked()?;
        let ra_context = Arc::new(
            RaContext::from_ra_args_with_metrics(&ra_args, attestation_metrics, &runtime).await?,
        );
        let mut transport_layer = TransportLayer::new(
            common_args.direct_forward.clone(),
            common_args.ohttp.clone(),
        )?;
        let decoder = match &common_args.ohttp {
            // OHTTP matches direct_forward per HTTP request instead of once per TCP connection,
            // so a reused connection can neither bypass OHTTP nor have its OHTTP requests
            // forwarded in the clear.
            Some(ohttp) => Decoder::OHttp(
                OHttpStreamDecoder::new(
                    ra_context,
                    ohttp.clone(),
                    transport_layer.take_direct_forward_detector(),
                    ohttp_metrics,
                    runtime.clone(),
                )
                .await?,
            ),
            None => Decoder::RatsTls(RatsTlsStreamDecoder::new(ra_context, runtime.clone()).await?),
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
    use http_body_util::{BodyExt as _, Empty, Full, StreamBody};
    use hyper::body::{Bytes, Frame};
    use serde_json::json;
    use std::convert::Infallible;
    use std::sync::atomic::{AtomicUsize, Ordering};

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
            let Err(error) = TrustedStreamManager::new(
                &common_args,
                AttestationMetrics::noop(),
                OhttpMetrics::noop(),
                runtime,
            )
            .await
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

    struct MockUpstream {
        hits: Arc<AtomicUsize>,
        secured_hits: Arc<AtomicUsize>,
    }

    /// Connects a duplex stream to `manager` inside a spawned task so `consume_stream` runs
    /// concurrently with the client, serving every yielded upstream stream via HTTP/1.1.
    fn connect_mock_upstream(
        manager: Arc<TrustedStreamManager>,
        runtime: TokioRuntime,
    ) -> (tokio::io::DuplexStream, MockUpstream) {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let hits = Arc::new(AtomicUsize::new(0));
        let secured_hits = Arc::new(AtomicUsize::new(0));

        let task_hits = hits.clone();
        let task_secured = secured_hits.clone();
        let task_runtime = runtime.clone();
        runtime.spawn_supervised_task_current_span(async move {
            let mut pending = manager.consume_stream(Box::new(server_io)).await.unwrap();
            while let Some(Ok(next_stream)) = pending.next().await {
                if next_stream.is_secured() {
                    task_secured.fetch_add(1, Ordering::SeqCst);
                }
                let hits = task_hits.clone();
                let stream = next_stream.into_stream();
                task_runtime.spawn_supervised_task_current_span(async move {
                    let svc = hyper::service::service_fn(
                        move |req: http::Request<hyper::body::Incoming>| {
                            let hits = hits.clone();
                            async move {
                                hits.fetch_add(1, Ordering::SeqCst);
                                let version = req.version();
                                let host = req
                                    .headers()
                                    .get(http::header::HOST)
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or("")
                                    .to_owned();
                                let uri = req.uri().to_string();
                                let body = req.into_body().collect().await.unwrap().to_bytes();
                                let payload = format!(
                                    "{version:?}|{host}|{uri}|{}",
                                    String::from_utf8_lossy(&body)
                                );
                                Ok::<_, Infallible>(http::Response::new(Full::new(Bytes::from(
                                    payload,
                                ))))
                            }
                        },
                    );
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        (client_io, MockUpstream { hits, secured_hits })
    }

    async fn new_ohttp_direct_forward_manager(
        runtime: TokioRuntime,
    ) -> Result<Arc<TrustedStreamManager>> {
        let common_args: CommonArgs = serde_json::from_value(json!({
            "direct_forward": [{"http_path": "^/(ping|metrics)$"}],
            "ohttp": {},
            "no_ra": true
        }))?;
        Ok(Arc::new(
            TrustedStreamManager::new(
                &common_args,
                AttestationMetrics::noop(),
                OhttpMetrics::noop(),
                runtime,
            )
            .await?,
        ))
    }

    #[tokio::test]
    async fn ohttp_direct_forward_is_evaluated_per_request_on_keepalive() -> Result<()> {
        run_test_with_tokio_runtime(|runtime| async move {
            let manager = new_ohttp_direct_forward_manager(runtime.clone()).await?;

            type Case = (
                &'static str,
                &'static str,
                Option<&'static str>,
                http::StatusCode,
                usize,
            );
            // Two fresh keep-alive connections covering both entry orders:
            // 1. direct_forward first, then OHTTP key-config, rejected plaintext, direct_forward.
            // 2. OHTTP key-config first, then direct_forward.
            let connections: &[&[Case]] = &[
                &[
                    ("GET", "/metrics", None, http::StatusCode::OK, 1),
                    (
                        "POST",
                        "/",
                        Some(OhttpApi::KEY_CONFIG),
                        http::StatusCode::OK,
                        1,
                    ),
                    ("GET", "/v1/models", None, http::StatusCode::FORBIDDEN, 1),
                    ("GET", "/ping", None, http::StatusCode::OK, 2),
                ],
                &[
                    (
                        "POST",
                        "/",
                        Some(OhttpApi::KEY_CONFIG),
                        http::StatusCode::OK,
                        0,
                    ),
                    ("GET", "/ping", None, http::StatusCode::OK, 1),
                ],
            ];

            for cases in connections {
                let (client_io, upstream) = connect_mock_upstream(manager.clone(), runtime.clone());
                let (mut sender, conn) =
                    hyper::client::conn::http1::handshake(TokioIo::new(client_io)).await?;
                runtime.spawn_supervised_task_current_span(conn);

                for &(method, path, ohttp_api, status, hits) in *cases {
                    let mut req = http::Request::builder()
                        .method(method)
                        .uri(path)
                        .header(http::header::HOST, "model:18080");
                    if let Some(api) = ohttp_api {
                        req = req.header(OhttpApi::HEADER_NAME, api);
                    }
                    let resp = sender
                        .send_request(req.body(Empty::<Bytes>::new())?)
                        .await?;
                    assert_eq!(resp.status(), status, "{method} {path}");
                    let body = resp.into_body().collect().await?.to_bytes();
                    if ohttp_api.is_none() && status == http::StatusCode::OK {
                        assert_eq!(body, format!("HTTP/1.1|model:18080|{path}|"));
                    }
                    assert_eq!(
                        upstream.hits.load(Ordering::SeqCst),
                        hits,
                        "{method} {path}"
                    );
                }
                assert_eq!(upstream.secured_hits.load(Ordering::SeqCst), 0);
            }

            Ok(())
        })
        .await
    }

    #[tokio::test]
    async fn ohttp_direct_forward_normalizes_http2_requests() -> Result<()> {
        run_test_with_tokio_runtime(|runtime| async move {
            let manager = new_ohttp_direct_forward_manager(runtime.clone()).await?;
            let (client_io, upstream) = connect_mock_upstream(manager, runtime.clone());
            let (mut sender, conn) =
                hyper::client::conn::http2::handshake(runtime.clone(), TokioIo::new(client_io))
                    .await?;
            runtime.spawn_supervised_task_current_span(conn);

            // Authority in HTTP/2 URI becomes Host + origin-form URI over HTTP/1.1.
            let resp = sender
                .send_request(
                    http::Request::builder()
                        .method("GET")
                        .uri("https://model:18080/metrics?x=1")
                        .body(StreamBody::new(futures::stream::iter(Vec::<
                            Result<Frame<Bytes>, Infallible>,
                        >::new(
                        ))))?,
                )
                .await?;
            assert_eq!(resp.status(), http::StatusCode::OK);
            let body = resp.into_body().collect().await?.to_bytes();
            assert_eq!(body, "HTTP/1.1|model:18080|/metrics?x=1|");

            // Streaming HTTP/2 request body without Content-Length requires HTTP_11 so hyper
            // uses chunked transfer-encoding instead of dropping the body as HTTP/1.0.
            let chunks = futures::stream::iter(vec![
                Ok::<_, Infallible>(Frame::data(Bytes::from_static(b"hello "))),
                Ok::<_, Infallible>(Frame::data(Bytes::from_static(b"world"))),
            ]);
            let resp = sender
                .send_request(
                    http::Request::builder()
                        .method("POST")
                        .uri("https://model:18080/metrics")
                        .body(StreamBody::new(chunks))?,
                )
                .await?;
            assert_eq!(resp.status(), http::StatusCode::OK);
            let body = resp.into_body().collect().await?.to_bytes();
            assert_eq!(body, "HTTP/1.1|model:18080|/metrics|hello world");
            assert_eq!(upstream.hits.load(Ordering::SeqCst), 2);
            assert_eq!(upstream.secured_hits.load(Ordering::SeqCst), 0);

            Ok(())
        })
        .await
    }
}
