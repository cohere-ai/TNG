use axum::response::IntoResponse;
use http::header;

use crate::tunnel::egress::stream_manager::NextStream;
use crate::tunnel::ohttp::protocol::OHTTP_STREAM_BUFFER_SIZE;
use crate::tunnel::utils::direct_forward::is_hop_by_hop;
use crate::{error::TngError, AttestationResult, TokioIo, TokioRuntime};

fn strip_hop_by_hop_headers(headers: &mut http::HeaderMap) {
    let hop_by_hop: Vec<_> = headers
        .keys()
        .filter(|name| is_hop_by_hop(name, headers))
        .cloned()
        .collect();
    for name in hop_by_hop {
        headers.remove(name);
    }
}

#[derive(Clone)]
pub struct TngStreamContext {
    pub runtime: TokioRuntime,
    pub sender: tokio::sync::mpsc::UnboundedSender<NextStream>,
}

impl TngStreamContext {
    pub async fn forward_request<B>(
        &self,
        req: http::Request<B>,
        attestation_result: Option<AttestationResult>,
    ) -> Result<axum::response::Response, TngError>
    where
        B: http_body::Body + 'static,
        B: std::marker::Send,
        <B as http_body::Body>::Data: std::marker::Send,
        <B as http_body::Body>::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        self.send_http1_request(req, |s2| NextStream::Secured(s2, attestation_result))
            .await
    }

    /// Forwards an unencrypted request that matched `direct_forward` over a fresh upstream
    /// HTTP/1.1 connection, normalizing HTTP/2 requests and stripping hop-by-hop headers.
    pub async fn forward_direct_request(
        &self,
        mut req: axum::extract::Request,
    ) -> Result<axum::response::Response, TngError> {
        // An HTTP/2 request carries its authority in the URI, which an HTTP/1.1 upstream needs as
        // a `Host` header and an origin-form request target.
        if let Some(authority) = req.uri().authority().cloned() {
            if let Ok(host) = header::HeaderValue::from_str(authority.as_str()) {
                req.headers_mut().entry(header::HOST).or_insert(host);
            }
            let path_and_query = req.uri().path_and_query().cloned();
            *req.uri_mut() = path_and_query
                .unwrap_or_else(|| http::uri::PathAndQuery::from_static("/"))
                .into();
        }
        // Hyper's HTTP/1 client only enables chunked transfer-encoding when version == HTTP_11
        // (before later coercing HTTP_2 on the wire), so leaving HTTP_2 breaks streaming bodies.
        *req.version_mut() = http::Version::HTTP_11;
        strip_hop_by_hop_headers(req.headers_mut());

        let mut response = self
            .send_http1_request(req, NextStream::DirectlyForward)
            .await?;
        strip_hop_by_hop_headers(response.headers_mut());
        Ok(response)
    }

    async fn send_http1_request<B>(
        &self,
        req: http::Request<B>,
        wrap_stream: impl FnOnce(Box<dyn crate::CommonStreamTrait>) -> NextStream,
    ) -> Result<axum::response::Response, TngError>
    where
        B: http_body::Body + 'static,
        B: std::marker::Send,
        <B as http_body::Body>::Data: std::marker::Send,
        <B as http_body::Body>::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        // TODO: maybe adjust forward the request to the upstream server with reqwest?

        // The upstream response body crosses this pipe on its way to the OHTTP encryptor, so
        // its capacity bounds the body frames hyper reads and, through them, the chunk size.
        let (s1, s2) = tokio::io::duplex(OHTTP_STREAM_BUFFER_SIZE);

        self.sender
            .send(wrap_stream(Box::new(s2)))
            .map_err(|_| TngError::ConnectUpstreamFailed)?;

        // TODO: support send both http1 and http2 payload
        let (mut send_request, conn) = hyper::client::conn::http1::handshake(TokioIo::new(s1))
            .await
            .map_err(TngError::HttpPlainTextForwardError)?;

        self.runtime
            .spawn_unsupervised_task_current_span(async move {
                if let Err(e) = conn.await {
                    tracing::error!(?e, "The HTTP connection with upstream is broken");
                }
            });

        tracing::debug!("Forwarding HTTP request to upstream now");
        send_request
            .send_request(req)
            .await
            .map(axum::response::Response::into_response)
            .map_err(TngError::HttpPlainTextForwardError)
    }
}
