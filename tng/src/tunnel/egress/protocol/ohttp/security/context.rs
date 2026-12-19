use axum::response::IntoResponse;
use http::header;

use crate::tunnel::egress::stream_manager::NextStream;
use crate::tunnel::ohttp::protocol::OHTTP_STREAM_BUFFER_SIZE;
use crate::{error::TngError, AttestationResult, TokioIo, TokioRuntime};

const HOP_BY_HOP_HEADERS: &[header::HeaderName] = &[
    header::CONNECTION,
    header::TRANSFER_ENCODING,
    header::PROXY_AUTHENTICATE,
    header::PROXY_AUTHORIZATION,
    header::TE,
    header::TRAILER,
    header::UPGRADE,
];

fn strip_hop_by_hop_headers(headers: &mut http::HeaderMap) {
    let connection_tokens: Vec<header::HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|token| header::HeaderName::from_bytes(token.trim().as_bytes()).ok())
        .collect();
    for name in HOP_BY_HOP_HEADERS {
        headers.remove(name);
    }
    for name in connection_tokens {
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
        if req.headers().get(header::HOST).is_none() {
            if let Some(authority) = req.uri().authority() {
                if let Ok(value) = header::HeaderValue::from_str(authority.as_str()) {
                    req.headers_mut().insert(header::HOST, value);
                }
            }
        }
        if req.uri().scheme().is_some() || req.uri().authority().is_some() {
            let origin_form = req
                .uri()
                .path_and_query()
                .map(|pq| pq.as_str())
                .unwrap_or("/");
            if let Ok(uri) = origin_form.parse() {
                *req.uri_mut() = uri;
            }
        }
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
