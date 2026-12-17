use std::collections::HashMap;

use anyhow::{bail, Context as _, Result};
use axum::response::{IntoResponse as _, Response};
use http::{header, HeaderName, HeaderValue, StatusCode};

use super::HOP_BY_HOP_HEADERS;
use crate::{
    config::ingress::{RelayBody, RelayUpstreamError},
    error::TngError,
};

/// Set on every relayed response, so a client can tell it from a response decrypted from the
/// egress.
const UPSTREAM_RELAY_HEADER: &str = "x-tng-upstream-relay";

/// Headers a relayed response must not take from the upstream, besides `x-tng-*` and hop-by-hop
/// ones: they would set cookies, redirect, or misdescribe the body.
const UNRELAYABLE_HEADERS: &[HeaderName] = &[
    header::SET_COOKIE,
    header::LOCATION,
    header::CONTENT_LENGTH,
    header::CONTENT_TYPE,
];

struct Rule {
    headers: Vec<HeaderName>,
    body: RelayBody,
}

/// The `relay_upstream_errors` rules, by status.
pub(super) struct UpstreamErrorRelay {
    rules: HashMap<StatusCode, Rule>,
}

impl UpstreamErrorRelay {
    pub(super) fn new(entries: &[RelayUpstreamError]) -> Result<Self> {
        let mut rules = HashMap::new();
        for entry in entries {
            // 422 asks TNG to fetch a new key config (RFC 9458 section 6.4), so TNG must act on
            // it rather than pass it on.
            let status = StatusCode::from_u16(entry.status)
                .ok()
                .filter(|status| {
                    (status.is_client_error() || status.is_server_error())
                        && *status != StatusCode::UNPROCESSABLE_ENTITY
                })
                .with_context(|| {
                    format!(
                        "relay_upstream_errors status {} must be a 4xx or 5xx other than 422",
                        entry.status
                    )
                })?;
            let headers = entry
                .headers
                .iter()
                .map(|name| {
                    let header_name = HeaderName::from_bytes(name.as_bytes())
                        .with_context(|| format!("Invalid relay_upstream_errors header: {name}"))?;
                    if header_name.as_str().starts_with("x-tng-")
                        || HOP_BY_HOP_HEADERS.contains(&header_name)
                        || UNRELAYABLE_HEADERS.contains(&header_name)
                    {
                        bail!("relay_upstream_errors header {name} cannot be relayed");
                    }
                    Ok(header_name)
                })
                .collect::<Result<_>>()?;
            let rule = Rule {
                headers,
                body: entry.body,
            };
            if rules.insert(status, rule).is_some() {
                bail!("relay_upstream_errors lists status {} twice", entry.status);
            }
        }
        Ok(Self { rules })
    }

    /// The response to send instead of `error`'s own, if `error` was caused by an upstream
    /// response whose status has a rule. A TNG peer's error is never relayed.
    pub(super) fn response(&self, error: &TngError) -> Option<Response> {
        let upstream = error.upstream_error_response()?;
        let body = upstream.body()?;
        let status = upstream.status()?;
        let rule = self.rules.get(&status)?;

        let mut response = match rule.body {
            RelayBody::Wrapped => error.response_with_status(status, Some(body.to_owned())),
            RelayBody::Raw => {
                let mut response = (status, body.to_owned()).into_response();
                // Any other content type falls back to the text/plain of a string body.
                if let Some(json) = upstream
                    .headers()
                    .get(header::CONTENT_TYPE)
                    .filter(|value| {
                        value.to_str().is_ok_and(|value| {
                            value.to_ascii_lowercase().starts_with("application/json")
                        })
                    })
                {
                    response
                        .headers_mut()
                        .insert(header::CONTENT_TYPE, json.clone());
                }
                response
            }
        };

        let headers = response.headers_mut();
        for name in &rule.headers {
            for value in upstream.headers().get_all(name) {
                headers.append(name, value.clone());
            }
        }
        headers.insert(UPSTREAM_RELAY_HEADER, HeaderValue::from_static("1"));
        Some(response)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::error::{CheckErrorResponse as _, ErrorResponse};

    fn relay(entries: serde_json::Value) -> Result<UpstreamErrorRelay> {
        UpstreamErrorRelay::new(&serde_json::from_value::<Vec<RelayUpstreamError>>(entries)?)
    }

    /// The error the OHTTP client reports for an upstream `response`.
    async fn upstream_error(response: http::Response<&'static str>) -> anyhow::Error {
        let response = reqwest::Response::from(response.map(|body| body.to_owned()));
        response.check_error_response().await.unwrap_err()
    }

    async fn tunnel_error(response: http::Response<&'static str>) -> TngError {
        TngError::HttpCipherTextBadResponse(upstream_error(response).await)
    }

    fn header<'a>(response: &'a Response, name: &str) -> Vec<&'a str> {
        let values = response.headers().get_all(name).iter();
        values.map(|value| value.to_str().unwrap()).collect()
    }

    async fn body(response: Response) -> Vec<u8> {
        let body = axum::body::to_bytes(response.into_body(), usize::MAX);
        body.await.unwrap().to_vec()
    }

    #[test]
    fn test_rejects_unrelayable_rules() {
        for entries in [
            json!([{ "status": 200 }]),
            json!([{ "status": 302 }]),
            json!([{ "status": 422 }]),
            json!([{ "status": 503 }, { "status": 503 }]),
            json!([{ "status": 503, "headers": ["x-tng-upstream-relay"] }]),
            json!([{ "status": 503, "headers": ["set-cookie"] }]),
            json!([{ "status": 503, "headers": ["connection"] }]),
            json!([{ "status": 503, "headers": ["content-type"] }]),
            json!([{ "status": 503, "headers": ["bad header"] }]),
            json!([{ "status": 503, "body": "base64" }]),
        ] {
            assert!(relay(entries.clone()).is_err(), "{entries}");
        }
    }

    #[tokio::test]
    async fn test_raw_relay_copies_listed_headers_and_marks_the_response() {
        let relay = relay(json!([
            { "status": 503, "headers": ["retry-after", "x-model-state"], "body": "raw" }
        ]))
        .unwrap();
        let error = tunnel_error(
            http::Response::builder()
                .status(503)
                .header("content-type", "application/json")
                .header("retry-after", "10")
                .header("x-model-state", "waking")
                .header("set-cookie", "a=b")
                .header("x-tng-upstream-relay", "0")
                .body(r#"{"state":"waking"}"#)
                .unwrap(),
        )
        .await;

        let response = relay.response(&error).expect("a listed status is relayed");
        assert_eq!(response.status(), 503);
        assert_eq!(header(&response, "content-type"), ["application/json"]);
        assert_eq!(header(&response, "retry-after"), ["10"]);
        assert_eq!(header(&response, "x-model-state"), ["waking"]);
        assert_eq!(header(&response, "x-tng-upstream-relay"), ["1"]);
        assert!(header(&response, "set-cookie").is_empty());
        assert_eq!(body(response).await, br#"{"state":"waking"}"#);
    }

    #[tokio::test]
    async fn test_wrapped_relay_keeps_the_status_through_nested_errors() {
        let relay = relay(json!([{ "status": 409, "headers": ["x-model-state"] }])).unwrap();
        let response = http::Response::builder()
            .status(409)
            .header("x-model-state", "paused")
            .body("paused")
            .unwrap();
        // As get_or_create_ohttp_client reports a failed first key-config fetch.
        let key_config_error = TngError::RequestKeyConfigFailed(upstream_error(response).await);
        let error = TngError::CreateOHttpClientFailed(key_config_error.into());

        let response = relay.response(&error).expect("a listed status is relayed");
        assert_eq!(response.status(), 409);
        assert_eq!(header(&response, "x-model-state"), ["paused"]);
        assert_eq!(header(&response, "x-tng-upstream-relay"), ["1"]);
        let body: ErrorResponse = serde_json::from_slice(&body(response).await).unwrap();
        assert_eq!(body.code, "CreateOHttpClientFailed");
        assert_eq!(body.upstream_body.as_deref(), Some("paused"));
    }

    #[tokio::test]
    async fn test_relays_only_listed_statuses_from_non_tng_upstreams() {
        let relay = relay(json!([{ "status": 503, "body": "raw" }])).unwrap();

        let unlisted = http::Response::builder().status(502).body("").unwrap();
        assert!(relay.response(&tunnel_error(unlisted).await).is_none());

        let peer_body = r#"{"code":"NoActiveKey","message":"The server has no active key"}"#;
        let tng_peer = http::Response::builder()
            .status(503)
            .body(peer_body)
            .unwrap();
        assert!(relay.response(&tunnel_error(tng_peer).await).is_none());

        let no_upstream = TngError::CreateOHttpClientFailed(anyhow::anyhow!("bad url"));
        assert!(relay.response(&no_upstream).is_none());
    }
}
