pub mod security;

#[cfg(unix)]
pub use unix_specific_module::*;
#[cfg(unix)]
mod unix_specific_module {

    use std::{
        convert::Infallible,
        pin::Pin,
        sync::Arc,
        time::{SystemTime, UNIX_EPOCH},
    };

    use crate::{
        config::ingress::OHttpArgs,
        tunnel::{
            endpoint::TngEndpoint,
            ingress::protocol::{
                ohttp::security::{client::VerifiedKeyConfig, OHttpSecurityLayer},
                ProtocolStreamForwarder, ProtocolStreamForwarderOutput,
            },
            ra_context::RaContext,
        },
        AttestationResult, CommonStreamTrait, TokioIo, TokioRuntime,
    };

    use anyhow::{anyhow, Result};
    use async_trait::async_trait;
    use axum::response::IntoResponse as _;
    use http::{header, HeaderName, HeaderValue, Method};
    use tracing::Instrument;

    /// RFC 9540's well-known URI for fetching an OHTTP gateway's key config.
    const KEY_CONFIG_PATH: &str = "/.well-known/ohttp-gateway";

    /// Answers a key config fetch with the verified keys, and how long they can be used
    /// for: `max-age` until the earlier of the key and attestation expiries, and
    /// `x-tng-key-expires-in` until the key's own.
    fn key_config_response(
        key_config: VerifiedKeyConfig,
        vary: &[HeaderName],
    ) -> (axum::response::Response, Option<AttestationResult>) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let max_age = key_config.expires_at().saturating_sub(now);
        let key_expires_in = key_config.keys_expire_at.saturating_sub(now);
        let mut response = (
            [
                (header::CONTENT_TYPE, "application/ohttp-keys".to_owned()),
                (header::CACHE_CONTROL, format!("private, max-age={max_age}")),
                (
                    HeaderName::from_static("x-tng-key-expires-in"),
                    key_expires_in.to_string(),
                ),
            ],
            key_config.encoded_key_config_list,
        )
            .into_response();
        for name in vary {
            response
                .headers_mut()
                .append(header::VARY, name.clone().into());
        }
        (response, key_config.attestation)
    }

    pub struct OHttpStreamForwarder {
        security_layer: Arc<OHttpSecurityLayer>,
        runtime: TokioRuntime,
    }

    impl OHttpStreamForwarder {
        pub async fn new(
            #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
            transport_so_mark: Option<u32>,
            ohttp_args: &OHttpArgs,
            ra_context: Arc<RaContext>,
            runtime: TokioRuntime,
        ) -> Result<Self> {
            Ok(Self {
                security_layer: Arc::new(
                    OHttpSecurityLayer::new(
                        #[cfg(any(
                            target_os = "android",
                            target_os = "fuchsia",
                            target_os = "linux"
                        ))]
                        transport_so_mark,
                        ohttp_args,
                        ra_context,
                        runtime.clone(),
                    )
                    .await?,
                ),
                runtime,
            })
        }
    }

    #[async_trait]
    impl ProtocolStreamForwarder for OHttpStreamForwarder {
        async fn forward_stream<'a>(
            &self,
            endpoint: &'a TngEndpoint,
            downstream: Box<dyn CommonStreamTrait + 'static>,
        ) -> Result<ProtocolStreamForwarderOutput> {
            async {
                let endpoint = Arc::new(endpoint.clone());
                let security_layer = self.security_layer.clone();

                let hyper_service = hyper::service::service_fn(
                    move |request: http::Request<hyper::body::Incoming>| {
                        let security_layer = security_layer.clone();
                        let endpoint = endpoint.clone();
                        async move {
                            let result = if request.method() == Method::GET
                                && request.uri().path() == KEY_CONFIG_PATH
                            {
                                security_layer
                                    .fetch_key_config(&endpoint, request.headers())
                                    .await
                                    .map(|key_config| {
                                        key_config_response(
                                            key_config,
                                            security_layer.forward_header_names(),
                                        )
                                    })
                                    // An error can depend on the routing headers and has no
                                    // `Vary`, so no cache may keep it.
                                    .or_else(|error| {
                                        let mut response = security_layer.error_response(error);
                                        response.headers_mut().insert(
                                            header::CACHE_CONTROL,
                                            HeaderValue::from_static("no-store"),
                                        );
                                        Ok((response, None))
                                    })
                            } else {
                                security_layer
                                    .forward_http_request(
                                        &endpoint,
                                        request.map(axum::body::Body::new),
                                    )
                                    .await
                            };
                            Ok::<_, Infallible>(match result {
                                Ok((mut response, attestation_result)) => {
                                    if let Some(att) = attestation_result {
                                        if let Some(token) = serde_json::to_value(&att)
                                            .ok()
                                            .and_then(|v| v.as_str().map(String::from))
                                        {
                                            if let Ok(val) = HeaderValue::from_str(&token) {
                                                response
                                                    .headers_mut()
                                                    .insert("x-tng-attestation-token", val);
                                            }
                                        }
                                    }
                                    response
                                }
                                Err(error) => security_layer.error_response(error),
                            })
                        }
                    },
                );

                let runtime = self.runtime.clone();

                Ok((
                    Box::pin(async move {
                        hyper_util::server::conn::auto::Builder::new(runtime)
                            .serve_connection_with_upgrades(TokioIo::new(downstream), hyper_service)
                            .await
                            .map_err(|error| {
                                anyhow!("failed to serve OHTTP protocol on downstream: {error:?}")
                            })
                    }) as Pin<Box<_>>,
                    // TODO: ohttp always return None attestation result in stream level, which may cause misunderstanding when user is reading the logs.
                    None,
                ))
            }
            .instrument(tracing::info_span!("security"))
            .await
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn test_key_config_response() {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let (response, _) = key_config_response(
                VerifiedKeyConfig {
                    encoded_key_config_list: vec![1, 2, 3],
                    keys_expire_at: now + 3600,
                    attestation_expires_at: Some(now + 300),
                    attestation: None,
                },
                &[
                    HeaderName::from_static("authorization"),
                    HeaderName::from_static("x-gateway-model-name"),
                ],
            );

            let headers = response.headers();
            let header = |name: &str| headers[name].to_str().unwrap();
            assert_eq!(header("content-type"), "application/ohttp-keys");
            // A second may pass between `now` here and in the response.
            let max_age = header("cache-control");
            assert!(["private, max-age=300", "private, max-age=299"].contains(&max_age));
            assert!(["3600", "3599"].contains(&header("x-tng-key-expires-in")));
            let vary = headers.get_all("vary").iter().collect::<Vec<_>>();
            assert_eq!(vary, ["authorization", "x-gateway-model-name"]);
        }
    }
}
