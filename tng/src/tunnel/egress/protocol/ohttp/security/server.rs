use anyhow::{Context, Result};
use axum::{
    extract::{FromRequest, Request, State},
    middleware::Next,
    response::Response,
    Json, Router,
};
use http::{HeaderMap, HeaderName, HeaderValue, Method};
use std::{convert::Infallible, str::FromStr as _, sync::Arc};
use tower_http::{
    compression::{
        predicate::NotForContentType, CompressionLayer, DefaultPredicate, Predicate as _,
    },
    cors::{AllowHeaders, AllowMethods, AllowOrigin, CorsLayer, ExposeHeaders},
};

use crate::tunnel::ra_context::RaContext;
use crate::tunnel::service_metrics::OhttpMetrics;
use crate::tunnel::utils::direct_forward::DirectForwardTrafficDetector;
use crate::{
    config::egress::{CorsConfig, OHttpArgs},
    error::TngError,
    tunnel::ohttp::protocol::{
        header::{OhttpApi, OHTTP_CHUNKED_RESPONSE_CONTENT_TYPE},
        KeyConfigRequest,
    },
    TokioRuntime,
};
use crate::{
    tunnel::egress::protocol::ohttp::security::{api::OhttpServerApi, context::TngStreamContext},
    HTTP_RESPONSE_SERVER_HEADER,
};

/// TNG OHTTP Server implementation
///
/// This struct represents a TNG OHTTP server instance that handles the required TNG server interfaces
#[derive(Clone)]
pub struct OhttpServer {
    /// The API handler instance used for for processing TNG server interfaces
    api: Arc<OhttpServerApi>,
    /// Optional per-request direct_forward matcher for bypassing OHTTP on matching paths
    direct_forward_detector: Option<Arc<DirectForwardTrafficDetector>>,
    /// The configuration for the CORS
    cors_layer: Option<CorsLayer>,
    /// Counters for requests rejected before they are forwarded upstream
    metrics: OhttpMetrics,
}

impl OhttpServer {
    /// Create a new TNG HTTP server instance
    pub async fn new(
        ra_context: Arc<RaContext>,
        ohttp_args: OHttpArgs,
        direct_forward_detector: Option<DirectForwardTrafficDetector>,
        metrics: OhttpMetrics,
        runtime: TokioRuntime,
    ) -> Result<Self> {
        Ok(Self {
            api: Arc::new(OhttpServerApi::new(ra_context, ohttp_args.key, runtime).await?),
            direct_forward_detector: direct_forward_detector.map(Arc::new),
            cors_layer: match &ohttp_args.cors {
                Some(cors_config) => Some(Self::construct_cors_layer(cors_config)?),
                None => None,
            },
            metrics,
        })
    }

    fn construct_cors_layer(cors_config: &CorsConfig) -> Result<CorsLayer> {
        let mut cors = CorsLayer::new();

        // Access-Control-Allow-Origin
        if cors_config.allow_origins.contains(&"*".to_string()) {
            cors = cors.allow_origin(AllowOrigin::any());
        } else {
            let origins = cors_config
                .allow_origins
                .iter()
                .map(|origin| {
                    origin
                        .parse::<HeaderValue>()
                        .with_context(|| format!("Invalid origin '{origin}'"))
                })
                .collect::<Result<Vec<_>, _>>()?;
            cors = cors.allow_origin(AllowOrigin::list(origins));
        }

        // Access-Control-Allow-Methods
        if cors_config.allow_methods.contains(&"*".to_string()) {
            cors = cors.allow_methods(AllowMethods::any());
        } else {
            let methods = cors_config
                .allow_methods
                .iter()
                .map(|m| Method::from_str(m).with_context(|| format!("Invalid HTTP method '{m}'")))
                .collect::<Result<Vec<_>, _>>()?;
            cors = cors.allow_methods(AllowMethods::list(methods));
        }

        // Access-Control-Allow-Headers
        if cors_config.allow_headers.contains(&"*".to_string()) {
            cors = cors.allow_headers(AllowHeaders::any());
        } else {
            let headers = cors_config
                .allow_headers
                .iter()
                .map(|h| {
                    HeaderName::from_str(h).with_context(|| format!("Invalid header name '{h}'"))
                })
                .collect::<Result<Vec<_>, _>>()?;
            cors = cors.allow_headers(AllowHeaders::list(headers));
        }

        // Access-Control-Expose-Headers
        if cors_config.expose_headers.contains(&"*".to_string()) {
            cors = cors.expose_headers(ExposeHeaders::any());
        } else {
            let headers = cors_config
                .expose_headers
                .iter()
                .map(|h| {
                    HeaderName::from_str(h)
                        .with_context(|| format!("Invalid expose header name '{h}'"))
                })
                .collect::<Result<Vec<_>, _>>()?;
            cors = cors.expose_headers(ExposeHeaders::list(headers));
        }

        // Access-Control-Allow-Credentials
        if cors_config.allow_credentials {
            cors = cors.allow_credentials(true);
        }

        Ok(cors)
    }

    /// Create the TNG HTTP routes with the server instance
    pub fn create_routes(&self) -> Router<TngStreamContext> {
        let router = Router::new().fallback({
            let api = Arc::clone(&self.api);
            let direct_forward_detector = self.direct_forward_detector.clone();
            let metrics = self.metrics.clone();
            move |State(state): State<TngStreamContext>, req| async move {
                handler(state, api.clone(), direct_forward_detector.clone(), req)
                    .await
                    .map_err(|error: TngError| {
                        // Let's log the error before return to client
                        tracing::error!(?error, "OHTTP server failed to handle request");
                        if let TngError::ServerKeyConfigNotFound(_) = error {
                            metrics.record_key_not_found();
                        }
                        error
                    })
            }
        });

        let router = if let Some(cors) = &self.cors_layer {
            router.layer(cors.clone())
        } else {
            router
        };

        router
            .layer(
                CompressionLayer::new().compress_when(
                    DefaultPredicate::new()
                        .and(NotForContentType::new(OHTTP_CHUNKED_RESPONSE_CONTENT_TYPE)), // Don't compress responses who's `content-type` ohttp chunked response`
                ),
            )
            .layer(axum::middleware::from_fn(add_server_header))
            .layer(axum::middleware::from_fn(log_request))
    }
}

#[derive(Clone, Copy)]
struct DirectForwarded;

async fn handler(
    context: TngStreamContext,
    api: Arc<OhttpServerApi>,
    direct_forward_detector: Option<Arc<DirectForwardTrafficDetector>>,
    request: Request,
) -> Result<Response, TngError> {
    if !request.headers().contains_key(OhttpApi::HEADER_NAME) {
        if let Some(detector) = &direct_forward_detector {
            if detector.matches_path(request.uri().path()) {
                tracing::debug!(
                    path = request.uri().path(),
                    "Direct forwarding request (bypassing OHTTP)"
                );
                let mut response = context.forward_direct_request(request).await?;
                response.extensions_mut().insert(DirectForwarded);
                return Ok(response);
            }
        }
    }

    let ohttp_api = parse_ohttp_api_from_request(&request)?;

    match ohttp_api {
        OhttpApi::KeyConfig => {
            api.get_hpke_configuration(
                <Option<Json<KeyConfigRequest>> as FromRequest<()>>::from_request(request, &())
                    .await
                    .map_err(TngError::InvalidRequestPayload)?,
                context,
            )
            .await
        }
        OhttpApi::Tunnel => api.process_encrypted_request(request, context).await,
    }
}

fn parse_ohttp_api_from_request(req: &Request) -> Result<OhttpApi, TngError> {
    let headers: &HeaderMap = req.headers();

    let api_value = headers
        .get(OhttpApi::HEADER_NAME)
        .ok_or(TngError::RejectNonTngRequest)?
        .to_str()
        .map_err(|_| TngError::InvalidOhttpApiHeaderValue)?;

    let api = match api_value {
        OhttpApi::KEY_CONFIG => OhttpApi::KeyConfig,
        OhttpApi::TUNNEL => OhttpApi::Tunnel,
        _ => return Err(TngError::InvalidOhttpApiHeaderValue),
    };

    Ok(api)
}

async fn add_server_header(req: Request, next: Next) -> Result<Response, Infallible> {
    let mut res = next.run(req).await;
    res.headers_mut().insert(
        "Server",
        HeaderValue::from_static(HTTP_RESPONSE_SERVER_HEADER),
    );
    Ok(res)
}

pub async fn log_request(
    req: Request,
    next: Next,
) -> Result<Response, (axum::http::StatusCode, String)> {
    let method = req.method().clone();
    let uri = req.uri().clone();
    let version = req.version();
    let start = std::time::Instant::now();

    let ohttp_api = req
        .headers()
        .get(OhttpApi::HEADER_NAME)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    let res = next.run(req).await;

    let duration = start.elapsed();
    let status = res.status();
    let content_length = res
        .headers()
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let is_direct_forward = res.extensions().get::<DirectForwarded>().is_some();
    let api_label = if is_direct_forward {
        "direct_forward"
    } else {
        ohttp_api.as_deref().unwrap_or("unknown")
    };

    if is_direct_forward && status.is_success() {
        tracing::debug!(
            "\"{method} {uri} ({api_label}) {version:?}\" {status} {content_length} {:.2}ms",
            duration.as_secs_f64() * 1000.0
        );
    } else {
        tracing::info!(
            "\"{method} {uri} ({api_label}) {version:?}\" {status} {content_length} {:.2}ms",
            duration.as_secs_f64() * 1000.0
        );
    }

    Ok(res)
}
