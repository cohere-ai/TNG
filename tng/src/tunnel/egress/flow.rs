use std::borrow::Cow;
use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context, Result};
use async_trait::async_trait;
use auto_enums::auto_enum;
use futures::Stream;
use futures::StreamExt;
use indexmap::IndexMap;
use tokio::sync::mpsc::Sender;

use crate::config::egress::CommonArgs;
use crate::tunnel::access_log::AccessLog;
use crate::tunnel::service_metrics::ServiceMetrics;
use crate::tunnel::service_metrics::ServiceMetricsCreator;
use crate::tunnel::service_metrics::TrafficKind;
use crate::tunnel::utils;
use crate::tunnel::utils::socket::tcp_connect;
use crate::{service::RegistedService, tunnel::stream::CommonStreamTrait};

use super::stream_manager::{trusted::TrustedStreamManager, StreamManager};
use crate::tunnel::endpoint::TngEndpoint;
use crate::tunnel::utils::runtime::TokioRuntime;

pub struct EgressFlow {
    egress: Box<dyn EgressTrait>,
    trusted_stream_manager: Arc<TrustedStreamManager>,
    metrics: ServiceMetrics,
    runtime: TokioRuntime,
}

#[async_trait]
pub(super) trait EgressTrait: Sync + Send {
    /// Return the metric attributes of this egress.
    fn metric_attributes(&self) -> IndexMap<String, String>;

    /// Return the so_mark which should be used for creating new tcp stream to upstream.
    fn transport_so_mark(&self) -> Option<u32>;

    /// Accept incomming streams. The returned stream should be a stream of incomming accepted streams.
    /// Note that this method should be called only once.
    async fn accept(&self, runtime: TokioRuntime) -> Result<Incomming>;
}

pub(super) type Incomming<'a> = Box<dyn Stream<Item = Result<AcceptedStream>> + Send + 'a>;

pub(super) struct AcceptedStream {
    pub stream: Box<dyn CommonStreamTrait + Sync>,
    pub src: SocketAddr,
    pub dst: TngEndpoint,
}

impl EgressFlow {
    #[allow(private_bounds)]
    pub async fn new(
        egress: impl EgressTrait + 'static,
        common_args: &CommonArgs,
        service_metrics_creator: &ServiceMetricsCreator,
        runtime: TokioRuntime,
    ) -> Result<Self> {
        let egress = Box::new(egress);

        let metric_attributes = egress.metric_attributes();
        let metrics = service_metrics_creator.new_service_metrics(metric_attributes);

        let trusted_stream_manager = Arc::new(
            TrustedStreamManager::new(common_args, metrics.attestation(), {
                // A standalone tokio runtime to run tasks related to the protocol module
                #[cfg(unix)]
                let rt = TokioRuntime::new_multi_thread(runtime.shutdown_guard().clone())?;
                #[cfg(wasm)]
                let rt = TokioRuntime::wasm_main_thread(runtime.shutdown_guard().clone())?;
                rt
            })
            .await?,
        );

        Ok(Self {
            egress,
            metrics,
            trusted_stream_manager,
            runtime,
        })
    }
}

#[async_trait]
impl RegistedService for EgressFlow {
    async fn serve(&self, ready: Sender<()>) -> Result<()> {
        // Accept incomming streams
        let mut incomming = Box::into_pin(self.egress.accept(self.runtime.clone()).await?);

        ready.send(()).await?;

        while let Some(next) = incomming.next().await {
            let accepted_stream = match next {
                Ok(next) => next,
                Err(error) => {
                    tracing::error!(?error, "Failed to accept incomming stream");
                    continue;
                }
            };

            #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
            let transport_so_mark = self.egress.transport_so_mark();

            self.serve_in_async_task_no_throw_error(
                accepted_stream,
                #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
                transport_so_mark,
                self.runtime.clone(),
            )
            .await;
        }

        Ok(())
    }
}

impl EgressFlow {
    #[auto_enum]
    async fn serve_in_async_task_no_throw_error(
        &self,
        accepted_stream: AcceptedStream,
        #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
        transport_so_mark: Option<u32>,
        runtime: TokioRuntime,
    ) {
        let AcceptedStream { stream, src, dst } = accepted_stream;

        let trusted_stream_manager = self.trusted_stream_manager.clone();
        let metrics = self.metrics.clone();

        // TODO: stop all task when downstream is already closed

        let span = tracing::info_span!("serve", client=?src);
        let runtime_cloned = runtime.clone();
        // Unsupervised so that streams of in-flight requests are still picked up on shutdown. The
        // stream ends once the protocol layer has closed the connection.
        runtime.spawn_unsupervised_task_with_span(span, async move {
            tracing::debug!("Start serving new connection from client");

            // Consume streams come from downstream. Waiting for the first bytes is cancelled on
            // shutdown, so that an idle connection cannot hold it up.
            let consumed = tokio::select! {
                consumed = trusted_stream_manager.consume_stream(stream) => consumed,
                () = runtime_cloned.shutdown_guard().cancelled() => return,
            };
            let mut pending = match consumed {
                Ok(pending) => pending,
                Err(error) => {
                    tracing::error!(?error, "Failed to consume stream from client");
                    return;
                }
            };

            while let Some(next_stream) = pending.next().await {
                let next_stream = match next_stream {
                    Ok(next_stream) => next_stream,
                    Err(error) => {
                        tracing::error!(?error, "Failed to get next stream");
                        continue;
                    }
                };

                let metrics = metrics.clone();
                let drain = trusted_stream_manager.is_ohttp();

                // Spawn a task to handle the connection
                let task = {
                    let dst = dst.clone();

                    async move {
                        let fut = async {
                            let traffic_metrics = metrics
                                .for_traffic(TrafficKind::from_secured(next_stream.is_secured()));
                            let active_cx = traffic_metrics.new_cx();

                            // Print access log
                            let access_log = AccessLog::Egress {
                                downstream: src,
                                upstream: &dst,
                                from_trusted_tunnel: next_stream.is_secured(),
                                attestation_info: next_stream
                                    .attestation_result()
                                    .map(Cow::Borrowed),
                            };
                            if next_stream.is_secured() {
                                tracing::info!(?access_log);
                            } else {
                                tracing::debug!(?access_log);
                            }

                            let downstream = next_stream.into_stream();

                            let upstream = tcp_connect(
                                (dst.host(), dst.port()),
                                #[cfg(any(
                                    target_os = "android",
                                    target_os = "fuchsia",
                                    target_os = "linux"
                                ))]
                                transport_so_mark,
                            )
                            .await
                            .context("Failed to connect to upstream")?;

                            let downstream = traffic_metrics.new_wrapped_stream(downstream);

                            utils::forward::forward_stream(upstream, downstream).await?;

                            active_cx.mark_finished_successfully();
                            Ok::<_, anyhow::Error>(())
                        };

                        if let Err(e) = fut.await {
                            tracing::error!(error=?e, "Failed to forward stream");
                        }
                    }
                };

                // A decrypted OHTTP stream ends with its request, so let it finish on shutdown.
                // Other streams are tunnels that may stay open indefinitely.
                if drain {
                    runtime_cloned.spawn_unsupervised_task_current_span(task);
                } else {
                    runtime_cloned.spawn_supervised_task_current_span(task);
                }
            }
        });
    }
}
