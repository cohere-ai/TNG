use std::sync::Arc;

use crate::{
    config::egress::OHttpArgs,
    tunnel::{
        egress::{protocol::ohttp::security::OHttpSecurityLayer, stream_manager::NextStream},
        ra_context::RaContext,
        service_metrics::OhttpMetrics,
        utils::direct_forward::DirectForwardTrafficDetector,
    },
    CommonStreamTrait, TokioRuntime,
};

use anyhow::Result;
use async_stream::stream;
use futures::stream::BoxStream;
use futures::StreamExt;

pub mod security;

pub struct OHttpStreamDecoder {
    security_layer: Arc<OHttpSecurityLayer>,
    runtime: TokioRuntime,
}

impl OHttpStreamDecoder {
    pub async fn new(
        ra_context: Arc<RaContext>,
        ohttp_args: OHttpArgs,
        direct_forward_detector: Option<DirectForwardTrafficDetector>,
        ohttp_metrics: OhttpMetrics,
        runtime: TokioRuntime,
    ) -> Result<Self> {
        Ok(Self {
            security_layer: Arc::new(
                OHttpSecurityLayer::new(
                    ra_context,
                    ohttp_args,
                    direct_forward_detector,
                    ohttp_metrics,
                    runtime.clone(),
                )
                .await?,
            ),
            runtime,
        })
    }

    pub async fn decode_stream(
        &self,
        input: Box<dyn CommonStreamTrait + Sync + 'static>,
    ) -> Result<BoxStream<'static, Result<NextStream>>> {
        let (sender, mut receiver) = tokio::sync::mpsc::unbounded_channel();

        // Should be spawned as background task
        let security_layer = self.security_layer.clone();
        // Unsupervised so that in-flight requests complete on shutdown; handle_stream closes the
        // connection gracefully.
        self.runtime
            .spawn_unsupervised_task_current_span(async move {
                if let Err(error) = security_layer.handle_stream(input, sender).await {
                    tracing::error!(?error, "Failed to handle OHTTP stream")
                }
            });

        Ok(stream! {
            while let Some(value) = receiver.recv().await {
                yield Ok(value); // TODO: replace the handle_stream above with return stream directly and pass error here
            }
        }
        .boxed())
    }
}
