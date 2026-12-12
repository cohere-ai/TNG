use std::sync::Arc;

use indexmap::IndexMap;
use opentelemetry::{
    metrics::{Counter, Gauge, Meter, MeterProvider},
    KeyValue,
};

use crate::observability::metric::simple_exporter::noop::NoopMeterProvider;

#[derive(Debug, Clone, Copy)]
pub enum AttestationOperation {
    Generate,
    Verify,
    Challenge,
}

impl AttestationOperation {
    fn as_str(self) -> &'static str {
        match self {
            Self::Generate => "generate",
            Self::Verify => "verify",
            Self::Challenge => "challenge",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub enum AttestationProtocol {
    Ohttp,
    RatsTls,
}

impl AttestationProtocol {
    fn as_str(self) -> &'static str {
        match self {
            Self::Ohttp => "ohttp",
            Self::RatsTls => "rats_tls",
        }
    }
}

#[derive(Debug, Clone)]
pub struct AttestationMetrics {
    total: Counter<u64>,
    failed: Counter<u64>,
    startup_failed: Gauge<u64>,
    key_exchange_total: Counter<u64>,
    attributes: Arc<IndexMap<String, String>>,
}

impl AttestationMetrics {
    pub(crate) fn noop() -> Self {
        let provider = NoopMeterProvider::new();
        Self::new(&provider.meter("tng"), Arc::new(IndexMap::new()))
    }

    pub(crate) fn new(meter: &Meter, attributes: Arc<IndexMap<String, String>>) -> Self {
        Self {
            total: meter
                .u64_counter("tng_attestation_total")
                .with_description("Total number of remote attestation operations")
                .build(),
            failed: meter
                .u64_counter("tng_attestation_failed")
                .with_description("Total number of failed remote attestation operations")
                .build(),
            startup_failed: meter
                .u64_gauge("tng_startup_attestation_failed")
                .with_description("Startup attestation self-check failed (1) or passed (0)")
                .build(),
            key_exchange_total: meter
                .u64_counter("tng_key_exchange_total")
                .with_description(
                    "Completed key exchanges by protocol and algorithm (OHTTP KEM or TLS group)",
                )
                .build(),
            attributes,
        }
    }

    /// Record only a completed self-check, so a restart does not clear an earlier failure.
    pub fn record_startup_result(&self, success: bool) {
        let attributes = self
            .attributes
            .iter()
            .map(|(key, value)| KeyValue::new(key.clone(), value.clone()))
            .collect::<Vec<_>>();
        self.startup_failed.record(u64::from(!success), &attributes);
    }

    pub fn record_key_exchange(&self, protocol: AttestationProtocol, algorithm: &str) {
        let mut attributes = self
            .attributes
            .iter()
            .map(|(key, value)| KeyValue::new(key.clone(), value.clone()))
            .collect::<Vec<_>>();
        attributes.push(KeyValue::new("protocol", protocol.as_str()));
        attributes.push(KeyValue::new("algorithm", algorithm.to_owned()));
        self.key_exchange_total.add(1, &attributes);
    }

    /// Records the TLS key exchange group of a completed rats-tls handshake.
    pub fn record_tls_key_exchange(&self, connection: &rustls::CommonState) {
        let group = connection
            .negotiated_key_exchange_group()
            .map(|group| format!("{:?}", group.name()))
            .unwrap_or_else(|| "none".to_owned());
        self.record_key_exchange(AttestationProtocol::RatsTls, &group);
    }

    pub fn record(
        &self,
        operation: AttestationOperation,
        protocol: AttestationProtocol,
        success: bool,
    ) {
        let mut attributes = self
            .attributes
            .iter()
            .map(|(key, value)| KeyValue::new(key.clone(), value.clone()))
            .collect::<Vec<_>>();
        attributes.push(KeyValue::new("operation", operation.as_str()));
        attributes.push(KeyValue::new("protocol", protocol.as_str()));

        self.total.add(1, &attributes);
        if !success {
            self.failed.add(1, &attributes);
        }
    }
}

/// Tracks one attempt at an attestation step in the attestation metrics.
///
/// Nothing is recorded until [`Self::mark_started`]. Once started, the attempt is recorded exactly
/// once: as a success by [`Self::mark_succeeded`], or as a failure by [`Self::mark_failed`] or by
/// being dropped unmarked, such as on an early return or a timeout. A clone is a fresh, unstarted
/// tracker for the same step. Without metrics it records nothing.
pub struct AttemptTracker {
    target: Option<(
        AttestationMetrics,
        AttestationOperation,
        AttestationProtocol,
    )>,
    started: bool,
}

impl AttemptTracker {
    pub fn new(
        metrics: Option<&AttestationMetrics>,
        operation: AttestationOperation,
        protocol: AttestationProtocol,
    ) -> Self {
        Self {
            target: metrics.map(|metrics| (metrics.clone(), operation, protocol)),
            started: false,
        }
    }

    pub fn disabled() -> Self {
        Self {
            target: None,
            started: false,
        }
    }

    pub fn mark_started(&mut self) {
        self.started = true;
    }

    pub fn mark_succeeded(mut self) {
        self.record(true);
    }

    pub fn mark_failed(mut self) {
        self.record(false);
    }

    fn record(&mut self, succeeded: bool) {
        if !std::mem::take(&mut self.started) {
            return;
        }
        if let Some((metrics, operation, protocol)) = &self.target {
            metrics.record(*operation, *protocol, succeeded);
        }
    }
}

impl Clone for AttemptTracker {
    fn clone(&self) -> Self {
        Self {
            target: self.target.clone(),
            started: false,
        }
    }
}

impl Drop for AttemptTracker {
    fn drop(&mut self) {
        self.record(false);
    }
}

/// Attestation metrics that export once, when [`Self::counts`] shuts them down, so a test can
/// read the final counts straight away.
#[cfg(test)]
pub(crate) struct TestMetrics {
    pub(crate) metrics: AttestationMetrics,
    provider: opentelemetry_sdk::metrics::SdkMeterProvider,
    exported: std::sync::mpsc::Receiver<(String, u64)>,
}

#[cfg(test)]
impl TestMetrics {
    pub(crate) fn new() -> Self {
        use crate::observability::metric::{
            instance::MetricExporterInstance,
            simple_exporter::{SimpleMetric, SimpleMetricExporter},
        };

        let (sender, exported) = std::sync::mpsc::channel();
        let exporter: Arc<dyn SimpleMetricExporter + Send + Sync> =
            Arc::new(move |metrics: &[SimpleMetric]| {
                for metric in metrics {
                    if let Some(value) = metric.value.as_u64() {
                        let _ = sender.send((metric.name.clone(), value));
                    }
                }
                Ok(())
            });
        let provider = MetricExporterInstance::Simple(3600, exporter).into_sdk_meter_provider();
        let metrics = AttestationMetrics::new(&provider.meter("tng"), Arc::new(IndexMap::new()));
        Self {
            metrics,
            provider,
            exported,
        }
    }

    /// Shuts the metrics down and returns `(attempts, failures)` across all series.
    pub(crate) fn counts(self) -> (u64, u64) {
        let Self {
            metrics,
            provider,
            exported,
        } = self;
        drop(metrics);
        drop(provider);
        exported
            .try_iter()
            .fold((0, 0), |(total, failed), (name, value)| {
                match name.as_str() {
                    "tng_attestation_total" => (total + value, failed),
                    "tng_attestation_failed" => (total, failed + value),
                    _ => (total, failed),
                }
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::observability::metric::{
        instance::MetricExporterInstance,
        simple_exporter::{SimpleMetric, SimpleMetricExporter, ValueType},
    };

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn exports_failed_attestation_with_bounded_attributes() {
        let (sender, receiver) = std::sync::mpsc::channel();
        let exporter: Arc<dyn SimpleMetricExporter + Send + Sync> =
            Arc::new(move |metrics: &[SimpleMetric]| {
                for metric in metrics {
                    if metric.name == "tng_attestation_failed" {
                        let _ = sender.send((metric.value.as_u64(), metric.attributes.clone()));
                    }
                }
                Ok(())
            });
        let provider = MetricExporterInstance::Simple(1, exporter).into_sdk_meter_provider();
        let metrics = AttestationMetrics::new(
            &provider.meter("tng"),
            Arc::new(IndexMap::from([(
                "egress_id".to_owned(),
                "model-a".to_owned(),
            )])),
        );

        let mut attempt_tracker = AttemptTracker::new(
            Some(&metrics),
            AttestationOperation::Verify,
            AttestationProtocol::Ohttp,
        );
        attempt_tracker.mark_started();
        drop(attempt_tracker);

        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        let (value, attributes) = receiver
            .try_iter()
            .next()
            .expect("failed attestation metric was not exported");
        assert_eq!(value, Some(1));
        assert_eq!(attributes.get("egress_id"), Some(&"model-a".to_owned()));
        assert_eq!(attributes.get("operation"), Some(&"verify".to_owned()));
        assert_eq!(attributes.get("protocol"), Some(&"ohttp".to_owned()));
        provider.shutdown().unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn exports_startup_attestation_result_on_shutdown() {
        for success in [false, false, true] {
            let (sender, receiver) = std::sync::mpsc::channel();
            let exporter: Arc<dyn SimpleMetricExporter + Send + Sync> =
                Arc::new(move |metrics: &[SimpleMetric]| {
                    for metric in metrics {
                        if metric.name == "tng_startup_attestation_failed" {
                            let _ = sender.send((
                                metric.value.as_u64(),
                                metric.value_type,
                                metric.attributes.clone(),
                            ));
                        }
                    }
                    Ok(())
                });
            // Export only on shutdown, without an earlier zero sample.
            let provider = MetricExporterInstance::Simple(3600, exporter).into_sdk_meter_provider();
            let metrics = AttestationMetrics::new(
                &provider.meter("tng"),
                Arc::new(IndexMap::from([("egress_id".to_owned(), "0".to_owned())])),
            );
            metrics.record_startup_result(success);
            drop(metrics);
            drop(provider);

            let (value, value_type, attributes) =
                receiver.try_recv().expect("startup gauge was not exported");
            assert_eq!(value, Some(u64::from(!success)));
            assert_eq!(value_type, ValueType::Gauge);
            assert_eq!(attributes.get("egress_id"), Some(&"0".to_owned()));
            assert!(!attributes.contains_key("operation"));
            assert!(!attributes.contains_key("protocol"));
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn exports_key_exchange_by_protocol_and_algorithm() {
        let (sender, receiver) = std::sync::mpsc::channel();
        let exporter: Arc<dyn SimpleMetricExporter + Send + Sync> =
            Arc::new(move |metrics: &[SimpleMetric]| {
                for metric in metrics {
                    if metric.name == "tng_key_exchange_total" {
                        let _ = sender.send((metric.value.as_u64(), metric.attributes.clone()));
                    }
                }
                Ok(())
            });
        let provider = MetricExporterInstance::Simple(3600, exporter).into_sdk_meter_provider();
        let metrics = AttestationMetrics::new(&provider.meter("tng"), Arc::new(IndexMap::new()));
        metrics.record_key_exchange(AttestationProtocol::Ohttp, "xwing");
        metrics.record_key_exchange(AttestationProtocol::Ohttp, "xwing");
        drop(metrics);
        drop(provider);

        let (value, attributes) = receiver.try_recv().expect("key exchange was not exported");
        assert_eq!(value, Some(2));
        assert_eq!(attributes.get("protocol"), Some(&"ohttp".to_owned()));
        assert_eq!(attributes.get("algorithm"), Some(&"xwing".to_owned()));
    }
}
