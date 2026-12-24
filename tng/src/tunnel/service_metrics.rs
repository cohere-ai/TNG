use std::sync::Arc;

use indexmap::IndexMap;
use opentelemetry::metrics::{Counter, Meter, MeterProvider, UpDownCounter};

use crate::error::TngError;
use crate::observability::metric::{
    counter::{AttributedCounter, WithAttributes},
    stream::StreamWithCounter,
};

pub(crate) use super::attestation_metrics::{
    AttestationMetrics, AttestationOperation, AttestationProtocol,
};

pub struct ServiceMetricsCreator(Arc<dyn MeterProvider + Send + Sync>);

impl ServiceMetricsCreator {
    pub fn new_creator(
        meter_provider: Arc<dyn MeterProvider + Send + Sync>,
    ) -> ServiceMetricsCreator {
        ServiceMetricsCreator(meter_provider)
    }

    pub fn new_ingress_metrics(
        &self,
        attributes: impl Into<IndexMap<String, String>>,
    ) -> IngressMetrics {
        IngressMetrics::new(&self.0.meter("tng"), attributes.into())
    }

    pub fn new_egress_metrics(
        &self,
        attributes: impl Into<IndexMap<String, String>>,
    ) -> EgressMetrics {
        EgressMetrics::new(&self.0.meter("tng"), attributes.into())
    }
}

/// Connection and byte counters bound to one attribute set.
#[derive(Debug, Clone)]
pub struct TrafficMetrics {
    cx_total: AttributedCounter<Counter<u64>, u64>,
    cx_active: AttributedCounter<UpDownCounter<i64>, i64>,
    cx_failed: AttributedCounter<Counter<u64>, u64>,
    tx_bytes_total: AttributedCounter<Counter<u64>, u64>,
    rx_bytes_total: AttributedCounter<Counter<u64>, u64>,
}

impl TrafficMetrics {
    fn new(meter: &Meter, attributes: Arc<IndexMap<String, String>>) -> Self {
        let cx_total = meter
            .u64_counter("tng_cx_total")
            .with_description("Total number of connections handled since the instance started")
            .build()
            .with_attributes(attributes.clone());
        cx_total.add(0);

        let cx_active = meter
            .i64_up_down_counter("tng_cx_active")
            .with_description("The number of active connections")
            .build()
            .with_attributes(attributes.clone());
        cx_active.add(0);

        let cx_failed = meter
            .u64_counter("tng_cx_failed")
            .with_description("Total number of failed connections since the instance started")
            .build()
            .with_attributes(attributes.clone());
        cx_failed.add(0);

        let tx_bytes_total = meter
            .u64_counter("tng_tx_bytes_total")
            .with_unit("bytes")
            .with_description("The total number of bytes sent")
            .build()
            .with_attributes(attributes.clone());
        tx_bytes_total.add(0);

        let rx_bytes_total = meter
            .u64_counter("tng_rx_bytes_total")
            .with_unit("bytes")
            .with_description("The total number of bytes received")
            .build()
            .with_attributes(attributes);
        rx_bytes_total.add(0);

        Self {
            cx_total,
            cx_active,
            cx_failed,
            tx_bytes_total,
            rx_bytes_total,
        }
    }

    pub fn new_cx(&self) -> ActiveConnectionCounter {
        ActiveConnectionCounter::new(
            self.cx_total.clone(),
            self.cx_active.clone(),
            self.cx_failed.clone(),
        )
    }

    pub fn new_wrapped_stream<
        T: tokio::io::AsyncRead + tokio::io::AsyncWrite + std::marker::Unpin,
    >(
        &self,
        stream: T,
    ) -> StreamWithCounter<T> {
        StreamWithCounter {
            inner: stream,
            tx_bytes_total: self.tx_bytes_total.clone(),
            rx_bytes_total: self.rx_bytes_total.clone(),
        }
    }
}

/// Metrics for an ingress service.
#[derive(Debug, Clone)]
pub struct IngressMetrics {
    traffic: TrafficMetrics,
    attestation: AttestationMetrics,
}

impl IngressMetrics {
    fn new(meter: &Meter, attributes: IndexMap<String, String>) -> Self {
        let attributes = Arc::new(attributes);
        Self {
            traffic: TrafficMetrics::new(meter, attributes.clone()),
            attestation: AttestationMetrics::new(meter, attributes),
        }
    }

    pub fn new_cx(&self) -> ActiveConnectionCounter {
        self.traffic.new_cx()
    }

    pub fn new_wrapped_stream<
        T: tokio::io::AsyncRead + tokio::io::AsyncWrite + std::marker::Unpin,
    >(
        &self,
        stream: T,
    ) -> StreamWithCounter<T> {
        self.traffic.new_wrapped_stream(stream)
    }

    pub fn attestation(&self) -> AttestationMetrics {
        self.attestation.clone()
    }
}

/// Metrics for OHTTP requests that an egress rejects before forwarding them upstream.
#[derive(Debug, Clone)]
pub struct OhttpMetrics {
    key_not_found: AttributedCounter<Counter<u64>, u64>,
}

impl OhttpMetrics {
    #[cfg(test)]
    pub(crate) fn noop() -> Self {
        use crate::observability::metric::simple_exporter::noop::NoopMeterProvider;

        Self::new(
            &NoopMeterProvider::new().meter("tng"),
            Arc::new(IndexMap::new()),
        )
    }

    fn new(meter: &Meter, attributes: Arc<IndexMap<String, String>>) -> Self {
        // The key ID and public key are not labels: keys rotate, so they would grow cardinality.
        let key_not_found = meter
            .u64_counter("tng_ohttp_key_not_found")
            .with_description(
                "Total number of OHTTP requests rejected because no server key matched the key ID or public key the client used",
            )
            .build()
            .with_attributes(attributes);
        key_not_found.add(0);

        Self { key_not_found }
    }

    /// Counts the error if it is one of the errors tracked by these metrics.
    pub fn record_error(&self, error: &TngError) {
        if let TngError::ServerKeyConfigNotFound(_) = error {
            self.key_not_found.add(1);
        }
    }
}

/// Egress metrics with connection and byte counters split by `traffic="encrypted"|"direct"`.
#[derive(Debug, Clone)]
pub struct EgressMetrics {
    encrypted: TrafficMetrics,
    direct: TrafficMetrics,
    attestation: AttestationMetrics,
    ohttp: OhttpMetrics,
}

impl EgressMetrics {
    fn new(meter: &Meter, base_attributes: IndexMap<String, String>) -> Self {
        let with_traffic = |kind: &str| {
            let mut attrs = base_attributes.clone();
            attrs.insert("traffic".to_owned(), kind.to_owned());
            TrafficMetrics::new(meter, Arc::new(attrs))
        };
        let encrypted = with_traffic("encrypted");
        let direct = with_traffic("direct");
        let base_attributes = Arc::new(base_attributes);
        Self {
            encrypted,
            direct,
            attestation: AttestationMetrics::new(meter, base_attributes.clone()),
            ohttp: OhttpMetrics::new(meter, base_attributes),
        }
    }

    pub fn ohttp(&self) -> OhttpMetrics {
        self.ohttp.clone()
    }

    pub fn for_secured(&self, secured: bool) -> &TrafficMetrics {
        if secured {
            &self.encrypted
        } else {
            &self.direct
        }
    }

    pub fn attestation(&self) -> AttestationMetrics {
        self.attestation.clone()
    }
}

pub struct ActiveConnectionCounter {
    cx_active: AttributedCounter<UpDownCounter<i64>, i64>,
    cx_failed: AttributedCounter<Counter<u64>, u64>,
    finished_successfully: bool,
}

impl ActiveConnectionCounter {
    pub fn new(
        cx_total: AttributedCounter<Counter<u64>, u64>,
        cx_active: AttributedCounter<UpDownCounter<i64>, i64>,
        cx_failed: AttributedCounter<Counter<u64>, u64>,
    ) -> Self {
        cx_total.add(1);
        cx_active.add(1);

        Self {
            cx_active,
            cx_failed,
            finished_successfully: false,
        }
    }

    /// Call this function when the stream is finished successfully, or it will report a failed connection when it is dropped.
    pub fn mark_finished_successfully(mut self) {
        self.finished_successfully = true;
    }
}

impl Drop for ActiveConnectionCounter {
    fn drop(&mut self) {
        if !self.finished_successfully {
            self.cx_failed.add(1);
        }
        self.cx_active.add(-1);
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::*;
    use crate::observability::metric::{
        instance::MetricExporterInstance,
        simple_exporter::{SimpleMetric, SimpleMetricExporter},
    };

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn exports_egress_metrics_split_by_traffic_label() {
        let (sender, receiver) = std::sync::mpsc::channel();
        let exporter: Arc<dyn SimpleMetricExporter + Send + Sync> =
            Arc::new(move |metrics: &[SimpleMetric]| {
                for m in metrics {
                    let _ = sender.send((
                        (m.name.clone(), m.attributes.get("traffic").cloned()),
                        m.value.as_i64(),
                    ));
                }
                Ok(())
            });
        let provider = MetricExporterInstance::Simple(3600, exporter).into_sdk_meter_provider();
        let creator = ServiceMetricsCreator::new_creator(Arc::new(provider.clone()));
        let metrics =
            creator.new_egress_metrics(IndexMap::from([("egress_id".to_owned(), "0".to_owned())]));

        // Successful encrypted stream: 5 tx, 3 rx.
        let enc = metrics.for_secured(true);
        let enc_cx = enc.new_cx();
        let (mut peer, stream) = tokio::io::duplex(64);
        let mut wrapped = enc.new_wrapped_stream(stream);
        wrapped.write_all(b"hello").await.unwrap();
        peer.read_exact(&mut [0u8; 5]).await.unwrap();
        peer.write_all(b"bye").await.unwrap();
        wrapped.read_exact(&mut [0u8; 3]).await.unwrap();
        enc_cx.mark_finished_successfully();

        // Failed direct stream: 2 tx, 0 rx.
        let dir = metrics.for_secured(false);
        let dir_cx = dir.new_cx();
        let (mut dir_peer, dir_stream) = tokio::io::duplex(64);
        let mut dir_wrapped = dir.new_wrapped_stream(dir_stream);
        dir_wrapped.write_all(b"ok").await.unwrap();
        dir_peer.read_exact(&mut [0u8; 2]).await.unwrap();
        drop(dir_cx);

        drop((wrapped, dir_wrapped, metrics, creator));
        provider.shutdown().unwrap();

        let exported: HashMap<(String, Option<String>), Option<i64>> =
            receiver.try_iter().collect();
        for (name, traffic, expected) in [
            ("tng_cx_total", "encrypted", 1),
            ("tng_cx_active", "encrypted", 0),
            ("tng_cx_failed", "encrypted", 0),
            ("tng_tx_bytes_total", "encrypted", 5),
            ("tng_rx_bytes_total", "encrypted", 3),
            ("tng_cx_total", "direct", 1),
            ("tng_cx_active", "direct", 0),
            ("tng_cx_failed", "direct", 1),
            ("tng_tx_bytes_total", "direct", 2),
            ("tng_rx_bytes_total", "direct", 0),
        ] {
            assert_eq!(
                exported.get(&(name.into(), Some(traffic.into()))),
                Some(&Some(expected)),
                "{name}{{traffic=\"{traffic}\"}}"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn exports_ohttp_key_not_found_with_egress_attributes() {
        let (sender, receiver) = std::sync::mpsc::channel();
        let exporter: Arc<dyn SimpleMetricExporter + Send + Sync> =
            Arc::new(move |metrics: &[SimpleMetric]| {
                for m in metrics {
                    let _ = sender.send((m.name.clone(), m.attributes.clone(), m.value.as_i64()));
                }
                Ok(())
            });
        let provider = MetricExporterInstance::Simple(3600, exporter).into_sdk_meter_provider();
        let creator = ServiceMetricsCreator::new_creator(Arc::new(provider.clone()));
        let with_egress_id = |id: &str| IndexMap::from([("egress_id".to_owned(), id.to_owned())]);
        let metrics = creator.new_egress_metrics(with_egress_id("0"));
        // Never fails, so it must still export 0 for increase() to see the first failure.
        let idle = creator.new_egress_metrics(with_egress_id("1"));

        let ohttp = metrics.ohttp();
        ohttp.record_error(&TngError::ServerKeyConfigNotFound(either::Either::Left(7)));
        ohttp.record_error(&TngError::ServerKeyConfigNotFound(either::Either::Left(8)));
        ohttp.record_error(&TngError::RejectNonTngRequest);

        drop((ohttp, metrics, idle, creator));
        provider.shutdown().unwrap();

        // Only the egress attributes are labels, never the key ID or traffic kind.
        let exported: HashMap<Vec<(String, String)>, Option<i64>> = receiver
            .try_iter()
            .filter(|(name, _, _)| name == "tng_ohttp_key_not_found")
            .map(|(_, attributes, value)| (attributes.into_iter().collect(), value))
            .collect();
        let labels = |id: &str| vec![("egress_id".to_owned(), id.to_owned())];
        assert_eq!(
            exported,
            HashMap::from([(labels("0"), Some(2)), (labels("1"), Some(0))])
        );
    }
}
