use std::sync::Arc;

use indexmap::IndexMap;
use opentelemetry::metrics::{Counter, MeterProvider, UpDownCounter};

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

    pub fn new_service_metrics(
        &self,
        attributes: impl Into<IndexMap<String, String>>,
    ) -> ServiceMetrics {
        ServiceMetrics::new(self.0.clone(), attributes)
    }
}

/// Whether a forwarded stream traveled through an encrypted TNG tunnel or was forwarded directly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrafficKind {
    Encrypted,
    Direct,
}

impl TrafficKind {
    pub fn from_secured(secured: bool) -> Self {
        if secured {
            Self::Encrypted
        } else {
            Self::Direct
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Encrypted => "encrypted",
            Self::Direct => "direct",
        }
    }
}

/// Connection and byte counters bound to one `traffic` label value (`encrypted` or `direct`).
#[derive(Debug, Clone)]
pub struct TrafficMetrics {
    cx_total: AttributedCounter<Counter<u64>, u64>,
    cx_active: AttributedCounter<UpDownCounter<i64>, i64>,
    cx_failed: AttributedCounter<Counter<u64>, u64>,
    tx_bytes_total: AttributedCounter<Counter<u64>, u64>,
    rx_bytes_total: AttributedCounter<Counter<u64>, u64>,
}

impl TrafficMetrics {
    fn new(
        cx_total: Counter<u64>,
        cx_active: UpDownCounter<i64>,
        cx_failed: Counter<u64>,
        tx_bytes_total: Counter<u64>,
        rx_bytes_total: Counter<u64>,
        base_attributes: &IndexMap<String, String>,
        kind: TrafficKind,
    ) -> Self {
        let mut attributes = base_attributes.clone();
        attributes.insert("traffic".to_owned(), kind.as_str().to_owned());
        let attributes = Arc::new(attributes);

        let cx_total = cx_total.with_attributes(attributes.clone());
        cx_total.add(0);

        let cx_active = cx_active.with_attributes(attributes.clone());
        cx_active.add(0);

        let cx_failed = cx_failed.with_attributes(attributes.clone());
        cx_failed.add(0);

        let tx_bytes_total = tx_bytes_total.with_attributes(attributes.clone());
        tx_bytes_total.add(0);

        let rx_bytes_total = rx_bytes_total.with_attributes(attributes);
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

/// ServiceMetrics is a set of metrics for a service.
///
/// This struct is free to be cloned and used anywhere.
#[derive(Debug, Clone)]
pub struct ServiceMetrics {
    encrypted: TrafficMetrics,
    direct: TrafficMetrics,
    attestation: AttestationMetrics,
}

impl ServiceMetrics {
    pub(self) fn new(
        meter_provider: Arc<dyn MeterProvider + Send + Sync>,
        attributes: impl Into<IndexMap<String, String>>,
    ) -> Self {
        let base_attributes: IndexMap<String, String> = attributes.into();

        let meter = meter_provider.meter("tng");
        let cx_total = meter
            .u64_counter("tng_cx_total")
            .with_description("Total number of connections handled since the instance started")
            .build();
        let cx_active = meter
            .i64_up_down_counter("tng_cx_active")
            .with_description("The number of active connections")
            .build();
        let cx_failed = meter
            .u64_counter("tng_cx_failed")
            .with_description("Total number of failed connections since the instance started")
            .build();
        let tx_bytes_total = meter
            .u64_counter("tng_tx_bytes_total")
            .with_unit("bytes")
            .with_description("The total number of bytes sent")
            .build();
        let rx_bytes_total = meter
            .u64_counter("tng_rx_bytes_total")
            .with_unit("bytes")
            .with_description("The total number of bytes received")
            .build();

        let encrypted = TrafficMetrics::new(
            cx_total.clone(),
            cx_active.clone(),
            cx_failed.clone(),
            tx_bytes_total.clone(),
            rx_bytes_total.clone(),
            &base_attributes,
            TrafficKind::Encrypted,
        );
        let direct = TrafficMetrics::new(
            cx_total,
            cx_active,
            cx_failed,
            tx_bytes_total,
            rx_bytes_total,
            &base_attributes,
            TrafficKind::Direct,
        );

        let attestation = AttestationMetrics::new(&meter, Arc::new(base_attributes));

        Self {
            encrypted,
            direct,
            attestation,
        }
    }

    pub fn for_traffic(&self, kind: TrafficKind) -> &TrafficMetrics {
        match kind {
            TrafficKind::Encrypted => &self.encrypted,
            TrafficKind::Direct => &self.direct,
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
    async fn exports_connection_and_byte_metrics_split_by_traffic_kind() {
        let (sender, receiver) = std::sync::mpsc::channel();
        let exporter: Arc<dyn SimpleMetricExporter + Send + Sync> =
            Arc::new(move |metrics: &[SimpleMetric]| {
                for metric in metrics {
                    let _ = sender.send((
                        (
                            metric.name.clone(),
                            metric.attributes.get("traffic").cloned(),
                        ),
                        metric.value.as_i64(),
                    ));
                }
                Ok(())
            });
        let provider = MetricExporterInstance::Simple(3600, exporter).into_sdk_meter_provider();
        let creator = ServiceMetricsCreator::new_creator(Arc::new(provider.clone()));
        let metrics =
            creator.new_service_metrics(IndexMap::from([("egress_id".to_owned(), "0".to_owned())]));

        // One successful encrypted stream with 5 tx bytes and 3 rx bytes.
        let encrypted = metrics.for_traffic(TrafficKind::from_secured(true));
        let enc_cx = encrypted.new_cx();
        let (mut peer, stream) = tokio::io::duplex(64);
        let mut wrapped = encrypted.new_wrapped_stream(stream);
        wrapped.write_all(b"hello").await.unwrap();
        let mut peer_buf = [0u8; 5];
        peer.read_exact(&mut peer_buf).await.unwrap();
        peer.write_all(b"bye").await.unwrap();
        let mut rx_buf = [0u8; 3];
        wrapped.read_exact(&mut rx_buf).await.unwrap();
        enc_cx.mark_finished_successfully();

        // One failed direct stream with 2 tx bytes.
        let direct = metrics.for_traffic(TrafficKind::from_secured(false));
        let dir_cx = direct.new_cx();
        let (mut dir_peer, dir_stream) = tokio::io::duplex(64);
        let mut dir_wrapped = direct.new_wrapped_stream(dir_stream);
        dir_wrapped.write_all(b"ok").await.unwrap();
        let mut dir_buf = [0u8; 2];
        dir_peer.read_exact(&mut dir_buf).await.unwrap();
        drop(dir_cx);

        drop(wrapped);
        drop(dir_wrapped);
        drop(metrics);
        drop(creator);
        provider.shutdown().unwrap();

        let exported: HashMap<(String, Option<String>), Option<i64>> =
            receiver.try_iter().collect();
        assert_eq!(
            exported.get(&("tng_cx_total".into(), Some("encrypted".into()))),
            Some(&Some(1))
        );
        assert_eq!(
            exported.get(&("tng_cx_active".into(), Some("encrypted".into()))),
            Some(&Some(0))
        );
        assert_eq!(
            exported.get(&("tng_cx_failed".into(), Some("encrypted".into()))),
            Some(&Some(0))
        );
        assert_eq!(
            exported.get(&("tng_tx_bytes_total".into(), Some("encrypted".into()))),
            Some(&Some(5))
        );
        assert_eq!(
            exported.get(&("tng_rx_bytes_total".into(), Some("encrypted".into()))),
            Some(&Some(3))
        );
        assert_eq!(
            exported.get(&("tng_cx_total".into(), Some("direct".into()))),
            Some(&Some(1))
        );
        assert_eq!(
            exported.get(&("tng_cx_active".into(), Some("direct".into()))),
            Some(&Some(0))
        );
        assert_eq!(
            exported.get(&("tng_cx_failed".into(), Some("direct".into()))),
            Some(&Some(1))
        );
        assert_eq!(
            exported.get(&("tng_tx_bytes_total".into(), Some("direct".into()))),
            Some(&Some(2))
        );
        assert_eq!(
            exported.get(&("tng_rx_bytes_total".into(), Some("direct".into()))),
            Some(&Some(0))
        );
    }
}
