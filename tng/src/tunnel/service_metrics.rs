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

/// ServiceMetrics is a set of metrics for a service.
///
/// This struct is free be cloned and used anywhere.
#[derive(Debug, Clone)]
pub struct ServiceMetrics {
    cx_total: AttributedCounter<Counter<u64>, u64>,
    cx_active: AttributedCounter<UpDownCounter<i64>, i64>,
    cx_failed: AttributedCounter<Counter<u64>, u64>,
    tx_bytes_total: AttributedCounter<Counter<u64>, u64>,
    rx_bytes_total: AttributedCounter<Counter<u64>, u64>,
    attestation: AttestationMetrics,
    #[cfg(feature = "__egress-common")]
    ohttp: OhttpMetrics,
}

impl ServiceMetrics {
    pub(self) fn new(
        meter_provider: Arc<dyn MeterProvider + Send + Sync>,
        attributes: impl Into<IndexMap<String, String>>,
    ) -> Self {
        let attributes = Arc::new(attributes.into());

        let meter = meter_provider.meter("tng");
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
            .with_attributes(attributes.clone());
        rx_bytes_total.add(0);

        #[cfg(feature = "__egress-common")]
        let ohttp = OhttpMetrics::new(&meter, attributes.clone());
        let attestation = AttestationMetrics::new(&meter, attributes);

        Self {
            cx_total,
            cx_active,
            cx_failed,
            tx_bytes_total,
            rx_bytes_total,
            attestation,
            #[cfg(feature = "__egress-common")]
            ohttp,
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

    pub fn attestation(&self) -> AttestationMetrics {
        self.attestation.clone()
    }

    #[cfg(feature = "__egress-common")]
    pub fn ohttp(&self) -> OhttpMetrics {
        self.ohttp.clone()
    }
}

/// Counts the OHTTP requests an egress decrypts, by KEM and AEAD, so that the share of
/// post-quantum (X-Wing) traffic can be seen.
#[cfg(feature = "__egress-common")]
#[derive(Debug, Clone)]
pub struct OhttpMetrics {
    requests: Counter<u64>,
    attributes: Arc<IndexMap<String, String>>,
}

#[cfg(feature = "__egress-common")]
impl OhttpMetrics {
    #[cfg(test)]
    pub(crate) fn noop() -> Self {
        let provider =
            crate::observability::metric::simple_exporter::noop::NoopMeterProvider::new();
        Self::new(&provider.meter("tng"), Arc::new(IndexMap::new()))
    }

    fn new(
        meter: &opentelemetry::metrics::Meter,
        attributes: Arc<IndexMap<String, String>>,
    ) -> Self {
        Self {
            requests: meter
                .u64_counter("tng_ohttp_requests_total")
                .with_description("Total number of OHTTP requests decrypted, by KEM and AEAD")
                .build(),
            attributes,
        }
    }

    /// Records a decrypted request, with the KEM and AEAD IDs from its OHTTP header.
    pub fn record_request(&self, kem: u16, aead: u16) {
        let mut attributes = self
            .attributes
            .iter()
            .map(|(key, value)| opentelemetry::KeyValue::new(key.clone(), value.clone()))
            .collect::<Vec<_>>();
        attributes.push(opentelemetry::KeyValue::new("kem", kem_label(kem)));
        attributes.push(opentelemetry::KeyValue::new("aead", aead_label(aead)));
        self.requests.add(1, &attributes);
    }
}

/// Labels a KEM ID. IDs TNG doesn't offer share one label, so a client can't add labels.
#[cfg(feature = "__egress-common")]
fn kem_label(id: u16) -> &'static str {
    use ohttp::hpke::Kem;
    match Kem::try_from(id) {
        Ok(Kem::XWing) => "x_wing",
        Ok(Kem::X25519Sha256) => "x25519_sha256",
        _ => "other",
    }
}

/// Labels an AEAD ID, like [`kem_label`].
#[cfg(feature = "__egress-common")]
fn aead_label(id: u16) -> &'static str {
    use ohttp::hpke::Aead;
    match Aead::try_from(id) {
        Ok(Aead::ChaCha20Poly1305) => "chacha20_poly1305",
        Ok(Aead::Aes256Gcm) => "aes_256_gcm",
        _ => "other",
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

    /// Call this function when the stream is finished successfully, or it will report an failed connection when it is droppeds.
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

#[cfg(all(test, feature = "__egress-common"))]
mod tests {
    use super::*;

    #[test]
    fn ohttp_labels_name_only_the_algorithms_tng_offers() {
        assert_eq!(kem_label(0x647A), "x_wing");
        assert_eq!(kem_label(0x0020), "x25519_sha256");
        assert_eq!(kem_label(0x0010), "other"); // P-256
        assert_eq!(kem_label(0xFFFF), "other");
        assert_eq!(aead_label(0x0003), "chacha20_poly1305");
        assert_eq!(aead_label(0x0002), "aes_256_gcm");
        assert_eq!(aead_label(0x0001), "other"); // AES-128-GCM
    }
}
