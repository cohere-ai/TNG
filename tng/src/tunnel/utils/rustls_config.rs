use std::{
    sync::{Arc, LazyLock},
    time::SystemTime,
};

use crate::tunnel::ra_context::{RaContext, VerifyContextSet};
use crate::tunnel::utils::{cert_manager::CertManager, runtime::TokioRuntime};
use anyhow::Result;

#[allow(unused)]
pub struct RustlsDummyCert {}

impl RustlsDummyCert {
    /// The certificate of endpoints that don't attest: one per process, made on first use. Their
    /// peers don't check it, so it is long-lived, like the fixed P-256 certificate it replaces.
    #[allow(unused)]
    pub fn new_rustls_cert() -> Result<Arc<rustls::sign::SingleCertAndKey>> {
        static CERT: LazyLock<Result<Arc<rustls::sign::SingleCertAndKey>, String>> =
            LazyLock::new(|| {
                let (certified_key, _) =
                    new_ml_dsa_cert("TNG Dummy Cert", time::Duration::days(365 * 100))
                        .map_err(|e| format!("{e:#}"))?;
                Ok(Arc::new(certified_key.into()))
            });
        CERT.clone().map_err(anyhow::Error::msg)
    }
}

/// The only signature algorithm RATS-TLS accepts from a peer: ML-DSA-65 (FIPS 204), a
/// post-quantum signature. It applies to the handshake signature (`CertificateVerify`), so the
/// peer's certificate key must be ML-DSA-65. The verifiers don't check certificate signatures:
/// trust comes from attestation, which binds the certificate key.
pub static RATS_TLS_SIGNATURE_ALGS: rustls::crypto::WebPkiSupportedAlgorithms =
    rustls::crypto::WebPkiSupportedAlgorithms {
        all: &[rustls_webpki::aws_lc_rs::ML_DSA_65],
        mapping: &[(
            rustls::SignatureScheme::ML_DSA_65,
            &[rustls_webpki::aws_lc_rs::ML_DSA_65],
        )],
    };

/// A new self-signed ML-DSA-65 certificate valid for `valid_for`, with its key and expiry time.
pub fn new_ml_dsa_cert(
    common_name: &str,
    valid_for: time::Duration,
) -> Result<(rustls::sign::CertifiedKey, SystemTime)> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65)?;
    let mut params = rcgen::CertificateParams::default();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, common_name);
    params.not_before = time::OffsetDateTime::now_utc();
    params.not_after = params.not_before + valid_for;
    let cert = params.self_signed(&key)?;
    let certified_key = rustls::sign::CertifiedKey::from_der(
        vec![cert.der().clone()],
        rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        &rats_tls_crypto_provider(),
    )?;
    Ok((certified_key, params.not_after.into()))
}

/// The crypto provider for RATS-TLS: aws-lc-rs, regardless of the provider the process installed,
/// with only post-quantum algorithms, so peers without them, such as TNG 1.10.0 and earlier, can't
/// connect:
///
/// - the X25519MLKEM768 key exchange, a hybrid of ML-KEM-768 and X25519;
/// - [`RATS_TLS_SIGNATURE_ALGS`] for peer signatures;
/// - TLS 1.3 ciphers without AES-128-GCM: AES-256-GCM and ChaCha20-Poly1305.
pub(crate) fn rats_tls_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    static PROVIDER: LazyLock<Arc<rustls::crypto::CryptoProvider>> = LazyLock::new(|| {
        let aws_lc_rs = rustls::crypto::aws_lc_rs::default_provider();
        Arc::new(rustls::crypto::CryptoProvider {
            cipher_suites: aws_lc_rs
                .cipher_suites
                .iter()
                .copied()
                .filter(|suite| {
                    suite.tls13().is_some()
                        && suite.suite() != rustls::CipherSuite::TLS13_AES_128_GCM_SHA256
                })
                .collect(),
            kx_groups: vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768],
            signature_verification_algorithms: RATS_TLS_SIGNATURE_ALGS,
            ..aws_lc_rs
        })
    });
    PROVIDER.clone()
}

/// A TLS 1.3 client config builder for RATS-TLS. See [`rats_tls_crypto_provider`].
pub fn rats_tls_client_config_builder(
) -> Result<rustls::ConfigBuilder<rustls::ClientConfig, rustls::WantsVerifier>> {
    Ok(
        rustls::ClientConfig::builder_with_provider(rats_tls_crypto_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])?,
    )
}

/// A TLS 1.3 server config builder for RATS-TLS. See [`rats_tls_crypto_provider`].
#[allow(unused)]
pub fn rats_tls_server_config_builder(
) -> Result<rustls::ConfigBuilder<rustls::ServerConfig, rustls::WantsVerifier>> {
    Ok(
        rustls::ServerConfig::builder_with_provider(rats_tls_crypto_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])?,
    )
}

pub enum TlsConfigGenerator {
    NoRa,
    Verify(Arc<VerifyContextSet>),
    Attest(Arc<super::cert_manager::CertManager>),
    AttestAndVerify(Arc<super::cert_manager::CertManager>, Arc<VerifyContextSet>),
}

impl TlsConfigGenerator {
    pub async fn new(ra_context: Arc<RaContext>, runtime: TokioRuntime) -> Result<Self> {
        Ok(match ra_context.as_ref() {
            #[cfg(unix)]
            RaContext::AttestOnly(attest_ctx) => Self::Attest(Arc::new(
                CertManager::new(attest_ctx.clone(), runtime).await?,
            )),
            RaContext::VerifyOnly(verify_ctx) => Self::Verify(verify_ctx.clone()),
            #[cfg(unix)]
            RaContext::AttestAndVerify { attest, verify } => Self::AttestAndVerify(
                Arc::new(CertManager::new(attest.clone(), runtime).await?),
                verify.clone(),
            ),
            RaContext::NoRa => Self::NoRa,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dummy_cert_is_made_once_per_process() {
        let first = RustlsDummyCert::new_rustls_cert().unwrap();
        let second = RustlsDummyCert::new_rustls_cert().unwrap();
        assert!(Arc::ptr_eq(&first, &second));
    }

    #[test]
    fn ml_dsa_cert_expires_after_valid_for() {
        let before = SystemTime::now();
        let (_, not_after) = new_ml_dsa_cert("test", time::Duration::days(365 * 100)).unwrap();
        let ninety_nine_years = std::time::Duration::from_secs(99 * 365 * 24 * 3600);
        assert!(not_after > before + ninety_nine_years);
    }
}
