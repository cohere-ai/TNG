use std::{sync::Arc, time::SystemTime};

use crate::tunnel::ra_context::{RaContext, VerifyContextSet};
use crate::tunnel::utils::{cert_manager::CertManager, runtime::TokioRuntime};
use anyhow::{Context as _, Result};

#[allow(unused)]
pub struct RustlsDummyCert {}

impl RustlsDummyCert {
    #[allow(unused)]
    pub fn new_rustls_cert() -> Result<Arc<rustls::sign::SingleCertAndKey>> {
        let (certified_key, _) = new_ml_dsa_cert("TNG Dummy Cert")?;
        Ok(Arc::new(rustls::sign::SingleCertAndKey::from(
            certified_key,
        )))
    }
}

/// The only signature algorithm RATS-TLS accepts, in certificates and handshakes: ML-DSA-65
/// (FIPS 204), a post-quantum signature.
pub static RATS_TLS_SIGNATURE_ALGS: rustls::crypto::WebPkiSupportedAlgorithms =
    rustls::crypto::WebPkiSupportedAlgorithms {
        all: &[rustls_webpki::aws_lc_rs::ML_DSA_65],
        mapping: &[(
            rustls::SignatureScheme::ML_DSA_65,
            &[rustls_webpki::aws_lc_rs::ML_DSA_65],
        )],
    };

/// A new self-signed ML-DSA-65 certificate valid for six hours, with its key and expiry time.
pub fn new_ml_dsa_cert(common_name: &str) -> Result<(rustls::sign::CertifiedKey, SystemTime)> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65)?;
    let mut params = rcgen::CertificateParams::default();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, common_name);
    params.not_before = time::OffsetDateTime::now_utc();
    params.not_after = params.not_before + time::Duration::hours(6);
    let cert = params.self_signed(&key)?;
    let certified_key = rustls::sign::CertifiedKey::from_der(
        vec![cert.der().clone()],
        rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        &*rats_tls_crypto_provider()?,
    )?;
    Ok((certified_key, params.not_after.into()))
}

/// The crypto provider for RATS-TLS: the installed default (aws-lc-rs), with only post-quantum
/// algorithms, so peers without them, such as TNG 1.10.0 and earlier, can't connect:
///
/// - the X25519MLKEM768 key exchange, a hybrid of ML-KEM-768 and X25519;
/// - [`RATS_TLS_SIGNATURE_ALGS`] for peer signatures;
/// - TLS 1.3 ciphers with 256-bit keys: AES-256-GCM, and ChaCha20-Poly1305 outside FIPS builds.
fn rats_tls_crypto_provider() -> Result<Arc<rustls::crypto::CryptoProvider>> {
    let default = rustls::crypto::CryptoProvider::get_default()
        .context("rustls crypto provider not installed")?;
    Ok(Arc::new(rustls::crypto::CryptoProvider {
        cipher_suites: default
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
        ..(**default).clone()
    }))
}

/// A TLS 1.3 client config builder for RATS-TLS. See [`rats_tls_crypto_provider`].
pub fn rats_tls_client_config_builder(
) -> Result<rustls::ConfigBuilder<rustls::ClientConfig, rustls::WantsVerifier>> {
    Ok(
        rustls::ClientConfig::builder_with_provider(rats_tls_crypto_provider()?)
            .with_protocol_versions(&[&rustls::version::TLS13])?,
    )
}

/// A TLS 1.3 server config builder for RATS-TLS. See [`rats_tls_crypto_provider`].
#[allow(unused)]
pub fn rats_tls_server_config_builder(
) -> Result<rustls::ConfigBuilder<rustls::ServerConfig, rustls::WantsVerifier>> {
    Ok(
        rustls::ServerConfig::builder_with_provider(rats_tls_crypto_provider()?)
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
