use std::sync::Arc;

use crate::tunnel::ra_context::{RaContext, VerifyContextSet};
use crate::tunnel::utils::{cert_manager::CertManager, runtime::TokioRuntime};
use anyhow::{Context as _, Result};

use super::certs::{TNG_DUMMY_CERT, TNG_DUMMY_KEY};

#[allow(unused)]
pub struct RustlsDummyCert {}

impl RustlsDummyCert {
    #[allow(unused)]
    pub fn new_rustls_cert() -> Result<Arc<rustls::sign::SingleCertAndKey>> {
        let cert_chain =
            rustls_pemfile::certs(&mut TNG_DUMMY_CERT.as_bytes()).collect::<Result<Vec<_>, _>>()?;
        let key_der = rustls_pemfile::private_key(&mut TNG_DUMMY_KEY.as_bytes())?
            .context("No private key found")?;
        let crypto_provider = rustls::crypto::CryptoProvider::get_default()
            .context("rustls crypto provider not installed")?;

        let certified_key =
            rustls::sign::CertifiedKey::from_der(cert_chain, key_der, crypto_provider)?;

        Ok(Arc::new(rustls::sign::SingleCertAndKey::from(
            certified_key,
        )))
    }
}

/// The crypto provider for RATS-TLS: the installed default (aws-lc-rs), offering only the
/// X25519MLKEM768 key exchange, a post-quantum hybrid of ML-KEM-768 and X25519. Peers without it,
/// such as TNG 1.9.0 and earlier, can't connect.
///
/// The browser build has no aws-lc, so it offers X25519 only.
fn rats_tls_crypto_provider() -> Result<Arc<rustls::crypto::CryptoProvider>> {
    let default = rustls::crypto::CryptoProvider::get_default()
        .context("rustls crypto provider not installed")?;
    Ok(Arc::new(rustls::crypto::CryptoProvider {
        kx_groups: vec![
            #[cfg(unix)]
            rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
            #[cfg(wasm)]
            rustls::crypto::ring::kx_group::X25519,
        ],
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
