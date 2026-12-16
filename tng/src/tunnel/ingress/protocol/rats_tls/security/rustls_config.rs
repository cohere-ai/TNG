use std::sync::Arc;

use crate::tunnel::utils::cert_manager::AttestedKey;
use crate::tunnel::utils::rustls_config::{rats_tls_client_config_builder, TlsConfigGenerator};
use anyhow::Result;
use rustls::RootCertStore;

use super::cert_verifier::{dummy::DummyServerCertVerifier, ra::TngServerCertVerifier};

impl TlsConfigGenerator {
    pub async fn get_one_time_rustls_client_config(&self) -> Result<OnetimeTlsClientConfig> {
        let mut config = match self {
            TlsConfigGenerator::NoRa => {
                let mut tls_client_config = rats_tls_client_config_builder()?
                    .with_root_certificates(RootCertStore::empty())
                    .with_no_client_auth();

                tls_client_config
                    .dangerous()
                    .set_certificate_verifier(Arc::new(DummyServerCertVerifier::new()?));

                OnetimeTlsClientConfig {
                    config: tls_client_config,
                    verifier: None,
                    attested_key: None,
                }
            }
            TlsConfigGenerator::Verify(verify_ctx) => {
                let mut tls_client_config = rats_tls_client_config_builder()?
                    .with_root_certificates(RootCertStore::empty())
                    .with_no_client_auth();

                let verifier: Arc<TngServerCertVerifier> =
                    Arc::new(TngServerCertVerifier::new(verify_ctx.clone())?);
                tls_client_config
                    .dangerous()
                    .set_certificate_verifier(verifier.clone());

                OnetimeTlsClientConfig {
                    config: tls_client_config,
                    verifier: Some(verifier),
                    attested_key: None,
                }
            }
            #[cfg(unix)]
            TlsConfigGenerator::Attest(cert_manager) => {
                let key = cert_manager.get_latest_cert().await?;
                let mut tls_client_config = rats_tls_client_config_builder()?
                    .with_root_certificates(RootCertStore::empty())
                    .with_client_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(
                        key.cert.clone(),
                    )));
                tls_client_config
                    .dangerous()
                    .set_certificate_verifier(Arc::new(DummyServerCertVerifier::new()?));

                OnetimeTlsClientConfig {
                    config: tls_client_config,
                    verifier: None,
                    attested_key: Some(key),
                }
            }
            #[cfg(unix)]
            TlsConfigGenerator::AttestAndVerify(cert_manager, verify_ctx) => {
                let key = cert_manager.get_latest_cert().await?;
                let mut tls_client_config = rats_tls_client_config_builder()?
                    .with_root_certificates(RootCertStore::empty())
                    .with_client_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(
                        key.cert.clone(),
                    )));

                let verifier: Arc<TngServerCertVerifier> =
                    Arc::new(TngServerCertVerifier::new(verify_ctx.clone())?);
                tls_client_config
                    .dangerous()
                    .set_certificate_verifier(verifier.clone());

                OnetimeTlsClientConfig {
                    config: tls_client_config,
                    verifier: Some(verifier),
                    attested_key: Some(key),
                }
            }
        };

        config.config.alpn_protocols = vec![b"h2".to_vec()];
        config.config.resumption = rustls::client::Resumption::disabled();

        Ok(config)
    }
}

pub struct OnetimeTlsClientConfig {
    pub config: rustls::ClientConfig,
    pub verifier: Option<Arc<TngServerCertVerifier>>,
    pub attested_key: Option<Arc<AttestedKey>>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::ServerName;
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    use crate::tunnel::attestation_exchange::exporter::{export_from_client, export_from_server};

    async fn nora_client() -> rustls::ClientConfig {
        TlsConfigGenerator::NoRa
            .get_one_time_rustls_client_config()
            .await
            .unwrap()
            .config
    }

    async fn nora_server() -> rustls::ServerConfig {
        TlsConfigGenerator::NoRa
            .get_one_time_rustls_server_config()
            .await
            .unwrap()
            .config
    }

    /// A self-signed P-256 certificate, the kind TNG 1.10.0 and earlier present.
    fn p256_cert(provider: &rustls::crypto::CryptoProvider) -> Arc<rustls::sign::SingleCertAndKey> {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = rcgen::CertificateParams::default()
            .self_signed(&key)
            .unwrap();
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into());
        let key = rustls::sign::CertifiedKey::from_der(vec![cert.der().clone()], key_der, provider);
        Arc::new(rustls::sign::SingleCertAndKey::from(key.unwrap()))
    }

    async fn handshake() -> (
        tokio_rustls::client::TlsStream<tokio::io::DuplexStream>,
        tokio_rustls::server::TlsStream<tokio::io::DuplexStream>,
    ) {
        let (client_io, server_io) = tokio::io::duplex(8192);
        let server_config = nora_server().await;
        let client_config = nora_client().await;

        let server = TlsAcceptor::from(Arc::new(server_config)).accept(server_io);
        let client = TlsConnector::from(Arc::new(client_config))
            .connect(ServerName::try_from("localhost").unwrap(), client_io);
        let (client, server) = tokio::join!(client, server);
        (client.unwrap(), server.unwrap())
    }

    #[tokio::test]
    async fn exporters_match_on_both_ends() {
        let (client, server) = handshake().await;
        let ctx = Some(&b""[..]);
        let c = export_from_client(&client, ctx).unwrap();
        let s = export_from_server(&server, ctx).unwrap();
        assert_eq!(c, s);
    }

    #[tokio::test]
    async fn sequential_connections_derive_different_exporters() {
        let (c1, _) = handshake().await;
        let (c2, _) = handshake().await;
        let ctx = Some(&b""[..]);
        assert_ne!(
            export_from_client(&c1, ctx).unwrap(),
            export_from_client(&c2, ctx).unwrap()
        );
    }

    /// Runs a handshake. On success, returns the key exchange group both ends used.
    async fn handshake_with(
        client_config: rustls::ClientConfig,
        server_config: rustls::ServerConfig,
    ) -> Option<rustls::NamedGroup> {
        let (client_io, server_io) = tokio::io::duplex(16384);
        let server = TlsAcceptor::from(Arc::new(server_config)).accept(server_io);
        let client = TlsConnector::from(Arc::new(client_config))
            .connect(ServerName::try_from("localhost").unwrap(), client_io);
        let (client, server) = tokio::join!(client, server);
        let (client, server) = (client.ok()?, server.ok()?);
        assert_eq!(
            client.get_ref().1.handshake_kind(),
            Some(rustls::HandshakeKind::Full)
        );
        let group = client.get_ref().1.negotiated_key_exchange_group()?.name();
        assert_eq!(
            server.get_ref().1.negotiated_key_exchange_group()?.name(),
            group
        );
        Some(group)
    }

    #[tokio::test]
    async fn rats_tls_uses_only_post_quantum_algorithms() {
        let new_client = nora_client;
        let new_server = nora_server;
        let aes_128 = |suites: &[rustls::SupportedCipherSuite]| {
            suites
                .iter()
                .any(|s| s.suite() == rustls::CipherSuite::TLS13_AES_128_GCM_SHA256)
        };
        assert!(!aes_128(
            &new_client().await.crypto_provider().cipher_suites
        ));
        assert!(!aes_128(
            &new_server().await.crypto_provider().cipher_suites
        ));
        assert!(new_client().await.fips());
        assert!(new_server().await.fips());
        // The configs TNG 1.10.0 and earlier build: the ring provider, whose key exchanges are
        // X25519, P-256 and P-384, and a P-256 certificate.
        let old_provider = || Arc::new(rustls::crypto::ring::default_provider());
        let old_client = || {
            let mut config = rustls::ClientConfig::builder_with_provider(old_provider())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(RootCertStore::empty())
                .with_no_client_auth();
            config
                .dangerous()
                .set_certificate_verifier(Arc::new(DummyServerCertVerifier::new().unwrap()));
            config
        };
        let old_server = || {
            rustls::ServerConfig::builder_with_provider(old_provider())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_cert_resolver(p256_cert(&old_provider()))
        };

        assert_eq!(
            handshake_with(new_client().await, new_server().await).await,
            Some(rustls::NamedGroup::X25519MLKEM768)
        );
        // No classical fallback: older peers have no group in common with us.
        assert_eq!(handshake_with(new_client().await, old_server()).await, None);
        assert_eq!(handshake_with(old_client(), new_server().await).await, None);
        // Nor a classical certificate, even with the post-quantum key exchange.
        let mut p256_server = new_server().await;
        p256_server.cert_resolver = p256_cert(p256_server.crypto_provider());
        assert_eq!(handshake_with(new_client().await, p256_server).await, None);
        // Nor a peer that offers only AES-128-GCM.
        let aes_128_only = Arc::new(rustls::crypto::CryptoProvider {
            cipher_suites: vec![rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256],
            ..(**new_client().await.crypto_provider()).clone()
        });
        let aes_128_client = rustls::ClientConfig::builder_with_provider(aes_128_only)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(DummyServerCertVerifier::new().unwrap()))
            .with_no_client_auth();
        assert_eq!(
            handshake_with(aes_128_client, new_server().await).await,
            None
        );
    }

    /// The attested verifiers, which check the peer's handshake signature, take only ML-DSA-65.
    /// `TngServerCertVerifier` checks a server's, and `TngClientCertVerifier` a client's.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn attested_verifiers_accept_only_ml_dsa_peers() -> anyhow::Result<()> {
        use crate::tunnel::attestation_metrics::AttestationMetrics;
        use crate::tunnel::ra_context::VerifyContextSet;
        use crate::tunnel::utils::rustls_config::new_ml_dsa_cert;

        crate::tests::run_test_with_tokio_runtime(|runtime| async move {
            let verify_ctx =
                VerifyContextSet::new(&[], AttestationMetrics::noop(), &runtime).await?;
            let verify = TlsConfigGenerator::Verify(Arc::new(verify_ctx));

            let verifying_client = || async {
                verify
                    .get_one_time_rustls_client_config()
                    .await
                    .unwrap()
                    .config
            };
            assert!(
                handshake_with(verifying_client().await, nora_server().await)
                    .await
                    .is_some()
            );
            let mut p256_server = nora_server().await;
            p256_server.cert_resolver = p256_cert(p256_server.crypto_provider());
            assert_eq!(
                handshake_with(verifying_client().await, p256_server).await,
                None
            );

            let verifying_server = || async {
                verify
                    .get_one_time_rustls_server_config()
                    .await
                    .unwrap()
                    .config
            };
            let mut ml_dsa_client = nora_client().await;
            ml_dsa_client.client_auth_cert_resolver = Arc::new(
                rustls::sign::SingleCertAndKey::from(new_ml_dsa_cert("peer")?.0),
            );
            assert!(handshake_with(ml_dsa_client, verifying_server().await)
                .await
                .is_some());
            // The server asks for ML-DSA-65 only, so a P-256 client has no certificate to send.
            let mut p256_client = nora_client().await;
            p256_client.client_auth_cert_resolver = p256_cert(p256_client.crypto_provider());
            assert_eq!(
                handshake_with(p256_client, verifying_server().await).await,
                None
            );
            Ok(())
        })
        .await
    }

    #[tokio::test]
    async fn nora_configs_disable_resumption_and_have_no_attested_key() {
        let server = TlsConfigGenerator::NoRa
            .get_one_time_rustls_server_config()
            .await
            .unwrap();
        assert_eq!(server.config.send_tls13_tickets, 0);
        assert!(server.attested_key.is_none());

        let client = TlsConfigGenerator::NoRa
            .get_one_time_rustls_client_config()
            .await
            .unwrap();
        assert!(client.attested_key.is_none());
    }
}
