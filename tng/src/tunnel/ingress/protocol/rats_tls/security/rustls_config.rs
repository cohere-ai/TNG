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

    /// A self-signed ML-DSA-65 certificate, the kind RATS-TLS uses.
    fn ml_dsa_cert() -> Arc<rustls::sign::SingleCertAndKey> {
        let (key, _) = crate::tunnel::utils::rustls_config::new_ml_dsa_cert("test").unwrap();
        Arc::new(rustls::sign::SingleCertAndKey::from(key))
    }

    /// A self-signed P-256 certificate, the kind TNG 1.10.0 and earlier present.
    fn p256_cert() -> Arc<rustls::sign::SingleCertAndKey> {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = rcgen::CertificateParams::default()
            .self_signed(&key)
            .unwrap();
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into());
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let key =
            rustls::sign::CertifiedKey::from_der(vec![cert.der().clone()], key_der, &provider);
        Arc::new(rustls::sign::SingleCertAndKey::from(key.unwrap()))
    }

    /// A TLS 1.3 client on `provider` that accepts any server.
    fn client_on(provider: rustls::crypto::CryptoProvider) -> rustls::ClientConfig {
        rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(DummyServerCertVerifier::new().unwrap()))
            .with_no_client_auth()
    }

    /// A TLS 1.3 server on `provider` that presents `cert`.
    fn server_on(
        provider: rustls::crypto::CryptoProvider,
        cert: Arc<rustls::sign::SingleCertAndKey>,
    ) -> rustls::ServerConfig {
        rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(cert)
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

    /// RATS-TLS connects only with X25519MLKEM768, ML-DSA-65 and a cipher other than
    /// AES-128-GCM. Each failing case changes one of them on one end.
    #[tokio::test]
    async fn rats_tls_accepts_only_post_quantum_peers() {
        use crate::tunnel::utils::rustls_config::rats_tls_crypto_provider;
        use rustls::crypto::aws_lc_rs::{cipher_suite, default_provider, kx_group};
        use rustls::crypto::CryptoProvider;

        let post_quantum = || (*rats_tls_crypto_provider()).clone();
        // The key exchanges of TNG 1.10.0 and earlier.
        let classical = || CryptoProvider {
            kx_groups: vec![kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1],
            ..post_quantum()
        };
        let aes_128_only = || CryptoProvider {
            cipher_suites: vec![cipher_suite::TLS13_AES_128_GCM_SHA256],
            ..default_provider()
        };

        assert_eq!(
            handshake_with(nora_client().await, nora_server().await).await,
            Some(rustls::NamedGroup::X25519MLKEM768)
        );
        assert!(nora_client().await.fips());
        assert!(nora_server().await.fips());
        let rejected = [
            (
                "classical client",
                client_on(classical()),
                nora_server().await,
            ),
            (
                "classical server",
                nora_client().await,
                server_on(classical(), ml_dsa_cert()),
            ),
            (
                "P-256 server",
                nora_client().await,
                server_on(post_quantum(), p256_cert()),
            ),
            (
                "AES-128-only client",
                client_on(aes_128_only()),
                nora_server().await,
            ),
            (
                "AES-128-only server",
                nora_client().await,
                server_on(aes_128_only(), ml_dsa_cert()),
            ),
        ];
        for (case, client, server) in rejected {
            assert_eq!(handshake_with(client, server).await, None, "{case}");
        }
    }

    /// The attested verifiers, which check the peer's handshake signature, take only ML-DSA-65:
    /// `TngServerCertVerifier` from servers, `TngClientCertVerifier` from clients.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn attested_verifiers_accept_only_ml_dsa_peers() -> anyhow::Result<()> {
        use crate::tunnel::attestation_metrics::AttestationMetrics;
        use crate::tunnel::ra_context::VerifyContextSet;

        crate::tests::run_test_with_tokio_runtime(|runtime| async move {
            let verify_ctx =
                VerifyContextSet::new(&[], AttestationMetrics::noop(), &runtime).await?;
            let verify = TlsConfigGenerator::Verify(Arc::new(verify_ctx));
            let verifying_client = || verify.get_one_time_rustls_client_config();
            let verifying_server = || verify.get_one_time_rustls_server_config();
            let client_with = |mut config: rustls::ClientConfig, cert| {
                config.client_auth_cert_resolver = cert;
                config
            };
            let post_quantum =
                || (*crate::tunnel::utils::rustls_config::rats_tls_crypto_provider()).clone();

            let cases = [
                (
                    "ML-DSA-65 server",
                    verifying_client().await?.config,
                    nora_server().await,
                    true,
                ),
                (
                    "P-256 server",
                    verifying_client().await?.config,
                    server_on(post_quantum(), p256_cert()),
                    false,
                ),
                (
                    "ML-DSA-65 client",
                    client_with(nora_client().await, ml_dsa_cert()),
                    verifying_server().await?.config,
                    true,
                ),
                (
                    // The server asks for ML-DSA-65 only, so this client has nothing to send.
                    "P-256 client",
                    client_with(nora_client().await, p256_cert()),
                    verifying_server().await?.config,
                    false,
                ),
            ];
            for (case, client, server, connects) in cases {
                let connected = handshake_with(client, server).await.is_some();
                assert_eq!(connected, connects, "{case}");
            }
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
