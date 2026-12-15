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
    use crate::tunnel::utils::rustls_config::RustlsDummyCert;

    async fn handshake() -> (
        tokio_rustls::client::TlsStream<tokio::io::DuplexStream>,
        tokio_rustls::server::TlsStream<tokio::io::DuplexStream>,
    ) {
        let (client_io, server_io) = tokio::io::duplex(8192);

        let mut server_config =
            rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
                .with_no_client_auth()
                .with_cert_resolver(RustlsDummyCert::new_rustls_cert().unwrap());
        server_config.send_tls13_tickets = 0;

        let mut client_config =
            rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
                .with_root_certificates(RootCertStore::empty())
                .with_no_client_auth();
        client_config
            .dangerous()
            .set_certificate_verifier(Arc::new(DummyServerCertVerifier::new().unwrap()));
        client_config.resumption = rustls::client::Resumption::disabled();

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

    /// Completes a handshake and returns the key exchange group it used.
    async fn negotiated_group(
        client_config: rustls::ClientConfig,
        server_config: rustls::ServerConfig,
    ) -> rustls::NamedGroup {
        let (client_io, server_io) = tokio::io::duplex(16384);
        let server = TlsAcceptor::from(Arc::new(server_config)).accept(server_io);
        let client = TlsConnector::from(Arc::new(client_config))
            .connect(ServerName::try_from("localhost").unwrap(), client_io);
        let (client, server) = tokio::join!(client, server);
        let (client, server) = (client.unwrap(), server.unwrap());
        let group = client.get_ref().1.negotiated_key_exchange_group().unwrap();
        assert_eq!(
            server
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .unwrap()
                .name(),
            group.name()
        );
        group.name()
    }

    #[tokio::test]
    async fn rats_tls_negotiates_post_quantum_key_exchange_and_falls_back_to_x25519() {
        let new_client = || async {
            TlsConfigGenerator::NoRa
                .get_one_time_rustls_client_config()
                .await
                .unwrap()
                .config
        };
        let new_server = || async {
            TlsConfigGenerator::NoRa
                .get_one_time_rustls_server_config()
                .await
                .unwrap()
                .config
        };
        // TNG 1.9.0 and earlier: the default ring provider, which has no ML-KEM.
        let old_client = || {
            let mut config =
                rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
                    .with_root_certificates(RootCertStore::empty())
                    .with_no_client_auth();
            config
                .dangerous()
                .set_certificate_verifier(Arc::new(DummyServerCertVerifier::new().unwrap()));
            config.alpn_protocols = vec![b"h2".to_vec()];
            config
        };
        let old_server = || {
            let mut config =
                rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
                    .with_no_client_auth()
                    .with_cert_resolver(RustlsDummyCert::new_rustls_cert().unwrap());
            config.alpn_protocols = vec![b"h2".to_vec()];
            config
        };

        assert_eq!(
            negotiated_group(new_client().await, new_server().await).await,
            rustls::NamedGroup::X25519MLKEM768
        );
        assert_eq!(
            negotiated_group(new_client().await, old_server()).await,
            rustls::NamedGroup::X25519
        );
        assert_eq!(
            negotiated_group(old_client(), new_server().await).await,
            rustls::NamedGroup::X25519
        );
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
