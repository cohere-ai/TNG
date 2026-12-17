//! Rustls server certificate verifier that validates the peer using remote attestation
//! ([`TngCommonCertVerifier`]) when the client is configured to verify the server.

use std::sync::Arc;

use anyhow::Result;
use rustls::client::danger::ServerCertVerified;

use crate::tunnel::{
    cert_verifier::TngCommonCertVerifier, ra_context::VerifyContextSet,
    utils::rustls_config::RATS_TLS_SIGNATURE_ALGS,
};

#[derive(Debug)]
pub struct TngServerCertVerifier {
    pub(crate) common: TngCommonCertVerifier,
}

impl TngServerCertVerifier {
    pub fn new(verify_ctx: Arc<VerifyContextSet>) -> Result<Self> {
        Ok(Self {
            common: TngCommonCertVerifier::new(verify_ctx),
        })
    }
}

impl rustls::client::danger::ServerCertVerifier for TngServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        self.common
            .verify_cert(end_entity)
            .map(|_| ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &RATS_TLS_SIGNATURE_ALGS)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &RATS_TLS_SIGNATURE_ALGS)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        RATS_TLS_SIGNATURE_ALGS.supported_schemes()
    }
}
