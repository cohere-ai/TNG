use std::sync::Arc;

use anyhow::Result;
use rustls::{server::danger::ClientCertVerified, Error};

use crate::tunnel::{
    cert_verifier::TngCommonCertVerifier, ra_context::VerifyContextSet,
    utils::rustls_config::RATS_TLS_SIGNATURE_ALGS,
};

#[derive(Debug)]
pub struct TngClientCertVerifier {
    pub(crate) common: TngCommonCertVerifier,
}

impl TngClientCertVerifier {
    pub fn new(verify_ctx: Arc<VerifyContextSet>) -> Result<Self> {
        Ok(Self {
            common: TngCommonCertVerifier::new(verify_ctx),
        })
    }
}

impl rustls::server::danger::ClientCertVerifier for TngClientCertVerifier {
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::server::danger::ClientCertVerified, Error> {
        self.common
            .verify_cert(end_entity)
            .map(|()| ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &RATS_TLS_SIGNATURE_ALGS)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &RATS_TLS_SIGNATURE_ALGS)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        RATS_TLS_SIGNATURE_ALGS.supported_schemes()
    }
}
