use crate::error::TngError;

#[derive(Eq, Hash, PartialEq, Clone)]
pub struct PublicKeyData(Vec<u8>);

impl PublicKeyData {
    pub fn new(data: Vec<u8>) -> Self {
        Self(data)
    }

    pub fn into_vec(self) -> Vec<u8> {
        self.0
    }
}

impl std::fmt::Debug for PublicKeyData {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}", hex::encode(&self.0))
    }
}

/// Rank of a KEM in client and server preference order; lower is preferred.
pub(crate) fn kem_preference(kem: ohttp::hpke::Kem) -> u8 {
    match kem {
        ohttp::hpke::Kem::XWing => 0,
        ohttp::hpke::Kem::X25519Sha256 => 1,
    }
}

pub(crate) fn kem_name(kem: ohttp::hpke::Kem) -> &'static str {
    match kem {
        ohttp::hpke::Kem::XWing => "xwing",
        ohttp::hpke::Kem::X25519Sha256 => "x25519",
    }
}

pub(crate) trait KeyConfigExtend {
    fn public_key_data(&self) -> Result<PublicKeyData, TngError>;
}

impl KeyConfigExtend for ohttp::KeyConfig {
    fn public_key_data(&self) -> Result<PublicKeyData, TngError> {
        Ok(PublicKeyData::new(self.pk_data()?))
    }
}
