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
        f.write_str(&public_key_fingerprint(&self.0))
    }
}

/// A short stand-in for a public key in logs and errors. An X-Wing key is 1,216 bytes, which
/// would be 2,432 characters of hex.
pub(crate) fn public_key_fingerprint(public_key: &[u8]) -> String {
    use sha2::Digest as _;
    let digest = sha2::Sha256::digest(public_key);
    format!(
        "sha256:{} ({} bytes)",
        hex::encode(&digest[..8]),
        public_key.len()
    )
}

pub(crate) trait KeyConfigExtend {
    fn public_key_data(&self) -> Result<PublicKeyData, TngError>;
}

impl KeyConfigExtend for ohttp::KeyConfig {
    fn public_key_data(&self) -> Result<PublicKeyData, TngError> {
        Ok(PublicKeyData::new(self.encoded_public_key()?))
    }
}
