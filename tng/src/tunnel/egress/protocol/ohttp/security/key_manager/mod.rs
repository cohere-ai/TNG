//! Key management for OHTTP servers
//!
//! This module provides abstractions for managing OHTTP key configurations.
//! It defines traits and implementations for different key management strategies:

use crate::tunnel::egress::protocol::ohttp::security::key_manager::callback_manager::KeyChangeCallback;
use crate::tunnel::ohttp::key_config::PublicKeyData;
use crate::{error::TngError, tunnel::ohttp::key_config::KeyConfigExtend};
use std::sync::Arc;
use std::time::SystemTime;

use anyhow::{anyhow, bail, Result};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use ohttp::hpke::{Kdf, Kem};
use zeroize::Zeroizing;

pub mod callback_manager;
pub mod file;
pub mod peer_shared;
pub mod self_generated;

/// The KEMs that each key rotation creates a key for. X25519 stays for clients that don't
/// support X-Wing, including TNG ingresses up to 1.10.0.
pub const KEMS: [Kem; 2] = [Kem::X25519Sha256, Kem::XWing];

/// The suites each key offers: [`AEADS`](crate::tunnel::ohttp::AEADS), then AES-128-GCM.
///
/// AES-128-GCM is offered temporarily, for compatibility, and will be removed. TNG ingresses never
/// use it: they take the first suite, ChaCha20-Poly1305.
pub(crate) fn symmetric_suites() -> Vec<ohttp::SymmetricSuite> {
    crate::tunnel::ohttp::AEADS
        .into_iter()
        .chain([ohttp::hpke::Aead::Aes128Gcm])
        .map(|aead| ohttp::SymmetricSuite::new(Kdf::HkdfSha256, aead))
        .collect()
}

/// The random seed that a key pair is derived from, with HPKE's DeriveKeyPair (RFC 9180).
///
/// The seed is as secret as the private key: it is zeroized on drop, never printed, and only
/// sent to peers over the attested channel. 32 bytes is Nsk for both X25519 and X-Wing.
#[derive(Clone)]
pub struct KeySeed(Arc<Zeroizing<[u8; KeySeed::LEN]>>);

impl KeySeed {
    pub const LEN: usize = 32;

    // Both constructors write the seed straight into its final heap allocation. Building it on
    // the stack and moving it in would leave a copy behind that `Zeroizing` never wipes.

    fn generate() -> Result<Self, TngError> {
        let mut seed = Arc::new(Zeroizing::new([0u8; Self::LEN]));
        // The Arc is new, so `make_mut` writes in place rather than cloning.
        getrandom::fill(Arc::make_mut(&mut seed).as_mut())
            .map_err(|e| TngError::GenerateKeyFailed(anyhow!("{e}")))?;
        Ok(Self(seed))
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != Self::LEN {
            bail!("key seed must be {} bytes, got {}", Self::LEN, bytes.len());
        }
        if bytes.iter().all(|&b| b == 0) {
            bail!("key seed is all zeros");
        }
        let mut seed = Arc::new(Zeroizing::new([0u8; Self::LEN]));
        Arc::make_mut(&mut seed).copy_from_slice(bytes);
        Ok(Self(seed))
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_slice()
    }

    /// Derive this seed's key pair as an OHTTP key config.
    pub fn derive_key_config(
        &self,
        key_id: u8,
        kem: Kem,
        symmetric: Vec<ohttp::SymmetricSuite>,
    ) -> Result<ohttp::KeyConfig, TngError> {
        Ok(ohttp::KeyConfig::derive(
            key_id,
            kem,
            symmetric,
            self.as_bytes(),
        )?)
    }
}

impl std::fmt::Debug for KeySeed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KeySeed(..)")
    }
}

/// Generate a new key pair for `kem` from a fresh random seed.
pub fn generate_key(key_id: u8, kem: Kem) -> Result<(KeySeed, ohttp::KeyConfig), TngError> {
    let seed = KeySeed::generate()?;
    let key_config = seed.derive_key_config(key_id, kem, symmetric_suites())?;
    Ok((seed, key_config))
}

/// Key status indicating whether a key is active or stale
#[derive(Debug, Clone, Copy)]
pub enum KeyStatus {
    /// Active key that should be provided to new clients
    Active,
    /// Stale key that is kept for existing connections but not given to new clients
    Stale,
    /// Key exists and can decrypt, but its activation delay has not elapsed.
    /// Not yet advertised to clients; gives Serf gossip time to propagate
    /// the key to peers before clients start encrypting with it.
    Propagating,
}

/// Information about a key including the key config and its status
#[derive(Clone)]
pub struct KeyInfo {
    /// The OHTTP key configuration (not the full server)
    pub key_config: ohttp::KeyConfig,
    /// The seed `key_config` was derived from; peers receive this instead of the private key
    pub seed: KeySeed,
    /// Status of the key (active or stale)
    pub status: KeyStatus,
    /// Time when the key was created
    pub created_at: SystemTime,
    /// Time at which this key becomes active for client advertisement.
    /// Before this time, the key exists (and can decrypt) but is not returned
    /// by `get_client_visible_keys`. This gives Serf gossip time to propagate
    /// the key to peers before clients start encrypting with it.
    pub active_at: SystemTime,
    /// Time when the key will stale
    pub stale_at: SystemTime,
    /// Time when the key will expire
    pub expire_at: SystemTime,
}

impl std::fmt::Debug for KeyInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut st = f.debug_struct("KeyInfo");
        match self.key_config.public_key_data() {
            Ok(public_key_data) => {
                st.field("public_key", &public_key_data);
            }
            Err(error) => {
                st.field("public_key", &error);
            }
        }
        st.field("kem", &self.key_config.kem())
            .field("status", &self.status)
            .field("created_at", &DateTime::<Utc>::from(self.created_at))
            .field("active_at", &DateTime::<Utc>::from(self.active_at))
            .field("stale_at", &DateTime::<Utc>::from(self.stale_at))
            .field("expire_at", &DateTime::<Utc>::from(self.expire_at))
            .finish()
    }
}

/// Trait for managing OHTTP key configurations
///
/// This trait abstracts different ways of obtaining OHTTP key configurations,
/// allowing for flexibility in how keys are generated or acquired.
#[async_trait]
pub trait KeyManager: Send + Sync {
    /// Get an key info with their status by key ID
    ///
    /// Returns an key configuration for the given ID.
    async fn get_fist_key_by_key_id(&self, key_id: u8) -> Result<KeyInfo, TngError>;

    /// Get an key info with their status by key ID
    ///
    /// Returns an key configuration for the given ID.
    async fn get_key_by_public_key_data(
        &self,
        public_key_data: &PublicKeyData,
    ) -> Result<KeyInfo, TngError>;

    /// Get a list of keys that are visible and intended to be shared with clients
    ///
    /// Returns only keys that are active, valid, and safe to expose.
    async fn get_client_visible_keys(&self) -> Result<Vec<KeyInfo>, TngError>;

    /// Get a list of all keys regardless of their status
    ///
    /// Returns all keys, including those that are stale.
    async fn get_all_keys(&self) -> Result<Vec<KeyInfo>, TngError>;

    /// Register a callback that will be called whenever a key is created or modified.
    ///
    /// The callback receives a reference to the updated `KeyInfo`.
    async fn register_callback(&self, callback: KeyChangeCallback);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_offer_aes_128_gcm_last() {
        use ohttp::hpke::Aead;
        let aeads: Vec<_> = symmetric_suites().iter().map(|s| s.aead()).collect();
        assert_eq!(
            aeads,
            [Aead::ChaCha20Poly1305, Aead::Aes256Gcm, Aead::Aes128Gcm]
        );
    }

    /// A request sealed with AES-128-GCM is decrypted by an egress key.
    #[test]
    fn egress_keys_open_aes_128_gcm_requests() {
        use ohttp::hpke::{Aead, Kdf};
        let (seed, server_config) = generate_key(1, Kem::XWing).unwrap();
        // The same key as the sender sees it, offering only AES-128-GCM.
        let aes_128 = vec![ohttp::SymmetricSuite::new(Kdf::HkdfSha256, Aead::Aes128Gcm)];
        let mut client_config = seed.derive_key_config(1, Kem::XWing, aes_128).unwrap();

        let client = ohttp::ClientRequest::from_config(&mut client_config).unwrap();
        let (request, _) = client.encapsulate(b"hello").unwrap();
        let server = ohttp::Server::new(server_config).unwrap();
        let (plain_text, _) = server.decapsulate(&request).unwrap();
        assert_eq!(plain_text, b"hello");
    }
}
