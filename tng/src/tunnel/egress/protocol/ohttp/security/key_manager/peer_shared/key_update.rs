pub mod pb {
    include!(concat!(env!("OUT_DIR"), "/tng.ohttp.key_update.rs"));
}

use anyhow::{anyhow, bail, Context};
use prost_types::Timestamp;
use std::time::SystemTime;
use zeroize::Zeroizing;

use crate::tunnel::egress::protocol::ohttp::security::key_manager::{self};

// === rust type to protobuf type ===

impl TryFrom<key_manager::KeyInfo> for pb::KeyInfo {
    type Error = anyhow::Error;

    fn try_from(value: key_manager::KeyInfo) -> Result<Self, Self::Error> {
        Ok(Self {
            key_config: Some(pb::KeyConfig {
                key_id: value.key_config.key_id().into(),
                kem: u16::from(value.key_config.kem()).into(),
                symmetric: value
                    .key_config
                    .symmetric()
                    .iter()
                    .map(Into::into)
                    .collect(),
                seed: value.seed.as_bytes().to_vec(),
            }),
            status: value.status as i32,
            created_at: Some(Self::system_time_to_timestamp(value.created_at)),
            stale_at: Some(Self::system_time_to_timestamp(value.stale_at)),
            expire_at: Some(Self::system_time_to_timestamp(value.expire_at)),
        })
    }
}

impl From<&ohttp::SymmetricSuite> for pb::SymmetricSuite {
    fn from(value: &ohttp::SymmetricSuite) -> Self {
        Self {
            kdf: value.kdf() as i32,
            aead: value.aead() as i32,
        }
    }
}

// === protobuf type to rust type ===

impl pb::KeyInfo {
    fn system_time_to_timestamp(t: SystemTime) -> Timestamp {
        t.into()
    }
}

impl TryFrom<pb::KeyInfo> for key_manager::KeyInfo {
    type Error = anyhow::Error;

    fn try_from(value: pb::KeyInfo) -> Result<Self, Self::Error> {
        let (key_config, seed) = key_config_from_pb(
            value
                .key_config
                .ok_or_else(|| anyhow!("missing key_config field"))?,
        )
        .context("failed to convert KeyConfig")?;

        let status = value.status.try_into().context("invalid KeyStatus")?;

        let created_at =
            timestamp_to_system_time(value.created_at).context("invalid created_at timestamp")?;
        let stale_at =
            timestamp_to_system_time(value.stale_at).context("invalid stale_at timestamp")?;
        let expire_at =
            timestamp_to_system_time(value.expire_at).context("invalid expire_at timestamp")?;

        Ok(Self {
            key_config,
            seed,
            status,
            created_at,
            active_at: created_at,
            stale_at,
            expire_at,
        })
    }
}
/// Rebuild a peer's key from its seed.
fn key_config_from_pb(
    mut value: pb::KeyConfig,
) -> anyhow::Result<(ohttp::KeyConfig, key_manager::KeySeed)> {
    // Take the seed first, so that the message's copy is zeroized on every path.
    let seed = key_manager::KeySeed::from_bytes(&Zeroizing::new(std::mem::take(&mut value.seed)))?;

    let key_id = u8::try_from(value.key_id)
        .with_context(|| format!("key_id {} out of range for u8", value.key_id))?;

    let kem_value = u16::try_from(value.kem)
        .with_context(|| format!("kem value {} out of range for u16", value.kem))?;
    let kem = ohttp::hpke::Kem::try_from(kem_value)
        .with_context(|| anyhow!("unsupported KEM algorithm ID: {}", kem_value))?;
    // A peer only shares keys for the KEMs every node creates keys for.
    if !key_manager::KEMS.contains(&kem) {
        bail!("the peer's key uses {kem:?}, which isn't accepted");
    }

    let mut symmetric: Vec<ohttp::SymmetricSuite> = value
        .symmetric
        .into_iter()
        .map(|s| s.try_into())
        .collect::<Result<Vec<_>, _>>()
        .context("failed to parse symmetric suites")?;
    // AES-128-GCM isn't offered. Peers that predate X-Wing still list it, so drop it rather than
    // reject their keys.
    symmetric.retain(|suite| suite.aead() != ohttp::hpke::Aead::Aes128Gcm);
    if symmetric.is_empty() {
        bail!("the peer's key offers no accepted symmetric suite");
    }

    let key_config = seed
        .derive_key_config(key_id, kem, symmetric)
        .context("failed to derive KeyConfig from seed")?;

    Ok((key_config, seed))
}

impl TryFrom<pb::SymmetricSuite> for ohttp::SymmetricSuite {
    type Error = anyhow::Error;

    fn try_from(value: pb::SymmetricSuite) -> Result<Self, Self::Error> {
        let kdf_value = u16::try_from(value.kdf)
            .with_context(|| format!("KDF value {} out of range for u16", value.kdf))?;
        let aead_value = u16::try_from(value.aead)
            .with_context(|| format!("AEAD value {} out of range for u16", value.aead))?;

        let kdf = ohttp::hpke::Kdf::try_from(kdf_value)
            .with_context(|| anyhow!("unsupported KDF algorithm ID: {}", kdf_value))?;
        let aead = ohttp::hpke::Aead::try_from(aead_value)
            .with_context(|| anyhow!("unsupported AEAD algorithm ID: {}", aead_value))?;

        Ok(Self::new(kdf, aead))
    }
}
impl TryFrom<i32> for key_manager::KeyStatus {
    type Error = anyhow::Error;

    fn try_from(v: i32) -> Result<Self, Self::Error> {
        match v {
            0 => Ok(key_manager::KeyStatus::Active),
            1 => Ok(key_manager::KeyStatus::Stale),
            2 => Ok(key_manager::KeyStatus::Propagating),
            _ => Err(anyhow!("unknown KeyStatus value: {}", v)),
        }
    }
}

fn timestamp_to_system_time(ts: Option<Timestamp>) -> Result<SystemTime, anyhow::Error> {
    let ts = ts.ok_or_else(|| anyhow!("missing timestamp"))?;

    if ts.nanos < 0 || ts.nanos >= 1_000_000_000 {
        return Err(anyhow!("timestamp has invalid nanos: {}", ts.nanos));
    }

    let secs = u64::try_from(ts.seconds)
        .with_context(|| anyhow!("timestamp seconds out of range: {}", ts.seconds))?;

    std::time::UNIX_EPOCH
        .checked_add(std::time::Duration::new(secs, ts.nanos as u32))
        .ok_or_else(|| anyhow!("invalid duration derived from timestamp"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer_key(aeads: &[ohttp::hpke::Aead]) -> pb::KeyConfig {
        pb::KeyConfig {
            key_id: 1,
            kem: u16::from(ohttp::hpke::Kem::X25519Sha256).into(),
            symmetric: aeads
                .iter()
                .map(|&aead| {
                    pb::SymmetricSuite::from(&ohttp::SymmetricSuite::new(
                        ohttp::hpke::Kdf::HkdfSha256,
                        aead,
                    ))
                })
                .collect(),
            seed: vec![7; key_manager::KeySeed::LEN],
        }
    }

    #[test]
    fn peer_keys_drop_aes_128_gcm() {
        use ohttp::hpke::Aead;
        let (config, _) = key_config_from_pb(peer_key(&[
            Aead::ChaCha20Poly1305,
            Aead::Aes256Gcm,
            Aead::Aes128Gcm,
        ]))
        .unwrap();
        let aeads: Vec<_> = config.symmetric().iter().map(|s| s.aead()).collect();
        assert_eq!(aeads, [Aead::ChaCha20Poly1305, Aead::Aes256Gcm]);

        assert!(key_config_from_pb(peer_key(&[Aead::Aes128Gcm])).is_err());
    }

    #[test]
    fn peer_keys_must_use_an_accepted_kem() {
        let mut key = peer_key(&[ohttp::hpke::Aead::ChaCha20Poly1305]);
        key.kem = u16::from(ohttp::hpke::Kem::P256Sha256).into();
        let error = key_config_from_pb(key).unwrap_err();
        assert!(format!("{error:#}").contains("isn't accepted"), "{error:#}");
    }
}
