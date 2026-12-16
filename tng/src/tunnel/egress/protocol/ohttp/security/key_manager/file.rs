use std::{
    borrow::Cow,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime},
};

use anyhow::{anyhow, bail, Context as _};
use async_trait::async_trait;
use ohttp::hpke::Kem;
use serde::Deserialize;
use tokio::sync::RwLock;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    error::TngError,
    tunnel::{
        egress::protocol::ohttp::security::key_manager::{
            callback_manager::{CallbackManager, KeyChangeCallback, KeyChangeEvent},
            symmetric_suites, KeyInfo, KeyManager, KeySeed, KeyStatus,
        },
        ohttp::key_config::{KeyConfigExtend, PublicKeyData},
        utils::{file_watcher::FileWatcher, runtime::supervised_task::SupervisedTaskResult},
    },
    TokioRuntime,
};

/// How long a replaced key keeps decrypting: it must outlive the key config rebuild, which mints
/// a passport.
const REPLACED_KEY_GRACE: Duration = Duration::from_secs(60);

type Keys = Vec<(PublicKeyData, KeyInfo)>;

/// A key manager that loads HPKE keys from a key file and monitors the file for changes.
///
/// The file is JSON and holds one seed per key, each 32 random bytes in hex:
///
/// ```json
/// { "keys": [ { "kem": "x25519_sha256", "seed": "<64 hex characters>" } ] }
/// ```
///
/// Each key pair is derived from its seed with HPKE's DeriveKeyPair (RFC 9180), and its key ID
/// is its position in the file.
///
/// This implementation supports dynamic reloading of the OHTTP decryption keys when the
/// underlying file is updated on disk (e.g., by an external secret manager).
///
/// It uses the `notify` crate to watch for filesystem events and automatically triggers callbacks
/// when new keys are loaded. Only the new keys are advertised after a reload, and the old ones
/// still decrypt for [`REPLACED_KEY_GRACE`] — it's expected that clients will re-fetch public key
/// configurations after updates.
///
/// # Thread Safety
/// Internally uses `Arc<RwLock<...>>` for shared access, making it safe to use across async tasks.
///
/// # Graceful Shutdown
/// The background watcher task is automatically aborted when this struct is dropped.
pub struct FileBasedKeyManager {
    /// Shared inner state containing the current keys and callback registry.
    inner: Arc<FileBasedKeyManagerInner>,

    /// Background task responsible for monitoring file system changes.
    /// This task runs until the manager is dropped or manually aborted.
    #[allow(unused)]
    watch_task: tokio::task::JoinHandle<SupervisedTaskResult<()>>,
}

/// Inner mutable state of the `FileBasedKeyManager`, wrapped in `Arc` for sharing.
struct FileBasedKeyManagerInner {
    /// The keys loaded from the file.
    ///
    /// Protected by a write lock during updates; readers can concurrently access the current keys.
    /// When the file is modified, the new keys replace the old ones atomically.
    keys: RwLock<Keys>,

    /// The keys replaced by the last reload. They still decrypt until their `expire_at`, so
    /// clients handed them before the new key config is published are still served.
    replaced: RwLock<Keys>,

    /// Manages registration and invocation of callbacks on key lifecycle events (create/remove).
    ///
    /// Used to notify subscribers (like public key exporters or health monitors) when the keys
    /// change due to file reloads.
    callback_manager: CallbackManager,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyFile {
    keys: Vec<KeyFileEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyFileEntry {
    kem: KeyFileKem,
    seed: String,
}

impl Drop for KeyFileEntry {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

#[derive(Deserialize, Clone, Copy)]
enum KeyFileKem {
    #[serde(rename = "x25519_sha256")]
    X25519Sha256,
    #[serde(rename = "x_wing")]
    XWing,
}

impl From<KeyFileKem> for Kem {
    fn from(kem: KeyFileKem) -> Self {
        match kem {
            KeyFileKem::X25519Sha256 => Kem::X25519Sha256,
            KeyFileKem::XWing => Kem::XWing,
        }
    }
}

impl FileBasedKeyManager {
    /// Create a new FileBasedKeyManager and start watching the file.
    ///
    /// Loads the initial keys from the given key file and spawns a background task
    /// to monitor file changes using `notify`.
    ///
    /// The background watcher monitors both:
    /// - The target file directly, for in-place modifications.
    /// - The parent directory, to catch atomic rename operations (e.g. `mv` from outside editor).
    ///
    /// When a relevant change is detected (create, modify data/name), the keys are reloaded
    /// asynchronously. If reload succeeds, the old keys are replaced and callbacks are triggered.
    /// Failed reloads are logged and keep the current keys; they do not stop the watcher.
    ///
    /// The file watching logic is delegated to the [`FileWatcher`] module for better
    /// separation of concerns and testability.
    ///
    /// # Arguments
    ///
    /// * `runtime` - The Tokio runtime used to spawn the background watch task.
    /// * `path` - Path to the key file.
    ///
    /// # Returns
    ///
    /// A `Result<Self, TngError>`:
    /// - `Ok` contains the initialized key manager with active watch task.
    /// - `Err` if the initial key load failed or file watching could not be started.
    ///
    /// # Errors
    ///
    /// - `TngError::LoadPrivateKeyFailed` if the initial key file cannot be read or parsed.
    /// - `TngError::WatchFileFailed` if the file watcher cannot be initialized.
    ///
    pub async fn new(runtime: TokioRuntime, path: PathBuf) -> Result<Self, TngError> {
        let keys = Self::load_keys(&path).await?;

        let inner = Arc::new(FileBasedKeyManagerInner {
            keys: RwLock::new(keys),
            replaced: RwLock::new(Vec::new()),
            callback_manager: CallbackManager::new(),
        });

        let inner_clone = inner.clone();

        // Start the file watcher and receive events indicating when the file changes.
        let mut file_watcher = FileWatcher::new(path.clone())
            .map_err(|e| TngError::WatchFileFailed(path.clone(), e))?;

        let watch_task = runtime.spawn_supervised_task_current_span(async move {
            while let Some(result) = file_watcher.recv().await {
                match result {
                    Ok(()) => {
                        tracing::info!(?path, "Key file changed, attempting to reload OHTTP keys");

                        match Self::load_keys(&path).await {
                            Ok(new_keys) => {
                                let old_keys = {
                                    let mut write = inner_clone.keys.write().await;
                                    let old = std::mem::replace(&mut *write, new_keys.clone());
                                    *inner_clone.replaced.write().await = old
                                        .iter()
                                        .cloned()
                                        .map(|(public_key_data, mut key_info)| {
                                            key_info.expire_at =
                                                SystemTime::now() + REPLACED_KEY_GRACE;
                                            (public_key_data, key_info)
                                        })
                                        .collect();
                                    old
                                };

                                // Trigger creation events for the new keys
                                for (_, key_info) in &new_keys {
                                    inner_clone
                                        .callback_manager
                                        .trigger(&KeyChangeEvent::Created {
                                            key_info: Cow::Borrowed(key_info),
                                        })
                                        .await;
                                }

                                // Trigger removal events for the old keys
                                for (_, key_info) in &old_keys {
                                    inner_clone
                                        .callback_manager
                                        .trigger(&KeyChangeEvent::Removed {
                                            key_info: Cow::Borrowed(key_info),
                                        })
                                        .await;
                                }

                                tracing::info!(?path, "Successfully reloaded OHTTP keys from file");
                            }
                            Err(error) => {
                                tracing::error!(
                                    ?path,
                                    ?error,
                                    "Failed to reload OHTTP keys from file, keeping the current keys"
                                );
                            }
                        }
                    }
                    Err(error) => {
                        tracing::error!(?path, ?error, "Internal error in file watcher");
                    }
                }
            }
        });

        Ok(FileBasedKeyManager { inner, watch_task })
    }

    /// Loads the key file and derives its keys.
    async fn load_keys(path: &Path) -> Result<Keys, TngError> {
        let text = Zeroizing::new(
            tokio::fs::read_to_string(path)
                .await
                .map_err(|e| TngError::LoadPrivateKeyFailed(path.into(), e.into()))?,
        );
        Self::parse_keys(&text).map_err(|e| TngError::LoadPrivateKeyFailed(path.into(), e))
    }

    /// Parses a key file. Errors never include the file's content, since it holds the seeds.
    fn parse_keys(text: &str) -> anyhow::Result<Keys> {
        let file: KeyFile = serde_json::from_str(text).map_err(|e| {
            // serde's message can quote the offending value, so report only where it is.
            anyhow!(
                "invalid key file at line {} column {}",
                e.line(),
                e.column()
            )
        })?;
        if file.keys.is_empty() {
            bail!("the key file has no keys");
        }

        let created_at = SystemTime::now();
        let expire_at = created_at + Duration::from_secs(86400 * 365 * 30); // 30 years, far future
        let stale_at = expire_at; // 30 years, far future

        let mut seeds: Vec<KeySeed> = Vec::with_capacity(file.keys.len());
        file.keys
            .iter()
            .enumerate()
            .map(|(index, entry)| {
                let key_id =
                    u8::try_from(index).map_err(|_| anyhow!("the key file has over 256 keys"))?;
                let kem = Kem::from(entry.kem);

                let mut bytes = Zeroizing::new([0u8; KeySeed::LEN]);
                hex::decode_to_slice(entry.seed.trim(), bytes.as_mut()).map_err(|_| {
                    anyhow!(
                        "key {index}: the seed must be {} hex characters",
                        KeySeed::LEN * 2
                    )
                })?;
                let seed = KeySeed::from_bytes(bytes.as_slice())
                    .with_context(|| format!("key {index}"))?;
                // RFC 9180 §9.2.3: a DeriveKeyPair input must not be reused, in particular not
                // for a different KEM.
                if seeds.iter().any(|s| s.as_bytes() == seed.as_bytes()) {
                    bail!("key {index}: the seed is used more than once");
                }
                seeds.push(seed.clone());

                let key_config = seed
                    .derive_key_config(key_id, kem, symmetric_suites())
                    .with_context(|| format!("key {index}: failed to derive the key"))?;
                let key_info = KeyInfo {
                    key_config,
                    seed,
                    status: KeyStatus::Active,
                    created_at,
                    active_at: created_at,
                    stale_at,
                    expire_at,
                };
                Ok((key_info.key_config.public_key_data()?, key_info))
            })
            .collect()
    }
}

#[async_trait]
impl KeyManager for FileBasedKeyManager {
    async fn get_fist_key_by_key_id(&self, key_id: u8) -> Result<KeyInfo, TngError> {
        let keys = self.inner.keys.read().await;
        keys.iter()
            .find(|(_, k)| k.key_config.key_id() == key_id)
            .map(|(_, k)| k.clone())
            .ok_or(TngError::ServerKeyConfigNotFound(either::Either::Left(
                key_id,
            )))
    }

    async fn get_key_by_public_key_data(
        &self,
        public_key_data: &PublicKeyData,
    ) -> Result<KeyInfo, TngError> {
        let keys = self.inner.keys.read().await;
        let replaced = self.inner.replaced.read().await;
        let now = SystemTime::now();
        match keys
            .iter()
            .chain(replaced.iter())
            .find(|(p, k)| p == public_key_data && k.expire_at > now)
        {
            Some((_, k)) => Ok(k.clone()),
            None => Err(TngError::ServerKeyConfigNotFound(either::Either::Right(
                public_key_data.clone(),
            ))),
        }
    }

    async fn get_client_visible_keys(&self) -> Result<Vec<KeyInfo>, TngError> {
        let keys = self.inner.keys.read().await;
        Ok(keys
            .iter()
            .filter(|(_, key_info)| matches!(key_info.status, KeyStatus::Active))
            .map(|(_, key_info)| key_info.clone())
            .collect())
    }

    async fn get_all_keys(&self) -> Result<Vec<KeyInfo>, TngError> {
        let keys = self.inner.keys.read().await;
        Ok(keys.iter().map(|(_, key_info)| key_info.clone()).collect())
    }

    async fn register_callback(&self, callback: KeyChangeCallback) {
        self.inner
            .callback_manager
            .register_callback(callback)
            .await;
    }
}

impl Drop for FileBasedKeyManager {
    fn drop(&mut self) {
        self.watch_task.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::run_test_with_tokio_runtime;

    const SEED_1: &str = "e8b194913462475ce1e3f099a7f62cb01e6bc2df91f6fe48046c298982051a51";
    const SEED_2: &str = "603f4b22a743a25f2a32abc5d3714f37f461a89a4837a1581bbdeeed3d90215a";

    fn key_file(entries: &[(&str, &str)]) -> String {
        let keys = entries
            .iter()
            .map(|(kem, seed)| serde_json::json!({ "kem": kem, "seed": seed }))
            .collect::<Vec<_>>();
        serde_json::json!({ "keys": keys }).to_string()
    }

    #[test]
    fn derives_one_key_per_entry_with_its_position_as_key_id() -> anyhow::Result<()> {
        let keys = FileBasedKeyManager::parse_keys(&key_file(&[
            ("x25519_sha256", SEED_1),
            ("x_wing", SEED_2),
        ]))?;
        assert_eq!(keys.len(), 2);
        assert_eq!(keys[0].1.key_config.key_id(), 0);
        assert_eq!(keys[0].1.key_config.kem(), Kem::X25519Sha256);
        assert_eq!(keys[1].1.key_config.key_id(), 1);
        assert_eq!(keys[1].1.key_config.kem(), Kem::XWing);
        assert_ne!(keys[0].0, keys[1].0);

        // The same seed always gives the same key.
        let again = FileBasedKeyManager::parse_keys(&key_file(&[("x25519_sha256", SEED_1)]))?;
        assert_eq!(again[0].0, keys[0].0);
        Ok(())
    }

    #[test]
    fn rejects_invalid_key_files_without_revealing_seeds() {
        let short = &SEED_2[..62];
        let cases = [
            ("empty", key_file(&[])),
            (
                "repeated seed",
                key_file(&[("x25519_sha256", SEED_2), ("x25519_sha256", SEED_2)]),
            ),
            ("short seed", key_file(&[("x25519_sha256", short)])),
            (
                "all-zero seed",
                key_file(&[("x25519_sha256", "0".repeat(64).as_str())]),
            ),
            ("unknown KEM", key_file(&[("p256", SEED_2)])),
            (
                "not JSON",
                format!("{{\"keys\": [{{\"kem\": \"x25519_sha256\", \"seed\": {SEED_2}"),
            ),
        ];
        for (case, text) in cases {
            let error = match FileBasedKeyManager::parse_keys(&text) {
                Ok(_) => panic!("{case}: should be rejected"),
                Err(error) => format!("{error:#}"),
            };
            assert!(
                !error.contains(short),
                "{case}: error reveals the seed: {error}"
            );
        }
    }

    #[tokio::test]
    async fn replaced_keys_still_decrypt_after_reload() -> anyhow::Result<()> {
        run_test_with_tokio_runtime(|runtime| async move {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("keys.json");
            std::fs::write(&path, key_file(&[("x25519_sha256", SEED_1)]))?;
            let manager = FileBasedKeyManager::new(runtime, path.clone()).await?;
            let old = manager.get_client_visible_keys().await?[0]
                .key_config
                .public_key_data()?;

            std::fs::write(&path, key_file(&[("x25519_sha256", SEED_2)]))?;
            for _ in 0..50 {
                let visible = manager.get_client_visible_keys().await?;
                if visible[0].key_config.public_key_data()? != old {
                    manager.get_key_by_public_key_data(&old).await?;
                    return Ok(());
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            anyhow::bail!("keys were not reloaded")
        })
        .await
    }

    #[tokio::test]
    async fn an_invalid_reload_keeps_the_current_keys() -> anyhow::Result<()> {
        run_test_with_tokio_runtime(|runtime| async move {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("keys.json");
            std::fs::write(&path, key_file(&[("x25519_sha256", SEED_2)]))?;
            let manager = FileBasedKeyManager::new(runtime, path.clone()).await?;
            let before = manager.get_client_visible_keys().await?[0]
                .key_config
                .public_key_data()?;

            std::fs::write(&path, key_file(&[]))?;
            tokio::time::sleep(Duration::from_secs(1)).await;
            let after = manager.get_client_visible_keys().await?;
            assert_eq!(after.len(), 1);
            assert_eq!(after[0].key_config.public_key_data()?, before);
            Ok(())
        })
        .await
    }
}
