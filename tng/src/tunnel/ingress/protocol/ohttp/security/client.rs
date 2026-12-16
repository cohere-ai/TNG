use anyhow::{anyhow, Context, Result};
use base64::{prelude::BASE64_STANDARD, Engine};
use bytes::{BufMut, BytesMut};
use futures::{AsyncWriteExt as _, StreamExt, TryStreamExt as _};
use http::StatusCode;
use ohttp::KeyConfig;
use prost::Message;
#[cfg(unix)]
use tokio::io::AsyncReadExt;
use tokio_util::{
    compat::{
        FuturesAsyncReadCompatExt as _, FuturesAsyncWriteCompatExt as _,
        TokioAsyncReadCompatExt as _,
    },
    io::StreamReader,
};
use url::Url;

use std::{pin::Pin, sync::Arc, time::Duration};

#[cfg(unix)]
use std::time::SystemTime;
#[cfg(wasm)]
use web_time::SystemTime;

#[cfg(unix)]
use crate::tunnel::service_metrics::{AttestationOperation, AttestationProtocol};
use crate::{
    error::CheckErrorResponse as _,
    tunnel::{
        attest::{check_response, make_request},
        attestation_metrics::AttemptTracker,
        ohttp::protocol::{
            metadata::{Metadata, ServerKeyConfigHint, METADATA_MAX_LEN},
            userdata::ServerUserData,
            KeyConfigRequest, KeyConfigResponse, OHTTP_STREAM_BUFFER_SIZE,
        },
        utils::maybe_cached::{Expire, MaybeCached, RefreshStrategy},
    },
};
use crate::{
    error::TngError,
    tunnel::{
        ohttp::{
            deferred_reader::DeferredReader,
            http_compat::{
                decode::{BhttpDecoder, HttpMessage},
                encode::BhttpEncoder,
            },
            key_config::KeyConfigExtend,
            protocol::header::{
                OhttpApi, OHTTP_CHUNKED_REQUEST_CONTENT_TYPE, OHTTP_CHUNKED_RESPONSE_CONTENT_TYPE,
            },
        },
        ra_context::RaContext,
    },
    AttestationResult, TokioRuntime,
};

const DEFAULT_KEY_CONFIG_REFRESH_SECOND: u64 = 5 * 60; // 5 minutes
const DEFAULT_KEY_REFRESH_BEFORE_EXPIRY_SECONDS: u64 = 0;
const KEY_CONFIG_IDLE_TIMEOUT: Duration = Duration::from_secs(60 * 60);

/// The KEMs this ingress encrypts to, most preferred first: X-Wing, a post-quantum hybrid, then
/// X25519. The server's list order doesn't matter.
const KEM_PREFERENCE: [ohttp::hpke::Kem; 2] =
    [ohttp::hpke::Kem::XWing, ohttp::hpke::Kem::X25519Sha256];

/// Whether this ingress encrypts to `config`. The OHTTP client always uses a config's first
/// symmetric suite, and AES-128-GCM isn't accepted.
fn is_usable(config: &ohttp::KeyConfig) -> bool {
    config
        .symmetric()
        .first()
        .is_some_and(|suite| suite.aead() != ohttp::hpke::Aead::Aes128Gcm)
}

/// Picks the server key config to encrypt to: the first KEM in [`KEM_PREFERENCE`] that the
/// server offers, or else the server's first config. Configs that fail [`is_usable`] are skipped.
fn select_key_config(key_configs: &[ohttp::KeyConfig]) -> Option<&ohttp::KeyConfig> {
    KEM_PREFERENCE
        .iter()
        .find_map(|kem| {
            key_configs
                .iter()
                .find(|config| config.kem() == *kem && is_usable(config))
        })
        .or_else(|| key_configs.iter().find(|config| is_usable(config)))
}

pub struct OHttpClient {
    inner: Arc<OHttpClientInner>,
    key_store_value: MaybeCached<KeyStoreValue, TngError>,
}

pub struct OHttpClientInner {
    ra_context: Arc<RaContext>,
    http_client: Arc<reqwest::Client>,
    forward_headers: reqwest::header::HeaderMap,
    base_url: Url,
    #[allow(unused)]
    runtime: TokioRuntime,
    /// How many seconds before the reported expiry to treat the cached key as
    /// expired, triggering an early background refresh.
    refresh_before_expiry: Duration,
}

struct KeyStoreValue {
    /// A base64 encoded list of key configurations, each entry is a Individual key configuration entry. Defined in Section 3.1 of RFC 9458.
    server_key_config_list: Vec<KeyConfig>,

    /// Server attestation information. This is only represented if the server attestation is required.
    server_attestation_result: Option<AttestationResult>,
}

impl OHttpClient {
    pub async fn new(
        ra_context: Arc<RaContext>,
        http_client: Arc<reqwest::Client>,
        base_url: Url,
        forward_headers: reqwest::header::HeaderMap,
        key_refresh_before_expiry_seconds: Option<u64>,
        runtime: TokioRuntime,
    ) -> Result<Self> {
        let refresh_before_expiry = Duration::from_secs(
            key_refresh_before_expiry_seconds.unwrap_or(DEFAULT_KEY_REFRESH_BEFORE_EXPIRY_SECONDS),
        );

        let refresh_strategy = RefreshStrategy::Periodically {
            interval: DEFAULT_KEY_CONFIG_REFRESH_SECOND,
        };

        let inner = Arc::new(OHttpClientInner {
            ra_context,
            http_client,
            forward_headers,
            base_url,
            runtime: runtime.clone(),
            refresh_before_expiry,
        });

        let key_store_value = MaybeCached::new_with_idle_timeout(
            runtime.clone(),
            refresh_strategy,
            Some(KEY_CONFIG_IDLE_TIMEOUT),
            {
                let inner = inner.clone();
                move || {
                    let inner = inner.clone();
                    Box::pin(async move {
                        inner
                            .create_key_store_value()
                            .await
                            .map_err(TngError::GenServerHpkeConfigurationResponseFailed)
                    }) as Pin<Box<_>>
                }
            },
        )
        .await?;

        Ok(Self {
            inner,
            key_store_value,
        })
    }
}

impl OHttpClient {
    pub fn is_stopped(&self) -> bool {
        self.key_store_value.is_stopped()
    }

    /// Encrypts `request` and sends it to the egress. `tunnel_only_headers` are added in the
    /// clear to this request's outer OHTTP request only.
    pub async fn forward_request(
        &self,
        request: axum::extract::Request,
        tunnel_only_headers: reqwest::header::HeaderMap,
    ) -> Result<(axum::response::Response, Option<AttestationResult>), TngError> {
        let key_store_value = self.key_store_value.get_latest().await?;

        match self
            .inner
            .send_encrypted_request(
                &key_store_value.server_key_config_list,
                request,
                tunnel_only_headers,
            )
            .await
        {
            Ok(response) => Ok((response, key_store_value.server_attestation_result.clone())),
            Err(error) => {
                // When the key config is expired, we should invalidate the key config cache. So that the next request will get the new key config.
                if matches!(
                    error,
                    TngError::ShouldRequestNewKeyConfigFromServerError(..)
                ) {
                    self.key_store_value.invalidate();
                }
                Err(error)
            }
        }
    }
}

/// An egress's key config, fetched and verified, with nothing cached.
pub struct VerifiedKeyConfig {
    /// The key config list in the RFC 9458 `application/ohttp-keys` encoding, as the egress
    /// served it.
    pub encoded_key_config_list: Vec<u8>,
    /// When the egress stops accepting these keys, in Unix seconds.
    pub keys_expire_at: u64,
    /// When the attestation token expires, in Unix seconds. The keys are trusted only until the
    /// earlier of the two, [`Self::expires_at`].
    pub attestation_expires_at: Option<u64>,
    /// The verified attestation token. `None` only when verification isn't configured.
    pub attestation: Option<AttestationResult>,
}

impl VerifiedKeyConfig {
    /// When the keys stop being usable: the earlier of the key and attestation expiries.
    pub fn expires_at(&self) -> u64 {
        self.attestation_expires_at
            .map_or(self.keys_expire_at, |exp| exp.min(self.keys_expire_at))
    }
}

/// Fetches the key config from the egress at `base_url` and verifies its attestation.
pub(crate) async fn fetch_verified_key_config(
    ra_context: &RaContext,
    http_client: &reqwest::Client,
    base_url: Url,
    forward_headers: reqwest::header::HeaderMap,
) -> Result<VerifiedKeyConfig> {
    let verify_ctx_set = ra_context.verify_ctx_set();
    #[cfg(unix)]
    let (challenge_tracker, verify_tracker) = {
        let metrics = verify_ctx_set.map(|set| set.attestation_metrics());
        let protocol = AttestationProtocol::Ohttp;
        (
            AttemptTracker::new(metrics, AttestationOperation::Challenge, protocol),
            AttemptTracker::new(metrics, AttestationOperation::Verify, protocol),
        )
    };
    #[cfg(not(unix))]
    let (challenge_tracker, verify_tracker) =
        (AttemptTracker::disabled(), AttemptTracker::disabled());

    let proposers = verify_ctx_set
        .map(|set| set.proposers())
        .unwrap_or_default();
    let attest_request = make_request(&proposers, challenge_tracker).await?;
    let response = get_hpke_configuration(
        http_client,
        base_url,
        forward_headers,
        KeyConfigRequest {
            attest_request: attest_request.clone(),
        },
    )
    .await?;
    let server_key_config = response.hpke_key_config;
    let attestation = check_response(
        &attest_request,
        &response.attest_response,
        &verify_ctx_set
            .map(|set| set.verifiers())
            .unwrap_or_default(),
        |proposal| {
            ServerUserData {
                challenge_token: proposal.challenge_token().map(str::to_owned),
                hpke_key_config: server_key_config.clone(),
            }
            .to_claims()
        },
        verify_tracker,
    )
    .await?;

    let encoded_key_config_list =
        BASE64_STANDARD.decode(server_key_config.encoded_key_config_list)?;
    KeyConfig::decode_list(&encoded_key_config_list)?;

    let verified = VerifiedKeyConfig {
        encoded_key_config_list,
        keys_expire_at: server_key_config.expire_timestamp,
        attestation_expires_at: attestation
            .as_ref()
            .map(AttestationResult::exp)
            .transpose()?,
        attestation,
    };
    // Rejects keys that are already unusable.
    Expire::from_timestamp(verified.expires_at())?;
    Ok(verified)
}

/// Interface 1: Get HPKE Configuration
/// x-tng-ohttp-api: /tng/key-config
///
/// This method is used by TNG Clients to obtain the public key configuration needed
/// to establish an encrypted channel and verify the server's identity.
async fn get_hpke_configuration(
    http_client: &reqwest::Client,
    url: Url,
    forward_headers: reqwest::header::HeaderMap,
    key_config_request: KeyConfigRequest,
) -> Result<KeyConfigResponse, TngError> {
    tracing::info!(
        ?url,
        ?key_config_request,
        "Getting HPKE configuration upstream"
    );

    let response = http_client
        .post(url)
        .headers(forward_headers)
        .header(OhttpApi::HEADER_NAME, OhttpApi::KEY_CONFIG)
        .json(&key_config_request)
        .send()
        .await
        .map_err(|error| TngError::RequestKeyConfigFailed(error.into()))?
        .check_error_response()
        .await
        .map_err(TngError::RequestKeyConfigFailed)?;

    let response: KeyConfigResponse = response
        .json()
        .await
        .map_err(|error| TngError::RequestKeyConfigFailed(error.into()))?;

    tracing::debug!(?response, "Received HPKE key configuration");

    Ok(response)
}

impl OHttpClientInner {
    async fn create_key_store_value(&self) -> Result<(KeyStoreValue, Expire)> {
        let verified = fetch_verified_key_config(
            &self.ra_context,
            &self.http_client,
            self.base_url.clone(),
            self.forward_headers.clone(),
        )
        .await?;

        let expire = adjust_expire_for_early_refresh(
            Expire::from_timestamp(verified.expires_at())?,
            self.refresh_before_expiry,
        );

        let server_key_config_list = KeyConfig::decode_list(&verified.encoded_key_config_list)?;
        if !server_key_config_list
            .iter()
            .any(|config| config.kem() == ohttp::hpke::Kem::XWing)
        {
            tracing::warn!(
                base_url = %self.base_url,
                "The egress offers no X-Wing key, so requests use classical X25519"
            );
        }
        Ok((
            KeyStoreValue {
                server_key_config_list,
                server_attestation_result: verified.attestation,
            },
            expire,
        ))
    }

    /// Clients use the hpke_key_config obtained from Interface 1 to encrypt a standard HTTP request,
    /// and send the encrypted ciphertext as the request body to the server.
    async fn send_encrypted_request(
        &self,
        server_key_config_list: &[KeyConfig],
        request: axum::extract::Request,
        tunnel_only_headers: reqwest::header::HeaderMap,
    ) -> Result<axum::response::Response, TngError> {
        // Encode the request to bhttp message
        let bhttp_encoder = BhttpEncoder::from_request(request);

        // Encrypt to get the ohttp message
        let mut key_config = select_key_config(server_key_config_list)
            .context("No key config found")
            .map_err(TngError::ClientSelectHpkeConfigurationFailed)?
            .clone();

        tracing::debug!(
            public_key = ?key_config.public_key_data(),
            kem = ?key_config.kem(),
            aead = ?key_config.symmetric().first().map(|suite| suite.aead()),
            "Encrypting request with HPKE key"
        );

        let client = ohttp::ClientRequest::from_config(&mut key_config)?;

        let (encrypted_request, response_body_tx, decrypted_response) = {
            #[cfg(wasm)]
            let mut encrypted_request = Vec::new();
            #[cfg(wasm)]
            let client_request =
                client.encapsulate_stream(futures::io::Cursor::new(&mut encrypted_request))?;

            #[cfg(unix)]
            let (encrypted_request, request_write) = tokio::io::duplex(OHTTP_STREAM_BUFFER_SIZE);
            #[cfg(unix)]
            let client_request = client.encapsulate_stream(request_write.compat())?;

            // Set up the response decryptor now: the request writer moves into the encryption
            // task below, and the response body is supplied once the request has been sent.
            let (response_body_tx, response_body) = DeferredReader::new();
            let decrypted_response = client_request.response(response_body)?;

            let encryption_task = async {
                async {
                    let mut client_request = client_request.compat_write();
                    // copy_buf with a 64 KiB reader so each write can fill a 16 KiB chunk.
                    tokio::io::copy_buf(
                        &mut tokio::io::BufReader::with_capacity(
                            OHTTP_STREAM_BUFFER_SIZE,
                            bhttp_encoder
                                .map_err(std::io::Error::other)
                                .into_async_read()
                                .compat(),
                        ),
                        &mut client_request,
                    )
                    .await?;
                    let mut client_request = client_request.into_inner();
                    client_request.close().await?; // Remember to close the response stream

                    Ok::<_, anyhow::Error>(())
                }
                .await
                .unwrap_or_else(|error| tracing::error!(?error, "Error when encrypting request"))
            };

            // We have to avoid using spawn_supervised_task_current_span(), since it may randomly not got executed on wasm (web) and currently we have no idea why.
            //  streaming request is not supported, so we can just wait for the encryption task to finish here.
            #[cfg(wasm)]
            let _: () = encryption_task.await;

            #[cfg(unix)]
            self.runtime
                .spawn_supervised_task_current_span(encryption_task);

            (encrypted_request, response_body_tx, decrypted_response)
        };

        let ohttp_request_body = {
            let metadata_buf = {
                let metadata = Metadata {
                    key_config_hint: Some(ServerKeyConfigHint {
                        public_key: key_config.public_key_data()?.into_vec(),
                    }),
                };

                let metadata_len = metadata.encoded_len();
                if metadata_len > METADATA_MAX_LEN {
                    return Err(TngError::MetadataTooLong);
                }
                let mut metadata_buf = BytesMut::new();
                metadata_buf
                    .put_u32(u32::try_from(metadata_len).map_err(|_| TngError::MetadataTooLong)?); // big-endian
                metadata_buf.reserve(metadata_len); // to prevent reallocations during encoding
                metadata
                    .encode(&mut metadata_buf)
                    .map_err(TngError::MetadataEncodeError)?;
                tracing::trace!("metadata length: {:?}", metadata_buf.len());
                metadata_buf
            };

            #[cfg(wasm)]
            {
                let mut body_bytes = metadata_buf;
                body_bytes.extend_from_slice(&encrypted_request);
                tracing::debug!("Encrypted request body length: {:?}", body_bytes.len());
                reqwest::Body::from(body_bytes.freeze())
            }
            #[cfg(unix)]
            {
                let body = std::io::Cursor::new(metadata_buf).chain(encrypted_request);
                reqwest::Body::wrap_stream(tokio_util::io::ReaderStream::with_capacity(
                    body,
                    OHTTP_STREAM_BUFFER_SIZE,
                ))
            }
        };

        // Forward the request to the upstream server
        let url = self.base_url.clone();

        tracing::debug!(?url, "Sending OHTTP request to upstream server");

        let response = self
            .http_client
            .post(url)
            .headers(self.forward_headers.clone())
            .headers(tunnel_only_headers)
            .header(OhttpApi::HEADER_NAME, OhttpApi::TUNNEL)
            .header(
                http::header::CONTENT_TYPE,
                OHTTP_CHUNKED_REQUEST_CONTENT_TYPE,
            )
            .body(ohttp_request_body)
            .send()
            .await
            .map_err(TngError::HttpCipherTextForwardError)?;

        #[cfg(unix)]
        tracing::debug!(
            status = ?response.status(),
            version = ?response.version(),
            "Received OHTTP response from upstream server"
        );
        #[cfg(wasm)]
        tracing::debug!(
            status = ?response.status(),
            "Received OHTTP response from upstream server"
        );

        // Check the response status code
        let status_code = response.status();
        let response = response.check_error_response().await.map_err(|error| {
            if status_code == StatusCode::UNPROCESSABLE_ENTITY {
                TngError::ShouldRequestNewKeyConfigFromServerError(error)
            } else {
                TngError::HttpCipherTextBadResponse(error)
            }
        })?;

        // Check content-type
        match response.headers().get(http::header::CONTENT_TYPE) {
            Some(value) => {
                if value != OHTTP_CHUNKED_RESPONSE_CONTENT_TYPE {
                    return Err(TngError::InvalidOHttpResponse(anyhow!(
                        "Wrong content-type header"
                    )));
                }
            }
            None => {
                return Err(TngError::InvalidOHttpResponse(anyhow!(
                    "Wrong content-type header"
                )));
            }
        }

        let response_body = response.bytes_stream();

        #[cfg(wasm)]
        // Create a new stream wrapper here since reqwest::Response is not Send, which is required by BhttpDecoder.
        // TODO: maybe we can check Send requirements in BhttpDecoder can be removed ?
        let response_body = {
            use futures::SinkExt;

            let (mut sender, receiver) = futures::channel::mpsc::unbounded();
            tokio_with_wasm::task::spawn(async move {
                let stream = response_body;
                sender.send_all(&mut stream.map(|item| Ok(item))).await
            });
            receiver
        };

        // Decrypt the ohttp response message. The receiver lives in `decrypted_response`, so
        // sending cannot fail.
        let _ = response_body_tx.send(
            StreamReader::new(response_body.map(|result| result.map_err(std::io::Error::other)))
                .compat(),
        );
        // Decode the bhttp binary message
        let decode_result = BhttpDecoder::new(decrypted_response)
            .decode_message()
            .await?;

        let HttpMessage::Response(response) = decode_result.into_full_message()? else {
            return Err(TngError::InvalidHttpResponse);
        };

        let response = {
            let (head, body) = response.into_parts();
            tracing::debug!(response = ?head, "Decrypted response head from upstream server");
            http::Response::from_parts(head, body)
        };

        Ok(axum::response::IntoResponse::into_response(response))
    }
}

/// Shift the expiry earlier by `refresh_before_expiry` so a background refresh
/// fires before the egress actually evicts the key. If the buffer exceeds the
/// key's remaining TTL (adjusted time would land in the past), the original
/// expiry is kept and a warning is logged to avoid a tight refetch loop.
fn adjust_expire_for_early_refresh(expire: Expire, refresh_before_expiry: Duration) -> Expire {
    match expire {
        Expire::ExpireAt(t) => match t.checked_sub(refresh_before_expiry) {
            Some(adjusted) if adjusted > SystemTime::now() => Expire::ExpireAt(adjusted),
            _ => {
                if !refresh_before_expiry.is_zero() {
                    tracing::warn!(
                        refresh_before_expiry = ?refresh_before_expiry,
                        "key_refresh_before_expiry_seconds exceeds key's remaining TTL; \
                         skipping early refresh",
                    );
                }
                Expire::ExpireAt(t)
            }
        },
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn select_key_config_follows_kem_preference_not_list_order() {
        use ohttp::hpke::{Aead, Kdf, Kem};
        let config = |key_id, kem| {
            ohttp::KeyConfig::new(
                key_id,
                kem,
                vec![ohttp::SymmetricSuite::new(
                    Kdf::HkdfSha256,
                    Aead::ChaCha20Poly1305,
                )],
            )
            .unwrap()
        };
        let x25519 = config(0, Kem::X25519Sha256);
        let x_wing = config(1, Kem::XWing);
        let p256 = config(2, Kem::P256Sha256);

        for list in [
            vec![x25519.clone(), x_wing.clone()],
            vec![x_wing.clone(), x25519.clone()],
        ] {
            assert_eq!(select_key_config(&list).unwrap().kem(), Kem::XWing);
        }
        assert_eq!(
            select_key_config(&[p256.clone(), x25519.clone()])
                .unwrap()
                .kem(),
            Kem::X25519Sha256
        );
        // A KEM outside the preference list is still used if it is all the server offers.
        assert_eq!(select_key_config(&[p256]).unwrap().kem(), Kem::P256Sha256);
        assert!(select_key_config(&[]).is_none());
    }

    #[test]
    fn select_key_config_skips_configs_that_would_use_aes_128_gcm() {
        use ohttp::hpke::{Aead, Kdf, Kem};
        let config = |key_id, kem, aeads: &[Aead]| {
            let suites = aeads
                .iter()
                .map(|&aead| ohttp::SymmetricSuite::new(Kdf::HkdfSha256, aead))
                .collect();
            ohttp::KeyConfig::new(key_id, kem, suites).unwrap()
        };
        let x_wing_aes_128 = config(0, Kem::XWing, &[Aead::Aes128Gcm, Aead::Aes256Gcm]);
        let x25519 = config(1, Kem::X25519Sha256, &[Aead::ChaCha20Poly1305]);
        let x25519_aes_128 = config(2, Kem::X25519Sha256, &[Aead::Aes128Gcm]);

        assert_eq!(
            select_key_config(&[x_wing_aes_128.clone(), x25519])
                .unwrap()
                .key_id(),
            1
        );
        assert!(select_key_config(&[x_wing_aes_128, x25519_aes_128]).is_none());
    }

    #[test]
    fn test_adjust_expire_no_expire_unchanged() {
        let result = adjust_expire_for_early_refresh(Expire::NoExpire, Duration::from_secs(30));
        assert!(matches!(result, Expire::NoExpire));
    }

    #[test]
    fn test_adjust_expire_zero_buffer_unchanged() {
        let original = SystemTime::now() + Duration::from_secs(300);
        let result =
            adjust_expire_for_early_refresh(Expire::ExpireAt(original), Duration::from_secs(0));
        assert_eq!(result, Expire::ExpireAt(original));
    }

    #[test]
    fn test_adjust_expire_shifts_earlier() {
        let buffer = Duration::from_secs(30);
        let original = SystemTime::now() + Duration::from_secs(300);
        let result = adjust_expire_for_early_refresh(Expire::ExpireAt(original), buffer);

        match result {
            Expire::ExpireAt(adjusted) => {
                let shift = original.duration_since(adjusted).unwrap();
                assert_eq!(shift, buffer);
            }
            _ => panic!("expected ExpireAt"),
        }
    }

    #[test]
    fn test_adjust_expire_buffer_exceeds_ttl_keeps_original() {
        let original = SystemTime::now() + Duration::from_secs(10);
        let buffer = Duration::from_secs(600);
        let result = adjust_expire_for_early_refresh(Expire::ExpireAt(original), buffer);
        assert_eq!(result, Expire::ExpireAt(original));
    }

    #[test]
    fn test_adjust_expire_buffer_equals_ttl_keeps_original() {
        // When the buffer exactly equals (or nearly equals) the remaining TTL,
        // the adjusted time would be ~now which is not strictly in the future,
        // so the original expiry should be preserved.
        let original = SystemTime::now() + Duration::from_secs(1);
        let buffer = Duration::from_secs(2);
        let result = adjust_expire_for_early_refresh(Expire::ExpireAt(original), buffer);
        assert_eq!(result, Expire::ExpireAt(original));
    }
}
