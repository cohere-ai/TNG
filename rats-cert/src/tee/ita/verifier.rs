use std::collections::HashMap;
use std::sync::LazyLock;

use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use reqwest::Client;
use serde::Deserialize;
use serde_json::Value;
use tokio::sync::RwLock;

use crate::errors::*;
use crate::tee::{GenericVerifier, ReportData};

use super::evidence::{ItaNonce, GPU_UEIDS_CLAIM};
use super::token::ItaToken;

const ITA_JWKS_PATH: &str = "/certs";
#[cfg(not(all(
    target_arch = "wasm32",
    target_vendor = "unknown",
    target_os = "unknown"
)))]
const JWKS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Known `iss` (issuer) claim values that ITA tokens may contain.
const ITA_TOKEN_ISSUERS: &[&str] = &[
    "https://portal.trustauthority.intel.com",
    "Intel Trust Authority",
];

/// Process-global JWKS cache, keyed by JWKS URL.
static JWKS_CACHE: LazyLock<RwLock<HashMap<String, Vec<CachedKey>>>> =
    LazyLock::new(|| RwLock::new(HashMap::new()));

pub struct ItaVerifier {
    jwks_url: String,
    policy_ids: Vec<String>,
    policy_hashes: Vec<String>,
    #[cfg(feature = "verifier-ita-rp-policy")]
    rp_policy_source: Option<std::sync::Arc<super::rp_policy_source::RpPolicySource>>,
}

impl ItaVerifier {
    pub fn new(ita_jwks_base_addr: &str, policy_ids: &[String]) -> Result<Self> {
        Ok(Self {
            jwks_url: format!(
                "{}{}",
                ita_jwks_base_addr.trim_end_matches('/'),
                ITA_JWKS_PATH
            ),
            policy_ids: policy_ids.to_vec(),
            policy_hashes: vec![],
            #[cfg(feature = "verifier-ita-rp-policy")]
            rp_policy_source: None,
        })
    }

    /// Requires each hash in the token's `policy_ids_matched`, as with `policy_ids`, in an entry
    /// whose ID is also allowed.
    pub fn with_policy_hashes(mut self, policy_hashes: &[String]) -> Self {
        self.policy_hashes = policy_hashes.to_vec();
        self
    }

    /// Requires the token claims to be allowed by the RP policy fetched from `args`.
    #[cfg(feature = "verifier-ita-rp-policy")]
    pub fn with_rp_policy_source(
        mut self,
        args: &super::rp_policy_source::RpPolicySourceArgs,
    ) -> Result<Self> {
        self.rp_policy_source = Some(std::sync::Arc::new(
            super::rp_policy_source::RpPolicySource::new(args)?,
        ));
        Ok(self)
    }

    /// Fetches the RP policy, if this verifier has one, failing if that fails, and returns the
    /// task keeping it current while this verifier lives. The caller decides where to run it.
    #[cfg(feature = "verifier-ita-rp-policy")]
    pub async fn keep_rp_policy_current(
        &self,
    ) -> Result<Option<impl std::future::Future<Output = ()> + Send + 'static>> {
        match &self.rp_policy_source {
            Some(source) => super::rp_policy_source::RpPolicySource::keep_current(source).await,
            None => Ok(None),
        }
    }

    /// Fetches the JWKS keys, failing if that fails, so a verifier that can't check tokens fails
    /// when it's built instead of on the first token.
    pub async fn load_jwks(&self) -> Result<()> {
        self.check_jwks_url()?;
        self.refresh_jwks().await
    }

    fn check_jwks_url(&self) -> Result<()> {
        if !self.jwks_url.starts_with("https://") {
            return Err(Error::ItaError(format!(
                "JWKS URL must use HTTPS: {}",
                self.jwks_url
            )));
        }
        Ok(())
    }

    async fn verify_jwt(&self, token: &str) -> Result<Value> {
        self.check_jwks_url()?;

        let header = decode_header(token).map_err(Error::ItaVerifyTokenFailed)?;
        let kid = header
            .kid
            .ok_or_else(|| Error::ItaError("ITA JWT header missing kid".to_string()))?;

        if header.alg != Algorithm::PS384 {
            return Err(Error::ItaError(format!(
                "Unexpected JWT algorithm {:?}, expected PS384",
                header.alg
            )));
        }

        // Try with cached keys first
        if let Some(claims) = self.try_cached_verify(token, &kid).await? {
            return Ok(claims);
        }

        // Refresh and retry
        self.refresh_jwks().await?;

        if let Some(claims) = self.try_cached_verify(token, &kid).await? {
            return Ok(claims);
        }

        Err(Error::ItaError(format!(
            "No JWKS key found matching kid={kid} (even after refresh)"
        )))
    }

    async fn try_cached_verify(&self, token: &str, kid: &str) -> Result<Option<Value>> {
        let cache = JWKS_CACHE.read().await;
        let keys = match cache.get(&self.jwks_url) {
            Some(k) => k,
            None => return Ok(None),
        };
        let key = match keys.iter().find(|k| k.kid == kid) {
            Some(k) => k,
            None => return Ok(None),
        };

        let decoding_key = DecodingKey::from_rsa_components(&key.n, &key.e)
            .map_err(Error::ItaVerifyTokenFailed)?;

        let mut validation = Validation::new(Algorithm::PS384);
        validation.set_required_spec_claims(&["exp", "iss"]);
        validation.set_issuer(ITA_TOKEN_ISSUERS);
        validation.validate_exp = true;

        let token_data = decode::<Value>(token, &decoding_key, &validation)
            .map_err(Error::ItaVerifyTokenFailed)?;

        Ok(Some(token_data.claims))
    }

    async fn refresh_jwks(&self) -> Result<()> {
        let jwks_url = self.jwks_url.clone();

        let fut = async move {
            let request = Client::new()
                .get(&jwks_url)
                .header("Accept", "application/json");
            // The wasm client has no request timeout.
            #[cfg(not(all(
                target_arch = "wasm32",
                target_vendor = "unknown",
                target_os = "unknown"
            )))]
            let request = request.timeout(JWKS_TIMEOUT);
            let resp = request
                .send()
                .await
                .map_err(|e| Error::ItaHttpRequestFailed {
                    endpoint: jwks_url.clone(),
                    source: e,
                })?;

            if !resp.status().is_success() {
                let status = resp.status();
                let body = resp.text().await.unwrap_or_default();
                return Err(Error::ItaHttpResponseError {
                    endpoint: jwks_url,
                    status_code: status.as_u16(),
                    response_body: body,
                });
            }

            let jwks: JwksResponse = resp
                .json()
                .await
                .map_err(|e| Error::ItaError(format!("Failed to parse JWKS response: {e}")))?;

            Ok(jwks
                .keys
                .into_iter()
                .map(|k| CachedKey {
                    kid: k.kid,
                    n: k.n,
                    e: k.e,
                })
                .collect::<Vec<CachedKey>>())
        };

        #[cfg(all(
            target_arch = "wasm32",
            target_vendor = "unknown",
            target_os = "unknown"
        ))]
        let keys = tokio_with_wasm::task::spawn(fut)
            .await
            .map_err(|e| Error::ItaError(format!("Failed to spawn JWKS refresh task: {e}")))
            .and_then(|e| e)?;
        #[cfg(not(all(
            target_arch = "wasm32",
            target_vendor = "unknown",
            target_os = "unknown"
        )))]
        let keys = fut.await?;

        let mut cache = JWKS_CACHE.write().await;
        cache.insert(self.jwks_url.clone(), keys);

        Ok(())
    }

    fn check_runtime_data_binding(claims: &Value, report_data: &ReportData) -> Result<()> {
        let runtime_data_expected = crate::tee::wrap_runtime_data_as_structed(report_data)?;

        let expected_map =
            runtime_data_expected
                .as_object()
                .ok_or_else(|| Error::IncompatibleTypes {
                    detail: "runtime_data_expected is not a map".to_string(),
                })?;

        if expected_map.is_empty() {
            return Ok(());
        }

        let Some(runtime_data_in_token) = Self::tdx_runtime_data(claims) else {
            return Err(Error::ItaError(
                "ITA token missing attester_runtime_data/attester_held_data in tdx claims"
                    .to_string(),
            ));
        };

        let token_map =
            runtime_data_in_token
                .as_object()
                .ok_or_else(|| Error::IncompatibleTypes {
                    detail: "runtime_data_in_token is not a map".to_string(),
                })?;

        let is_subset = expected_map
            .iter()
            .all(|(key, value)| token_map.get(key) == Some(value));

        if !is_subset {
            tracing::debug!(
                expected = ?expected_map,
                in_token = ?token_map,
                "ITA runtime_data subset check failed"
            );
            return Err(Error::RuntimeDataMismatch);
        }

        Ok(())
    }

    fn tdx_runtime_data(claims: &Value) -> Option<&Value> {
        let tdx = claims.get("tdx")?;
        tdx.get("attester_runtime_data")
            .or_else(|| tdx.get("attester_held_data"))
    }

    /// Requires every GPU in the token to have been attested with the nonce bound into the TDX
    /// quote, `SHA-256(nonce.val || nonce.iat)`. This proves the GPU evidence is fresh for this
    /// challenge.
    ///
    /// `eat_nonce` is only the nonce ITA asked NRAS to look for; ITA still issues a token when the
    /// GPU's signed report holds another one, so the report's nonce-match claim is checked too.
    fn check_gpu_nonce_binding(claims: &Value) -> Result<()> {
        if claims.get("nvgpu").is_none() {
            return Ok(());
        }

        let challenge_token = Self::tdx_runtime_data(claims)
            .and_then(|runtime_data| runtime_data.get("challenge_token"))
            .and_then(Value::as_str)
            .ok_or_else(|| {
                Error::ItaError(
                    "ITA token has GPU claims but no challenge_token in tdx runtime data"
                        .to_string(),
                )
            })?;
        let nonce: ItaNonce = serde_json::from_str(challenge_token).map_err(|e| {
            Error::ItaError(format!("Failed to parse challenge_token as ITA nonce: {e}"))
        })?;
        let expected = hex::encode(nonce.gpu_nonce()?);

        let gpus = Self::gpus(claims);
        if gpus.is_empty() {
            return Err(Error::ItaError(
                "ITA token has GPU claims but no nvgpu claim_details".to_string(),
            ));
        }
        for gpu in gpus {
            let eat_nonce = gpu.get("eat_nonce").and_then(Value::as_str);
            if !eat_nonce.is_some_and(|n| n.eq_ignore_ascii_case(&expected)) {
                return Err(Error::ItaError(format!(
                    "GPU eat_nonce {eat_nonce:?} does not match the TDX challenge_token, expected {expected}"
                )));
            }
            if gpu.get("x-nvidia-gpu-attestation-report-nonce-match") != Some(&Value::Bool(true)) {
                return Err(Error::ItaError(
                    "GPU attestation report was not made with the token's eat_nonce".to_string(),
                ));
            }
        }

        Ok(())
    }

    /// Requires the token's GPUs to be exactly the ones the attester listed by `ueid` in the TDX
    /// runtime data, which the quote covers. This ties the GPUs to this CVM. Runtime data without
    /// the list, from attesters before it was added, is not checked.
    fn check_gpu_identity_binding(claims: &Value) -> Result<()> {
        let Some(listed) = Self::tdx_runtime_data(claims)
            .and_then(|runtime_data| runtime_data.get(GPU_UEIDS_CLAIM))
        else {
            return Ok(());
        };
        let listed = listed
            .as_array()
            .and_then(|ueids| sorted(ueids.iter().map(Value::as_str)));
        let attested = sorted(
            Self::gpus(claims)
                .into_iter()
                .map(|gpu| gpu.get("ueid").and_then(Value::as_str)),
        );
        if listed.is_none() || listed != attested {
            return Err(Error::ItaError(format!(
                "GPUs in the ITA token {attested:?} are not the ones listed in tdx runtime data {listed:?}"
            )));
        }
        Ok(())
    }

    fn gpus(claims: &Value) -> Vec<&Value> {
        match claims
            .get("nvgpu")
            .and_then(|nvgpu| nvgpu.get("claim_details"))
        {
            Some(Value::Object(gpus)) => gpus.values().collect(),
            Some(Value::Array(gpus)) => gpus.iter().collect(),
            _ => vec![],
        }
    }

    fn check_policy_matching(&self, claims: &Value) -> Result<()> {
        if let Some(unmatched) = claims.get("policy_ids_unmatched") {
            if let Some(arr) = unmatched.as_array() {
                if !arr.is_empty() {
                    let ids: Vec<String> = arr
                        .iter()
                        .filter_map(|v| v.get("id").and_then(|id| id.as_str()).map(String::from))
                        .collect();
                    return Err(Error::ItaError(format!(
                        "ITA token has unmatched policy IDs: {ids:?}"
                    )));
                }
            } else {
                return Err(Error::ItaError(
                    "policy_ids_unmatched is not an array".to_string(),
                ));
            }
        }

        if self.policy_ids.is_empty() && self.policy_hashes.is_empty() {
            return Ok(());
        }

        let Some(matched) = claims.get("policy_ids_matched") else {
            return Err(Error::ItaError(
                "ITA token missing policy_ids_matched, but policy_ids or policy_hashes are configured"
                    .to_string(),
            ));
        };
        let Some(arr) = matched.as_array() else {
            return Err(Error::ItaError(
                "policy_ids_matched is not an array".to_string(),
            ));
        };
        // An entry only counts if both its ID and hash are allowed, so that an allowed ID and an
        // allowed hash can't come from different policies.
        let allowed = |entry: &Value, field: &str, expected: &[String]| {
            expected.is_empty()
                || entry
                    .get(field)
                    .and_then(Value::as_str)
                    .is_some_and(|value| expected.iter().any(|e| e == value))
        };
        let arr: Vec<&Value> = arr
            .iter()
            .filter(|entry| {
                allowed(entry, "id", &self.policy_ids)
                    && allowed(entry, "hash", &self.policy_hashes)
            })
            .collect();
        for (field, expected) in [("id", &self.policy_ids), ("hash", &self.policy_hashes)] {
            let matched: std::collections::HashSet<&str> = arr
                .iter()
                .filter_map(|v| v.get(field).and_then(|value| value.as_str()))
                .collect();
            if let Some(missing) = expected.iter().find(|e| !matched.contains(e.as_str())) {
                return Err(Error::ItaError(format!(
                    "Expected policy {field} '{missing}' not found in policy_ids_matched"
                )));
            }
        }

        Ok(())
    }
}

#[async_trait::async_trait]
impl GenericVerifier for ItaVerifier {
    type Evidence = ItaToken;

    async fn verify_evidence(&self, evidence: &ItaToken, report_data: &ReportData) -> Result<()> {
        let token = evidence.as_str();
        tracing::debug!("Verifying ITA token with policy_ids: {:?}", self.policy_ids);

        let claims = self.verify_jwt(token).await?;
        Self::check_runtime_data_binding(&claims, report_data)?;
        Self::check_gpu_nonce_binding(&claims)?;
        Self::check_gpu_identity_binding(&claims)?;
        self.check_policy_matching(&claims)?;
        #[cfg(feature = "verifier-ita-rp-policy")]
        if let Some(source) = &self.rp_policy_source {
            source.check(&claims).await?;
        }

        Ok(())
    }
}

/// The UEIDs in sorted order, or `None` if any is missing.
fn sorted<'a>(ueids: impl Iterator<Item = Option<&'a str>>) -> Option<Vec<&'a str>> {
    let mut ueids = ueids.collect::<Option<Vec<_>>>()?;
    ueids.sort_unstable();
    Some(ueids)
}

// ---------------------------------------------------------------------------
// JWKS types
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct JwksResponse {
    keys: Vec<JwkKey>,
}

#[derive(Deserialize)]
struct JwkKey {
    kid: String,
    #[allow(dead_code)]
    kty: String,
    #[serde(default)]
    #[allow(dead_code)]
    alg: String,
    n: String,
    e: String,
}

#[derive(Clone)]
struct CachedKey {
    kid: String,
    n: String,
    e: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;
    use rsa::pkcs8::EncodePrivateKey;
    use rsa::traits::PublicKeyParts;
    use rsa::RsaPrivateKey;
    use serde_json::json;

    fn verifier(policy_ids: &[&str]) -> ItaVerifier {
        let ids: Vec<String> = policy_ids.iter().copied().map(String::from).collect();
        ItaVerifier::new("https://portal.trustauthority.intel.com", &ids).unwrap()
    }

    /// Generate an RSA key pair, sign a JWT with PS384, and pre-populate JWKS_CACHE
    /// so that `verify_jwt` can succeed without any network call.
    async fn setup_cached_key(jwks_url: &str, kid: &str, claims: &Value) -> String {
        let mut rng = rand::thread_rng();
        let private_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let public_key = rsa::RsaPublicKey::from(&private_key);

        let n = URL_SAFE_NO_PAD.encode(public_key.n().to_bytes_be());
        let e = URL_SAFE_NO_PAD.encode(public_key.e().to_bytes_be());

        {
            let mut cache = JWKS_CACHE.write().await;
            cache.insert(
                jwks_url.to_string(),
                vec![CachedKey {
                    kid: kid.to_string(),
                    n,
                    e,
                }],
            );
        }

        let pem = private_key
            .to_pkcs8_pem(rsa::pkcs8::LineEnding::LF)
            .unwrap();
        let encoding_key = jsonwebtoken::EncodingKey::from_rsa_pem(pem.as_bytes()).unwrap();
        let mut header = jsonwebtoken::Header::new(Algorithm::PS384);
        header.kid = Some(kid.to_string());
        jsonwebtoken::encode(&header, claims, &encoding_key).unwrap()
    }

    // ---- verify_jwt happy path ----

    #[tokio::test]
    async fn verify_jwt_with_cached_key_succeeds() {
        let base = "https://test-verify-happy.example.com";
        let jwks_url = format!("{base}{ITA_JWKS_PATH}");
        let sub = "test-subject";
        let claims = json!({
            "iss": ITA_TOKEN_ISSUERS[1],
            "exp": 9999999999u64,
            "sub": sub
        });
        let token = setup_cached_key(&jwks_url, "test-kid-1", &claims).await;

        let v = ItaVerifier::new(base, &[]).unwrap();
        let result = v.verify_jwt(&token).await.unwrap();
        assert_eq!(result["sub"], sub);
    }

    // ---- verify_jwt error paths ----

    #[tokio::test]
    async fn verify_jwt_rejects_non_https() {
        let v = ItaVerifier::new("http://bad.example.com", &[]).unwrap();
        let err = v.verify_jwt("any.jwt.here").await.unwrap_err();
        assert!(
            matches!(&err, Error::ItaError(msg) if msg.contains("HTTPS")),
            "expected HTTPS error, got: {err:?}"
        );
    }

    /// The clock is paused, so the request timeout fires without waiting for it.
    #[tokio::test(start_paused = true)]
    async fn load_jwks_fails_without_keys() {
        let http = ItaVerifier::new("http://bad.example.com", &[]).unwrap();
        assert!(matches!(http.load_jwks().await, Err(Error::ItaError(_))));
        let unreachable = ItaVerifier::new("https://127.0.0.1:1", &[]).unwrap();
        assert!(matches!(
            unreachable.load_jwks().await,
            Err(Error::ItaHttpRequestFailed { .. })
        ));

        // Accepts connections but never answers.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stalled =
            ItaVerifier::new(&format!("https://{}", listener.local_addr().unwrap()), &[]).unwrap();
        assert!(matches!(
            tokio::time::timeout(std::time::Duration::from_secs(60), stalled.load_jwks()).await,
            Ok(Err(Error::ItaHttpRequestFailed { .. }))
        ));
    }

    #[tokio::test]
    async fn verify_jwt_rejects_missing_kid() {
        let v = verifier(&[]);
        let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"PS384"}"#);
        let payload = URL_SAFE_NO_PAD.encode(r#"{"sub":"test"}"#);
        let token = format!("{header}.{payload}.fake-sig");
        let err = v.verify_jwt(&token).await.unwrap_err();
        assert!(
            matches!(&err, Error::ItaError(msg) if msg.contains("kid")),
            "expected missing kid error, got: {err:?}"
        );
    }

    #[tokio::test]
    async fn verify_jwt_rejects_wrong_algorithm() {
        let v = verifier(&[]);
        let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256","kid":"k1"}"#);
        let payload = URL_SAFE_NO_PAD.encode(r#"{"sub":"test"}"#);
        let token = format!("{header}.{payload}.fake-sig");
        let err = v.verify_jwt(&token).await.unwrap_err();
        assert!(
            matches!(&err, Error::ItaError(msg) if msg.contains("PS384")),
            "expected algorithm error, got: {err:?}"
        );
    }

    #[tokio::test]
    async fn verify_jwt_kid_not_in_cache_fails() {
        let base = "https://test-kid-miss.example.com";
        let jwks_url = format!("{base}{ITA_JWKS_PATH}");
        let claims = json!({
            "iss": ITA_TOKEN_ISSUERS[1],
            "exp": 9999999999u64,
        });
        let token = setup_cached_key(&jwks_url, "cached-kid", &claims).await;

        // Replace the kid in the token header to cause a mismatch
        let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"PS384","kid":"unknown-kid"}"#);
        let parts: Vec<&str> = token.split('.').collect();
        let tampered = format!("{header}.{}.{}", parts[1], parts[2]);

        let v = ItaVerifier::new(base, &[]).unwrap();
        let err = v.verify_jwt(&tampered).await.unwrap_err();
        assert!(
            matches!(err, Error::ItaHttpRequestFailed { .. }),
            "expected refresh failure for unknown kid, got: {err:?}"
        );
    }

    // ---- check_policy_matching ----

    #[test]
    fn policy_no_ids_configured_passes() {
        let v = verifier(&[]);
        v.check_policy_matching(&json!({})).unwrap();
    }

    #[test]
    fn policy_unmatched_ids_fail() {
        let v = verifier(&[]);
        let claims = json!({
            "policy_ids_unmatched": [{"id": "bad-policy"}]
        });
        assert!(v.check_policy_matching(&claims).is_err());
    }

    #[test]
    fn policy_expected_id_present_passes() {
        let v = verifier(&["p1"]);
        let claims = json!({
            "policy_ids_matched": [{"id": "p1"}]
        });
        v.check_policy_matching(&claims).unwrap();
    }

    #[test]
    fn policy_expected_id_missing_fails() {
        let v = verifier(&["p1", "p2"]);
        let claims = json!({
            "policy_ids_matched": [{"id": "p1"}]
        });
        assert!(v.check_policy_matching(&claims).is_err());
    }

    #[test]
    fn policy_hashes_checked_like_ids() {
        let v = verifier(&[]).with_policy_hashes(&["h1".into()]);
        v.check_policy_matching(&json!({"policy_ids_matched": [{"id": "p1", "hash": "h1"}]}))
            .unwrap();
        assert!(v
            .check_policy_matching(&json!({"policy_ids_matched": [{"id": "p1", "hash": "h2"}]}))
            .is_err());
        assert!(v.check_policy_matching(&json!({})).is_err());

        let v = verifier(&["p1"]).with_policy_hashes(&["h1".into()]);
        assert!(v
            .check_policy_matching(&json!({"policy_ids_matched": [
                {"id": "p1", "hash": "h2"},
                {"id": "p2", "hash": "h1"},
            ]}))
            .is_err());
    }

    #[test]
    fn policy_ids_configured_but_field_missing_fails() {
        let v = verifier(&["p1"]);
        assert!(v.check_policy_matching(&json!({})).is_err());
    }

    #[test]
    fn policy_ids_matched_not_array_fails() {
        let v = verifier(&["p1"]);
        let claims = json!({"policy_ids_matched": "not-an-array"});
        assert!(v.check_policy_matching(&claims).is_err());
    }

    // ---- check_runtime_data_binding ----

    #[test]
    fn runtime_data_binding_claims_subset_passes() {
        let claims = json!({
            "tdx": {
                "attester_runtime_data": {"key": "value", "extra": true}
            }
        });
        let report_data =
            ReportData::Claims(serde_json::from_value(json!({"key": "value"})).unwrap());
        ItaVerifier::check_runtime_data_binding(&claims, &report_data).unwrap();
    }

    #[test]
    fn runtime_data_binding_mismatch_fails() {
        let claims = json!({
            "tdx": {
                "attester_runtime_data": {"key": "wrong"}
            }
        });
        let report_data =
            ReportData::Claims(serde_json::from_value(json!({"key": "value"})).unwrap());
        assert!(ItaVerifier::check_runtime_data_binding(&claims, &report_data).is_err());
    }

    #[test]
    fn runtime_data_binding_missing_tdx_claims_fails() {
        let report_data =
            ReportData::Claims(serde_json::from_value(json!({"key": "value"})).unwrap());
        assert!(ItaVerifier::check_runtime_data_binding(&json!({}), &report_data).is_err());
    }

    #[test]
    fn runtime_data_binding_empty_claims_skips_check() {
        let report_data = ReportData::Claims(serde_json::Map::new());
        ItaVerifier::check_runtime_data_binding(&json!({}), &report_data).unwrap();
        ItaVerifier::check_runtime_data_binding(
            &json!({"tdx": {"attester_runtime_data": {"extra": true}}}),
            &report_data,
        )
        .unwrap();
    }

    #[test]
    fn runtime_data_binding_non_object_token_data_fails() {
        let report_data =
            ReportData::Claims(serde_json::from_value(json!({"key": "value"})).unwrap());

        for non_object in [json!("a string"), json!(0xBAD), json!([1, 2]), json!(null)] {
            let claims = json!({
                "tdx": {
                    "attester_runtime_data": non_object,
                }
            });
            assert!(
                ItaVerifier::check_runtime_data_binding(&claims, &report_data).is_err(),
                "should reject non-object attester_runtime_data: {claims}"
            );
        }
    }

    // ---- check_gpu_nonce_binding ----

    /// `val` and `iat` are base64("hello") and base64("world").
    const CHALLENGE_TOKEN: &str = r#"{"val":"aGVsbG8=","iat":"d29ybGQ=","signature":"sig"}"#;
    /// SHA-256("hello" || "world")
    const GPU_NONCE: &str = "936a185caaa266bb9cbe981e9e05cb78cd732b0b3280eb944412bb6f8f8f07af";

    fn gpu_claims(challenge_token: Option<&str>, claim_details: Value) -> Value {
        let mut runtime_data = json!({});
        if let Some(token) = challenge_token {
            runtime_data["challenge_token"] = json!(token);
        }
        json!({
            "tdx": {"attester_runtime_data": runtime_data},
            "nvgpu": {"claim_details": claim_details},
        })
    }

    fn gpu(eat_nonce: &str, report_nonce_match: bool) -> Value {
        json!({
            "eat_nonce": eat_nonce,
            "x-nvidia-gpu-attestation-report-nonce-match": report_nonce_match,
        })
    }

    #[test]
    fn gpu_nonce_binding_matching_passes() {
        let claims = gpu_claims(
            Some(CHALLENGE_TOKEN),
            json!({
                "GPU-0": gpu(GPU_NONCE, true),
                "GPU-1": gpu(&GPU_NONCE.to_uppercase(), true),
            }),
        );
        ItaVerifier::check_gpu_nonce_binding(&claims).unwrap();
        let claims = gpu_claims(Some(CHALLENGE_TOKEN), json!([gpu(GPU_NONCE, true)]));
        ItaVerifier::check_gpu_nonce_binding(&claims).unwrap();
    }

    #[test]
    fn gpu_nonce_binding_any_mismatch_fails() {
        for other in [
            gpu(&"00".repeat(32), true),
            // ITA's answer when the GPU's signed report holds another nonce.
            gpu(GPU_NONCE, false),
            json!({"eat_nonce": GPU_NONCE}),
            json!({}),
        ] {
            let claims = gpu_claims(
                Some(CHALLENGE_TOKEN),
                json!({"GPU-0": gpu(GPU_NONCE, true), "GPU-1": other}),
            );
            assert!(ItaVerifier::check_gpu_nonce_binding(&claims).is_err());
        }
    }

    #[test]
    fn gpu_nonce_binding_needs_challenge_token_and_gpus() {
        let claims = gpu_claims(None, json!({"GPU-0": gpu(GPU_NONCE, true)}));
        assert!(ItaVerifier::check_gpu_nonce_binding(&claims).is_err());
        let claims = gpu_claims(Some("not json"), json!({"GPU-0": gpu(GPU_NONCE, true)}));
        assert!(ItaVerifier::check_gpu_nonce_binding(&claims).is_err());
        for empty in [json!({}), json!([]), json!(null)] {
            let claims = gpu_claims(Some(CHALLENGE_TOKEN), empty);
            assert!(ItaVerifier::check_gpu_nonce_binding(&claims).is_err());
        }
    }

    #[test]
    fn gpu_nonce_binding_without_gpu_claims_skips_check() {
        ItaVerifier::check_gpu_nonce_binding(&json!({})).unwrap();
        ItaVerifier::check_gpu_nonce_binding(&json!({"tdx": {"attester_runtime_data": {}}}))
            .unwrap();
    }

    // ---- check_gpu_identity_binding ----

    /// Claims whose runtime data lists `listed` and whose GPUs have the `attested` ueids.
    fn identity_claims(listed: Value, attested: &[&str]) -> Value {
        let gpus: serde_json::Map<String, Value> = attested
            .iter()
            .enumerate()
            .map(|(i, ueid)| (format!("GPU-{i}"), json!({"ueid": ueid})))
            .collect();
        let mut claims = json!({"tdx": {"attester_runtime_data": {"gpu_ueids": listed}}});
        if !gpus.is_empty() {
            claims["nvgpu"] = json!({"claim_details": gpus});
        }
        claims
    }

    #[test]
    fn gpu_identity_binding_same_gpus_pass() {
        for (listed, attested) in [(json!(["1", "2"]), &["2", "1"][..]), (json!([]), &[][..])] {
            let claims = identity_claims(listed, attested);
            ItaVerifier::check_gpu_identity_binding(&claims).unwrap();
        }
    }

    #[test]
    fn gpu_identity_binding_other_gpus_fail() {
        for (listed, attested) in [
            (json!(["1", "2"]), &["1", "3"][..]),
            (json!(["1", "2"]), &["1"][..]),
            (json!(["1"]), &["1", "2"][..]),
            (json!(["1"]), &[][..]),
            (json!([]), &["1"][..]),
            (json!("1"), &["1"][..]),
            (json!([1]), &["1"][..]),
        ] {
            let claims = identity_claims(listed, attested);
            assert!(
                ItaVerifier::check_gpu_identity_binding(&claims).is_err(),
                "should reject {claims}"
            );
        }
        let claims = json!({
            "tdx": {"attester_runtime_data": {"gpu_ueids": ["1"]}},
            "nvgpu": {"claim_details": {"GPU-0": {}}},
        });
        assert!(ItaVerifier::check_gpu_identity_binding(&claims).is_err());
    }

    #[test]
    fn gpu_identity_binding_without_a_list_skips_check() {
        let claims = json!({
            "tdx": {"attester_runtime_data": {}},
            "nvgpu": {"claim_details": {"GPU-0": {"ueid": "1"}}},
        });
        ItaVerifier::check_gpu_identity_binding(&claims).unwrap();
    }
}
