use itertools::Itertools as _;
use serde::{Deserialize, Serialize};

use super::{ra::RaArgsUnchecked, DirectForwardRule, DirectForwardRules, Endpoint, OhttpKem};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddEgressArgs {
    #[serde(flatten)]
    pub egress_mode: EgressMode,

    #[serde(flatten)]
    pub common: CommonArgs,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommonArgs {
    #[serde(alias = "decap_from_http")]
    pub ohttp: Option<OHttpArgs>,

    #[serde(default = "Option::default")]
    pub direct_forward: Option<DirectForwardRules>,

    #[serde(flatten)]
    pub ra_args: RaArgsUnchecked,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressMappingArgs {
    pub r#in: Endpoint,
    pub out: Endpoint,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressNetfilterArgs {
    pub capture_dst: Endpoint,

    #[serde(default = "bool::default")]
    pub capture_local_traffic: bool,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub listen_port: Option<u16>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub so_mark: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum EgressMode {
    #[serde(rename = "mapping")]
    Mapping(EgressMappingArgs),

    #[serde(rename = "netfilter")]
    Netfilter(EgressNetfilterArgs),
}

/// Configuration for OHTTP (Oblivious HTTP) support in TNG.
///
/// This struct controls how the TNG endpoint handles OHTTP-encapsulated traffic,
/// including cross-origin settings and key management strategy.
///
/// By default, if not explicitly configured, OHTTP is disabled.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct OHttpArgs {
    /// **(Deprecated)** Regular expressions matching paths that are allowed to bypass
    /// OHTTP decryption and be forwarded as plaintext.
    ///
    /// This field has been deprecated since v2.2.4. Use `direct_forward` at the egress
    /// level instead to specify non-OHTTP traffic rules.
    ///
    /// Example (deprecated):
    /// ```json
    /// "allow_non_tng_traffic_regexes": ["/healthz", "/ready"]
    /// ```
    #[serde(default = "Option::default")]
    pub allow_non_tng_traffic_regexes: Option<AllowNonTngTrafficRegexes>,

    /// CORS configuration for the OHTTP server endpoint.
    ///
    /// Allows browser-based clients to access the OHTTP endpoint by setting appropriate
    /// CORS headers (`Access-Control-Allow-*`). Only affects HTTP responses to preflight
    /// (OPTIONS) and actual requests when the `Origin` header is present.
    ///
    /// If not specified, CORS headers are not added, and browser requests may be blocked.
    ///
    /// Example:
    /// ```json
    /// "cors": {
    ///   "allow_origins": ["https://example.com"],
    ///   "allow_methods": ["POST"],
    ///   "allow_headers": ["Content-Type"]
    /// }
    /// ```
    #[serde(default = "Option::default")]
    pub cors: Option<CorsConfig>,

    /// Configuration for the local HPKE private key used to decrypt incoming OHTTP requests.
    ///
    /// Specifies how the TNG instance obtains its private key. Currently supports:
    ///
    /// - `"self_generated"`: The node generates its own key pair and rotates it periodically.
    ///   This is the **default mode**.
    ///
    /// Future extensions may support:
    /// - File-based key loading
    /// - Gossip-based key distribution across a cluster
    ///
    /// The selected strategy determines whether keys are shared across instances
    /// or isolated per-node.
    ///
    /// Example (default behavior):
    /// ```json
    /// "key": {
    ///   "source": "self_generated",
    ///   "rotation_interval": 300
    /// }
    /// ```
    #[serde(default = "Default::default")]
    pub key: KeyArgs,

    /// KEMs to generate OHTTP keys for, one key per KEM per rotation. Clients pick the most
    /// preferred KEM they support (`xwing` before `x25519`), so listing both serves new clients
    /// post-quantum keys while older clients, which skip unknown KEMs, keep using X25519.
    ///
    /// Every peer sharing keys must understand each listed KEM before it is enabled, or peers
    /// will drop those keys and fail requests that use them.
    ///
    /// Only applies to `self_generated` and `peer_shared` keys. Defaults to `["x25519"]`.
    ///
    /// Example:
    /// ```json
    /// "kems": ["xwing", "x25519"]
    /// ```
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kems: Vec<OhttpKem>,
}

impl OHttpArgs {
    pub fn kems(&self) -> Vec<OhttpKem> {
        if self.kems.is_empty() {
            vec![OhttpKem::X25519]
        } else {
            self.kems.iter().copied().unique().collect()
        }
    }
}

/// Defines the strategy for obtaining the HPKE private key used in OHTTP decryption.
///
/// This is a tagged enum (`source` field) that specifies the key management model.
/// Only one variant can be active at a time.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "source")]
#[allow(clippy::large_enum_variant)]
pub enum KeyArgs {
    /// The TNG instance generates its own HPKE key pair for each of `kems` at startup
    /// and automatically rotates them on a periodic basis.
    #[serde(rename = "self_generated")]
    SelfGenerated {
        /// Interval (in seconds) between automatic key rotations.
        ///
        /// Optional. Defaults to 300 seconds (5 minutes).
        rotation_interval: u64,
    },

    /// Load the HPKE private key from a PEM file on disk.
    ///
    /// Recommended for integration with external secret managers.
    #[serde(rename = "file")]
    File {
        /// Path to the PKCS#8 encoded X25519 private key file.
        path: String,
    },

    #[serde(rename = "peer_shared")]
    PeerShared(PeerSharedArgs),
}

/// Enable decentralized key sharing among TNG peers.
///
/// Each node generates its own key and securely shares it with other nodes
/// via authenticated, encrypted peer-to-peer channels.
/// All nodes maintain a local "key ring" of valid private keys from all peers,
/// allowing any node to decrypt requests encrypted under any peer's public key.
///
/// This mode requires:
/// - A list of initial peers to join the network
/// - Remote attestation setup for mutual identity verification
///
/// Example:
/// ```json
/// "key": {
///   "source": "peer_shared",
///   "peers": [
///     "192.168.10.1:8301",
///     "tng-service.default.svc.cluster.local:8301"
///   ],
///   "rotation_interval": 300,
///   "push_pull_interval": 5,
///   "activation_delay": 15,
///   "join_max_attempts": 0,
///   "join_retry_interval": 2,
///   "attest": {
///     "model": "background_check",
///     "aa_addr": "unix:///run/confidential-containers/attestation-agent/attestation-agent.sock"
///   },
///   "verify": {
///     "model": "background_check",
///     "as_addr": "http://as.example.com:8080/",
///     "as_is_grpc": false,
///     "policy_ids": ["default"]
///   }
/// }
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerSharedArgs {
    /// Interval (in seconds) between automatic key rotations.
    ///
    /// Each node independently rotates its own key.
    /// Old keys are retained for up to 2 * rotation_interval to ensure availability.
    pub rotation_interval: u64,

    /// Delay (in seconds) before a newly generated key becomes active for clients.
    ///
    /// After generating a new key, the node broadcasts it to peers via Serf
    /// but waits this long before advertising it in key-config responses.
    /// This gives the gossip protocol time to propagate the key to all peers,
    /// preventing clients from encrypting with a key that peers don't have yet.
    ///
    /// Must be strictly less than `rotation_interval`. Defaults to 0 (disabled).
    #[serde(default = "default_activation_delay")]
    pub activation_delay: u64,

    /// Listen address used for inter-node secure communication (default: 0.0.0.0)
    #[serde(default = "default_peer_host")]
    pub host: String,

    /// Listen port used for inter-node secure communication (default: 8301)
    #[serde(default = "default_peer_port")]
    pub port: u16,

    /// List of initial peer addresses (IP:port or DNS name) to discover and connect to.
    ///
    /// At least one peer should be reachable to join the cluster.
    #[serde(default = "Default::default")]
    pub peers: Vec<String>,

    /// Optional file path that contains a JSON array of peer addresses.
    /// This allows dynamic updates to the peer list without restarting the service.
    #[serde(default = "Default::default")]
    pub peers_file: Option<String>,

    /// Interval (in seconds) between Serf push-pull synchronizations.
    /// Controls how often nodes perform full state exchanges with peers.
    /// Lower values mean faster key propagation but more network traffic.
    #[serde(default = "default_push_pull_interval")]
    pub push_pull_interval: u64,

    /// Maximum number of join attempts (including the initial attempt).
    /// - `1` (default): try once, no retries — `join_retry_interval` is ignored.
    /// - `0`: unlimited retries (similar to serf-cli).
    /// - `N > 1`: try up to N times total (initial + N-1 retries).
    ///
    /// When retries are enabled, the node keeps re-resolving `peers` every
    /// `join_retry_interval` and joins any address that is not itself or an alive
    /// member. Only rounds in which the node has no alive peers count as attempts.
    #[serde(default = "default_join_max_attempts")]
    pub join_max_attempts: u32,

    /// Fixed interval (in seconds) between retry-join attempts.
    /// Only used when `join_max_attempts` != 1. Defaults to 5 seconds.
    #[serde(default = "default_join_retry_interval")]
    pub join_retry_interval: u64,

    /// How long a pooled rats-tls session to a serf peer may be reused, in seconds.
    /// Default 600. `0` disables reuse. Temporary until live reattest on these connections.
    #[serde(default = "default_rats_tls_pool_ttl")]
    pub rats_tls_pool_ttl: u64,

    /// Attest this node against its own `verify` config before starting serf, failing startup
    /// if rejected. Requires both `attest` and `verify`. Defaults to false.
    #[serde(default)]
    pub self_check: bool,

    /// Define how this node proves its identity when connecting to others, and how to verify
    /// the identity of remote peers.
    #[serde(flatten)]
    pub ra_args: RaArgsUnchecked,
}

fn default_peer_host() -> String {
    "0.0.0.0".into()
}

fn default_peer_port() -> u16 {
    8301
}

fn default_push_pull_interval() -> u64 {
    5
}

fn default_join_max_attempts() -> u32 {
    1
}

fn default_join_retry_interval() -> u64 {
    5
}

fn default_rats_tls_pool_ttl() -> u64 {
    crate::config::ra::DEFAULT_RATS_TLS_POOL_TTL_SECS
}

fn default_activation_delay() -> u64 {
    0
}

// Default: rotate self-generated OHTTP keys every 5 minutes.
const DEFAULT_SELF_GENERATED_KEY_ROTATION_INTERVAL_SECOND: u64 = 5 * 60;

impl Default for KeyArgs {
    fn default() -> Self {
        Self::SelfGenerated {
            rotation_interval: DEFAULT_SELF_GENERATED_KEY_ROTATION_INTERVAL_SECOND,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct CorsConfig {
    /// Allow origins for CORS, e.g. ["https://example.com", "https://app.example.com"]
    #[serde(default)]
    pub allow_origins: Vec<String>,

    /// Allow methods for CORS, e.g. ["GET", "POST", "OPTIONS"]
    #[serde(default)]
    pub allow_methods: Vec<String>,

    /// Allow headers for CORS, e.g. ["Content-Type", "Authorization"]
    #[serde(default)]
    pub allow_headers: Vec<String>,

    /// Expose headers for CORS, e.g. ["X-Custom-Header"]
    #[serde(default)]
    pub expose_headers: Vec<String>,

    /// Allow credentials for CORS
    #[serde(default)]
    pub allow_credentials: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct AllowNonTngTrafficRegexes(Vec<String>);

impl From<AllowNonTngTrafficRegexes> for DirectForwardRules {
    fn from(value: AllowNonTngTrafficRegexes) -> Self {
        Self(
            value
                .0
                .into_iter()
                .map(|s| DirectForwardRule { http_path: s })
                .collect(),
        )
    }
}
