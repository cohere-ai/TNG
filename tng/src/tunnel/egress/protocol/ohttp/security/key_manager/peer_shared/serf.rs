use crate::config::egress::PeerSharedArgs;
use crate::error::TngError;
use crate::tunnel::egress::protocol::ohttp::security::key_manager::peer_shared::key_exchange_layer::KeyExchangeLayer;
use crate::tunnel::egress::protocol::ohttp::security::key_manager::peer_shared::memberlist_rats_tls::RatsTls;
use crate::tunnel::egress::protocol::ohttp::security::key_manager::peer_shared::runtime::InstrumentedRuntime;
use crate::tunnel::egress::protocol::ohttp::security::key_manager::self_generated::SelfGeneratedKeyManager;
use crate::tunnel::egress::protocol::ohttp::security::key_manager::KeyInfo;
use crate::tunnel::ohttp::key_config::PublicKeyData;
use crate::tunnel::utils::runtime::TokioRuntime;
use crate::tunnel::utils::runtime::supervised_task::SupervisedTaskResult;
use tokio::task::JoinHandle;

use anyhow::{anyhow, Context};
use futures::StreamExt;
use serf::delegate::CompositeDelegate;
use serf::net::hostaddr::Host;
use serf::net::resolver::socket_addr::SocketAddrResolver;
use serf::net::{HostAddr, NetTransport, NetTransportOptions, NodeId};
use serf::types::{MaybeResolvedAddress, MemberStatus};
use serf::{MemberlistOptions, Options};
use uuid::Uuid;

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::ops::Deref;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::RwLock;

use crate::tunnel::ra_context::RaContext;
use crate::tunnel::service_metrics::AttestationMetrics;
use crate::tunnel::utils::file_watcher::FileWatcher;
use std::path::Path;

pub struct PeerSharedKeyManager {
    pub(super) inner: Arc<PeerSharedKeyManagerInner>,
    serf: Arc<SerfGracefulShutdown>,
    #[allow(unused)]
    peers_file_watch_task: Option<JoinHandle<SupervisedTaskResult<()>>>,
    #[allow(unused)]
    retry_join_task: Option<JoinHandle<SupervisedTaskResult<()>>>,
}

type InstrumentedTokioRuntime = InstrumentedRuntime<serf::agnostic::tokio::TokioRuntime>;

type SerfTransport = NetTransport<
    NodeId,
    SocketAddrResolver<InstrumentedTokioRuntime>,
    KeyExchangeLayer<RatsTls<InstrumentedTokioRuntime>>,
    InstrumentedTokioRuntime,
>;

type SerfDelegate = CompositeDelegate<NodeId, SocketAddr>;

type Serf = serf::Serf<SerfTransport, SerfDelegate>;

pub struct PeerSharedKeyManagerInner {
    pub(super) inner_key_manager: SelfGeneratedKeyManager,
    pub(super) keys_from_peers: RwLock<HashMap<PublicKeyData, KeyInfo>>,
}

impl PeerSharedKeyManager {
    pub async fn new(
        runtime: TokioRuntime,
        peer_shared: PeerSharedArgs,
        attestation_metrics: AttestationMetrics,
    ) -> Result<Self, TngError> {
        if peer_shared.join_max_attempts != 1 && peer_shared.join_retry_interval == 0 {
            return Err(TngError::InvalidParameter(anyhow!(
                "join_retry_interval must be > 0 when join_max_attempts is not 1"
            )));
        }

        // Step 1: Initialize internal key state
        let inner = Arc::new(PeerSharedKeyManagerInner {
            inner_key_manager: SelfGeneratedKeyManager::new_with_auto_refresh(
                runtime.clone(),
                peer_shared.rotation_interval,
                peer_shared.activation_delay,
            )
            .await?,
            keys_from_peers: Default::default(),
        });

        // Step 2: Initialize Serf node and network transport.
        // The exchange layer holds a reference to `inner` so it can read own keys
        // and merge peer keys directly during TCP push-pull connections.
        let (serf, _node_id_str) =
            Self::setup_serf(&runtime, &peer_shared, inner.clone(), attestation_metrics).await?;

        // Step 3: Join cluster via static peers and optional file
        let (peers_file_watch_task, retry_join_task) =
            Self::spawn_cluster_join_tasks(&runtime, &serf, &peer_shared).await?;

        Ok(Self {
            inner,
            serf,
            peers_file_watch_task,
            retry_join_task,
        })
    }

    /// Sets up the Serf instance with proper options and networking.
    async fn setup_serf(
        runtime: &TokioRuntime,
        peer_shared: &PeerSharedArgs,
        inner: Arc<PeerSharedKeyManagerInner>,
        attestation_metrics: AttestationMetrics,
    ) -> Result<(Arc<SerfGracefulShutdown>, String), TngError> {
        let memberlist_opts = MemberlistOptions::lan()
            .with_push_pull_interval(Duration::from_secs(peer_shared.push_pull_interval));
        let opts = Options::new().with_memberlist_options(memberlist_opts);
        let node_id_str = Uuid::new_v4().to_string();
        let node_id = NodeId::<255>::new(&node_id_str)
            .with_context(|| format!("invalid node id {node_id_str}"))
            .map_err(TngError::InvalidParameter)?;
        tracing::info!(
            ?node_id,
            "Launching peer shared key manager with serf protocol"
        );
        let ra_args = peer_shared.ra_args.clone().into_checked()?;
        let ra_context = Arc::new(
            RaContext::from_ra_args_with_metrics(&ra_args, attestation_metrics.clone(), runtime)
                .await
                .map_err(TngError::InvalidParameter)?,
        );
        if peer_shared.self_check {
            ra_context
                .self_check()
                .await
                .context("peer_shared attestation self-check failed")
                .map_err(TngError::InvalidParameter)?;
        }
        let net_opts =
            NetTransportOptions::<_, SocketAddrResolver<InstrumentedTokioRuntime>, _>::with_stream_layer_options(
                node_id,
                ((ra_context, runtime.clone(), Duration::from_secs(peer_shared.rats_tls_pool_ttl)), inner),
            )
            .with_bind_addresses(
                [{
                    let addr = format!("{}:{}", peer_shared.host, peer_shared.port);
                    std::net::SocketAddr::from_str(&addr)
                        .with_context(|| format!("invalid address {addr}"))
                        .map_err(TngError::InvalidParameter)?
                }]
                .into_iter()
                .collect(),
            );

        let serf = Serf::new(net_opts, opts)
            .await
            .map_err(|error| TngError::SerfCrateError(anyhow!(error)))?;

        let graceful_serf = Arc::new(SerfGracefulShutdown::new(serf, runtime.clone()));

        Ok((graceful_serf, node_id_str))
    }

    /// Handles joining the Serf cluster using both static peers and file-based dynamic peers.
    async fn spawn_cluster_join_tasks(
        runtime: &TokioRuntime,
        serf: &Arc<SerfGracefulShutdown>,
        peer_shared: &PeerSharedArgs,
    ) -> Result<
        (
            Option<JoinHandle<SupervisedTaskResult<()>>>,
            Option<JoinHandle<SupervisedTaskResult<()>>>,
        ),
        TngError,
    > {
        // First, join using static peers
        if !peer_shared.peers.is_empty() {
            if let Err(e) = join_serf_cluster(serf.as_ref(), &peer_shared.peers).await {
                tracing::warn!(error = ?e, "Failed to join some static peers");
            }
        }

        // If peers_file is configured, start monitoring it for changes
        let peers_file_watch_task = if let Some(peers_file) = &peer_shared.peers_file {
            let peers_file_path = peers_file.clone();

            // Load initial peers from file and join if any
            if let Ok(file_peers) = load_peers_from_file(&peers_file_path).await {
                // Join using peers from file
                if let Err(e) = join_serf_cluster(serf, &file_peers).await {
                    tracing::warn!(error = ?e, "Some peers from file failed to join, continuing...");
                }
            }

            // Start file watcher to monitor peers file changes
            let serf_weak_for_watcher = Arc::downgrade(serf);

            let peers_file_path_for_watcher = Path::new(&peers_file_path).to_path_buf();

            let mut file_watcher = FileWatcher::new(peers_file_path_for_watcher.clone())
                .map_err(|e| TngError::WatchFileFailed(peers_file_path_for_watcher.clone(), e))?;

            let watch_task = runtime.spawn_supervised_task_current_span(async move {
                    while let Some(result) = file_watcher.recv().await {
                        match result {
                            Ok(()) => {
                                tracing::info!(peers_file = ?peers_file_path_for_watcher, "Peers file changed, reloading and joining new peers");

                                match load_peers_from_file(&peers_file_path_for_watcher.to_string_lossy()).await {
                                    Ok(new_peers) => {
                                        tracing::info!(peers_count = new_peers.len(), "Loaded peers from file");

                                        // Join using newly loaded peers
                                        let Some(serf_clone) = serf_weak_for_watcher.upgrade() else {
                                            tracing::debug!(
                                                "stop watching peers file since serf has been dropped"
                                            );
                                            break;
                                        };

                                        if let Err(e) = join_serf_cluster(&serf_clone, &new_peers).await {
                                            tracing::warn!(error = ?e, "Some peers from file failed to join, continuing...");
                                        }
                                    }
                                    Err(error) => {
                                        tracing::error!(
                                            peers_file = ?peers_file_path_for_watcher,
                                            ?error,
                                            "Failed to load peers from updated file"
                                        );
                                    }
                                }
                            }
                            Err(error) => {
                                tracing::error!(
                                    peers_file = ?peers_file_path_for_watcher,
                                    ?error,
                                    "Internal error in peers file watcher"
                                );
                            }
                        }
                    }

                    tracing::info!(peers_file = ?peers_file_path_for_watcher, "Peers file watcher stopped");
                });
            Some(watch_task)
        } else {
            None
        };

        // Spawn retry-join task when join_max_attempts != 1 and there are static
        // peers to retry against.
        // join_max_attempts: 1 = single attempt (default), 0 = unlimited, N>1 = N total.
        // The initial join above counts as attempt 1; retries start from attempt 2.
        let retry_join_task = if peer_shared.join_max_attempts != 1 && !peer_shared.peers.is_empty()
        {
            let serf_weak = Arc::downgrade(serf);
            let peers = peer_shared.peers.clone();
            let max_attempts = peer_shared.join_max_attempts;
            let interval = Duration::from_secs(peer_shared.join_retry_interval);
            Some(runtime.spawn_supervised_task_current_span(async move {
                let mut attempt: u32 = 1; // initial join was attempt 1

                // Keeps running after joining so that sub-clusters formed by partial
                // join failures still merge once a non-member peer shows up in DNS.
                loop {
                    tokio::time::sleep(interval).await;

                    let Some(serf_ref) = serf_weak.upgrade() else {
                        tracing::debug!("Serf dropped, stopping retry-join task");
                        break;
                    };

                    if alive_member_addrs(&serf_ref).await.len() <= 1 {
                        attempt = attempt.saturating_add(1);
                        if max_attempts > 1 && attempt > max_attempts {
                            tracing::warn!(
                                max_attempts,
                                "Retry-join: exhausted max attempts without joining"
                            );
                            break;
                        }
                        tracing::debug!(attempt, "Retry-join: no peers yet, retrying");
                    }

                    if let Err(e) = join_serf_cluster(&serf_ref, &peers).await {
                        tracing::warn!(
                            attempt,
                            error = ?e,
                            "Retry-join: failed, will retry"
                        );
                    }
                }
            }))
        } else {
            None
        };

        Ok((peers_file_watch_task, retry_join_task))
    }
}

async fn resolve_peer_addresses(addr: &String) -> Result<Vec<SocketAddr>, TngError> {
    let host_addr = HostAddr::from_str(addr)
        .with_context(|| format!("Invalid peer address: {addr}"))
        .map_err(TngError::InvalidParameter)?;
    let port = host_addr
        .port()
        .context("Missing port in peer address")
        .map_err(TngError::InvalidParameter)?;
    let host = host_addr.host();
    let socket_addrs = match host {
        Host::Ip(ip) => vec![SocketAddr::new(*ip, port)],
        Host::Domain(name) => {
            // Finally, try to find the socket addr locally
            serf::agnostic::net::ToSocketAddrs::<serf::agnostic::tokio::TokioRuntime>::to_socket_addrs(&(
                name.as_str(),
                port,
            ))
            .await.with_context(||format!("failed to resolve {}", name)).map_err(TngError::InvalidParameter)?.collect()
        }
    };
    Ok(socket_addrs)
}

/// Whether `addr` points at this node. Serf may bind `0.0.0.0` and advertise a single
/// interface IP, so loopback on our own port is treated as self too.
fn is_local_addr(addr: &SocketAddr, local: &SocketAddr) -> bool {
    addr.port() == local.port()
        && (addr.ip() == local.ip() || addr.ip().is_loopback() || addr.ip().is_unspecified())
}

/// Addresses of alive members, including this node. Failed and left members linger for
/// up to 24h and their addresses may be reused by new nodes, so they are excluded.
async fn alive_member_addrs(serf: &Serf) -> HashSet<SocketAddr> {
    serf.members()
        .await
        .iter()
        .filter(|member| *member.status() == MemberStatus::Alive)
        .map(|member| *member.node().address())
        .collect()
}

/// Joins the Serf cluster via a list of peer addresses, skipping addresses of this node
/// and of alive members so that no attested handshake is wasted on them.
/// Succeeds if at least one join succeeds or if there was nothing new to dial.
async fn join_serf_cluster(serf: &Serf, peers: &[String]) -> Result<(), TngError> {
    let local_addr = *serf.local_member().await.node().address();
    let member_addrs = alive_member_addrs(serf).await;

    let mut any_attempted = false;
    let mut any_joined = false;

    for peer in peers.iter() {
        tracing::debug!(peer, "Attempting to join Serf cluster");

        let socket_addrs: Vec<_> = match resolve_peer_addresses(peer).await {
            Ok(addrs) => addrs
                .into_iter()
                .filter(|addr| !is_local_addr(addr, &local_addr) && !member_addrs.contains(addr))
                .collect(),
            Err(e) => {
                tracing::warn!(peer, error = ?e, "Failed to resolve peer address, skipping");
                any_attempted = true;
                continue;
            }
        };

        if socket_addrs.is_empty() {
            tracing::debug!(
                peer,
                "Peer resolved only to self or alive members, skipping"
            );
            continue;
        }
        any_attempted = true;

        // Attempt to join the cluster using every resolved socket address for this host.
        // Since a hostname (e.g., via DNS) may resolve to multiple IPs (A/AAAA records),
        // we try each one to maximize the chance of successful connectivity.
        // It's sufficient to successfully join via at least one address.
        let count_success = futures::stream::iter(socket_addrs).filter_map(|socket_addr| async move {
            tracing::debug!(
                ?peer,
                resolved_address = %socket_addr,
                "Attempting to join serf cluster using resolved socket address"
            );

            match serf.join(MaybeResolvedAddress::resolved(socket_addr), false).await {
                Ok(_) => {
                    tracing::info!(
                        ?peer,
                        via = %socket_addr,
                        "Successfully joined serf cluster via resolved address"
                    );
                    Some(())
                }
                Err(error) => {
                    tracing::warn!(
                        ?peer,
                        failed_address = %socket_addr,
                        ?error,
                        "Failed to join serf cluster via this address, will try next if available"
                    );
                    None
                }
            }
        }).count().await;

        if count_success > 0 {
            any_joined = true;
        } else {
            tracing::warn!(peer, "Failed to join via any address of this peer");
        }
    }

    if any_joined || !any_attempted {
        Ok(())
    } else {
        Err(TngError::SerfCrateError(anyhow!("Failed to join any peer")))
    }
}

/// Loads peer list from JSON file.
async fn load_peers_from_file(path: &str) -> Result<Vec<String>, anyhow::Error> {
    let content = tokio::fs::read_to_string(path)
        .await
        .with_context(|| format!("Failed to read peers file: {path}"))?;
    serde_json::from_str(&content)
        .with_context(|| format!("Failed to parse peers file as JSON: {path}"))
}

struct SerfGracefulShutdown {
    serf: Option<Serf>,
    runtime: TokioRuntime,
}

impl SerfGracefulShutdown {
    fn new(serf: Serf, runtime: TokioRuntime) -> Self {
        Self {
            serf: Some(serf),
            runtime,
        }
    }
}

impl Deref for SerfGracefulShutdown {
    type Target = Serf;

    fn deref(&self) -> &Self::Target {
        #[allow(clippy::unwrap_used)]
        self.serf.as_ref().unwrap()
    }
}

impl Drop for SerfGracefulShutdown {
    fn drop(&mut self) {
        if let Some(serf) = self.serf.take() {
            tracing::info!("Start leaving the serf cluster");

            self.runtime
                .spawn_unsupervised_task_current_span(async move {
                    match serf.leave().await {
                        Ok(()) => {
                            let _ = serf.shutdown().await;
                            tracing::info!("Left the serf cluster gracefully");
                        }
                        Err(error) => {
                            tracing::error!(?error, "Failed to leave the serf cluster gracefully");
                            let _ = serf.shutdown().await;
                        }
                    }
                });
        }
    }
}

impl Drop for PeerSharedKeyManager {
    fn drop(&mut self) {
        if let Some(task) = self.peers_file_watch_task.take() {
            task.abort();
        }
        if let Some(task) = self.retry_join_task.take() {
            task.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::is_local_addr;
    use memberlist::tests::{next_socket_addr_v4, run, state::reset_nodes_then_push_pull};
    use serf::agnostic::tokio::TokioRuntime;
    use serf::net::resolver::socket_addr::SocketAddrResolver;
    use serf::net::stream_layer::tcp::Tcp;
    use serf::net::{NetTransport, NetTransportOptions, NodeId};
    use serf::transport::{Node, Transport};
    use serf::MemberlistOptions;
    use std::net::SocketAddr;

    type TcpTransport =
        NetTransport<NodeId, SocketAddrResolver<TokioRuntime>, Tcp<TokioRuntime>, TokioRuntime>;

    async fn tcp_transport(id: &str) -> TcpTransport {
        let mut opts =
            NetTransportOptions::<NodeId, _, Tcp<TokioRuntime>>::with_stream_layer_options(
                NodeId::new(id).unwrap(),
                (),
            );
        opts.add_bind_address(next_socket_addr_v4(0));
        NetTransport::new(opts).await.unwrap()
    }

    /// Reaping dead peers used to leave memberlist-core's node index stale, so the next
    /// push/pull panicked and stopped the periodic state sync. Fixed by deps/memberlist-core.
    #[test]
    fn test_memberlist_push_pull_after_reaping_dead_nodes() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        run(|fut| runtime.block_on(fut), async {
            let t1 = tcp_transport("reset-push-pull-1").await;
            let t2 = tcp_transport("reset-push-pull-2").await;
            // Peers that leave, as in a scale-down. Nothing listens at their addresses.
            let port = t1.advertise_address().port();
            let dead = (0..3)
                .map(|i| {
                    let addr: SocketAddr = format!("127.0.1.{}:{port}", 200 + i).parse().unwrap();
                    Node::new(NodeId::new(format!("dead-{i}")).unwrap(), addr)
                })
                .collect();
            reset_nodes_then_push_pull(
                t1,
                MemberlistOptions::lan(),
                t2,
                MemberlistOptions::lan(),
                dead,
            )
            .await;
        });
    }

    #[test]
    fn test_is_local_addr() {
        let local: SocketAddr = "10.0.0.5:8301".parse().unwrap();
        for (addr, expected) in [
            ("10.0.0.5:8301", true),
            ("127.0.0.1:8301", true),
            ("0.0.0.0:8301", true),
            ("10.0.0.5:8302", false),
            ("10.0.0.6:8301", false),
        ] {
            assert_eq!(
                is_local_addr(&addr.parse().unwrap(), &local),
                expected,
                "{addr}"
            );
        }
    }
}
