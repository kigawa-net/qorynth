//! Single-process membership node wiring storage, network, and Raft.

use std::{collections::BTreeMap, net::SocketAddr, path::Path, sync::Arc, time::Duration};

use openraft::{
    BasicNode, Config, Raft, RaftMetrics, RaftNetworkFactory, RaftStorage,
    error::{ClientWriteError, InitializeError, RaftError},
};
use qorynth_proto::{
    NodeId,
    auth::{AuthorizationEntry, AuthorizationSnapshot},
};
use qorynth_transport::PeerEndpoint;

use crate::{
    network::RegistryNetwork,
    registry::AuthRegistry,
    rpc::{QuicNetwork, RaftRpcServer},
    store::MemoryStore,
    store_redb::RedbStore,
    types::{MembershipCommand, MembershipResponse, TypeConfig},
};

/// Read access to the committed authorization snapshot.
pub trait SnapshotSource: Send + Sync + 'static {
    fn snapshot(&self) -> AuthorizationSnapshot;
}

/// Errors from operating the membership node.
#[derive(Debug, thiserror::Error)]
pub enum ConsensusError {
    #[error("raft initialization failed: {0}")]
    Initialize(#[from] RaftError<NodeId, InitializeError<NodeId, BasicNode>>),
    #[error("raft write failed: {0}")]
    Write(#[from] RaftError<NodeId, ClientWriteError<NodeId, BasicNode>>),
    #[error("membership operation timed out: {0}")]
    Timeout(String),
    #[error("not the cluster leader (leader is {0:?})")]
    NotLeader(Option<NodeId>),
    #[error("cannot remove the last voter of the cluster")]
    LastVoter,
}

/// A running Raft member backed by a registry store.
pub struct MembershipNode {
    id: NodeId,
    raft: Raft<TypeConfig>,
    snapshots: Arc<dyn SnapshotSource>,
    server: Option<RaftRpcServer>,
    quic: Option<QuicNetwork>,
}

impl MembershipNode {
    /// Start Raft over an arbitrary store and register it on the in-process network.
    pub async fn start<S>(
        id: NodeId,
        store: S,
        network: &RegistryNetwork,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>>
    where
        S: RaftStorage<TypeConfig> + SnapshotSource + Clone,
    {
        let node = Self::start_raft(id, store, network.clone(), Self::default_config()).await?;
        network.register(id, node.raft.clone());
        Ok(node)
    }

    /// Raft configuration used by the start helpers.
    pub fn default_config() -> Config {
        Config {
            cluster_name: "qorynth-membership".to_owned(),
            heartbeat_interval: 200,
            election_timeout_min: 1000,
            election_timeout_max: 2000,
            ..Default::default()
        }
    }

    /// Start Raft over an arbitrary store and network backend.
    async fn start_raft<S, N>(
        id: NodeId,
        store: S,
        network: N,
        config: Config,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>>
    where
        S: RaftStorage<TypeConfig> + SnapshotSource + Clone,
        N: RaftNetworkFactory<TypeConfig>,
    {
        let config = Arc::new(config.validate()?);
        let snapshots: Arc<dyn SnapshotSource> = Arc::new(store.clone());
        let (log_store, state_machine) = openraft::storage::Adaptor::new(store);
        let raft = Raft::new(id, config, network, log_store, state_machine).await?;
        Ok(Self {
            id,
            raft,
            snapshots,
            server: None,
            quic: None,
        })
    }

    /// Start a durable member that exchanges Raft RPCs with peers over QUIC.
    ///
    /// `endpoint` must accept [`qorynth_transport::Alpn::Raft`] and trust every node in
    /// `peers`. RPCs arriving on the endpoint are served until the node is shut down.
    pub async fn start_quic<S>(
        id: NodeId,
        store: S,
        endpoint: &PeerEndpoint,
        peers: impl IntoIterator<Item = (NodeId, SocketAddr)>,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>>
    where
        S: RaftStorage<TypeConfig> + SnapshotSource + Clone,
    {
        Self::start_quic_with_config(id, store, endpoint, peers, Self::default_config()).await
    }

    /// Start a QUIC member with an explicit Raft configuration (for snapshot thresholds
    /// and other deployment tuning).
    pub async fn start_quic_with_config<S>(
        id: NodeId,
        store: S,
        endpoint: &PeerEndpoint,
        peers: impl IntoIterator<Item = (NodeId, SocketAddr)>,
        config: Config,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>>
    where
        S: RaftStorage<TypeConfig> + SnapshotSource + Clone,
    {
        let network = QuicNetwork::new(endpoint.clone(), peers);
        let connections = network.shared_connections();
        let mut node = Self::start_raft(id, store, network.clone(), config).await?;
        node.server = Some(RaftRpcServer::start(
            endpoint.clone(),
            node.raft.clone(),
            connections,
        ));
        node.quic = Some(network);
        Ok(node)
    }

    /// Register or replace a peer's consensus address for outgoing Raft RPCs.
    ///
    /// Returns `false` when this node does not use QUIC transport (in-process network).
    pub fn set_raft_peer(&self, id: NodeId, addr: SocketAddr) -> bool {
        if let Some(network) = &self.quic {
            network.set_peer(id, addr);
            true
        } else {
            false
        }
    }

    /// Forget a peer's consensus address. Returns `false` without QUIC transport.
    pub fn remove_raft_peer(&self, id: NodeId) -> bool {
        if let Some(network) = &self.quic {
            network.remove_peer(id);
            true
        } else {
            false
        }
    }

    /// Start an in-memory member with the given initial snapshot.
    pub async fn start_memory(
        id: NodeId,
        initial: AuthorizationSnapshot,
        network: &RegistryNetwork,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        Self::start(id, MemoryStore::new(AuthRegistry::new(initial)), network).await
    }

    /// Start a durable member backed by a redb file.
    pub async fn start_persistent(
        id: NodeId,
        path: impl AsRef<Path>,
        initial: AuthorizationSnapshot,
        network: &RegistryNetwork,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let store = RedbStore::open(path, initial)?;
        Self::start(id, store, network).await
    }

    pub fn id(&self) -> NodeId {
        self.id
    }

    pub fn raft(&self) -> &Raft<TypeConfig> {
        &self.raft
    }

    /// Bootstrap the cluster with this node as the only voter.
    pub async fn initialize_single(
        &self,
    ) -> Result<(), RaftError<NodeId, InitializeError<NodeId, BasicNode>>> {
        let mut members = BTreeMap::new();
        members.insert(self.id, BasicNode::default());
        self.raft.initialize(members).await
    }

    /// Add a learner node to the cluster.
    pub async fn add_learner(
        &self,
        id: NodeId,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        self.raft
            .add_learner(id, BasicNode::default(), true)
            .await?;
        Ok(())
    }

    /// Promote a learner to voter.
    pub async fn change_membership(
        &self,
        voters: impl IntoIterator<Item = NodeId>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        self.raft.change_membership(voters, false).await?;
        Ok(())
    }

    /// Current voter IDs from the latest known membership config.
    pub fn voter_ids(&self) -> Vec<NodeId> {
        self.metrics()
            .membership_config
            .membership()
            .voter_ids()
            .collect()
    }

    /// Whether `id` is a known member (voter or learner) of the cluster.
    pub fn is_member(&self, id: NodeId) -> bool {
        self.metrics()
            .membership_config
            .membership()
            .get_node(&id)
            .is_some()
    }

    /// Ensure `id` becomes a voter of the cluster.
    ///
    /// Must be called on the leader. Adds `id` as a learner when it is not a member
    /// yet, waits until its replication catches up with the leader's last log, then
    /// promotes it with a membership change. Returns `true` when the voter set changed.
    ///
    /// Fails fast with [`ConsensusError::NotLeader`] when this node loses leadership.
    /// Transition conflicts (`InProgress`) are retried until `timeout`.
    pub async fn ensure_voter(
        &self,
        id: NodeId,
        timeout: Duration,
    ) -> Result<bool, ConsensusError> {
        use openraft::error::{ChangeMembershipError, ClientWriteError, RaftError};

        const POLL: Duration = Duration::from_millis(25);
        let deadline = tokio::time::Instant::now() + timeout;
        let expired = || tokio::time::Instant::now() >= deadline;

        let check_leader = |metrics: &RaftMetrics<NodeId, BasicNode>| {
            if metrics.current_leader == Some(self.id) {
                Ok(())
            } else {
                Err(ConsensusError::NotLeader(metrics.current_leader))
            }
        };
        let is_in_progress = |error: &RaftError<NodeId, ClientWriteError<NodeId, BasicNode>>| {
            matches!(
                error,
                RaftError::APIError(ClientWriteError::ChangeMembershipError(
                    ChangeMembershipError::InProgress(_)
                ))
            )
        };

        if self.voter_ids().contains(&id) {
            return Ok(false);
        }

        if !self.is_member(id) {
            loop {
                check_leader(&self.metrics())?;
                match self.raft.add_learner(id, BasicNode::default(), true).await {
                    Ok(_) => break,
                    Err(error) if is_in_progress(&error) => {
                        if expired() {
                            return Err(ConsensusError::Timeout(format!(
                                "add learner {id} did not finish"
                            )));
                        }
                        tokio::time::sleep(POLL).await;
                    }
                    Err(error) => return Err(ConsensusError::Write(error)),
                }
            }
        }

        // Wait until the learner replicates the leader's last log entry.
        loop {
            let metrics = self.metrics();
            check_leader(&metrics)?;
            let caught_up = match (
                metrics.last_log_index,
                metrics
                    .replication
                    .as_ref()
                    .and_then(|replication| replication.get(&id).copied())
                    .flatten(),
            ) {
                // No log entries exist yet, or the learner already matched the last one.
                (None, _) => true,
                (Some(last), Some(matched)) => matched.index >= last,
                _ => false,
            };
            if caught_up {
                break;
            }
            if expired() {
                return Err(ConsensusError::Timeout(format!(
                    "learner {id} did not catch up"
                )));
            }
            tokio::time::sleep(POLL).await;
        }

        let mut voters = self.voter_ids();
        if !voters.contains(&id) {
            voters.push(id);
        }
        loop {
            check_leader(&self.metrics())?;
            match self.raft.change_membership(voters.clone(), false).await {
                Ok(_) => return Ok(true),
                Err(error) if is_in_progress(&error) => {
                    if expired() {
                        return Err(ConsensusError::Timeout(format!(
                            "promoting {id} to voter did not finish"
                        )));
                    }
                    tokio::time::sleep(POLL).await;
                }
                Err(error) => return Err(ConsensusError::Write(error)),
            }
        }
    }

    /// Ensure `id` is no longer a voter of the cluster.
    ///
    /// Must be called on the leader. Returns `true` when the voter set changed.
    /// Removing the local node steps the leader down once the change commits.
    ///
    /// Fails with [`ConsensusError::LastVoter`] when `id` is the only voter and with
    /// [`ConsensusError::NotLeader`] when this node loses leadership. Transition
    /// conflicts (`InProgress`) are retried until `timeout`.
    pub async fn ensure_removed(
        &self,
        id: NodeId,
        timeout: Duration,
    ) -> Result<bool, ConsensusError> {
        use openraft::error::{ChangeMembershipError, ClientWriteError, RaftError};

        const POLL: Duration = Duration::from_millis(25);
        let deadline = tokio::time::Instant::now() + timeout;
        let expired = || tokio::time::Instant::now() >= deadline;

        let check_leader = |metrics: &RaftMetrics<NodeId, BasicNode>| {
            if metrics.current_leader == Some(self.id) {
                Ok(())
            } else {
                Err(ConsensusError::NotLeader(metrics.current_leader))
            }
        };
        let is_in_progress = |error: &RaftError<NodeId, ClientWriteError<NodeId, BasicNode>>| {
            matches!(
                error,
                RaftError::APIError(ClientWriteError::ChangeMembershipError(
                    ChangeMembershipError::InProgress(_)
                ))
            )
        };

        let current = self.voter_ids();
        if !current.contains(&id) {
            return Ok(false);
        }
        if current.len() <= 1 {
            return Err(ConsensusError::LastVoter);
        }
        let voters: Vec<NodeId> = current.into_iter().filter(|voter| *voter != id).collect();
        loop {
            check_leader(&self.metrics())?;
            match self.raft.change_membership(voters.clone(), false).await {
                Ok(_) => return Ok(true),
                Err(error) if is_in_progress(&error) => {
                    if expired() {
                        return Err(ConsensusError::Timeout(format!(
                            "removing {id} from voters did not finish"
                        )));
                    }
                    tokio::time::sleep(POLL).await;
                }
                Err(error) => return Err(ConsensusError::Write(error)),
            }
        }
    }

    pub async fn add_member(
        &self,
        entry: AuthorizationEntry,
    ) -> Result<MembershipResponse, ConsensusError> {
        let response = self
            .raft
            .client_write(MembershipCommand::Add(entry))
            .await?;
        Ok(response.data)
    }

    pub async fn revoke(&self, node_id: NodeId) -> Result<MembershipResponse, ConsensusError> {
        let response = self
            .raft
            .client_write(MembershipCommand::Revoke { node_id, log_id: 0 })
            .await?;
        Ok(response.data)
    }

    /// Last committed authorization snapshot known to this node.
    pub fn snapshot(&self) -> AuthorizationSnapshot {
        self.snapshots.snapshot()
    }

    /// Stop serving Raft RPCs and the Raft core task.
    pub async fn shutdown(&self) {
        if let Some(server) = &self.server {
            server.abort();
        }
        let _ = self.raft.shutdown().await;
    }

    pub fn metrics(&self) -> RaftMetrics<NodeId, BasicNode> {
        self.raft.metrics().borrow().clone()
    }

    pub fn current_leader(&self) -> Option<NodeId> {
        self.metrics().current_leader
    }

    /// Poll until the state machine has applied at least `log_id`.
    pub async fn wait_applied(&self, log_id: u64, timeout: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + timeout;
        while tokio::time::Instant::now() < deadline {
            if self.snapshot().log_id >= log_id {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        false
    }
}

impl std::fmt::Debug for MembershipNode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MembershipNode")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}
