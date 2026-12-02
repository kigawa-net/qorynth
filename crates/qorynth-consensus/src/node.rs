//! Single-process membership node wiring storage, network, and Raft.

use std::{collections::BTreeMap, path::Path, sync::Arc, time::Duration};

use openraft::{
    BasicNode, Config, Raft, RaftMetrics, RaftStorage,
    error::{ClientWriteError, InitializeError, RaftError},
};
use qorynth_proto::{
    NodeId,
    auth::{AuthorizationEntry, AuthorizationSnapshot},
};

use crate::{
    network::RegistryNetwork,
    registry::AuthRegistry,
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
}

/// A running Raft member backed by a registry store.
pub struct MembershipNode {
    id: NodeId,
    raft: Raft<TypeConfig>,
    snapshots: Arc<dyn SnapshotSource>,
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
        let config = Arc::new(
            Config {
                cluster_name: "qorynth-membership".to_owned(),
                heartbeat_interval: 200,
                election_timeout_min: 1000,
                election_timeout_max: 2000,
                ..Default::default()
            }
            .validate()?,
        );
        let snapshots: Arc<dyn SnapshotSource> = Arc::new(store.clone());
        let (log_store, state_machine) = openraft::storage::Adaptor::new(store);
        let raft = Raft::new(id, config, network.clone(), log_store, state_machine).await?;
        network.register(id, raft.clone());
        Ok(Self {
            id,
            raft,
            snapshots,
        })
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

    /// Stop the Raft core task.
    pub async fn shutdown(&self) {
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
