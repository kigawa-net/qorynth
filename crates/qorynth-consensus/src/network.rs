//! In-process Raft network for tests and single-process clusters.

use std::{
    collections::HashMap,
    sync::{Arc, PoisonError, RwLock},
};

use openraft::{
    BasicNode, Raft, RaftNetwork, RaftNetworkFactory,
    error::{RPCError, RaftError, RemoteError, Unreachable},
    network::RPCOption,
    raft::{
        AppendEntriesRequest, AppendEntriesResponse, InstallSnapshotRequest,
        InstallSnapshotResponse, VoteRequest, VoteResponse,
    },
};
use qorynth_proto::NodeId;

use crate::types::TypeConfig;

type RpcError = RPCError<NodeId, BasicNode, RaftError<NodeId>>;

fn read<T>(lock: &RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Clone, Default)]
struct Rafts {
    inner: Arc<RwLock<HashMap<NodeId, Raft<TypeConfig>>>>,
}

/// Factory that routes Raft RPCs directly to peer `Raft` handles.
#[derive(Clone, Default)]
pub struct RegistryNetwork {
    rafts: Rafts,
}

impl RegistryNetwork {
    pub fn register(&self, id: NodeId, raft: Raft<TypeConfig>) {
        self.rafts
            .inner
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id, raft);
    }

    pub fn remove(&self, id: NodeId) {
        self.rafts
            .inner
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&id);
    }

    pub fn contains(&self, id: NodeId) -> bool {
        read(&self.rafts.inner).contains_key(&id)
    }
}

impl RaftNetworkFactory<TypeConfig> for RegistryNetwork {
    type Network = RegistryConnection;

    async fn new_client(&mut self, target: NodeId, _node: &BasicNode) -> Self::Network {
        RegistryConnection {
            rafts: self.rafts.clone(),
            target,
        }
    }
}

/// One logical connection to a peer node.
pub struct RegistryConnection {
    rafts: Rafts,
    target: NodeId,
}

impl RegistryConnection {
    fn raft(&self) -> Result<Raft<TypeConfig>, RpcError> {
        read(&self.rafts.inner)
            .get(&self.target)
            .cloned()
            .ok_or_else(|| {
                let error = std::io::Error::other(format!("node {} is not running", self.target));
                RPCError::Unreachable(Unreachable::new(&error))
            })
    }
}

impl RaftNetwork<TypeConfig> for RegistryConnection {
    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<TypeConfig>,
        _option: RPCOption,
    ) -> Result<AppendEntriesResponse<NodeId>, RpcError> {
        let raft = self.raft()?;
        raft.append_entries(rpc)
            .await
            .map_err(|error| RPCError::RemoteError(RemoteError::new(self.target, error)))
    }

    async fn install_snapshot(
        &mut self,
        _rpc: InstallSnapshotRequest<TypeConfig>,
        _option: RPCOption,
    ) -> Result<
        InstallSnapshotResponse<NodeId>,
        RPCError<NodeId, BasicNode, RaftError<NodeId, openraft::error::InstallSnapshotError>>,
    > {
        let error = std::io::Error::other("snapshot transfer is not used by the in-memory store");
        Err(RPCError::Unreachable(Unreachable::new(&error)))
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<NodeId>,
        _option: RPCOption,
    ) -> Result<VoteResponse<NodeId>, RpcError> {
        let raft = self.raft()?;
        raft.vote(rpc)
            .await
            .map_err(|error| RPCError::RemoteError(RemoteError::new(self.target, error)))
    }
}

impl std::fmt::Debug for RegistryConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegistryConnection")
            .field("target", &self.target)
            .finish()
    }
}

impl std::fmt::Debug for RegistryNetwork {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegistryNetwork").finish_non_exhaustive()
    }
}
