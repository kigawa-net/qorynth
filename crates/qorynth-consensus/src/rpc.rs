//! QUIC transport for Raft RPCs (`qorynth-raft/1`).
//!
//! Each RPC uses one bidirectional stream and one postcard-encoded message. The same
//! [`PeerEndpoint`] both dials peers and accepts their RPCs, so a node needs a single UDP
//! address for consensus traffic in addition to its data-plane endpoint.

use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::{Arc, PoisonError, RwLock},
    time::Duration,
};

use openraft::{
    BasicNode, Raft, RaftNetwork, RaftNetworkFactory,
    error::{InstallSnapshotError, RPCError, RaftError, Unreachable},
    network::RPCOption,
    raft::{
        AppendEntriesRequest, AppendEntriesResponse, InstallSnapshotRequest,
        InstallSnapshotResponse, VoteRequest, VoteResponse,
    },
};
use qorynth_proto::NodeId;
use qorynth_transport::{Alpn, AuthenticatedConnection, PeerEndpoint, TransportError};
use serde::{Deserialize, Serialize};
use tokio::{sync::Mutex, task::JoinHandle};

use crate::types::TypeConfig;

/// Upper bound for one encoded RPC or response.
const MAX_FRAME: usize = 32 * 1024 * 1024;

/// A Raft RPC sent between peers.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub enum RaftRpc {
    AppendEntries(AppendEntriesRequest<TypeConfig>),
    Vote(VoteRequest<NodeId>),
    InstallSnapshot(InstallSnapshotRequest<TypeConfig>),
}

/// The reply to a [`RaftRpc`].
#[derive(Debug, Deserialize, Serialize)]
pub enum RaftRpcResponse {
    AppendEntries(Result<AppendEntriesResponse<NodeId>, String>),
    Vote(Result<VoteResponse<NodeId>, String>),
    InstallSnapshot(Result<InstallSnapshotResponse<NodeId>, String>),
    /// The request could not be decoded.
    Error(String),
}

fn unreachable_error(error: impl std::error::Error + 'static) -> Unreachable {
    Unreachable::new(&error)
}

/// A `RaftNetworkFactory` that reaches peers over QUIC.
///
/// The peer map must contain the consensus address of every node this node may dial,
/// including learners that are about to be added.
#[derive(Clone)]
pub struct QuicNetwork {
    dial: PeerEndpoint,
    peers: Arc<RwLock<HashMap<NodeId, SocketAddr>>>,
    /// Connections usable in either direction. The RPC server inserts accepted connections
    /// here so a node that lost duplicate selection can still reach the peer.
    connections: SharedConnections,
}

/// Connection cache shared by a dialer and its RPC server.
pub(crate) type SharedConnections = Arc<Mutex<HashMap<NodeId, Arc<AuthenticatedConnection>>>>;

impl QuicNetwork {
    pub fn new(dial: PeerEndpoint, peers: impl IntoIterator<Item = (NodeId, SocketAddr)>) -> Self {
        Self {
            dial,
            peers: Arc::new(RwLock::new(peers.into_iter().collect())),
            connections: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Register or replace the consensus address of a peer.
    pub fn set_peer(&self, id: NodeId, addr: SocketAddr) {
        self.peers
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id, addr);
    }

    pub fn remove_peer(&self, id: NodeId) {
        self.peers
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&id);
    }

    pub(crate) fn shared_connections(&self) -> SharedConnections {
        self.connections.clone()
    }

    async fn connection(
        &self,
        target: NodeId,
    ) -> Result<Arc<AuthenticatedConnection>, TransportError> {
        if let Some(connection) = self.connections.lock().await.get(&target).cloned() {
            return Ok(connection);
        }
        let addr = self
            .peers
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&target)
            .copied()
            .ok_or_else(|| {
                TransportError::Authorization(format!("no consensus address for node {target}"))
            })?;
        match self.dial.connect_with_alpn(addr, target, Alpn::Raft).await {
            Ok(connection) => {
                let connection = Arc::new(connection);
                self.connections
                    .lock()
                    .await
                    .insert(target, connection.clone());
                Ok(connection)
            }
            // Both nodes dialed each other and the peer's connection won duplicate selection.
            // The server task registers it shortly; wait briefly for it to appear.
            Err(TransportError::DuplicatePeer(_)) => {
                for _ in 0..50 {
                    if let Some(connection) = self.connections.lock().await.get(&target).cloned() {
                        return Ok(connection);
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Err(TransportError::DuplicatePeer(target))
            }
            Err(error) => Err(error),
        }
    }

    async fn forget(&self, target: NodeId) {
        self.connections.lock().await.remove(&target);
    }

    async fn exchange(
        &self,
        target: NodeId,
        request: &RaftRpc,
    ) -> Result<RaftRpcResponse, TransportError> {
        let bytes = postcard::to_allocvec(request).map_err(|error| {
            TransportError::Authorization(format!("cannot encode Raft RPC: {error}"))
        })?;
        let connection = self.connection(target).await?;
        // A cached connection may have been closed remotely. Try once more with a fresh
        // handshake before reporting the peer unreachable.
        match self.exchange_on(&connection, &bytes).await {
            Ok(response) => Ok(response),
            Err(_) => {
                self.forget(target).await;
                let connection = self.connection(target).await?;
                self.exchange_on(&connection, &bytes).await
            }
        }
    }

    async fn exchange_on(
        &self,
        connection: &AuthenticatedConnection,
        bytes: &[u8],
    ) -> Result<RaftRpcResponse, TransportError> {
        let (mut send, mut recv) = connection.open_bi().await?;
        send.write_all(bytes).await.map_err(|error| {
            TransportError::Authorization(format!("cannot write Raft RPC: {error}"))
        })?;
        send.finish().map_err(|error| {
            TransportError::Authorization(format!("cannot finish Raft RPC: {error}"))
        })?;
        let response = recv.read_to_end(MAX_FRAME).await?;
        postcard::from_bytes(&response).map_err(|error| {
            TransportError::Authorization(format!("cannot decode Raft response: {error}"))
        })
    }
}

impl RaftNetworkFactory<TypeConfig> for QuicNetwork {
    type Network = QuicConnection;

    async fn new_client(&mut self, target: NodeId, _node: &BasicNode) -> Self::Network {
        QuicConnection {
            network: self.clone(),
            target,
        }
    }
}

/// One logical connection from this node to a Raft peer.
pub struct QuicConnection {
    network: QuicNetwork,
    target: NodeId,
}

impl QuicConnection {
    async fn call(&self, request: RaftRpc) -> Result<RaftRpcResponse, Unreachable> {
        self.network
            .exchange(self.target, &request)
            .await
            .map_err(unreachable_error)
    }
}

impl RaftNetwork<TypeConfig> for QuicConnection {
    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<TypeConfig>,
        _option: RPCOption,
    ) -> Result<AppendEntriesResponse<NodeId>, RPCError<NodeId, BasicNode, RaftError<NodeId>>> {
        match self.call(RaftRpc::AppendEntries(rpc)).await? {
            RaftRpcResponse::AppendEntries(Ok(response)) => Ok(response),
            RaftRpcResponse::AppendEntries(Err(message)) => Err(remote_error(self.target, message)),
            other => Err(RPCError::Unreachable(unreachable_error(unexpected(&other)))),
        }
    }

    async fn install_snapshot(
        &mut self,
        rpc: InstallSnapshotRequest<TypeConfig>,
        _option: RPCOption,
    ) -> Result<
        InstallSnapshotResponse<NodeId>,
        RPCError<NodeId, BasicNode, RaftError<NodeId, InstallSnapshotError>>,
    > {
        match self.call(RaftRpc::InstallSnapshot(rpc)).await? {
            RaftRpcResponse::InstallSnapshot(Ok(response)) => Ok(response),
            RaftRpcResponse::InstallSnapshot(Err(message)) => {
                Err(remote_install_error(self.target, message))
            }
            other => Err(RPCError::Unreachable(unreachable_error(unexpected(&other)))),
        }
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<NodeId>,
        _option: RPCOption,
    ) -> Result<VoteResponse<NodeId>, RPCError<NodeId, BasicNode, RaftError<NodeId>>> {
        match self.call(RaftRpc::Vote(rpc)).await? {
            RaftRpcResponse::Vote(Ok(response)) => Ok(response),
            RaftRpcResponse::Vote(Err(message)) => Err(remote_error(self.target, message)),
            other => Err(RPCError::Unreachable(unreachable_error(unexpected(&other)))),
        }
    }
}

impl std::fmt::Debug for QuicConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuicConnection")
            .field("target", &self.target)
            .finish()
    }
}

impl std::fmt::Debug for QuicNetwork {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuicNetwork").finish_non_exhaustive()
    }
}

fn remote_error(target: NodeId, message: String) -> RPCError<NodeId, BasicNode, RaftError<NodeId>> {
    // Remote Raft errors are not serializable; surface them as an unreachable peer so Raft
    // retries after a backoff.
    RPCError::Unreachable(unreachable_error(io::Error::other(format!(
        "raft peer {target} returned an error: {message}"
    ))))
}

fn remote_install_error(
    target: NodeId,
    message: String,
) -> RPCError<NodeId, BasicNode, RaftError<NodeId, InstallSnapshotError>> {
    RPCError::Unreachable(unreachable_error(io::Error::other(format!(
        "raft peer {target} returned an error: {message}"
    ))))
}

fn unexpected(response: &RaftRpcResponse) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("unexpected Raft response: {response:?}"),
    )
}

/// Serves Raft RPCs from peers over an endpoint that accepts [`Alpn::Raft`].
pub struct RaftRpcServer {
    handle: JoinHandle<()>,
}

impl RaftRpcServer {
    /// Accept connections until the endpoint closes.
    pub fn start(
        endpoint: PeerEndpoint,
        raft: Raft<TypeConfig>,
        connections: SharedConnections,
    ) -> Self {
        let handle = tokio::spawn(async move {
            loop {
                match endpoint.accept().await {
                    Ok(connection) => {
                        if connection.negotiated_alpn() != Alpn::Raft {
                            continue;
                        }
                        let peer = connection.peer_id();
                        let connection = Arc::new(connection);
                        connections
                            .lock()
                            .await
                            .entry(peer)
                            .or_insert_with(|| connection.clone());
                        let raft = raft.clone();
                        let connections = connections.clone();
                        tokio::spawn(async move {
                            serve_connection(connection, raft, peer, connections).await;
                        });
                    }
                    Err(TransportError::EndpointClosed) => break,
                    Err(_) => continue,
                }
            }
        });
        Self { handle }
    }

    /// Stop accepting new RPCs. In-flight handlers finish on their own.
    pub fn abort(&self) {
        self.handle.abort();
    }
}

impl Drop for RaftRpcServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

impl std::fmt::Debug for RaftRpcServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RaftRpcServer").finish_non_exhaustive()
    }
}

async fn serve_connection(
    connection: Arc<AuthenticatedConnection>,
    raft: Raft<TypeConfig>,
    peer: NodeId,
    connections: SharedConnections,
) {
    loop {
        let Ok((mut send, mut recv)) = connection.accept_bi().await else {
            break;
        };
        let raft = raft.clone();
        tokio::spawn(async move {
            let response = match recv.read_to_end(MAX_FRAME).await {
                Ok(bytes) => handle_request(&raft, &bytes).await,
                Err(error) => RaftRpcResponse::Error(error.to_string()),
            };
            if let Ok(bytes) = postcard::to_allocvec(&response)
                && send.write_all(&bytes).await.is_ok()
            {
                let _ = send.finish();
            }
        });
    }
    let mut map = connections.lock().await;
    if map
        .get(&peer)
        .is_some_and(|current| Arc::ptr_eq(current, &connection))
    {
        map.remove(&peer);
    }
}

async fn handle_request(raft: &Raft<TypeConfig>, bytes: &[u8]) -> RaftRpcResponse {
    match postcard::from_bytes::<RaftRpc>(bytes) {
        Ok(RaftRpc::AppendEntries(rpc)) => RaftRpcResponse::AppendEntries(
            raft.append_entries(rpc)
                .await
                .map_err(|error| error.to_string()),
        ),
        Ok(RaftRpc::Vote(rpc)) => {
            RaftRpcResponse::Vote(raft.vote(rpc).await.map_err(|error| error.to_string()))
        }
        Ok(RaftRpc::InstallSnapshot(rpc)) => RaftRpcResponse::InstallSnapshot(
            raft.install_snapshot(rpc)
                .await
                .map_err(|error| error.to_string()),
        ),
        Err(error) => RaftRpcResponse::Error(error.to_string()),
    }
}
