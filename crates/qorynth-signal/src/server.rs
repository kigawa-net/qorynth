//! Signaling server: record registry, observation, connect/accept relay over mTLS QUIC.

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::BytesMut;
use qorynth_proto::{
    ClientMsg, FrameError, NodeId, ProtocolConfig, RejectReason, ServerMsg, SignatureError,
    SignedAccept, SignedConnect, SyncMsg,
    auth::{AuthorizationSnapshot, MemberStatus},
    decode_frame, encode_frame, verify_accept, verify_connect,
};
use qorynth_transport::{
    Alpn, AuthenticatedConnection, PeerEndpoint, PeerEndpointConfig, RecvStream, SendStream,
    TransportError, VarInt,
};
use thiserror::Error;
use tokio::{sync::mpsc, task::JoinSet, time::timeout};

use crate::{
    RateLimitConfig, RateLimiter, RecordStore, Subscribers, SyncConfig, SyncControl, SyncMesh,
    VerifiedRecord,
    registry::{ApplyError, ApplyOutcome},
    sync::{SharedStore, SharedSubscribers},
};

/// Application close code used when the server shuts down.
const SHUTDOWN_CODE: VarInt = VarInt::from_u32(0x200);

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum SignalError {
    #[error("transport error: {0}")]
    Transport(#[from] TransportError),
}

/// Server settings. `endpoint` carries the identity, CA and membership; its ALPN list is
/// replaced by `[Signal]` when the server binds.
#[derive(Clone)]
pub struct SignalConfig {
    pub listen: SocketAddr,
    pub endpoint: PeerEndpointConfig,
    pub protocol: ProtocolConfig,
    pub rate_limit: RateLimitConfig,
    /// Maximum request/response payload in bytes.
    pub max_frame: u32,
    /// Time allowed for a client to deliver its request frame.
    pub request_timeout: Duration,
    /// Queued push messages per subscriber before further pushes are refused.
    pub push_queue: usize,
    /// How often expired records are swept from the store.
    pub sweep_interval: Duration,
    /// Replication with the other Signals. `None` runs a standalone server; it can also be
    /// set after binding with [`SignalServer::with_sync`] once peer ports are known.
    pub sync: Option<SyncConfig>,
}

impl SignalConfig {
    pub fn new(listen: SocketAddr, endpoint: PeerEndpointConfig) -> Self {
        Self {
            listen,
            endpoint,
            protocol: ProtocolConfig::default(),
            rate_limit: RateLimitConfig::default(),
            max_frame: 64 * 1024,
            request_timeout: Duration::from_secs(10),
            push_queue: 64,
            sweep_interval: Duration::from_secs(10),
            sync: None,
        }
    }
}

struct Shared {
    cfg: SignalConfig,
    store: SharedStore,
    subscribers: SharedSubscribers,
    mesh: OnceLock<SyncMesh>,
    limiter: Mutex<RateLimiter>,
    connect_seqs: Mutex<HashMap<NodeId, u64>>,
    next_generation: AtomicU64,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Removes a node's subscription when the owning task ends or is aborted.
struct SubscriptionGuard {
    shared: Arc<Shared>,
    id: NodeId,
    generation: u64,
}

impl Drop for SubscriptionGuard {
    fn drop(&mut self) {
        lock(&self.shared.subscribers).remove(self.id, self.generation);
    }
}

/// Application close code used when a member is revoked while connected.
pub const REVOCATION_CLOSE_CODE: u32 = 0x300;

/// A bound Signaling server. Use [`SignalServer::bind`] to learn the port, then
/// [`SignalServer::serve`]; [`SignalServer::run`] does both.
///
/// Cloning is cheap: clones share the endpoint and server state, so a control handle can
/// update membership while another task serves.
#[derive(Clone)]
pub struct SignalServer {
    endpoint: PeerEndpoint,
    shared: Arc<Shared>,
}

impl SignalServer {
    pub fn bind(cfg: SignalConfig) -> Result<Self, SignalError> {
        let endpoint_cfg = Self::endpoint_config(&cfg)?;
        let endpoint = PeerEndpoint::bind(cfg.listen, endpoint_cfg)?;
        Ok(Self::with_endpoint(cfg, endpoint))
    }

    /// Like [`SignalServer::bind`] but serves on a caller-provided socket instead of binding
    /// `cfg.listen` (for example a simulated network socket in tests).
    pub fn bind_with_socket(
        cfg: SignalConfig,
        socket: Arc<dyn quinn::AsyncUdpSocket>,
    ) -> Result<Self, SignalError> {
        let endpoint_cfg = Self::endpoint_config(&cfg)?;
        let endpoint = PeerEndpoint::from_abstract_socket(socket, endpoint_cfg)?;
        Ok(Self::with_endpoint(cfg, endpoint))
    }

    fn endpoint_config(cfg: &SignalConfig) -> Result<PeerEndpointConfig, SignalError> {
        // SignalSync is accepted for replication; only configured Signal peers may use it.
        Ok(cfg
            .endpoint
            .clone()
            .with_alpns([Alpn::Signal, Alpn::SignalSync])?)
    }

    fn with_endpoint(cfg: SignalConfig, endpoint: PeerEndpoint) -> Self {
        let sync = cfg.sync.clone();
        let shared = Arc::new(Shared {
            limiter: Mutex::new(RateLimiter::new(cfg.rate_limit)),
            cfg,
            connect_seqs: Mutex::default(),
            store: Arc::new(Mutex::new(RecordStore::new())),
            subscribers: Arc::new(Mutex::new(Subscribers::new())),
            mesh: OnceLock::new(),
            next_generation: AtomicU64::new(1),
        });
        let server = Self { endpoint, shared };
        match sync {
            Some(sync) => server.with_sync(sync),
            None => server,
        }
    }

    /// Enable replication with the configured peers. Replaces any earlier setting only
    /// before the server starts serving; a second call is ignored.
    pub fn with_sync(self, sync: SyncConfig) -> Self {
        let mesh = SyncMesh::new(
            sync,
            self.endpoint.local_peer_id(),
            self.shared.store.clone(),
            self.shared.subscribers.clone(),
            self.shared.cfg.protocol.clone(),
        );
        if self.shared.mesh.set(mesh).is_err() {
            tracing::warn!("sync was already configured; ignoring the new settings");
        }
        self
    }

    /// The replication state (link count, control); `None` when sync is not configured.
    pub fn sync_mesh(&self) -> Option<SyncMesh> {
        self.shared.mesh.get().cloned()
    }

    /// Pause/resume handle for replication; `None` when sync is not configured.
    pub fn sync_control(&self) -> Option<SyncControl> {
        self.shared.mesh.get().map(SyncMesh::control)
    }

    pub fn local_addr(&self) -> Result<SocketAddr, SignalError> {
        Ok(self.endpoint.local_addr()?)
    }

    pub fn local_peer_id(&self) -> NodeId {
        self.endpoint.local_peer_id()
    }

    /// The endpoint used for signaling, for example to close revoked connections or to
    /// install an authorizer with [`crate::SignalServer::apply_snapshot`] callers.
    pub fn endpoint(&self) -> &PeerEndpoint {
        &self.endpoint
    }

    /// Replace the signaling membership with the active entries of `snapshot` and close
    /// connections to revoked members.
    ///
    /// When the endpoint uses a [`qorynth_transport::PeerAuthorizer`], update that
    /// authorizer separately (for example with `qorynth_node::authorizer::publish_snapshot`);
    /// this method updates the target-membership set and closes existing connections.
    pub fn apply_snapshot(&self, snapshot: &AuthorizationSnapshot) -> usize {
        let active: Vec<NodeId> = snapshot
            .entries
            .iter()
            .filter(|entry| entry.status == MemberStatus::Active)
            .map(|entry| entry.node_id)
            .collect();
        self.shared.cfg.endpoint.set_members(active);
        let revoked: Vec<NodeId> = snapshot
            .entries
            .iter()
            .filter(|entry| entry.status == MemberStatus::Revoked)
            .map(|entry| entry.node_id)
            .collect();
        let count = revoked.len();
        for node_id in revoked {
            self.endpoint
                .revoke(node_id, VarInt::from_u32(REVOCATION_CLOSE_CODE));
        }
        count
    }

    /// Bind and serve until `shutdown` completes.
    pub async fn run(
        cfg: SignalConfig,
        shutdown: impl Future<Output = ()>,
    ) -> Result<(), SignalError> {
        Self::bind(cfg)?.serve(shutdown).await
    }

    /// Accept connections until `shutdown` completes, then close everything.
    pub async fn serve(&self, shutdown: impl Future<Output = ()>) -> Result<(), SignalError> {
        let endpoint = self.endpoint.clone();
        let shared = self.shared.clone();
        tokio::pin!(shutdown);
        let mut tasks: JoinSet<()> = JoinSet::new();
        if let Some(mesh) = shared.mesh.get() {
            mesh.spawn_dialers(&endpoint, &mut tasks);
        }
        let mut sweep =
            tokio::time::interval(shared.cfg.sweep_interval.max(Duration::from_millis(10)));
        loop {
            tokio::select! {
                _ = &mut shutdown => break,
                _ = sweep.tick() => {
                    let expired = lock(&shared.store).expire(Instant::now());
                    if !expired.is_empty() {
                        tracing::debug!(count = expired.len(), "expired records swept");
                    }
                }
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
                accepted = endpoint.accept() => match accepted {
                    Ok(connection) => {
                        tasks.spawn(handle_connection(shared.clone(), connection));
                    }
                    Err(TransportError::EndpointClosed) => break,
                    Err(error) => tracing::debug!(%error, "incoming connection rejected"),
                },
            }
        }
        // Dropping the set aborts every connection and stream task.
        drop(tasks);
        endpoint.close(SHUTDOWN_CODE, b"server shutdown");
        Ok(())
    }
}

async fn handle_connection(shared: Arc<Shared>, connection: AuthenticatedConnection) {
    let peer = connection.peer_id();
    if connection.negotiated_alpn() == Alpn::SignalSync {
        match shared.mesh.get() {
            Some(mesh) => mesh.accept_link(connection).await,
            None => connection.close(SHUTDOWN_CODE, b"sync is not enabled"),
        }
        return;
    }
    let generation = shared.next_generation.fetch_add(1, Ordering::Relaxed);
    let connection = Arc::new(connection);
    tracing::info!(node = %peer, event = "connected");
    let mut streams: JoinSet<()> = JoinSet::new();
    loop {
        tokio::select! {
            Some(_) = streams.join_next(), if !streams.is_empty() => {}
            accepted = connection.accept_bi() => match accepted {
                Ok((send, recv)) => {
                    streams.spawn(handle_stream(
                        shared.clone(), connection.clone(), generation, send, recv,
                    ));
                }
                Err(error) => {
                    tracing::debug!(node = %peer, %error, "connection ended");
                    break;
                }
            },
        }
    }
    // Subscription guards run when the streams are aborted here.
    drop(streams);
    lock(&shared.limiter).prune(Instant::now());
    tracing::info!(node = %peer, event = "disconnected");
}

async fn handle_stream(
    shared: Arc<Shared>,
    connection: Arc<AuthenticatedConnection>,
    generation: u64,
    mut send: SendStream,
    mut recv: RecvStream,
) {
    let peer = connection.peer_id();
    let request = timeout(
        shared.cfg.request_timeout,
        read_frame(&mut recv, shared.cfg.max_frame),
    )
    .await;
    let msg = match request {
        Ok(Ok(msg)) => msg,
        Ok(Err(error)) => {
            tracing::warn!(node = %peer, %error, "malformed request");
            return;
        }
        Err(_) => {
            tracing::warn!(node = %peer, "request timed out");
            return;
        }
    };
    let kind = kind_of(&msg);

    let allowed = lock(&shared.limiter).check(peer, Instant::now());
    if !allowed {
        audit(peer, kind, "rate_limited");
        let _ = respond(
            &mut send,
            &ServerMsg::Rejected(RejectReason::RateLimited),
            shared.cfg.max_frame,
        )
        .await;
        return;
    }

    if matches!(msg, ClientMsg::Subscribe) {
        subscribe(&shared, peer, generation, send).await;
        return;
    }
    let (reply, outcome) = process(&shared, &connection, msg);
    audit(peer, kind, outcome);
    let _ = respond(&mut send, &reply, shared.cfg.max_frame).await;
}

async fn subscribe(shared: &Arc<Shared>, peer: NodeId, generation: u64, mut send: SendStream) {
    let (tx, mut rx) = mpsc::channel(shared.cfg.push_queue.max(1));
    lock(&shared.subscribers).insert(peer, generation, tx);
    let _guard = SubscriptionGuard {
        shared: shared.clone(),
        id: peer,
        generation,
    };
    audit(peer, "subscribe", "ok");
    let max = shared.cfg.max_frame;
    if respond_keep_open(&mut send, &ServerMsg::Acknowledged, max)
        .await
        .is_err()
    {
        return;
    }
    // Ends when the connection closes (task aborted), a write fails, or a newer
    // subscription replaces this one (sender dropped).
    while let Some(msg) = rx.recv().await {
        if respond_keep_open(&mut send, &msg, max).await.is_err() {
            break;
        }
    }
}

fn kind_of(msg: &ClientMsg) -> &'static str {
    match msg {
        ClientMsg::Register(_) => "register",
        ClientMsg::Lookup(_) => "lookup",
        ClientMsg::Connect(_) => "connect",
        ClientMsg::Accept(_) => "accept",
        ClientMsg::Observe => "observe",
        ClientMsg::Subscribe => "subscribe",
    }
}

fn audit(node: NodeId, kind: &'static str, outcome: &'static str) {
    tracing::info!(node = %node, kind, outcome, "request");
}

/// Handle every request except Subscribe. Returns the reply and an audit outcome label.
fn process(
    shared: &Shared,
    connection: &AuthenticatedConnection,
    msg: ClientMsg,
) -> (ServerMsg, &'static str) {
    let peer = connection.peer_id();
    match msg {
        ClientMsg::Register(signed) => {
            let verified = match VerifiedRecord::verify(signed.clone()) {
                Ok(verified) => verified,
                Err(error) => {
                    tracing::warn!(node = %peer, %error, "register: bad signature");
                    return reject_signature(&error);
                }
            };
            if verified.node_id() != peer {
                tracing::warn!(
                    node = %peer, claimed = %verified.node_id(),
                    "register: record node_id does not match the connection identity"
                );
                return (
                    ServerMsg::Rejected(RejectReason::IdentityMismatch),
                    "identity_mismatch",
                );
            }
            let copy = shared.mesh.get().map(|_| signed.clone());
            let outcome = lock(&shared.store).apply(signed, Instant::now(), &shared.cfg.protocol);
            // Records that changed the store are replicated at once; the rest are not news.
            if let (Some(mesh), Some(copy)) = (shared.mesh.get(), copy)
                && matches!(
                    outcome,
                    ApplyOutcome::Accepted { .. }
                        | ApplyOutcome::ConflictResolved {
                            incoming_won: true,
                            ..
                        }
                )
            {
                mesh.broadcast_records(vec![copy]);
            }
            match outcome {
                ApplyOutcome::Accepted { .. } => (ServerMsg::Registered, "accepted"),
                ApplyOutcome::Duplicate => (ServerMsg::Registered, "duplicate"),
                ApplyOutcome::ConflictResolved { incoming_won, .. } => (
                    ServerMsg::Registered,
                    if incoming_won {
                        "conflict_won"
                    } else {
                        "conflict_lost"
                    },
                ),
                ApplyOutcome::Stale => (ServerMsg::Rejected(RejectReason::Stale), "stale"),
                ApplyOutcome::Rejected(error) => {
                    tracing::warn!(node = %peer, %error, "register: store refused record");
                    match error {
                        ApplyError::Verification(error) => reject_signature(&error),
                        ApplyError::SeqJump { .. } => {
                            (ServerMsg::Rejected(RejectReason::Stale), "seq_jump")
                        }
                        ApplyError::TtlOverflow => (
                            ServerMsg::Rejected(RejectReason::Unsupported),
                            "ttl_overflow",
                        ),
                    }
                }
            }
        }
        ClientMsg::Lookup(id) => {
            let record = lock(&shared.store)
                .get(id, Instant::now())
                .map(|record| record.signed().clone());
            let outcome = if record.is_some() {
                "found"
            } else {
                "not_found"
            };
            (ServerMsg::Record(record), outcome)
        }
        ClientMsg::Observe => {
            let addr = connection.remote_address();
            tracing::debug!(node = %peer, %addr, "observed address");
            (ServerMsg::Observed(addr), "ok")
        }
        ClientMsg::Connect(signed) => relay_connect(shared, peer, signed),
        ClientMsg::Accept(signed) => relay_accept(shared, peer, signed),
        // Handled before `process` is called.
        ClientMsg::Subscribe => (ServerMsg::Rejected(RejectReason::Unsupported), "unexpected"),
    }
}

fn reject_signature(error: &SignatureError) -> (ServerMsg, &'static str) {
    match error {
        SignatureError::IdentityMismatch => (
            ServerMsg::Rejected(RejectReason::IdentityMismatch),
            "identity_mismatch",
        ),
        _ => (
            ServerMsg::Rejected(RejectReason::InvalidSignature),
            "bad_signature",
        ),
    }
}

fn relay_connect(
    shared: &Shared,
    peer: NodeId,
    mut signed: SignedConnect,
) -> (ServerMsg, &'static str) {
    let body = match verify_connect(&signed) {
        Ok(body) => body,
        Err(error) => {
            tracing::warn!(node = %peer, %error, "connect: bad signature");
            return reject_signature(&error);
        }
    };
    if body.from != peer {
        tracing::warn!(node = %peer, claimed = %body.from, "connect: sender mismatch");
        return (
            ServerMsg::Rejected(RejectReason::IdentityMismatch),
            "identity_mismatch",
        );
    }
    // Signal, not the sender, supplies the lifetime; it is outside the node signature.
    signed.expires_secs = connect_ttl_secs(&shared.cfg.protocol);
    if !shared.cfg.endpoint.members().contains(&body.to) {
        return (
            ServerMsg::Rejected(RejectReason::Unauthorized),
            "target_not_member",
        );
    }

    // Keep the check, queue insertion, and update atomic across request streams.
    let mut seqs = lock(&shared.connect_seqs);
    if seqs.get(&peer).is_some_and(|&last| body.seq < last) {
        return (ServerMsg::Rejected(RejectReason::Stale), "stale");
    }
    // Equal sequences can be retried. The receiving node checks the nonce.
    let result = push(
        shared,
        body.to,
        ServerMsg::IncomingConnect(signed.clone()),
        SyncMsg::ForwardConnect(signed),
    );
    if result.0 == ServerMsg::Acknowledged {
        seqs.insert(peer, body.seq);
    }
    result
}

/// Lifetime Signal stamps on a delivered Connect, in whole seconds (at least 1).
pub(crate) fn connect_ttl_secs(protocol: &ProtocolConfig) -> u32 {
    let secs = protocol.connect_ttl.as_secs().clamp(1, u64::from(u32::MAX));
    u32::try_from(secs).unwrap_or(u32::MAX)
}

fn relay_accept(shared: &Shared, peer: NodeId, signed: SignedAccept) -> (ServerMsg, &'static str) {
    let body = match verify_accept(&signed) {
        Ok(body) => body,
        Err(error) => {
            tracing::warn!(node = %peer, %error, "accept: bad signature");
            return reject_signature(&error);
        }
    };
    if body.from != peer {
        tracing::warn!(node = %peer, claimed = %body.from, "accept: sender mismatch");
        return (
            ServerMsg::Rejected(RejectReason::IdentityMismatch),
            "identity_mismatch",
        );
    }
    if !shared.cfg.endpoint.members().contains(&body.to) {
        return (
            ServerMsg::Rejected(RejectReason::Unauthorized),
            "target_not_member",
        );
    }
    push(
        shared,
        body.to,
        ServerMsg::IncomingAccept(signed.clone()),
        SyncMsg::ForwardAccept(signed),
    )
}

/// Deliver to a locally subscribed node; otherwise hand `forward` to the other Signals,
/// which deliver it if the target is subscribed to them.
fn push(
    shared: &Shared,
    to: NodeId,
    msg: ServerMsg,
    forward: SyncMsg,
) -> (ServerMsg, &'static str) {
    let local = lock(&shared.subscribers).get(to);
    let Some(tx) = local else {
        let queued = shared
            .mesh
            .get()
            .map_or(Err(RejectReason::NotSubscribed), |mesh| {
                mesh.forward(&forward)
            });
        return match queued {
            Ok(()) => (ServerMsg::Acknowledged, "forwarded"),
            Err(reason) => (ServerMsg::Rejected(reason), "forward_refused"),
        };
    };
    match tx.try_send(msg) {
        Ok(()) => (ServerMsg::Acknowledged, "delivered"),
        Err(mpsc::error::TrySendError::Full(_)) => (
            ServerMsg::Rejected(RejectReason::QueueFull),
            "target_queue_full",
        ),
        Err(mpsc::error::TrySendError::Closed(_)) => (
            ServerMsg::Rejected(RejectReason::NotSubscribed),
            "target_not_connected",
        ),
    }
}

#[derive(Debug, Error)]
enum IoError {
    #[error("frame: {0}")]
    Frame(#[from] FrameError),
    #[error("stream read: {0}")]
    Read(#[from] quinn::ReadError),
    #[error("stream write: {0}")]
    Write(#[from] quinn::WriteError),
    #[error("stream closed: {0}")]
    Closed(#[from] quinn::ClosedStream),
    #[error("stream ended before a complete frame")]
    Eof,
}

async fn read_frame(recv: &mut RecvStream, max: u32) -> Result<ClientMsg, IoError> {
    let mut buf = BytesMut::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(value) = decode_frame::<ClientMsg>(&mut buf, max)? {
            return Ok(value);
        }
        match recv.read(&mut chunk).await? {
            Some(n) => buf.extend_from_slice(&chunk[..n]),
            None => return Err(IoError::Eof),
        }
    }
}

async fn respond_keep_open(
    send: &mut SendStream,
    msg: &ServerMsg,
    max: u32,
) -> Result<(), IoError> {
    let frame = encode_frame(msg, max)?;
    send.write_all(&frame).await?;
    Ok(())
}

async fn respond(send: &mut SendStream, msg: &ServerMsg, max: u32) -> Result<(), IoError> {
    respond_keep_open(send, msg, max).await?;
    send.finish()?;
    Ok(())
}
