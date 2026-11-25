//! Signaling server: record registry, observation, connect/accept relay over mTLS QUIC.

use std::{
    net::SocketAddr,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::BytesMut;
use qorynth_proto::{
    ClientMsg, FrameError, NodeId, ProtocolConfig, ServerMsg, SignedAccept, SignedConnect,
    decode_frame, encode_frame, verify_accept, verify_connect,
};
use qorynth_transport::{
    Alpn, AuthenticatedConnection, PeerEndpoint, PeerEndpointConfig, RecvStream, SendStream,
    TransportError, VarInt,
};
use thiserror::Error;
use tokio::{sync::mpsc, task::JoinSet, time::timeout};

use crate::{
    RateLimitConfig, RateLimiter, RecordStore, Subscribers, VerifiedRecord, registry::ApplyOutcome,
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
        }
    }
}

struct Shared {
    cfg: SignalConfig,
    store: Mutex<RecordStore>,
    subscribers: Mutex<Subscribers<mpsc::Sender<ServerMsg>>>,
    limiter: Mutex<RateLimiter>,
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

/// A bound Signaling server. Use [`SignalServer::bind`] to learn the port, then
/// [`SignalServer::serve`]; [`SignalServer::run`] does both.
pub struct SignalServer {
    endpoint: PeerEndpoint,
    shared: Arc<Shared>,
}

impl SignalServer {
    pub fn bind(cfg: SignalConfig) -> Result<Self, SignalError> {
        let endpoint_cfg = cfg.endpoint.clone().with_alpns([Alpn::Signal])?;
        let endpoint = PeerEndpoint::bind(cfg.listen, endpoint_cfg)?;
        let shared = Arc::new(Shared {
            limiter: Mutex::new(RateLimiter::new(cfg.rate_limit)),
            cfg,
            store: Mutex::new(RecordStore::new()),
            subscribers: Mutex::new(Subscribers::new()),
            next_generation: AtomicU64::new(1),
        });
        Ok(Self { endpoint, shared })
    }

    pub fn local_addr(&self) -> Result<SocketAddr, SignalError> {
        Ok(self.endpoint.local_addr()?)
    }

    pub fn local_peer_id(&self) -> NodeId {
        self.endpoint.local_peer_id()
    }

    /// Bind and serve until `shutdown` completes.
    pub async fn run(
        cfg: SignalConfig,
        shutdown: impl Future<Output = ()>,
    ) -> Result<(), SignalError> {
        Self::bind(cfg)?.serve(shutdown).await
    }

    /// Accept connections until `shutdown` completes, then close everything.
    pub async fn serve(self, shutdown: impl Future<Output = ()>) -> Result<(), SignalError> {
        let Self { endpoint, shared } = self;
        tokio::pin!(shutdown);
        let mut tasks: JoinSet<()> = JoinSet::new();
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
        let _ = respond(&mut send, &ServerMsg::Rejected, shared.cfg.max_frame).await;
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
                    return (ServerMsg::Rejected, "bad_signature");
                }
            };
            if verified.node_id() != peer {
                tracing::warn!(
                    node = %peer, claimed = %verified.node_id(),
                    "register: record node_id does not match the connection identity"
                );
                return (ServerMsg::Rejected, "identity_mismatch");
            }
            let outcome = lock(&shared.store).apply(signed, Instant::now(), &shared.cfg.protocol);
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
                ApplyOutcome::Stale => (ServerMsg::Rejected, "stale"),
                ApplyOutcome::Rejected(error) => {
                    tracing::warn!(node = %peer, %error, "register: store refused record");
                    (ServerMsg::Rejected, "refused")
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
        ClientMsg::Subscribe => (ServerMsg::Rejected, "unexpected"),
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
            return (ServerMsg::Rejected, "bad_signature");
        }
    };
    if body.from != peer {
        tracing::warn!(node = %peer, claimed = %body.from, "connect: sender mismatch");
        return (ServerMsg::Rejected, "identity_mismatch");
    }
    // Signal, not the sender, supplies the lifetime; it is outside the node signature.
    let ttl = shared
        .cfg
        .protocol
        .connect_ttl
        .as_secs()
        .clamp(1, u64::from(u32::MAX));
    signed.expires_secs = ttl as u32;
    push(shared, body.to, ServerMsg::IncomingConnect(signed))
}

fn relay_accept(shared: &Shared, peer: NodeId, signed: SignedAccept) -> (ServerMsg, &'static str) {
    let body = match verify_accept(&signed) {
        Ok(body) => body,
        Err(error) => {
            tracing::warn!(node = %peer, %error, "accept: bad signature");
            return (ServerMsg::Rejected, "bad_signature");
        }
    };
    if body.from != peer {
        tracing::warn!(node = %peer, claimed = %body.from, "accept: sender mismatch");
        return (ServerMsg::Rejected, "identity_mismatch");
    }
    push(shared, body.to, ServerMsg::IncomingAccept(signed))
}

/// Deliver to a locally subscribed node. Forwarding to other Signals is M5.
fn push(shared: &Shared, to: NodeId, msg: ServerMsg) -> (ServerMsg, &'static str) {
    let Some(tx) = lock(&shared.subscribers).get(to) else {
        return (ServerMsg::Rejected, "target_not_connected");
    };
    match tx.try_send(msg) {
        Ok(()) => (ServerMsg::Acknowledged, "delivered"),
        Err(mpsc::error::TrySendError::Full(_)) => (ServerMsg::Rejected, "target_queue_full"),
        Err(mpsc::error::TrySendError::Closed(_)) => (ServerMsg::Rejected, "target_not_connected"),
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
