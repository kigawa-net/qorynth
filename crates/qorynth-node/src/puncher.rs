//! Signaling-assisted UDP hole punching (nat-traversal.md §3–§5, p2p-transport.md §4).
//!
//! [`Puncher::connect_via_signal`] first tries a direct dial (last-known-good, static and
//! signal-record addresses, through the [`Connector`]). If that yields nothing it signs a
//! Connect, hands it to Signal and waits for the peer's Accept. Both sides then fire
//! [`ProbePacket`]s at each other's candidates (session = the Connect nonce, one round per
//! `probe_interval`). A probe only tells us a path is open; it never authenticates anyone.
//! Once a probe came in, the node with the smaller ID starts the QUIC handshake as the client
//! and the other one waits in `accept()` (role rule, p2p-transport.md §4.1). The connection
//! is adopted only after mTLS succeeded for the expected node ID.
//!
//! Incoming Connects are verified completely (signature, recipient, membership, nonce, expiry)
//! before a single packet is sent; an invalid Connect produces neither an Accept nor probes.
//!
//! Resources: at most [`PuncherConfig::max_concurrent`] punches run at once, every spawned
//! task is owned by the [`Puncher`] (or a task it owns) and aborted on drop, and the nonce
//! cache is pruned on every incoming Connect.
//!
//! Simultaneous requests: when both nodes ask for each other at once the smaller ID's
//! Connect wins. The larger node answers it and ignores nothing else, while the smaller one
//! ignores the larger one's Connect. So the QUIC client is always the smaller ID.
//!
//! The Connect/Accept messages carry no ALPN: connections created by the responding side use
//! [`Alpn::P2p`].

use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant as StdInstant, SystemTime},
};

use qorynth_proto::{
    AcceptBody, Candidate, CandidateKind, CandidateScope, ConnectBody, NodeId, NonceCache,
    ProtocolConfig, SignedAccept, SignedConnect, sign_accept, sign_connect, verify_accept,
    verify_connect,
};
use qorynth_transport::{
    Alpn, AuthenticatedConnection, PeerEndpoint, ProbeHandle, ProbeKind, ProbePacket,
    TransportError,
};
use thiserror::Error;
use tokio::{
    sync::{Mutex as AsyncMutex, Semaphore, mpsc, oneshot},
    task::{JoinHandle, JoinSet},
    time::{Instant, interval, sleep, sleep_until},
};

use crate::{
    PeerConnection,
    candidates::{CandidateBook, CandidateSource, ScoredCandidate},
    connector::{ConnectError, Connector, should_dial},
    discovery::{Discovery, SignalDiscovery, scope_of},
    signal_client::{SharedSigner, SignalError, SignalEvent, SignalSet},
    state_store::StateStore,
};

const CONFIDENCE_PUNCHED: f32 = 0.8;
const PROBE_CHANNEL: usize = 32;
const OBSERVE_POLL: Duration = Duration::from_millis(50);

/// Membership predicate; usually backed by the shared set of the endpoint configuration.
pub type MemberCheck = Arc<dyn Fn(NodeId) -> bool + Send + Sync>;

/// Why a connection attempt failed. Logged and returned in [`PunchError`].
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum PunchFailure {
    /// No candidate address at all (direct or from the peer's Accept).
    NoCandidates,
    /// Direct dialing failed and signaling was not available as a fallback.
    DirectFailed,
    /// A path opened (or the Accept never came) but nothing completed in time.
    Timeout,
    /// Not a single probe came back: typical for an address-dependent (symmetric) NAT.
    /// Ports are never predicted.
    SymmetricNatSuspected,
    /// The path worked but the QUIC/mTLS handshake failed.
    HandshakeRejected,
    /// Verification failed: bad signature, wrong recipient, non-member, replayed nonce,
    /// expired Connect, or the handshake showed another/unauthorized node.
    Unauthorized,
    /// No Signal accepted the Connect/Accept.
    SignalUnavailable,
    /// The concurrent punch limit is reached or the peer is already being connected.
    Busy,
    /// Misconfiguration or local failure (state store, signing, event stream).
    Setup,
}

/// A classified failure for one peer.
#[derive(Debug, Error)]
#[error("cannot connect to {peer} ({kind:?}): {detail}")]
pub struct PunchError {
    pub peer: NodeId,
    pub kind: PunchFailure,
    pub detail: String,
}

impl PunchError {
    fn new(peer: NodeId, kind: PunchFailure, detail: impl Into<String>) -> Self {
        let error = Self {
            peer,
            kind,
            detail: detail.into(),
        };
        tracing::info!(peer = %error.peer, kind = ?error.kind, detail = %error.detail, "punch failed");
        error
    }
}

/// Tunables that are not part of [`ProtocolConfig`].
#[derive(Clone, Debug)]
pub struct PuncherConfig {
    /// Simultaneous punches (outgoing and answered). Default 16.
    pub max_concurrent: usize,
    /// Upper bound for the direct dial attempt. Default 3 s.
    pub direct_timeout: Duration,
    /// Time allowed for the QUIC handshake after the first probe arrived. Default 5 s.
    pub handshake_grace: Duration,
    /// Peer candidates used per Connect/Accept. Default 8.
    pub max_candidates: usize,
    /// Wait for the first Signal-observed address before building our candidates. Default 2 s.
    pub observe_wait: Duration,
    /// Unsolicited authenticated connections kept for [`Puncher::accept`]. Default 64.
    pub incoming_queue: usize,
}

impl Default for PuncherConfig {
    fn default() -> Self {
        Self {
            max_concurrent: 16,
            direct_timeout: Duration::from_secs(3),
            handshake_grace: Duration::from_secs(5),
            max_candidates: 8,
            observe_wait: Duration::from_secs(2),
            incoming_queue: 64,
        }
    }
}

/// Counters for tests and diagnostics.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PunchStats {
    /// QUIC handshakes this node started as the client on a punched path.
    pub punch_dials: u64,
    /// Probe datagrams handed to the socket.
    pub probes_sent: u64,
    /// Connects accepted for processing (an Accept was sent).
    pub connects_accepted: u64,
    /// Incoming Connects rejected by verification.
    pub connects_rejected: u64,
    /// Incoming handshakes that failed in `accept()`.
    pub accept_errors: u64,
}

/// An incoming Connect that passed every check.
#[derive(Clone, Debug)]
pub struct VerifiedConnect {
    pub body: ConnectBody,
    /// Local deadline: Signal's lifetime capped at `connect_ttl`.
    pub expires_at: StdInstant,
}

#[derive(Default)]
struct Counters {
    punch_dials: AtomicU64,
    probes_sent: AtomicU64,
    connects_accepted: AtomicU64,
    connects_rejected: AtomicU64,
    accept_errors: AtomicU64,
}

enum ProbeCmd {
    Register {
        session: [u8; 16],
        tx: mpsc::Sender<(SocketAddr, ProbePacket)>,
    },
    Unregister([u8; 16]),
    Send {
        to: SocketAddr,
        packet: ProbePacket,
    },
}

struct PendingAccept {
    peer: NodeId,
    tx: oneshot::Sender<AcceptBody>,
}

struct Waiter {
    token: u64,
    tx: oneshot::Sender<PeerConnection>,
}

struct Inner {
    endpoint: PeerEndpoint,
    signals: Arc<SignalSet>,
    signer: SharedSigner,
    book: Arc<CandidateBook>,
    state: Arc<dyn StateStore>,
    protocol: ProtocolConfig,
    config: PuncherConfig,
    members: MemberCheck,
    discovery: Vec<Arc<dyn Discovery>>,
    local_id: NodeId,
    probe_tx: mpsc::UnboundedSender<ProbeCmd>,
    permits: Arc<Semaphore>,
    nonces: Mutex<NonceCache>,
    pending: Mutex<HashMap<[u8; 16], PendingAccept>>,
    connect_submission: AsyncMutex<()>,
    active_out: Mutex<HashSet<NodeId>>,
    waiters: Mutex<HashMap<NodeId, Waiter>>,
    next_token: AtomicU64,
    incoming_tx: mpsc::Sender<PeerConnection>,
    stats: Counters,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Stops a spawned task when dropped.
struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Hole-punching connection manager for one node. Dropping it stops every task it started.
pub struct Puncher {
    inner: Arc<Inner>,
    incoming_rx: AsyncMutex<mpsc::Receiver<PeerConnection>>,
    manual: Mutex<JoinSet<()>>,
    _tasks: Vec<AbortOnDrop>,
}

impl Puncher {
    /// Build a puncher. `endpoint` and `probes` must come from the same
    /// [`PeerEndpoint::with_mux`], and `signals` should have been started with a clone of that
    /// endpoint so the Signal-observed address is the one probes are sent from.
    ///
    /// Takes the event stream of `signals`; fails if it was already taken.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        endpoint: PeerEndpoint,
        probes: ProbeHandle,
        signals: Arc<SignalSet>,
        signer: SharedSigner,
        members: MemberCheck,
        book: Arc<CandidateBook>,
        state: Arc<dyn StateStore>,
        protocol: ProtocolConfig,
        config: PuncherConfig,
    ) -> Result<Self, PunchError> {
        let local_id = endpoint.local_peer_id();
        let Some(events) = signals.events() else {
            return Err(PunchError::new(
                local_id,
                PunchFailure::Setup,
                "the SignalSet event stream was already taken",
            ));
        };
        let (probe_tx, probe_rx) = mpsc::unbounded_channel();
        let (incoming_tx, incoming_rx) = mpsc::channel(config.incoming_queue.max(1));
        let discovery: Vec<Arc<dyn Discovery>> =
            vec![Arc::new(SignalDiscovery::new(signals.clone()))];
        let inner = Arc::new(Inner {
            endpoint,
            signals,
            signer,
            book,
            state,
            protocol,
            permits: Arc::new(Semaphore::new(config.max_concurrent.max(1))),
            config,
            members,
            discovery,
            local_id,
            probe_tx,
            nonces: Mutex::new(NonceCache::default()),
            pending: Mutex::new(HashMap::new()),
            connect_submission: AsyncMutex::new(()),
            active_out: Mutex::new(HashSet::new()),
            waiters: Mutex::new(HashMap::new()),
            next_token: AtomicU64::new(1),
            incoming_tx,
            stats: Counters::default(),
        });
        let tasks = vec![
            AbortOnDrop(tokio::spawn(dispatcher(inner.clone(), probes, probe_rx))),
            AbortOnDrop(tokio::spawn(acceptor(inner.clone()))),
            AbortOnDrop(tokio::spawn(event_loop(inner.clone(), events))),
        ];
        Ok(Self {
            inner,
            incoming_rx: AsyncMutex::new(incoming_rx),
            manual: Mutex::new(JoinSet::new()),
            _tasks: tasks,
        })
    }

    pub fn local_id(&self) -> NodeId {
        self.inner.local_id
    }

    pub fn stats(&self) -> PunchStats {
        let s = &self.inner.stats;
        PunchStats {
            punch_dials: s.punch_dials.load(Ordering::Relaxed),
            probes_sent: s.probes_sent.load(Ordering::Relaxed),
            connects_accepted: s.connects_accepted.load(Ordering::Relaxed),
            connects_rejected: s.connects_rejected.load(Ordering::Relaxed),
            accept_errors: s.accept_errors.load(Ordering::Relaxed),
        }
    }

    /// The next authenticated connection nobody was waiting for: direct dials from peers and
    /// connections that a punch answered with [`Puncher::handle_incoming_connect`]. `None`
    /// once the puncher is shut down.
    pub async fn accept(&self) -> Option<PeerConnection> {
        self.incoming_rx.lock().await.recv().await
    }

    /// Try direct dialing only (no signaling). See [`Connector`].
    pub async fn connect_direct(
        &self,
        peer: NodeId,
        alpn: Alpn,
    ) -> Result<PeerConnection, PunchError> {
        self.inner.connect_direct(peer, alpn).await
    }

    /// Connect to `peer`: direct first, then Signal-assisted punching.
    pub async fn connect_via_signal(
        &self,
        peer: NodeId,
        alpn: Alpn,
    ) -> Result<PeerConnection, PunchError> {
        self.inner.connect_via_signal(peer, alpn).await
    }

    /// Verify an incoming Connect without side effects other than recording its nonce.
    pub fn verify_connect(&self, connect: &SignedConnect) -> Result<VerifiedConnect, PunchError> {
        self.inner.verify_incoming(connect)
    }

    /// Verify and answer a Connect, then punch and deliver the connection to
    /// [`Puncher::accept`]. Returns after the punch finished. A Connect that fails any check
    /// produces no Accept and no probe. The event loop calls this for Connects pushed by
    /// Signal; call it directly only for Connects obtained elsewhere.
    pub async fn handle_incoming_connect(&self, connect: SignedConnect) -> Result<(), PunchError> {
        self.inner.clone().respond(connect).await
    }

    /// Like [`Puncher::handle_incoming_connect`] but runs in a background task owned by
    /// this puncher.
    pub fn spawn_incoming_connect(&self, connect: SignedConnect) {
        let inner = self.inner.clone();
        let mut set = lock(&self.manual);
        while set.try_join_next().is_some() {}
        set.spawn(async move {
            let _ = inner.respond(connect).await;
        });
    }
}

struct ActiveOut {
    inner: Arc<Inner>,
    peer: NodeId,
}

impl Drop for ActiveOut {
    fn drop(&mut self) {
        lock(&self.inner.active_out).remove(&self.peer);
    }
}

struct PendingGuard {
    inner: Arc<Inner>,
    nonce: [u8; 16],
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        lock(&self.inner.pending).remove(&self.nonce);
    }
}

struct WaiterGuard {
    inner: Arc<Inner>,
    peer: NodeId,
    token: u64,
}

impl Drop for WaiterGuard {
    fn drop(&mut self) {
        let mut waiters = lock(&self.inner.waiters);
        if waiters
            .get(&self.peer)
            .is_some_and(|w| w.token == self.token)
        {
            waiters.remove(&self.peer);
        }
    }
}

struct SessionGuard {
    inner: Arc<Inner>,
    session: [u8; 16],
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        let _ = self.inner.probe_tx.send(ProbeCmd::Unregister(self.session));
    }
}

/// How the QUIC connection of a punch comes about.
enum Mode {
    /// Smaller ID: dial the first address a probe came from.
    Client,
    /// Larger ID: the acceptor hands the connection over.
    Server(oneshot::Receiver<PeerConnection>),
    /// Larger ID, but another flow already waits for this peer: only keep the path open
    /// until that flow is done.
    Observer,
}

type ProbeRx = mpsc::Receiver<(SocketAddr, ProbePacket)>;

impl Inner {
    fn is_member(&self, id: NodeId) -> bool {
        (self.members)(id)
    }

    async fn connect_direct(
        self: &Arc<Self>,
        peer: NodeId,
        alpn: Alpn,
    ) -> Result<PeerConnection, PunchError> {
        let connector = Connector::new(
            self.endpoint.clone(),
            self.book.clone(),
            self.discovery.clone(),
            self.state.clone(),
            self.protocol.clone(),
        )
        .with_config(crate::connector::ConnectorConfig {
            overall_timeout: self.config.direct_timeout,
            attempt_timeout: self.config.direct_timeout,
        });
        match connector.connect(peer, alpn).await {
            Ok(connection) => Ok(connection),
            Err(ConnectError::NoCandidates(_)) => Err(PunchError::new(
                peer,
                PunchFailure::NoCandidates,
                "no direct candidates",
            )),
            Err(error) => Err(PunchError::new(
                peer,
                PunchFailure::DirectFailed,
                error.to_string(),
            )),
        }
    }

    async fn connect_via_signal(
        self: &Arc<Self>,
        peer: NodeId,
        alpn: Alpn,
    ) -> Result<PeerConnection, PunchError> {
        if peer == self.local_id || !self.is_member(peer) {
            return Err(PunchError::new(
                peer,
                PunchFailure::Unauthorized,
                "peer is not a member",
            ));
        }
        let permit = self.permits.clone().try_acquire_owned().map_err(|_| {
            PunchError::new(peer, PunchFailure::Busy, "too many concurrent punches")
        })?;
        if !lock(&self.active_out).insert(peer) {
            return Err(PunchError::new(
                peer,
                PunchFailure::Busy,
                "a connection attempt to this peer is already running",
            ));
        }
        let _active = ActiveOut {
            inner: self.clone(),
            peer,
        };

        // 1. direct
        let direct = match self.connect_direct(peer, alpn).await {
            Ok(connection) => return Ok(connection),
            Err(error) => error,
        };

        // 2. Connect over Signal
        let as_client = should_dial(self.local_id, peer);
        let (waiter_guard, mut waiter_rx) = if as_client {
            (None, None)
        } else {
            match self.register_waiter(peer) {
                Some((guard, rx)) => (Some(guard), Some(rx)),
                None => (None, None),
            }
        };
        let nonce: [u8; 16] = rand::random();
        let (accept_tx, accept_rx) = oneshot::channel();
        lock(&self.pending).insert(
            nonce,
            PendingAccept {
                peer,
                tx: accept_tx,
            },
        );
        let _pending = PendingGuard {
            inner: self.clone(),
            nonce,
        };
        let candidates = self.local_candidates().await;
        // Submit Connects in sequence order even when punching to different peers.
        let submission = self.connect_submission.lock().await;
        let seq = self
            .state
            .next_seq()
            .map_err(|e| PunchError::new(peer, PunchFailure::Setup, e.to_string()))?;
        let body = ConnectBody {
            from: self.local_id,
            to: peer,
            nonce,
            seq,
            candidates,
        };
        let signed = sign_connect(&body, &*self.signer)
            .map_err(|e| PunchError::new(peer, PunchFailure::Setup, e.to_string()))?;
        let result = self.signals.send_connect(signed).await;
        drop(submission);
        if let Err(error) = result {
            let kind = if matches!(direct.kind, PunchFailure::DirectFailed) {
                PunchFailure::DirectFailed
            } else {
                PunchFailure::SignalUnavailable
            };
            return Err(PunchError::new(
                peer,
                kind,
                format!("signaling failed ({error}); direct: {}", direct.detail),
            ));
        }

        // 3. wait for the matching Accept (or for the peer's own Connect to win)
        let accept = {
            let wait = async {
                match waiter_rx.as_mut() {
                    Some(rx) => rx.await.ok(),
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                accept = accept_rx => accept.ok().map(Ok),
                superseded = wait => superseded.map(Err),
                () = sleep(self.protocol.connect_ttl) => None,
            }
        };
        let accept = match accept {
            Some(Ok(accept)) => accept,
            Some(Err(connection)) => {
                // The peer's Connect won the tie-break and its punch delivered the connection.
                return Ok(self.adopt(peer, connection));
            }
            None => {
                return Err(PunchError::new(
                    peer,
                    PunchFailure::Timeout,
                    "no Accept from the peer in time",
                ));
            }
        };
        let cands = self.sanitize(&accept.candidates);
        if cands.is_empty() {
            return Err(PunchError::new(
                peer,
                PunchFailure::NoCandidates,
                "Accept carried no usable candidates",
            ));
        }
        // The waiter is still registered, so a connection arriving now reaches `waiter_rx`.
        let mode = if as_client {
            Mode::Client
        } else {
            match waiter_rx.take() {
                Some(rx) => Mode::Server(rx),
                None => Mode::Observer,
            }
        };
        let result = self.run_punch(peer, nonce, &cands, alpn, mode).await;
        drop(waiter_guard);
        drop(permit);
        result
    }

    /// Verify everything about an incoming Connect. Records the nonce only when all other
    /// checks passed.
    fn verify_incoming(&self, connect: &SignedConnect) -> Result<VerifiedConnect, PunchError> {
        let reject = |peer: NodeId, kind, detail: &str| {
            self.stats.connects_rejected.fetch_add(1, Ordering::Relaxed);
            PunchError::new(peer, kind, detail)
        };
        let body = verify_connect(connect).map_err(|e| {
            reject(
                self.local_id,
                PunchFailure::Unauthorized,
                &format!("bad Connect signature: {e}"),
            )
        })?;
        let from = body.from;
        if body.to != self.local_id {
            return Err(reject(
                from,
                PunchFailure::Unauthorized,
                "Connect is addressed to another node",
            ));
        }
        if from == self.local_id || !self.is_member(from) {
            return Err(reject(
                from,
                PunchFailure::Unauthorized,
                "sender is not a member",
            ));
        }
        let now = StdInstant::now();
        let lifetime =
            Duration::from_secs(u64::from(connect.expires_secs)).min(self.protocol.connect_ttl);
        let expires_at = now + lifetime;
        let mut nonces = lock(&self.nonces);
        nonces.prune_expired(now);
        nonces
            .check_and_insert(from, body.nonce, now, expires_at)
            .map_err(|e| {
                reject(
                    from,
                    PunchFailure::Unauthorized,
                    &format!("Connect nonce rejected: {e}"),
                )
            })?;
        Ok(VerifiedConnect { body, expires_at })
    }

    async fn respond(self: Arc<Self>, connect: SignedConnect) -> Result<(), PunchError> {
        let verified = self.verify_incoming(&connect)?;
        let from = verified.body.from;
        if lock(&self.active_out).contains(&from) && should_dial(self.local_id, from) {
            tracing::debug!(peer = %from, "ignoring Connect: our own Connect has priority (smaller ID)");
            return Ok(());
        }
        let cands = self.sanitize(&verified.body.candidates);
        if cands.is_empty() {
            return Err(PunchError::new(
                from,
                PunchFailure::NoCandidates,
                "Connect carried no usable candidates",
            ));
        }
        let _permit = self.permits.clone().try_acquire_owned().map_err(|_| {
            PunchError::new(from, PunchFailure::Busy, "too many concurrent punches")
        })?;
        let as_client = should_dial(self.local_id, from);
        let (_guard, mode) = if as_client {
            (None, Mode::Client)
        } else {
            match self.register_waiter(from) {
                Some((guard, rx)) => (Some(guard), Mode::Server(rx)),
                None => (None, Mode::Observer),
            }
        };
        let handed_over = matches!(mode, Mode::Observer);
        let accept_body = AcceptBody {
            from: self.local_id,
            to: from,
            in_reply_to: verified.body.nonce,
            candidates: self.local_candidates().await,
        };
        let accept = sign_accept(&accept_body, &*self.signer)
            .map_err(|e| PunchError::new(from, PunchFailure::Setup, e.to_string()))?;
        self.signals
            .send_accept(accept)
            .await
            .map_err(|e: SignalError| {
                PunchError::new(from, PunchFailure::SignalUnavailable, e.to_string())
            })?;
        self.stats.connects_accepted.fetch_add(1, Ordering::Relaxed);
        let connection = self
            .run_punch(from, verified.body.nonce, &cands, Alpn::P2p, mode)
            .await?;
        if !handed_over {
            let _ = self.incoming_tx.try_send(connection);
        }
        Ok(())
    }

    /// Run one punch: probe, then complete the QUIC handshake according to `mode`.
    async fn run_punch(
        self: &Arc<Self>,
        peer: NodeId,
        session: [u8; 16],
        cands: &[SocketAddr],
        alpn: Alpn,
        mode: Mode,
    ) -> Result<PeerConnection, PunchError> {
        let is_client = matches!(mode, Mode::Client);
        let is_observer = matches!(mode, Mode::Observer);
        let mut server_rx = match mode {
            Mode::Server(rx) => Some(rx),
            _ => None,
        };
        let (tx, mut rx): (_, ProbeRx) = mpsc::channel(PROBE_CHANNEL);
        let _ = self.probe_tx.send(ProbeCmd::Register { session, tx });
        let _session = SessionGuard {
            inner: self.clone(),
            session,
        };
        let errors_before = self.stats.accept_errors.load(Ordering::Relaxed);
        let mut hint = [0u8; 8];
        hint.copy_from_slice(&self.local_id.as_bytes()[..8]);
        let ping = ProbePacket {
            session,
            kind: ProbeKind::Ping,
            from_hint: hint,
        };
        let start = Instant::now();
        let probe_deadline = start + self.protocol.probe_timeout;
        let mut tick = interval(self.protocol.probe_interval.max(Duration::from_millis(10)));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut seen: Option<Instant> = None;
        let mut tried: HashSet<SocketAddr> = HashSet::new();
        let mut dials: JoinSet<(SocketAddr, Result<AuthenticatedConnection, TransportError>)> =
            JoinSet::new();
        let mut last_error: Option<PunchError> = None;

        loop {
            let deadline = match seen {
                Some(at) => probe_deadline.max(at + self.config.handshake_grace),
                None => probe_deadline,
            };
            let server_wait = async {
                match server_rx.as_mut() {
                    Some(rx) => rx.await.ok(),
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                _ = tick.tick() => {
                    if is_observer && !lock(&self.waiters).contains_key(&peer) {
                        return Err(PunchError::new(peer, PunchFailure::Timeout, "superseded by another attempt"));
                    }
                    for addr in cands {
                        let _ = self.probe_tx.send(ProbeCmd::Send { to: *addr, packet: ping });
                    }
                }
                got = rx.recv() => {
                    let Some((from, _packet)) = got else {
                        return Err(PunchError::new(peer, PunchFailure::Setup, "probe dispatcher stopped"));
                    };
                    if seen.is_none() {
                        seen = Some(Instant::now());
                    }
                    // A probe only shows the path is open; mTLS decides who is on it.
                    if is_client && tried.insert(from) {
                        self.stats.punch_dials.fetch_add(1, Ordering::Relaxed);
                        let endpoint = self.endpoint.clone();
                        dials.spawn(async move {
                            (from, endpoint.connect_with_alpn(from, peer, alpn).await)
                        });
                    }
                }
                Some(joined) = dials.join_next(), if !dials.is_empty() => {
                    match joined {
                        Ok((_, Ok(connection))) => return self.finish(peer, connection),
                        Ok((from, Err(error))) => {
                            last_error = Some(classify(peer, &error, from));
                        }
                        Err(_) => {}
                    }
                }
                connection = server_wait => {
                    return match connection {
                        Some(connection) => Ok(self.adopt(peer, connection)),
                        None => Err(PunchError::new(peer, PunchFailure::Setup, "connection waiter dropped")),
                    };
                }
                () = sleep_until(deadline) => {
                    if let Some(error) = last_error {
                        return Err(error);
                    }
                    return Err(match seen {
                        None => PunchError::new(
                            peer,
                            PunchFailure::SymmetricNatSuspected,
                            format!("no probe answered within {:?}", self.protocol.probe_timeout),
                        ),
                        Some(_) if self.stats.accept_errors.load(Ordering::Relaxed) > errors_before => {
                            PunchError::new(peer, PunchFailure::HandshakeRejected, "incoming handshake failed")
                        }
                        Some(_) => PunchError::new(peer, PunchFailure::Timeout, "path opened but the handshake did not complete"),
                    });
                }
            }
        }
    }

    fn finish(
        &self,
        peer: NodeId,
        connection: AuthenticatedConnection,
    ) -> Result<PeerConnection, PunchError> {
        if connection.peer_id() != peer {
            connection.close(quinn::VarInt::from_u32(0), b"unexpected peer");
            return Err(PunchError::new(
                peer,
                PunchFailure::Unauthorized,
                "handshake authenticated a different node",
            ));
        }
        Ok(self.adopt(peer, PeerConnection::from(connection)))
    }

    /// Remember the address of an adopted connection.
    fn adopt(&self, peer: NodeId, connection: PeerConnection) -> PeerConnection {
        let addr = connection.remote_address();
        let now = SystemTime::now();
        if let Err(error) = self.state.record_success(peer, addr, now) {
            tracing::warn!(%peer, %error, "cannot record the successful address");
        }
        self.book.upsert(
            peer,
            ScoredCandidate::new(
                Candidate {
                    kind: CandidateKind::Reflexive,
                    scope: scope_of(addr.ip()),
                    addr,
                    priority: 0,
                    observed_by: None,
                },
                CandidateSource::LastKnownGood,
                CONFIDENCE_PUNCHED,
            ),
        );
        self.book.mark_ok(peer, addr, now);
        tracing::info!(%peer, %addr, "hole punched connection established");
        connection
    }

    fn register_waiter(
        self: &Arc<Self>,
        peer: NodeId,
    ) -> Option<(WaiterGuard, oneshot::Receiver<PeerConnection>)> {
        let mut waiters = lock(&self.waiters);
        if waiters.get(&peer).is_some_and(|w| !w.tx.is_closed()) {
            return None;
        }
        let token = self.next_token.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        waiters.insert(peer, Waiter { token, tx });
        Some((
            WaiterGuard {
                inner: self.clone(),
                peer,
                token,
            },
            rx,
        ))
    }

    /// Our candidates: addresses Signal observed (reflexive) and the local socket (host).
    async fn local_candidates(&self) -> Vec<Candidate> {
        if self.signals.observed_addrs().is_empty() && !self.signals.connected_signals().is_empty()
        {
            let deadline = Instant::now() + self.config.observe_wait;
            while self.signals.observed_addrs().is_empty() && Instant::now() < deadline {
                sleep(OBSERVE_POLL).await;
            }
        }
        let mut out: Vec<Candidate> = Vec::new();
        for (signal, addr) in self.signals.observed_addrs() {
            if out.iter().all(|c| c.addr != addr) {
                out.push(Candidate {
                    kind: CandidateKind::Reflexive,
                    scope: scope_of(addr.ip()),
                    addr,
                    priority: 100,
                    observed_by: Some(signal),
                });
            }
        }
        if let Ok(addr) = self.endpoint.local_addr()
            && !addr.ip().is_unspecified()
            && out.iter().all(|c| c.addr != addr)
        {
            out.push(Candidate {
                kind: CandidateKind::Host,
                scope: scope_of(addr.ip()),
                addr,
                priority: 50,
                observed_by: None,
            });
        }
        out.truncate(self.config.max_candidates);
        out
    }

    /// Candidate addresses worth probing: no loopback/link-local/unspecified, port set,
    /// deduplicated and capped. A member could list arbitrary targets, so the cap and the
    /// Mux rate limits bound the traffic this can cause.
    fn sanitize(&self, candidates: &[Candidate]) -> Vec<SocketAddr> {
        let mut out: Vec<SocketAddr> = Vec::new();
        for candidate in candidates {
            let addr = candidate.addr;
            let usable = addr.port() != 0
                && !addr.ip().is_unspecified()
                && !addr.ip().is_multicast()
                && !matches!(
                    candidate.scope,
                    CandidateScope::Loopback | CandidateScope::LinkLocal
                );
            if usable && !out.contains(&addr) {
                out.push(addr);
            }
            if out.len() >= self.config.max_candidates {
                break;
            }
        }
        out
    }
}

fn classify(peer: NodeId, error: &TransportError, addr: SocketAddr) -> PunchError {
    let kind = match error {
        TransportError::NotMember(_) | TransportError::UnexpectedPeer { .. } => {
            PunchFailure::Unauthorized
        }
        TransportError::HandshakeTimeout(_) => PunchFailure::Timeout,
        _ => PunchFailure::HandshakeRejected,
    };
    PunchError::new(peer, kind, format!("handshake with {addr} failed: {error}"))
}

/// Owns the probe handle: registers sessions, sends probes and routes incoming ones.
async fn dispatcher(
    inner: Arc<Inner>,
    mut handle: ProbeHandle,
    mut commands: mpsc::UnboundedReceiver<ProbeCmd>,
) {
    let mut routes: HashMap<[u8; 16], mpsc::Sender<(SocketAddr, ProbePacket)>> = HashMap::new();
    loop {
        tokio::select! {
            command = commands.recv() => match command {
                None => break,
                Some(ProbeCmd::Register { session, tx }) => {
                    handle.register_session(session);
                    routes.insert(session, tx);
                }
                Some(ProbeCmd::Unregister(session)) => {
                    handle.unregister_session(&session);
                    routes.remove(&session);
                }
                Some(ProbeCmd::Send { to, packet }) => {
                    if handle.send(to, &packet).is_ok() {
                        inner.stats.probes_sent.fetch_add(1, Ordering::Relaxed);
                    }
                }
            },
            probe = handle.recv() => match probe {
                None => break,
                Some((from, packet)) => {
                    if let Some(route) = routes.get(&packet.session) {
                        let _ = route.try_send((from, packet));
                    }
                }
            },
        }
    }
}

/// Single reader of `PeerEndpoint::accept`; routes connections to the flow waiting for that
/// peer and queues all others for [`Puncher::accept`].
async fn acceptor(inner: Arc<Inner>) {
    loop {
        match inner.endpoint.accept().await {
            Ok(connection) => {
                let peer = connection.peer_id();
                let connection = PeerConnection::from(connection);
                let waiter = lock(&inner.waiters).remove(&peer);
                let leftover = match waiter {
                    Some(waiter) => waiter.tx.send(connection).err(),
                    None => Some(connection),
                };
                if let Some(connection) = leftover
                    && inner.incoming_tx.try_send(connection).is_err()
                {
                    tracing::warn!(%peer, "incoming connection queue is full or closed; dropped");
                }
            }
            Err(TransportError::EndpointClosed) => break,
            Err(error) => {
                inner.stats.accept_errors.fetch_add(1, Ordering::Relaxed);
                tracing::info!(%error, "incoming handshake failed");
            }
        }
    }
}

/// Routes Signal events: Accepts to the waiting `connect_via_signal`, Connects to a
/// responder task. Responder tasks live in a set that is dropped (aborted) with this task.
async fn event_loop(inner: Arc<Inner>, mut events: mpsc::Receiver<SignalEvent>) {
    let mut responders: JoinSet<()> = JoinSet::new();
    loop {
        tokio::select! {
            event = events.recv() => match event {
                None => break,
                Some(SignalEvent::Accept(accept)) => route_accept(&inner, &accept),
                Some(SignalEvent::Connect(connect)) => {
                    let inner = inner.clone();
                    responders.spawn(async move {
                        let _ = inner.respond(connect).await;
                    });
                }
            },
            Some(_) = responders.join_next(), if !responders.is_empty() => {}
        }
    }
}

fn route_accept(inner: &Inner, accept: &SignedAccept) {
    let Ok(body) = verify_accept(accept) else {
        tracing::debug!("dropping Accept with a bad signature");
        return;
    };
    if body.to != inner.local_id || !inner.is_member(body.from) {
        tracing::debug!(from = %body.from, "dropping Accept for another node or from a non-member");
        return;
    }
    let mut pending = lock(&inner.pending);
    let matches = pending
        .get(&body.in_reply_to)
        .is_some_and(|p| p.peer == body.from);
    if !matches {
        tracing::debug!(from = %body.from, "dropping Accept that matches no pending Connect");
        return;
    }
    if let Some(entry) = pending.remove(&body.in_reply_to) {
        let _ = entry.tx.send(body);
    }
}
