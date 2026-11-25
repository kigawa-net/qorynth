//! Happy Eyeballs style connection establishment (nat-traversal.md §3).
//!
//! [`Connector::connect`] collects candidates from the state store and every
//! [`Discovery`], then dials them concurrently with staggered starts:
//!
//! 1. Known addresses (last-known-good, membership, static) start immediately.
//! 2. Host, reflexive and relay candidates follow in that order, each starting
//!    `probe_interval` (default 150 ms) after the previous one *starts*. A slow or failed
//!    attempt never delays the next one, and the address family does not matter.
//! 3. The first attempt that completes mTLS for the expected node ID wins. The rest are
//!    cancelled, and any that finished at the same moment are closed.
//! 4. The winner's address goes to the [`StateStore`] and the [`CandidateBook`].
//!
//! Discovery runs concurrently with dialing, so a stalled Signal never delays the
//! known addresses.
//!
//! The connector does **not** enforce the QUIC role rule of p2p-transport.md §4.1; the
//! caller decides whether to dial, typically with [`should_dial`] (the node with the
//! smaller ID is the client). Authentication is the dialer's job: [`PeerEndpoint`] pins the
//! expected node ID and checks membership, and nothing here weakens that.

use std::{
    collections::{HashMap, HashSet},
    fmt,
    future::Future,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, SystemTime},
};

use qorynth_proto::{Candidate, CandidateKind, NodeId, ProtocolConfig};
use qorynth_transport::{Alpn, PeerEndpoint, TransportError, VarInt};
use thiserror::Error;
use tokio::{
    task::JoinSet,
    time::{Instant, sleep_until, timeout},
};

use crate::{
    PeerConnection,
    candidates::{CandidateBook, CandidateSource, ScoredCandidate},
    discovery::{Discovery, scope_of},
    state_store::StateStore,
};

const CONFIDENCE_LAST_KNOWN_GOOD: f32 = 0.8;
const CONFIDENCE_MEMBERSHIP: f32 = 0.6;

/// Whether `local` should initiate the QUIC connection to `remote` (smaller ID dials).
pub fn should_dial(local: NodeId, remote: NodeId) -> bool {
    local < remote
}

/// A dial failure with a human-readable reason.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DialError(pub String);

impl fmt::Display for DialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<TransportError> for DialError {
    fn from(error: TransportError) -> Self {
        Self(error.to_string())
    }
}

/// A connection the connector can discard when another attempt wins.
pub trait DialedConnection: Send + 'static {
    fn close(&self);
}

impl DialedConnection for PeerConnection {
    fn close(&self) {
        PeerConnection::close(self, VarInt::from_u32(0), b"superseded");
    }
}

/// Opens one authenticated connection to `peer` at `addr`.
///
/// Implementations must only return a connection whose remote node ID equals `peer`.
pub trait Dialer: Send + Sync + 'static {
    type Conn: DialedConnection;

    fn dial(
        &self,
        addr: SocketAddr,
        peer: NodeId,
        alpn: Alpn,
    ) -> impl Future<Output = Result<Self::Conn, DialError>> + Send;
}

impl Dialer for PeerEndpoint {
    type Conn = PeerConnection;

    async fn dial(
        &self,
        addr: SocketAddr,
        peer: NodeId,
        alpn: Alpn,
    ) -> Result<PeerConnection, DialError> {
        let connection = self.connect_with_alpn(addr, peer, alpn).await?;
        Ok(PeerConnection::from(connection))
    }
}

/// How one attempt failed.
#[derive(Clone, Debug, PartialEq)]
pub struct AttemptFailure {
    pub addr: SocketAddr,
    pub kind: CandidateKind,
    pub source: CandidateSource,
    pub reason: String,
}

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ConnectError {
    #[error("no candidate addresses for peer {0}")]
    NoCandidates(NodeId),
    #[error("every attempt to reach peer {peer} failed: {}", summarize(.failures))]
    AllFailed {
        peer: NodeId,
        failures: Vec<AttemptFailure>,
    },
    #[error("connecting to peer {peer} timed out after {limit:?}: {}", summarize(.failures))]
    Timeout {
        peer: NodeId,
        limit: Duration,
        /// Failed attempts plus those still running at the deadline.
        failures: Vec<AttemptFailure>,
    },
}

impl ConnectError {
    pub fn failures(&self) -> &[AttemptFailure] {
        match self {
            Self::NoCandidates(_) => &[],
            Self::AllFailed { failures, .. } | Self::Timeout { failures, .. } => failures,
        }
    }

    /// Failures of one candidate kind, e.g. everything that went wrong on host paths.
    pub fn failures_of(&self, kind: CandidateKind) -> impl Iterator<Item = &AttemptFailure> {
        self.failures().iter().filter(move |f| f.kind == kind)
    }
}

fn kind_name(kind: CandidateKind) -> &'static str {
    match kind {
        CandidateKind::Host => "host",
        CandidateKind::Reflexive => "reflexive",
        CandidateKind::Relay => "relay",
    }
}

fn summarize(failures: &[AttemptFailure]) -> String {
    failures
        .iter()
        .map(|f| format!("{} {}: {}", kind_name(f.kind), f.addr, f.reason))
        .collect::<Vec<_>>()
        .join("; ")
}

#[derive(Clone, Copy, Debug)]
pub struct ConnectorConfig {
    /// Limit for the whole `connect` call.
    pub overall_timeout: Duration,
    /// Limit for a single dial, on top of the transport's handshake timeout.
    pub attempt_timeout: Duration,
}

impl ConnectorConfig {
    pub fn from_protocol(protocol: &ProtocolConfig) -> Self {
        Self {
            overall_timeout: Duration::from_secs(10),
            attempt_timeout: protocol.probe_timeout,
        }
    }
}

pub struct Connector<D: Dialer> {
    dialer: Arc<D>,
    book: Arc<CandidateBook>,
    discovery: Vec<Arc<dyn Discovery>>,
    state: Arc<dyn StateStore>,
    protocol: ProtocolConfig,
    config: ConnectorConfig,
}

struct Meta {
    addr: SocketAddr,
    kind: CandidateKind,
    source: CandidateSource,
}

impl Meta {
    fn failure(&self, reason: impl Into<String>) -> AttemptFailure {
        AttemptFailure {
            addr: self.addr,
            kind: self.kind,
            source: self.source,
            reason: reason.into(),
        }
    }
}

impl<D: Dialer> Connector<D> {
    pub fn new(
        dialer: D,
        book: Arc<CandidateBook>,
        discovery: Vec<Arc<dyn Discovery>>,
        state: Arc<dyn StateStore>,
        protocol: ProtocolConfig,
    ) -> Self {
        let config = ConnectorConfig::from_protocol(&protocol);
        Self {
            dialer: Arc::new(dialer),
            book,
            discovery,
            state,
            protocol,
            config,
        }
    }

    pub fn with_config(mut self, config: ConnectorConfig) -> Self {
        self.config = config;
        self
    }

    pub fn book(&self) -> &Arc<CandidateBook> {
        &self.book
    }

    fn seed_from_state(&self, peer: NodeId) {
        if let Some((addr, at)) = self.state.last_known_good(peer) {
            let mut scored = ScoredCandidate::new(
                guessed_host(addr),
                CandidateSource::LastKnownGood,
                CONFIDENCE_LAST_KNOWN_GOOD,
            );
            scored.last_ok = Some(at);
            self.book.upsert(peer, scored);
        }
        for addr in self.state.known_peer(peer) {
            self.book.upsert(
                peer,
                ScoredCandidate::new(
                    guessed_host(addr),
                    CandidateSource::Membership,
                    CONFIDENCE_MEMBERSHIP,
                ),
            );
        }
    }

    /// Connect to `peer` over `alpn`. See the module documentation for the schedule.
    pub async fn connect(&self, peer: NodeId, alpn: Alpn) -> Result<D::Conn, ConnectError> {
        let started = Instant::now();
        let deadline = started + self.config.overall_timeout;
        let interval = self.protocol.probe_interval;
        self.seed_from_state(peer);

        let mut discoveries: JoinSet<Vec<ScoredCandidate>> = JoinSet::new();
        for source in &self.discovery {
            let source = source.clone();
            discoveries.spawn(async move { source.candidates(peer).await });
        }

        // Known addresses go first, so the staggered sequence begins one interval later.
        let mut next_slot = if self
            .book
            .ordered(peer)
            .iter()
            .any(|c| c.source.is_known_address())
        {
            started + interval
        } else {
            started
        };
        let mut launched: HashSet<SocketAddr> = HashSet::new();
        let mut attempts: JoinSet<Result<D::Conn, DialError>> = JoinSet::new();
        let mut inflight: HashMap<tokio::task::Id, Meta> = HashMap::new();
        let mut failures: Vec<AttemptFailure> = Vec::new();
        let overall = sleep_until(deadline);
        tokio::pin!(overall);

        loop {
            let now = Instant::now();
            let mut wake = None;
            for candidate in self.book.ordered(peer) {
                let addr = candidate.addr();
                if launched.contains(&addr) {
                    continue;
                }
                if !candidate.source.is_known_address() {
                    if next_slot > now {
                        wake = Some(next_slot);
                        break;
                    }
                    next_slot = now + interval;
                }
                launched.insert(addr);
                let meta = Meta {
                    addr,
                    kind: candidate.candidate.kind,
                    source: candidate.source,
                };
                let dialer = self.dialer.clone();
                let limit = self.config.attempt_timeout;
                let handle = attempts.spawn(async move {
                    match timeout(limit, dialer.dial(addr, peer, alpn)).await {
                        Ok(result) => result,
                        Err(_) => Err(DialError(format!("attempt timed out after {limit:?}"))),
                    }
                });
                inflight.insert(handle.id(), meta);
            }

            if attempts.is_empty() && discoveries.is_empty() && wake.is_none() {
                return Err(if failures.is_empty() {
                    ConnectError::NoCandidates(peer)
                } else {
                    ConnectError::AllFailed { peer, failures }
                });
            }

            tokio::select! {
                Some(done) = attempts.join_next_with_id(), if !attempts.is_empty() => {
                    let (id, outcome) = match done {
                        Ok((id, outcome)) => (id, outcome.map_err(|e| e.0)),
                        Err(error) => (error.id(), Err(format!("attempt task failed: {error}"))),
                    };
                    let Some(meta) = inflight.remove(&id) else { continue };
                    match outcome {
                        Ok(conn) => {
                            attempts.abort_all();
                            discoveries.abort_all();
                            // Close attempts that completed at the same moment.
                            while let Some(done) = attempts.join_next().await {
                                if let Ok(Ok(extra)) = done {
                                    extra.close();
                                }
                            }
                            self.record_success(peer, meta.addr);
                            return Ok(conn);
                        }
                        Err(reason) => {
                            tracing::debug!(%peer, addr = %meta.addr, %reason, "attempt failed");
                            self.book.mark_fail(peer, meta.addr);
                            failures.push(meta.failure(reason));
                        }
                    }
                }
                Some(found) = discoveries.join_next(), if !discoveries.is_empty() => {
                    for candidate in found.unwrap_or_default() {
                        self.book.upsert(peer, candidate);
                    }
                }
                () = async {
                    match wake {
                        Some(at) => sleep_until(at).await,
                        None => std::future::pending().await,
                    }
                } => {}
                () = &mut overall => {
                    attempts.abort_all();
                    discoveries.abort_all();
                    for meta in inflight.values() {
                        failures.push(meta.failure("still in progress at the overall timeout"));
                    }
                    return Err(ConnectError::Timeout {
                        peer,
                        limit: self.config.overall_timeout,
                        failures,
                    });
                }
            }
        }
    }

    fn record_success(&self, peer: NodeId, addr: SocketAddr) {
        let at = SystemTime::now();
        self.book.mark_ok(peer, addr, at);
        if let Err(error) = self.state.record_success(peer, addr, at) {
            tracing::warn!(%peer, %addr, %error, "cannot record last-known-good address");
        }
    }
}

fn guessed_host(addr: SocketAddr) -> Candidate {
    Candidate {
        kind: CandidateKind::Host,
        scope: scope_of(addr.ip()),
        addr,
        priority: 0,
        observed_by: None,
    }
}

#[cfg(test)]
mod tests {
    use std::{
        future::pending,
        sync::{
            Mutex,
            atomic::{AtomicBool, Ordering},
        },
    };

    use qorynth_proto::CandidateScope;

    use super::*;
    use crate::{discovery::BoxFuture, state_store::MemoryStateStore};

    fn id(n: u8) -> NodeId {
        NodeId::from_bytes([n; 32])
    }

    fn a(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[derive(Clone, Copy)]
    struct Plan {
        delay: Duration,
        ok: bool,
    }

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    #[derive(Default)]
    struct Log {
        starts: Vec<(SocketAddr, Instant)>,
        conns: Vec<(SocketAddr, Arc<AtomicBool>)>,
        cancelled: Vec<SocketAddr>,
    }

    struct FakeConn {
        addr: SocketAddr,
        closed: Arc<AtomicBool>,
    }

    impl DialedConnection for FakeConn {
        fn close(&self) {
            self.closed.store(true, Ordering::SeqCst);
        }
    }

    struct Guard {
        addr: SocketAddr,
        log: Arc<Mutex<Log>>,
        done: bool,
    }

    impl Drop for Guard {
        fn drop(&mut self) {
            if !self.done {
                self.log.lock().unwrap().cancelled.push(self.addr);
            }
        }
    }

    /// Dials by plan; addresses without a plan never complete.
    struct FakeDialer {
        plans: HashMap<SocketAddr, Plan>,
        log: Arc<Mutex<Log>>,
    }

    impl Dialer for FakeDialer {
        type Conn = FakeConn;

        fn dial(
            &self,
            addr: SocketAddr,
            _peer: NodeId,
            _alpn: Alpn,
        ) -> impl Future<Output = Result<FakeConn, DialError>> + Send {
            let plan = self.plans.get(&addr).copied();
            let log = self.log.clone();
            async move {
                log.lock().unwrap().starts.push((addr, Instant::now()));
                let mut guard = Guard {
                    addr,
                    log: log.clone(),
                    done: false,
                };
                let Some(plan) = plan else { pending().await };
                tokio::time::sleep(plan.delay).await;
                guard.done = true;
                if plan.ok {
                    let closed = Arc::new(AtomicBool::new(false));
                    log.lock().unwrap().conns.push((addr, closed.clone()));
                    Ok(FakeConn { addr, closed })
                } else {
                    Err(DialError(format!("refused by {addr}")))
                }
            }
        }
    }

    struct Fixed(Vec<ScoredCandidate>);

    impl Discovery for Fixed {
        fn candidates(&self, _peer: NodeId) -> BoxFuture<'_, Vec<ScoredCandidate>> {
            let list = self.0.clone();
            Box::pin(async move { list })
        }
    }

    struct Hanging;

    impl Discovery for Hanging {
        fn candidates(&self, _peer: NodeId) -> BoxFuture<'_, Vec<ScoredCandidate>> {
            Box::pin(pending())
        }
    }

    fn sig(kind: CandidateKind, addr: &str) -> ScoredCandidate {
        ScoredCandidate::new(
            Candidate {
                kind,
                scope: CandidateScope::Global,
                addr: a(addr),
                priority: 0,
                observed_by: None,
            },
            CandidateSource::Signal(id(9)),
            0.5,
        )
    }

    struct Harness {
        connector: Connector<FakeDialer>,
        log: Arc<Mutex<Log>>,
        state: Arc<MemoryStateStore>,
        t0: Instant,
    }

    fn harness(
        plans: &[(&str, u64, bool)],
        discovery: Vec<Arc<dyn Discovery>>,
        prepare: impl FnOnce(&MemoryStateStore),
    ) -> Harness {
        let log = Arc::new(Mutex::new(Log::default()));
        let dialer = FakeDialer {
            plans: plans
                .iter()
                .map(|&(addr, delay, ok)| {
                    (
                        a(addr),
                        Plan {
                            delay: ms(delay),
                            ok,
                        },
                    )
                })
                .collect(),
            log: log.clone(),
        };
        let state = Arc::new(MemoryStateStore::new());
        prepare(&state);
        let connector = Connector::new(
            dialer,
            Arc::new(CandidateBook::new()),
            discovery,
            state.clone(),
            ProtocolConfig::default(),
        )
        .with_config(ConnectorConfig {
            overall_timeout: Duration::from_secs(10),
            attempt_timeout: Duration::from_secs(2),
        });
        Harness {
            connector,
            log,
            state,
            t0: Instant::now(),
        }
    }

    impl Harness {
        fn start_offsets(&self) -> Vec<(String, Duration)> {
            let mut v: Vec<_> = self
                .log
                .lock()
                .unwrap()
                .starts
                .iter()
                .map(|(addr, at)| (addr.to_string(), *at - self.t0))
                .collect();
            v.sort_by_key(|(_, at)| *at);
            v
        }
    }

    fn three_tiers() -> Arc<dyn Discovery> {
        Arc::new(Fixed(vec![
            sig(CandidateKind::Relay, "3.3.3.3:1"),
            sig(CandidateKind::Host, "1.1.1.1:1"),
            sig(CandidateKind::Reflexive, "2.2.2.2:1"),
        ]))
    }

    #[tokio::test(start_paused = true)]
    async fn attempts_start_150ms_apart_in_tier_order() {
        let h = harness(&[], vec![three_tiers()], |_| {});
        let err = h.connector.connect(id(1), Alpn::P2p).await.err().unwrap();
        // Every attempt hangs until its 2 s timeout.
        assert!(matches!(err, ConnectError::AllFailed { .. }), "{err}");
        assert_eq!(
            h.start_offsets(),
            vec![
                ("1.1.1.1:1".to_string(), ms(0)),
                ("2.2.2.2:1".to_string(), ms(150)),
                ("3.3.3.3:1".to_string(), ms(300)),
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn known_address_starts_immediately_and_staggering_follows() {
        let h = harness(&[], vec![three_tiers()], |s| {
            s.record_success(id(1), a("9.9.9.9:1"), SystemTime::now())
                .unwrap();
        });
        let _ = h.connector.connect(id(1), Alpn::P2p).await;
        let offsets = h.start_offsets();
        assert_eq!(offsets[0], ("9.9.9.9:1".to_string(), ms(0)));
        assert_eq!(offsets[1], ("1.1.1.1:1".to_string(), ms(150)));
        assert_eq!(offsets[2], ("2.2.2.2:1".to_string(), ms(300)));
        assert_eq!(offsets[3], ("3.3.3.3:1".to_string(), ms(450)));
    }

    #[tokio::test(start_paused = true)]
    async fn first_success_wins_even_if_started_later() {
        // Host is slow (1 s); reflexive starts at 150 ms and finishes at 250 ms.
        let h = harness(
            &[("1.1.1.1:1", 1000, true), ("2.2.2.2:1", 100, true)],
            vec![three_tiers()],
            |_| {},
        );
        let conn = h.connector.connect(id(1), Alpn::P2p).await.unwrap();
        assert_eq!(conn.addr, a("2.2.2.2:1"));
        assert_eq!(Instant::now() - h.t0, ms(250));
        let log = h.log.lock().unwrap();
        // The slow host attempt was cancelled; the relay attempt never started.
        assert_eq!(log.cancelled, vec![a("1.1.1.1:1")]);
        assert!(log.starts.iter().all(|(addr, _)| *addr != a("3.3.3.3:1")));
        drop(log);
        // The winner is remembered.
        assert_eq!(
            h.state.last_known_good(id(1)).map(|(addr, _)| addr),
            Some(a("2.2.2.2:1"))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn simultaneous_losers_are_closed() {
        // Host and reflexive both finish at 200 ms.
        let h = harness(
            &[("1.1.1.1:1", 200, true), ("2.2.2.2:1", 50, true)],
            vec![three_tiers()],
            |_| {},
        );
        let conn = h.connector.connect(id(1), Alpn::P2p).await.unwrap();
        let log = h.log.lock().unwrap();
        assert_eq!(log.conns.len(), 2);
        for (addr, closed) in &log.conns {
            assert_eq!(closed.load(Ordering::SeqCst), *addr != conn.addr, "{addr}");
        }
        assert!(!conn.closed.load(Ordering::SeqCst));
    }

    #[tokio::test(start_paused = true)]
    async fn ipv4_failure_does_not_block_ipv6() {
        let discovery: Arc<dyn Discovery> = Arc::new(Fixed(vec![
            sig(CandidateKind::Host, "10.0.0.1:1"),
            sig(CandidateKind::Host, "[fd00::1]:1"),
        ]));
        for (v4_ok, v6_ok) in [(false, true), (true, false)] {
            let h = harness(
                &[("10.0.0.1:1", 0, v4_ok), ("[fd00::1]:1", 0, v6_ok)],
                vec![discovery.clone()],
                |_| {},
            );
            let conn = h.connector.connect(id(1), Alpn::P2p).await.unwrap();
            assert_eq!(conn.addr.is_ipv4(), v4_ok);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn signal_outage_does_not_stop_known_addresses() {
        let static_candidate = ScoredCandidate::new(
            Candidate {
                kind: CandidateKind::Host,
                scope: CandidateScope::Lan,
                addr: a("10.0.0.7:1"),
                priority: 0,
                observed_by: None,
            },
            CandidateSource::Static,
            0.7,
        );
        let discovery: Vec<Arc<dyn Discovery>> =
            vec![Arc::new(Hanging), Arc::new(Fixed(vec![static_candidate]))];
        let h = harness(&[("10.0.0.7:1", 20, true)], discovery, |_| {});
        let conn = h.connector.connect(id(1), Alpn::P2p).await.unwrap();
        assert_eq!(conn.addr, a("10.0.0.7:1"));
        assert_eq!(Instant::now() - h.t0, ms(20));

        // Last-known-good alone, with discovery completely stuck.
        let h = harness(&[("10.0.0.8:1", 5, true)], vec![Arc::new(Hanging)], |s| {
            s.record_success(id(1), a("10.0.0.8:1"), SystemTime::now())
                .unwrap();
        });
        let conn = h.connector.connect(id(1), Alpn::P2p).await.unwrap();
        assert_eq!(conn.addr, a("10.0.0.8:1"));
    }

    #[tokio::test(start_paused = true)]
    async fn total_failure_reports_each_path() {
        let h = harness(
            &[
                ("1.1.1.1:1", 10, false),
                ("2.2.2.2:1", 20, false),
                ("3.3.3.3:1", 30, false),
            ],
            vec![three_tiers()],
            |_| {},
        );
        let err = h.connector.connect(id(1), Alpn::P2p).await.err().unwrap();
        let ConnectError::AllFailed { failures, .. } = &err else {
            panic!("{err}");
        };
        assert_eq!(failures.len(), 3);
        for (kind, addr) in [
            (CandidateKind::Host, "1.1.1.1:1"),
            (CandidateKind::Reflexive, "2.2.2.2:1"),
            (CandidateKind::Relay, "3.3.3.3:1"),
        ] {
            let f: Vec<_> = err.failures_of(kind).collect();
            assert_eq!(f.len(), 1);
            assert_eq!(f[0].addr, a(addr));
            assert_eq!(f[0].reason, format!("refused by {addr}"));
        }
        let text = err.to_string();
        assert!(text.contains("host 1.1.1.1:1: refused"), "{text}");
        assert!(text.contains("relay 3.3.3.3:1"), "{text}");
    }

    #[tokio::test(start_paused = true)]
    async fn overall_timeout_and_no_candidates() {
        let h = harness(&[], vec![three_tiers()], |_| {});
        let connector = h.connector.with_config(ConnectorConfig {
            overall_timeout: ms(400),
            attempt_timeout: Duration::from_secs(60),
        });
        let err = connector.connect(id(1), Alpn::P2p).await.err().unwrap();
        let ConnectError::Timeout { failures, .. } = &err else {
            panic!("{err}");
        };
        assert_eq!(failures.len(), 3);
        assert!(failures[0].reason.contains("overall timeout"));

        let empty = harness(&[], vec![], |_| {});
        let err = empty
            .connector
            .connect(id(1), Alpn::P2p)
            .await
            .err()
            .unwrap();
        assert!(matches!(err, ConnectError::NoCandidates(_)));
    }

    #[test]
    fn smaller_id_dials() {
        assert!(should_dial(id(1), id(2)));
        assert!(!should_dial(id(2), id(1)));
        assert!(!should_dial(id(1), id(1)));
    }
}
