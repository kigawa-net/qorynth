//! Node-side client for a set of Signaling servers.
//!
//! [`SignalSet`] keeps one subscribed connection per Signal, registers the node's record
//! on every heartbeat, and answers lookups from whichever Signals are reachable.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::BytesMut;
use qorynth_proto::{
    Candidate, CandidateKind, ClientMsg, FrameError, NodeId, PeerRecordBody, ProtocolConfig,
    RecordSigner, RejectReason, Role, ServerMsg, SignatureError, SignedAccept, SignedConnect,
    SignedRecord, decode_frame, encode_frame, sign_record, verify_accept, verify_connect,
    verify_record,
};
use qorynth_transport::{Alpn, AuthenticatedConnection, PeerEndpoint, RecvStream, TransportError};
use thiserror::Error;
use tokio::{
    sync::{mpsc, watch},
    task::JoinSet,
    time::timeout,
};

use crate::discovery::scope_of;

pub(crate) const CORROBORATED_REFLEXIVE_PRIORITY: u16 = 100;
const PROVISIONAL_REFLEXIVE_PRIORITY: u16 = 25;
const HOST_PRIORITY: u16 = 50;

const MIN_BACKOFF: Duration = Duration::from_millis(100);
const MAX_BACKOFF: Duration = Duration::from_secs(5);
const MAX_FRAME: u32 = 64 * 1024;
const EVENT_QUEUE: usize = 256;

/// The signer must be usable from background tasks.
pub type SharedSigner = Arc<dyn RecordSigner + Send + Sync>;

/// Source of strictly increasing heartbeat sequence numbers.
pub trait SeqSource: Send + Sync {
    fn next_seq(&self) -> u64;

    /// Fallible variant used by the heartbeat. Durable sources return `None` when the
    /// new counter value could not be persisted, and the heartbeat then skips that round.
    fn try_next_seq(&self) -> Option<u64> {
        Some(self.next_seq())
    }
}

/// In-memory sequence counter starting at 1.
///
/// Not persisted: after a node restart the counter starts over and Signal refuses the
/// records as stale until the old one expires. Use [`crate::state_store::StoreSeq`] for a
/// counter that survives restarts.
#[derive(Debug)]
pub struct AtomicSeq(AtomicU64);

impl AtomicSeq {
    pub fn new(start: u64) -> Self {
        Self(AtomicU64::new(start))
    }
}

impl Default for AtomicSeq {
    fn default() -> Self {
        Self::new(1)
    }
}

impl SeqSource for AtomicSeq {
    fn next_seq(&self) -> u64 {
        self.0.fetch_add(1, Ordering::Relaxed)
    }
}

/// A Signal server to dial: its UDP address and the member ID its certificate must have.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SignalTarget {
    pub addr: SocketAddr,
    pub node_id: NodeId,
}

/// Events pushed by Signal on the subscription stream (signatures already verified,
/// addressed to this node).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SignalEvent {
    Connect(SignedConnect),
    Accept(SignedAccept),
}

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum SignalError {
    #[error("no connected Signal")]
    NoSignal,
    #[error("Signal rejected the request ({0:?})")]
    Rejected(RejectReason),
    #[error("unexpected reply from Signal")]
    UnexpectedReply,
    #[error("request timed out")]
    Timeout,
    #[error("transport error: {0}")]
    Transport(#[from] TransportError),
    #[error("stream error: {0}")]
    Stream(Box<dyn std::error::Error + Send + Sync>),
    #[error("frame error: {0}")]
    Frame(#[from] FrameError),
    #[error("signing error: {0}")]
    Signature(#[from] SignatureError),
}

fn stream_err(error: impl std::error::Error + Send + Sync + 'static) -> SignalError {
    SignalError::Stream(Box::new(error))
}

/// A lookup result whose signature and node ID were verified locally.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FoundRecord {
    pub body: PeerRecordBody,
    pub signed: SignedRecord,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

struct Link {
    target: SignalTarget,
    conn: Mutex<Option<Arc<AuthenticatedConnection>>>,
    observed: Mutex<Option<SocketAddr>>,
}

impl Link {
    fn connection(&self) -> Option<Arc<AuthenticatedConnection>> {
        lock(&self.conn).clone()
    }
}

/// Handle to the background Signal connections. Dropping it stops all tasks.
pub struct SignalSet {
    links: Vec<Arc<Link>>,
    events: Mutex<Option<mpsc::Receiver<SignalEvent>>>,
    tasks: JoinSet<()>,
    request_timeout: Duration,
}

impl SignalSet {
    /// Start connecting to every target. `endpoint` must have been configured with
    /// [`Alpn::Signal`] and must trust every target's ID as a member.
    ///
    /// Each heartbeat signs one record with a fresh sequence number, host and observed
    /// candidates, and `ttl = record_ttl`. Every Signal gets the same signed bytes.
    pub fn start(
        endpoint: PeerEndpoint,
        targets: Vec<SignalTarget>,
        signer: SharedSigner,
        seq: Arc<dyn SeqSource>,
        protocol: ProtocolConfig,
    ) -> SignalSet {
        let request_timeout = Duration::from_secs(5);
        let local_id = endpoint.local_peer_id();
        let (record_tx, record_rx) = watch::channel(None::<SignedRecord>);
        let (events_tx, events_rx) = mpsc::channel(EVENT_QUEUE);
        let mut tasks = JoinSet::new();

        let links: Vec<Arc<Link>> = targets
            .into_iter()
            .map(|target| {
                Arc::new(Link {
                    target,
                    conn: Mutex::new(None),
                    observed: Mutex::new(None),
                })
            })
            .collect();
        tasks.spawn(heartbeat(
            record_tx,
            signer,
            seq,
            endpoint.clone(),
            links.clone(),
            protocol,
        ));
        for link in &links {
            tasks.spawn(run_link(
                link.clone(),
                endpoint.clone(),
                record_rx.clone(),
                events_tx.clone(),
                local_id,
                request_timeout,
            ));
        }
        SignalSet {
            links,
            events: Mutex::new(Some(events_rx)),
            tasks,
            request_timeout,
        }
    }

    /// Take the receiver of pushed events. Returns `None` after the first call.
    pub fn events(&self) -> Option<mpsc::Receiver<SignalEvent>> {
        lock(&self.events).take()
    }

    /// IDs of the Signals that currently have a live connection.
    pub fn connected_signals(&self) -> Vec<NodeId> {
        self.links
            .iter()
            .filter(|link| link.connection().is_some())
            .map(|link| link.target.node_id)
            .collect()
    }

    /// The address each Signal last observed for this node.
    pub fn observed_addrs(&self) -> Vec<(NodeId, SocketAddr)> {
        observed_addrs(&self.links).collect()
    }

    /// Ask every connected Signal concurrently and keep the record with the highest
    /// sequence (ties go to the larger body hash, as in the Signal store). Records that
    /// fail verification or name a different node are ignored.
    pub async fn lookup(&self, id: NodeId) -> Option<FoundRecord> {
        let mut asks = JoinSet::new();
        for link in &self.links {
            let Some(conn) = link.connection() else {
                continue;
            };
            let limit = self.request_timeout;
            asks.spawn(async move { request(&conn, &ClientMsg::Lookup(id), limit).await });
        }
        let mut best: Option<FoundRecord> = None;
        while let Some(joined) = asks.join_next().await {
            let Ok(Ok(ServerMsg::Record(Some(signed)))) = joined else {
                continue;
            };
            let Ok(body) = verify_record(&signed) else {
                continue;
            };
            if body.node_id != id {
                continue;
            }
            let better = match &best {
                None => true,
                Some(current) => {
                    (body.seq, signed.body_hash()) > (current.body.seq, current.signed.body_hash())
                }
            };
            if better {
                best = Some(FoundRecord { body, signed });
            }
        }
        best
    }

    /// Submit a Connect to the first Signal that accepts it; returns that Signal's ID.
    /// Acceptance means the request was queued locally or for forwarding.
    pub async fn send_connect(&self, connect: SignedConnect) -> Result<NodeId, SignalError> {
        self.relay(ClientMsg::Connect(connect)).await
    }

    /// Submit an Accept; see [`SignalSet::send_connect`].
    pub async fn send_accept(&self, accept: SignedAccept) -> Result<NodeId, SignalError> {
        self.relay(ClientMsg::Accept(accept)).await
    }

    async fn relay(&self, msg: ClientMsg) -> Result<NodeId, SignalError> {
        let mut last = SignalError::NoSignal;
        for link in &self.links {
            let Some(conn) = link.connection() else {
                continue;
            };
            match request(&conn, &msg, self.request_timeout).await {
                Ok(ServerMsg::Acknowledged) => return Ok(link.target.node_id),
                Ok(ServerMsg::Rejected(reason)) => last = SignalError::Rejected(reason),
                Ok(_) => last = SignalError::UnexpectedReply,
                Err(error) => last = error,
            }
        }
        Err(last)
    }

    /// Stop every background task and wait for them to finish.
    pub async fn shutdown(mut self) {
        self.tasks.abort_all();
        while self.tasks.join_next().await.is_some() {}
        for link in &self.links {
            *lock(&link.conn) = None;
        }
    }
}

fn observed_addrs(links: &[Arc<Link>]) -> impl Iterator<Item = (NodeId, SocketAddr)> + '_ {
    links
        .iter()
        .filter_map(|link| (*lock(&link.observed)).map(|addr| (link.target.node_id, addr)))
}

fn host_addr(local: SocketAddr, targets: impl Iterator<Item = SocketAddr>) -> Option<SocketAddr> {
    if !local.ip().is_unspecified() {
        return Some(local);
    }

    // A UDP connect selects a source address without sending a packet. Keep the
    // endpoint's port. Also try the default route when all Signals are on loopback.
    let default_route = if local.is_ipv4() {
        SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 9))
    } else {
        SocketAddr::from((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1), 9))
    };
    let socket = UdpSocket::bind(SocketAddr::new(local.ip(), 0)).ok()?;
    targets.chain([default_route]).find_map(|target| {
        if local.is_ipv4() && target.is_ipv6() {
            return None;
        }
        socket.connect(target).ok()?;
        let mut addr = socket.local_addr().ok()?;
        let ip = addr.ip().to_canonical();
        if ip.is_unspecified() || ip.is_loopback() {
            return None;
        }
        addr.set_port(local.port());
        Some(addr)
    })
}

fn heartbeat_candidates(
    host: Option<SocketAddr>,
    observations: impl Iterator<Item = (NodeId, SocketAddr)>,
) -> Vec<Candidate> {
    let mut candidates = Vec::new();
    if let Some(addr) = host {
        candidates.push(Candidate {
            kind: CandidateKind::Host,
            scope: scope_of(addr.ip()),
            addr,
            priority: HOST_PRIORITY,
            observed_by: None,
        });
    }
    let mut observers_by_addr = BTreeMap::<_, BTreeSet<_>>::new();
    for (signal, addr) in observations {
        observers_by_addr.entry(addr).or_default().insert(signal);
    }
    for (addr, observers) in observers_by_addr {
        candidates.push(Candidate {
            kind: CandidateKind::Reflexive,
            scope: scope_of(addr.ip()),
            addr,
            priority: if observers.len() >= 2 {
                CORROBORATED_REFLEXIVE_PRIORITY
            } else {
                PROVISIONAL_REFLEXIVE_PRIORITY
            },
            observed_by: observers.first().copied(),
        });
    }
    candidates
}

async fn heartbeat(
    record_tx: watch::Sender<Option<SignedRecord>>,
    signer: SharedSigner,
    seq: Arc<dyn SeqSource>,
    endpoint: PeerEndpoint,
    links: Vec<Arc<Link>>,
    protocol: ProtocolConfig,
) {
    let local_id = endpoint.local_peer_id();
    let period = protocol.heartbeat_interval.max(Duration::from_millis(10));
    let ttl_secs = u32::try_from(protocol.record_ttl.as_secs()).unwrap_or(u32::MAX);
    let mut ticker = tokio::time::interval(period);
    loop {
        ticker.tick().await;
        let Some(next) = seq.try_next_seq() else {
            continue;
        };
        let host = endpoint
            .local_addr()
            .ok()
            .and_then(|local| host_addr(local, links.iter().map(|link| link.target.addr)));
        let body = PeerRecordBody {
            node_id: local_id,
            role: Role::Node,
            seq: next,
            candidates: heartbeat_candidates(host, observed_addrs(&links)),
            ttl_secs,
            tombstone: false,
        };
        match sign_record(&body, &*signer) {
            Ok(record) => {
                record_tx.send_replace(Some(record));
            }
            Err(error) => tracing::error!(%error, "cannot sign heartbeat record"),
        }
    }
}

async fn run_link(
    link: Arc<Link>,
    endpoint: PeerEndpoint,
    record_rx: watch::Receiver<Option<SignedRecord>>,
    events_tx: mpsc::Sender<SignalEvent>,
    local_id: NodeId,
    request_timeout: Duration,
) {
    let signal = link.target.node_id;
    let mut backoff = MIN_BACKOFF;
    loop {
        match endpoint
            .connect_with_alpn(link.target.addr, signal, Alpn::Signal)
            .await
        {
            Ok(conn) => {
                let conn = Arc::new(conn);
                *lock(&link.conn) = Some(conn.clone());
                tracing::info!(%signal, "connected to Signal");
                let started = Instant::now();
                let result = session(
                    &link,
                    &conn,
                    record_rx.clone(),
                    &events_tx,
                    local_id,
                    request_timeout,
                )
                .await;
                *lock(&link.observed) = None;
                *lock(&link.conn) = None;
                match result {
                    Ok(()) => tracing::info!(%signal, "Signal session ended"),
                    Err(error) => tracing::warn!(%signal, %error, "Signal session failed"),
                }
                if started.elapsed() >= MAX_BACKOFF {
                    backoff = MIN_BACKOFF;
                }
            }
            Err(error) => tracing::debug!(%signal, %error, "cannot connect to Signal"),
        }
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
}

/// Run one connection until it fails. Returns Ok when the connection ended cleanly.
async fn session(
    link: &Link,
    conn: &Arc<AuthenticatedConnection>,
    mut record_rx: watch::Receiver<Option<SignedRecord>>,
    events_tx: &mpsc::Sender<SignalEvent>,
    local_id: NodeId,
    request_timeout: Duration,
) -> Result<(), SignalError> {
    // The subscription stream stays open; the reader ends when the connection dies.
    let mut reader = JoinSet::new();
    reader.spawn(subscription(
        conn.clone(),
        events_tx.clone(),
        local_id,
        request_timeout,
    ));
    let mut current = record_rx.borrow_and_update().clone();
    loop {
        if let Some(record) = current.take() {
            match request(conn, &ClientMsg::Register(record), request_timeout).await? {
                ServerMsg::Registered | ServerMsg::Rejected(_) => {}
                other => tracing::warn!(reply = ?other, "Register was not accepted"),
            }
            if let ServerMsg::Observed(addr) =
                request(conn, &ClientMsg::Observe, request_timeout).await?
            {
                *lock(&link.observed) = Some(addr);
            }
        }
        tokio::select! {
            changed = record_rx.changed() => {
                if changed.is_err() {
                    return Ok(());
                }
                current = record_rx.borrow_and_update().clone();
            }
            ended = reader.join_next() => {
                return match ended {
                    Some(Ok(result)) => result,
                    _ => Ok(()),
                };
            }
        }
    }
}

async fn subscription(
    conn: Arc<AuthenticatedConnection>,
    events_tx: mpsc::Sender<SignalEvent>,
    local_id: NodeId,
    request_timeout: Duration,
) -> Result<(), SignalError> {
    let (mut send, mut recv) = conn.open_bi().await?;
    let frame = encode_frame(&ClientMsg::Subscribe, MAX_FRAME)?;
    send.write_all(&frame).await.map_err(stream_err)?;
    send.finish().map_err(stream_err)?;
    let mut buf = BytesMut::new();
    match timeout(request_timeout, read_frame(&mut recv, &mut buf)).await {
        Ok(Ok(ServerMsg::Acknowledged)) => {}
        Ok(Ok(ServerMsg::Rejected(reason))) => return Err(SignalError::Rejected(reason)),
        Ok(Ok(_)) => return Err(SignalError::UnexpectedReply),
        Ok(Err(error)) => return Err(error),
        Err(_) => return Err(SignalError::Timeout),
    }
    loop {
        let event = match read_frame(&mut recv, &mut buf).await? {
            ServerMsg::IncomingConnect(connect) => match verify_connect(&connect) {
                Ok(body) if body.to == local_id => SignalEvent::Connect(connect),
                _ => {
                    tracing::warn!("dropped invalid or misaddressed IncomingConnect");
                    continue;
                }
            },
            ServerMsg::IncomingAccept(accept) => match verify_accept(&accept) {
                Ok(body) if body.to == local_id => SignalEvent::Accept(accept),
                _ => {
                    tracing::warn!("dropped invalid or misaddressed IncomingAccept");
                    continue;
                }
            },
            other => {
                tracing::debug!(?other, "ignored unexpected push message");
                continue;
            }
        };
        if events_tx.send(event).await.is_err() {
            return Ok(());
        }
    }
}

/// One request/response exchange on a fresh bidirectional stream.
async fn request(
    conn: &AuthenticatedConnection,
    msg: &ClientMsg,
    limit: Duration,
) -> Result<ServerMsg, SignalError> {
    let exchange = async {
        let (mut send, mut recv) = conn.open_bi().await?;
        let frame = encode_frame(msg, MAX_FRAME)?;
        send.write_all(&frame).await.map_err(stream_err)?;
        send.finish().map_err(stream_err)?;
        read_frame(&mut recv, &mut BytesMut::new()).await
    };
    let reply = timeout(limit, exchange)
        .await
        .map_err(|_| SignalError::Timeout)??;
    if let ServerMsg::Rejected(reason) = &reply {
        tracing::warn!(signal = %conn.peer_id(), ?reason, "Signal rejected request");
    }
    Ok(reply)
}

async fn read_frame(recv: &mut RecvStream, buf: &mut BytesMut) -> Result<ServerMsg, SignalError> {
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(msg) = decode_frame::<ServerMsg>(buf, MAX_FRAME)? {
            return Ok(msg);
        }
        match recv.read(&mut chunk).await.map_err(stream_err)? {
            Some(n) => buf.extend_from_slice(&chunk[..n]),
            None => {
                return Err(stream_err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "stream ended before a complete frame",
                )));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heartbeat_candidate_priority_requires_two_distinct_observers() {
        let addr = "203.0.113.1:4000".parse().unwrap();
        let first = NodeId::from_bytes([1; 32]);
        let second = NodeId::from_bytes([2; 32]);
        let provisional = heartbeat_candidates(None, [(first, addr), (first, addr)].into_iter());
        let corroborated = heartbeat_candidates(None, [(second, addr), (first, addr)].into_iter());
        assert_eq!(provisional.len(), 1);
        assert_eq!(provisional[0].observed_by, Some(first));
        assert_eq!(corroborated.len(), 1);
        assert_eq!(corroborated[0].observed_by, Some(first));
        assert!(corroborated[0].priority > provisional[0].priority);
    }
}
