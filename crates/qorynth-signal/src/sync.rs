//! Replication between Signal servers (design §3.4).
//!
//! Signals are equal replicas. Every accepted record is pushed to the other Signals at
//! once, and a periodic digest exchange repairs anything a push missed (a partition, a
//! full queue, a restart). Records stay signed by their node: a Signal never alters or
//! vouches for a record, and every record received from another Signal is verified by
//! [`RecordStore::apply`] exactly like one received from a node.
//!
//! Links use ALPN `SignalSync`. Between two Signals the one with the smaller node ID
//! dials and the other only accepts, so crossing dials never happen. A link is a single
//! bidirectional stream carrying framed [`SyncMsg`] in both directions.

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::BytesMut;
use qorynth_proto::{
    FrameError, NodeId, ProtocolConfig, RejectReason, ServerMsg, SignedRecord, SyncMsg,
    decode_frame, encode_frame, verify_accept, verify_connect,
};
use qorynth_transport::{
    Alpn, AuthenticatedConnection, PeerEndpoint, RecvStream, SendStream, VarInt,
};
use thiserror::Error;
use tokio::{
    sync::{mpsc, watch},
    task::JoinSet,
    time::{sleep, timeout},
};

use crate::{RecordStore, Subscribers, registry::ApplyOutcome};

/// Close code for a link taken down by [`SyncControl::pause`].
const PAUSED_CODE: VarInt = VarInt::from_u32(0x201);
/// Close code for a sync connection from a node that is not a configured peer.
const NOT_A_PEER_CODE: VarInt = VarInt::from_u32(0x202);
/// Time the accepting side waits for the dialer to open the sync stream.
const STREAM_OPEN_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) type SharedStore = Arc<Mutex<RecordStore>>;
pub(crate) type SharedSubscribers = Arc<Mutex<Subscribers<mpsc::Sender<ServerMsg>>>>;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Replication settings.
#[derive(Clone, Debug)]
pub struct SyncConfig {
    /// The other Signals (node ID and address). The local ID, if listed, is ignored.
    /// Only these IDs may open a sync connection.
    pub peers: Vec<(NodeId, SocketAddr)>,
    /// Interval of the periodic digest exchange.
    pub digest_interval: Duration,
    /// Redial delay: starts at `.0`, doubles after each failure up to `.1`.
    pub reconnect_backoff: (Duration, Duration),
    /// Records (or node IDs in a `Want`, digest entries) per message.
    pub max_records_per_message: usize,
    /// Maximum frame payload in bytes.
    pub max_frame: u32,
    /// Outgoing messages queued per link before further ones are dropped. Dropped
    /// messages are repaired by the next digest.
    pub queue: usize,
}

impl SyncConfig {
    pub fn new(peers: Vec<(NodeId, SocketAddr)>) -> Self {
        Self {
            peers,
            digest_interval: Duration::from_secs(15),
            reconnect_backoff: (Duration::from_millis(100), Duration::from_secs(5)),
            max_records_per_message: 64,
            max_frame: 1024 * 1024,
            queue: 256,
        }
    }
}

/// Handle to pause and resume replication on one server, for operations and tests.
///
/// While paused the server closes its sync links, dials nobody and refuses incoming sync
/// connections; it keeps serving nodes independently.
#[derive(Clone, Debug)]
pub struct SyncControl {
    paused: Arc<watch::Sender<bool>>,
}

impl SyncControl {
    pub fn pause(&self) {
        self.paused.send_replace(true);
    }

    pub fn resume(&self) {
        self.paused.send_replace(false);
    }

    pub fn is_paused(&self) -> bool {
        *self.paused.borrow()
    }
}

#[derive(Debug, Error)]
enum LinkError {
    #[error("frame: {0}")]
    Frame(#[from] FrameError),
    #[error("stream read: {0}")]
    Read(#[from] quinn::ReadError),
    #[error("stream write: {0}")]
    Write(#[from] quinn::WriteError),
    #[error("transport: {0}")]
    Transport(#[from] qorynth_transport::TransportError),
    #[error("stream setup timed out")]
    Timeout,
}

struct LinkHandle {
    generation: u64,
    tx: mpsc::Sender<SyncMsg>,
}

struct Inner {
    cfg: SyncConfig,
    local: NodeId,
    store: SharedStore,
    subscribers: SharedSubscribers,
    protocol: ProtocolConfig,
    links: Mutex<HashMap<NodeId, LinkHandle>>,
    next_generation: AtomicU64,
    paused: Arc<watch::Sender<bool>>,
}

/// Replication state of one Signal server. Cheap to clone.
#[derive(Clone)]
pub struct SyncMesh {
    inner: Arc<Inner>,
}

/// Removes a link entry when its task ends, unless a newer link replaced it.
struct LinkGuard<'a> {
    inner: &'a Inner,
    peer: NodeId,
    generation: u64,
}

impl Drop for LinkGuard<'_> {
    fn drop(&mut self) {
        let mut links = lock(&self.inner.links);
        if links
            .get(&self.peer)
            .is_some_and(|link| link.generation == self.generation)
        {
            links.remove(&self.peer);
        }
    }
}

impl SyncMesh {
    pub(crate) fn new(
        cfg: SyncConfig,
        local: NodeId,
        store: SharedStore,
        subscribers: SharedSubscribers,
        protocol: ProtocolConfig,
    ) -> Self {
        let (paused, _) = watch::channel(false);
        Self {
            inner: Arc::new(Inner {
                cfg,
                local,
                store,
                subscribers,
                protocol,
                links: Mutex::new(HashMap::new()),
                next_generation: AtomicU64::new(1),
                paused: Arc::new(paused),
            }),
        }
    }

    pub fn control(&self) -> SyncControl {
        SyncControl {
            paused: self.inner.paused.clone(),
        }
    }

    /// Number of live sync links.
    pub fn link_count(&self) -> usize {
        lock(&self.inner.links).len()
    }

    /// Start one dial loop per peer with a larger node ID.
    pub(crate) fn spawn_dialers(&self, endpoint: &PeerEndpoint, tasks: &mut JoinSet<()>) {
        for &(peer, addr) in &self.inner.cfg.peers {
            if peer > self.inner.local {
                tasks.spawn(self.clone().dial_loop(endpoint.clone(), peer, addr));
            }
        }
    }

    /// Push freshly accepted records to every other Signal.
    pub(crate) fn broadcast_records(&self, records: Vec<SignedRecord>) {
        self.inner.send_records(records, None);
    }

    /// Relay a Connect/Accept to every Signal. Success means at least one link queued it.
    /// Only Signals holding the target subscription can deliver it.
    pub(crate) fn forward(&self, msg: &SyncMsg) -> Result<(), RejectReason> {
        let links = lock(&self.inner.links);
        let mut result = Err(RejectReason::NotSubscribed);
        for link in links.values() {
            match link.tx.try_send(msg.clone()) {
                Ok(()) => result = Ok(()),
                Err(mpsc::error::TrySendError::Full(_)) if result.is_err() => {
                    result = Err(RejectReason::QueueFull);
                }
                Err(_) => {}
            }
        }
        result
    }

    /// Run an accepted sync connection until it ends.
    pub(crate) async fn accept_link(&self, connection: AuthenticatedConnection) {
        let peer = connection.peer_id();
        if !self.inner.is_peer(peer) {
            tracing::warn!(node = %peer, "sync connection from a node that is not a peer");
            connection.close(NOT_A_PEER_CODE, b"not a sync peer");
            return;
        }
        self.inner.run_link(connection, false).await;
    }

    async fn dial_loop(self, endpoint: PeerEndpoint, peer: NodeId, addr: SocketAddr) {
        let inner = &self.inner;
        let (min, max) = inner.cfg.reconnect_backoff;
        let min = min.max(Duration::from_millis(1));
        let max = max.max(min);
        let mut backoff = min;
        let mut paused = inner.paused.subscribe();
        loop {
            if !wait_resumed(&mut paused).await {
                return;
            }
            match endpoint
                .connect_with_alpn(addr, peer, Alpn::SignalSync)
                .await
            {
                Ok(connection) => {
                    backoff = min;
                    inner.run_link(connection, true).await;
                }
                Err(error) => {
                    tracing::debug!(%peer, %error, "sync dial failed");
                }
            }
            sleep(backoff).await;
            backoff = backoff.saturating_mul(2).min(max);
        }
    }
}

/// Wait until not paused. Returns false if the control channel is gone.
async fn wait_resumed(paused: &mut watch::Receiver<bool>) -> bool {
    loop {
        if !*paused.borrow_and_update() {
            return true;
        }
        if paused.changed().await.is_err() {
            return false;
        }
    }
}

/// Wait until paused (or the channel is gone).
async fn wait_paused(paused: &mut watch::Receiver<bool>) {
    loop {
        if *paused.borrow_and_update() {
            return;
        }
        if paused.changed().await.is_err() {
            return;
        }
    }
}

impl Inner {
    fn is_peer(&self, id: NodeId) -> bool {
        id != self.local && self.cfg.peers.iter().any(|(peer, _)| *peer == id)
    }

    /// Queue `Records` on every link except `except`, in chunks.
    fn send_records(&self, records: Vec<SignedRecord>, except: Option<NodeId>) {
        if records.is_empty() {
            return;
        }
        let links = lock(&self.links);
        for chunk in records.chunks(self.cfg.max_records_per_message.max(1)) {
            let msg = SyncMsg::Records(chunk.to_vec());
            for (peer, link) in links.iter() {
                if Some(*peer) != except && link.tx.try_send(msg.clone()).is_err() {
                    tracing::debug!(%peer, "sync queue full; the digest will repair");
                }
            }
        }
    }

    /// The local digest as messages of at most `max_records_per_message` entries. An empty
    /// store still yields one empty digest, which also makes a new stream visible to the
    /// accepting side (QUIC announces a stream with its first byte).
    fn digest_messages(&self) -> Vec<SyncMsg> {
        let entries = local_digest(&lock(&self.store), Instant::now());
        if entries.is_empty() {
            return vec![SyncMsg::Digest(Vec::new())];
        }
        entries
            .chunks(self.cfg.max_records_per_message.max(1))
            .map(|chunk| SyncMsg::Digest(chunk.to_vec()))
            .collect()
    }

    async fn run_link(&self, connection: AuthenticatedConnection, dialer: bool) {
        let peer = connection.peer_id();
        let mut paused = self.paused.subscribe();
        if *paused.borrow_and_update() {
            connection.close(PAUSED_CODE, b"sync paused");
            return;
        }
        let streams = if dialer {
            connection.open_bi().await.map_err(LinkError::from)
        } else {
            match timeout(STREAM_OPEN_TIMEOUT, connection.accept_bi()).await {
                Ok(result) => result.map_err(LinkError::from),
                Err(_) => Err(LinkError::Timeout),
            }
        };
        let (send, recv) = match streams {
            Ok(streams) => streams,
            Err(error) => {
                tracing::debug!(%peer, %error, "sync stream setup failed");
                connection.close(0u32.into(), b"sync stream setup failed");
                return;
            }
        };

        let (tx, rx) = mpsc::channel(self.cfg.queue.max(1));
        let generation = self.next_generation.fetch_add(1, Ordering::Relaxed);
        // A replaced link's sender is dropped here, which ends its writer.
        lock(&self.links).insert(
            peer,
            LinkHandle {
                generation,
                tx: tx.clone(),
            },
        );
        let _guard = LinkGuard {
            inner: self,
            peer,
            generation,
        };
        tracing::info!(%peer, dialer, event = "sync_link_up");
        // Exchange state right away; this also makes the dialer's stream visible.
        for msg in self.digest_messages() {
            if tx.try_send(msg).is_err() {
                break;
            }
        }

        let result = tokio::select! {
            r = self.write_loop(send, rx) => r,
            r = self.read_loop(recv, peer, &tx) => r,
            () = wait_paused(&mut paused) => {
                connection.close(PAUSED_CODE, b"sync paused");
                Ok(())
            }
        };
        if let Err(error) = result {
            tracing::debug!(%peer, %error, "sync link ended");
        }
        connection.close(0u32.into(), b"sync link closed");
        tracing::info!(%peer, event = "sync_link_down");
    }

    async fn write_loop(
        &self,
        mut send: SendStream,
        mut rx: mpsc::Receiver<SyncMsg>,
    ) -> Result<(), LinkError> {
        let max = self.cfg.max_frame;
        let period = self.cfg.digest_interval.max(Duration::from_millis(10));
        let mut ticker = tokio::time::interval(period);
        ticker.tick().await; // the first tick is immediate; the link sent a digest already
        loop {
            tokio::select! {
                msg = rx.recv() => {
                    let Some(msg) = msg else { return Ok(()) };
                    write_msg(&mut send, &msg, max).await?;
                }
                _ = ticker.tick() => {
                    for msg in self.digest_messages() {
                        write_msg(&mut send, &msg, max).await?;
                    }
                }
            }
        }
    }

    async fn read_loop(
        &self,
        mut recv: RecvStream,
        peer: NodeId,
        tx: &mpsc::Sender<SyncMsg>,
    ) -> Result<(), LinkError> {
        let mut buf = BytesMut::new();
        let mut chunk = [0u8; 4096];
        loop {
            while let Some(msg) = decode_frame::<SyncMsg>(&mut buf, self.cfg.max_frame)? {
                self.handle(peer, msg, tx);
            }
            match recv.read(&mut chunk).await? {
                Some(n) => buf.extend_from_slice(&chunk[..n]),
                None => return Ok(()),
            }
        }
    }

    /// Process one message from `peer`. Synchronous, so the reader never blocks writing.
    fn handle(&self, peer: NodeId, msg: SyncMsg, tx: &mpsc::Sender<SyncMsg>) {
        match msg {
            SyncMsg::Records(records) => self.on_records(peer, records),
            SyncMsg::Digest(theirs) => {
                let plan = {
                    let store = lock(&self.store);
                    let mine = local_digest(&store, Instant::now());
                    plan_digest(&mine, &theirs)
                };
                let records = {
                    let store = lock(&self.store);
                    let now = Instant::now();
                    plan.send
                        .iter()
                        .filter_map(|id| store.get_any(*id, now))
                        .map(|record| record.signed().clone())
                        .collect::<Vec<_>>()
                };
                self.queue_records(tx, records);
                for chunk in plan.want.chunks(self.cfg.max_records_per_message.max(1)) {
                    queue(tx, SyncMsg::Want(chunk.to_vec()));
                }
            }
            SyncMsg::Want(ids) => {
                let records = {
                    let store = lock(&self.store);
                    let now = Instant::now();
                    ids.iter()
                        .filter_map(|id| store.get_any(*id, now))
                        .map(|record| record.signed().clone())
                        .collect::<Vec<_>>()
                };
                self.queue_records(tx, records);
            }
            SyncMsg::ForwardConnect(mut signed) => {
                let body = match verify_connect(&signed) {
                    Ok(body) => body,
                    Err(error) => {
                        tracing::warn!(%peer, %error, "forwarded connect: bad signature");
                        return;
                    }
                };
                signed.expires_secs = crate::server::connect_ttl_secs(&self.protocol);
                self.deliver_local(body.to, ServerMsg::IncomingConnect(signed));
            }
            SyncMsg::ForwardAccept(signed) => {
                let body = match verify_accept(&signed) {
                    Ok(body) => body,
                    Err(error) => {
                        tracing::warn!(%peer, %error, "forwarded accept: bad signature");
                        return;
                    }
                };
                self.deliver_local(body.to, ServerMsg::IncomingAccept(signed));
            }
        }
    }

    fn queue_records(&self, tx: &mpsc::Sender<SyncMsg>, records: Vec<SignedRecord>) {
        for chunk in records.chunks(self.cfg.max_records_per_message.max(1)) {
            queue(tx, SyncMsg::Records(chunk.to_vec()));
        }
    }

    /// Apply records from `peer`. Only records that changed the store are passed on, so a
    /// record that circulates back is a duplicate and the flood ends.
    fn on_records(&self, peer: NodeId, records: Vec<SignedRecord>) {
        let mut changed = Vec::new();
        {
            let mut store = lock(&self.store);
            let now = Instant::now();
            for signed in records {
                let copy = signed.clone();
                match store.apply(signed, now, &self.protocol) {
                    ApplyOutcome::Accepted { .. }
                    | ApplyOutcome::ConflictResolved {
                        incoming_won: true, ..
                    } => changed.push(copy),
                    ApplyOutcome::Rejected(error) => {
                        tracing::warn!(%peer, %error, "sync: record refused");
                    }
                    _ => {}
                }
            }
        }
        self.send_records(changed, Some(peer));
    }

    fn deliver_local(&self, to: NodeId, msg: ServerMsg) {
        let Some(tx) = lock(&self.subscribers).get(to) else {
            tracing::debug!(node = %to, "forwarded message for a node not subscribed here");
            return;
        };
        if tx.try_send(msg).is_err() {
            tracing::debug!(node = %to, "forwarded message dropped: subscriber queue");
        }
    }
}

fn queue(tx: &mpsc::Sender<SyncMsg>, msg: SyncMsg) {
    if tx.try_send(msg).is_err() {
        tracing::debug!("sync reply dropped: queue full or link closed");
    }
}

async fn write_msg(send: &mut SendStream, msg: &SyncMsg, max: u32) -> Result<(), LinkError> {
    let frame = encode_frame(msg, max)?;
    send.write_all(&frame).await?;
    Ok(())
}

type DigestEntry = (NodeId, u64, [u8; 32]);

fn local_digest(store: &RecordStore, now: Instant) -> Vec<DigestEntry> {
    store
        .digest(now)
        .into_iter()
        .map(|(id, seq, _tombstone, hash)| (id, seq, hash))
        .collect()
}

/// What to do about a peer's digest.
#[derive(Debug, Default, Eq, PartialEq)]
pub(crate) struct DigestPlan {
    /// Entries where ours is newer (or wins the equal-sequence tie): send them.
    pub send: Vec<NodeId>,
    /// Entries we lack or where theirs is newer (or wins the tie): ask for them.
    pub want: Vec<NodeId>,
}

/// Compare digests entry by entry. Only entries the peer listed are considered; entries
/// the peer lacks are handled when it receives our own digest and asks for them.
/// Ordering is `(seq, body hash)`, the same order [`RecordStore::apply`] resolves by.
pub(crate) fn plan_digest(mine: &[DigestEntry], theirs: &[DigestEntry]) -> DigestPlan {
    let mine: HashMap<NodeId, (u64, [u8; 32])> = mine
        .iter()
        .map(|(id, seq, hash)| (*id, (*seq, *hash)))
        .collect();
    let mut plan = DigestPlan::default();
    for (id, seq, hash) in theirs {
        match mine.get(id) {
            None => plan.want.push(*id),
            Some(local) => match local.cmp(&(*seq, *hash)) {
                std::cmp::Ordering::Greater => plan.send.push(*id),
                std::cmp::Ordering::Less => plan.want.push(*id),
                std::cmp::Ordering::Equal => {}
            },
        }
    }
    plan
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> NodeId {
        NodeId::from_bytes([n; 32])
    }

    #[test]
    fn plan_requests_missing_and_newer_and_sends_ours_when_newer() {
        let mine = vec![
            (id(1), 5, [1; 32]),
            (id(2), 3, [2; 32]),
            (id(4), 1, [4; 32]),
        ];
        let theirs = vec![
            (id(1), 5, [1; 32]), // equal
            (id(2), 4, [9; 32]), // theirs newer
            (id(3), 1, [3; 32]), // we lack it
            (id(4), 0, [4; 32]), // ours newer
        ];
        let plan = plan_digest(&mine, &theirs);
        assert_eq!(plan.want, vec![id(2), id(3)]);
        assert_eq!(plan.send, vec![id(4)]);
    }

    #[test]
    fn equal_sequence_tie_follows_the_larger_hash() {
        let mine = vec![(id(1), 5, [2; 32]), (id(2), 5, [1; 32])];
        let theirs = vec![(id(1), 5, [1; 32]), (id(2), 5, [2; 32])];
        let plan = plan_digest(&mine, &theirs);
        assert_eq!(plan.send, vec![id(1)]);
        assert_eq!(plan.want, vec![id(2)]);
    }

    #[test]
    fn identical_digests_need_nothing() {
        let d = vec![(id(1), 1, [1; 32])];
        assert_eq!(plan_digest(&d, &d), DigestPlan::default());
        assert_eq!(plan_digest(&[], &[]), DigestPlan::default());
    }
}
