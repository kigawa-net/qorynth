//! Three Signal servers and three nodes over loopback with mTLS.

use std::{
    future::Future,
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use bytes::BytesMut;
use qorynth_node::discovery::{CONFIDENCE_CORROBORATED, Discovery, SignalDiscovery};
use qorynth_node::signal_client::{
    AtomicSeq, SeqSource, SharedSigner, SignalError, SignalEvent, SignalSet, SignalTarget,
};
use qorynth_node::state_store::{FileStateStore, StateStore, StoreSeq};
use qorynth_proto::{
    AcceptBody, Candidate, CandidateKind, CandidateScope, ClientMsg, ConnectBody, NodeId,
    PeerRecordBody, ProtocolConfig, RejectReason, RingSigner, Role, ServerMsg, SignedRecord,
    decode_frame, encode_frame, sign_accept, sign_connect, sign_record, verify_record,
};
use qorynth_signal::{RateLimitConfig, SignalConfig, SignalServer};
use qorynth_transport::{
    Alpn, AuthenticatedConnection, CertificateAuthority, Identity, PeerEndpoint, PeerEndpointConfig,
};
use rustls::pki_types::PrivateKeyDer;
use tokio::{sync::oneshot, task::JoinHandle, time::timeout};

const LOOPBACK: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
const STEP: Duration = Duration::from_secs(10);
const MAX_FRAME: u32 = 64 * 1024;

struct Party {
    identity: Identity,
    id: NodeId,
    signer: Arc<RingSigner>,
}

impl Party {
    fn new(ca: &CertificateAuthority) -> Self {
        let identity = ca.issue_leaf(&["localhost"]).unwrap();
        let id = NodeId::from_certificate(&identity.certificate_der).unwrap();
        let PrivateKeyDer::Pkcs8(pkcs8) = identity.private_key.clone_key() else {
            panic!("expected a PKCS#8 key");
        };
        let signer = Arc::new(RingSigner::from_pkcs8(pkcs8.secret_pkcs8_der()).unwrap());
        Self {
            identity,
            id,
            signer,
        }
    }

    fn endpoint_config(&self, ca: &CertificateAuthority, members: &[NodeId]) -> PeerEndpointConfig {
        PeerEndpointConfig::new(
            ca.certificate_der.clone(),
            vec![self.identity.certificate_der.clone()],
            self.identity.private_key.clone_key(),
            members.iter().copied(),
            Duration::from_secs(5),
        )
        .unwrap()
    }
}

struct RunningSignal {
    addr: SocketAddr,
    id: NodeId,
    stop: Option<oneshot::Sender<()>>,
    join: Option<JoinHandle<()>>,
}

impl RunningSignal {
    fn target(&self) -> SignalTarget {
        SignalTarget {
            addr: self.addr,
            node_id: self.id,
        }
    }

    async fn shutdown(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(join) = self.join.take() {
            timeout(STEP, join).await.unwrap().unwrap();
        }
    }
}

struct Cluster {
    ca: CertificateAuthority,
    members: Vec<NodeId>,
    signals: Vec<RunningSignal>,
    nodes: Vec<Party>,
    mallory: Party,
}

fn protocol() -> ProtocolConfig {
    ProtocolConfig {
        heartbeat_interval: Duration::from_millis(200),
        ..ProtocolConfig::default()
    }
}

impl Cluster {
    async fn start(rate_limit: RateLimitConfig) -> Self {
        let ca = CertificateAuthority::generate().unwrap();
        let signal_parties: Vec<Party> = (0..3).map(|_| Party::new(&ca)).collect();
        let nodes: Vec<Party> = (0..3).map(|_| Party::new(&ca)).collect();
        let mallory = Party::new(&ca);
        let members: Vec<NodeId> = signal_parties
            .iter()
            .chain(&nodes)
            .chain([&mallory])
            .map(|p| p.id)
            .collect();
        let mut signals = Vec::new();
        for party in &signal_parties {
            let mut cfg = SignalConfig::new(LOOPBACK, party.endpoint_config(&ca, &members));
            cfg.rate_limit = rate_limit;
            let server = SignalServer::bind(cfg).unwrap();
            let addr = server.local_addr().unwrap();
            let id = server.local_peer_id();
            assert_eq!(id, party.id);
            let (stop, stopped) = oneshot::channel::<()>();
            let join = tokio::spawn(async move {
                server
                    .serve(async {
                        let _ = stopped.await;
                    })
                    .await
                    .unwrap();
            });
            signals.push(RunningSignal {
                addr,
                id,
                stop: Some(stop),
                join: Some(join),
            });
        }
        Self {
            ca,
            members,
            signals,
            nodes,
            mallory,
        }
    }

    fn targets(&self) -> Vec<SignalTarget> {
        self.signals.iter().map(RunningSignal::target).collect()
    }

    fn node_set(&self, index: usize) -> SignalSet {
        self.node_set_with_seq(index, Arc::new(AtomicSeq::default()))
    }

    fn node_set_with_seq(&self, index: usize, seq: Arc<dyn SeqSource>) -> SignalSet {
        let party = &self.nodes[index];
        let config = party
            .endpoint_config(&self.ca, &self.members)
            .with_alpns([Alpn::P2p, Alpn::Signal])
            .unwrap();
        let endpoint = PeerEndpoint::bind(LOOPBACK, config).unwrap();
        let signer: SharedSigner = party.signer.clone();
        SignalSet::start(endpoint, self.targets(), signer, seq, protocol())
    }

    /// Raw connections from the mallory identity, one per Signal still running.
    async fn mallory_conns(&self) -> Vec<Raw> {
        let config = self
            .mallory
            .endpoint_config(&self.ca, &self.members)
            .with_alpns([Alpn::Signal])
            .unwrap();
        let endpoint = PeerEndpoint::bind(LOOPBACK, config).unwrap();
        let mut out = Vec::new();
        for signal in &self.signals {
            let conn = endpoint
                .connect_with_alpn(signal.addr, signal.id, Alpn::Signal)
                .await
                .unwrap();
            out.push(Raw {
                conn,
                _endpoint: endpoint.clone(),
            });
        }
        out
    }
}

struct Raw {
    conn: AuthenticatedConnection,
    _endpoint: PeerEndpoint,
}

impl Raw {
    async fn rpc(&self, msg: &ClientMsg) -> ServerMsg {
        timeout(STEP, async {
            let (mut send, mut recv) = self.conn.open_bi().await.unwrap();
            send.write_all(&encode_frame(msg, MAX_FRAME).unwrap())
                .await
                .unwrap();
            send.finish().unwrap();
            let mut buf = BytesMut::new();
            let mut chunk = [0u8; 4096];
            loop {
                if let Some(reply) = decode_frame::<ServerMsg>(&mut buf, MAX_FRAME).unwrap() {
                    return reply;
                }
                let n = recv.read(&mut chunk).await.unwrap().expect("eof");
                buf.extend_from_slice(&chunk[..n]);
            }
        })
        .await
        .unwrap()
    }

    async fn lookup(&self, id: NodeId) -> Option<SignedRecord> {
        match self.rpc(&ClientMsg::Lookup(id)).await {
            ServerMsg::Record(record) => record,
            other => panic!("unexpected reply {other:?}"),
        }
    }
}

async fn eventually<F, Fut>(what: &str, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    let result = timeout(STEP, async {
        while !check().await {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(result.is_ok(), "timed out waiting for: {what}");
}

fn record(party: &Party, seq: u64, candidates: Vec<Candidate>) -> SignedRecord {
    let body = PeerRecordBody {
        node_id: party.id,
        role: Role::Node,
        seq,
        candidates,
        ttl_secs: 60,
        tombstone: false,
    };
    sign_record(&body, &*party.signer).unwrap()
}

fn candidate(port: u16) -> Candidate {
    Candidate {
        kind: CandidateKind::Host,
        scope: CandidateScope::Loopback,
        addr: SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port),
        priority: 1,
        observed_by: None,
    }
}

fn seq_of(record: &SignedRecord) -> u64 {
    verify_record(record).unwrap().seq
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_nodes_register_lookup_and_survive_a_signal_loss() {
    let mut cluster = Cluster::start(RateLimitConfig::default()).await;
    let sets: Vec<SignalSet> = (0..3).map(|i| cluster.node_set(i)).collect();
    let ids: Vec<NodeId> = cluster.nodes.iter().map(|p| p.id).collect();

    // Every node registers on every Signal, and every node can look up every other node.
    for (i, set) in sets.iter().enumerate() {
        eventually("all signals connected", || async {
            set.connected_signals().len() == 3 && set.observed_addrs().len() == 3
        })
        .await;
        for (j, id) in ids.iter().enumerate() {
            if i == j {
                continue;
            }
            eventually("peer record visible", || async {
                set.lookup(*id).await.is_some_and(|f| f.body.node_id == *id)
            })
            .await;
        }
    }
    // Observed addresses are loopback.
    for (_, addr) in sets[0].observed_addrs() {
        assert!(addr.ip().is_loopback());
    }

    // The lookup picks the highest sequence across Signals: mallory has a different
    // sequence on each Signal and the node must see the largest.
    let raws = cluster.mallory_conns().await;
    for (n, raw) in raws.iter().enumerate() {
        let reply = raw
            .rpc(&ClientMsg::Register(record(
                &cluster.mallory,
                (n as u64 + 1) * 10,
                vec![],
            )))
            .await;
        assert_eq!(reply, ServerMsg::Registered);
    }
    let found = sets[0].lookup(cluster.mallory.id).await.unwrap();
    assert_eq!(found.body.seq, 30);

    // Stop Signal 0: lookups and fresh registrations continue on the other two.
    let before = seq_of(&raws[1].lookup(ids[0]).await.unwrap());
    cluster.signals[0].shutdown().await;
    eventually("signal 0 dropped", || async {
        sets[1].connected_signals().len() == 2
    })
    .await;
    eventually("lookup works with two signals", || async {
        sets[1].lookup(ids[2]).await.is_some() && sets[1].lookup(cluster.mallory.id).await.is_some()
    })
    .await;
    let reply = raws[1]
        .rpc(&ClientMsg::Register(record(&cluster.mallory, 500, vec![])))
        .await;
    assert_eq!(reply, ServerMsg::Registered);
    eventually("new mallory record visible", || async {
        sets[2]
            .lookup(cluster.mallory.id)
            .await
            .is_some_and(|f| f.body.seq == 500)
    })
    .await;
    // Node heartbeats keep registering on the surviving Signals.
    eventually("node heartbeat continues", || async {
        raws[1]
            .lookup(ids[0])
            .await
            .is_some_and(|r| seq_of(&r) > before)
    })
    .await;

    for set in sets {
        set.shutdown().await;
    }
    cluster.signals[1].shutdown().await;
    cluster.signals[2].shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn heartbeat_publishes_candidates_to_all_three_signals() {
    let cluster = Cluster::start(RateLimitConfig::default()).await;
    let node = cluster.node_set(0);
    let observer = Arc::new(cluster.node_set(1));
    let id = cluster.nodes[0].id;
    let raws = cluster.mallory_conns().await;

    eventually(
        "same signed heartbeat with observed addresses on all Signals",
        || async {
            if node.observed_addrs().len() != 3 {
                return false;
            }
            let mut records = Vec::new();
            for raw in &raws {
                let Some(record) = raw.lookup(id).await else {
                    return false;
                };
                records.push(record);
            }
            if !records.windows(2).all(|pair| pair[0] == pair[1]) {
                return false;
            }
            let body = verify_record(&records[0]).unwrap();
            let [host, reflexive] = body.candidates.as_slice() else {
                return false;
            };
            assert_eq!(host.kind, CandidateKind::Host);
            assert_eq!(host.scope, CandidateScope::Loopback);
            assert_eq!(host.observed_by, None);
            assert_eq!(reflexive.kind, CandidateKind::Reflexive);
            assert_eq!(reflexive.addr, host.addr);
            assert_eq!(u64::from(body.ttl_secs), protocol().record_ttl.as_secs());
            assert!(node.observed_addrs().iter().any(|&(signal, addr)| {
                Some(signal) == reflexive.observed_by && addr == reflexive.addr
            }));
            reflexive.priority > host.priority
        },
    )
    .await;

    let discovery = SignalDiscovery::new(observer.clone());
    eventually(
        "corroborated candidate visible through SignalDiscovery",
        || async {
            discovery.candidates(id).await.iter().any(|c| {
                c.candidate.kind == CandidateKind::Reflexive
                    && c.confidence == CONFIDENCE_CORROBORATED
            })
        },
    )
    .await;
    node.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forged_and_impersonating_registers_are_rejected() {
    let cluster = Cluster::start(RateLimitConfig::default()).await;
    let victim = cluster.node_set(0);
    let raws = cluster.mallory_conns().await;
    let victim_id = cluster.nodes[0].id;
    eventually("victim registered", || async {
        raws[0].lookup(victim_id).await.is_some()
    })
    .await;
    let genuine = raws[0].lookup(victim_id).await.unwrap();
    let genuine_seq = seq_of(&genuine);

    // 1. The victim's own valid record replayed over another member's connection.
    let mut higher = PeerRecordBody {
        seq: genuine_seq + 1,
        ..verify_record(&genuine).unwrap()
    };
    higher.candidates = vec![candidate(1)];
    let replay = SignedRecord {
        body: postcard_body(&higher),
        ..genuine.clone()
    };
    assert_eq!(
        raws[0].rpc(&ClientMsg::Register(genuine.clone())).await,
        ServerMsg::Rejected(RejectReason::IdentityMismatch)
    );
    // 2. A tampered body under the victim's signature.
    assert_eq!(
        raws[0].rpc(&ClientMsg::Register(replay)).await,
        ServerMsg::Rejected(RejectReason::InvalidSignature)
    );
    // 3. A well-formed record by a key that is not a cluster member.
    let outsider = Party::new(&cluster.ca);
    let signed = record(&outsider, 1, vec![]);
    assert_eq!(
        raws[0].rpc(&ClientMsg::Register(signed)).await,
        ServerMsg::Rejected(RejectReason::IdentityMismatch)
    );
    assert!(raws[0].lookup(outsider.id).await.is_none());
    // 4. A mallory record whose body is swapped for the victim's identity.
    let mut forged = record(&cluster.mallory, 7, vec![]);
    forged.body = postcard_body(&PeerRecordBody {
        node_id: victim_id,
        role: Role::Node,
        seq: 7,
        candidates: vec![],
        ttl_secs: 60,
        tombstone: false,
    });
    assert_eq!(
        raws[0].rpc(&ClientMsg::Register(forged)).await,
        ServerMsg::Rejected(RejectReason::InvalidSignature)
    );

    // None of that changed the victim's published host candidate.
    let now = raws[0].lookup(victim_id).await.unwrap();
    assert_eq!(verify_record(&now).unwrap().node_id, victim_id);
    let host = |record: &SignedRecord| {
        verify_record(record)
            .unwrap()
            .candidates
            .into_iter()
            .find(|c| c.kind == CandidateKind::Host)
            .unwrap()
    };
    assert_eq!(host(&now), host(&genuine));

    victim.shutdown().await;
}

fn postcard_body(body: &PeerRecordBody) -> Vec<u8> {
    // PeerRecordBody is plain postcard; encode through a frame and strip the length prefix.
    let frame = encode_frame(body, MAX_FRAME).unwrap();
    frame[4..].to_vec()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn same_sequence_conflict_resolves_identically_on_every_signal() {
    let cluster = Cluster::start(RateLimitConfig::default()).await;
    let raws = cluster.mallory_conns().await;
    let x = record(&cluster.mallory, 10, vec![candidate(1111)]);
    let y = record(&cluster.mallory, 10, vec![candidate(2222)]);
    assert_ne!(x.body, y.body);
    let winner = if x.body_hash() > y.body_hash() {
        &x
    } else {
        &y
    };

    // Signal 0 sees X then Y; Signal 1 sees Y then X.
    for (raw, order) in [(&raws[0], [&x, &y]), (&raws[1], [&y, &x])] {
        for rec in order {
            let reply = raw.rpc(&ClientMsg::Register(rec.clone())).await;
            assert_eq!(reply, ServerMsg::Registered);
        }
    }
    let a = raws[0].lookup(cluster.mallory.id).await.unwrap();
    let b = raws[1].lookup(cluster.mallory.id).await.unwrap();
    assert_eq!(a.body, b.body);
    assert_eq!(a.body, winner.body);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connect_and_accept_are_relayed_to_subscribed_nodes() {
    let cluster = Cluster::start(RateLimitConfig::default()).await;
    let set_a = cluster.node_set(0);
    let set_b = cluster.node_set(1);
    let mut events_b = set_b.events().unwrap();
    let mut events_a = set_a.events().unwrap();
    assert!(set_b.events().is_none());
    let (a, b) = (&cluster.nodes[0], &cluster.nodes[1]);
    for set in [&set_a, &set_b] {
        eventually("connected", || async { set.connected_signals().len() == 3 }).await;
    }
    // Wait for the subscriptions, which start right after connecting.
    let connect_body = ConnectBody {
        from: a.id,
        to: b.id,
        nonce: [7; 16],
        seq: 1,
        candidates: vec![candidate(4000)],
    };
    let mut connect = sign_connect(&connect_body, &*a.signer).unwrap();
    connect.expires_secs = 99_999; // outside the node signature; Signal must override it.
    eventually("connect delivered", || async {
        set_a.send_connect(connect.clone()).await.is_ok()
    })
    .await;
    let event = timeout(STEP, events_b.recv()).await.unwrap().unwrap();
    let SignalEvent::Connect(delivered) = event else {
        panic!("expected a connect event");
    };
    assert_eq!(delivered.body, connect.body);
    assert_eq!(
        u64::from(delivered.expires_secs),
        ProtocolConfig::default().connect_ttl.as_secs()
    );

    // B answers; A receives the Accept.
    let accept = sign_accept(
        &AcceptBody {
            from: b.id,
            to: a.id,
            in_reply_to: [7; 16],
            candidates: vec![candidate(5000)],
        },
        &*b.signer,
    )
    .unwrap();
    set_b.send_accept(accept.clone()).await.unwrap();
    let event = timeout(STEP, events_a.recv()).await.unwrap().unwrap();
    assert_eq!(event, SignalEvent::Accept(accept));

    // A non-member is unauthorized even when it has a valid certificate from the CA.
    let stranger = Party::new(&cluster.ca);
    let to_stranger = sign_connect(
        &ConnectBody {
            from: a.id,
            to: stranger.id,
            nonce: [8; 16],
            seq: 2,
            candidates: vec![],
        },
        &*a.signer,
    )
    .unwrap();
    assert!(matches!(
        set_a.send_connect(to_stranger.clone()).await,
        Err(SignalError::Rejected(RejectReason::Unauthorized))
    ));
    let accept_to_stranger = sign_accept(
        &AcceptBody {
            from: a.id,
            to: stranger.id,
            in_reply_to: connect_body.nonce,
            candidates: vec![],
        },
        &*a.signer,
    )
    .unwrap();
    assert!(matches!(
        set_a.send_accept(accept_to_stranger).await,
        Err(SignalError::Rejected(RejectReason::Unauthorized))
    ));

    // A sender cannot relay someone else's signed Connect over its own connection.
    let raws = cluster.mallory_conns().await;
    assert_eq!(
        raws[0].rpc(&ClientMsg::Connect(connect.clone())).await,
        ServerMsg::Rejected(RejectReason::IdentityMismatch)
    );

    // After B disconnects its subscription is cleaned up and delivery is refused.
    set_b.shutdown().await;
    eventually("delivery to disconnected node refused", || async {
        matches!(
            set_a.send_connect(connect.clone()).await,
            Err(SignalError::Rejected(RejectReason::NotSubscribed))
        )
    })
    .await;
    set_a.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connect_sequence_rejects_rollback_and_allows_retries() {
    let cluster = Cluster::start(RateLimitConfig::default()).await;
    let target = cluster.node_set(0);
    let mut events = target.events().unwrap();
    let raws = cluster.mallory_conns().await;
    let connect = |to, seq| {
        ClientMsg::Connect(
            sign_connect(
                &ConnectBody {
                    from: cluster.mallory.id,
                    to,
                    nonce: [seq as u8; 16],
                    seq,
                    candidates: vec![],
                },
                &*cluster.mallory.signer,
            )
            .unwrap(),
        )
    };
    let to = cluster.nodes[0].id;
    let raw = &raws[0];
    let first = connect(to, 5);
    eventually("target subscribed", || async {
        raw.rpc(&first).await == ServerMsg::Acknowledged
    })
    .await;
    assert_eq!(
        raw.rpc(&connect(to, 4)).await,
        ServerMsg::Rejected(RejectReason::Stale)
    );
    assert_eq!(raw.rpc(&first).await, ServerMsg::Acknowledged);
    assert_eq!(
        raw.rpc(&connect(cluster.nodes[1].id, 100)).await,
        ServerMsg::Rejected(RejectReason::NotSubscribed)
    );
    assert_eq!(raw.rpc(&connect(to, 6)).await, ServerMsg::Acknowledged);
    for expected_seq in [5, 5, 6] {
        let Some(SignalEvent::Connect(signed)) = timeout(STEP, events.recv()).await.unwrap() else {
            panic!("expected Connect");
        };
        assert_eq!(
            qorynth_proto::verify_connect(&signed).unwrap().seq,
            expected_seq
        );
    }
    target.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn requests_over_the_rate_limit_are_rejected_but_the_connection_survives() {
    let defaults = RateLimitConfig::default();
    assert_eq!(defaults.max_requests, 50);
    assert_eq!(defaults.window, Duration::from_secs(10));

    let cluster = Cluster::start(RateLimitConfig {
        max_requests: 5,
        window: Duration::from_secs(3600),
    })
    .await;
    let raws = cluster.mallory_conns().await;
    for _ in 0..5 {
        assert!(matches!(
            raws[0].rpc(&ClientMsg::Observe).await,
            ServerMsg::Observed(_)
        ));
    }
    for _ in 0..3 {
        assert_eq!(
            raws[0].rpc(&ClientMsg::Observe).await,
            ServerMsg::Rejected(RejectReason::RateLimited)
        );
    }
    // Another Signal keeps its own budget.
    assert!(matches!(
        raws[1].rpc(&ClientMsg::Observe).await,
        ServerMsg::Observed(_)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn persistent_seq_survives_a_node_restart() {
    let cluster = Cluster::start(RateLimitConfig::default()).await;
    let dir = std::env::temp_dir().join(format!("qorynth-restart-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("state");
    let observer = cluster.node_set(1);
    let id = cluster.nodes[0].id;
    let store: Arc<dyn StateStore> = Arc::new(FileStateStore::open(&path).unwrap());
    let first = cluster.node_set_with_seq(0, Arc::new(StoreSeq(store.clone())));
    eventually("first run publishes several records", || {
        let observer = &observer;
        async move { observer.lookup(id).await.is_some_and(|f| f.body.seq >= 10) }
    })
    .await;
    first.shutdown().await;
    drop(store);
    let before = observer.lookup(id).await.unwrap().body.seq;

    // "Restart": reopen the same file. A fresh in-memory counter would restart at 1 and
    // Signal would keep serving the old, higher sequence.
    let store: Arc<dyn StateStore> = Arc::new(FileStateStore::open(&path).unwrap());
    let second = cluster.node_set_with_seq(0, Arc::new(StoreSeq(store.clone())));
    // Signal ignores stale sequences, so the stored record changes only if the new run
    // publishes a higher one. A counter that restarted at 1 would never get there within
    // the wait.
    let advanced = timeout(STEP, async {
        loop {
            let current = observer.lookup(id).await.map(|f| f.body.seq);
            if current.is_some_and(|seq| seq != before) {
                break current;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    let advanced = advanced.expect("sequence did not advance after restart");
    assert!(
        advanced > Some(before),
        "sequence went backwards: {advanced:?} <= {before}"
    );
    second.shutdown().await;
    assert!(store.next_seq().unwrap() > before + 1);
    observer.shutdown().await;
    std::fs::remove_dir_all(dir).unwrap();
}
