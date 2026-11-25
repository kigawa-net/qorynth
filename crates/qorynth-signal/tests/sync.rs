//! Replica synchronization and Connect forwarding between three Signal servers.

use std::{
    future::Future,
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use bytes::BytesMut;
use qorynth_node::signal_client::{AtomicSeq, SharedSigner, SignalEvent, SignalSet, SignalTarget};
use qorynth_proto::{
    AcceptBody, Candidate, CandidateKind, CandidateScope, ClientMsg, ConnectBody, NodeId,
    PeerRecordBody, ProtocolConfig, RingSigner, Role, ServerMsg, SignedRecord, SyncMsg,
    decode_frame, encode_frame, sign_accept, sign_connect, sign_record, verify_record,
};
use qorynth_signal::{SignalConfig, SignalServer, SyncConfig, SyncControl, SyncMesh};
use qorynth_transport::{
    Alpn, AuthenticatedConnection, CertificateAuthority, Identity, PeerEndpoint, PeerEndpointConfig,
};
use rustls::pki_types::PrivateKeyDer;
use tokio::{sync::oneshot, time::timeout};

const LOOPBACK: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
const STEP: Duration = Duration::from_secs(15);
const MAX_FRAME: u32 = 1024 * 1024;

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

    fn endpoint_config(
        &self,
        ca: &CertificateAuthority,
        members: &[NodeId],
        alpns: &[Alpn],
    ) -> PeerEndpointConfig {
        PeerEndpointConfig::new(
            ca.certificate_der.clone(),
            vec![self.identity.certificate_der.clone()],
            self.identity.private_key.clone_key(),
            members.iter().copied(),
            Duration::from_secs(5),
        )
        .unwrap()
        .with_alpns(alpns.iter().copied())
        .unwrap()
    }

    fn endpoint(
        &self,
        ca: &CertificateAuthority,
        members: &[NodeId],
        alpns: &[Alpn],
    ) -> PeerEndpoint {
        PeerEndpoint::bind(LOOPBACK, self.endpoint_config(ca, members, alpns)).unwrap()
    }
}

struct Signal {
    addr: SocketAddr,
    id: NodeId,
    control: SyncControl,
    mesh: SyncMesh,
    stop: Option<oneshot::Sender<()>>,
}

impl Signal {
    fn target(&self) -> SignalTarget {
        SignalTarget {
            addr: self.addr,
            node_id: self.id,
        }
    }
}

impl Drop for Signal {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
    }
}

struct Cluster {
    ca: CertificateAuthority,
    members: Vec<NodeId>,
    signals: Vec<Signal>,
    nodes: Vec<Party>,
    rogue: Party,
}

fn sync_config(peers: Vec<(NodeId, SocketAddr)>) -> SyncConfig {
    let mut cfg = SyncConfig::new(peers);
    cfg.digest_interval = Duration::from_millis(200);
    cfg.reconnect_backoff = (Duration::from_millis(50), Duration::from_millis(300));
    cfg
}

impl Cluster {
    /// Three Signals plus `nodes` node identities and one rogue Signal identity, which
    /// Signal 0 (only) accepts as a sync peer but which runs no server.
    async fn start(nodes: usize) -> Self {
        let ca = CertificateAuthority::generate().unwrap();
        let signal_parties: Vec<Party> = (0..3).map(|_| Party::new(&ca)).collect();
        let nodes: Vec<Party> = (0..nodes).map(|_| Party::new(&ca)).collect();
        let rogue = Party::new(&ca);
        let members: Vec<NodeId> = signal_parties
            .iter()
            .chain(&nodes)
            .chain([&rogue])
            .map(|p| p.id)
            .collect();
        let mut bound = Vec::new();
        for party in &signal_parties {
            let cfg = SignalConfig::new(
                LOOPBACK,
                party.endpoint_config(&ca, &members, &[Alpn::Signal]),
            );
            let server = SignalServer::bind(cfg).unwrap();
            bound.push((server.local_addr().unwrap(), server.local_peer_id(), server));
        }
        let addrs: Vec<(NodeId, SocketAddr)> =
            bound.iter().map(|(addr, id, _)| (*id, *addr)).collect();
        let mut signals = Vec::new();
        for (index, (addr, id, server)) in bound.into_iter().enumerate() {
            let mut peers = addrs.clone();
            if index == 0 {
                // Never dialed back successfully: the rogue's endpoint runs no accept loop.
                peers.push((rogue.id, SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 9)));
            }
            let server = server.with_sync(sync_config(peers));
            let control = server.sync_control().unwrap();
            let mesh = server.sync_mesh().unwrap();
            let (stop, stopped) = oneshot::channel::<()>();
            tokio::spawn(async move {
                server
                    .serve(async {
                        let _ = stopped.await;
                    })
                    .await
                    .unwrap();
            });
            signals.push(Signal {
                addr,
                id,
                control,
                mesh,
                stop: Some(stop),
            });
        }
        Self {
            ca,
            members,
            signals,
            nodes,
            rogue,
        }
    }

    /// A raw client connection from `party` to Signal `index`.
    async fn raw(&self, party: &Party, index: usize) -> Raw {
        let endpoint = party.endpoint(&self.ca, &self.members, &[Alpn::Signal]);
        let signal = &self.signals[index];
        let conn = endpoint
            .connect_with_alpn(signal.addr, signal.id, Alpn::Signal)
            .await
            .unwrap();
        Raw {
            conn,
            _endpoint: endpoint,
        }
    }

    async fn all_links_up(&self) {
        eventually("sync links established", || async {
            self.signals.iter().all(|s| s.mesh.link_count() >= 2)
        })
        .await;
    }

    async fn pause_all(&self) {
        for signal in &self.signals {
            signal.control.pause();
        }
        eventually("sync links closed", || async {
            self.signals.iter().all(|s| s.mesh.link_count() == 0)
        })
        .await;
    }

    fn resume_all(&self) {
        for signal in &self.signals {
            signal.control.resume();
        }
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

    async fn register(&self, record: SignedRecord) {
        assert_eq!(
            self.rpc(&ClientMsg::Register(record)).await,
            ServerMsg::Registered
        );
    }

    async fn lookup(&self, id: NodeId) -> Option<SignedRecord> {
        match self.rpc(&ClientMsg::Lookup(id)).await {
            ServerMsg::Record(record) => record,
            other => panic!("unexpected reply {other:?}"),
        }
    }
}

/// Poll until `check` holds, up to `STEP`.
async fn eventually<F, Fut>(what: &str, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    let result = timeout(STEP, async {
        while !check().await {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await;
    assert!(result.is_ok(), "timed out waiting for: {what}");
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

fn record(party: &Party, seq: u64, port: u16) -> SignedRecord {
    let body = PeerRecordBody {
        node_id: party.id,
        role: Role::Node,
        seq,
        candidates: vec![candidate(port)],
        ttl_secs: 60,
        tombstone: false,
    };
    sign_record(&body, &*party.signer).unwrap()
}

fn seq_of(record: &Option<SignedRecord>) -> Option<u64> {
    record.as_ref().map(|r| verify_record(r).unwrap().seq)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_record_registered_on_one_signal_reaches_the_others() {
    let cluster = Cluster::start(3).await;
    cluster.all_links_up().await;
    let reader: Vec<Raw> = {
        let mut out = Vec::new();
        for i in 0..3 {
            out.push(cluster.raw(&cluster.nodes[0], i).await);
        }
        out
    };
    // Node 1 registers only on Signal 1.
    let node = &cluster.nodes[1];
    let own = cluster.raw(node, 1).await;
    let rec = record(node, 1, 4001);
    own.register(rec.clone()).await;
    for (i, raw) in reader.iter().enumerate() {
        eventually("record replicated", || async {
            raw.lookup(node.id).await.as_ref() == Some(&rec)
        })
        .await;
        let _ = i;
    }
    // A newer record from the same node replaces it everywhere.
    let newer = record(node, 2, 4002);
    own.register(newer.clone()).await;
    for raw in &reader {
        eventually("update replicated", || async {
            raw.lookup(node.id).await.as_ref() == Some(&newer)
        })
        .await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn partitioned_signals_converge_after_recovery() {
    let cluster = Cluster::start(3).await;
    cluster.all_links_up().await;
    cluster.pause_all().await;

    // Each Signal learns a different node while the mesh is down.
    let mut recs = Vec::new();
    let mut raws = Vec::new();
    for i in 0..3 {
        let node = &cluster.nodes[i];
        let own = cluster.raw(node, i).await;
        let rec = record(node, 1, 5000 + i as u16);
        own.register(rec.clone()).await;
        recs.push(rec);
        raws.push(own);
    }
    // Nothing leaked across the partition.
    assert!(raws[0].lookup(cluster.nodes[1].id).await.is_none());
    assert!(raws[2].lookup(cluster.nodes[0].id).await.is_none());

    cluster.resume_all();
    for raw in &raws {
        for (i, rec) in recs.iter().enumerate() {
            eventually("converged", || async {
                raw.lookup(cluster.nodes[i].id).await.as_ref() == Some(rec)
            })
            .await;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forged_and_tampered_records_from_a_peer_are_refused() {
    let cluster = Cluster::start(2).await;
    cluster.all_links_up().await;
    let victim = &cluster.nodes[0];
    let other = &cluster.nodes[1];
    let victim_conn = cluster.raw(victim, 0).await;
    let genuine = record(victim, 1, 6001);
    victim_conn.register(genuine.clone()).await;

    // The rogue is a configured sync peer of Signal 0, so it may speak SyncMsg.
    let endpoint = cluster
        .rogue
        .endpoint(&cluster.ca, &cluster.members, &[Alpn::SignalSync]);
    let conn = endpoint
        .connect_with_alpn(
            cluster.signals[0].addr,
            cluster.signals[0].id,
            Alpn::SignalSync,
        )
        .await
        .unwrap();
    let (mut send, _recv) = conn.open_bi().await.unwrap();

    // Tampered: a newer sequence number, signature copied from the genuine record.
    let mut tampered = genuine.clone();
    let mut body = verify_record(&genuine).unwrap();
    body.seq = 99;
    tampered.body = postcard::to_allocvec(&body).unwrap();
    // Forged: the rogue's own valid signature attached to a body claiming the victim's ID.
    let mut claim = verify_record(&genuine).unwrap();
    claim.seq = 100;
    let mut forged = record(&cluster.rogue, 1, 1);
    forged.body = postcard::to_allocvec(&claim).unwrap();
    // Fabricated: a body for a node that never registered, under the rogue's signature.
    let ghost_id = NodeId::from_bytes([7; 32]);
    let mut ghost_body = claim.clone();
    ghost_body.node_id = ghost_id;
    let mut ghost = record(&cluster.rogue, 1, 1);
    ghost.body = postcard::to_allocvec(&ghost_body).unwrap();
    // Canary: a valid record for `other`, sent last. Once it shows up, everything before
    // it in the stream has been processed.
    let canary = record(other, 1, 6002);

    let msg = SyncMsg::Records(vec![tampered, forged, ghost, canary.clone()]);
    send.write_all(&encode_frame(&msg, MAX_FRAME).unwrap())
        .await
        .unwrap();

    let reader = cluster.raw(&cluster.nodes[0], 1).await;
    let reader2 = cluster.raw(&cluster.nodes[0], 2).await;
    for raw in [&victim_conn, &reader, &reader2] {
        eventually("canary replicated", || async {
            raw.lookup(other.id).await.as_ref() == Some(&canary)
        })
        .await;
        // The victim still has its genuine record on every Signal; nothing was poisoned.
        eventually("victim replicated", || async {
            raw.lookup(victim.id).await.is_some()
        })
        .await;
        assert_eq!(seq_of(&raw.lookup(victim.id).await), Some(1));
        assert_eq!(raw.lookup(victim.id).await.as_ref(), Some(&genuine));
        assert!(raw.lookup(ghost_id).await.is_none());
    }
    // A Signal-ALPN node that is not a configured sync peer cannot use the sync channel.
    let outsider = cluster.nodes[1].endpoint(
        &cluster.ca,
        &cluster.members,
        &[Alpn::Signal, Alpn::SignalSync],
    );
    let result = timeout(STEP, async {
        let conn = outsider
            .connect_with_alpn(
                cluster.signals[1].addr,
                cluster.signals[1].id,
                Alpn::SignalSync,
            )
            .await?;
        let (mut send, _recv) = conn.open_bi().await?;
        let bogus = record(&cluster.nodes[1], 2, 1);
        send.write_all(&encode_frame(&SyncMsg::Records(vec![bogus]), MAX_FRAME).unwrap())
            .await
            .ok();
        tokio::time::sleep(Duration::from_millis(300)).await;
        Ok::<_, qorynth_transport::TransportError>(())
    })
    .await
    .unwrap();
    let _ = result;
    assert_eq!(
        seq_of(&reader.lookup(cluster.nodes[1].id).await),
        Some(1),
        "an outsider's sync write must not be applied"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connect_and_accept_are_forwarded_to_a_node_on_another_signal() {
    let cluster = Cluster::start(2).await;
    cluster.all_links_up().await;
    let (a, b) = (&cluster.nodes[0], &cluster.nodes[1]);
    let protocol = ProtocolConfig::default();
    // A only knows Signal 0; B only knows Signal 1.
    let start = |party: &Party, index: usize| {
        let endpoint = party.endpoint(&cluster.ca, &cluster.members, &[Alpn::P2p, Alpn::Signal]);
        let signer: SharedSigner = party.signer.clone();
        SignalSet::start(
            endpoint,
            vec![cluster.signals[index].target()],
            signer,
            Arc::new(AtomicSeq::default()),
            protocol.clone(),
        )
    };
    let set_a = start(a, 0);
    let set_b = start(b, 1);
    let mut events_a = set_a.events().unwrap();
    let mut events_b = set_b.events().unwrap();
    eventually("nodes connected", || async {
        set_a.connected_signals().len() == 1 && set_b.connected_signals().len() == 1
    })
    .await;

    let connect = sign_connect(
        &ConnectBody {
            from: a.id,
            to: b.id,
            nonce: [7; 16],
            seq: 1,
            candidates: vec![candidate(4000)],
        },
        &*a.signer,
    )
    .unwrap();
    // B's subscription starts shortly after its connection, so retry until delivered.
    let event = timeout(STEP, async {
        loop {
            let _ = set_a.send_connect(connect.clone()).await;
            if let Ok(Some(event)) = timeout(Duration::from_millis(200), events_b.recv()).await {
                return event;
            }
        }
    })
    .await
    .expect("connect was forwarded");
    let SignalEvent::Connect(delivered) = event else {
        panic!("expected a connect event");
    };
    assert_eq!(delivered.body, connect.body);
    assert_eq!(
        u64::from(delivered.expires_secs),
        protocol.connect_ttl.as_secs()
    );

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
    let event = timeout(STEP, async {
        loop {
            let _ = set_b.send_accept(accept.clone()).await;
            if let Ok(Some(event)) = timeout(Duration::from_millis(200), events_a.recv()).await {
                return event;
            }
        }
    })
    .await
    .expect("accept was forwarded");
    assert_eq!(event, SignalEvent::Accept(accept));

    // A forged Connect (valid shape, wrong signature) is not forwarded as a delivery.
    let mut forged = connect.clone();
    forged.signature[0] ^= 1;
    assert!(set_a.send_connect(forged).await.is_err());
}
