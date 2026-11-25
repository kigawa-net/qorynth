//! Signaling-assisted hole punching over simulated NATs (T3).
//!
//! Signals run on the simulated public network (`SignalServer::bind_with_socket`). Tests use
//! tokio's paused clock, so probe windows and timeouts cost no wall-clock time.

use std::{future::Future, net::SocketAddr, sync::Arc, time::Duration};

use qorynth_node::{
    PeerConnection,
    candidates::{CandidateBook, CandidateSource, ScoredCandidate},
    puncher::{MemberCheck, PunchFailure, Puncher, PuncherConfig},
    signal_client::{SharedSigner, SignalSet, SignalTarget},
    state_store::{MemoryStateStore, StateStore, StoreSeq},
};
use qorynth_proto::{
    Candidate, CandidateKind, CandidateScope, ConnectBody, NodeId, ProtocolConfig, RingSigner,
    SignedConnect, sign_connect,
};
use qorynth_signal::{SignalConfig, SignalServer};
use qorynth_testkit::{SimNat, SimNatConfig, SimNet, SimSocket};
use qorynth_transport::{Alpn, CertificateAuthority, Identity, PeerEndpoint, PeerEndpointConfig};
use rustls::pki_types::PrivateKeyDer;
use tokio::{sync::oneshot, task::JoinHandle, time::timeout};

const STEP: Duration = Duration::from_secs(60);
const HANDSHAKE: Duration = Duration::from_secs(5);

fn a(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

fn protocol() -> ProtocolConfig {
    ProtocolConfig {
        heartbeat_interval: Duration::from_secs(1),
        ..ProtocolConfig::default()
    }
}

struct Party {
    identity: Identity,
    id: NodeId,
    signer: Arc<RingSigner>,
}

impl Party {
    fn new(ca: &CertificateAuthority) -> Self {
        let identity = ca.issue_leaf(&[]).unwrap();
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
}

struct SignalRun {
    target: SignalTarget,
    stop: Option<oneshot::Sender<()>>,
    join: Option<JoinHandle<()>>,
}

impl SignalRun {
    async fn shutdown(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(join) = self.join.take() {
            timeout(STEP, join).await.unwrap().unwrap();
        }
    }
}

struct Lab {
    ca: CertificateAuthority,
    net: SimNet,
    members: Vec<NodeId>,
    parties: Vec<Party>,
    mallory: Party,
    signals: Vec<SignalRun>,
}

impl Lab {
    fn new(nodes: usize, signals: usize) -> Self {
        let ca = CertificateAuthority::generate().unwrap();
        let net = SimNet::new();
        let parties: Vec<Party> = (0..nodes).map(|_| Party::new(&ca)).collect();
        let signal_parties: Vec<Party> = (0..signals).map(|_| Party::new(&ca)).collect();
        let mallory = Party::new(&ca);
        let members: Vec<NodeId> = parties
            .iter()
            .chain(&signal_parties)
            .map(|p| p.id)
            .collect();
        let mut runs = Vec::new();
        for (i, party) in signal_parties.iter().enumerate() {
            let addr = a(&format!("203.0.113.{}:4433", 10 + i));
            let cfg = SignalConfig {
                protocol: protocol(),
                ..SignalConfig::new(addr, Self::config_for(&ca, party, &members))
            };
            let server =
                SignalServer::bind_with_socket(cfg, net.bind_public(addr).unwrap()).unwrap();
            let (stop, stopped) = oneshot::channel::<()>();
            let join = tokio::spawn(async move {
                server
                    .serve(async {
                        let _ = stopped.await;
                    })
                    .await
                    .unwrap();
            });
            runs.push(SignalRun {
                target: SignalTarget {
                    addr,
                    node_id: party.id,
                },
                stop: Some(stop),
                join: Some(join),
            });
        }
        Self {
            ca,
            net,
            members,
            parties,
            mallory,
            signals: runs,
        }
    }

    fn config_for(
        ca: &CertificateAuthority,
        party: &Party,
        members: &[NodeId],
    ) -> PeerEndpointConfig {
        PeerEndpointConfig::new(
            ca.certificate_der.clone(),
            vec![party.identity.certificate_der.clone()],
            party.identity.private_key.clone_key(),
            members.iter().copied(),
            HANDSHAKE,
        )
        .unwrap()
    }

    fn targets(&self) -> Vec<SignalTarget> {
        self.signals.iter().map(|s| s.target).collect()
    }

    /// A node on `socket`; `with_signals` decides whether it talks to the Signals.
    fn node(&self, index: usize, socket: Arc<SimSocket>, with_signals: bool) -> Node {
        let party = &self.parties[index];
        let cfg = Self::config_for(&self.ca, party, &self.members)
            .with_alpns([Alpn::P2p, Alpn::Signal])
            .unwrap();
        let members_cfg = cfg.clone();
        let (endpoint, probes) = PeerEndpoint::with_mux(socket, cfg).unwrap();
        let state = Arc::new(MemoryStateStore::new());
        let signer: SharedSigner = party.signer.clone();
        let targets = if with_signals {
            self.targets()
        } else {
            Vec::new()
        };
        let signals = Arc::new(SignalSet::start(
            endpoint.clone(),
            targets,
            signer.clone(),
            Arc::new(StoreSeq(state.clone())),
            protocol(),
        ));
        let book = Arc::new(CandidateBook::new());
        let members: MemberCheck = Arc::new(move |id| members_cfg.members().contains(&id));
        let puncher = Puncher::new(
            endpoint.clone(),
            probes,
            signals.clone(),
            signer,
            members,
            book.clone(),
            state.clone(),
            protocol(),
            PuncherConfig::default(),
        )
        .unwrap();
        Node {
            id: party.id,
            puncher,
            signals,
            book,
            state,
            endpoint,
        }
    }

    fn nat(&self, ip: &str, config: SimNatConfig) -> SimNat {
        self.net.add_nat(ip.parse().unwrap(), config).unwrap()
    }
}

struct Node {
    id: NodeId,
    puncher: Puncher,
    signals: Arc<SignalSet>,
    book: Arc<CandidateBook>,
    state: Arc<MemoryStateStore>,
    #[allow(dead_code)]
    endpoint: PeerEndpoint,
}

impl Node {
    fn add_static(&self, peer: NodeId, addr: SocketAddr) {
        self.book.upsert(
            peer,
            ScoredCandidate::new(
                Candidate {
                    kind: CandidateKind::Host,
                    scope: CandidateScope::Global,
                    addr,
                    priority: 0,
                    observed_by: None,
                },
                CandidateSource::Static,
                0.7,
            ),
        );
    }
}

/// Poll `cond` until it holds, with a virtual-time bound.
async fn wait_until<F: Fn() -> bool>(what: &str, cond: F) {
    timeout(STEP, async {
        while !cond() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {what}"));
}

/// Every node is registered on every Signal and its observed address is known.
async fn settle(lab: &Lab, nodes: &[&Node]) {
    let want = lab.signals.len();
    for node in nodes {
        wait_until("signal connections", || {
            node.signals.connected_signals().len() == want
                && node.signals.observed_addrs().len() == want
        })
        .await;
    }
    for node in nodes {
        for other in nodes {
            if node.id != other.id {
                timeout(STEP, async {
                    while node.signals.lookup(other.id).await.is_none() {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                })
                .await
                .expect("record lookup");
            }
        }
    }
    // Let the push subscriptions come up.
    tokio::time::sleep(Duration::from_millis(500)).await;
}

async fn within<T>(fut: impl Future<Output = T>) -> T {
    timeout(STEP, fut).await.expect("operation timed out")
}

async fn exchange(from: &PeerConnection, to: &PeerConnection) {
    let send = async {
        let (mut tx, _rx) = from.open_bi().await.unwrap();
        tx.write_all(b"ping").await.unwrap();
        tx.finish().unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    let recv = async {
        let (_tx, mut rx) = to.accept_bi().await.unwrap();
        assert_eq!(rx.read_to_end(16).await.unwrap(), b"ping");
    };
    within(async { tokio::join!(send, recv) }).await;
}

// ---------------------------------------------------------------------------------------
// A, B: direct connections
// ---------------------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn a_public_to_public_is_direct_without_signal() {
    let lab = Lab::new(2, 0);
    let addr_a = a("203.0.113.101:7000");
    let addr_b = a("203.0.113.102:7000");
    let na = lab.node(0, lab.net.bind_public(addr_a).unwrap(), false);
    let nb = lab.node(1, lab.net.bind_public(addr_b).unwrap(), false);
    na.add_static(nb.id, addr_b);

    let conn = within(na.puncher.connect_via_signal(nb.id, Alpn::P2p))
        .await
        .unwrap();
    let incoming = within(nb.puncher.accept()).await.unwrap();
    assert_eq!(conn.peer_id(), nb.id);
    assert_eq!(incoming.peer_id(), na.id);
    exchange(&conn, &incoming).await;
    let stats = na.puncher.stats();
    assert_eq!((stats.punch_dials, stats.probes_sent), (0, 0));
    assert_eq!(na.state.last_known_good(nb.id).unwrap().0, addr_b);
}

#[tokio::test(start_paused = true)]
async fn b_nat_node_dials_public_node_directly() {
    let lab = Lab::new(2, 0);
    let addr_b = a("203.0.113.102:7000");
    let nat = lab.nat("198.51.100.1", SimNatConfig::port_restricted_cone());
    let na = lab.node(0, nat.bind(a("192.168.1.2:5000")).unwrap(), false);
    let nb = lab.node(1, lab.net.bind_public(addr_b).unwrap(), false);
    na.add_static(nb.id, addr_b);

    let conn = within(na.puncher.connect_via_signal(nb.id, Alpn::P2p))
        .await
        .unwrap();
    let incoming = within(nb.puncher.accept()).await.unwrap();
    assert_eq!(incoming.peer_id(), na.id);
    // The public node saw the NAT's address, not the private one.
    assert_eq!(incoming.remote_address().ip(), nat.public_ip());
    exchange(&conn, &incoming).await;
    assert_eq!(na.puncher.stats().punch_dials, 0);
}

// ---------------------------------------------------------------------------------------
// C: both behind EIM NATs with address-dependent filtering
// ---------------------------------------------------------------------------------------

fn two_nat_nodes(lab: &Lab, a_cfg: SimNatConfig, b_cfg: SimNatConfig) -> (Node, Node) {
    let nat_a = lab.nat("198.51.100.1", a_cfg);
    let nat_b = lab.nat("198.51.100.2", b_cfg);
    let na = lab.node(0, nat_a.bind(a("192.168.1.2:5000")).unwrap(), true);
    let nb = lab.node(1, nat_b.bind(a("192.168.2.2:5000")).unwrap(), true);
    (na, nb)
}

#[tokio::test(start_paused = true)]
async fn c_signal_assisted_punch_between_restricted_cones() {
    let lab = Lab::new(2, 1);
    let (na, nb) = two_nat_nodes(
        &lab,
        SimNatConfig::restricted_cone(),
        SimNatConfig::restricted_cone(),
    );
    settle(&lab, &[&na, &nb]).await;

    let conn = within(na.puncher.connect_via_signal(nb.id, Alpn::P2p))
        .await
        .unwrap();
    let incoming = within(nb.puncher.accept()).await.unwrap();
    assert_eq!((conn.peer_id(), incoming.peer_id()), (nb.id, na.id));
    exchange(&conn, &incoming).await;
    assert!(na.puncher.stats().probes_sent > 0 && nb.puncher.stats().probes_sent > 0);
    // The successful address is remembered for the next time.
    assert_eq!(
        na.state.last_known_good(nb.id).unwrap().0,
        conn.remote_address()
    );
}

#[tokio::test(start_paused = true)]
async fn c_signal_assisted_punch_between_port_restricted_cones() {
    let lab = Lab::new(2, 1);
    let (na, nb) = two_nat_nodes(
        &lab,
        SimNatConfig::port_restricted_cone(),
        SimNatConfig::port_restricted_cone(),
    );
    settle(&lab, &[&na, &nb]).await;
    // The peer with the larger ID asks, so the responder side is the QUIC client.
    let (asker, responder) = if na.id > nb.id {
        (&na, &nb)
    } else {
        (&nb, &na)
    };
    let conn = within(asker.puncher.connect_via_signal(responder.id, Alpn::P2p))
        .await
        .unwrap();
    let incoming = within(responder.puncher.accept()).await.unwrap();
    exchange(&conn, &incoming).await;
    assert_eq!(asker.puncher.stats().punch_dials, 0);
    assert_eq!(responder.puncher.stats().punch_dials, 1);
}

// ---------------------------------------------------------------------------------------
// D: symmetric NAT is reported, not worked around
// ---------------------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn d_symmetric_nat_is_classified() {
    let lab = Lab::new(2, 1);
    let (na, nb) = two_nat_nodes(
        &lab,
        SimNatConfig::symmetric(),
        SimNatConfig::port_restricted_cone(),
    );
    settle(&lab, &[&na, &nb]).await;
    let err = within(na.puncher.connect_via_signal(nb.id, Alpn::P2p))
        .await
        .expect_err("a punch through a symmetric NAT must fail");
    assert_eq!(err.kind, PunchFailure::SymmetricNatSuspected, "{err}");
    assert_eq!(err.peer, nb.id);
    // Only the advertised candidates were probed: one round per interval, no port scan.
    let rounds = 7_000 / 150 + 2;
    assert!(na.puncher.stats().probes_sent <= rounds * 2);
    assert!(nb.puncher.accept_is_empty().await);
}

// ---------------------------------------------------------------------------------------
// Invalid Connects produce no packets at all
// ---------------------------------------------------------------------------------------

fn signed_connect(
    signer: &RingSigner,
    from: NodeId,
    to: NodeId,
    nonce: [u8; 16],
    lure: SocketAddr,
    expires_secs: u32,
) -> SignedConnect {
    let body = ConnectBody {
        from,
        to,
        nonce,
        seq: 1,
        candidates: vec![Candidate {
            kind: CandidateKind::Reflexive,
            scope: CandidateScope::Global,
            addr: lure,
            priority: 1,
            observed_by: None,
        }],
    };
    let mut signed = sign_connect(&body, signer).unwrap();
    signed.expires_secs = expires_secs;
    signed
}

#[tokio::test(start_paused = true)]
async fn invalid_connects_send_nothing() {
    let lab = Lab::new(3, 1);
    let net = lab.net.clone();
    let nr = lab.node(0, net.bind_public(a("203.0.113.101:7000")).unwrap(), true);
    let ns = lab.node(1, net.bind_public(a("203.0.113.102:7000")).unwrap(), true);
    let bystander = lab.parties[2].id;
    settle(&lab, &[&nr, &ns]).await;
    // Anything the receiver sends towards this address shows up here.
    let lure = a("203.0.113.99:9999");
    let honeypot = net.bind_public(lure).unwrap();
    let sender = &lab.parties[1];

    let good = |nonce: u8| signed_connect(&sender.signer, sender.id, nr.id, [nonce; 16], lure, 30);

    // tampered body
    let mut tampered = good(1);
    let last = tampered.body.len() - 1;
    tampered.body[last] ^= 0x01;
    // expired
    let expired = signed_connect(&sender.signer, sender.id, nr.id, [2; 16], lure, 0);
    // wrong recipient
    let misaddressed = signed_connect(&sender.signer, sender.id, bystander, [3; 16], lure, 30);
    // not a member: valid signature from an identity the cluster does not trust
    let outsider = &lab.mallory;
    let non_member = signed_connect(&outsider.signer, outsider.id, nr.id, [4; 16], lure, 30);
    // replayed nonce
    let replay = good(5);
    nr.puncher.verify_connect(&replay).unwrap();

    for (name, connect) in [
        ("tampered", tampered),
        ("expired", expired),
        ("misaddressed", misaddressed),
        ("non-member", non_member),
        ("replayed", replay),
    ] {
        let err = within(nr.puncher.handle_incoming_connect(connect))
            .await
            .expect_err(name);
        assert_eq!(err.kind, PunchFailure::Unauthorized, "{name}: {err}");
    }
    let stats = nr.puncher.stats();
    assert_eq!(stats.connects_rejected, 5);
    assert_eq!((stats.connects_accepted, stats.probes_sent), (0, 0));
    assert!(
        timeout(Duration::from_secs(2), honeypot.recv_from())
            .await
            .is_err(),
        "an invalid Connect caused a packet"
    );

    // Control: the same Connect with a fresh nonce does make the receiver probe the lure.
    let valid = good(6);
    let puncher = &nr.puncher;
    let probe = async {
        let (_, data) = honeypot.recv_from().await;
        data
    };
    let (_, data) = tokio::join!(
        async {
            let _ = timeout(
                Duration::from_secs(1),
                puncher.handle_incoming_connect(valid),
            )
            .await;
        },
        probe
    );
    assert_eq!(data.len(), 26);
    assert_eq!(data[0], 0x10);
    assert!(nr.puncher.stats().probes_sent > 0);
}

// ---------------------------------------------------------------------------------------
// Role rule
// ---------------------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn simultaneous_requests_use_the_smaller_id_as_client() {
    let lab = Lab::new(2, 2);
    let (na, nb) = two_nat_nodes(
        &lab,
        SimNatConfig::restricted_cone(),
        SimNatConfig::restricted_cone(),
    );
    settle(&lab, &[&na, &nb]).await;
    let (small, large) = if na.id < nb.id {
        (&na, &nb)
    } else {
        (&nb, &na)
    };

    let (from_small, from_large) = within(async {
        tokio::join!(
            small.puncher.connect_via_signal(large.id, Alpn::P2p),
            large.puncher.connect_via_signal(small.id, Alpn::P2p),
        )
    })
    .await;
    let (from_small, from_large) = (from_small.unwrap(), from_large.unwrap());
    assert_eq!(from_small.peer_id(), large.id);
    assert_eq!(from_large.peer_id(), small.id);
    exchange(&from_small, &from_large).await;
    assert_eq!(small.puncher.stats().punch_dials, 1);
    assert_eq!(large.puncher.stats().punch_dials, 0);
}

// ---------------------------------------------------------------------------------------
// Signals gone: last-known-good still works
// ---------------------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn last_known_good_reconnects_without_signal() {
    let mut lab = Lab::new(2, 1);
    let (na, nb) = two_nat_nodes(
        &lab,
        SimNatConfig::restricted_cone(),
        SimNatConfig::restricted_cone(),
    );
    settle(&lab, &[&na, &nb]).await;
    let conn = within(na.puncher.connect_via_signal(nb.id, Alpn::P2p))
        .await
        .unwrap();
    let incoming = within(nb.puncher.accept()).await.unwrap();
    let known = conn.remote_address();
    drop((conn, incoming));
    tokio::time::sleep(Duration::from_millis(500)).await;

    for signal in &mut lab.signals {
        signal.shutdown().await;
    }
    wait_until("Signals to disappear", || {
        na.signals.connected_signals().is_empty()
    })
    .await;
    assert_eq!(na.state.last_known_good(nb.id).unwrap().0, known);

    let dials_before = na.puncher.stats().punch_dials;
    let conn = within(na.puncher.connect_via_signal(nb.id, Alpn::P2p))
        .await
        .expect("reconnect through the last known good address");
    let incoming = within(nb.puncher.accept()).await.unwrap();
    assert_eq!((conn.peer_id(), incoming.peer_id()), (nb.id, na.id));
    exchange(&conn, &incoming).await;
    assert_eq!(na.puncher.stats().punch_dials, dials_before);
}

// ---------------------------------------------------------------------------------------
// Phase 1 condition: 3 nodes x 3 Signals, all pairs
// ---------------------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn three_nodes_three_signals_connect_pairwise() {
    let lab = Lab::new(3, 3);
    let nodes: Vec<Node> = (0..3)
        .map(|i| {
            let nat = lab.nat(
                &format!("198.51.100.{}", i + 1),
                SimNatConfig::restricted_cone(),
            );
            lab.node(
                i,
                nat.bind(a(&format!("192.168.{}.2:5000", i + 1))).unwrap(),
                true,
            )
        })
        .collect();
    settle(&lab, &nodes.iter().collect::<Vec<_>>()).await;

    let pairs = [(0usize, 1usize), (0, 2), (1, 2)];
    let results = within(async {
        futures_join(
            pairs
                .iter()
                .map(|&(i, j)| nodes[i].puncher.connect_via_signal(nodes[j].id, Alpn::P2p)),
        )
        .await
    })
    .await;
    let mut dialed = Vec::new();
    for ((i, j), result) in pairs.iter().zip(results) {
        let conn = result.unwrap_or_else(|e| panic!("pair {i}-{j}: {e}"));
        assert_eq!(conn.peer_id(), nodes[*j].id);
        dialed.push((*i, *j, conn));
    }
    // Exchange data on every pair: the peer's end is found by collecting incoming ones.
    let mut incoming: Vec<Vec<PeerConnection>> = (0..3).map(|_| Vec::new()).collect();
    // Accept order across different dialers is arbitrary, so match by peer id afterwards.
    for &(_, j, _) in &dialed {
        let conn = within(nodes[j].puncher.accept()).await.unwrap();
        incoming[j].push(conn);
    }
    for &(i, j, _) in &dialed {
        assert!(incoming[j].iter().any(|c| c.peer_id() == nodes[i].id));
    }
    for (i, j, conn) in &dialed {
        let peer_end = incoming[*j]
            .iter()
            .find(|c| c.peer_id() == nodes[*i].id)
            .unwrap();
        exchange(conn, peer_end).await;
    }
}

/// Drive futures concurrently on the current task and collect their outputs in order.
async fn futures_join<F: Future>(futs: impl IntoIterator<Item = F>) -> Vec<F::Output> {
    let mut futs: Vec<_> = futs.into_iter().map(Box::pin).collect();
    let mut out: Vec<Option<F::Output>> = futs.iter().map(|_| None).collect();
    std::future::poll_fn(|cx| {
        let mut pending = false;
        for (slot, fut) in out.iter_mut().zip(futs.iter_mut()) {
            if slot.is_none() {
                match fut.as_mut().poll(cx) {
                    std::task::Poll::Ready(value) => *slot = Some(value),
                    std::task::Poll::Pending => pending = true,
                }
            }
        }
        if pending {
            std::task::Poll::Pending
        } else {
            std::task::Poll::Ready(())
        }
    })
    .await;
    out.into_iter().flatten().collect()
}

trait AcceptIsEmpty {
    async fn accept_is_empty(&self) -> bool;
}

impl AcceptIsEmpty for Puncher {
    async fn accept_is_empty(&self) -> bool {
        timeout(Duration::from_millis(100), self.accept())
            .await
            .is_err()
    }
}
