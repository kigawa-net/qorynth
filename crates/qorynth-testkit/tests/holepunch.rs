//! Hole punching over simulated NATs: probes and QUIC share one socket per node.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use qorynth_testkit::{SimNat, SimNatConfig, SimNet};
use qorynth_transport::{
    CertificateAuthority, PeerEndpoint, PeerEndpointConfig, PeerId, ProbeHandle, ProbeKind,
    ProbePacket,
};
use tokio::time::timeout;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

const DEADLINE: Duration = Duration::from_secs(5);
const PROBE_INTERVAL: Duration = Duration::from_millis(150);
const PROBE_WINDOW: Duration = Duration::from_secs(3);
const SESSION: [u8; 16] = *b"punch-session-01";

fn a(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

fn configs<const N: usize>() -> TestResult<[PeerEndpointConfig; N]> {
    let ca = CertificateAuthority::generate()?;
    let ids: Vec<_> = (0..N)
        .map(|_| ca.issue_leaf(&[]))
        .collect::<Result<_, _>>()?;
    let members: Vec<PeerId> = ids
        .iter()
        .map(|i| PeerId::from_certificate(&i.certificate_der))
        .collect::<Result<_, _>>()?;
    let configs: Vec<_> = ids
        .into_iter()
        .map(|id| {
            PeerEndpointConfig::new(
                ca.certificate_der.clone(),
                vec![id.certificate_der],
                id.private_key,
                members.clone(),
                DEADLINE,
            )
        })
        .collect::<Result<_, _>>()?;
    configs
        .try_into()
        .map_err(|_| "length mismatch".to_owned().into())
}

struct Node {
    endpoint: PeerEndpoint,
    probes: ProbeHandle,
}

fn node(socket: Arc<qorynth_testkit::SimSocket>, config: PeerEndpointConfig) -> TestResult<Node> {
    let (endpoint, probes) = PeerEndpoint::with_mux(socket, config)?;
    Ok(Node { endpoint, probes })
}

/// Everything needed for the hole-punch scenarios.
struct World {
    p: PeerEndpoint,
    p_addr: SocketAddr,
    alice: Node,
    bob: Node,
    alice_nat: SimNat,
    bob_nat: SimNat,
}

fn world(alice_nat: SimNatConfig, bob_nat: SimNatConfig) -> TestResult<World> {
    let [cp, ca, cb] = configs::<3>()?;
    let net = SimNet::new();
    let p_addr = a("203.0.113.1:4433");
    let p = PeerEndpoint::from_abstract_socket(net.bind_public(p_addr)?, cp)?;
    let alice_nat = net.add_nat("198.51.100.1".parse()?, alice_nat)?;
    let bob_nat = net.add_nat("198.51.100.2".parse()?, bob_nat)?;
    // Both hosts use the same private address: spaces are per NAT.
    let alice = node(alice_nat.bind(a("192.168.0.2:5000"))?, ca)?;
    let bob = node(bob_nat.bind(a("192.168.0.2:5000"))?, cb)?;
    Ok(World {
        p,
        p_addr,
        alice,
        bob,
        alice_nat,
        bob_nat,
    })
}

/// Both nodes dial the public node; return the external addresses it observed.
async fn learn_external_addrs(w: &World) -> TestResult<(SocketAddr, SocketAddr)> {
    let (alice_id, bob_id) = (
        w.alice.endpoint.local_peer_id(),
        w.bob.endpoint.local_peer_id(),
    );
    let accept_two = async {
        let mut seen = Vec::new();
        for _ in 0..2 {
            let conn = w.p.accept().await?;
            seen.push((conn.peer_id(), conn.remote_address(), conn));
        }
        Ok::<_, qorynth_transport::TransportError>(seen)
    };
    let (seen, c1, c2) = timeout(DEADLINE * 2, async {
        tokio::join!(
            accept_two,
            w.alice.endpoint.connect(w.p_addr, w.p.local_peer_id()),
            w.bob.endpoint.connect(w.p_addr, w.p.local_peer_id()),
        )
    })
    .await?;
    let (c1, c2, seen) = (c1?, c2?, seen?);
    assert_eq!(c1.remote_address(), w.p_addr);
    assert_eq!(c2.remote_address(), w.p_addr);
    let find = |id| {
        seen.iter()
            .find(|(p, _, _)| *p == id)
            .map(|(_, addr, _)| *addr)
    };
    let (alice_ext, bob_ext) = (find(alice_id).unwrap(), find(bob_id).unwrap());
    assert_eq!(alice_ext.ip(), w.alice_nat.public_ip());
    assert_eq!(bob_ext.ip(), w.bob_nat.public_ip());
    Ok((alice_ext, bob_ext))
}

/// Ping `target` every interval until any probe of the session arrives or the window ends.
/// Returns the address the peer's probe came from.
async fn punch(node: &mut Node, target: SocketAddr) -> Option<SocketAddr> {
    node.probes.register_session(SESSION);
    let ping = ProbePacket {
        session: SESSION,
        kind: ProbeKind::Ping,
        from_hint: [0xAA; 8],
    };
    let attempt = async {
        loop {
            node.probes.send(target, &ping).ok()?;
            if let Ok(Some((from, packet))) = timeout(PROBE_INTERVAL, node.probes.recv()).await {
                assert_eq!(packet.session, SESSION);
                return Some(from);
            }
        }
    };
    timeout(PROBE_WINDOW, attempt).await.ok().flatten()
}

#[tokio::test(start_paused = true)]
async fn nodes_behind_nat_reach_a_public_node_directly() -> TestResult {
    let w = world(SimNatConfig::symmetric(), SimNatConfig::symmetric())?;
    // Even symmetric NATs allow outbound connections to a public host with a known address.
    let (alice_ext, bob_ext) = learn_external_addrs(&w).await?;
    assert_ne!(alice_ext, bob_ext);

    // The connection carries data both ways through the NAT.
    let (alice_id, p_id) = (w.alice.endpoint.local_peer_id(), w.p.local_peer_id());
    let (client, server) = timeout(DEADLINE, async {
        tokio::join!(w.alice.endpoint.connect(w.p_addr, p_id), w.p.accept())
    })
    .await?;
    // The duplicate dial is resolved to one connection per pair; both ends stay usable.
    let (client, server) = (client?, server?);
    assert_eq!(server.peer_id(), alice_id);
    let (mut send, mut recv) = client.open_bi().await?;
    send.write_all(b"ping through nat").await?;
    send.finish()?;
    let (mut reply, mut request) = server.accept_bi().await?;
    assert_eq!(request.read_to_end(64).await?, b"ping through nat");
    reply.write_all(b"pong").await?;
    reply.finish()?;
    assert_eq!(recv.read_to_end(64).await?, b"pong");
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn cone_nats_with_address_filtering_hole_punch_to_quic() -> TestResult {
    // Both ends: endpoint-independent mapping, address-dependent filtering.
    let mut w = world(
        SimNatConfig::restricted_cone(),
        SimNatConfig::restricted_cone(),
    )?;
    let (alice_ext, bob_ext) = learn_external_addrs(&w).await?;
    assert_ne!(alice_ext.ip(), bob_ext.ip());

    let (alice_hint, bob_hint) =
        tokio::join!(punch(&mut w.alice, bob_ext), punch(&mut w.bob, alice_ext));
    let (seen_by_alice, seen_by_bob) = (
        alice_hint.expect("alice received a probe from bob"),
        bob_hint.expect("bob received a probe from alice"),
    );
    // EIM: the peer's probe source equals the address the public node saw.
    assert_eq!(seen_by_alice, bob_ext);
    assert_eq!(seen_by_bob, alice_ext);

    // Same sockets, now QUIC with mutual TLS.
    let (bob_id, alice_id) = (
        w.bob.endpoint.local_peer_id(),
        w.alice.endpoint.local_peer_id(),
    );
    let (client, server) = timeout(DEADLINE, async {
        tokio::join!(
            w.alice.endpoint.connect(seen_by_alice, bob_id),
            w.bob.endpoint.accept()
        )
    })
    .await?;
    let (client, server) = (client?, server?);
    assert_eq!(client.peer_id(), bob_id);
    assert_eq!(server.peer_id(), alice_id);
    assert_eq!(client.remote_address(), bob_ext);
    assert_eq!(server.remote_address(), alice_ext);
    let (mut send, _recv) = client.open_bi().await?;
    send.write_all(b"direct").await?;
    send.finish()?;
    let (_reply, mut request) = server.accept_bi().await?;
    assert_eq!(request.read_to_end(16).await?, b"direct");
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn symmetric_nats_make_simultaneous_probing_fail() -> TestResult {
    let mut w = world(SimNatConfig::symmetric(), SimNatConfig::symmetric())?;
    let (alice_ext, bob_ext) = learn_external_addrs(&w).await?;
    // Expected: the ports each NAT showed the public node are not the ones used toward the
    // peer, and address-and-port filtering rejects the peer's probes. Punching is detected as
    // failed on both sides, which is what lets a caller fall back to a relay.
    let (alice_hint, bob_hint) =
        tokio::join!(punch(&mut w.alice, bob_ext), punch(&mut w.bob, alice_ext));
    assert_eq!(alice_hint, None, "alice must not hear from bob");
    assert_eq!(bob_hint, None, "bob must not hear from alice");
    assert_eq!(w.alice.probes.stats().accepted, 0);
    assert_eq!(w.bob.probes.stats().accepted, 0);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn nat_rebinding_moves_the_external_port_of_a_punched_path() -> TestResult {
    let mut w = world(
        SimNatConfig::restricted_cone(),
        SimNatConfig::restricted_cone(),
    )?;
    let (alice_ext, bob_ext) = learn_external_addrs(&w).await?;
    let (a1, b1) = tokio::join!(punch(&mut w.alice, bob_ext), punch(&mut w.bob, alice_ext));
    assert!(a1.is_some() && b1.is_some());

    // Bob's NAT moves his mapping: probes to the old address no longer arrive.
    w.bob_nat.rebind();
    w.alice.probes.unregister_session(&SESSION);
    w.bob.probes.unregister_session(&SESSION);
    let (a2, _b2) = tokio::join!(punch(&mut w.alice, bob_ext), punch(&mut w.bob, alice_ext));
    // Bob's probes still reach Alice (her NAT allows his IP), but Alice's go to a dead port.
    // Alice therefore hears Bob only from his *new* address.
    let from = a2.expect("alice hears bob's probe from the new mapping");
    assert_ne!(from, bob_ext);
    assert_eq!(from.ip(), bob_ext.ip());
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn two_public_endpoints_connect_over_simnet() -> TestResult {
    let [c1, c2] = configs::<2>()?;
    let net = SimNet::new();
    let e1 = PeerEndpoint::from_abstract_socket(net.bind_public(a("203.0.113.1:1"))?, c1)?;
    let e2 = PeerEndpoint::from_abstract_socket(net.bind_public(a("203.0.113.2:1"))?, c2)?;
    let addr = e2.local_addr()?;
    let (c, s) = timeout(DEADLINE, async {
        tokio::join!(e1.connect(addr, e2.local_peer_id()), e2.accept())
    })
    .await?;
    let (c, s) = (c?, s?);
    assert_eq!(c.remote_address(), addr);
    assert_eq!(s.remote_address(), e1.local_addr()?);
    Ok(())
}
