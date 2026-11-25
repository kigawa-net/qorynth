//! RFC 4787 behaviour table for `SimNat`. All tests run on virtual time.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use qorynth_testkit::{
    FilteringBehavior as F, MappingBehavior as M, PortAllocation, SimNat, SimNatConfig, SimNet,
    SimSocket,
};
use tokio::time::{advance, timeout};

fn a(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

fn public(net: &SimNet, addr: &str) -> Arc<SimSocket> {
    net.bind_public(a(addr)).unwrap()
}

async fn recv(sock: &SimSocket) -> Option<(SocketAddr, Vec<u8>)> {
    timeout(Duration::from_millis(50), sock.recv_from())
        .await
        .ok()
}

fn nat(net: &SimNet, ip: &str, cfg: SimNatConfig) -> SimNat {
    net.add_nat(ip.parse().unwrap(), cfg).unwrap()
}

/// Send `host -> server` and return the source address the server observed.
async fn observe(host: &SimSocket, server: &SimSocket) -> SocketAddr {
    host.send_to(b"x", server.addr());
    recv(server).await.expect("delivered").0
}

#[tokio::test(start_paused = true)]
async fn public_nodes_exchange_datagrams() {
    let net = SimNet::new();
    let (p, q) = (
        public(&net, "203.0.113.1:1000"),
        public(&net, "203.0.113.2:2000"),
    );
    p.send_to(b"hello", q.addr());
    assert_eq!(recv(&q).await, Some((p.addr(), b"hello".to_vec())));
    q.send_to(b"back", p.addr());
    assert_eq!(recv(&p).await, Some((q.addr(), b"back".to_vec())));
    // Nobody home: silently lost.
    p.send_to(b"void", a("203.0.113.9:1"));
    assert!(
        net.bind_public(a("203.0.113.1:1000")).is_err(),
        "port in use"
    );
}

#[tokio::test(start_paused = true)]
async fn mapping_behaviour_table() {
    // (mapping, same-ip-other-port shares port, other-ip shares port, other-port-same-as-first)
    let table = [
        (M::EndpointIndependent, true, true),
        (M::AddressDependent, true, false),
        (M::AddressPortDependent, false, false),
    ];
    for (mapping, same_ip_shares, other_ip_shares) in table {
        let net = SimNet::new();
        let nat = nat(
            &net,
            "198.51.100.1",
            SimNatConfig::new(mapping, F::EndpointIndependent),
        );
        let host = nat.bind(a("10.0.0.2:5000")).unwrap();
        let s1 = public(&net, "1.1.1.1:100");
        let s2 = public(&net, "1.1.1.1:200");
        let s3 = public(&net, "2.2.2.2:100");
        let e1 = observe(&host, &s1).await;
        let e2 = observe(&host, &s2).await;
        let e3 = observe(&host, &s3).await;
        assert_eq!(e1.ip(), nat.public_ip(), "{mapping:?}");
        assert_eq!(e1 == e2, same_ip_shares, "{mapping:?} same ip");
        assert_eq!(e1 == e3, other_ip_shares, "{mapping:?} other ip");
        // Stable on reuse.
        assert_eq!(observe(&host, &s1).await, e1, "{mapping:?} stable");
        // Another internal endpoint gets its own mapping.
        let other = nat.bind(a("10.0.0.3:5000")).unwrap();
        assert_ne!(observe(&other, &s1).await, e1, "{mapping:?} per-host");
    }
}

#[tokio::test(start_paused = true)]
async fn filtering_behaviour_table() {
    // (filtering, from same ip:port, from same ip other port, from other ip)
    let table = [
        (F::EndpointIndependent, true, true, true),
        (F::AddressDependent, true, true, false),
        (F::AddressPortDependent, true, false, false),
    ];
    for (filtering, same, same_ip, other_ip) in table {
        let net = SimNet::new();
        let nat = nat(
            &net,
            "198.51.100.1",
            SimNatConfig::new(M::EndpointIndependent, filtering),
        );
        let host = nat.bind(a("10.0.0.2:5000")).unwrap();
        let s1 = public(&net, "1.1.1.1:100");
        let s1b = public(&net, "1.1.1.1:200");
        let s2 = public(&net, "2.2.2.2:100");
        let external = observe(&host, &s1).await;
        for (sender, expected, what) in [
            (&s1, same, "same"),
            (&s1b, same_ip, "ip"),
            (&s2, other_ip, "other"),
        ] {
            sender.send_to(b"in", external);
            let got = recv(&host).await.is_some();
            assert_eq!(got, expected, "{filtering:?} {what}");
        }
        // No mapping for this port at all.
        let mut dead = external;
        dead.set_port(external.port() + 1);
        s1.send_to(b"in", dead);
        assert!(recv(&host).await.is_none(), "{filtering:?} unmapped port");
    }
}

#[tokio::test(start_paused = true)]
async fn mapping_timeout_is_refreshed_by_outbound_only() {
    let net = SimNet::new();
    let cfg = SimNatConfig::restricted_cone().with_mapping_timeout(Duration::from_secs(30));
    let nat = nat(&net, "198.51.100.1", cfg);
    let host = nat.bind(a("10.0.0.2:5000")).unwrap();
    let s1 = public(&net, "1.1.1.1:100");
    let external = observe(&host, &s1).await;

    advance(Duration::from_secs(29)).await;
    s1.send_to(b"in", external);
    assert!(recv(&host).await.is_some(), "alive before timeout");
    // Inbound traffic does not refresh (RFC 4787 REQ-6 outbound refresh).
    advance(Duration::from_secs(2)).await;
    s1.send_to(b"in", external);
    assert!(
        recv(&host).await.is_none(),
        "expired 31s after last outbound"
    );
    assert_eq!(nat.mapping_count(), 0);

    // Outbound refreshes the mapping; new mapping after expiry uses a new port.
    let second = observe(&host, &s1).await;
    assert_ne!(
        second.port(),
        external.port(),
        "sequential allocation moved on"
    );
    advance(Duration::from_secs(25)).await;
    assert_eq!(observe(&host, &s1).await, second, "refresh keeps mapping");
    advance(Duration::from_secs(25)).await;
    s1.send_to(b"in", second);
    assert!(
        recv(&host).await.is_some(),
        "refreshed mapping still alive at 50s"
    );
}

#[tokio::test(start_paused = true)]
async fn port_allocation_table() {
    let net = SimNet::new();
    let s1 = public(&net, "1.1.1.1:100");

    // Preserve: external port equals internal port; conflict falls back to another port.
    let nat_p = nat(
        &net,
        "198.51.100.1",
        SimNatConfig::port_restricted_cone().with_port_allocation(PortAllocation::Preserve),
    );
    let h1 = nat_p.bind(a("10.0.0.2:5000")).unwrap();
    let h2 = nat_p.bind(a("10.0.0.3:5000")).unwrap();
    assert_eq!(observe(&h1, &s1).await.port(), 5000);
    assert_ne!(observe(&h2, &s1).await.port(), 5000, "conflict");

    // Sequential: consecutive ports.
    let nat_s = nat(
        &net,
        "198.51.100.2",
        SimNatConfig::symmetric().with_port_allocation(PortAllocation::Sequential),
    );
    let h = nat_s.bind(a("10.0.0.2:5000")).unwrap();
    let servers: Vec<_> = (0..4)
        .map(|i| public(&net, &format!("3.3.3.{}:1", i + 1)))
        .collect();
    let mut ports = Vec::new();
    for s in &servers {
        ports.push(observe(&h, s).await.port());
    }
    assert!(ports.windows(2).all(|w| w[1] == w[0] + 1), "{ports:?}");

    // Random: distinct, in range, reproducible from the seed.
    let run = |ip: &str| {
        let net = net.clone();
        let ip = ip.to_owned();
        async move {
            let mut cfg = SimNatConfig::symmetric().with_port_allocation(PortAllocation::Random);
            cfg.seed = 42;
            let nat = nat(&net, &ip, cfg);
            let h = nat.bind(a("10.0.0.2:5000")).unwrap();
            let mut out = Vec::new();
            for i in 0..6 {
                let s = public(&net, &format!("4.4.{}.{}:1", ip.len(), i + 1));
                out.push(observe(&h, &s).await.port());
            }
            out
        }
    };
    let (r1, r2) = (run("198.51.100.3").await, run("198.51.100.33").await);
    assert_eq!(r1, r2, "same seed, same ports");
    let mut uniq = r1.clone();
    uniq.sort_unstable();
    uniq.dedup();
    assert_eq!(uniq.len(), r1.len());
    assert!(r1.iter().all(|p| (20_000..60_000).contains(p)));
    assert!(r1.windows(2).any(|w| w[1] != w[0] + 1), "not sequential");
}

#[tokio::test(start_paused = true)]
async fn rebind_and_flush_invalidate_old_mappings() {
    let net = SimNet::new();
    let nat = nat(&net, "198.51.100.1", SimNatConfig::full_cone());
    let host = nat.bind(a("10.0.0.2:5000")).unwrap();
    let s1 = public(&net, "1.1.1.1:100");
    let before = observe(&host, &s1).await;

    nat.rebind();
    s1.send_to(b"in", before);
    assert!(
        recv(&host).await.is_none(),
        "old external port is dead after rebind"
    );
    let after = observe(&host, &s1).await;
    assert_ne!(after.port(), before.port());
    assert_eq!(
        nat.mapping_count(),
        1,
        "rebind keeps the mapping, moves the port"
    );
    s1.send_to(b"in", after);
    assert!(recv(&host).await.is_some());

    nat.flush();
    assert_eq!(nat.mapping_count(), 0);
    s1.send_to(b"in", after);
    assert!(recv(&host).await.is_none(), "flushed");
    let fresh = observe(&host, &s1).await;
    assert_eq!(nat.mapping_count(), 1);
    assert_ne!(fresh.port(), after.port());
}

#[tokio::test(start_paused = true)]
async fn loss_and_delay_apply_to_both_directions() {
    let net = SimNet::new();
    let nat = nat(&net, "198.51.100.1", SimNatConfig::full_cone());
    let host = nat.bind(a("10.0.0.2:5000")).unwrap();
    let s1 = public(&net, "1.1.1.1:100");
    let external = observe(&host, &s1).await;

    nat.set_loss(1.0);
    host.send_to(b"x", s1.addr());
    assert!(recv(&s1).await.is_none(), "outbound lost");
    s1.send_to(b"x", external);
    assert!(recv(&host).await.is_none(), "inbound lost");
    nat.set_loss(0.0);

    nat.set_delay(Duration::from_millis(100));
    host.send_to(b"x", s1.addr());
    assert!(recv(&s1).await.is_none(), "not there after 50ms");
    advance(Duration::from_millis(60)).await;
    assert!(recv(&s1).await.is_some(), "arrives after 100ms");
    s1.send_to(b"y", external);
    advance(Duration::from_millis(150)).await;
    assert!(recv(&host).await.is_some());

    // Partial loss is seeded and statistical.
    nat.set_delay(Duration::ZERO);
    nat.set_loss(0.5);
    let mut got = 0;
    for _ in 0..200 {
        host.send_to(b"x", s1.addr());
        if recv(&s1).await.is_some() {
            got += 1;
        }
    }
    assert!((60..140).contains(&got), "{got}");
}

#[tokio::test(start_paused = true)]
async fn private_address_spaces_are_per_nat() {
    let net = SimNet::new();
    let n1 = nat(&net, "198.51.100.1", SimNatConfig::full_cone());
    let n2 = nat(&net, "198.51.100.2", SimNatConfig::full_cone());
    let h1 = n1.bind(a("192.168.0.2:5000")).unwrap();
    let h2 = n2.bind(a("192.168.0.2:5000")).unwrap();
    let s = public(&net, "1.1.1.1:100");
    let e1 = observe(&h1, &s).await;
    let e2 = observe(&h2, &s).await;
    assert_ne!(e1, e2);
    s.send_to(b"1", e1);
    s.send_to(b"2", e2);
    assert_eq!(recv(&h1).await.unwrap().1, b"1");
    assert_eq!(recv(&h2).await.unwrap().1, b"2");
    assert!(n1.bind(a("192.168.0.2:5000")).is_err());
    drop(h1);
    assert_eq!(
        n1.mapping_count(),
        0,
        "dropping a socket releases its mappings"
    );
    assert!(n1.bind(a("192.168.0.2:5000")).is_ok());
}
