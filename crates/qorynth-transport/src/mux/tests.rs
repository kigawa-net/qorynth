use std::time::Duration;

use tokio::{net::UdpSocket, time::timeout};

use super::*;
use crate::{CertificateAuthority, PeerId};
use quinn::Runtime;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;
const DEADLINE: Duration = Duration::from_secs(3);
const LOOPBACK: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 0);
const SESSION: [u8; 16] = [7; 16];

fn ping(session: [u8; 16]) -> ProbePacket {
    ProbePacket {
        session,
        kind: ProbeKind::Ping,
        from_hint: [1; 8],
    }
}

fn mux_socket(config: MuxConfig) -> TestResult<(Arc<MuxSocket>, ProbeHandle)> {
    Ok(MuxSocket::new(
        std::net::UdpSocket::bind(LOOPBACK)?,
        config,
    )?)
}

fn pair() -> TestResult<(PeerEndpointConfig, PeerEndpointConfig)> {
    let ca = CertificateAuthority::generate()?;
    let a = ca.issue_leaf(&[])?;
    let b = ca.issue_leaf(&[])?;
    let members = [
        PeerId::from_certificate(&a.certificate_der)?,
        PeerId::from_certificate(&b.certificate_der)?,
    ];
    let make = |id: crate::Identity| {
        PeerEndpointConfig::new(
            ca.certificate_der.clone(),
            vec![id.certificate_der],
            id.private_key,
            members,
            DEADLINE,
        )
    };
    Ok((make(a)?, make(b)?))
}

#[test]
fn probe_packet_round_trips_and_stays_in_non_quic_range() {
    let p = ping([9; 16]);
    let bytes = p.encode();
    assert_eq!(bytes.len(), PROBE_LEN);
    assert_eq!(bytes[0] & 0x40, 0, "fixed bit must be clear");
    assert_eq!(ProbePacket::decode(&bytes), Some(p));
    assert_eq!(ProbePacket::decode(&bytes[..PROBE_LEN - 1]), None);
    let mut long = bytes.to_vec();
    long.push(0);
    assert_eq!(ProbePacket::decode(&long), None, "no padding allowed");
    let mut bad = bytes;
    bad[1] = 9;
    assert_eq!(ProbePacket::decode(&bad), None);
}

#[tokio::test]
async fn registered_ping_is_answered_with_equal_size_pong() -> TestResult {
    let (_socket, mut handle) = mux_socket(MuxConfig {
        local_hint: [5; 8],
        ..MuxConfig::default()
    })?;
    handle.register_session(SESSION);
    let target = handle.local_addr()?;
    let raw = UdpSocket::bind(LOOPBACK).await?;
    let request = ping(SESSION).encode();
    raw.send_to(&request, target).await?;
    let mut buf = [0u8; 128];
    let (n, _) = timeout(DEADLINE, raw.recv_from(&mut buf)).await??;
    assert!(n <= request.len(), "reply must not exceed the request");
    let pong = ProbePacket::decode(&buf[..n]).expect("pong");
    assert_eq!(pong.kind, ProbeKind::Pong);
    assert_eq!(pong.session, SESSION);
    assert_eq!(pong.from_hint, [5; 8]);
    let (from, seen) = timeout(DEADLINE, handle.recv()).await?.expect("delivered");
    assert_eq!(from, raw.local_addr()?);
    assert_eq!(seen, ping(SESSION));
    assert_eq!(handle.stats().replied, 1);
    Ok(())
}

#[tokio::test]
async fn unknown_session_gets_no_answer_and_is_not_delivered() -> TestResult {
    let (_socket, mut handle) = mux_socket(MuxConfig::default())?;
    handle.register_session(SESSION);
    let target = handle.local_addr()?;
    let raw = UdpSocket::bind(LOOPBACK).await?;
    raw.send_to(&ping([8; 16]).encode(), target).await?;
    raw.send_to(&[PROBE_MAGIC, 1, 2, 3], target).await?; // malformed
    let mut buf = [0u8; 128];
    assert!(
        timeout(Duration::from_millis(300), raw.recv_from(&mut buf))
            .await
            .is_err(),
        "no reply for unknown session"
    );
    assert!(
        timeout(Duration::from_millis(50), handle.recv())
            .await
            .is_err()
    );
    let stats = handle.stats();
    assert_eq!(stats.dropped_unknown_session, 1);
    assert_eq!(stats.dropped_malformed, 1);
    assert_eq!(stats.accepted + stats.replied, 0);

    handle.unregister_session(&SESSION);
    raw.send_to(&ping(SESSION).encode(), target).await?;
    assert!(
        timeout(Duration::from_millis(300), raw.recv_from(&mut buf))
            .await
            .is_err(),
        "unregistered sessions stop being answered"
    );
    Ok(())
}

#[tokio::test]
async fn rate_limit_drops_excess_probes() -> TestResult {
    let (_socket, handle) = mux_socket(MuxConfig {
        probe_rate_per_sec: 1,
        probe_burst: 5,
        ..MuxConfig::default()
    })?;
    handle.register_session(SESSION);
    let target = handle.local_addr()?;
    let raw = UdpSocket::bind(LOOPBACK).await?;
    for _ in 0..40 {
        raw.send_to(&ping(SESSION).encode(), target).await?;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let stats = handle.stats();
    assert!(
        (5..=6).contains(&stats.accepted),
        "burst of 5 (+ at most one refill): {stats:?}"
    );
    assert_eq!(
        stats.replied, stats.accepted,
        "never more replies than requests"
    );
    assert_eq!(stats.accepted + stats.dropped_rate, 40);
    Ok(())
}

#[tokio::test]
async fn per_session_count_limit_applies() -> TestResult {
    let (_socket, handle) = mux_socket(MuxConfig {
        max_probes_per_session: 3,
        ..MuxConfig::default()
    })?;
    handle.register_session(SESSION);
    let target = handle.local_addr()?;
    let raw = UdpSocket::bind(LOOPBACK).await?;
    for _ in 0..10 {
        raw.send_to(&ping(SESSION).encode(), target).await?;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let stats = handle.stats();
    assert_eq!(stats.accepted, 3);
    assert_eq!(stats.dropped_session_limit, 7);
    assert_eq!(stats.replied, 3);
    Ok(())
}

#[tokio::test]
async fn quic_and_probes_are_demultiplexed_without_loss_under_probe_flood() -> TestResult {
    let (cfg_a, cfg_b) = pair()?;
    let (sock_a, mut probes_a) = mux_socket(MuxConfig::default())?;
    let (sock_b, probes_b) = mux_socket(MuxConfig::default())?;
    let a = PeerEndpoint::from_abstract_socket(sock_a, cfg_a)?;
    let b = PeerEndpoint::from_abstract_socket(sock_b, cfg_b)?;
    let (addr_a, addr_b) = (a.local_addr()?, b.local_addr()?);
    probes_a.register_session(SESSION);
    probes_b.register_session(SESSION);

    let (client, server) = timeout(DEADLINE * 2, async {
        tokio::join!(a.connect(addr_b, b.local_peer_id()), b.accept())
    })
    .await?;
    let (client, server) = (client?, server?);

    // Flood A with valid and invalid datagrams of every class while streams run.
    let flood = tokio::spawn(async move {
        let raw = UdpSocket::bind(LOOPBACK).await.unwrap();
        for i in 0..2000u32 {
            raw.send_to(&ping(SESSION).encode(), addr_a).await.unwrap();
            raw.send_to(&ping([1; 16]).encode(), addr_a).await.unwrap();
            raw.send_to(&[0x80 | (i as u8 & 0x3f), 0, 0], addr_a)
                .await
                .unwrap(); // neither
            raw.send_to(&[0x40 | (i as u8 & 0x3f), 9, 9, 9], addr_a)
                .await
                .unwrap(); // QUIC-looking garbage: reaches Quinn, which ignores it
            if i % 50 == 0 {
                tokio::task::yield_now().await;
            }
        }
    });
    let echo = tokio::spawn(async move {
        for _ in 0..20 {
            let (mut send, mut recv) = server.accept_bi().await.unwrap();
            let data = recv.read_to_end(1 << 16).await.unwrap();
            send.write_all(&data).await.unwrap();
            send.finish().unwrap();
        }
        server
    });
    for round in 0..20u8 {
        let payload = vec![round; 10_000];
        let (mut send, mut recv) = client.open_bi().await?;
        send.write_all(&payload).await?;
        send.finish()?;
        let echoed = timeout(DEADLINE, recv.read_to_end(1 << 16)).await??;
        assert_eq!(echoed, payload);
    }
    flood.await?;
    let _server = echo.await?;

    // Probes still reach the probe side, and the rate limit held under flood.
    let first = timeout(DEADLINE, probes_a.recv()).await?.expect("probe");
    assert_eq!(first.1.session, SESSION);
    let stats = probes_a.stats();
    assert!(stats.accepted >= 1 && stats.accepted < 2000, "{stats:?}");
    assert!(stats.dropped_rate > 0, "{stats:?}");
    // The kernel may drop part of a loopback flood; whatever arrived was classified.
    assert!(stats.dropped_unknown_session > 1000, "{stats:?}");
    // QUIC connection is intact after the flood.
    let (mut send, _recv) = client.open_bi().await?;
    send.write_all(b"after").await?;
    assert_eq!(client.peer_id(), b.local_peer_id());
    Ok(())
}

#[tokio::test]
async fn with_mux_builds_an_endpoint_that_can_be_dialed() -> TestResult {
    let (cfg_a, cfg_b) = pair()?;
    let wrap = |s: std::net::UdpSocket| quinn::TokioRuntime.wrap_udp_socket(s);
    let (a, _pa) = PeerEndpoint::with_mux(wrap(std::net::UdpSocket::bind(LOOPBACK)?)?, cfg_a)?;
    let (b, _pb) = PeerEndpoint::with_mux(wrap(std::net::UdpSocket::bind(LOOPBACK)?)?, cfg_b)?;
    let addr = b.local_addr()?;
    let (c, s) = timeout(DEADLINE * 2, async {
        tokio::join!(a.connect(addr, b.local_peer_id()), b.accept())
    })
    .await?;
    assert_eq!(c?.peer_id(), b.local_peer_id());
    assert_eq!(s?.peer_id(), a.local_peer_id());
    Ok(())
}
