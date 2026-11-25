use std::{
    error::Error,
    net::{Ipv4Addr, SocketAddr, UdpSocket},
    time::Duration,
};

use qorynth_node::{
    ALPN_PROTOCOL, PeerConnection, PeerEndpoint, PeerEndpointConfig, PeerId, TransportError,
};
use qorynth_transport::{CertificateAuthority, Identity};

type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

const LOOPBACK: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(3);

fn peer_id(identity: &Identity) -> TestResult<PeerId> {
    Ok(PeerId::from_certificate(&identity.certificate_der)?)
}

fn config(
    ca: &CertificateAuthority,
    identity: Identity,
    members: &[PeerId],
    deadline: Duration,
) -> TestResult<PeerEndpointConfig> {
    Ok(PeerEndpointConfig::new(
        ca.certificate_der.clone(),
        vec![identity.certificate_der],
        identity.private_key,
        members.iter().copied(),
        deadline,
    )?)
}

fn endpoint(
    ca: &CertificateAuthority,
    identity: Identity,
    members: &[PeerId],
) -> TestResult<PeerEndpoint> {
    Ok(PeerEndpoint::bind(
        LOOPBACK,
        config(ca, identity, members, HANDSHAKE_TIMEOUT)?,
    )?)
}

async fn connect_pair(
    dialer: &PeerEndpoint,
    listener: &PeerEndpoint,
) -> (
    Result<PeerConnection, TransportError>,
    Result<PeerConnection, TransportError>,
) {
    tokio::time::timeout(HANDSHAKE_TIMEOUT * 2, async {
        tokio::join!(
            PeerConnection::open(
                dialer,
                listener.local_addr().unwrap(),
                listener.local_peer_id()
            ),
            PeerConnection::accept(listener),
        )
    })
    .await
    .expect("both connection attempts should complete")
}

async fn exchange(
    source: &PeerConnection,
    destination: &PeerConnection,
    request: &'static [u8],
    response: &'static [u8],
) -> TestResult {
    let send_request = async {
        let (mut send, mut recv) = source.open_bi().await?;
        send.write_all(request).await?;
        send.finish()?;
        assert_eq!(recv.read_to_end(response.len()).await?, response);
        TestResult::Ok(())
    };
    let send_response = async {
        let (mut send, mut recv) = destination.accept_bi().await?;
        assert_eq!(recv.read_to_end(request.len()).await?, request);
        send.write_all(response).await?;
        send.finish()?;
        TestResult::Ok(())
    };
    tokio::try_join!(send_request, send_response)?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn three_nodes_connect_and_exchange_data_on_every_pair() -> TestResult {
    let ca = CertificateAuthority::generate()?;
    let identities = [
        ca.issue_leaf(&[])?,
        ca.issue_leaf(&[])?,
        ca.issue_leaf(&[])?,
    ];
    let members = [
        peer_id(&identities[0])?,
        peer_id(&identities[1])?,
        peer_id(&identities[2])?,
    ];
    let [a, b, c] = identities;
    let udp = UdpSocket::bind(LOOPBACK)?;
    let original_addr = udp.local_addr()?;
    let a = PeerEndpoint::from_udp_socket(udp, config(&ca, a, &members, HANDSHAKE_TIMEOUT)?)?;
    assert_eq!(a.local_addr()?, original_addr);

    let mut nodes = [a, endpoint(&ca, b, &members)?, endpoint(&ca, c, &members)?];
    nodes.sort_by_key(PeerEndpoint::local_peer_id);

    let pairs = [
        (&nodes[0], &nodes[1]),
        (&nodes[1], &nodes[2]),
        (&nodes[0], &nodes[2]),
    ];
    let mut connections = Vec::new();
    for (dialer, listener) in pairs {
        let (outbound, inbound) = connect_pair(dialer, listener).await;
        let (outbound, inbound) = (outbound?, inbound?);
        assert_eq!(outbound.peer_id(), listener.local_peer_id());
        assert_eq!(inbound.peer_id(), dialer.local_peer_id());
        assert_eq!(outbound.remote_address(), listener.local_addr()?);
        assert_eq!(inbound.remote_address(), dialer.local_addr()?);
        assert_eq!(outbound.alpn(), ALPN_PROTOCOL);
        assert_eq!(inbound.alpn(), ALPN_PROTOCOL);
        connections.push((outbound, inbound));
    }

    tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        for (outbound, inbound) in &connections {
            let code = 42u32.into();
            assert!(!outbound.close_revoked(inbound.peer_id(), code));
            tokio::try_join!(
                exchange(outbound, inbound, b"dialer request", b"listener response"),
                exchange(inbound, outbound, b"listener request", b"dialer response"),
            )?;

            assert!(outbound.close_revoked(outbound.peer_id(), code));
            let error = inbound.accept_bi().await.unwrap_err();
            assert!(matches!(
                error,
                TransportError::Connection(quinn::ConnectionError::ApplicationClosed(close))
                    if close.error_code == code && close.reason.as_ref() == b"peer revoked"
            ));
        }
        Ok::<_, Box<dyn Error + Send + Sync>>(())
    })
    .await??;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn same_ca_but_unauthorized_client_is_rejected_by_both_connection_apis() -> TestResult {
    let ca = CertificateAuthority::generate()?;
    let allowed = ca.issue_leaf(&[])?;
    let unlisted = ca.issue_leaf(&[])?;
    let members = [peer_id(&allowed)?];
    let allowed = endpoint(&ca, allowed, &members)?;
    let unlisted = endpoint(&ca, unlisted, &members)?;

    let error = PeerConnection::open(&allowed, unlisted.local_addr()?, unlisted.local_peer_id())
        .await
        .unwrap_err();
    assert!(matches!(error, TransportError::NotMember(id) if id == unlisted.local_peer_id()));

    let (dial, accept) = connect_pair(&unlisted, &allowed).await;
    // The listener's membership check rejects the client (access_denied).
    assert_eq!(alert_of(dial), Alert::Received(ACCESS_DENIED));
    assert_eq!(alert_of(accept), Alert::Sent(ACCESS_DENIED));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dial_pins_the_expected_id_even_if_the_actual_server_is_a_member() -> TestResult {
    let ca = CertificateAuthority::generate()?;
    let a = ca.issue_leaf(&[])?;
    let b = ca.issue_leaf(&[])?;
    let expected = peer_id(&ca.issue_leaf(&[])?)?;
    let b_id = peer_id(&b)?;
    let members = [peer_id(&a)?, b_id, expected];
    let a = endpoint(&ca, a, &members)?;
    let b = endpoint(&ca, b, &members)?;

    let server_addr = b.local_addr()?;
    let (dial, accept) = tokio::time::timeout(HANDSHAKE_TIMEOUT * 2, async {
        tokio::join!(
            PeerConnection::open(&a, server_addr, expected),
            PeerConnection::accept(&b),
        )
    })
    .await?;
    // The dialer reports the pin mismatch itself and aborts; the listener sees that alert.
    assert!(matches!(
        dial.unwrap_err(),
        TransportError::UnexpectedPeer { expected: e, actual } if e == expected && actual == b_id
    ));
    assert_eq!(alert_of(accept), Alert::Received(ACCESS_DENIED));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn membership_does_not_replace_cluster_ca_validation() -> TestResult {
    let ca = CertificateAuthority::generate()?;
    let other_ca = CertificateAuthority::generate()?;
    let trusted = ca.issue_leaf(&[])?;
    let untrusted = other_ca.issue_leaf(&[])?;
    let members = [peer_id(&trusted)?, peer_id(&untrusted)?];

    // Both endpoints trust the cluster CA. One presents a certificate from a different CA.
    let trusted = endpoint(&ca, trusted, &members)?;
    let untrusted = endpoint(&ca, untrusted, &members)?;
    // Dialing the foreign-CA node: the dialer's chain check fails and the listener sees its alert.
    let (dial, accept) = connect_pair(&trusted, &untrusted).await;
    let error = dial.unwrap_err();
    assert!(
        matches!(&error, TransportError::Tls(tls) if format!("{tls:?}").starts_with("InvalidCertificate")),
        "{error:?}"
    );
    assert_eq!(alert_of(accept), Alert::Received(DECRYPT_ERROR));
    // Dialing from the foreign-CA node: the listener's chain check rejects the client.
    let (dial, accept) = connect_pair(&untrusted, &trusted).await;
    assert_eq!(alert_of(dial), Alert::Received(DECRYPT_ERROR));
    assert_eq!(alert_of(accept), Alert::Sent(DECRYPT_ERROR));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dial_times_out_when_the_remote_udp_socket_does_not_answer() -> TestResult {
    let ca = CertificateAuthority::generate()?;
    let identity = ca.issue_leaf(&[])?;
    let remote_id = peer_id(&ca.issue_leaf(&[])?)?;
    let deadline = Duration::from_millis(100);
    let dialer = PeerEndpoint::bind(LOOPBACK, config(&ca, identity, &[remote_id], deadline)?)?;
    let silent = UdpSocket::bind(LOOPBACK)?;

    let error = PeerConnection::open(&dialer, silent.local_addr()?, remote_id)
        .await
        .unwrap_err();
    assert!(matches!(error, TransportError::HandshakeTimeout(limit) if limit == deadline));
    Ok(())
}

/// Which side observed a TLS alert: raised locally, or received from the remote peer.
#[derive(Debug, PartialEq)]
enum Alert {
    Sent(u64),
    Received(u64),
}

fn alert_of(result: Result<PeerConnection, TransportError>) -> Alert {
    let error = result.unwrap_err();
    match &error {
        TransportError::Connection(quinn::ConnectionError::TransportError(local)) => {
            Alert::Sent(local.code.into())
        }
        TransportError::Connection(quinn::ConnectionError::ConnectionClosed(remote)) => {
            Alert::Received(remote.error_code.into())
        }
        _ => panic!("expected a TLS alert, got {error:?}"),
    }
}

const ACCESS_DENIED: u64 = 0x131;
const DECRYPT_ERROR: u64 = 0x133;
