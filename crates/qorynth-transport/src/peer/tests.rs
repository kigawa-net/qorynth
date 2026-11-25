use super::*;
use crate::{CertificateAuthority, Identity, PeerTransportConfig};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;
const DEADLINE: Duration = Duration::from_secs(3);
const LOOPBACK: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 0);

fn config(
    ca: &CertificateAuthority,
    identity: Identity,
    members: [PeerId; 2],
) -> Result<PeerEndpointConfig, TransportError> {
    PeerEndpointConfig::new(
        ca.certificate_der.clone(),
        vec![identity.certificate_der],
        identity.private_key,
        members,
        DEADLINE,
    )
}

fn pair_configs() -> TestResult<(PeerEndpointConfig, PeerEndpointConfig)> {
    let ca = CertificateAuthority::generate()?;
    let client = ca.issue_leaf(&[])?;
    let server = ca.issue_leaf(&[])?;
    let members = [
        PeerId::from_certificate(&client.certificate_der)?,
        PeerId::from_certificate(&server.certificate_der)?,
    ];
    Ok((config(&ca, client, members)?, config(&ca, server, members)?))
}

async fn dial(
    client: &PeerEndpoint,
    server: &PeerEndpoint,
) -> TestResult<(
    Result<AuthenticatedConnection, TransportError>,
    Result<AuthenticatedConnection, TransportError>,
)> {
    let addr = server.local_addr()?;
    Ok(timeout(DEADLINE * 2, async {
        tokio::join!(
            client.connect(addr, server.local_peer_id()),
            server.accept()
        )
    })
    .await?)
}

fn registered(endpoint: &PeerEndpoint, peer: PeerId) -> Option<usize> {
    endpoint
        .connections
        .lock()
        .unwrap()
        .get(&(peer, Alpn::P2p))
        .map(|entry| entry.connection.stable_id())
}

async fn assert_application_close(
    connection: &AuthenticatedConnection,
    code: VarInt,
    reason: &[u8],
) -> TestResult {
    let error = timeout(DEADLINE, connection.inner.closed()).await?;
    assert!(
        matches!(error, quinn::ConnectionError::ApplicationClosed(close)
            if close.error_code == code && close.reason.as_ref() == reason)
    );
    Ok(())
}

#[tokio::test]
async fn live_membership_and_revocation_apply_without_rebinding() -> TestResult {
    let (client_config, server_config) = pair_configs()?;
    let client = PeerEndpoint::bind(LOOPBACK, client_config)?;
    let server = PeerEndpoint::bind(LOOPBACK, server_config.clone())?;
    let client_id = client.local_peer_id();
    let server_id = server.local_peer_id();
    let (outbound, inbound) = dial(&client, &server).await?;
    let (outbound, inbound) = (outbound?, inbound?);
    assert_eq!(
        registered(&server, client_id),
        Some(inbound.inner.stable_id())
    );

    server_config.set_members([server_id]);
    assert_eq!(server_config.members(), [server_id].into());
    let (new_outbound, new_inbound) = dial(&client, &server).await?;
    assert!(matches!(
        new_outbound.unwrap_err(),
        TransportError::Connection(quinn::ConnectionError::ConnectionClosed(close))
            if u64::from(close.error_code) == 0x131 // access_denied
    ));
    let error = new_inbound.unwrap_err();
    assert!(
        matches!(&error, TransportError::Connection(quinn::ConnectionError::TransportError(error))
            if u64::from(error.code) == 0x131),
        "{error:?}"
    );
    assert!(matches!(
        server.connect(client.local_addr()?, client_id).await.unwrap_err(),
        TransportError::NotMember(peer) if peer == client_id
    ));
    assert!(inbound.inner.close_reason().is_none());

    let code = VarInt::from_u32(42);
    server.clone().revoke(client_id, code);
    assert_eq!(registered(&server, client_id), None);
    assert!(inbound.inner.close_reason().is_some());
    assert_application_close(&outbound, code, b"peer revoked").await?;

    server_config.set_members([server_id, client_id]);
    let (outbound, inbound) = dial(&client, &server).await?;
    let (outbound, inbound) = (outbound?, inbound?);
    assert_eq!(outbound.peer_id(), server_id);
    assert_eq!(
        registered(&server, client_id),
        Some(inbound.inner.stable_id())
    );
    Ok(())
}

#[tokio::test]
async fn closing_and_dropping_connections_clear_both_registries() -> TestResult {
    let (client_config, server_config) = pair_configs()?;
    let client = PeerEndpoint::bind(LOOPBACK, client_config)?;
    let server = PeerEndpoint::bind(LOOPBACK, server_config)?;
    let (outbound, inbound) = dial(&client, &server).await?;
    let (outbound, inbound) = (outbound?, inbound?);

    drop(outbound);
    assert_application_close(&inbound, 0u32.into(), b"").await?;
    timeout(DEADLINE, async {
        while registered(&client, server.local_peer_id()).is_some()
            || registered(&server, client.local_peer_id()).is_some()
        {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    Ok(())
}

#[tokio::test]
async fn sequential_dials_leave_one_connection_on_each_endpoint() -> TestResult {
    let (client_config, server_config) = pair_configs()?;
    let client = PeerEndpoint::bind(LOOPBACK, client_config)?;
    let server = PeerEndpoint::bind(LOOPBACK, server_config)?;
    let (first_out, first_in) = dial(&client, &server).await?;
    let (first_out, first_in) = (first_out?, first_in?);
    let (next_out, next_in) = dial(&client, &server).await?;

    let (winner_out, winner_in) = match next_in {
        Ok(next_in) => {
            assert!(first_in.inner.close_reason().is_some());
            assert!(
                first_out.inner.close_reason().is_some()
                    || timeout(DEADLINE, first_out.inner.closed()).await.is_ok()
            );
            (next_out?, next_in)
        }
        Err(TransportError::DuplicatePeer(peer)) => {
            assert_eq!(peer, client.local_peer_id());
            assert!(matches!(
                next_out.unwrap_err(),
                TransportError::Connection(quinn::ConnectionError::ApplicationClosed(close))
                    if close.error_code == DUPLICATE_CONNECTION_CODE
            ));
            (first_out, first_in)
        }
        Err(error) => return Err(error.into()),
    };
    assert_eq!(
        registered(&client, server.local_peer_id()),
        Some(winner_out.inner.stable_id())
    );
    assert_eq!(
        registered(&server, client.local_peer_id()),
        Some(winner_in.inner.stable_id())
    );
    assert!(winner_out.inner.close_reason().is_none());
    assert!(winner_in.inner.close_reason().is_none());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn crossing_dials_select_the_same_connection_at_both_ends() -> TestResult {
    let (left_config, right_config) = pair_configs()?;
    let left = PeerEndpoint::bind(LOOPBACK, left_config)?;
    let right = PeerEndpoint::bind(LOOPBACK, right_config)?;
    let ((left_out, right_in), (right_out, left_in)) =
        tokio::try_join!(dial(&left, &right), dial(&right, &left))?;

    for (dialer, listener, outbound, inbound) in [
        (&left, &right, left_out, right_in),
        (&right, &left, right_out, left_in),
    ] {
        if let (Ok(outbound), Ok(inbound)) = (&outbound, &inbound)
            && outbound.inner.close_reason().is_none()
            && inbound.inner.close_reason().is_none()
        {
            assert_eq!(
                registered(dialer, outbound.peer_id()),
                Some(outbound.inner.stable_id())
            );
            assert_eq!(
                registered(listener, inbound.peer_id()),
                Some(inbound.inner.stable_id())
            );
            return Ok(());
        }
    }
    panic!("crossing dials did not leave a shared connection");
}

#[test]
fn transport_limits_are_applied_in_both_directions() -> TestResult {
    let (config, _) = pair_configs()?;
    let default = PeerTransportConfig::default();
    let server = config.server_config()?;
    let client = config.client_config(config.local_peer_id, Default::default())?;
    let transport = format!("{:?}", server.transport);
    assert!(format!("{client:?}").contains(&transport));
    assert!(transport.contains(&format!(
        "keep_alive_interval: Some({:?})",
        default.keep_alive
    )));
    assert!(transport.contains(&format!(
        "max_idle_timeout: Some({})",
        default.idle_timeout.as_millis()
    )));
    for field in [
        "max_concurrent_bidi_streams: 16,",
        "max_concurrent_uni_streams: 2,",
        "receive_window: 1048576,",
        "stream_receive_window: 262144,",
        "send_window: 1048576,",
    ] {
        assert!(transport.contains(field), "{transport}");
    }

    let config = config.with_transport_config(PeerTransportConfig {
        keep_alive: Duration::from_secs(2),
        idle_timeout: Duration::from_secs(11),
        max_concurrent_bidi_streams: 4,
        max_concurrent_uni_streams: 3,
        receive_window: 8192u32.into(),
        stream_receive_window: 4096u32.into(),
        send_window: 16384,
    })?;
    let server = config.server_config()?;
    let client = config.client_config(config.local_peer_id, Default::default())?;
    let transport = format!("{:?}", server.transport);
    assert!(format!("{client:?}").contains(&transport));
    for field in [
        "keep_alive_interval: Some(2s),",
        "max_idle_timeout: Some(11000),",
        "max_concurrent_bidi_streams: 4,",
        "max_concurrent_uni_streams: 3,",
        "receive_window: 8192,",
        "stream_receive_window: 4096,",
        "send_window: 16384,",
    ] {
        assert!(transport.contains(field), "{transport}");
    }
    Ok(())
}

fn multi_alpn_pair(
    client: &[Alpn],
    server: &[Alpn],
) -> TestResult<(PeerEndpointConfig, PeerEndpointConfig)> {
    let (c, s) = pair_configs()?;
    Ok((
        c.with_alpns(client.iter().copied())?,
        s.with_alpns(server.iter().copied())?,
    ))
}

#[tokio::test]
async fn requested_alpn_is_negotiated_and_connections_coexist() -> TestResult {
    let all = [Alpn::P2p, Alpn::Signal, Alpn::SignalSync];
    let (client_config, server_config) = multi_alpn_pair(&all, &all)?;
    let client = PeerEndpoint::bind(LOOPBACK, client_config)?;
    let server = PeerEndpoint::bind(LOOPBACK, server_config)?;
    let addr = server.local_addr()?;
    let server_id = server.local_peer_id();
    let mut held = Vec::new();
    for alpn in all {
        let (out, inn) = timeout(DEADLINE * 2, async {
            tokio::join!(
                client.connect_with_alpn(addr, server_id, alpn),
                server.accept()
            )
        })
        .await?;
        let (out, inn) = (out?, inn?);
        assert_eq!(out.alpn(), alpn.as_bytes());
        assert_eq!(inn.alpn(), alpn.as_bytes());
        assert_eq!(out.negotiated_alpn(), alpn);
        held.push((out, inn));
    }
    // Different ALPNs to one peer are independent registry entries.
    assert!(
        held.iter()
            .all(|(out, _)| out.inner.close_reason().is_none())
    );
    // Revocation closes every ALPN connection for the peer.
    server.revoke(client.local_peer_id(), VarInt::from_u32(7));
    for (_, inn) in &held {
        assert!(inn.inner.close_reason().is_some());
    }
    Ok(())
}

#[tokio::test]
async fn alpn_outside_accepted_list_is_rejected() -> TestResult {
    // Local request outside the dialer's own list is refused before any handshake.
    let (client_config, server_config) = multi_alpn_pair(&[Alpn::P2p], &[Alpn::P2p, Alpn::Signal])?;
    let client = PeerEndpoint::bind(LOOPBACK, client_config)?;
    let server = PeerEndpoint::bind(LOOPBACK, server_config)?;
    let addr = server.local_addr()?;
    let error = client
        .connect_with_alpn(addr, server.local_peer_id(), Alpn::Signal)
        .await
        .unwrap_err();
    assert!(matches!(error, TransportError::InvalidAlpn), "{error:?}");

    // Server that does not accept the requested ALPN refuses the handshake.
    let (client_config, server_config) = multi_alpn_pair(&[Alpn::P2p, Alpn::Signal], &[Alpn::P2p])?;
    let client = PeerEndpoint::bind(LOOPBACK, client_config)?;
    let server = PeerEndpoint::bind(LOOPBACK, server_config)?;
    let addr = server.local_addr()?;
    let (out, inn) = timeout(DEADLINE * 2, async {
        tokio::join!(
            client.connect_with_alpn(addr, server.local_peer_id(), Alpn::Signal),
            server.accept()
        )
    })
    .await?;
    assert!(out.is_err());
    assert!(inn.is_err());

    // Control: the accepted ALPN still works on the same endpoints.
    let (out, inn) = timeout(DEADLINE * 2, async {
        tokio::join!(
            client.connect_with_alpn(addr, server.local_peer_id(), Alpn::P2p),
            server.accept()
        )
    })
    .await?;
    assert_eq!(out?.alpn(), Alpn::P2p.as_bytes());
    assert_eq!(inn?.alpn(), Alpn::P2p.as_bytes());
    Ok(())
}

#[test]
fn empty_alpn_list_is_invalid() -> TestResult {
    let (config, _) = pair_configs()?;
    assert!(matches!(
        config.with_alpns([]),
        Err(TransportError::InvalidTransportConfig(_))
    ));
    Ok(())
}
