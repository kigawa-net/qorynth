//! Applying a membership snapshot to a running Signaling server.

use std::{net::SocketAddr, time::Duration};

use qorynth_proto::{
    NodeId,
    auth::{
        AuthorizationEntry, AuthorizationSnapshot, CertFingerprint, CertRole, ClusterId,
        MemberStatus,
    },
};
use qorynth_signal::{SignalConfig, SignalServer};
use qorynth_transport::{
    Alpn, CertificateAuthority, Identity, PeerEndpoint, PeerEndpointConfig, TransportError,
};
use tokio::{sync::oneshot, task::JoinHandle, time::timeout};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

const LOOPBACK: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 0);
const STEP: Duration = Duration::from_secs(10);

fn entry(id: NodeId, status: MemberStatus) -> AuthorizationEntry {
    AuthorizationEntry {
        node_id: id,
        role: CertRole::Node,
        status,
        fingerprint: CertFingerprint::from_der(&[]),
        not_after_epoch_secs: u64::MAX,
        added_at: 0,
        log_id: 1,
    }
}

fn endpoint(
    ca: &CertificateAuthority,
    identity: &Identity,
    members: &[NodeId],
) -> TestResult<PeerEndpoint> {
    let config = PeerEndpointConfig::new(
        ca.certificate_der.clone(),
        vec![identity.certificate_der.clone()],
        identity.private_key.clone_key(),
        members.iter().copied(),
        STEP,
    )?
    .with_alpns([Alpn::Signal])?;
    Ok(PeerEndpoint::bind(LOOPBACK, config)?)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn applying_a_snapshot_revokes_signaling_members() -> TestResult {
    let ca = CertificateAuthority::generate()?;
    let signal_identity = ca.issue_leaf(&["signal"])?;
    let a_identity = ca.issue_leaf(&["a"])?;
    let b_identity = ca.issue_leaf(&["b"])?;
    let signal_id = NodeId::from_certificate(&signal_identity.certificate_der)?;
    let a_id = NodeId::from_certificate(&a_identity.certificate_der)?;
    let b_id = NodeId::from_certificate(&b_identity.certificate_der)?;

    let signal_config = PeerEndpointConfig::new(
        ca.certificate_der.clone(),
        vec![signal_identity.certificate_der.clone()],
        signal_identity.private_key.clone_key(),
        [a_id, b_id],
        STEP,
    )?;
    let server = SignalServer::bind(SignalConfig::new(LOOPBACK, signal_config))?;
    let addr = server.local_addr()?;
    let control = server.clone();
    let (stop, stopped) = oneshot::channel::<()>();
    let join: JoinHandle<()> = tokio::spawn(async move {
        server
            .serve(async {
                let _ = stopped.await;
            })
            .await
            .expect("serve");
    });

    let a = endpoint(&ca, &a_identity, &[signal_id])?;
    let b = endpoint(&ca, &b_identity, &[signal_id])?;

    let live_a = a.connect_with_alpn(addr, signal_id, Alpn::Signal).await?;

    let active = AuthorizationSnapshot {
        cluster: ClusterId::new("signal-revocation")?,
        log_id: 1,
        entries: vec![
            entry(a_id, MemberStatus::Active),
            entry(b_id, MemberStatus::Active),
        ],
        issued_at_epoch_secs: 0,
    };
    assert_eq!(control.apply_snapshot(&active), 0);

    // Revoking A closes its live connection and rejects new handshakes.
    let revoked = AuthorizationSnapshot {
        log_id: 2,
        entries: vec![
            entry(a_id, MemberStatus::Revoked),
            entry(b_id, MemberStatus::Active),
        ],
        ..active
    };
    assert_eq!(control.apply_snapshot(&revoked), 1);

    let closed = timeout(STEP, async {
        match live_a.open_bi().await {
            Ok((_send, mut recv)) => recv.read_to_end(0).await.is_err(),
            Err(_) => true,
        }
    })
    .await?;
    assert!(closed, "revoked member's signaling connection must close");

    assert!(
        matches!(
            a.connect_with_alpn(addr, signal_id, Alpn::Signal).await,
            Err(TransportError::NotMember(_))
                | Err(TransportError::Tls(_))
                | Err(TransportError::Connection(_))
        ),
        "the revoked member must not reconnect"
    );
    let _live_b = b.connect_with_alpn(addr, signal_id, Alpn::Signal).await?;

    let _ = stop.send(());
    timeout(STEP, join).await??;
    Ok(())
}
