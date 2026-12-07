//! The authorization sync task applies committed revocations to live connections.

use std::{
    sync::{Arc, RwLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use qorynth_consensus::{MembershipNode, RegistryNetwork};
use qorynth_node::{
    PeerConnection, PeerEndpoint, PeerEndpointConfig, authorizer::SnapshotAuthorizer,
    membership::AuthorizationSync,
};
use qorynth_pki::{CaProfile, LeafProfile, LeafSubject, LeafValidity, RootCa};
use qorynth_proto::{
    NodeId,
    auth::{
        AuthorizationEntry, AuthorizationSnapshot, CertFingerprint, CertRole, ClusterId,
        MemberStatus,
    },
};
use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, UnixTime};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn key() -> KeyPair {
    KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("P-256 key")
}

fn now() -> UnixTime {
    UnixTime::since_unix_epoch(SystemTime::now().duration_since(UNIX_EPOCH).expect("clock"))
}

fn entry(
    spki: &[u8],
    leaf: &CertificateDer<'_>,
    status: MemberStatus,
    log_id: u64,
) -> AuthorizationEntry {
    AuthorizationEntry {
        node_id: NodeId::from_spki(spki),
        role: CertRole::Node,
        status,
        fingerprint: CertFingerprint::from_der(leaf),
        not_after_epoch_secs: u64::MAX,
        added_at: 0,
        log_id,
    }
}

async fn wait_leader(node: &MembershipNode) -> TestResult {
    for _ in 0..600 {
        if node.current_leader() == Some(node.id()) {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    Err("single node did not become leader".into())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_committed_revocation_is_applied_without_manual_publish() -> TestResult {
    let at = now();
    let root = RootCa::new_self_signed(CaProfile::root("Sync root"), key(), at)?;
    let intermediate = root.issue_intermediate(
        CaProfile::intermediate("Sync node CA", CertRole::Node),
        key(),
        at,
    )?;
    let cluster = ClusterId::new("sync-cluster")?;
    let profile = LeafProfile::new(CertRole::Node, cluster.clone(), LeafValidity::Software);

    let key_a = key();
    let key_b = key();
    let leaf_a =
        intermediate.issue_leaf(LeafSubject::Spki(&key_a.public_key_der()), &profile, at)?;
    let leaf_b =
        intermediate.issue_leaf(LeafSubject::Spki(&key_b.public_key_der()), &profile, at)?;

    let initial = AuthorizationSnapshot {
        cluster,
        log_id: 0,
        entries: vec![
            entry(&key_a.public_key_der(), &leaf_a, MemberStatus::Active, 0),
            entry(&key_b.public_key_der(), &leaf_b, MemberStatus::Active, 0),
        ],
        issued_at_epoch_secs: at.as_secs(),
    };
    let shared = Arc::new(RwLock::new(initial.clone()));

    // A single-node Raft cluster owns the authoritative snapshot.
    let network = RegistryNetwork::default();
    let node = Arc::new(
        MembershipNode::start_memory(
            NodeId::from_spki(&key_a.public_key_der()),
            initial,
            &network,
        )
        .await?,
    );
    node.initialize_single().await?;
    wait_leader(&node).await?;

    let make = |key: &KeyPair,
                leaf: &CertificateDer<'static>|
     -> TestResult<(PeerEndpoint, Arc<SnapshotAuthorizer>)> {
        let authorizer = Arc::new(SnapshotAuthorizer::new(
            root.certificate_der().clone(),
            intermediate.certificate_der().clone(),
            shared.clone(),
        ));
        let config = PeerEndpointConfig::new(
            root.certificate_der().clone(),
            vec![leaf.clone(), intermediate.certificate_der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            Vec::<NodeId>::new(),
            Duration::from_secs(15),
        )?
        .with_authorizer(authorizer.clone());
        Ok((
            PeerEndpoint::bind("127.0.0.1:0".parse()?, config)?,
            authorizer,
        ))
    };

    let (a, authorizer_a) = make(&key_a, &leaf_a)?;
    let (b, _) = make(&key_b, &leaf_b)?;

    let _sync = AuthorizationSync::spawn(node.clone(), a.clone(), authorizer_a);

    let addr = b.local_addr()?;
    let id = b.local_peer_id();
    let (dialed, accepted) = tokio::time::timeout(Duration::from_secs(30), async {
        tokio::join!(
            PeerConnection::open(&a, addr, id),
            PeerConnection::accept(&b),
        )
    })
    .await?;
    let dialed = dialed?;
    let accepted = accepted?;

    // Commit a revocation through Raft. The sync task must close the live connection.
    let revoked = node
        .revoke(NodeId::from_spki(&key_b.public_key_der()))
        .await?;
    assert!(
        node.wait_applied(revoked.log_id, Duration::from_secs(30))
            .await
    );

    let closed = tokio::time::timeout(Duration::from_secs(30), async {
        match dialed.open_bi().await {
            Ok((_send, mut recv)) => recv.read_to_end(0).await.is_err(),
            Err(_) => true,
        }
    })
    .await?;
    assert!(closed, "revoked connection must be closed by the sync task");

    // New handshakes are refused as well.
    let dial_addr = a.local_addr()?;
    let dial_id = a.local_peer_id();
    assert!(PeerConnection::open(&b, dial_addr, dial_id).await.is_err());

    drop(accepted);
    node.shutdown().await;
    Ok(())
}
