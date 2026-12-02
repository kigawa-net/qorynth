use std::{
    sync::{Arc, RwLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use qorynth_consensus::{MembershipNode, RegistryNetwork};
use qorynth_node::{
    PeerConnection, PeerEndpoint, PeerEndpointConfig, authorizer::SnapshotAuthorizer,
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

fn leaf_key() -> KeyPair {
    KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("P-256 key")
}

fn now() -> UnixTime {
    UnixTime::since_unix_epoch(SystemTime::now().duration_since(UNIX_EPOCH).expect("clock"))
}

fn raft_id(byte: u8) -> NodeId {
    NodeId::from_bytes([byte; 32])
}

fn member_entry(spki: &[u8], leaf: &CertificateDer<'_>) -> AuthorizationEntry {
    AuthorizationEntry {
        node_id: NodeId::from_spki(spki),
        role: CertRole::Node,
        status: MemberStatus::Active,
        fingerprint: CertFingerprint::from_der(leaf),
        not_after_epoch_secs: u64::MAX,
        added_at: 0,
        log_id: 0,
    }
}

fn endpoint(
    root: &CertificateDer<'static>,
    intermediate: &CertificateDer<'static>,
    snapshot: &Arc<RwLock<AuthorizationSnapshot>>,
    key: &[u8],
    leaf: &CertificateDer<'static>,
) -> TestResult<PeerEndpoint> {
    let authorizer = SnapshotAuthorizer::new(root.clone(), intermediate.clone(), snapshot.clone());
    let config = PeerEndpointConfig::new(
        root.clone(),
        vec![leaf.clone(), intermediate.clone()],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.to_vec())),
        Vec::<NodeId>::new(),
        Duration::from_secs(5),
    )?
    .with_authorizer(Arc::new(authorizer));
    Ok(PeerEndpoint::bind("127.0.0.1:0".parse()?, config)?)
}

async fn connect(
    dialer: &PeerEndpoint,
    listener: &PeerEndpoint,
) -> TestResult<(PeerConnection, PeerConnection)> {
    let addr = listener.local_addr()?;
    let id = listener.local_peer_id();
    let (dialed, accepted) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(
            PeerConnection::open(dialer, addr, id),
            PeerConnection::accept(listener),
        )
    })
    .await?;
    Ok((dialed?, accepted?))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn raft_committed_membership_authorizes_connections() -> TestResult {
    let at = now();
    let root = RootCa::new_self_signed(CaProfile::root("Raft E2E root"), leaf_key(), at)?;
    let intermediate = root.issue_intermediate(
        CaProfile::intermediate("Raft E2E node CA", CertRole::Node),
        leaf_key(),
        at,
    )?;
    let cluster = ClusterId::new("raft-e2e")?;
    let profile = LeafProfile::new(CertRole::Node, cluster.clone(), LeafValidity::Software);

    let member_a = leaf_key();
    let member_b = leaf_key();
    let candidate = leaf_key();
    let leaf_a =
        intermediate.issue_leaf(LeafSubject::Spki(&member_a.public_key_der()), &profile, at)?;
    let leaf_b =
        intermediate.issue_leaf(LeafSubject::Spki(&member_b.public_key_der()), &profile, at)?;
    let leaf_c =
        intermediate.issue_leaf(LeafSubject::Spki(&candidate.public_key_der()), &profile, at)?;

    // Three Raft voters holding the initial (empty) authorization snapshot.
    let network = RegistryNetwork::default();
    let initial = AuthorizationSnapshot {
        cluster,
        log_id: 0,
        entries: Vec::new(),
        issued_at_epoch_secs: at.as_secs(),
    };
    let mut raft_nodes = Vec::new();
    for byte in [1u8, 2, 3] {
        raft_nodes
            .push(MembershipNode::start_memory(raft_id(byte), initial.clone(), &network).await?);
    }
    raft_nodes[0].initialize_single().await?;
    for node in raft_nodes.iter().skip(1) {
        raft_nodes[0].add_learner(node.id()).await?;
    }
    raft_nodes[0]
        .change_membership(raft_nodes.iter().map(MembershipNode::id))
        .await?;

    // Wait for a leader, then commit A and B.
    let mut leader = 0;
    for _ in 0..200 {
        if let Some(index) = raft_nodes
            .iter()
            .position(|node| node.current_leader() == Some(node.id()))
        {
            leader = index;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let leader_node = &raft_nodes[leader];
    leader_node
        .add_member(member_entry(&member_a.public_key_der(), &leaf_a))
        .await?;
    let last = leader_node
        .add_member(member_entry(&member_b.public_key_der(), &leaf_b))
        .await?;
    assert!(
        leader_node
            .wait_applied(last.log_id, Duration::from_secs(5))
            .await
    );

    // The authorizer follows the committed snapshot.
    let shared = Arc::new(RwLock::new(leader_node.snapshot()));
    let a = endpoint(
        root.certificate_der(),
        intermediate.certificate_der(),
        &shared,
        &member_a.serialize_der(),
        &leaf_a,
    )?;
    let b = endpoint(
        root.certificate_der(),
        intermediate.certificate_der(),
        &shared,
        &member_b.serialize_der(),
        &leaf_b,
    )?;
    let candidate_endpoint = endpoint(
        root.certificate_der(),
        intermediate.certificate_der(),
        &shared,
        &candidate.serialize_der(),
        &leaf_c,
    )?;

    let (dialed, accepted) = connect(&a, &b).await?;
    assert_eq!(dialed.peer_id(), b.local_peer_id());
    drop(accepted);

    let addr = a.local_addr()?;
    let id = a.local_peer_id();
    assert!(
        PeerConnection::open(&candidate_endpoint, addr, id)
            .await
            .is_err(),
        "a certificate that the registry has not committed must be rejected"
    );

    // Commit the candidate and publish the new snapshot to the live authorizer.
    let added = leader_node
        .add_member(member_entry(&candidate.public_key_der(), &leaf_c))
        .await?;
    assert!(
        leader_node
            .wait_applied(added.log_id, Duration::from_secs(5))
            .await
    );
    *shared.write().expect("snapshot") = leader_node.snapshot();

    let (dialed, accepted) = connect(&candidate_endpoint, &a).await?;
    assert_eq!(dialed.peer_id(), a.local_peer_id());
    drop(accepted);

    for node in raft_nodes {
        node.shutdown().await;
    }
    Ok(())
}
