//! P2-8: three voters plus one candidate, end to end.
//!
//! Raft travels over QUIC (`Alpn::Raft`), the data plane uses mTLS (`Alpn::P2p`) with a
//! [`SnapshotAuthorizer`], and an [`AuthorizationSync`] task keeps each node's authorizer in
//! step with its committed registry. The test drives the full lifecycle: bootstrap, commit,
//! candidate approval and promotion, then revocation.

use std::{
    net::SocketAddr,
    sync::{Arc, RwLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use qorynth_consensus::{AuthRegistry, MembershipNode, MemoryStore};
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
use qorynth_transport::Alpn;
use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, UnixTime};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn leaf_key() -> KeyPair {
    KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("P-256 key")
}

fn now() -> UnixTime {
    UnixTime::since_unix_epoch(SystemTime::now().duration_since(UNIX_EPOCH).expect("clock"))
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

async fn add_learner(node: &MembershipNode, id: NodeId) {
    for _ in 0..400 {
        match node.add_learner(id).await {
            Ok(()) => return,
            Err(error) if format!("{error:?}").contains("InProgress") => {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            Err(error) => panic!("add learner failed: {error}"),
        }
    }
    panic!("add learner did not finish");
}

async fn promote_voters(node: &MembershipNode, voters: Vec<NodeId>) {
    for _ in 0..600 {
        match node.change_membership(voters.clone()).await {
            Ok(()) => return,
            Err(error) if format!("{error:?}").contains("InProgress") => {
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
            Err(error) => panic!("membership change failed: {error}"),
        }
    }
    panic!("membership change did not finish");
}

async fn commit_add(nodes: &[Arc<MembershipNode>], entry: AuthorizationEntry) -> TestResult<u64> {
    let mut last_error = String::from("no leader");
    for _ in 0..400 {
        if let Some(node) = nodes
            .iter()
            .find(|node| node.current_leader() == Some(node.id()))
        {
            match node.add_member(entry.clone()).await {
                Ok(response) => return Ok(response.log_id),
                Err(error) => last_error = error.to_string(),
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Err(format!("membership write did not commit: {last_error}").into())
}

async fn commit_revoke(nodes: &[Arc<MembershipNode>], id: NodeId) -> TestResult<u64> {
    let mut last_error = String::from("no leader");
    for _ in 0..400 {
        if let Some(node) = nodes
            .iter()
            .find(|node| node.current_leader() == Some(node.id()))
        {
            match node.revoke(id).await {
                Ok(response) => return Ok(response.log_id),
                Err(error) => last_error = error.to_string(),
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Err(format!("revocation did not commit: {last_error}").into())
}

async fn wait_leader(nodes: &[Arc<MembershipNode>]) -> TestResult {
    for _ in 0..600 {
        if nodes
            .iter()
            .any(|node| node.current_leader() == Some(node.id()))
        {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    Err("no leader was elected".into())
}

/// A voting or candidate node: Raft over QUIC plus a data-plane endpoint.
struct Node {
    raft: Arc<MembershipNode>,
    data: PeerEndpoint,
    _sync: AuthorizationSync,
}

async fn connect(data: &[PeerEndpoint], from: usize, to: usize) -> TestResult {
    let addr = data[to].local_addr()?;
    let id = data[to].local_peer_id();
    let mut last_error = String::from("no attempt");
    for _ in 0..200 {
        let attempt = tokio::time::timeout(Duration::from_secs(30), async {
            tokio::join!(
                PeerConnection::open(&data[from], addr, id),
                PeerConnection::accept(&data[to]),
            )
        })
        .await;
        match attempt {
            Ok((Ok(dialed), Ok(accepted))) => {
                drop(dialed);
                drop(accepted);
                return Ok(());
            }
            Ok((Err(error), _)) | Ok((_, Err(error))) => {
                last_error = error.to_string();
            }
            Err(_) => last_error = String::from("connect timed out"),
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Err(format!("data-plane connection failed: {last_error}").into())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn three_voters_approve_promote_and_revoke_a_candidate() -> TestResult {
    let at = now();
    let root = RootCa::new_self_signed(CaProfile::root("P2-8 E2E root"), leaf_key(), at)?;
    let intermediate = root.issue_intermediate(
        CaProfile::intermediate("P2-8 E2E node CA", CertRole::Node),
        leaf_key(),
        at,
    )?;
    let cluster = ClusterId::new("p2-8-e2e")?;
    let profile = LeafProfile::new(CertRole::Node, cluster.clone(), LeafValidity::Software);

    let keys: Vec<KeyPair> = (0..4).map(|_| leaf_key()).collect();
    let spkis: Vec<Vec<u8>> = keys.iter().map(|key| key.public_key_der()).collect();
    let leaves: Vec<CertificateDer<'static>> = spkis
        .iter()
        .map(|spki| intermediate.issue_leaf(LeafSubject::Spki(spki), &profile, at))
        .collect::<Result<_, _>>()?;
    let ids: Vec<NodeId> = spkis.iter().map(|spki| NodeId::from_spki(spki)).collect();

    let initial = AuthorizationSnapshot {
        cluster,
        log_id: 0,
        entries: Vec::new(),
        issued_at_epoch_secs: at.as_secs(),
    };

    // Bind every endpoint first so all Raft peer maps can be pre-registered,
    // including the candidate that has not joined yet.
    let mut raft_endpoints = Vec::new();
    let mut data_endpoints = Vec::new();
    let mut snapshots = Vec::new();
    for index in 0..4 {
        let raft_config = PeerEndpointConfig::new(
            root.certificate_der().clone(),
            vec![
                leaves[index].clone(),
                intermediate.certificate_der().clone(),
            ],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(keys[index].serialize_der())),
            ids.clone(),
            Duration::from_secs(15),
        )?
        .with_alpns([Alpn::Raft])?;
        raft_endpoints.push(PeerEndpoint::bind("127.0.0.1:0".parse()?, raft_config)?);

        let shared = Arc::new(RwLock::new(initial.clone()));
        let authorizer = Arc::new(SnapshotAuthorizer::new(
            root.certificate_der().clone(),
            intermediate.certificate_der().clone(),
            shared.clone(),
        ));
        let data_config = PeerEndpointConfig::new(
            root.certificate_der().clone(),
            vec![
                leaves[index].clone(),
                intermediate.certificate_der().clone(),
            ],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(keys[index].serialize_der())),
            Vec::<NodeId>::new(),
            Duration::from_secs(15),
        )?
        .with_authorizer(authorizer.clone());
        data_endpoints.push(PeerEndpoint::bind("127.0.0.1:0".parse()?, data_config)?);
        snapshots.push((shared, authorizer));
    }
    let raft_addrs: Vec<SocketAddr> = raft_endpoints
        .iter()
        .map(PeerEndpoint::local_addr)
        .collect::<Result<_, _>>()?;
    let peers: Vec<(NodeId, SocketAddr)> = ids.iter().copied().zip(raft_addrs).collect();

    let mut nodes: Vec<Node> = Vec::new();
    for index in 0..4 {
        let raft = Arc::new(
            MembershipNode::start_quic(
                ids[index],
                MemoryStore::new(AuthRegistry::new(initial.clone())),
                &raft_endpoints[index],
                peers.clone(),
            )
            .await?,
        );
        let authorizer = snapshots[index].1.clone();
        let sync =
            AuthorizationSync::spawn(raft.clone(), data_endpoints[index].clone(), authorizer);
        nodes.push(Node {
            raft,
            data: data_endpoints[index].clone(),
            _sync: sync,
        });
    }
    let rafts: Vec<Arc<MembershipNode>> = nodes.iter().map(|node| node.raft.clone()).collect();
    let datas: Vec<PeerEndpoint> = nodes.iter().map(|node| node.data.clone()).collect();

    // Bootstrap three voters.
    nodes[0].raft.initialize_single().await?;
    wait_leader(&rafts[..3]).await?;
    add_learner(&nodes[0].raft, ids[1]).await;
    add_learner(&nodes[0].raft, ids[2]).await;
    promote_voters(&nodes[0].raft, ids[..3].to_vec()).await;
    wait_leader(&rafts[..3]).await?;

    // Commit the three founders; the sync tasks publish them to the data plane.
    commit_add(&rafts[..3], member_entry(&spkis[0], &leaves[0])).await?;
    commit_add(&rafts[..3], member_entry(&spkis[1], &leaves[1])).await?;
    let last = commit_add(&rafts[..3], member_entry(&spkis[2], &leaves[2])).await?;
    for node in &nodes[..3] {
        assert!(node.raft.wait_applied(last, Duration::from_secs(30)).await);
    }
    connect(&datas, 0, 1).await?;
    assert!(
        PeerConnection::open(&datas[3], datas[0].local_addr()?, datas[0].local_peer_id())
            .await
            .is_err()
    );

    // Approve the candidate: learner, commit, promote to voter.
    let leader = rafts[..3]
        .iter()
        .find(|node| node.current_leader() == Some(node.id()))
        .expect("leader")
        .clone();
    add_learner(&leader, ids[3]).await;
    let approved = commit_add(&rafts, member_entry(&spkis[3], &leaves[3])).await?;
    for node in &nodes {
        assert!(
            node.raft
                .wait_applied(approved, Duration::from_secs(30))
                .await
        );
    }
    promote_voters(&leader, ids.clone()).await;
    wait_leader(&rafts).await?;
    connect(&datas, 3, 0).await?;
    connect(&datas, 2, 3).await?;

    // Revoke the candidate; its live and future data-plane connections are refused.
    let addr0 = datas[0].local_addr()?;
    let id0 = datas[0].local_peer_id();
    let (live_dialed, live_accepted) = tokio::time::timeout(Duration::from_secs(30), async {
        tokio::join!(
            PeerConnection::open(&datas[3], addr0, id0),
            PeerConnection::accept(&datas[0]),
        )
    })
    .await
    .map_err(|_| "live connection timed out")?;
    let (live_dialed, live_accepted) = (
        live_dialed.map_err(|error| error.to_string())?,
        live_accepted.map_err(|error| error.to_string())?,
    );
    let revoked = commit_revoke(&rafts, ids[3]).await?;
    for node in &nodes {
        assert!(
            node.raft
                .wait_applied(revoked, Duration::from_secs(30))
                .await
        );
    }
    let closed = tokio::time::timeout(Duration::from_secs(30), async {
        match live_dialed.open_bi().await {
            Ok((_send, mut recv)) => recv.read_to_end(0).await.is_err(),
            Err(_) => true,
        }
    })
    .await?;
    assert!(closed, "revoked candidate's connection must close");
    drop(live_accepted);
    assert!(
        PeerConnection::open(&datas[3], datas[0].local_addr()?, datas[0].local_peer_id())
            .await
            .is_err()
    );
    // The remaining voters still reach each other.
    connect(&datas, 0, 2).await?;

    for node in &nodes {
        node.raft.shutdown().await;
    }
    Ok(())
}
