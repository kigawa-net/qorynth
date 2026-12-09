//! File-driven promotion and revocation through [`PackageSync`].

use std::{
    sync::{Arc, RwLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use qorynth_consensus::{MembershipNode, RegistryNetwork};
use qorynth_node::{authorizer::SnapshotAuthorizer, package_sync::PackageSync};
use qorynth_pki::{CaProfile, RootCa};
use qorynth_proto::{
    NodeId, RingSigner,
    auth::{
        AuthorizationEntry, AuthorizationSnapshot, CertFingerprint, CertRole, ClusterId,
        ClusterPackage, MemberStatus,
    },
};
use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256};
use rustls::pki_types::{CertificateDer, UnixTime};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn id(byte: u8) -> NodeId {
    NodeId::from_bytes([byte; 32])
}

fn now() -> UnixTime {
    UnixTime::since_unix_epoch(SystemTime::now().duration_since(UNIX_EPOCH).expect("clock"))
}

fn empty_snapshot(cluster: &ClusterId) -> AuthorizationSnapshot {
    AuthorizationSnapshot {
        cluster: cluster.clone(),
        log_id: 0,
        entries: Vec::new(),
        issued_at_epoch_secs: 0,
    }
}

fn entry(byte: u8, status: MemberStatus, log_id: u64) -> AuthorizationEntry {
    AuthorizationEntry {
        node_id: id(byte),
        role: CertRole::Node,
        status,
        fingerprint: CertFingerprint([byte; 32]),
        not_after_epoch_secs: u64::MAX,
        added_at: 0,
        log_id,
    }
}

struct Fixture {
    dir: tempfile::TempDir,
    package_path: std::path::PathBuf,
    peer_path: std::path::PathBuf,
    root_pkcs8: Vec<u8>,
    root_der: Vec<u8>,
    cluster: ClusterId,
}

impl Fixture {
    fn new() -> TestResult<Self> {
        let dir = tempfile::tempdir()?;
        let root_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let root_pkcs8 = root_key.serialize_der();
        let root = RootCa::new_self_signed(CaProfile::root("sync-test root"), root_key, now())?;
        Ok(Self {
            package_path: dir.path().join("cluster.pkg"),
            peer_path: dir.path().join("peers"),
            dir,
            root_pkcs8,
            root_der: root.certificate_der().to_vec(),
            cluster: ClusterId::new("sync-test")?,
        })
    }

    fn signer(&self) -> TestResult<RingSigner> {
        Ok(RingSigner::from_pkcs8(&self.root_pkcs8)?)
    }

    fn write_package(&self, snapshot: AuthorizationSnapshot) -> TestResult {
        let mut package = ClusterPackage::new(
            self.cluster.clone(),
            self.root_der.clone(),
            Vec::new(),
            snapshot,
        )?;
        let signer = self.signer()?;
        package.sign_genesis(&signer)?;
        package.sign_snapshot(&signer)?;
        std::fs::write(&self.package_path, package.encode()?)?;
        Ok(())
    }

    fn write_peers(&self, ids: &[NodeId]) -> TestResult {
        let mut text = String::new();
        for id in ids {
            text.push_str(&format!("{id}=127.0.0.1:9\n"));
        }
        std::fs::write(&self.peer_path, text)?;
        Ok(())
    }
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

async fn wait_voter(node: &MembershipNode, id: NodeId) -> TestResult {
    for _ in 0..600 {
        if node.voter_ids().contains(&id) {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    Err(format!("{id} never became a voter").into())
}

async fn wait_status(node: &MembershipNode, id: NodeId, status: MemberStatus) -> TestResult {
    for _ in 0..600 {
        if node.snapshot().get(&id).map(|entry| entry.status) == Some(status) {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    Err(format!("{id} never reached status {status:?}").into())
}

async fn wait_not_voter(node: &MembershipNode, id: NodeId) -> TestResult {
    for _ in 0..600 {
        if !node.voter_ids().contains(&id) {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    Err(format!("{id} is still a voter").into())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn package_sync_promotes_approved_members_and_commits_revocations() -> TestResult {
    let fixture = Fixture::new()?;
    fixture.write_package(empty_snapshot(&fixture.cluster))?;
    fixture.write_peers(&[id(1), id(2), id(3)])?;

    let network = RegistryNetwork::default();
    let mut nodes = Vec::new();
    for byte in [1u8, 2, 3] {
        nodes.push(Arc::new(
            MembershipNode::start_memory(id(byte), empty_snapshot(&fixture.cluster), &network)
                .await?,
        ));
    }
    nodes[0].initialize_single().await?;
    wait_leader(&nodes).await?;
    let leader = nodes
        .iter()
        .find(|node| node.current_leader() == Some(node.id()))
        .expect("leader")
        .clone();

    let authorizer = Arc::new(SnapshotAuthorizer::new(
        CertificateDer::from(fixture.root_der.clone()),
        CertificateDer::from(Vec::new()),
        Arc::new(RwLock::new(empty_snapshot(&fixture.cluster))),
    ));
    let sync = PackageSync::new(
        leader.clone(),
        authorizer,
        &fixture.package_path,
        &fixture.peer_path,
        Duration::from_secs(10),
    );

    // Nothing approved yet: no changes.
    let report = sync.sync_once().await?;
    assert!(report.promoted.is_empty() && report.revoked.is_empty());
    assert_eq!(report.package_log_id, Some(0));

    // The operator approves node 2 in the package file.
    fixture.write_package(AuthorizationSnapshot {
        cluster: fixture.cluster.clone(),
        log_id: 1,
        entries: vec![entry(2, MemberStatus::Active, 1)],
        issued_at_epoch_secs: 0,
    })?;
    let report = sync.sync_once().await?;
    assert_eq!(report.promoted, vec![id(2)]);
    wait_voter(&leader, id(2)).await?;

    // The operator revokes node 2.
    fixture.write_package(AuthorizationSnapshot {
        cluster: fixture.cluster.clone(),
        log_id: 2,
        entries: vec![entry(2, MemberStatus::Revoked, 2)],
        issued_at_epoch_secs: 0,
    })?;
    let report = sync.sync_once().await?;
    assert_eq!(report.revoked, vec![id(2)]);
    assert_eq!(report.removed, vec![id(2)]);
    wait_status(&leader, id(2), MemberStatus::Revoked).await?;
    wait_not_voter(&leader, id(2)).await?;
    // A second pass converges: nothing left to do.
    let report = sync.sync_once().await?;
    assert!(report.promoted.is_empty() && report.revoked.is_empty() && report.removed.is_empty());

    for node in &nodes {
        node.shutdown().await;
    }
    let _ = &fixture.dir;
    Ok(())
}
