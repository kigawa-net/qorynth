use std::time::{Duration, SystemTime, UNIX_EPOCH};

use qorynth_node::{PeerConnection, PeerEndpoint, cluster::ClusterFile};
use qorynth_pki::{CaProfile, LeafProfile, LeafSubject, LeafValidity, RootCa};
use qorynth_proto::{
    NodeId,
    auth::{
        AuthorizationEntry, AuthorizationSnapshot, CertFingerprint, CertRole, ClusterId,
        ClusterPackage, IntermediateRef, MemberStatus,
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

fn entry(spki: &[u8], leaf: &CertificateDer<'_>, log_id: u64) -> AuthorizationEntry {
    AuthorizationEntry {
        node_id: NodeId::from_spki(spki),
        role: CertRole::Node,
        status: MemberStatus::Active,
        fingerprint: CertFingerprint::from_der(leaf),
        not_after_epoch_secs: u64::MAX,
        added_at: 0,
        log_id,
    }
}

struct Material {
    package: ClusterPackage,
    leaves: Vec<CertificateDer<'static>>,
    spkis: Vec<Vec<u8>>,
    keys: Vec<Vec<u8>>,
}

fn material(count: usize) -> TestResult<Material> {
    let at = now();
    let root = RootCa::new_self_signed(CaProfile::root("Qorynth cluster root"), leaf_key(), at)?;
    let intermediate = root.issue_intermediate(
        CaProfile::intermediate("Qorynth node CA", CertRole::Node),
        leaf_key(),
        at,
    )?;
    let cluster = ClusterId::new("demo-cluster")?;
    let profile = LeafProfile::new(CertRole::Node, cluster.clone(), LeafValidity::Software);

    let mut leaves = Vec::new();
    let mut spkis = Vec::new();
    let mut keys = Vec::new();
    for _ in 0..count {
        let key = leaf_key();
        let spki = key.public_key_der();
        let leaf = intermediate.issue_leaf(LeafSubject::Spki(&spki), &profile, at)?;
        keys.push(key.serialize_der());
        spkis.push(spki);
        leaves.push(leaf);
    }

    let snapshot = AuthorizationSnapshot {
        cluster: cluster.clone(),
        log_id: 1,
        entries: spkis
            .iter()
            .zip(&leaves)
            .map(|(spki, leaf)| entry(spki, leaf, 1))
            .collect(),
        issued_at_epoch_secs: at.as_secs(),
    };
    let package = ClusterPackage::new(
        cluster,
        root.certificate_der().to_vec(),
        vec![IntermediateRef {
            role: CertRole::Node,
            der: intermediate.certificate_der().to_vec(),
        }],
        snapshot,
    )?;
    Ok(Material {
        package,
        leaves,
        spkis,
        keys,
    })
}

fn endpoint(
    cluster: &ClusterFile,
    key: &[u8],
    leaf: &CertificateDer<'static>,
) -> TestResult<PeerEndpoint> {
    let config = cluster.endpoint_config(
        leaf.clone(),
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.to_vec())),
        Duration::from_secs(15),
    )?;
    Ok(PeerEndpoint::bind("127.0.0.1:0".parse()?, config)?)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn package_controls_membership_end_to_end() -> TestResult {
    let mut material = material(3)?;
    let a_key = material.keys[0].clone();
    let b_key = material.keys[1].clone();
    let candidate_key = material.keys[2].clone();
    let a_leaf = material.leaves[0].clone();
    let b_leaf = material.leaves[1].clone();
    let candidate_leaf = material.leaves[2].clone();

    // Authorize only A and B.
    material.package.snapshot.entries = vec![
        entry(&material.spkis[0], &a_leaf, 1),
        entry(&material.spkis[1], &b_leaf, 1),
    ];

    let cluster = ClusterFile::from_bytes(&material.package.encode()?)?;
    let a = endpoint(&cluster, &a_key, &a_leaf)?;
    let b = endpoint(&cluster, &b_key, &b_leaf)?;
    let candidate = endpoint(&cluster, &candidate_key, &candidate_leaf)?;

    let b_addr = b.local_addr()?;
    let b_id = b.local_peer_id();
    let (dialed, accepted) = tokio::time::timeout(Duration::from_secs(30), async {
        tokio::join!(
            PeerConnection::open(&a, b_addr, b_id),
            PeerConnection::accept(&b),
        )
    })
    .await?;
    drop(dialed?);
    accepted?;

    let a_addr = a.local_addr()?;
    let a_id = a.local_peer_id();
    let rejected = PeerConnection::open(&candidate, a_addr, a_id).await;
    assert!(
        rejected.is_err(),
        "a valid certificate that is not in the package must be rejected"
    );

    // Approve the candidate in the package, then reload and connect.
    let log_id = material.package.snapshot.log_id + 1;
    material
        .package
        .snapshot
        .entries
        .push(entry(&material.spkis[2], &candidate_leaf, log_id));
    material.package.snapshot.log_id = log_id;
    let approved = ClusterFile::from_bytes(&material.package.encode()?)?;
    let a2 = endpoint(&approved, &a_key, &a_leaf)?;
    let candidate2 = endpoint(&approved, &candidate_key, &candidate_leaf)?;

    let a2_addr = a2.local_addr()?;
    let a2_id = a2.local_peer_id();
    let (dialed, accepted) = tokio::time::timeout(Duration::from_secs(30), async {
        tokio::join!(
            PeerConnection::open(&candidate2, a2_addr, a2_id),
            PeerConnection::accept(&a2),
        )
    })
    .await?;
    dialed?;
    accepted?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revoking_in_the_package_blocks_the_next_handshake() -> TestResult {
    let material = material(2)?;
    let a_key = material.keys[0].clone();
    let b_key = material.keys[1].clone();
    let a_leaf = material.leaves[0].clone();
    let b_leaf = material.leaves[1].clone();

    let mut revoked = entry(&material.spkis[1], &b_leaf, 2);
    revoked.status = MemberStatus::Revoked;
    let mut package = material.package.clone();
    package
        .snapshot
        .entries
        .retain(|existing| existing.node_id != revoked.node_id);
    package.snapshot.entries.push(revoked);
    package.snapshot.log_id = 2;

    let cluster = ClusterFile::from_bytes(&package.encode()?)?;
    let a = endpoint(&cluster, &a_key, &a_leaf)?;
    let b = endpoint(&cluster, &b_key, &b_leaf)?;

    let a_addr = a.local_addr()?;
    let a_id = a.local_peer_id();
    let rejected = PeerConnection::open(&b, a_addr, a_id).await;
    assert!(rejected.is_err(), "a revoked member must be rejected");
    Ok(())
}
