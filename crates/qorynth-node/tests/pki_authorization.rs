use std::{
    sync::{Arc, RwLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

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

const LOOPBACK: &str = "127.0.0.1:0";

fn leaf_key() -> KeyPair {
    KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("P-256 key")
}

fn now() -> UnixTime {
    UnixTime::since_unix_epoch(SystemTime::now().duration_since(UNIX_EPOCH).expect("clock"))
}

struct Fixture {
    root: CertificateDer<'static>,
    intermediate: CertificateDer<'static>,
    snapshot: Arc<RwLock<AuthorizationSnapshot>>,
}

impl Fixture {
    fn config(
        &self,
        key: &KeyPair,
        leaf: CertificateDer<'static>,
    ) -> TestResult<PeerEndpointConfig> {
        let authorizer = SnapshotAuthorizer::new(
            self.root.clone(),
            self.intermediate.clone(),
            self.snapshot.clone(),
        );
        let config = PeerEndpointConfig::new(
            self.root.clone(),
            vec![leaf, self.intermediate.clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            Vec::new(),
            Duration::from_secs(15),
        )?
        .with_authorizer(Arc::new(authorizer));
        Ok(config)
    }
}

fn entry(key: &KeyPair, leaf: &CertificateDer<'_>, log_id: u64, valid: bool) -> AuthorizationEntry {
    AuthorizationEntry {
        node_id: NodeId::from_spki(&key.public_key_der()),
        role: CertRole::Node,
        status: if valid {
            MemberStatus::Active
        } else {
            MemberStatus::Revoked
        },
        fingerprint: CertFingerprint::from_der(leaf),
        not_after_epoch_secs: u64::MAX,
        added_at: 0,
        log_id,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn snapshot_authorizer_admits_members_and_rejects_strangers() -> TestResult {
    let at = now();
    let root = RootCa::new_self_signed(CaProfile::root("Qorynth test root"), leaf_key(), at)?;
    let intermediate = root.issue_intermediate(
        CaProfile::intermediate("Qorynth node CA", CertRole::Node),
        leaf_key(),
        at,
    )?;
    let cluster = ClusterId::new("test-cluster")?;
    let profile = LeafProfile::new(CertRole::Node, cluster.clone(), LeafValidity::Software);

    let member_a_key = leaf_key();
    let member_b_key = leaf_key();
    let stranger_key = leaf_key();
    let leaf_a = intermediate.issue_leaf(
        LeafSubject::Spki(&member_a_key.public_key_der()),
        &profile,
        at,
    )?;
    let leaf_b = intermediate.issue_leaf(
        LeafSubject::Spki(&member_b_key.public_key_der()),
        &profile,
        at,
    )?;
    let leaf_stranger = intermediate.issue_leaf(
        LeafSubject::Spki(&stranger_key.public_key_der()),
        &profile,
        at,
    )?;

    let snapshot = AuthorizationSnapshot {
        cluster,
        log_id: 1,
        entries: vec![
            entry(&member_a_key, &leaf_a, 1, true),
            entry(&member_b_key, &leaf_b, 1, true),
        ],
        issued_at_epoch_secs: at.as_secs(),
    };
    let fixture = Fixture {
        root: root.certificate_der().clone(),
        intermediate: intermediate.certificate_der().clone(),
        snapshot: Arc::new(RwLock::new(snapshot)),
    };

    let a = PeerEndpoint::bind(
        LOOPBACK.parse()?,
        fixture.config(&member_a_key, leaf_a.clone())?,
    )?;
    let b = PeerEndpoint::bind(
        LOOPBACK.parse()?,
        fixture.config(&member_b_key, leaf_b.clone())?,
    )?;
    let stranger = PeerEndpoint::bind(
        LOOPBACK.parse()?,
        fixture.config(&stranger_key, leaf_stranger)?,
    )?;

    let b_addr = b.local_addr()?;
    let b_id = b.local_peer_id();
    let (dialed, accepted) = tokio::time::timeout(Duration::from_secs(30), async {
        tokio::join!(
            PeerConnection::open(&a, b_addr, b_id),
            PeerConnection::accept(&b),
        )
    })
    .await?;
    let dialed = dialed?;
    let accepted = accepted?;
    assert_eq!(dialed.peer_id(), b.local_peer_id());
    assert_eq!(accepted.peer_id(), a.local_peer_id());
    drop(dialed);
    drop(accepted);

    let unauthorized_dial =
        PeerConnection::open(&stranger, a.local_addr()?, a.local_peer_id()).await;
    assert!(
        unauthorized_dial.is_err(),
        "a certificate that is not registered must be rejected by the listener"
    );

    let stranger_addr = stranger.local_addr()?;
    let stranger_id = stranger.local_peer_id();
    let unauthorized_accept = tokio::time::timeout(Duration::from_secs(30), async {
        tokio::join!(
            PeerConnection::open(&a, stranger_addr, stranger_id),
            PeerConnection::accept(&stranger),
        )
    })
    .await?;
    assert!(
        unauthorized_accept.0.is_err(),
        "a dial to an unregistered peer must fail verification"
    );

    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revoked_member_is_rejected_after_the_snapshot_changes() -> TestResult {
    let at = now();
    let root = RootCa::new_self_signed(CaProfile::root("Qorynth test root"), leaf_key(), at)?;
    let intermediate = root.issue_intermediate(
        CaProfile::intermediate("Qorynth node CA", CertRole::Node),
        leaf_key(),
        at,
    )?;
    let cluster = ClusterId::new("test-cluster")?;
    let profile = LeafProfile::new(CertRole::Node, cluster.clone(), LeafValidity::Software);

    let member_key = leaf_key();
    let peer_key = leaf_key();
    let member_leaf = intermediate.issue_leaf(
        LeafSubject::Spki(&member_key.public_key_der()),
        &profile,
        at,
    )?;
    let peer_leaf =
        intermediate.issue_leaf(LeafSubject::Spki(&peer_key.public_key_der()), &profile, at)?;

    let snapshot = AuthorizationSnapshot {
        cluster,
        log_id: 1,
        entries: vec![
            entry(&member_key, &member_leaf, 1, true),
            entry(&peer_key, &peer_leaf, 1, true),
        ],
        issued_at_epoch_secs: at.as_secs(),
    };
    let shared = Arc::new(RwLock::new(snapshot));
    let fixture = Fixture {
        root: root.certificate_der().clone(),
        intermediate: intermediate.certificate_der().clone(),
        snapshot: shared.clone(),
    };

    let member = PeerEndpoint::bind(
        LOOPBACK.parse()?,
        fixture.config(&member_key, member_leaf.clone())?,
    )?;
    let peer = PeerEndpoint::bind(
        LOOPBACK.parse()?,
        fixture.config(&peer_key, peer_leaf.clone())?,
    )?;

    {
        let mut guard = shared.write().expect("snapshot");
        guard.entries = vec![
            entry(&member_key, &member_leaf, 1, true),
            entry(&peer_key, &peer_leaf, 2, false),
        ];
    }

    let attempt = PeerConnection::open(&peer, member.local_addr()?, member.local_peer_id()).await;
    assert!(
        attempt.is_err(),
        "a revoked certificate must be rejected even though it is still valid X.509"
    );
    Ok(())
}

#[test]
fn certificate_from_another_cluster_is_rejected() -> TestResult {
    use qorynth_transport::PeerAuthorizer as _;

    let at = now();
    let root = RootCa::new_self_signed(CaProfile::root("Qorynth test root"), leaf_key(), at)?;
    let intermediate = root.issue_intermediate(
        CaProfile::intermediate("Qorynth node CA", CertRole::Node),
        leaf_key(),
        at,
    )?;
    let cluster = ClusterId::new("test-cluster")?;
    let other = ClusterId::new("other-cluster")?;
    let member_key = leaf_key();
    let member_leaf = intermediate.issue_leaf(
        LeafSubject::Spki(&member_key.public_key_der()),
        &LeafProfile::new(CertRole::Node, cluster.clone(), LeafValidity::Software),
        at,
    )?;
    let foreign_leaf = intermediate.issue_leaf(
        LeafSubject::Spki(&member_key.public_key_der()),
        &LeafProfile::new(CertRole::Node, other, LeafValidity::Software),
        at,
    )?;

    // The foreign leaf has the same node key registered, but its SAN cluster differs.
    let snapshot = AuthorizationSnapshot {
        cluster,
        log_id: 1,
        entries: vec![entry(&member_key, &member_leaf, 1, true)],
        issued_at_epoch_secs: at.as_secs(),
    };
    let authorizer = SnapshotAuthorizer::new(
        root.certificate_der().clone(),
        intermediate.certificate_der().clone(),
        Arc::new(RwLock::new(snapshot)),
    );
    let result = authorizer.authorize(&foreign_leaf, &[intermediate.certificate_der().clone()]);
    assert!(
        result.is_err(),
        "a leaf issued for another cluster must be rejected"
    );
    // The correctly-clustered leaf is still admitted.
    authorizer.authorize(&member_leaf, &[intermediate.certificate_der().clone()])?;
    Ok(())
}
