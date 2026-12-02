use std::{
    sync::{Arc, RwLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use qorynth_node::{
    PeerConnection, PeerEndpoint, PeerEndpointConfig,
    authorizer::{SnapshotAuthorizer, publish_snapshot},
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn publishing_a_revocation_closes_live_connections() -> TestResult {
    let at = now();
    let root = RootCa::new_self_signed(CaProfile::root("Revocation root"), key(), at)?;
    let intermediate = root.issue_intermediate(
        CaProfile::intermediate("Revocation node CA", CertRole::Node),
        key(),
        at,
    )?;
    let cluster = ClusterId::new("revocation")?;
    let profile = LeafProfile::new(CertRole::Node, cluster.clone(), LeafValidity::Software);

    let key_a = key();
    let key_b = key();
    let leaf_a =
        intermediate.issue_leaf(LeafSubject::Spki(&key_a.public_key_der()), &profile, at)?;
    let leaf_b =
        intermediate.issue_leaf(LeafSubject::Spki(&key_b.public_key_der()), &profile, at)?;

    let snapshot = AuthorizationSnapshot {
        cluster,
        log_id: 1,
        entries: vec![
            entry(&key_a.public_key_der(), &leaf_a, MemberStatus::Active, 1),
            entry(&key_b.public_key_der(), &leaf_b, MemberStatus::Active, 1),
        ],
        issued_at_epoch_secs: at.as_secs(),
    };
    let shared = Arc::new(RwLock::new(snapshot.clone()));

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

    // Commit a revocation of B and publish it to A's live authorizer.
    let revoked = AuthorizationSnapshot {
        log_id: 2,
        entries: vec![
            entry(&key_a.public_key_der(), &leaf_a, MemberStatus::Active, 1),
            entry(&key_b.public_key_der(), &leaf_b, MemberStatus::Revoked, 2),
        ],
        ..snapshot
    };
    let closed = publish_snapshot(&a, &authorizer_a, revoked);
    assert_eq!(closed, 1, "the revoked member must be counted once");

    // The live connection must now be closed by the endpoint.
    let result = tokio::time::timeout(Duration::from_secs(30), async {
        match dialed.open_bi().await {
            Ok((_send, mut recv)) => recv.read_to_end(0).await.is_err(),
            Err(_) => true,
        }
    })
    .await?;
    assert!(result, "a revoked member's connection must be closed");

    // And a new handshake is refused.
    let dial_addr = a.local_addr()?;
    let dial_id = a.local_peer_id();
    assert!(PeerConnection::open(&b, dial_addr, dial_id).await.is_err());

    drop(accepted);
    Ok(())
}
