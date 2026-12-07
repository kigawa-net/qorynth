//! A TPM-backed key provisioned on swtpm can be issued a node leaf certificate and
//! admitted to the authorization snapshot.
//!
//! This exercises the TPM -> PKI -> auth contract: the leaf is issued for the TPM's SPKI,
//! the chain verifies against the pinned CAs, and the resulting fingerprint/NodeId entry
//! round-trips through [`AuthorizationSnapshot`].

use std::{
    io::ErrorKind,
    str::FromStr,
    time::{SystemTime, UNIX_EPOCH},
};

use qorynth_pki::{
    CaProfile, LeafProfile, LeafSubject, LeafValidity, RootCa, inspect_certificate,
    verify_leaf_chain,
};
use qorynth_proto::{
    NodeId,
    auth::{
        AuthorizationEntry, AuthorizationSnapshot, CertFingerprint, CertRole, ClusterId,
        MemberStatus, parse_san_uri,
    },
};
use qorynth_tpm::{IdentityError, IdentityOptions, TpmIdentity};
use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256};
use rustls::pki_types::UnixTime;
use tss_esapi::{structures::Auth, tcti_ldr::TctiNameConf};

fn now() -> UnixTime {
    UnixTime::since_unix_epoch(SystemTime::now().duration_since(UNIX_EPOCH).expect("clock"))
}

// A disposable TPM is required because provisioning occupies a persistent slot.
#[test]
#[ignore = "requires TCTI pointing to a disposable TPM 2.0 swtpm instance"]
fn tpm_key_is_issued_a_leaf_and_joins_the_snapshot() {
    const HANDLE: u32 = qorynth_tpm::DEFAULT_PERSISTENT_HANDLE + 7;
    let tcti = std::env::var("TCTI").expect("set TCTI for the disposable swtpm");
    let connect = || TctiNameConf::from_str(&tcti).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("node-identity");
    let key_auth = || Auth::try_from(b"p2-swtpm-test-only".as_slice()).unwrap();
    let options = || IdentityOptions {
        handle: HANDLE,
        key_auth: key_auth(),
        ..IdentityOptions::default()
    };

    assert!(matches!(
        TpmIdentity::restore(connect(), &path, key_auth()),
        Err(IdentityError::MetadataIo(err)) if err.kind() == ErrorKind::NotFound
    ));
    let provisioned = TpmIdentity::provision(connect(), &path, options()).unwrap();
    let spki = provisioned.spki_der().to_vec();
    provisioned
        .prove_possession(b"tpm node admission")
        .unwrap()
        .verify(b"tpm node admission")
        .unwrap();

    // The operator issues a leaf for the TPM's SPKI after checking the proof of possession.
    let at = now();
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let root = RootCa::new_self_signed(CaProfile::root("TPM E2E root"), ca_key, at).unwrap();
    let intermediate = root
        .issue_intermediate(
            CaProfile::intermediate("TPM E2E node CA", CertRole::Node),
            KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap(),
            at,
        )
        .unwrap();
    let cluster = ClusterId::new("tpm-e2e").unwrap();
    let profile = LeafProfile::new(CertRole::Node, cluster.clone(), LeafValidity::Tpm);
    let leaf = intermediate
        .issue_leaf(LeafSubject::Spki(&spki), &profile, at)
        .unwrap();

    let node_id = NodeId::from_spki(&spki);
    let verified = verify_leaf_chain(
        &leaf,
        &[intermediate.certificate_der().clone()],
        &root.certificate_der().clone(),
        &intermediate.certificate_der().clone(),
        Some((node_id, CertRole::Node, cluster.clone())),
        at,
    )
    .unwrap();
    assert_eq!(verified.node_id, node_id);

    // The admission entry recorded in the cluster package authorizes this exact leaf.
    let info = inspect_certificate(&leaf).unwrap();
    let (san_node, san_role, _) = parse_san_uri(info.san_uris.first().expect("leaf SAN")).unwrap();
    assert_eq!((san_node, san_role), (node_id, CertRole::Node));
    let entry = AuthorizationEntry {
        node_id,
        role: CertRole::Node,
        status: MemberStatus::Active,
        fingerprint: CertFingerprint::from_der(&leaf),
        not_after_epoch_secs: info.not_after_epoch_secs,
        added_at: at.as_secs(),
        log_id: 1,
    };
    let snapshot = AuthorizationSnapshot {
        cluster,
        log_id: 1,
        entries: vec![entry.clone()],
        issued_at_epoch_secs: at.as_secs(),
    };
    assert_eq!(snapshot.get(&node_id), Some(&entry));
    assert_eq!(
        snapshot.by_fingerprint(&CertFingerprint::from_der(&leaf)),
        Some(&entry)
    );
}
