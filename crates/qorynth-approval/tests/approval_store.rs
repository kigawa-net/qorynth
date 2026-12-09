//! Approval state survives restarts: the device set, the used nonces, and
//! every accepted certificate live in one redb file.

use qorynth_approval::{ApprovalPolicy, ApprovalStore, DeviceRegistry, Enrollment, UsedNonces};
use qorynth_proto::{
    approval::{ApprovalCert, ApprovalChallenge, ApprovalOperation, DeviceId},
    auth::ClusterId,
};
use ring::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _},
};
use sha2::{Digest, Sha256};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

const RP_ID: &str = "approve.example";
const ORIGIN: &str = "https://approve.example";
const AAGUID: [u8; 16] = *b"test-auth-000001";

fn spki_of(public_point: &[u8]) -> Vec<u8> {
    const PREFIX: &[u8] = &[
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ];
    [PREFIX, public_point].concat()
}

fn policy() -> ApprovalPolicy {
    ApprovalPolicy {
        cluster: ClusterId::new("test-cluster").unwrap(),
        rp_id: RP_ID.to_owned(),
        allowed_origins: vec![ORIGIN.to_owned()],
        allowed_aaguids: vec![AAGUID],
    }
}

fn enroll_three(registry: &mut DeviceRegistry) -> Vec<DeviceId> {
    let rng = SystemRandom::new();
    (0..3)
        .map(|tag| {
            let pkcs8 =
                EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
            let key =
                EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
                    .unwrap();
            registry
                .enroll(
                    Enrollment {
                        credential_id: vec![tag; 16],
                        spki_der: spki_of(key.public_key().as_ref()),
                        aaguid: AAGUID,
                        backup_eligible: false,
                        owner_label: format!("owner-{tag}"),
                    },
                    1_000,
                )
                .unwrap()
        })
        .collect()
}

fn cert(nonce: u8) -> ApprovalCert {
    ApprovalCert {
        challenge: ApprovalChallenge {
            cluster: ClusterId::new("test-cluster").unwrap(),
            operation: ApprovalOperation::LockCluster,
            parameters: Vec::new(),
            target_ids: Vec::new(),
            device_set_version: 3,
            raft_index: None,
            nonce: [nonce; 32],
            not_after_epoch_secs: 2_000,
        },
        assertions: Vec::new(),
    }
}

#[test]
fn empty_store_loads_nothing() -> TestResult {
    let dir = tempfile::tempdir()?;
    let store = ApprovalStore::open(dir.path().join("approval.redb"))?;
    assert_eq!(store.device_set()?, None);
    assert!(store.nonces()?.is_empty());
    assert!(store.cert_keys()?.is_empty());
    assert_eq!(store.get_cert(&[7; 32])?, None);
    Ok(())
}

#[test]
fn state_and_certs_survive_reopen() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("approval.redb");

    let mut registry = DeviceRegistry::new(policy());
    let ids = enroll_three(&mut registry);
    let mut nonces = UsedNonces::default();
    nonces.check_and_insert([1; 32], 2_000, 1_500)?;
    let first = cert(9);
    let second = cert(10);

    {
        let store = ApprovalStore::open(&path)?;
        store.save_state(registry.set(), &nonces)?;
        let first_key = store.record_cert(&first)?;
        let second_key = store.record_cert(&second)?;
        assert_ne!(first_key, second_key);
        assert_eq!(store.get_cert(&first_key)?.as_ref(), Some(&first));
        assert_eq!(store.cert_keys()?.len(), 2);
    }

    // Reopen the same file: everything comes back.
    {
        let store = ApprovalStore::open(&path)?;
        let set = store.device_set()?.expect("device set persists");
        assert_eq!(set.version, 3);
        assert_eq!(set.devices.len(), 3);
        assert!(set.devices.iter().all(|device| !device.suspended));
        assert_eq!(
            set.devices
                .iter()
                .map(|device| device.device_id)
                .collect::<Vec<_>>(),
            ids
        );
        let nonces = store.nonces()?;
        assert_eq!(nonces.len(), 1);
        assert!(nonces.contains(&[1; 32]));
        let keys = store.cert_keys()?;
        assert_eq!(keys.len(), 2);
        let mut certs = keys
            .iter()
            .map(|key| store.get_cert(key).unwrap().unwrap())
            .collect::<Vec<_>>();
        certs.sort_by_key(|cert| cert.challenge.nonce);
        assert_eq!(certs, vec![first, second]);
    }
    Ok(())
}

#[test]
fn suspended_state_is_what_restarts_see() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("approval.redb");

    let mut registry = DeviceRegistry::new(policy());
    let ids = enroll_three(&mut registry);
    registry.suspend(&ids[0])?;
    let nonces = UsedNonces::default();
    ApprovalStore::open(&path)?.save_state(registry.set(), &nonces)?;

    // A restart must observe the suspension: a vote from the suspended
    // device would be rejected against the reloaded set.
    let reloaded = ApprovalStore::open(&path)?.device_set()?.expect("set");
    assert_eq!(reloaded.version, 4);
    let suspended = reloaded
        .find_by_id(&ids[0])
        .expect("suspended device persists");
    assert!(suspended.suspended);
    assert_eq!(Sha256::digest(b"pin").len(), 32);
    Ok(())
}
