//! Quorum boundaries for 3-of-5 terminal approval, exercised with
//! synthesized WebAuthn assertions (ES256 over the real signing input, signed
//! by software P-256 keys standing in for authenticators).

use qorynth_approval::{ApprovalError, ApprovalPolicy, DeviceRegistry, Enrollment, UsedNonces};
use qorynth_proto::{
    approval::{
        ApprovalCert, ApprovalChallenge, ApprovalOperation, ApprovalTier, AuthenticatorFlags,
        DeviceId, RecoveryApproval, RecoveryKeySet, RecoverySignature, WebauthnAssertion,
        base64url_encode,
    },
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

struct TestCredential {
    key: EcdsaKeyPair,
    credential_id: Vec<u8>,
    spki_der: Vec<u8>,
}

impl TestCredential {
    fn generate(tag: u8) -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let spki_der = spki_of(key.public_key().as_ref());
        Self {
            key,
            credential_id: vec![tag; 16],
            spki_der,
        }
    }

    fn assertion(
        &self,
        challenge_hash: &[u8; 32],
        origin: &str,
        flags: u8,
        sign_count: u32,
    ) -> WebauthnAssertion {
        let client_data_json = format!(
            r#"{{"type":"webauthn.get","challenge":"{}","origin":"{origin}"}}"#,
            base64url_encode(challenge_hash),
        )
        .into_bytes();
        let mut authenticator_data = Sha256::digest(RP_ID.as_bytes()).to_vec();
        authenticator_data.push(flags);
        authenticator_data.extend_from_slice(&sign_count.to_be_bytes());
        let mut signing_input = authenticator_data.clone();
        signing_input.extend_from_slice(&Sha256::digest(&client_data_json));
        let signature = self
            .key
            .sign(&SystemRandom::new(), &signing_input)
            .unwrap()
            .as_ref()
            .to_vec();
        WebauthnAssertion {
            credential_id: self.credential_id.clone(),
            authenticator_data,
            client_data_json,
            signature,
        }
    }
}

fn policy() -> ApprovalPolicy {
    ApprovalPolicy {
        cluster: ClusterId::new("test-cluster").unwrap(),
        rp_id: RP_ID.to_owned(),
        allowed_origins: vec![ORIGIN.to_owned()],
        allowed_aaguids: vec![AAGUID],
    }
}

fn enroll(registry: &mut DeviceRegistry, cred: &TestCredential, label: &str) -> DeviceId {
    registry
        .enroll(
            Enrollment {
                credential_id: cred.credential_id.clone(),
                spki_der: cred.spki_der.clone(),
                aaguid: AAGUID,
                backup_eligible: false,
                owner_label: label.to_owned(),
            },
            1_000,
        )
        .unwrap()
}

fn challenge(operation: ApprovalOperation, version: u64, nonce: u8) -> ApprovalChallenge {
    ApprovalChallenge {
        cluster: ClusterId::new("test-cluster").unwrap(),
        operation,
        parameters: Vec::new(),
        target_ids: Vec::new(),
        device_set_version: version,
        raft_index: Some(10),
        nonce: [nonce; 32],
        not_after_epoch_secs: 2_000,
    }
}

fn cert_for(
    creds: &[&TestCredential],
    challenge: &ApprovalChallenge,
    sign_count: u32,
) -> ApprovalCert {
    let hash = challenge.challenge_hash();
    ApprovalCert {
        challenge: challenge.clone(),
        assertions: creds
            .iter()
            .map(|cred| {
                cred.assertion(
                    &hash,
                    ORIGIN,
                    AuthenticatorFlags::UP | AuthenticatorFlags::UV,
                    sign_count,
                )
            })
            .collect(),
    }
}

#[test]
fn enrollment_rejects_syncable_unlisted_and_duplicate_credentials() -> TestResult {
    let mut registry = DeviceRegistry::new(policy());
    let cred = TestCredential::generate(1);

    let mut syncable = Enrollment {
        credential_id: cred.credential_id.clone(),
        spki_der: cred.spki_der.clone(),
        aaguid: AAGUID,
        backup_eligible: true,
        owner_label: "alice".to_owned(),
    };
    assert_eq!(
        registry.enroll(syncable.clone(), 1_000).unwrap_err(),
        ApprovalError::SyncableCredential
    );

    syncable.backup_eligible = false;
    syncable.aaguid = [0x77; 16];
    assert_eq!(
        registry.enroll(syncable, 1_000).unwrap_err(),
        ApprovalError::UnknownAuthenticator
    );

    let id = enroll(&mut registry, &cred, "alice");
    assert_eq!(registry.set().version, 1);
    assert_eq!(
        registry
            .enroll(
                Enrollment {
                    credential_id: cred.credential_id.clone(),
                    spki_der: cred.spki_der.clone(),
                    aaguid: AAGUID,
                    backup_eligible: false,
                    owner_label: "alice-again".to_owned(),
                },
                1_000,
            )
            .unwrap_err(),
        ApprovalError::DuplicateCredential
    );
    assert!(registry.suspend(&id)?);
    assert_eq!(registry.set().version, 2);
    assert!(!registry.suspend(&id)?);
    assert_eq!(registry.set().version, 2);
    assert!(registry.unsuspend(&id)?);
    assert_eq!(registry.set().version, 3);
    assert_eq!(
        registry
            .suspend(&DeviceId::from_bytes([9; 32]))
            .unwrap_err(),
        ApprovalError::UnknownDevice
    );
    Ok(())
}

#[test]
fn activate_needs_three_distinct_votes() -> TestResult {
    let mut registry = DeviceRegistry::new(policy());
    let creds: Vec<TestCredential> = (1..=5).map(TestCredential::generate).collect();
    for (i, cred) in creds.iter().enumerate() {
        enroll(&mut registry, cred, &format!("owner-{i}"));
    }
    let version = registry.set().version;
    let operation = ApprovalOperation::ActivateCluster { epoch: 1 };

    let mut nonces = UsedNonces::default();
    let short = cert_for(
        &[&creds[0], &creds[1]],
        &challenge(operation.clone(), version, 1),
        1,
    );
    assert_eq!(
        registry
            .evaluate(&short, ApprovalTier::Activate, &mut nonces, 1_500)
            .unwrap_err(),
        ApprovalError::QuorumNotReached { have: 2, need: 3 }
    );

    let full = cert_for(
        &[&creds[0], &creds[1], &creds[2]],
        &challenge(operation.clone(), version, 2),
        2,
    );
    let evaluation = registry.evaluate(&full, ApprovalTier::Activate, &mut nonces, 1_500)?;
    assert_eq!(evaluation.votes.len(), 3);
    assert_eq!(nonces.len(), 1);

    // The same certificate cannot be applied twice.
    assert_eq!(
        registry
            .evaluate(&full, ApprovalTier::Activate, &mut nonces, 1_500)
            .unwrap_err(),
        ApprovalError::NonceReuse
    );
    Ok(())
}

#[test]
fn duplicate_and_suspended_votes_do_not_count() -> TestResult {
    let mut registry = DeviceRegistry::new(policy());
    let creds: Vec<TestCredential> = (11..=13).map(TestCredential::generate).collect();
    for (i, cred) in creds.iter().enumerate() {
        enroll(&mut registry, cred, &format!("owner-{i}"));
    }
    let version = registry.set().version;

    // One device voting twice is still one vote: enough for Lock, not Activate.
    let operation = ApprovalOperation::LockCluster;
    let double = cert_for(
        &[&creds[0], &creds[0]],
        &challenge(operation.clone(), version, 3),
        1,
    );
    let mut nonces = UsedNonces::default();
    let evaluation = registry.evaluate(&double, ApprovalTier::Lock, &mut nonces, 1_500)?;
    assert_eq!(evaluation.votes.len(), 1);

    let operation = ApprovalOperation::ActivateCluster { epoch: 1 };
    let triple_with_dup = cert_for(
        &[&creds[0], &creds[0], &creds[1]],
        &challenge(operation.clone(), version, 4),
        2,
    );
    assert_eq!(
        registry
            .evaluate(&triple_with_dup, ApprovalTier::Activate, &mut nonces, 1_500)
            .unwrap_err(),
        ApprovalError::QuorumNotReached { have: 2, need: 3 }
    );

    // Suspending a voter rejects the whole certificate fail-closed.
    let suspended_id = DeviceId::from_spki(&creds[2].spki_der);
    registry.suspend(&suspended_id)?;
    let version = registry.set().version;
    let with_suspended = cert_for(
        &[&creds[0], &creds[1], &creds[2]],
        &challenge(operation.clone(), version, 5),
        3,
    );
    assert_eq!(
        registry
            .evaluate(&with_suspended, ApprovalTier::Activate, &mut nonces, 1_500)
            .unwrap_err(),
        ApprovalError::SuspendedDevice
    );
    Ok(())
}

#[test]
fn stale_expired_and_mismatched_challenges_are_rejected() -> TestResult {
    let mut registry = DeviceRegistry::new(policy());
    let creds: Vec<TestCredential> = (21..=23).map(TestCredential::generate).collect();
    for (i, cred) in creds.iter().enumerate() {
        enroll(&mut registry, cred, &format!("owner-{i}"));
    }
    let version = registry.set().version;
    let operation = ApprovalOperation::ActivateCluster { epoch: 1 };
    let mut nonces = UsedNonces::default();

    let stale = cert_for(
        &[&creds[0], &creds[1], &creds[2]],
        &challenge(operation.clone(), version + 1, 6),
        1,
    );
    assert_eq!(
        registry
            .evaluate(&stale, ApprovalTier::Activate, &mut nonces, 1_500)
            .unwrap_err(),
        ApprovalError::StaleDeviceSet
    );

    let mut expired_challenge = challenge(operation.clone(), version, 7);
    expired_challenge.not_after_epoch_secs = 1_400;
    let expired = cert_for(&[&creds[0], &creds[1], &creds[2]], &expired_challenge, 1);
    assert_eq!(
        registry
            .evaluate(&expired, ApprovalTier::Activate, &mut nonces, 1_500)
            .unwrap_err(),
        ApprovalError::Expired
    );

    let mut foreign = challenge(operation.clone(), version, 8);
    foreign.cluster = ClusterId::new("other-cluster").unwrap();
    let foreign_cert = cert_for(&[&creds[0], &creds[1], &creds[2]], &foreign, 1);
    assert_eq!(
        registry
            .evaluate(&foreign_cert, ApprovalTier::Activate, &mut nonces, 1_500)
            .unwrap_err(),
        ApprovalError::WrongCluster
    );

    let wrong_tier = cert_for(
        &[&creds[0], &creds[1]],
        &challenge(ApprovalOperation::Suspend { target: [1; 32] }, version, 9),
        1,
    );
    assert_eq!(
        registry
            .evaluate(&wrong_tier, ApprovalTier::Activate, &mut nonces, 1_500)
            .unwrap_err(),
        ApprovalError::TierMismatch(ApprovalTier::Isolate)
    );
    Ok(())
}

#[test]
fn assertion_binding_checks_reject_forgeries() -> TestResult {
    let mut registry = DeviceRegistry::new(policy());
    let cred = TestCredential::generate(31);
    enroll(&mut registry, &cred, "alice");
    let version = registry.set().version;
    let base = challenge(ApprovalOperation::LockCluster, version, 10);
    let hash = base.challenge_hash();
    let mut nonces = UsedNonces::default();
    let uv = AuthenticatorFlags::UP | AuthenticatorFlags::UV;

    // Wrong origin.
    let mut evil_origin = base.clone();
    evil_origin.nonce = [11; 32];
    let evil_hash = evil_origin.challenge_hash();
    let evil = ApprovalCert {
        challenge: evil_origin,
        assertions: vec![cred.assertion(&evil_hash, "https://evil.example", uv, 1)],
    };
    assert_eq!(
        registry
            .evaluate(&evil, ApprovalTier::Lock, &mut nonces, 1_500)
            .unwrap_err(),
        ApprovalError::BadOrigin
    );

    // Missing User Verification.
    let mut no_uv = base.clone();
    no_uv.nonce = [12; 32];
    let no_uv_hash = no_uv.challenge_hash();
    let no_uv_cert = ApprovalCert {
        challenge: no_uv,
        assertions: vec![cred.assertion(&no_uv_hash, ORIGIN, AuthenticatorFlags::UP, 1)],
    };
    assert_eq!(
        registry
            .evaluate(&no_uv_cert, ApprovalTier::Lock, &mut nonces, 1_500)
            .unwrap_err(),
        ApprovalError::MissingUserVerification
    );

    // Syncable credential voting (BE set at assertion time).
    let mut be = base.clone();
    be.nonce = [13; 32];
    let be_hash = be.challenge_hash();
    let be_cert = ApprovalCert {
        challenge: be,
        assertions: vec![cred.assertion(&be_hash, ORIGIN, uv | AuthenticatorFlags::BE, 1)],
    };
    assert_eq!(
        registry
            .evaluate(&be_cert, ApprovalTier::Lock, &mut nonces, 1_500)
            .unwrap_err(),
        ApprovalError::SyncableCredential
    );

    // Assertion bound to a different challenge.
    let mut swapped = base.clone();
    swapped.nonce = [14; 32];
    let swapped_cert = ApprovalCert {
        challenge: swapped,
        assertions: vec![cred.assertion(&hash, ORIGIN, uv, 1)],
    };
    assert_eq!(
        registry
            .evaluate(&swapped_cert, ApprovalTier::Lock, &mut nonces, 1_500)
            .unwrap_err(),
        ApprovalError::ChallengeMismatch
    );

    // Tampered signature.
    let mut tampered = base.clone();
    tampered.nonce = [15; 32];
    let tampered_hash = tampered.challenge_hash();
    let mut assertion = cred.assertion(&tampered_hash, ORIGIN, uv, 1);
    let last = assertion.signature.len() - 1;
    assertion.signature[last] ^= 0x01;
    let tampered_cert = ApprovalCert {
        challenge: tampered,
        assertions: vec![assertion],
    };
    assert_eq!(
        registry
            .evaluate(&tampered_cert, ApprovalTier::Lock, &mut nonces, 1_500)
            .unwrap_err(),
        ApprovalError::BadSignature
    );

    // Counter regression after a good vote.
    let mut first = base.clone();
    first.nonce = [16; 32];
    let first_cert = cert_for(&[&cred], &first, 7);
    registry.evaluate(&first_cert, ApprovalTier::Lock, &mut nonces, 1_500)?;
    let mut replay_counter = base.clone();
    replay_counter.nonce = [17; 32];
    let replay_cert = cert_for(&[&cred], &replay_counter, 3);
    assert_eq!(
        registry
            .evaluate(&replay_cert, ApprovalTier::Lock, &mut nonces, 1_500)
            .unwrap_err(),
        ApprovalError::CounterRegression
    );
    Ok(())
}

#[test]
fn trust_change_needs_four_votes_or_recovery_keys() -> TestResult {
    let mut registry = DeviceRegistry::new(policy());
    let creds: Vec<TestCredential> = (41..=45).map(TestCredential::generate).collect();
    for (i, cred) in creds.iter().enumerate() {
        enroll(&mut registry, cred, &format!("owner-{i}"));
    }
    let version = registry.set().version;
    let operation = ApprovalOperation::UpdateDeviceSet {
        version: version + 1,
    };
    let mut nonces = UsedNonces::default();

    let three = cert_for(
        &[&creds[0], &creds[1], &creds[2]],
        &challenge(operation.clone(), version, 20),
        1,
    );
    assert_eq!(
        registry
            .evaluate(&three, ApprovalTier::TrustChange, &mut nonces, 1_500)
            .unwrap_err(),
        ApprovalError::QuorumNotReached { have: 3, need: 4 }
    );

    let four = cert_for(
        &[&creds[0], &creds[1], &creds[2], &creds[3]],
        &challenge(operation.clone(), version, 21),
        2,
    );
    let evaluation = registry.evaluate(&four, ApprovalTier::TrustChange, &mut nonces, 1_500)?;
    assert_eq!(evaluation.votes.len(), 4);

    // Recovery keys: 2 of 3 offline signatures over the same challenge.
    let rng = SystemRandom::new();
    let recovery_keys: Vec<EcdsaKeyPair> = (0..3)
        .map(|_| {
            let pkcs8 =
                EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap()
        })
        .collect();
    let keyset = RecoveryKeySet {
        spki_ders: [
            spki_of(recovery_keys[0].public_key().as_ref()),
            spki_of(recovery_keys[1].public_key().as_ref()),
            spki_of(recovery_keys[2].public_key().as_ref()),
        ],
    };
    let sign_recovery = |challenge: &ApprovalChallenge, index: u8| {
        recovery_keys[usize::from(index)]
            .sign(&rng, &challenge.challenge_hash())
            .unwrap()
            .as_ref()
            .to_vec()
    };
    let recovery_challenge = challenge(operation.clone(), version, 22);
    let one_sig = RecoveryApproval {
        challenge: recovery_challenge.clone(),
        signatures: vec![RecoverySignature {
            key_index: 0,
            signature: sign_recovery(&recovery_challenge, 0),
        }],
    };
    assert_eq!(
        registry
            .evaluate_recovery(&one_sig, &keyset, &mut nonces, 1_500)
            .unwrap_err(),
        ApprovalError::QuorumNotReached { have: 1, need: 2 }
    );

    let mut two_sig_challenge = challenge(operation.clone(), version, 23);
    two_sig_challenge.nonce = [23; 32];
    let two_sig = RecoveryApproval {
        challenge: two_sig_challenge.clone(),
        signatures: vec![
            RecoverySignature {
                key_index: 0,
                signature: sign_recovery(&two_sig_challenge, 0),
            },
            RecoverySignature {
                key_index: 2,
                signature: sign_recovery(&two_sig_challenge, 2),
            },
        ],
    };
    let evaluation = registry.evaluate_recovery(&two_sig, &keyset, &mut nonces, 1_500)?;
    assert_eq!(evaluation.tier, ApprovalTier::TrustChange);

    // Same key twice still counts once; unknown index fails closed.
    let mut dup_challenge = challenge(operation, version, 24);
    dup_challenge.nonce = [24; 32];
    let dup = RecoveryApproval {
        challenge: dup_challenge.clone(),
        signatures: vec![
            RecoverySignature {
                key_index: 1,
                signature: sign_recovery(&dup_challenge, 1),
            },
            RecoverySignature {
                key_index: 1,
                signature: sign_recovery(&dup_challenge, 1),
            },
        ],
    };
    assert_eq!(
        registry
            .evaluate_recovery(&dup, &keyset, &mut nonces, 1_500)
            .unwrap_err(),
        ApprovalError::QuorumNotReached { have: 1, need: 2 }
    );
    let unknown = RecoveryApproval {
        challenge: dup_challenge,
        signatures: vec![RecoverySignature {
            key_index: 7,
            signature: vec![0; 70],
        }],
    };
    assert_eq!(
        registry
            .evaluate_recovery(&unknown, &keyset, &mut nonces, 1_500)
            .unwrap_err(),
        ApprovalError::UnknownRecoveryKey
    );
    Ok(())
}

#[test]
fn used_nonces_prune_and_round_trip() -> TestResult {
    let mut nonces = UsedNonces::default();
    nonces.check_and_insert([1; 32], 2_000, 1_500)?;
    nonces.check_and_insert([2; 32], 1_600, 1_500)?;
    assert_eq!(nonces.len(), 2);
    nonces.prune(1_700);
    assert_eq!(nonces.len(), 1);
    assert_eq!(
        nonces.check_and_insert([1; 32], 2_100, 1_800).unwrap_err(),
        ApprovalError::NonceReuse
    );
    // Persistence-ready: the snapshot must survive a postcard round-trip.
    let bytes = postcard::to_allocvec(&nonces).unwrap();
    assert_eq!(postcard::from_bytes::<UsedNonces>(&bytes).unwrap(), nonces);
    Ok(())
}
