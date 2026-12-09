//! `packed` self-attestation verification, exercised with a synthesized
//! ceremony: a software P-256 key, a self-signed credential certificate,
//! and a hand-encoded attestation object.

use qorynth_approval::{
    ApprovalPolicy, AttestationError, DeviceRegistry, Enrollment, verify_packed_self_attestation,
};
use qorynth_proto::auth::ClusterId;
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};
use ring::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _},
};
use sha2::{Digest, Sha256};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

const RP_ID: &str = "approve.example";
const AAGUID: [u8; 16] = *b"test-auth-000001";

fn credential() -> (EcdsaKeyPair, Vec<u8>) {
    let rcgen_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("key");
    let rng = SystemRandom::new();
    let key = EcdsaKeyPair::from_pkcs8(
        &ECDSA_P256_SHA256_ASN1_SIGNING,
        &rcgen_key.serialize_der(),
        &rng,
    )
    .expect("ring key");
    let params = CertificateParams::new(vec!["attest".to_owned()]).expect("params");
    let cert = params.self_signed(&rcgen_key).expect("self-signed");
    (key, cert.der().to_vec())
}

fn cose_key(point: &[u8]) -> Vec<u8> {
    // {-1: 1, -2: x, -3: y, 1: 2, 3: -7} as definite CBOR.
    let (x, y) = point[1..].split_at(32);
    let mut out = vec![0xa5];
    out.extend(cbor_int(-1));
    out.extend(cbor_int(1));
    out.extend(cbor_int(-2));
    out.extend(cbor_bytes(x));
    out.extend(cbor_int(-3));
    out.extend(cbor_bytes(y));
    out.extend(cbor_int(1));
    out.extend(cbor_int(2));
    out.extend(cbor_int(3));
    out.extend(cbor_int(-7));
    out
}

fn cbor_int(n: i64) -> Vec<u8> {
    if n >= 0 {
        cbor_head(0, n as u64)
    } else {
        cbor_head(1, (-1 - n) as u64)
    }
}

fn cbor_head(major: u8, n: u64) -> Vec<u8> {
    let mut out = Vec::new();
    if n < 24 {
        out.push(major << 5 | n as u8);
    } else if n < 256 {
        out.push(major << 5 | 24);
        out.push(n as u8);
    } else if n < 65536 {
        out.push(major << 5 | 25);
        out.extend_from_slice(&(n as u16).to_be_bytes());
    } else {
        out.push(major << 5 | 26);
        out.extend_from_slice(&(n as u32).to_be_bytes());
    }
    out
}

fn cbor_bytes(data: &[u8]) -> Vec<u8> {
    let mut out = cbor_head(2, data.len() as u64);
    out.extend_from_slice(data);
    out
}

fn cbor_text(text: &str) -> Vec<u8> {
    let mut out = cbor_head(3, text.len() as u64);
    out.extend_from_slice(text.as_bytes());
    out
}

fn attestation_object(
    key: &EcdsaKeyPair,
    cert_der: &[u8],
    client_data_hash: &[u8; 32],
    credential_id: &[u8],
    flags: u8,
    sign_count: u32,
) -> Vec<u8> {
    let mut auth_data = Sha256::digest(RP_ID.as_bytes()).to_vec();
    auth_data.push(flags | 0x40);
    auth_data.extend_from_slice(&sign_count.to_be_bytes());
    auth_data.extend_from_slice(&AAGUID);
    auth_data.extend_from_slice(&(credential_id.len() as u16).to_be_bytes());
    auth_data.extend_from_slice(credential_id);
    auth_data.extend_from_slice(&cose_key(key.public_key().as_ref()));

    let mut signing_input = auth_data.clone();
    signing_input.extend_from_slice(client_data_hash);
    let sig = key
        .sign(&SystemRandom::new(), &signing_input)
        .expect("sign")
        .as_ref()
        .to_vec();

    // {"fmt": "packed", "authData": .., "attStmt": {"alg": -7, "sig": .., "x5c": [cert]}}.
    let mut stmt = vec![0xa3];
    stmt.extend(cbor_text("alg"));
    stmt.extend(cbor_int(-7));
    stmt.extend(cbor_text("sig"));
    stmt.extend(cbor_bytes(&sig));
    stmt.extend(cbor_text("x5c"));
    stmt.push(0x81);
    stmt.extend(cbor_bytes(cert_der));

    let mut object = vec![0xa3];
    object.extend(cbor_text("fmt"));
    object.extend(cbor_text("packed"));
    object.extend(cbor_text("authData"));
    object.extend(cbor_bytes(&auth_data));
    object.extend(cbor_text("attStmt"));
    object.extend(stmt);
    object
}

fn policy() -> ApprovalPolicy {
    ApprovalPolicy {
        cluster: ClusterId::new("test-cluster").unwrap(),
        rp_id: RP_ID.to_owned(),
        allowed_origins: vec!["https://approve.example".to_owned()],
        allowed_aaguids: vec![AAGUID],
    }
}

#[test]
fn packed_self_attestation_enrolls() -> TestResult {
    let (key, cert_der) = credential();
    let credential_id = b"credential-1".to_vec();
    let client_data_hash = Sha256::digest(b"enrollment ceremony");
    let hash: [u8; 32] = client_data_hash.into();
    let object = attestation_object(&key, &cert_der, &hash, &credential_id, 0x01, 9);

    let attested = verify_packed_self_attestation(&object, &hash)?;
    assert_eq!(attested.aaguid, AAGUID);
    assert_eq!(attested.credential_id, credential_id);
    assert!(!attested.backup_eligible);

    let mut registry = DeviceRegistry::new(policy());
    let id = registry.enroll(
        Enrollment {
            credential_id: attested.credential_id,
            spki_der: attested.spki_der,
            aaguid: attested.aaguid,
            backup_eligible: attested.backup_eligible,
            owner_label: "alice".to_owned(),
        },
        1_000,
    )?;
    assert_eq!(registry.set().find_by_id(&id).unwrap().owner_label, "alice");
    Ok(())
}

#[test]
fn attestation_forgeries_are_rejected() -> TestResult {
    let (key, cert_der) = credential();
    let credential_id = b"credential-2".to_vec();
    let hash: [u8; 32] = Sha256::digest(b"enrollment ceremony").into();
    let good = attestation_object(&key, &cert_der, &hash, &credential_id, 0x01, 9);

    // Wrong format label ("none__" keeps the 6-byte text length valid).
    let mut other_fmt = good.clone();
    let packed_at = other_fmt
        .windows(b"packed".len())
        .position(|w| w == b"packed")
        .expect("fmt value");
    other_fmt[packed_at..packed_at + 6].copy_from_slice(b"none__");
    assert_eq!(
        verify_packed_self_attestation(&other_fmt, &hash),
        Err(AttestationError::UnsupportedFormat)
    );

    // Truncated object.
    assert_eq!(
        verify_packed_self_attestation(&good[..good.len() / 2], &hash),
        Err(AttestationError::CborTruncated)
    );

    // Signature over a different ceremony.
    let other_hash: [u8; 32] = Sha256::digest(b"something else").into();
    assert_eq!(
        verify_packed_self_attestation(&good, &other_hash),
        Err(AttestationError::BadSignature)
    );

    // A certificate that does not carry the credential key: flip one byte
    // inside the embedded point so the framing stays valid.
    let point: Vec<u8> = key.public_key().as_ref().to_vec();
    let mut flipped = good.clone();
    let point_at = flipped
        .windows(point.len())
        .position(|w| w == point)
        .expect("point bytes");
    flipped[point_at + 10] ^= 0x01;
    assert_eq!(
        verify_packed_self_attestation(&flipped, &hash),
        Err(AttestationError::NotSelfAttested)
    );
    Ok(())
}
