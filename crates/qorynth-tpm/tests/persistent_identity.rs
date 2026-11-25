use std::io::ErrorKind;
use std::os::unix::fs::PermissionsExt;
use std::str::FromStr;
use std::sync::Barrier;
use std::thread;

use qorynth_proto::{
    Candidate, CandidateKind, CandidateScope, NodeId, PeerRecordBody, RecordSigner, Role,
    sign_record, verify_record,
};
use qorynth_tpm::{
    DEFAULT_PERSISTENT_HANDLE, IdentityError, IdentityMetadata, IdentityOptions, TpmIdentity,
};
use ring::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
use rustls::sign::SigningKey;
use rustls::{SignatureAlgorithm, SignatureScheme};
use tss_esapi::structures::{Auth, MaxBuffer};
use tss_esapi::tcti_ldr::TctiNameConf;

// A disposable TPM is required because provisioning occupies a persistent slot.
#[test]
#[ignore = "requires TCTI pointing to a disposable TPM 2.0 swtpm instance"]
fn persistent_identity_and_signing() {
    const HANDLE: u32 = DEFAULT_PERSISTENT_HANDLE + 1;
    let tcti = std::env::var("TCTI").expect("set TCTI for the disposable swtpm");
    let connect = || TctiNameConf::from_str(&tcti).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("identity");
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
    provisioned
        .prove_possession(b"initial provisioning")
        .unwrap()
        .verify(b"initial provisioning")
        .unwrap();
    let metadata = provisioned.metadata().clone();
    drop(provisioned);
    assert_eq!(metadata.handle, HANDLE);
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(IdentityMetadata::load(&path).unwrap(), metadata);
    let absent_tpm = format!("device:{}", directory.path().join("no-tpm").display());
    assert!(matches!(
        TpmIdentity::restore(
            TctiNameConf::from_str(&absent_tpm).unwrap(),
            &path,
            key_auth()
        ),
        Err(IdentityError::TpmUnavailable(_))
    ));

    let identity = TpmIdentity::restore(connect(), &path, key_auth()).unwrap();
    assert_eq!(identity.metadata(), &metadata);
    let reused = TpmIdentity::provision(connect(), &path, options()).unwrap();
    assert_eq!(reused.metadata(), &metadata);
    drop(reused);

    let unclaimed = directory.path().join("unclaimed");
    assert!(matches!(
        TpmIdentity::provision(connect(), &unclaimed, options()),
        Err(IdentityError::HandleOccupied(HANDLE))
    ));
    assert!(!unclaimed.exists());

    let tampered_path = directory.path().join("tampered");
    let mut tampered = metadata.clone();
    tampered.spki_der[90] ^= 1;
    tampered.save(&tampered_path).unwrap();
    assert!(matches!(
        TpmIdentity::restore(connect(), &tampered_path, key_auth()),
        Err(IdentityError::IdentityMismatch)
    ));
    assert!(matches!(
        TpmIdentity::provision(connect(), &tampered_path, options()),
        Err(IdentityError::IdentityMismatch)
    ));
    assert!(matches!(
        tampered.save(&path),
        Err(IdentityError::MetadataIo(err)) if err.kind() == ErrorKind::AlreadyExists
    ));

    tampered = metadata.clone();
    tampered.tpm_name[2] ^= 1;
    assert!(matches!(
        TpmIdentity::open(connect(), tampered, key_auth()),
        Err(IdentityError::IdentityMismatch)
    ));

    let missing_path = directory.path().join("missing-handle");
    let mut missing = metadata.clone();
    missing.handle = HANDLE + 1;
    missing.save(&missing_path).unwrap();
    assert!(matches!(
        TpmIdentity::provision(connect(), &missing_path, IdentityOptions { handle: missing.handle, ..options() }),
        Err(IdentityError::HandleMissing(handle)) if handle == missing.handle
    ));

    let tls_key: &dyn SigningKey = &identity;
    assert_eq!(tls_key.algorithm(), SignatureAlgorithm::ECDSA);
    assert_eq!(tls_key.public_key().unwrap().as_ref(), metadata.spki_der);
    assert!(tls_key.choose_scheme(&[SignatureScheme::ED25519]).is_none());
    let signer = tls_key
        .choose_scheme(&[
            SignatureScheme::ED25519,
            SignatureScheme::ECDSA_NISTP256_SHA256,
        ])
        .unwrap();
    assert_eq!(signer.scheme(), SignatureScheme::ECDSA_NISTP256_SHA256);
    let verifier = UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &metadata.spki_der[26..]);

    // TLS 1.3 CertificateVerify, also used by QUIC, with a SHA-384 transcript.
    let tls_message = [
        [0x20; 64].as_slice(),
        b"TLS 1.3, server CertificateVerify\0",
        &[0x12; 48],
    ]
    .concat();
    assert_eq!(tls_message.len(), 146);
    for _ in 0..100 {
        verifier
            .verify(&tls_message, &signer.sign(&tls_message).unwrap())
            .unwrap();
    }

    let barrier = Barrier::new(8);
    thread::scope(|scope| {
        for index in 0..8 {
            let identity = identity.clone();
            let barrier = &barrier;
            let verifier = &verifier;
            scope.spawn(move || {
                let message = [index; 8192];
                barrier.wait();
                let signature = RecordSigner::sign(&identity, &message).unwrap();
                verifier.verify(&message, &signature).unwrap();
            });
        }
    });

    let node_id = NodeId::from_spki(identity.spki_der());
    let candidate = Candidate {
        kind: CandidateKind::Host,
        scope: CandidateScope::LinkLocal,
        addr: "[fe80::1%2]:4000".parse().unwrap(),
        priority: 300,
        observed_by: Some(node_id),
    };
    let body = PeerRecordBody {
        node_id,
        role: Role::Node,
        seq: 1,
        candidates: vec![candidate; 128],
        ttl_secs: 60,
        tombstone: false,
    };
    let record = sign_record(&body, &identity).unwrap();
    assert!(record.body.len() > MaxBuffer::MAX_SIZE);
    assert_eq!(verify_record(&record).unwrap(), body);

    let proof = identity.prove_possession(b"enrollment challenge").unwrap();
    assert_eq!(proof.spki_der, metadata.spki_der);
    proof.verify(b"enrollment challenge").unwrap();
    assert!(matches!(
        proof.verify(b"other challenge"),
        Err(IdentityError::InvalidSignature)
    ));
}
