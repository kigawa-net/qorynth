//! Device-set file operations through the `qorynth device` commands.

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

use qorynth_proto::approval::{
    ApprovalCert, ApprovalChallenge, ApprovalOperation, WebauthnAssertion, base64url_encode,
};
use ring::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _},
};
use sha2::{Digest, Sha256};

const AAGUID_HEX: &str = "746573742d617574682d303030303031";

fn run(args: &[&str], cwd: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_qorynth"))
        .current_dir(cwd)
        .args(args)
        .output()
        .expect("run qorynth")
}

fn success(args: &[&str], cwd: &Path) -> String {
    let output = run(args, cwd);
    assert!(
        output.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("utf8")
}

fn failure(args: &[&str], cwd: &Path) -> String {
    let output = run(args, cwd);
    assert!(
        !output.status.success(),
        "{args:?} unexpectedly succeeded: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn write_spki(path: &Path) -> EcdsaKeyPair {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).expect("key");
    let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
        .expect("parse");
    const PREFIX: &[u8] = &[
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ];
    let mut spki = PREFIX.to_vec();
    spki.extend_from_slice(key.public_key().as_ref());
    fs::write(path, spki).expect("spki");
    key
}

fn enroll(cwd: &Path, name: &str, tag: u8, extra: &[&str]) -> (EcdsaKeyPair, String) {
    let spki_path = format!("{name}.spki");
    let key = write_spki(&cwd.join(&spki_path));
    let credential_id = format!("{:02x}", tag).repeat(16);
    let mut args = vec![
        "device",
        "enroll",
        "--file",
        "devices",
        "--credential-id",
        credential_id.as_str(),
        "--spki",
        spki_path.as_str(),
        "--aaguid",
        AAGUID_HEX,
        "--owner",
        name,
    ];
    args.extend_from_slice(extra);
    let out = success(&args, cwd);
    let id = out
        .trim()
        .strip_prefix("enrolled device: ")
        .expect("enrollment output")
        .to_owned();
    (key, id)
}

fn assertion(
    key: &EcdsaKeyPair,
    credential_id: &str,
    challenge_hash: &[u8; 32],
) -> WebauthnAssertion {
    let client_data_json = format!(
        r#"{{"type":"webauthn.get","challenge":"{}","origin":"https://approve.example"}}"#,
        base64url_encode(challenge_hash),
    )
    .into_bytes();
    let mut authenticator_data = Sha256::digest(b"approve.example").to_vec();
    authenticator_data.extend([0x04 | 0x01, 0, 0, 0, 1]);
    let mut signing_input = authenticator_data.clone();
    signing_input.extend_from_slice(&Sha256::digest(&client_data_json));
    let signature = key
        .sign(&SystemRandom::new(), &signing_input)
        .expect("sign")
        .as_ref()
        .to_vec();
    WebauthnAssertion {
        credential_id: hex_decode(credential_id),
        authenticator_data,
        client_data_json,
        signature,
    }
}

fn hex_decode(hex: &str) -> Vec<u8> {
    hex.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).expect("hex"), 16).expect("hex"))
        .collect()
}

fn write_cert(path: &Path, cert: &ApprovalCert) {
    fs::write(path, postcard::to_allocvec(cert).expect("encode")).expect("write cert");
}

#[test]
fn device_file_round_trip_with_suspension_and_verify() {
    let tmp = tempfile::tempdir().expect("tmp");
    let cwd = tmp.path();

    success(
        &[
            "device",
            "init",
            "--cluster",
            "ops-cluster",
            "--rp-id",
            "approve.example",
            "--origin",
            "https://approve.example",
            "--aaguid",
            AAGUID_HEX,
            "--out",
            "devices",
        ],
        cwd,
    );

    let (key_a, id_a) = enroll(cwd, "alice", 0xa1, &[]);
    let stdout = success(&["device", "list", "--file", "devices"], cwd);
    assert!(stdout.contains(&id_a), "{stdout}");
    assert!(stdout.contains("suspended=false"), "{stdout}");

    // Syncable credentials are refused fail-closed.
    let stderr = failure(
        &[
            "device",
            "enroll",
            "--file",
            "devices",
            "--credential-id",
            &"b2".repeat(16),
            "--spki",
            "alice.spki",
            "--aaguid",
            AAGUID_HEX,
            "--owner",
            "mallory",
            "--backup-eligible",
        ],
        cwd,
    );
    assert!(
        stderr.contains("Backup-eligible") || stderr.contains("backup"),
        "{stderr}"
    );

    success(
        &[
            "device",
            "suspend",
            "--file",
            "devices",
            "--device-id",
            &id_a,
        ],
        cwd,
    );
    let stdout = success(&["device", "list", "--file", "devices"], cwd);
    assert!(stdout.contains("suspended=true"), "{stdout}");
    // Attestation mode rejects garbage fail-closed.
    fs::write(cwd.join("bad.attobj"), b"not an attestation object").expect("attobj");
    let stderr = failure(
        &[
            "device",
            "enroll",
            "--file",
            "devices",
            "--attestation",
            "bad.attobj",
            "--client-data-hash",
            &"00".repeat(32),
            "--owner",
            "mallory",
        ],
        cwd,
    );
    assert!(stderr.contains("attestation rejected"), "{stderr}");
    success(
        &[
            "device",
            "unsuspend",
            "--file",
            "devices",
            "--device-id",
            &id_a,
        ],
        cwd,
    );

    // A Lock approval with one valid vote verifies. The set is at version 3
    // after enroll + suspend + unsuspend.
    let challenge = ApprovalChallenge {
        cluster: "ops-cluster".parse().expect("cluster"),
        operation: ApprovalOperation::LockCluster,
        parameters: Vec::new(),
        target_ids: Vec::new(),
        device_set_version: 3,
        raft_index: None,
        nonce: [0x11; 32],
        not_after_epoch_secs: u64::MAX / 2,
    };
    let hash = challenge.challenge_hash();
    let cert = ApprovalCert {
        challenge,
        assertions: vec![assertion(&key_a, &"a1".repeat(16), &hash)],
    };
    let cert_path: PathBuf = cwd.join("lock.cert");
    write_cert(&cert_path, &cert);
    let stdout = success(
        &[
            "device",
            "verify",
            "--file",
            "devices",
            "--cert",
            "lock.cert",
        ],
        cwd,
    );
    assert!(
        stdout.contains("quorum reached: lock with 1 vote(s)"),
        "{stdout}"
    );

    // Suspending the voter voids the same certificate (version moved on).
    success(
        &[
            "device",
            "suspend",
            "--file",
            "devices",
            "--device-id",
            &id_a,
        ],
        cwd,
    );
    let stderr = failure(
        &[
            "device",
            "verify",
            "--file",
            "devices",
            "--cert",
            "lock.cert",
        ],
        cwd,
    );
    assert!(stderr.contains("older device-set version"), "{stderr}");
}
