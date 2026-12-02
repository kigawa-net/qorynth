use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Command, Output},
};

use qorynth_proto::NodeId;
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};

fn run(args: &[&str], cwd: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_qorynth"))
        .current_dir(cwd)
        .arg("ca")
        .args(args)
        .output()
        .unwrap()
}

fn success(args: &[&str], cwd: &Path) -> String {
    let output = run(args, cwd);
    assert!(
        output.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());
    String::from_utf8(output.stdout).unwrap()
}

fn permissions(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o7777
}

#[test]
fn ca_workflow_supports_pem_der_and_secures_private_files() {
    let tmp = tempfile::tempdir().unwrap();
    let cwd = tmp.path();
    assert!(success(&["init", "--out-dir", "root", "--format", "pem"], cwd).is_empty());
    assert!(
        success(
            &[
                "intermediate",
                "create",
                "--root-dir",
                "root",
                "--role",
                "node",
                "--out-dir",
                "node-ca",
            ],
            cwd
        )
        .is_empty()
    );
    for dir in ["root", "node-ca"] {
        assert_eq!(permissions(&cwd.join(dir)), 0o700);
        assert_eq!(permissions(&cwd.join(dir).join("key.pem")), 0o600);
    }
    assert_eq!(permissions(&cwd.join("node-ca/key.der")), 0o600);

    // Refusing to overwrite a CA preserves its key and certificate.
    let original_cert = fs::read(cwd.join("root/cert.pem")).unwrap();
    let duplicate = run(&["init", "--out-dir", "root"], cwd);
    assert!(!duplicate.status.success());
    assert!(duplicate.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&duplicate.stderr).contains("-----BEGIN"));
    assert_eq!(fs::read(cwd.join("root/cert.pem")).unwrap(), original_cert);

    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    fs::write(cwd.join("node-spki.der"), key.public_key_der()).unwrap();
    assert!(
        success(
            &[
                "issue",
                "--intermediate-dir",
                "node-ca",
                "--role",
                "node",
                "--cluster",
                "test-cluster",
                "--spki",
                "node-spki.der",
                "--out-dir",
                "leaf",
                "--format",
                "der",
            ],
            cwd
        )
        .is_empty()
    );
    assert!(!cwd.join("leaf/key.der").exists());
    let node_id = NodeId::from_spki(&key.public_key_der());
    let info = success(&["inspect", "leaf/cert.der"], cwd);
    assert!(info.contains(&format!("qorynth://test-cluster/node/{node_id}")));
    assert!(info.contains("CA: false"));
    let verified = success(
        &[
            "verify",
            "--chain",
            "leaf/cert.der",
            "node-ca/cert.der",
            "--root",
            "root/cert.pem",
            "--pinned-intermediate",
            "node-ca/cert.pem",
            "--node-id",
            &node_id.to_string(),
            "--role",
            "node",
            "--cluster",
            "test-cluster",
        ],
        cwd,
    );
    assert!(verified.contains(&format!("Verified test-cluster node {node_id}")));

    let csr = CertificateParams::new(vec!["ignored.example".to_owned()])
        .unwrap()
        .serialize_request(&key)
        .unwrap();
    fs::write(cwd.join("node.csr"), csr.pem().unwrap()).unwrap();
    assert!(
        success(
            &[
                "issue",
                "--intermediate-dir",
                "node-ca",
                "--role",
                "node",
                "--cluster",
                "test-cluster",
                "--csr",
                "node.csr",
                "--out-dir",
                "renewed",
                "--format",
                "pem",
                "--tpm",
            ],
            cwd
        )
        .is_empty()
    );
    let pem_leaf = fs::read_to_string(cwd.join("renewed/cert.pem")).unwrap();
    let pem_intermediate = fs::read_to_string(cwd.join("node-ca/cert.pem")).unwrap();
    fs::write(
        cwd.join("chain.pem"),
        format!("{pem_leaf}{pem_intermediate}"),
    )
    .unwrap();
    assert!(success(&["inspect", "renewed/cert.pem"], cwd).contains(&node_id.to_string()));
    assert!(
        success(
            &[
                "verify",
                "--chain",
                "chain.pem",
                "--root",
                "root/cert.pem",
                "--pinned-intermediate",
                "node-ca/cert.der",
            ],
            cwd
        )
        .contains(&node_id.to_string())
    );
    let denied = run(
        &[
            "verify",
            "--chain",
            "chain.pem",
            "--root",
            "root/cert.pem",
            "--pinned-intermediate",
            "root/cert.pem",
        ],
        cwd,
    );
    assert!(!denied.status.success());
    assert!(denied.stdout.is_empty());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("pinned intermediate"));
}
