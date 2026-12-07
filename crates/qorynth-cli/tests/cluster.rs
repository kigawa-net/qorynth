use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256};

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

fn write_spki(path: &Path) -> KeyPair {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("key");
    fs::write(path, key.public_key_der()).expect("spki");
    key
}

#[test]
fn cluster_package_tracks_members_and_revocations() {
    let tmp = tempfile::tempdir().expect("tmp");
    let cwd = tmp.path();

    success(&["ca", "init", "--out-dir", "root"], cwd);
    success(
        &[
            "ca",
            "intermediate",
            "create",
            "--root-dir",
            "root",
            "--role",
            "node",
            "--out-dir",
            "node-ca",
        ],
        cwd,
    );
    write_spki(&cwd.join("member.spki"));
    success(
        &[
            "ca",
            "issue",
            "--intermediate-dir",
            "node-ca",
            "--role",
            "node",
            "--cluster",
            "demo-cluster",
            "--spki",
            "member.spki",
            "--out-dir",
            "member-leaf",
        ],
        cwd,
    );
    success(
        &[
            "cluster",
            "init",
            "--cluster",
            "demo-cluster",
            "--root-dir",
            "root",
            "--intermediate",
            "node=node-ca",
            "--out",
            "cluster.pkg",
        ],
        cwd,
    );

    let list = success(&["member", "list", "--package", "cluster.pkg"], cwd);
    assert!(list.is_empty(), "new package has no members: {list}");

    let added = success(
        &[
            "member",
            "add",
            "--package",
            "cluster.pkg",
            "--leaf",
            "member-leaf/cert.pem",
        ],
        cwd,
    );
    assert!(added.contains("active log_id=1"), "{added}");
    let node_id = added.split_whitespace().next().expect("node id").to_owned();

    let list = success(&["member", "list", "--package", "cluster.pkg"], cwd);
    assert!(list.contains(&node_id) && list.contains("active"), "{list}");

    let revoked = success(
        &[
            "member",
            "revoke",
            "--package",
            "cluster.pkg",
            "--node-id",
            &node_id,
        ],
        cwd,
    );
    assert!(revoked.contains("revoked 1 entries"), "{revoked}");

    let list = success(&["member", "list", "--package", "cluster.pkg"], cwd);
    assert!(list.contains("revoked"), "{list}");

    let inspect = success(&["cluster", "inspect", "--package", "cluster.pkg"], cwd);
    assert!(inspect.contains("cluster: demo-cluster"), "{inspect}");
    assert!(inspect.contains("members: 1"), "{inspect}");
    assert!(inspect.contains("genesis: valid"), "{inspect}");
}
