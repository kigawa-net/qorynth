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
            "--root-dir",
            "root",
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
            "--root-dir",
            "root",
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

#[test]
fn join_request_approve_flow_admits_a_candidate() {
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

    // The candidate generates a key and signs a join request.
    let requested = success(
        &[
            "member",
            "request",
            "--cluster",
            "demo-cluster",
            "--role",
            "node",
            "--key-out",
            "candidate.key",
            "--out",
            "candidate.joinreq",
        ],
        cwd,
    );
    let node_id = requested
        .split_whitespace()
        .next()
        .expect("node id")
        .to_owned();

    // Reusing the existing key produces the same node ID.
    let reused = success(
        &[
            "member",
            "request",
            "--cluster",
            "demo-cluster",
            "--role",
            "node",
            "--key",
            "candidate.key",
            "--out",
            "candidate2.joinreq",
        ],
        cwd,
    );
    assert!(reused.starts_with(&node_id), "{reused}");

    // The operator verifies the request, issues the leaf, and admits the member.
    let approved = success(
        &[
            "member",
            "approve",
            "--package",
            "cluster.pkg",
            "--request",
            "candidate.joinreq",
            "--intermediate-dir",
            "node-ca",
            "--root-dir",
            "root",
            "--out",
            "candidate-leaf.pem",
        ],
        cwd,
    );
    assert!(approved.starts_with(&node_id), "{approved}");
    assert!(approved.contains("active log_id=1"), "{approved}");

    let list = success(&["member", "list", "--package", "cluster.pkg"], cwd);
    assert!(list.contains(&node_id) && list.contains("active"), "{list}");

    // A request for another cluster is refused.
    success(
        &[
            "member",
            "request",
            "--cluster",
            "other-cluster",
            "--role",
            "node",
            "--key-out",
            "other.key",
            "--out",
            "other.joinreq",
        ],
        cwd,
    );
    let output = run(
        &[
            "member",
            "approve",
            "--package",
            "cluster.pkg",
            "--request",
            "other.joinreq",
            "--intermediate-dir",
            "node-ca",
            "--root-dir",
            "root",
            "--out",
            "other-leaf.pem",
        ],
        cwd,
    );
    assert!(!output.status.success(), "wrong-cluster request must fail");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("demo-cluster"), "{stderr}");

    // A tampered request is refused.
    fs::write(cwd.join("candidate.joinreq"), b"tampered").expect("tamper");
    let output = run(
        &[
            "member",
            "approve",
            "--package",
            "cluster.pkg",
            "--request",
            "candidate.joinreq",
            "--intermediate-dir",
            "node-ca",
            "--root-dir",
            "root",
            "--out",
            "tampered-leaf.pem",
        ],
        cwd,
    );
    assert!(!output.status.success(), "tampered request must fail");
}

#[test]
fn mutations_require_a_signed_genesis() {
    use qorynth_proto::auth::ClusterPackage;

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

    // Strip the genesis signature from a copy of the package.
    let bytes = fs::read(cwd.join("cluster.pkg")).expect("read package");
    let mut package = ClusterPackage::decode(&bytes).expect("decode package");
    package.genesis = None;
    fs::write(cwd.join("unsigned.pkg"), package.encode().expect("encode")).expect("write");

    // Read-only commands still work, but every mutation is refused.
    let list = success(&["member", "list", "--package", "unsigned.pkg"], cwd);
    assert!(list.is_empty(), "unsigned package starts empty: {list}");

    for args in [
        vec![
            "member",
            "add",
            "--package",
            "unsigned.pkg",
            "--root-dir",
            "root",
            "--leaf",
            "member-leaf/cert.pem",
        ],
        vec![
            "member",
            "revoke",
            "--package",
            "unsigned.pkg",
            "--root-dir",
            "root",
            "--node-id",
            &"00".repeat(32),
        ],
    ] {
        let output = run(&args, cwd);
        assert!(
            !output.status.success(),
            "{args:?} must fail without genesis"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("genesis"), "{args:?}: {stderr}");
    }

    // The signed original still accepts the mutation.
    let added = success(
        &[
            "member",
            "add",
            "--package",
            "cluster.pkg",
            "--root-dir",
            "root",
            "--leaf",
            "member-leaf/cert.pem",
        ],
        cwd,
    );
    assert!(added.contains("active log_id=1"), "{added}");

    // Editing the snapshot without re-signing is refused even with a valid genesis.
    let bytes = fs::read(cwd.join("cluster.pkg")).expect("read package");
    let mut edited = ClusterPackage::decode(&bytes).expect("decode package");
    edited.snapshot.issued_at_epoch_secs += 1;
    fs::write(cwd.join("edited.pkg"), edited.encode().expect("encode")).expect("write");
    let output = run(
        &[
            "member",
            "revoke",
            "--package",
            "edited.pkg",
            "--root-dir",
            "root",
            "--node-id",
            &"00".repeat(32),
        ],
        cwd,
    );
    assert!(!output.status.success(), "unsigned edit must fail");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("snapshot"), "{stderr}");
}

#[test]
fn cluster_bootstrap_registers_the_founder_in_one_step() {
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
    write_spki(&cwd.join("founder.spki"));

    let bootstrapped = success(
        &[
            "cluster",
            "bootstrap",
            "--cluster",
            "demo-cluster",
            "--root-dir",
            "root",
            "--intermediate",
            "node=node-ca",
            "--spki",
            "founder.spki",
            "--leaf-out",
            "founder-leaf.pem",
            "--out",
            "cluster.pkg",
        ],
        cwd,
    );
    assert!(bootstrapped.contains("active log_id=1"), "{bootstrapped}");
    let node_id = bootstrapped
        .split_whitespace()
        .next()
        .expect("node id")
        .to_owned();

    let list = success(&["member", "list", "--package", "cluster.pkg"], cwd);
    assert!(list.contains(&node_id) && list.contains("active"), "{list}");

    let inspect = success(&["cluster", "inspect", "--package", "cluster.pkg"], cwd);
    assert!(inspect.contains("genesis: valid"), "{inspect}");
    assert!(inspect.contains("members: 1"), "{inspect}");
}
