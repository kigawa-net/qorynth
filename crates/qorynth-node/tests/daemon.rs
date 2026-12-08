//! A two-process cluster: the founder bootstraps, the candidate joins through files.
//!
//! Both daemons share one package file and one peer file. Approving the candidate means
//! rewriting the package (as `member approve` would); the founder's [`PackageSync`] then
//! promotes the candidate and commits its entry, and the data plane starts accepting it.

use std::{
    io::{BufRead, BufReader},
    net::SocketAddr,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::mpsc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use qorynth_pki::{CaProfile, LeafProfile, LeafSubject, LeafValidity, RootCa};
use qorynth_proto::{
    NodeId,
    auth::{
        AuthorizationEntry, AuthorizationSnapshot, CertFingerprint, CertRole, ClusterId,
        ClusterPackage, IntermediateRef, MemberStatus,
    },
};
use qorynth_transport::{PeerEndpoint, PeerEndpointConfig};
use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, UnixTime};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn now() -> UnixTime {
    UnixTime::since_unix_epoch(SystemTime::now().duration_since(UNIX_EPOCH).expect("clock"))
}

fn write_file(path: &Path, bytes: &[u8]) -> TestResult {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, bytes)?;
    Ok(())
}

struct NodeMaterial {
    id: NodeId,
    leaf: CertificateDer<'static>,
    key_der: Vec<u8>,
}

fn mint_leaf(
    intermediate: &qorynth_pki::IntermediateCa,
    cluster: &ClusterId,
    key: &KeyPair,
) -> TestResult<(NodeId, CertificateDer<'static>)> {
    let profile = LeafProfile::new(CertRole::Node, cluster.clone(), LeafValidity::Software);
    let leaf =
        intermediate.issue_leaf(LeafSubject::Spki(&key.public_key_der()), &profile, now())?;
    Ok((NodeId::from_spki(&key.public_key_der()), leaf))
}

fn signed_package(
    cluster: &ClusterId,
    root_der: &[u8],
    intermediate_der: &[u8],
    snapshot: AuthorizationSnapshot,
    root_signer: &qorynth_proto::RingSigner,
) -> TestResult<ClusterPackage> {
    let mut package = ClusterPackage::new(
        cluster.clone(),
        root_der.to_vec(),
        vec![IntermediateRef {
            role: CertRole::Node,
            der: intermediate_der.to_vec(),
        }],
        snapshot,
    )?;
    package.sign_genesis(root_signer)?;
    package.sign_snapshot(root_signer)?;
    Ok(package)
}

fn entry(node: &NodeMaterial, log_id: u64) -> AuthorizationEntry {
    AuthorizationEntry {
        node_id: node.id,
        role: CertRole::Node,
        status: MemberStatus::Active,
        fingerprint: CertFingerprint::from_der(&node.leaf),
        not_after_epoch_secs: u64::MAX,
        added_at: 0,
        log_id,
    }
}

fn daemon_bin() -> PathBuf {
    // Integration tests cannot rely on CARGO_BIN_EXE_<name> when cargo only builds the
    // requested test target, so locate the binary next to the test executable.
    let mut path = std::env::current_exe().expect("test executable path");
    path.pop();
    if path.file_name().is_some_and(|name| name == "deps") {
        path.pop();
    }
    path.join("qorynth-node")
}

/// Kills the child on drop so a failing assertion cannot leak a daemon that would
/// steal the next run's ports or raft messages.
struct ChildGuard(Option<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            child.kill().ok();
            let _ = child.wait();
        }
    }
}

/// Allocate a free loopback port. Closed immediately, so reuse is racy by design but
/// keeps parallel runs from sharing hardcoded ports.
fn free_port() -> TestResult<u16> {
    Ok(std::net::UdpSocket::bind("127.0.0.1:0")?
        .local_addr()?
        .port())
}

fn spawn_daemon(dir: &Path, extra: &[String]) -> TestResult<(ChildGuard, mpsc::Receiver<String>)> {
    let bin = daemon_bin();
    let mut child = Command::new(bin)
        .current_dir(dir)
        .arg("run")
        .args(extra)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let (tx, rx) = mpsc::channel();
    if let Some(stdout) = child.stdout.take() {
        let tx = tx.clone();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                let _ = tx.send(line);
            }
        });
    }
    if let Some(stderr) = child.stderr.take() {
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                let _ = tx.send(line);
            }
        });
    }
    Ok((ChildGuard(Some(child)), rx))
}

fn drain_available(rx: &mpsc::Receiver<String>, what: &str) {
    let mut count = 0;
    while let Ok(line) = rx.try_recv() {
        count += 1;
        eprintln!("[{what}] {line}");
    }
    eprintln!("[{what}] drained {count} lines");
}

fn wait_ready(rx: &mpsc::Receiver<String>, what: &str) -> TestResult {
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(line) if line.contains("ready") => return Ok(()),
            Ok(_) => continue,
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err(format!("daemon {what} exited before becoming ready").into());
            }
        }
    }
    Err(format!("daemon {what} did not become ready").into())
}

async fn wait_data_plane(
    root_der: &[u8],
    intermediate_der: &[u8],
    client: &NodeMaterial,
    peer: &NodeMaterial,
    addr: SocketAddr,
) -> TestResult {
    let config = PeerEndpointConfig::new(
        CertificateDer::from(root_der.to_vec()),
        vec![
            client.leaf.clone(),
            CertificateDer::from(intermediate_der.to_vec()),
        ],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(client.key_der.clone())),
        vec![peer.id],
        Duration::from_secs(10),
    )?;
    let endpoint = PeerEndpoint::bind("127.0.0.1:0".parse()?, config)?;
    let deadline = Instant::now() + Duration::from_secs(90);
    let mut last = String::from("no attempt");
    while Instant::now() < deadline {
        match tokio::time::timeout(
            Duration::from_secs(10),
            qorynth_node::PeerConnection::open(&endpoint, addr, peer.id),
        )
        .await
        {
            Ok(Ok(connection)) => {
                drop(connection);
                return Ok(());
            }
            Ok(Err(error)) => last = error.to_string(),
            Err(_) => last = String::from("dial timed out"),
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    Err(format!(
        "data plane {addr} never accepted {peer}: {last}",
        peer = peer.id
    )
    .into())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_daemons_form_a_cluster_through_files() -> TestResult {
    let dir = tempfile::tempdir()?;

    let root_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let root_pkcs8 = root_key.serialize_der();
    let root = RootCa::new_self_signed(CaProfile::root("daemon-test root"), root_key, now())?;
    let root_signer = qorynth_proto::RingSigner::from_pkcs8(&root_pkcs8)?;
    let intermediate = root.issue_intermediate(
        CaProfile::intermediate("daemon-test node CA", CertRole::Node),
        KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?,
        now(),
    )?;
    let cluster = ClusterId::new("daemon-test")?;
    let root_der = root.certificate_der().to_vec();
    let intermediate_der = intermediate.certificate_der().to_vec();

    let mut nodes = Vec::new();
    for _ in 0..2 {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let key_der = key.serialize_der();
        let (id, leaf) = mint_leaf(&intermediate, &cluster, &key)?;
        nodes.push(NodeMaterial { id, leaf, key_der });
    }

    let data1: SocketAddr = format!("127.0.0.1:{}", free_port()?).parse()?;
    let raft1: SocketAddr = format!("127.0.0.1:{}", free_port()?).parse()?;
    let data2: SocketAddr = format!("127.0.0.1:{}", free_port()?).parse()?;
    let raft2: SocketAddr = format!("127.0.0.1:{}", free_port()?).parse()?;

    let package_path = dir.path().join("cluster.pkg");
    let peer_path = dir.path().join("peers");
    let snapshot = AuthorizationSnapshot {
        cluster: cluster.clone(),
        log_id: 0,
        entries: vec![entry(&nodes[0], 0)],
        issued_at_epoch_secs: 0,
    };
    write_file(
        &package_path,
        &signed_package(
            &cluster,
            &root_der,
            &intermediate_der,
            snapshot,
            &root_signer,
        )?
        .encode()?,
    )?;
    // Both consensus addresses are known up front; the daemons share this file.
    write_file(
        &peer_path,
        format!("{}={raft1}\n{}={raft2}\n", nodes[0].id, nodes[1].id).as_bytes(),
    )?;

    for (index, node) in nodes.iter().enumerate() {
        write_file(
            &dir.path().join(format!("node{index}-leaf.der")),
            node.leaf.as_ref(),
        )?;
        write_file(
            &dir.path().join(format!("node{index}-key.der")),
            &node.key_der,
        )?;
    }

    let args = |index: usize, data: SocketAddr, raft: SocketAddr, db: &str| -> Vec<String> {
        [
            "--cluster-file",
            &package_path.display().to_string(),
            "--leaf",
            &dir.path()
                .join(format!("node{index}-leaf.der"))
                .display()
                .to_string(),
            "--key",
            &dir.path()
                .join(format!("node{index}-key.der"))
                .display()
                .to_string(),
            "--data-addr",
            &data.to_string(),
            "--raft-addr",
            &raft.to_string(),
            "--db",
            &dir.path().join(db).display().to_string(),
            "--peer-file",
            &peer_path.display().to_string(),
            "--package-poll-secs",
            "1",
        ]
        .iter()
        .map(ToString::to_string)
        .collect()
    };

    let mut founder_args = args(0, data1, raft1, "node0.redb");
    founder_args.push("--bootstrap".to_owned());
    let (child1, rx1) = spawn_daemon(dir.path(), &founder_args)?;
    wait_ready(&rx1, "founder")?;

    let candidate_args = args(1, data2, raft2, "node1.redb");
    let (child2, rx2) = spawn_daemon(dir.path(), &candidate_args)?;
    wait_ready(&rx2, "candidate")?;

    // Approve the candidate, exactly as `member approve` would write it.
    let snapshot = AuthorizationSnapshot {
        cluster: cluster.clone(),
        log_id: 1,
        entries: vec![entry(&nodes[0], 0), entry(&nodes[1], 1)],
        issued_at_epoch_secs: 0,
    };
    write_file(
        &package_path,
        &signed_package(
            &cluster,
            &root_der,
            &intermediate_der,
            snapshot,
            &root_signer,
        )?
        .encode()?,
    )?;

    // Sanity: the founder's own data plane answers (same client construction).
    eprintln!("sanity dial: test client -> founder");
    wait_data_plane(&root_der, &intermediate_der, &nodes[0], &nodes[0], data1).await?;
    eprintln!("sanity dial ok");

    // The founder promotes the candidate and replicates its entry; the data plane opens up.
    // First try the reverse direction: if the candidate can dial the founder, the
    // candidate's endpoint stack is fine and only inbound handshakes are affected.
    match wait_data_plane(&root_der, &intermediate_der, &nodes[1], &nodes[0], data1).await {
        Ok(()) => eprintln!("reverse dial candidate->founder ok"),
        Err(error) => eprintln!("reverse dial candidate->founder failed: {error}"),
    }
    let dial = wait_data_plane(&root_der, &intermediate_der, &nodes[0], &nodes[1], data2).await;
    drain_available(&rx1, "founder");
    drain_available(&rx2, "candidate");
    dial?;

    drop(child1);
    drop(child2);
    Ok(())
}
