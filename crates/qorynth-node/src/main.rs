//! Resident Qorynth cluster node.
//!
//! `qorynth-node run` starts the data plane (`qorynth-p2p/1`), the Raft plane
//! (`qorynth-raft/1`), and the file-driven membership tasks. Operator intent arrives
//! through the cluster package and peer files; see `docs/cluster-operations.md`.

use std::{
    net::SocketAddr,
    path::PathBuf,
    process::ExitCode,
    sync::{Arc, RwLock},
    time::Duration,
};

use clap::{Parser, Subcommand};
use qorynth_consensus::{MembershipNode, RedbStore};
use qorynth_node::{
    AuthenticatedConnection, PeerEndpoint, PeerId, TransportError, authorizer::SnapshotAuthorizer,
    cluster::ClusterFile, membership::AuthorizationSync, package_sync::PackageSync,
};
use qorynth_proto::{NodeId, auth::AuthorizationSnapshot};
use qorynth_transport::Alpn;
use qorynth_transport::PeerEndpointConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

#[derive(Parser)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run a resident cluster node until Ctrl-C.
    Run {
        /// Verified cluster package file (genesis and snapshot signatures required).
        #[arg(long)]
        cluster_file: PathBuf,
        /// Node leaf certificate (DER or PEM).
        #[arg(long)]
        leaf: PathBuf,
        /// Node PKCS#8 private key (DER or PEM).
        #[arg(long)]
        key: PathBuf,
        /// Address for the data plane (`qorynth-p2p/1`).
        #[arg(long)]
        data_addr: SocketAddr,
        /// Address for the Raft plane (`qorynth-raft/1`).
        #[arg(long)]
        raft_addr: SocketAddr,
        /// Redb database file for the Raft log and state machine.
        #[arg(long)]
        db: PathBuf,
        /// `hex-node-id=addr` lines with every known consensus address.
        #[arg(long)]
        peer_file: PathBuf,
        /// How often to rescan the package and peer files, in seconds.
        #[arg(long, default_value = "5")]
        package_poll_secs: u64,
        /// Timeout for promoting one learner to voter, in seconds.
        #[arg(long, default_value = "30")]
        promote_timeout_secs: u64,
        /// QUIC handshake timeout, in seconds.
        #[arg(long, default_value = "10")]
        handshake_timeout_secs: u64,
        /// Initialize a new single-node cluster instead of joining one.
        #[arg(long, default_value = "false")]
        bootstrap: bool,
    },
}

#[tokio::main(flavor = "multi_thread")]
async fn main() -> ExitCode {
    match run(Cli::parse().command).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn run(command: Command) -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter("qorynth_node=info,qorynth_consensus=info,qorynth_transport=warn")
        .with_writer(std::io::stderr)
        .init();
    let Command::Run {
        cluster_file,
        leaf,
        key,
        data_addr,
        raft_addr,
        db,
        peer_file,
        package_poll_secs,
        promote_timeout_secs,
        handshake_timeout_secs,
        bootstrap,
    } = command;

    let leaf_der: CertificateDer<'static> = read_der_or_pem(&leaf, "CERTIFICATE")?.into();
    let key_der = read_der_or_pem(&key, "PRIVATE KEY")?;
    let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der));
    let id =
        NodeId::from_certificate(&leaf_der).map_err(|error| format!("invalid leaf: {error}"))?;

    let cluster = ClusterFile::load_verified(&cluster_file)?;
    let snapshot = Arc::new(RwLock::new(cluster.package().snapshot.clone()));
    let authorizer = |snapshot: Arc<RwLock<AuthorizationSnapshot>>| {
        Arc::new(SnapshotAuthorizer::new(
            CertificateDer::from(cluster.package().root_der.clone()),
            cluster
                .intermediate(qorynth_proto::auth::CertRole::Node)
                .expect("node intermediate in a verified package"),
            snapshot,
        ))
    };
    let data_authorizer = authorizer(snapshot.clone());
    let raft_authorizer = authorizer(Arc::new(RwLock::new(cluster.package().snapshot.clone())));

    let timeout = Duration::from_secs(handshake_timeout_secs.max(1));
    let data_config = endpoint_config(
        &cluster,
        &leaf_der,
        &private_key,
        timeout,
        Alpn::P2p,
        data_authorizer.clone(),
    )?;
    let raft_config = endpoint_config(
        &cluster,
        &leaf_der,
        &private_key,
        timeout,
        Alpn::Raft,
        raft_authorizer.clone(),
    )?;
    let data_endpoint = PeerEndpoint::bind(data_addr, data_config)?;
    let raft_endpoint = PeerEndpoint::bind(raft_addr, raft_config)?;
    let data_addr = data_endpoint.local_addr()?;
    let raft_addr = raft_endpoint.local_addr()?;

    let peers = qorynth_node::package_sync::load_peer_file(&peer_file)
        .map_err(|error| format!("cannot read peer file {}: {error}", peer_file.display()))?;
    let store = RedbStore::open(&db, cluster.package().snapshot.clone())?;
    let node = Arc::new(MembershipNode::start_quic(id, store, &raft_endpoint, peers).await?);

    let _auth_sync = AuthorizationSync::spawn(node.clone(), data_endpoint.clone(), data_authorizer);
    let package_sync = Arc::new(PackageSync::new(
        node.clone(),
        raft_authorizer,
        &cluster_file,
        &peer_file,
        Duration::from_secs(promote_timeout_secs.max(1)),
    ));
    // Apply the on-disk intent once before serving so a restarted leader does not wait
    // a whole polling interval to resume promotions.
    match package_sync.sync_once().await {
        Ok(report) => {
            if !report.promoted.is_empty()
                || !report.revoked.is_empty()
                || !report.removed.is_empty()
            {
                println!("initial package sync applied: {report:?}");
            }
        }
        Err(error) => eprintln!("warning: initial package sync failed: {error}"),
    }
    let _package_handle = package_sync.spawn(Duration::from_secs(package_poll_secs.max(1)));

    if bootstrap {
        node.initialize_single()
            .await
            .map_err(|error| format!("cannot bootstrap cluster: {error}"))?;
        println!("bootstrapped single-node cluster as {id}");
    }

    // Drain data-plane handshakes: accepting drives the server's authentication
    // confirmation, and held connections stay open until revoked or closed.
    let serve_endpoint = data_endpoint.clone();
    tokio::spawn(async move {
        let mut held: std::collections::HashMap<PeerId, AuthenticatedConnection> =
            std::collections::HashMap::new();
        loop {
            match serve_endpoint.accept().await {
                Ok(connection) => {
                    println!("peer connected: {}", connection.peer_id());
                    held.insert(connection.peer_id(), connection);
                }
                Err(TransportError::EndpointClosed) => break,
                Err(error) => eprintln!("warning: incoming data connection failed: {error}"),
            }
        }
    });

    println!("ready node={id} data={data_addr} raft={raft_addr}");

    tokio::signal::ctrl_c().await?;
    node.shutdown().await;
    println!("shutdown node={id}");
    Ok(())
}

fn endpoint_config(
    cluster: &ClusterFile,
    leaf: &CertificateDer<'static>,
    private_key: &PrivateKeyDer<'static>,
    timeout: Duration,
    alpn: Alpn,
    authorizer: Arc<SnapshotAuthorizer>,
) -> Result<PeerEndpointConfig> {
    Ok(cluster.endpoint_config_with(
        leaf.clone(),
        private_key.clone_key(),
        timeout,
        alpn,
        authorizer,
    )?)
}

fn read_der_or_pem(path: &PathBuf, tag: &str) -> Result<Vec<u8>> {
    let bytes =
        std::fs::read(path).map_err(|error| format!("reading {}: {error}", path.display()))?;
    if bytes.first() == Some(&0x30) {
        return Ok(bytes);
    }
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| format!("invalid {tag} encoding in {}", path.display()))?;
    let begin = format!("-----BEGIN {tag}-----");
    let end = format!("-----END {tag}-----");
    let (block, _) = text
        .trim()
        .strip_prefix(&begin)
        .and_then(|rest| rest.split_once(&end))
        .ok_or_else(|| format!("expected {tag} in {}", path.display()))?;
    let block = format!("{begin}{block}{end}");
    pem::parse(&block)
        .map(|object| object.into_contents())
        .map_err(|_| format!("invalid {tag} in {}", path.display()).into())
}
