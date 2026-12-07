//! Three-node Raft cluster whose RPCs travel over QUIC (`qorynth-raft/1`).

use std::{net::SocketAddr, time::Duration};

use qorynth_consensus::{AuthRegistry, MembershipNode, MemoryStore};
use qorynth_proto::{
    NodeId,
    auth::{
        AuthorizationEntry, AuthorizationSnapshot, CertFingerprint, CertRole, ClusterId,
        MemberStatus,
    },
};
use qorynth_transport::{Alpn, CertificateAuthority, Identity, PeerEndpoint, PeerEndpointConfig};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn snapshot() -> AuthorizationSnapshot {
    AuthorizationSnapshot {
        cluster: ClusterId::new("quic-cluster").expect("cluster id"),
        log_id: 0,
        entries: Vec::new(),
        issued_at_epoch_secs: 0,
    }
}

fn member(byte: u8) -> AuthorizationEntry {
    AuthorizationEntry {
        node_id: NodeId::from_bytes([byte; 32]),
        role: CertRole::Node,
        status: MemberStatus::Active,
        fingerprint: CertFingerprint([byte; 32]),
        not_after_epoch_secs: u64::MAX,
        added_at: 0,
        log_id: 0,
    }
}

async fn wait_self_leader(node: &MembershipNode) -> TestResult {
    for _ in 0..600 {
        if node.current_leader() == Some(node.id()) {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    Err("node did not become leader".into())
}

async fn wait_any_leader(nodes: &[MembershipNode]) -> TestResult<NodeId> {
    for _ in 0..600 {
        if let Some(node) = nodes
            .iter()
            .find(|node| node.current_leader() == Some(node.id()))
        {
            return Ok(node.id());
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    Err("no leader was elected".into())
}

async fn add_learner(node: &MembershipNode, id: NodeId) -> TestResult {
    for _ in 0..400 {
        match node.add_learner(id).await {
            Ok(()) => return Ok(()),
            Err(error) if format!("{error:?}").contains("InProgress") => {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            Err(error) => return Err(format!("add learner failed: {error}").into()),
        }
    }
    Err("add learner did not finish".into())
}

async fn promote(node: &MembershipNode, voters: Vec<NodeId>) -> TestResult {
    for _ in 0..400 {
        match node.change_membership(voters.clone()).await {
            Ok(()) => return Ok(()),
            Err(error) if format!("{error:?}").contains("InProgress") => {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            Err(error) => return Err(format!("membership change failed: {error}").into()),
        }
    }
    Err("membership change did not finish".into())
}

async fn commit_add(nodes: &[MembershipNode], entry: AuthorizationEntry) -> TestResult<u64> {
    let mut last_error = String::from("no leader");
    for _ in 0..400 {
        if let Some(node) = nodes
            .iter()
            .find(|node| node.current_leader() == Some(node.id()))
        {
            match node.add_member(entry.clone()).await {
                Ok(response) => return Ok(response.log_id),
                Err(error) => last_error = error.to_string(),
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    Err(format!("membership write did not commit: {last_error}").into())
}

fn endpoint(
    ca: &CertificateAuthority,
    identity: &Identity,
    members: &[NodeId],
) -> TestResult<PeerEndpoint> {
    let config = PeerEndpointConfig::new(
        ca.certificate_der.clone(),
        vec![identity.certificate_der.clone()],
        identity.private_key.clone_key(),
        members.iter().copied(),
        Duration::from_secs(10),
    )?
    .with_alpns([Alpn::Raft])?;
    Ok(PeerEndpoint::bind("127.0.0.1:0".parse()?, config)?)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_three_node_cluster_commits_membership_over_quic() -> TestResult {
    let ca = CertificateAuthority::generate()?;
    let identities: Vec<Identity> = (0..3)
        .map(|_| ca.issue_leaf(&["localhost"]))
        .collect::<Result<_, _>>()?;
    let ids: Vec<NodeId> = identities
        .iter()
        .map(|identity| NodeId::from_certificate(&identity.certificate_der).expect("certificate"))
        .collect();

    let mut endpoints = Vec::new();
    for identity in &identities {
        endpoints.push(endpoint(&ca, identity, &ids)?);
    }
    let addresses: Vec<SocketAddr> = endpoints
        .iter()
        .map(PeerEndpoint::local_addr)
        .collect::<Result<_, _>>()?;
    let peers: Vec<(NodeId, SocketAddr)> = ids.iter().copied().zip(addresses).collect();

    let mut nodes: Vec<MembershipNode> = Vec::new();
    for (index, endpoint) in endpoints.iter().enumerate() {
        nodes.push(
            MembershipNode::start_quic(
                ids[index],
                MemoryStore::new(AuthRegistry::new(snapshot())),
                endpoint,
                peers.clone(),
            )
            .await?,
        );
    }

    nodes[0].initialize_single().await?;
    wait_self_leader(&nodes[0]).await?;
    for node in &nodes[1..] {
        add_learner(&nodes[0], node.id()).await?;
    }
    promote(&nodes[0], ids.clone()).await?;
    wait_any_leader(&nodes).await?;

    let log_id = commit_add(&nodes, member(9)).await?;
    for node in &nodes {
        assert!(
            node.wait_applied(log_id, Duration::from_secs(30)).await,
            "node must apply the committed entry over QUIC"
        );
        assert_eq!(
            node.snapshot()
                .get(&NodeId::from_bytes([9; 32]))
                .map(|e| e.status),
            Some(MemberStatus::Active)
        );
    }

    for node in &nodes {
        node.shutdown().await;
    }
    Ok(())
}
