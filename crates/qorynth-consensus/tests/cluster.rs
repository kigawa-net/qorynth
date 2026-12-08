use std::time::Duration;

use openraft::ServerState;
use qorynth_consensus::{MembershipNode, RegistryNetwork};
use qorynth_proto::{
    NodeId,
    auth::{
        AuthorizationEntry, AuthorizationSnapshot, CertFingerprint, CertRole, ClusterId,
        MemberStatus,
    },
};

async fn add_learner(node: &qorynth_consensus::MembershipNode, id: qorynth_proto::NodeId) {
    for _ in 0..400 {
        match node.add_learner(id).await {
            Ok(()) => return,
            Err(error) if format!("{error:?}").contains("InProgress") => {
                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            }
            Err(error) => panic!("add learner failed: {error}"),
        }
    }
    panic!("add learner did not finish");
}

async fn promote_voters(
    node: &qorynth_consensus::MembershipNode,
    voters: Vec<qorynth_proto::NodeId>,
) {
    for _ in 0..600 {
        match node.change_membership(voters.clone()).await {
            Ok(()) => return,
            Err(error) if format!("{error:?}").contains("InProgress") => {
                tokio::time::sleep(std::time::Duration::from_millis(30)).await;
            }
            Err(error) => panic!("membership change failed: {error}"),
        }
    }
    panic!("membership change did not finish");
}

fn id(byte: u8) -> NodeId {
    NodeId::from_bytes([byte; 32])
}

fn snapshot() -> AuthorizationSnapshot {
    AuthorizationSnapshot {
        cluster: ClusterId::new("demo-cluster").unwrap(),
        log_id: 0,
        entries: Vec::new(),
        issued_at_epoch_secs: 0,
    }
}

fn entry(byte: u8) -> AuthorizationEntry {
    AuthorizationEntry {
        node_id: id(byte),
        role: CertRole::Node,
        status: MemberStatus::Active,
        fingerprint: CertFingerprint([byte; 32]),
        not_after_epoch_secs: u64::MAX,
        added_at: 0,
        log_id: 0,
    }
}

async fn wait_for_leader(nodes: &[MembershipNode]) -> usize {
    for _ in 0..800 {
        for (index, node) in nodes.iter().enumerate() {
            let metrics = node.metrics();
            if metrics.current_leader == Some(node.id()) && metrics.state == ServerState::Leader {
                return index;
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("no leader elected");
}

async fn start_cluster() -> (RegistryNetwork, Vec<MembershipNode>) {
    let network = RegistryNetwork::default();
    let mut nodes = Vec::new();
    for byte in [1u8, 2, 3] {
        let node = MembershipNode::start_memory(id(byte), snapshot(), &network)
            .await
            .expect("start node");
        nodes.push(node);
    }
    nodes
        .first()
        .unwrap()
        .initialize_single()
        .await
        .expect("initialize");
    for node in nodes.iter().skip(1) {
        add_learner(nodes.first().unwrap(), node.id()).await;
    }
    let ids: Vec<NodeId> = nodes.iter().map(MembershipNode::id).collect();
    promote_voters(nodes.first().unwrap(), ids).await;
    (network, nodes)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_nodes_commit_membership_and_tolerate_one_failure() {
    let (network, nodes) = start_cluster().await;
    let leader = wait_for_leader(&nodes).await;

    let response = nodes[leader]
        .add_member(entry(10))
        .await
        .expect("add member");
    assert!(response.applied);
    let log_id = response.log_id;
    assert!(log_id > 0);

    for node in &nodes {
        assert!(
            node.wait_applied(log_id, Duration::from_secs(30)).await,
            "node {} did not apply log {log_id}",
            node.id()
        );
        let snapshot = node.snapshot();
        assert_eq!(snapshot.log_id, log_id);
        assert_eq!(
            snapshot.get(&id(10)).map(|entry| entry.status),
            Some(MemberStatus::Active)
        );
    }

    // Stop one follower and commit a revocation with the remaining majority.
    let failed = (leader + 1) % 3;
    network.remove(nodes[failed].id());
    nodes[failed].shutdown().await;

    let response = nodes[leader].revoke(id(10)).await.expect("revoke member");
    assert!(response.applied);
    let revoke_log_id = response.log_id;

    for (index, node) in nodes.iter().enumerate() {
        if index == failed {
            continue;
        }
        assert!(
            node.wait_applied(revoke_log_id, Duration::from_secs(30))
                .await,
            "node {} did not apply revocation",
            node.id()
        );
        assert_eq!(
            node.snapshot().get(&id(10)).map(|entry| entry.status),
            Some(MemberStatus::Revoked)
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn followers_apply_committed_writes() {
    let (_network, nodes) = start_cluster().await;
    let leader = wait_for_leader(&nodes).await;

    let first = nodes[leader].add_member(entry(20)).await.expect("write");
    let second = nodes[leader].add_member(entry(21)).await.expect("write");
    assert!(second.log_id > first.log_id);

    let follower = (leader + 1) % 3;
    for node in nodes
        .iter()
        .enumerate()
        .filter(|(index, _)| *index != follower)
    {
        assert!(
            node.1
                .wait_applied(second.log_id, Duration::from_secs(30))
                .await
        );
    }
    let follower_snapshot = nodes[follower].snapshot();
    assert!(
        follower_snapshot.log_id <= second.log_id,
        "follower must not run ahead of the leader"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ensure_voter_adds_learner_waits_and_promotes() {
    use qorynth_consensus::ConsensusError;

    let network = RegistryNetwork::default();
    let mut nodes = Vec::new();
    for byte in [1u8, 2, 3] {
        nodes.push(
            MembershipNode::start_memory(id(byte), snapshot(), &network)
                .await
                .expect("start"),
        );
    }
    nodes[0].initialize_single().await.expect("initialize");
    let leader = wait_for_leader(&nodes).await;
    assert_eq!(leader, 0);

    assert!(
        nodes[0]
            .ensure_voter(id(2), Duration::from_secs(30))
            .await
            .expect("ensure voter 2"),
        "first promotion must change the voter set"
    );
    assert!(
        !nodes[0]
            .ensure_voter(id(2), Duration::from_secs(30))
            .await
            .expect("ensure voter 2 again"),
        "promoting a voter must be a no-op"
    );
    assert!(
        nodes[0]
            .ensure_voter(id(3), Duration::from_secs(30))
            .await
            .expect("ensure voter 3")
    );

    // All three voters commit and apply a write.
    let response = nodes[leader].add_member(entry(10)).await.expect("write");
    for node in &nodes {
        assert!(
            node.wait_applied(response.log_id, Duration::from_secs(30))
                .await,
            "node {} did not apply log {}",
            node.id(),
            response.log_id
        );
    }

    // A node outside the cluster is never the leader, so promotion fails fast.
    let outsider = MembershipNode::start_memory(id(9), snapshot(), &network)
        .await
        .expect("start outsider");
    let error = outsider
        .ensure_voter(id(10), Duration::from_secs(5))
        .await
        .expect_err("outsider cannot promote");
    assert!(
        matches!(error, ConsensusError::NotLeader(_)),
        "unexpected error: {error:?}"
    );

    for node in nodes.iter().chain([&outsider]) {
        node.shutdown().await;
    }
}
