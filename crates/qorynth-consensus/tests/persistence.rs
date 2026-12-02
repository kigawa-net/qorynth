use std::time::Duration;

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
        cluster: ClusterId::new("durable-cluster").unwrap(),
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

async fn wait_leader(node: &MembershipNode) {
    for _ in 0..600 {
        if node.current_leader() == Some(node.id()) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("single node did not become leader");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restarted_node_recovers_its_membership_and_keeps_writing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("raft.redb");
    let network = RegistryNetwork::default();
    let node_id = id(7);

    let node = MembershipNode::start_persistent(node_id, &path, snapshot(), &network)
        .await
        .expect("start");
    node.initialize_single().await.expect("initialize");
    wait_leader(&node).await;

    let first = node.add_member(entry(5)).await.expect("add member");
    assert!(
        node.wait_applied(first.log_id, Duration::from_secs(30))
            .await
    );
    node.shutdown().await;
    drop(node);

    let reopened = MembershipNode::start_persistent(node_id, &path, snapshot(), &network)
        .await
        .expect("reopen");
    let recovered = reopened.snapshot();
    assert_eq!(recovered.log_id, first.log_id);
    assert_eq!(
        recovered.get(&id(5)).map(|entry| entry.status),
        Some(MemberStatus::Active),
        "state machine must be restored from redb"
    );

    wait_leader(&reopened).await;
    let second = reopened
        .add_member(entry(6))
        .await
        .expect("add after restart");
    assert!(second.log_id > first.log_id);
    assert!(
        reopened
            .wait_applied(second.log_id, Duration::from_secs(30))
            .await
    );
    assert!(reopened.snapshot().get(&id(6)).is_some());
    reopened.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restarted_follower_catches_up_from_its_redb_log() {
    let dir = tempfile::tempdir().unwrap();
    let network = RegistryNetwork::default();
    let mut nodes = Vec::new();
    let mut paths = Vec::new();
    for byte in [1u8, 2, 3] {
        let path = dir.path().join(format!("node-{byte}.redb"));
        let node = MembershipNode::start_persistent(id(byte), &path, snapshot(), &network)
            .await
            .expect("start");
        nodes.push(node);
        paths.push(path);
    }
    nodes[0].initialize_single().await.expect("initialize");
    for node in nodes.iter().skip(1) {
        add_learner(&nodes[0], node.id()).await;
    }
    promote_voters(&nodes[0], nodes.iter().map(MembershipNode::id).collect()).await;

    let mut leader_index = None;
    for _ in 0..600 {
        if let Some(index) = nodes
            .iter()
            .position(|node| node.current_leader() == Some(node.id()))
        {
            leader_index = Some(index);
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let leader_id = nodes[leader_index.expect("leader")].id();

    let first = nodes
        .iter()
        .find(|node| node.id() == leader_id)
        .expect("leader")
        .add_member(entry(11))
        .await
        .expect("add");
    for node in &nodes {
        assert!(
            node.wait_applied(first.log_id, Duration::from_secs(30))
                .await
        );
    }

    // Stop one follower and restart it from its own database.
    let follower = nodes
        .iter()
        .position(|node| node.id() != leader_id)
        .expect("follower");
    let follower_id = nodes[follower].id();
    let follower_path = paths[follower].clone();
    network.remove(follower_id);
    nodes[follower].shutdown().await;
    let stopped = nodes.remove(follower);
    drop(stopped);

    let leader_node = nodes
        .iter()
        .find(|node| node.id() == leader_id)
        .expect("leader survives");
    let second = leader_node
        .add_member(entry(12))
        .await
        .expect("commit with majority");
    assert!(second.log_id > first.log_id);

    let restarted =
        MembershipNode::start_persistent(follower_id, &follower_path, snapshot(), &network)
            .await
            .expect("restart follower");
    assert!(
        restarted
            .wait_applied(second.log_id, Duration::from_secs(60))
            .await,
        "restarted follower must catch up from the leader"
    );
    assert!(restarted.snapshot().get(&id(12)).is_some());
    for node in nodes {
        node.shutdown().await;
    }
    restarted.shutdown().await;
}
