use std::io::Cursor;

use openraft::{BasicNode, TokioRuntime, declare_raft_types};
use qorynth_proto::{
    NodeId,
    auth::{AuthorizationEntry, CertFingerprint},
};
use serde::{Deserialize, Serialize};

/// Replicated membership operations.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum MembershipCommand {
    /// Add or refresh a member entry. The entry's `log_id` is replaced by the commit log id.
    Add(AuthorizationEntry),
    /// Revoke every entry for a node ID.
    Revoke { node_id: NodeId, log_id: u64 },
    /// Revoke a single certificate fingerprint.
    RevokeFingerprint {
        fingerprint: CertFingerprint,
        log_id: u64,
    },
}

/// Result of applying one membership command.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct MembershipResponse {
    /// State machine log id after the command.
    pub log_id: u64,
    /// Whether the command changed the snapshot.
    pub applied: bool,
}

declare_raft_types!(
    /// Raft type configuration for the membership registry.
    pub TypeConfig:
        D = MembershipCommand,
        R = MembershipResponse,
        NodeId = NodeId,
        Node = BasicNode,
        SnapshotData = Cursor<Vec<u8>>,
        AsyncRuntime = TokioRuntime,
);
