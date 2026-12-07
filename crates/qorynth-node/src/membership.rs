//! Live application of the committed membership registry to a node's authorizer.
//!
//! [`AuthorizationSync`] watches Raft metrics, republishes the committed snapshot whenever
//! its log id advances, and closes connections to members that were revoked.

use std::sync::Arc;

use qorynth_consensus::MembershipNode;
use qorynth_transport::PeerEndpoint;
use tokio::task::JoinHandle;

use crate::authorizer::{SnapshotAuthorizer, publish_snapshot};

/// Keeps a [`SnapshotAuthorizer`] in step with a [`MembershipNode`].
pub struct AuthorizationSync {
    handle: JoinHandle<()>,
}

impl AuthorizationSync {
    /// Spawn the synchronization task.
    ///
    /// It publishes the current snapshot immediately, then again after every Raft metric
    /// change whose committed log id differs. Dropping or aborting it stops the updates.
    pub fn spawn(
        node: Arc<MembershipNode>,
        endpoint: PeerEndpoint,
        authorizer: Arc<SnapshotAuthorizer>,
    ) -> Self {
        let handle = tokio::spawn(async move {
            let mut metrics = node.raft().metrics();
            let mut last: Option<u64> = None;
            loop {
                let snapshot = node.snapshot();
                if last != Some(snapshot.log_id) {
                    last = Some(snapshot.log_id);
                    publish_snapshot(&endpoint, &authorizer, snapshot);
                }
                if metrics.changed().await.is_err() {
                    break;
                }
            }
        });
        Self { handle }
    }

    pub fn abort(&self) {
        self.handle.abort();
    }
}

impl Drop for AuthorizationSync {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

impl std::fmt::Debug for AuthorizationSync {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthorizationSync").finish_non_exhaustive()
    }
}
