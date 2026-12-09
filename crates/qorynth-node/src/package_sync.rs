//! File-driven membership operations for a resident node.
//!
//! [`PackageSync`] watches the cluster package and peer files. Whenever the package file
//! changes it is reloaded and verified (genesis and snapshot signatures), trust on the Raft
//! endpoint is republished from the file snapshot, peer addresses are updated, and — on the
//! leader — newly approved members are promoted and revocations are committed to Raft.
//!
//! The data plane keeps following the Raft-committed state through [`AuthorizationSync`];
//! this task only moves operator intent (files) into Raft. Fully decommissioned members
//! (revoked with no active entry left) are also dropped from the voter set, except the
//! local node itself, which is left to manual decommissioning.

use std::{
    collections::HashMap,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use qorynth_consensus::{ConsensusError, MembershipNode};
use qorynth_proto::{NodeId, auth::MemberStatus};
use tokio::{sync::Mutex, task::JoinHandle};
use tracing::warn;

use crate::{
    authorizer::SnapshotAuthorizer,
    cluster::{ClusterError, ClusterFile},
};

/// Errors from one package synchronization pass.
#[derive(Debug, thiserror::Error)]
pub enum PackageSyncError {
    #[error("cannot load cluster package: {0}")]
    Package(Box<ClusterError>),
    #[error("cannot read peer file {path}: {source}")]
    PeerFile {
        path: String,
        source: std::io::Error,
    },
    #[error("invalid peer file {path}: {reason}")]
    PeerParse { path: String, reason: String },
    #[error(transparent)]
    Consensus(Box<ConsensusError>),
}

impl From<ClusterError> for PackageSyncError {
    fn from(error: ClusterError) -> Self {
        Self::Package(Box::new(error))
    }
}

impl From<ConsensusError> for PackageSyncError {
    fn from(error: ConsensusError) -> Self {
        Self::Consensus(Box::new(error))
    }
}

/// What one synchronization pass changed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SyncReport {
    /// Package snapshot log id after this pass (`None` when the package was unreadable).
    pub package_log_id: Option<u64>,
    /// Members promoted to voter by this pass.
    pub promoted: Vec<NodeId>,
    /// Members whose revocation was committed by this pass.
    pub revoked: Vec<NodeId>,
    /// Members removed from the Raft voter set by this pass.
    pub removed: Vec<NodeId>,
}

/// Applies operator intent from the package and peer files to a running node.
pub struct PackageSync {
    node: Arc<MembershipNode>,
    raft_authorizer: Arc<SnapshotAuthorizer>,
    package_path: PathBuf,
    peer_path: PathBuf,
    promote_timeout: Duration,
    last_package_log_id: Mutex<Option<u64>>,
}

impl PackageSync {
    pub fn new(
        node: Arc<MembershipNode>,
        raft_authorizer: Arc<SnapshotAuthorizer>,
        package_path: impl AsRef<Path>,
        peer_path: impl AsRef<Path>,
        promote_timeout: Duration,
    ) -> Self {
        Self {
            node,
            raft_authorizer,
            package_path: package_path.as_ref().to_owned(),
            peer_path: peer_path.as_ref().to_owned(),
            promote_timeout,
            last_package_log_id: Mutex::new(None),
        }
    }

    /// Run one synchronization pass. Never panics on bad files; those are errors the
    /// caller logs before the next tick.
    pub async fn sync_once(&self) -> Result<SyncReport, PackageSyncError> {
        let mut report = SyncReport::default();

        let file = ClusterFile::load_verified(&self.package_path)?;
        let snapshot = file.package().snapshot.clone();
        report.package_log_id = Some(snapshot.log_id);

        let peers = load_peer_file(&self.peer_path)?;
        for (id, addr) in &peers {
            self.node.set_raft_peer(*id, *addr);
        }

        {
            let mut last = self.last_package_log_id.lock().await;
            match *last {
                Some(known) if snapshot.log_id < known => {
                    warn!(
                        package_log_id = snapshot.log_id,
                        known_log_id = known,
                        "ignoring package rollback",
                    );
                    return Ok(report);
                }
                _ => {}
            }
            // Republish trust even when only addresses changed: cheap and convergent.
            self.raft_authorizer.set_snapshot(snapshot.clone());
            *last = Some(snapshot.log_id);
        }

        // Only the leader changes Raft state. Followers converge through replication
        // and apply the same file once elected.
        if self.node.current_leader() != Some(self.node.id()) {
            return Ok(report);
        }

        let voters = self.node.voter_ids();
        for entry in snapshot.active_entries() {
            if voters.contains(&entry.node_id) {
                continue;
            }
            if !peers.contains_key(&entry.node_id) {
                warn!(node = %entry.node_id, "no raft address for approved member; skipping promotion");
                continue;
            }
            if self
                .node
                .ensure_voter(entry.node_id, self.promote_timeout)
                .await?
            {
                report.promoted.push(entry.node_id);
            }
        }

        for entry in &snapshot.entries {
            if entry.status != MemberStatus::Revoked || entry.node_id == self.node.id() {
                continue;
            }
            let still_active = self
                .node
                .snapshot()
                .get(&entry.node_id)
                .is_some_and(|current| current.status == MemberStatus::Active);
            if still_active && self.node.revoke(entry.node_id).await?.applied {
                report.revoked.push(entry.node_id);
            }
        }

        // Drop fully decommissioned members from the voter set. Nodes that still have an
        // Active entry (for example a rotated-in leaf) keep their vote. Self-removal is
        // left to manual decommissioning: the local node never steps itself down.
        let voters = self.node.voter_ids();
        for entry in &snapshot.entries {
            if entry.status != MemberStatus::Revoked
                || entry.node_id == self.node.id()
                || !voters.contains(&entry.node_id)
            {
                continue;
            }
            let has_active_entry = snapshot
                .active_entries()
                .any(|active| active.node_id == entry.node_id);
            if has_active_entry {
                continue;
            }
            if self
                .node
                .ensure_removed(entry.node_id, self.promote_timeout)
                .await?
            {
                report.removed.push(entry.node_id);
            }
        }

        let committed = self.node.snapshot();
        for entry in snapshot.active_entries() {
            let current = committed.get(&entry.node_id);
            let up_to_date = current.is_some_and(|current| {
                current.status == MemberStatus::Active && current.fingerprint == entry.fingerprint
            });
            if up_to_date {
                continue;
            }
            self.node.add_member(entry.clone()).await?;
        }

        Ok(report)
    }

    /// Run [`PackageSync::sync_once`] every `interval` until aborted.
    pub fn spawn(self: Arc<Self>, interval: Duration) -> PackageSyncHandle {
        let task = self.clone();
        let handle = tokio::spawn(async move {
            loop {
                match task.sync_once().await {
                    Ok(report) => {
                        if !report.promoted.is_empty()
                            || !report.revoked.is_empty()
                            || !report.removed.is_empty()
                        {
                            tracing::info!(?report, "package sync applied membership changes");
                        }
                    }
                    Err(error) => warn!(%error, "package sync failed"),
                }
                tokio::time::sleep(interval).await;
            }
        });
        PackageSyncHandle { handle }
    }
}

/// A running [`PackageSync`] loop.
pub struct PackageSyncHandle {
    handle: JoinHandle<()>,
}

impl PackageSyncHandle {
    pub fn abort(&self) {
        self.handle.abort();
    }
}

impl Drop for PackageSyncHandle {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

impl std::fmt::Debug for PackageSyncHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PackageSyncHandle").finish_non_exhaustive()
    }
}

/// Read `hex-node-id=addr` lines from a peer file.
pub fn load_peer_file(path: &Path) -> Result<HashMap<NodeId, SocketAddr>, PackageSyncError> {
    read_peer_file(path).map_err(|error| match error {
        PeerFileError::Io(source) => PackageSyncError::PeerFile {
            path: path.display().to_string(),
            source,
        },
        PeerFileError::Parse(reason) => PackageSyncError::PeerParse {
            path: path.display().to_string(),
            reason,
        },
    })
}

#[derive(Debug)]
enum PeerFileError {
    Io(std::io::Error),
    Parse(String),
}

/// Read `hex-node-id=addr` lines, ignoring blanks and `#` comments.
fn read_peer_file(path: &Path) -> Result<HashMap<NodeId, SocketAddr>, PeerFileError> {
    let text = std::fs::read_to_string(path).map_err(PeerFileError::Io)?;
    let mut peers = HashMap::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (id, addr) = line
            .split_once('=')
            .ok_or_else(|| PeerFileError::Parse(format!("line {}: expected ID=addr", index + 1)))?;
        let id = parse_node_id(id.trim())
            .map_err(|error| PeerFileError::Parse(format!("line {}: {error}", index + 1)))?;
        let addr: SocketAddr = addr.trim().parse().map_err(|error| {
            PeerFileError::Parse(format!("line {}: invalid address: {error}", index + 1))
        })?;
        peers.insert(id, addr);
    }
    Ok(peers)
}

fn parse_node_id(text: &str) -> Result<NodeId, String> {
    qorynth_proto::auth::parse_node_id(text).map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_file_parses_id_equals_addr_lines() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peers");
        let id = NodeId::from_bytes([3; 32]);
        std::fs::write(&path, format!("# comment\n\n{id}=127.0.0.1:17172\n")).unwrap();
        let peers = read_peer_file(&path).unwrap();
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[&id], "127.0.0.1:17172".parse().unwrap());
    }

    #[test]
    fn peer_file_rejects_malformed_lines() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peers");
        std::fs::write(&path, "not-an-assignment\n").unwrap();
        assert!(matches!(
            read_peer_file(&path),
            Err(PeerFileError::Parse(_))
        ));
    }
}
