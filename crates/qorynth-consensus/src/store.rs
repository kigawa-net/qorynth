//! In-memory Raft storage for the membership registry.
//!
//! This intentionally trades durability for simplicity: it is the test and single-process
//! implementation. A redb-backed store will replace it for deployment.

use std::{
    collections::BTreeMap,
    fmt::Debug,
    io::Cursor,
    ops::RangeBounds,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use openraft::{
    BasicNode, Entry, LogId, OptionalSend, RaftStorage, StorageError, StorageIOError,
    StoredMembership, Vote,
    entry::RaftPayload,
    storage::{LogState, RaftLogReader, RaftSnapshotBuilder, Snapshot, SnapshotMeta},
};
use qorynth_proto::{NodeId, auth::AuthorizationSnapshot};

use crate::{
    registry::AuthRegistry,
    types::{MembershipResponse, TypeConfig},
};

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn storage_error(message: impl ToString) -> StorageError<NodeId> {
    StorageError::IO {
        source: StorageIOError::write(&std::io::Error::other(message.to_string())),
    }
}

#[derive(Default)]
struct Logs {
    vote: Option<Vote<NodeId>>,
    entries: BTreeMap<u64, Entry<TypeConfig>>,
    last_purged: Option<LogId<NodeId>>,
}

impl Logs {
    fn last_log_id(&self) -> Option<LogId<NodeId>> {
        self.entries
            .values()
            .next_back()
            .map(|entry| entry.log_id)
            .or(self.last_purged)
    }
}

struct State {
    last_applied: Option<LogId<NodeId>>,
    membership: StoredMembership<NodeId, BasicNode>,
    registry: AuthRegistry,
    snapshot: Option<(SnapshotMeta<NodeId, BasicNode>, Vec<u8>)>,
}

/// Cloneable handle to in-memory Raft log and state machine storage.
#[derive(Clone)]
pub struct MemoryStore {
    logs: Arc<Mutex<Logs>>,
    state: Arc<Mutex<State>>,
}

impl MemoryStore {
    pub fn new(registry: AuthRegistry) -> Self {
        Self {
            logs: Arc::new(Mutex::new(Logs::default())),
            state: Arc::new(Mutex::new(State {
                last_applied: None,
                membership: StoredMembership::default(),
                registry,
                snapshot: None,
            })),
        }
    }

    /// Current authorization snapshot, including applied commands.
    pub fn snapshot(&self) -> AuthorizationSnapshot {
        lock(&self.state).registry.snapshot().clone()
    }
}

impl crate::node::SnapshotSource for MemoryStore {
    fn snapshot(&self) -> AuthorizationSnapshot {
        MemoryStore::snapshot(self)
    }
}

impl RaftLogReader<TypeConfig> for MemoryStore {
    async fn try_get_log_entries<RB: RangeBounds<u64> + Clone + Debug + OptionalSend>(
        &mut self,
        range: RB,
    ) -> Result<Vec<Entry<TypeConfig>>, StorageError<NodeId>> {
        let logs = lock(&self.logs);
        Ok(logs
            .entries
            .range(range)
            .map(|(_, entry)| entry.clone())
            .collect())
    }
}

#[derive(Clone)]
pub struct MemorySnapshotBuilder {
    state: Arc<Mutex<State>>,
}

impl RaftSnapshotBuilder<TypeConfig> for MemorySnapshotBuilder {
    async fn build_snapshot(&mut self) -> Result<Snapshot<TypeConfig>, StorageError<NodeId>> {
        let mut state = lock(&self.state);
        let payload = postcard::to_allocvec(state.registry.snapshot())
            .map_err(|error| storage_error(format!("snapshot encode: {error}")))?;
        let meta = SnapshotMeta {
            last_log_id: state.last_applied,
            last_membership: state.membership.clone(),
            snapshot_id: format!(
                "{}-{}",
                state
                    .last_applied
                    .map(|log_id| log_id.index.to_string())
                    .unwrap_or_else(|| "none".to_owned()),
                payload.len()
            ),
        };
        state.snapshot = Some((meta.clone(), payload.clone()));
        Ok(Snapshot {
            meta,
            snapshot: Box::new(Cursor::new(payload)),
        })
    }
}

impl RaftStorage<TypeConfig> for MemoryStore {
    type LogReader = MemoryStore;
    type SnapshotBuilder = MemorySnapshotBuilder;

    async fn save_vote(&mut self, vote: &Vote<NodeId>) -> Result<(), StorageError<NodeId>> {
        lock(&self.logs).vote = Some(*vote);
        Ok(())
    }

    async fn read_vote(&mut self) -> Result<Option<Vote<NodeId>>, StorageError<NodeId>> {
        Ok(lock(&self.logs).vote)
    }

    async fn get_log_state(&mut self) -> Result<LogState<TypeConfig>, StorageError<NodeId>> {
        let logs = lock(&self.logs);
        Ok(LogState {
            last_purged_log_id: logs.last_purged,
            last_log_id: logs.last_log_id(),
        })
    }

    async fn get_log_reader(&mut self) -> Self {
        self.clone()
    }

    async fn append_to_log<I>(&mut self, entries: I) -> Result<(), StorageError<NodeId>>
    where
        I: IntoIterator<Item = Entry<TypeConfig>> + OptionalSend,
    {
        let mut logs = lock(&self.logs);
        for entry in entries {
            logs.entries.insert(entry.log_id.index, entry);
        }
        Ok(())
    }

    async fn delete_conflict_logs_since(
        &mut self,
        log_id: LogId<NodeId>,
    ) -> Result<(), StorageError<NodeId>> {
        let mut logs = lock(&self.logs);
        let keys: Vec<u64> = logs
            .entries
            .range(log_id.index..)
            .map(|(index, _)| *index)
            .collect();
        for key in keys {
            logs.entries.remove(&key);
        }
        Ok(())
    }

    async fn purge_logs_upto(&mut self, log_id: LogId<NodeId>) -> Result<(), StorageError<NodeId>> {
        let mut logs = lock(&self.logs);
        let keys: Vec<u64> = logs
            .entries
            .range(..=log_id.index)
            .map(|(index, _)| *index)
            .collect();
        for key in keys {
            logs.entries.remove(&key);
        }
        logs.last_purged = Some(log_id);
        Ok(())
    }

    async fn last_applied_state(
        &mut self,
    ) -> Result<(Option<LogId<NodeId>>, StoredMembership<NodeId, BasicNode>), StorageError<NodeId>>
    {
        let state = lock(&self.state);
        Ok((state.last_applied, state.membership.clone()))
    }

    async fn apply_to_state_machine(
        &mut self,
        entries: &[Entry<TypeConfig>],
    ) -> Result<Vec<MembershipResponse>, StorageError<NodeId>> {
        let mut state = lock(&self.state);
        let mut responses = Vec::new();
        for entry in entries {
            state.last_applied = Some(entry.log_id);
            if let Some(membership) = entry.get_membership() {
                state.membership = StoredMembership::new(Some(entry.log_id), membership.clone());
            }
            let response = match &entry.payload {
                openraft::EntryPayload::Normal(command) => {
                    state.registry.apply(command.clone(), entry.log_id.index)
                }
                openraft::EntryPayload::Blank | openraft::EntryPayload::Membership(_) => {
                    MembershipResponse {
                        log_id: state.registry.snapshot().log_id,
                        applied: false,
                    }
                }
            };
            responses.push(response);
        }
        Ok(responses)
    }

    async fn get_snapshot_builder(&mut self) -> Self::SnapshotBuilder {
        MemorySnapshotBuilder {
            state: self.state.clone(),
        }
    }

    async fn begin_receiving_snapshot(
        &mut self,
    ) -> Result<Box<Cursor<Vec<u8>>>, StorageError<NodeId>> {
        Ok(Box::new(Cursor::new(Vec::new())))
    }

    async fn install_snapshot(
        &mut self,
        meta: &SnapshotMeta<NodeId, BasicNode>,
        snapshot: Box<Cursor<Vec<u8>>>,
    ) -> Result<(), StorageError<NodeId>> {
        let payload = snapshot.into_inner();
        let value: AuthorizationSnapshot = postcard::from_bytes(&payload)
            .map_err(|error| storage_error(format!("snapshot decode: {error}")))?;
        let mut state = lock(&self.state);
        state.registry = AuthRegistry::new(value);
        state.last_applied = meta.last_log_id;
        state.membership = meta.last_membership.clone();
        state.snapshot = Some((meta.clone(), payload));
        Ok(())
    }

    async fn get_current_snapshot(
        &mut self,
    ) -> Result<Option<Snapshot<TypeConfig>>, StorageError<NodeId>> {
        let state = lock(&self.state);
        Ok(state.snapshot.as_ref().map(|(meta, payload)| Snapshot {
            meta: meta.clone(),
            snapshot: Box::new(Cursor::new(payload.clone())),
        }))
    }
}
