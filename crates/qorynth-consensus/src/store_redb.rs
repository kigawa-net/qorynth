//! redb-backed Raft storage for the membership registry.
//!
//! Single file, one table for logs and one for metadata/state. Snapshots are stored as
//! serialized [`AuthorizationSnapshot`] values.

use std::{fmt::Debug, io::Cursor, ops::RangeBounds, path::Path, sync::Arc};

use openraft::{
    BasicNode, Entry, LogId, OptionalSend, RaftStorage, StorageError, StorageIOError,
    StoredMembership, Vote,
    entry::RaftPayload,
    storage::{LogState, RaftLogReader, RaftSnapshotBuilder, Snapshot, SnapshotMeta},
};
use qorynth_proto::{NodeId, auth::AuthorizationSnapshot};
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Serialize, de::DeserializeOwned};

use crate::{
    registry::AuthRegistry,
    types::{MembershipResponse, TypeConfig},
};

const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
const LOGS: TableDefinition<u64, &[u8]> = TableDefinition::new("logs");

const VOTE: &str = "vote";
const LAST_PURGED: &str = "last_purged";
const LAST_APPLIED: &str = "last_applied";
const MEMBERSHIP: &str = "membership";
const SNAPSHOT_META: &str = "snapshot_meta";
const SNAPSHOT_DATA: &str = "snapshot_data";
const REGISTRY: &str = "registry";

fn io_error<E: std::error::Error + 'static>(error: &E) -> StorageError<NodeId> {
    StorageError::IO {
        source: StorageIOError::write(error),
    }
}

fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>, StorageError<NodeId>> {
    postcard::to_allocvec(value).map_err(|error| io_error(&error))
}

fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, StorageError<NodeId>> {
    postcard::from_bytes(bytes).map_err(|error| io_error(&error))
}

/// Durable storage: logs, vote, applied position, and snapshots in one redb file.
#[derive(Clone)]
pub struct RedbStore {
    db: Arc<Database>,
    fallback: AuthorizationSnapshot,
}

impl Debug for RedbStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedbStore").finish_non_exhaustive()
    }
}

impl RedbStore {
    /// Open or create the database file. The initial snapshot is stored if none exists.
    pub fn open(
        path: impl AsRef<Path>,
        initial: AuthorizationSnapshot,
    ) -> Result<Self, StorageError<NodeId>> {
        let db = Arc::new(Database::create(path).map_err(|error| io_error(&error))?);
        {
            let txn = db.begin_write().map_err(|error| io_error(&error))?;
            {
                txn.open_table(META).map_err(|error| io_error(&error))?;
                txn.open_table(LOGS).map_err(|error| io_error(&error))?;
            }
            txn.commit().map_err(|error| io_error(&error))?;
        }
        let store = Self {
            db,
            fallback: initial.clone(),
        };
        if store.get_meta::<AuthorizationSnapshot>(REGISTRY)?.is_none() {
            let txn = store.db.begin_write().map_err(|error| io_error(&error))?;
            {
                let mut table = txn.open_table(META).map_err(|error| io_error(&error))?;
                Self::put_meta(&mut table, REGISTRY, &initial)?;
            }
            txn.commit().map_err(|error| io_error(&error))?;
        }
        Ok(store)
    }

    fn get_meta<T: DeserializeOwned>(&self, key: &str) -> Result<Option<T>, StorageError<NodeId>> {
        let txn = self.db.begin_read().map_err(|error| io_error(&error))?;
        let table = txn.open_table(META).map_err(|error| io_error(&error))?;
        let value = table.get(key).map_err(|error| io_error(&error))?;
        match value {
            Some(bytes) => Ok(Some(decode(bytes.value())?)),
            None => Ok(None),
        }
    }

    fn put_meta<T: Serialize>(
        table: &mut redb::Table<'_, &str, &[u8]>,
        key: &str,
        value: &T,
    ) -> Result<(), StorageError<NodeId>> {
        let bytes = encode(value)?;
        table
            .insert(key, bytes.as_slice())
            .map_err(|error| io_error(&error))?;
        Ok(())
    }

    fn last_log_id(&self) -> Result<Option<LogId<NodeId>>, StorageError<NodeId>> {
        let txn = self.db.begin_read().map_err(|error| io_error(&error))?;
        let table = txn.open_table(LOGS).map_err(|error| io_error(&error))?;
        let last = table
            .last()
            .map_err(|error| io_error(&error))?
            .map(|(_, value)| decode::<Entry<TypeConfig>>(value.value()))
            .transpose()?
            .map(|entry| entry.log_id);
        match last {
            Some(log_id) => Ok(Some(log_id)),
            None => self.get_meta(LAST_PURGED),
        }
    }

    fn snapshot_value(&self) -> Result<AuthorizationSnapshot, StorageError<NodeId>> {
        self.get_meta::<AuthorizationSnapshot>(REGISTRY)?
            .ok_or_else(|| io_error(&std::io::Error::other("registry state is missing")))
    }
}

impl crate::node::SnapshotSource for RedbStore {
    fn snapshot(&self) -> AuthorizationSnapshot {
        self.snapshot_value()
            .unwrap_or_else(|_| self.fallback.clone())
    }
}

impl RaftLogReader<TypeConfig> for RedbStore {
    async fn try_get_log_entries<RB: RangeBounds<u64> + Clone + Debug + OptionalSend>(
        &mut self,
        range: RB,
    ) -> Result<Vec<Entry<TypeConfig>>, StorageError<NodeId>> {
        let txn = self.db.begin_read().map_err(|error| io_error(&error))?;
        let table = txn.open_table(LOGS).map_err(|error| io_error(&error))?;
        let mut entries = Vec::new();
        for item in table.iter().map_err(|error| io_error(&error))? {
            let (key, value) = item.map_err(|error| io_error(&error))?;
            if range.contains(&key.value()) {
                entries.push(decode(value.value())?);
            }
        }
        Ok(entries)
    }
}

#[derive(Clone)]
pub struct RedbSnapshotBuilder {
    db: Arc<Database>,
}

impl RaftSnapshotBuilder<TypeConfig> for RedbSnapshotBuilder {
    async fn build_snapshot(&mut self) -> Result<Snapshot<TypeConfig>, StorageError<NodeId>> {
        let snapshot = Self::snapshot_from(&self.db)?;
        Ok(Snapshot {
            meta: snapshot.0,
            snapshot: Box::new(Cursor::new(snapshot.1)),
        })
    }
}

type SnapshotPayload = (SnapshotMeta<NodeId, BasicNode>, Vec<u8>);

impl RedbSnapshotBuilder {
    fn snapshot_from(db: &Arc<Database>) -> Result<SnapshotPayload, StorageError<NodeId>> {
        let txn = db.begin_read().map_err(|error| io_error(&error))?;
        let meta_table = txn.open_table(META).map_err(|error| io_error(&error))?;
        let registry = meta_table
            .get(REGISTRY)
            .map_err(|error| io_error(&error))?
            .map(|value| value.value().to_vec())
            .ok_or_else(|| io_error(&std::io::Error::other("registry state is missing")))?;
        let last_applied: Option<LogId<NodeId>> = meta_table
            .get(LAST_APPLIED)
            .map_err(|error| io_error(&error))?
            .map(|value| decode(value.value()))
            .transpose()?
            .flatten();
        let membership: StoredMembership<NodeId, BasicNode> = meta_table
            .get(MEMBERSHIP)
            .map_err(|error| io_error(&error))?
            .map(|value| decode(value.value()))
            .transpose()?
            .unwrap_or_default();
        drop(meta_table);
        let meta = SnapshotMeta {
            last_log_id: last_applied,
            last_membership: membership,
            snapshot_id: format!(
                "{}-{}",
                last_applied
                    .map(|log_id| log_id.index.to_string())
                    .unwrap_or_else(|| "none".to_owned()),
                registry.len()
            ),
        };
        Ok((meta, registry))
    }
}

impl RaftStorage<TypeConfig> for RedbStore {
    type LogReader = Self;
    type SnapshotBuilder = RedbSnapshotBuilder;

    async fn save_vote(&mut self, vote: &Vote<NodeId>) -> Result<(), StorageError<NodeId>> {
        let txn = self.db.begin_write().map_err(|error| io_error(&error))?;
        {
            let mut table = txn.open_table(META).map_err(|error| io_error(&error))?;
            Self::put_meta(&mut table, VOTE, vote)?;
        }
        txn.commit().map_err(|error| io_error(&error))
    }

    async fn read_vote(&mut self) -> Result<Option<Vote<NodeId>>, StorageError<NodeId>> {
        self.get_meta(VOTE)
    }

    async fn get_log_state(&mut self) -> Result<LogState<TypeConfig>, StorageError<NodeId>> {
        Ok(LogState {
            last_purged_log_id: self.get_meta(LAST_PURGED)?,
            last_log_id: self.last_log_id()?,
        })
    }

    async fn get_log_reader(&mut self) -> Self {
        self.clone()
    }

    async fn append_to_log<I>(&mut self, entries: I) -> Result<(), StorageError<NodeId>>
    where
        I: IntoIterator<Item = Entry<TypeConfig>> + OptionalSend,
    {
        let txn = self.db.begin_write().map_err(|error| io_error(&error))?;
        {
            let mut table = txn.open_table(LOGS).map_err(|error| io_error(&error))?;
            for entry in entries {
                let bytes = encode(&entry)?;
                table
                    .insert(entry.log_id.index, bytes.as_slice())
                    .map_err(|error| io_error(&error))?;
            }
        }
        txn.commit().map_err(|error| io_error(&error))
    }

    async fn delete_conflict_logs_since(
        &mut self,
        log_id: LogId<NodeId>,
    ) -> Result<(), StorageError<NodeId>> {
        let txn = self.db.begin_write().map_err(|error| io_error(&error))?;
        {
            let mut table = txn.open_table(LOGS).map_err(|error| io_error(&error))?;
            let keys: Vec<u64> = table
                .iter()
                .map_err(|error| io_error(&error))?
                .filter_map(|item| match item {
                    Ok((key, _)) if key.value() >= log_id.index => Some(Ok(key.value())),
                    Ok(_) => None,
                    Err(error) => Some(Err(error)),
                })
                .collect::<Result<_, _>>()
                .map_err(|error| io_error(&error))?;
            for key in keys {
                table.remove(key).map_err(|error| io_error(&error))?;
            }
        }
        txn.commit().map_err(|error| io_error(&error))
    }

    async fn purge_logs_upto(&mut self, log_id: LogId<NodeId>) -> Result<(), StorageError<NodeId>> {
        let txn = self.db.begin_write().map_err(|error| io_error(&error))?;
        {
            let mut table = txn.open_table(LOGS).map_err(|error| io_error(&error))?;
            let keys: Vec<u64> = table
                .iter()
                .map_err(|error| io_error(&error))?
                .filter_map(|item| match item {
                    Ok((key, _)) if key.value() <= log_id.index => Some(Ok(key.value())),
                    Ok(_) => None,
                    Err(error) => Some(Err(error)),
                })
                .collect::<Result<_, _>>()
                .map_err(|error| io_error(&error))?;
            for key in keys {
                table.remove(key).map_err(|error| io_error(&error))?;
            }
        }
        {
            let mut table = txn.open_table(META).map_err(|error| io_error(&error))?;
            Self::put_meta(&mut table, LAST_PURGED, &log_id)?;
        }
        txn.commit().map_err(|error| io_error(&error))
    }

    async fn last_applied_state(
        &mut self,
    ) -> Result<(Option<LogId<NodeId>>, StoredMembership<NodeId, BasicNode>), StorageError<NodeId>>
    {
        let last_applied = self.get_meta(LAST_APPLIED)?.flatten();
        let membership = self.get_meta(MEMBERSHIP)?.unwrap_or_default();
        Ok((last_applied, membership))
    }

    async fn apply_to_state_machine(
        &mut self,
        entries: &[Entry<TypeConfig>],
    ) -> Result<Vec<MembershipResponse>, StorageError<NodeId>> {
        let mut registry = AuthRegistry::new(self.snapshot_value()?);
        let last_applied: Option<LogId<NodeId>> = self.get_meta(LAST_APPLIED)?.flatten();
        let mut membership: StoredMembership<NodeId, BasicNode> =
            self.get_meta(MEMBERSHIP)?.unwrap_or_default();
        let mut last_applied = last_applied;
        let mut responses = Vec::new();

        for entry in entries {
            last_applied = Some(entry.log_id);
            if let Some(config) = entry.get_membership() {
                membership = StoredMembership::new(Some(entry.log_id), config.clone());
            }
            let response = match &entry.payload {
                openraft::EntryPayload::Normal(command) => {
                    registry.apply(command.clone(), entry.log_id.index)
                }
                openraft::EntryPayload::Blank | openraft::EntryPayload::Membership(_) => {
                    MembershipResponse {
                        log_id: registry.snapshot().log_id,
                        applied: false,
                    }
                }
            };
            responses.push(response);
        }

        let txn = self.db.begin_write().map_err(|error| io_error(&error))?;
        {
            let mut table = txn.open_table(META).map_err(|error| io_error(&error))?;
            Self::put_meta(&mut table, LAST_APPLIED, &last_applied)?;
            Self::put_meta(&mut table, MEMBERSHIP, &membership)?;
            Self::put_meta(&mut table, REGISTRY, registry.snapshot())?;
        }
        txn.commit().map_err(|error| io_error(&error))?;
        Ok(responses)
    }

    async fn get_snapshot_builder(&mut self) -> Self::SnapshotBuilder {
        RedbSnapshotBuilder {
            db: self.db.clone(),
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
        let value: AuthorizationSnapshot = decode(&payload)?;
        let txn = self.db.begin_write().map_err(|error| io_error(&error))?;
        {
            let mut table = txn.open_table(META).map_err(|error| io_error(&error))?;
            Self::put_meta(&mut table, REGISTRY, &value)?;
            Self::put_meta(&mut table, LAST_APPLIED, &meta.last_log_id)?;
            Self::put_meta(&mut table, MEMBERSHIP, &meta.last_membership)?;
            Self::put_meta(&mut table, SNAPSHOT_META, meta)?;
            let data = payload.as_slice();
            table
                .insert(SNAPSHOT_DATA, data)
                .map_err(|error| io_error(&error))?;
        }
        txn.commit().map_err(|error| io_error(&error))
    }

    async fn get_current_snapshot(
        &mut self,
    ) -> Result<Option<Snapshot<TypeConfig>>, StorageError<NodeId>> {
        let meta: Option<SnapshotMeta<NodeId, BasicNode>> = self.get_meta(SNAPSHOT_META)?;
        let data: Option<Vec<u8>> = self.get_meta(SNAPSHOT_DATA)?;
        match (meta, data) {
            (Some(meta), Some(data)) => Ok(Some(Snapshot {
                meta,
                snapshot: Box::new(Cursor::new(data)),
            })),
            _ => Ok(None),
        }
    }
}
