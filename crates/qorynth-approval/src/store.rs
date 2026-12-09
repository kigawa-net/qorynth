//! redb-backed durability for approval state (phase 3, P3-2).
//!
//! One file holds the versioned [`DeviceSet`], the [`UsedNonces`] snapshot,
//! and every accepted [`ApprovalCert`] keyed by the hash of its encoding.
//! The registry stays the authority while running; the store is the crash
//! recovery source. Device-set mutations and nonce consumption are saved in a
//! single transaction so a restart never sees a set without its nonces.

use std::{path::Path, sync::Arc};

use qorynth_proto::approval::ApprovalCert;
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::{DeviceSet, UsedNonces};

const META: TableDefinition<&str, &[u8]> = TableDefinition::new("approval_meta");
const CERTS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("approval_certs");

const DEVICE_SET: &str = "device_set";
const NONCES: &str = "nonces";

/// Durable approval state in one redb file.
#[derive(Clone, Debug)]
pub struct ApprovalStore {
    db: Arc<Database>,
}

impl ApprovalStore {
    /// Open or create the database file, creating both tables.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ApprovalStoreError> {
        let db = Arc::new(Database::create(path).map_err(db_error)?);
        {
            let txn = db.begin_write().map_err(db_error)?;
            {
                txn.open_table(META).map_err(db_error)?;
                txn.open_table(CERTS).map_err(db_error)?;
            }
            txn.commit().map_err(db_error)?;
        }
        Ok(Self { db })
    }

    /// The persisted device set, or `None` before the first save.
    pub fn device_set(&self) -> Result<Option<DeviceSet>, ApprovalStoreError> {
        Self::get_meta(&self.db, DEVICE_SET)
    }

    /// The persisted nonces, or empty before the first save.
    pub fn nonces(&self) -> Result<UsedNonces, ApprovalStoreError> {
        Ok(Self::get_meta(&self.db, NONCES)?.unwrap_or_default())
    }

    /// Save the device set and the nonce snapshot atomically.
    pub fn save_state(
        &self,
        set: &DeviceSet,
        nonces: &UsedNonces,
    ) -> Result<(), ApprovalStoreError> {
        let txn = self.db.begin_write().map_err(db_error)?;
        {
            let mut meta = txn.open_table(META).map_err(db_error)?;
            put_meta(&mut meta, DEVICE_SET, set)?;
            put_meta(&mut meta, NONCES, nonces)?;
        }
        txn.commit().map_err(db_error)?;
        Ok(())
    }

    /// Record an accepted certificate. The key is the SHA-256 of its postcard
    /// encoding, so collecting further votes for the same challenge stores a
    /// separate, more complete record without clobbering the earlier one.
    pub fn record_cert(&self, cert: &ApprovalCert) -> Result<[u8; 32], ApprovalStoreError> {
        let bytes = postcard::to_allocvec(cert)?;
        let key: [u8; 32] = Sha256::digest(&bytes).into();
        let txn = self.db.begin_write().map_err(db_error)?;
        {
            let mut certs = txn.open_table(CERTS).map_err(db_error)?;
            certs
                .insert(key.as_slice(), bytes.as_slice())
                .map_err(db_error)?;
        }
        txn.commit().map_err(db_error)?;
        Ok(key)
    }

    /// Fetch a recorded certificate by the key returned from [`record_cert`].
    pub fn get_cert(&self, key: &[u8; 32]) -> Result<Option<ApprovalCert>, ApprovalStoreError> {
        let txn = self.db.begin_read().map_err(db_error)?;
        let certs = txn.open_table(CERTS).map_err(db_error)?;
        match certs.get(key.as_slice()).map_err(db_error)? {
            Some(bytes) => Ok(Some(postcard::from_bytes(bytes.value())?)),
            None => Ok(None),
        }
    }

    /// Keys of all recorded certificates, in table order.
    pub fn cert_keys(&self) -> Result<Vec<[u8; 32]>, ApprovalStoreError> {
        let txn = self.db.begin_read().map_err(db_error)?;
        let certs = txn.open_table(CERTS).map_err(db_error)?;
        let mut keys = Vec::new();
        for entry in certs.iter().map_err(db_error)? {
            let (key, _) = entry.map_err(db_error)?;
            let raw: &[u8] = key.value();
            let mut fixed = [0; 32];
            if raw.len() != 32 {
                return Err(ApprovalStoreError::CorruptKey);
            }
            fixed.copy_from_slice(raw);
            keys.push(fixed);
        }
        Ok(keys)
    }

    fn get_meta<T: DeserializeOwned>(
        db: &Database,
        key: &str,
    ) -> Result<Option<T>, ApprovalStoreError> {
        let txn = db.begin_read().map_err(db_error)?;
        let meta = txn.open_table(META).map_err(db_error)?;
        match meta.get(key).map_err(db_error)? {
            Some(bytes) => Ok(Some(postcard::from_bytes(bytes.value())?)),
            None => Ok(None),
        }
    }
}

fn put_meta<T: Serialize>(
    meta: &mut redb::Table<'_, &str, &[u8]>,
    key: &str,
    value: &T,
) -> Result<(), ApprovalStoreError> {
    let bytes = postcard::to_allocvec(value)?;
    meta.insert(key, bytes.as_slice()).map_err(db_error)?;
    Ok(())
}

#[derive(Clone, Debug, Error)]
pub enum ApprovalStoreError {
    #[error("approval store database: {0}")]
    Database(String),
    #[error("approval store serialization: {0}")]
    Encoding(#[from] postcard::Error),
    #[error("approval store holds a malformed certificate key")]
    CorruptKey,
}

fn db_error<E: std::error::Error>(error: E) -> ApprovalStoreError {
    ApprovalStoreError::Database(error.to_string())
}
