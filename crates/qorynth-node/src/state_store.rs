//! Durable node state (D8): the next record sequence number, last-known-good addresses
//! and known peer addresses.
//!
//! [`FileStateStore`] keeps everything in one file with mode `0600`. Each write goes to a
//! temporary file that is fsynced and renamed over the real one, so a crash leaves either
//! the old or the new complete file. The file carries a magic, a schema version and a
//! SHA-256 over the payload; a damaged file is reported as an error and never silently
//! replaced, because resetting the sequence counter would make Signal reject our records.

use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    net::SocketAddr,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use qorynth_proto::NodeId;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::signal_client::SeqSource;

const MAGIC: &[u8; 4] = b"QST1";
const SCHEMA_VERSION: u32 = 1;
const HEADER_LEN: usize = MAGIC.len() + 32;
/// A state file larger than this is treated as corrupt rather than read into memory.
const MAX_FILE_LEN: u64 = 16 * 1024 * 1024;

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum StateError {
    #[error("state file I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("state file {0} is corrupt: {1}")]
    Corrupt(PathBuf, &'static str),
    #[error("state file {0} has unsupported schema version {1}")]
    UnsupportedSchema(PathBuf, u32),
    #[error("state file {0} is accessible by other users (mode {1:o})")]
    InsecurePermissions(PathBuf, u32),
    #[error("sequence number space exhausted")]
    SeqExhausted,
}

/// Persistent state used by the connector and the Signal client.
pub trait StateStore: Send + Sync {
    /// Reserve the next record sequence number. The new counter value is persisted
    /// before this returns, so a restart never hands out the same number again.
    fn next_seq(&self) -> Result<u64, StateError>;
    fn last_known_good(&self, peer: NodeId) -> Option<(SocketAddr, SystemTime)>;
    fn record_success(
        &self,
        peer: NodeId,
        addr: SocketAddr,
        at: SystemTime,
    ) -> Result<(), StateError>;
    fn known_peer(&self, peer: NodeId) -> Vec<SocketAddr>;
    fn set_known_peer(&self, peer: NodeId, addrs: Vec<SocketAddr>) -> Result<(), StateError>;
    /// Write the current state to durable storage.
    fn flush(&self) -> Result<(), StateError>;
}

/// Adapts a [`StateStore`] to the Signal client's [`SeqSource`].
///
/// If the counter cannot be persisted, [`SeqSource::try_next_seq`] yields `None` so the
/// heartbeat skips that round instead of publishing an unrecorded sequence number.
pub struct StoreSeq(pub Arc<dyn StateStore>);

impl SeqSource for StoreSeq {
    fn next_seq(&self) -> u64 {
        // 0 is never a valid fresh sequence; Signal treats it as stale.
        self.try_next_seq().unwrap_or(0)
    }

    fn try_next_seq(&self) -> Option<u64> {
        match self.0.next_seq() {
            Ok(seq) => Some(seq),
            Err(error) => {
                tracing::error!(%error, "cannot persist sequence number");
                None
            }
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
struct PeerState {
    /// Last successful address and its time as milliseconds since the Unix epoch.
    last_good: Option<(String, u64)>,
    known: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct StateData {
    schema: u32,
    /// The next value `next_seq` will return.
    next_seq: u64,
    peers: BTreeMap<[u8; 32], PeerState>,
}

impl StateData {
    fn new() -> Self {
        Self {
            schema: SCHEMA_VERSION,
            next_seq: 1,
            peers: BTreeMap::new(),
        }
    }

    fn peer_mut(&mut self, peer: NodeId) -> &mut PeerState {
        self.peers.entry(*peer.as_bytes()).or_default()
    }

    fn last_known_good(&self, peer: NodeId) -> Option<(SocketAddr, SystemTime)> {
        let (addr, millis) = self.peers.get(peer.as_bytes())?.last_good.as_ref()?;
        Some((
            addr.parse().ok()?,
            UNIX_EPOCH + Duration::from_millis(*millis),
        ))
    }

    fn known_peer(&self, peer: NodeId) -> Vec<SocketAddr> {
        self.peers
            .get(peer.as_bytes())
            .map(|state| state.known.iter().filter_map(|a| a.parse().ok()).collect())
            .unwrap_or_default()
    }

    fn record_success(&mut self, peer: NodeId, addr: SocketAddr, at: SystemTime) {
        let millis = at
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        self.peer_mut(peer).last_good = Some((addr.to_string(), millis));
    }

    fn set_known_peer(&mut self, peer: NodeId, addrs: &[SocketAddr]) {
        self.peer_mut(peer).known = addrs.iter().map(SocketAddr::to_string).collect();
    }

    fn take_seq(&mut self) -> Result<u64, StateError> {
        let seq = self.next_seq;
        self.next_seq = seq.checked_add(1).ok_or(StateError::SeqExhausted)?;
        Ok(seq)
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// State kept only in memory. For tests and nodes that do not need durability.
#[derive(Default)]
pub struct MemoryStateStore {
    data: Mutex<Option<StateData>>,
}

impl MemoryStateStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn with<R>(&self, f: impl FnOnce(&mut StateData) -> R) -> R {
        f(lock(&self.data).get_or_insert_with(StateData::new))
    }
}

impl StateStore for MemoryStateStore {
    fn next_seq(&self) -> Result<u64, StateError> {
        self.with(StateData::take_seq)
    }

    fn last_known_good(&self, peer: NodeId) -> Option<(SocketAddr, SystemTime)> {
        self.with(|d| d.last_known_good(peer))
    }

    fn record_success(
        &self,
        peer: NodeId,
        addr: SocketAddr,
        at: SystemTime,
    ) -> Result<(), StateError> {
        self.with(|d| d.record_success(peer, addr, at));
        Ok(())
    }

    fn known_peer(&self, peer: NodeId) -> Vec<SocketAddr> {
        self.with(|d| d.known_peer(peer))
    }

    fn set_known_peer(&self, peer: NodeId, addrs: Vec<SocketAddr>) -> Result<(), StateError> {
        self.with(|d| d.set_known_peer(peer, &addrs));
        Ok(())
    }

    fn flush(&self) -> Result<(), StateError> {
        Ok(())
    }
}

/// State persisted in a `0600` file.
pub struct FileStateStore {
    path: PathBuf,
    data: Mutex<StateData>,
}

impl FileStateStore {
    /// Open the state file, creating it (with sequence 1) if it does not exist.
    ///
    /// Fails if the file is damaged, has a newer schema, or is readable by other users;
    /// it never resets existing state.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, StateError> {
        let path = path.into();
        let data = match File::open(&path) {
            Ok(file) => read_state(&path, file)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let data = StateData::new();
                write_state(&path, &data)?;
                data
            }
            Err(error) => return Err(error.into()),
        };
        Ok(Self {
            path,
            data: Mutex::new(data),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Apply `change` and persist; on failure the in-memory state is rolled back.
    fn update<R>(
        &self,
        change: impl FnOnce(&mut StateData) -> Result<R, StateError>,
    ) -> Result<R, StateError> {
        let mut guard = lock(&self.data);
        let mut next = guard.clone();
        let result = change(&mut next)?;
        write_state(&self.path, &next)?;
        *guard = next;
        Ok(result)
    }
}

impl StateStore for FileStateStore {
    fn next_seq(&self) -> Result<u64, StateError> {
        self.update(StateData::take_seq)
    }

    fn last_known_good(&self, peer: NodeId) -> Option<(SocketAddr, SystemTime)> {
        lock(&self.data).last_known_good(peer)
    }

    fn record_success(
        &self,
        peer: NodeId,
        addr: SocketAddr,
        at: SystemTime,
    ) -> Result<(), StateError> {
        self.update(|d| {
            d.record_success(peer, addr, at);
            Ok(())
        })
    }

    fn known_peer(&self, peer: NodeId) -> Vec<SocketAddr> {
        lock(&self.data).known_peer(peer)
    }

    fn set_known_peer(&self, peer: NodeId, addrs: Vec<SocketAddr>) -> Result<(), StateError> {
        self.update(|d| {
            d.set_known_peer(peer, &addrs);
            Ok(())
        })
    }

    fn flush(&self) -> Result<(), StateError> {
        let guard = lock(&self.data);
        write_state(&self.path, &guard)
    }
}

fn read_state(path: &Path, mut file: File) -> Result<StateData, StateError> {
    let meta = file.metadata()?;
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(StateError::InsecurePermissions(path.to_owned(), mode));
    }
    if meta.len() > MAX_FILE_LEN {
        return Err(StateError::Corrupt(path.to_owned(), "file too large"));
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    let corrupt = |why| StateError::Corrupt(path.to_owned(), why);
    if bytes.len() < HEADER_LEN || &bytes[..MAGIC.len()] != MAGIC {
        return Err(corrupt("bad header"));
    }
    let (header, payload) = bytes.split_at(HEADER_LEN);
    if Sha256::digest(payload).as_slice() != &header[MAGIC.len()..] {
        return Err(corrupt("checksum mismatch"));
    }
    let (data, rest): (StateData, _) =
        postcard::take_from_bytes(payload).map_err(|_| corrupt("undecodable payload"))?;
    if !rest.is_empty() {
        return Err(corrupt("trailing bytes"));
    }
    if data.schema != SCHEMA_VERSION {
        return Err(StateError::UnsupportedSchema(path.to_owned(), data.schema));
    }
    Ok(data)
}

fn write_state(path: &Path, data: &StateData) -> Result<(), StateError> {
    let payload = postcard::to_allocvec(data)
        .map_err(|_| StateError::Corrupt(path.to_owned(), "cannot encode state"))?;
    let mut bytes = Vec::with_capacity(HEADER_LEN + payload.len());
    bytes.extend_from_slice(MAGIC);
    bytes.extend_from_slice(&Sha256::digest(&payload));
    bytes.extend_from_slice(&payload);

    let mut tmp_name = path.as_os_str().to_owned();
    tmp_name.push(".tmp");
    let tmp = PathBuf::from(tmp_name);
    let result = (|| -> io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        // `mode` only applies to newly created files; fix a pre-existing temp file.
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)?;
        // Persist the rename itself.
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        File::open(parent)?.sync_all()
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    Ok(result?)
}

#[cfg(test)]
mod tests {
    use std::{collections::HashSet, thread};

    use super::*;

    fn id(n: u8) -> NodeId {
        NodeId::from_bytes([n; 32])
    }

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn dir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "qorynth-state-{}-{:?}",
            std::process::id(),
            std::time::Instant::now()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn seq_continues_after_reopen() {
        let dir = dir();
        let path = dir.join("state");
        let store = FileStateStore::open(&path).unwrap();
        assert_eq!(store.next_seq().unwrap(), 1);
        assert_eq!(store.next_seq().unwrap(), 2);
        drop(store);
        let store = FileStateStore::open(&path).unwrap();
        assert_eq!(store.next_seq().unwrap(), 3);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn peer_state_survives_reopen() {
        let dir = dir();
        let path = dir.join("state");
        let store = FileStateStore::open(&path).unwrap();
        let at = UNIX_EPOCH + Duration::from_millis(1_700_000_000_123);
        store.record_success(id(1), addr("[::1]:9000"), at).unwrap();
        store
            .set_known_peer(id(2), vec![addr("10.0.0.1:1"), addr("10.0.0.2:2")])
            .unwrap();
        store.flush().unwrap();
        let store = FileStateStore::open(&path).unwrap();
        assert_eq!(store.last_known_good(id(1)), Some((addr("[::1]:9000"), at)));
        assert_eq!(store.last_known_good(id(2)), None);
        assert_eq!(
            store.known_peer(id(2)),
            vec![addr("10.0.0.1:1"), addr("10.0.0.2:2")]
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn file_mode_is_0600_and_no_temp_left() {
        let dir = dir();
        let path = dir.join("state");
        let store = FileStateStore::open(&path).unwrap();
        store.next_seq().unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let names: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names.len(), 1, "{names:?}");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn open_rejects_loose_permissions() {
        let dir = dir();
        let path = dir.join("state");
        drop(FileStateStore::open(&path).unwrap());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            FileStateStore::open(&path),
            Err(StateError::InsecurePermissions(..))
        ));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn corrupt_file_is_an_error_and_is_not_overwritten() {
        let dir = dir();
        let path = dir.join("state");
        let store = FileStateStore::open(&path).unwrap();
        store.next_seq().unwrap();
        drop(store);
        let original = fs::read(&path).unwrap();

        // Flip a payload byte, truncate, and replace with garbage.
        let mut flipped = original.clone();
        let last = flipped.len() - 1;
        flipped[last] ^= 0xff;
        let cases = [
            flipped,
            original[..original.len() - 3].to_vec(),
            b"garbage".to_vec(),
            Vec::new(),
        ];
        for bad in cases {
            fs::write(&path, &bad).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            assert!(
                matches!(FileStateStore::open(&path), Err(StateError::Corrupt(..))),
                "{bad:?}"
            );
            assert_eq!(fs::read(&path).unwrap(), bad, "must not be rewritten");
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn concurrent_callers_never_get_duplicate_seq() {
        let dir = dir();
        let store = Arc::new(FileStateStore::open(dir.join("state")).unwrap());
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let store = store.clone();
                thread::spawn(move || {
                    (0..25)
                        .map(|_| store.next_seq().unwrap())
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        let mut seen = HashSet::new();
        for handle in handles {
            for seq in handle.join().unwrap() {
                assert!(seen.insert(seq), "duplicate seq {seq}");
            }
        }
        assert_eq!(seen.len(), 200);
        assert_eq!(seen.iter().max(), Some(&200));
        assert_eq!(store.next_seq().unwrap(), 201);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn store_seq_adapter_is_strictly_increasing() {
        let store: Arc<dyn StateStore> = Arc::new(MemoryStateStore::new());
        let source = StoreSeq(store);
        assert_eq!(source.try_next_seq(), Some(1));
        assert_eq!(source.next_seq(), 2);
    }
}
