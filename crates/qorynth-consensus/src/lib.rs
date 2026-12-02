//! Membership consensus for Qorynth.
//!
//! Openraft's error types are large by design; the public API mirrors them so callers can
//! inspect the Raft error kind.
#![allow(clippy::result_large_err)]
//!
//! The registry state machine turns committed [`MembershipCommand`](types::MembershipCommand)
//! entries into an [`AuthorizationSnapshot`](qorynth_proto::auth::AuthorizationSnapshot) that
//! the transport authorizer can consume.
//!
//! The current storage and network are in-memory: one process, tests, and evaluation. A redb
//! log store and QUIC RPC will replace them for deployment.

pub mod network;
pub mod node;
pub mod registry;
pub mod store;
pub mod store_redb;
pub mod types;

pub use network::RegistryNetwork;
pub use node::{ConsensusError, MembershipNode, SnapshotSource};
pub use registry::AuthRegistry;
pub use store::MemoryStore;
pub use store_redb::RedbStore;
pub use types::{MembershipCommand, MembershipResponse, TypeConfig};
