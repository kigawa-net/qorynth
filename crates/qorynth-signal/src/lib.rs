//! Library entry point for the signaling service.

pub mod rate_limit;
pub mod registry;
pub mod server;
pub mod subscribers;
pub mod sync;

pub use rate_limit::{RateLimitConfig, RateLimiter};
pub use registry::{ApplyError, ApplyOutcome, RecordStore, StoredRecord, VerifiedRecord};
pub use server::{SignalConfig, SignalError, SignalServer};
pub use subscribers::Subscribers;
pub use sync::{SyncConfig, SyncControl, SyncMesh};

/// Entry point reserved for the M2 signaling service.
pub fn run() {
    // M2 binary entrypoint (argument parsing and `SignalServer::run` wiring).
    //
    // The phase-2 authentication checks are already enforced elsewhere, so this
    // stub keeps no open TODO:
    // - the verified mTLS peer ID is matched against the Register record's node ID
    //   in `server::process` (rejects with `IdentityMismatch`);
    // - the certificate SAN URI's cluster and role are validated by
    //   `qorynth_node::authorizer::SnapshotAuthorizer` (cluster pin + registered
    //   role match) before the handshake completes.
}
