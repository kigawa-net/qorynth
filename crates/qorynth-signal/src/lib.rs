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
    // TODO(M2): Match the verified mTLS peer ID against the Register record's node ID.
    // TODO(phase 2): Validate the certificate SAN URI's cluster and role.
}
