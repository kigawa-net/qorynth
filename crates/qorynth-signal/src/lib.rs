//! Library entry point for the signaling service.

pub mod registry;

pub use registry::{ApplyError, ApplyOutcome, RecordStore, StoredRecord, VerifiedRecord};

/// Entry point reserved for the M2 signaling service.
pub fn run() {
    // TODO(M2): Match the verified mTLS peer ID against the Register record's node ID.
    // TODO(phase 2): Validate the certificate SAN URI's cluster and role.
}
