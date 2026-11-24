use std::{collections::HashMap, time::Instant};

use thiserror::Error;

use crate::NodeId;

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum NonceError {
    #[error("nonce deadline has passed")]
    Expired,
    #[error("nonce is already in use by this sender")]
    Duplicate,
}

/// Tracks recently accepted nonces per sender until their monotonic deadline.
/// Call after signature, membership, recipient and sequence checks.
#[derive(Debug, Default)]
pub struct NonceCache {
    entries: HashMap<(NodeId, [u8; 16]), Instant>,
}

impl NonceCache {
    /// Use a locally validated deadline. A duplicate never extends its original deadline.
    pub fn check_and_insert(
        &mut self,
        sender: NodeId,
        nonce: [u8; 16],
        now: Instant,
        expires_at: Instant,
    ) -> Result<(), NonceError> {
        self.prune_expired(now);
        if expires_at <= now {
            return Err(NonceError::Expired);
        }
        match self.entries.entry((sender, nonce)) {
            std::collections::hash_map::Entry::Occupied(_) => Err(NonceError::Duplicate),
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(expires_at);
                Ok(())
            }
        }
    }

    pub fn prune_expired(&mut self, now: Instant) {
        self.entries.retain(|_, deadline| *deadline > now);
    }
}
