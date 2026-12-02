//! Cluster authorization backed by the pinned certificate authorities and an
//! authorization snapshot produced by the membership state machine.

use std::{
    sync::{Arc, PoisonError, RwLock},
    time::{SystemTime, UNIX_EPOCH},
};

use qorynth_pki::verify_leaf_chain;
use qorynth_proto::{
    NodeId,
    auth::{AuthorizationSnapshot, CertFingerprint, MemberStatus},
};
use qorynth_transport::{AuthorizedPeer, PeerAuthorizer, TransportError};
use rustls::pki_types::{CertificateDer, UnixTime};

/// Authorizes peers whose leaf chains to the pinned intermediate and whose certificate
/// fingerprint is an active entry in the shared snapshot.
#[derive(Debug)]
pub struct SnapshotAuthorizer {
    root: CertificateDer<'static>,
    pinned_intermediate: CertificateDer<'static>,
    snapshot: Arc<RwLock<AuthorizationSnapshot>>,
}

impl SnapshotAuthorizer {
    pub fn new(
        root: CertificateDer<'static>,
        pinned_intermediate: CertificateDer<'static>,
        snapshot: Arc<RwLock<AuthorizationSnapshot>>,
    ) -> Self {
        Self {
            root,
            pinned_intermediate,
            snapshot,
        }
    }

    pub fn set_snapshot(&self, snapshot: AuthorizationSnapshot) {
        *self
            .snapshot
            .write()
            .unwrap_or_else(PoisonError::into_inner) = snapshot;
    }

    pub fn snapshot(&self) -> AuthorizationSnapshot {
        self.snapshot
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl PeerAuthorizer for SnapshotAuthorizer {
    fn authorize(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
    ) -> Result<AuthorizedPeer, TransportError> {
        let now = UnixTime::since_unix_epoch(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| denied("system clock is before the Unix epoch"))?,
        );
        let verified = verify_leaf_chain(
            leaf,
            intermediates,
            &self.root,
            &self.pinned_intermediate,
            None,
            now,
        )
        .map_err(|error| denied(&error.to_string()))?;

        let snapshot = self.snapshot.read().unwrap_or_else(PoisonError::into_inner);
        let entry = snapshot
            .by_fingerprint(&CertFingerprint::from_der(leaf))
            .ok_or_else(|| denied("certificate fingerprint is not registered"))?;
        if entry.status != MemberStatus::Active {
            return Err(denied("member is revoked"));
        }
        if entry.node_id != verified.node_id {
            return Err(denied("registered node ID does not match the certificate"));
        }
        if entry.role != verified.role {
            return Err(denied("registered role does not match the certificate"));
        }
        if entry.not_after_epoch_secs < now.as_secs() {
            return Err(denied("authorization entry has expired"));
        }
        Ok(AuthorizedPeer {
            node_id: verified.node_id,
            role: verified.role,
        })
    }
}

fn denied(reason: &str) -> TransportError {
    TransportError::Authorization(reason.to_owned())
}

/// The node identity of a certificate, for callers that build snapshots.
pub fn certificate_node_id(leaf: &CertificateDer<'_>) -> Result<NodeId, TransportError> {
    qorynth_proto::NodeId::from_certificate(leaf).map_err(TransportError::Tls)
}
