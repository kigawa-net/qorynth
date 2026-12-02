//! Pluggable authorization of handshake peers.
//!
//! The transport verifies the certificate chain and the pinned peer ID itself. Cluster
//! authorization (roles, certificate fingerprints, revocation) is supplied by the caller so
//! that the transport does not depend on the PKI or consensus crates.

use std::sync::Arc;

use qorynth_proto::auth::CertRole;
use rustls::pki_types::CertificateDer;

use crate::{PeerId, TransportError};

/// Identity and cluster role confirmed for one authenticated peer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuthorizedPeer {
    pub node_id: PeerId,
    pub role: CertRole,
}

/// Authorizes a peer certificate after the TLS chain has been validated.
///
/// Implementations receive the leaf and any intermediates presented by the peer. They must
/// reject peers that are not currently authorized and return the identity that the
/// certificate proves.
pub trait PeerAuthorizer: Send + Sync + std::fmt::Debug + 'static {
    fn authorize(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
    ) -> Result<AuthorizedPeer, TransportError>;
}

pub(crate) type SharedAuthorizer = Arc<dyn PeerAuthorizer>;
