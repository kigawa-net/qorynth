//! Loading a public cluster package and deriving transport settings from it.

use std::{path::Path, sync::Arc, time::Duration};

use qorynth_pki::PkiError;
use qorynth_proto::{
    NodeId,
    auth::{AuthError, CertRole, ClusterPackage},
};
use qorynth_transport::{Alpn, PeerAuthorizer, PeerEndpointConfig, TransportError};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use thiserror::Error;

use crate::authorizer::SnapshotAuthorizer;

/// Errors from reading a cluster package or building transport settings from it.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ClusterError {
    #[error("cannot read cluster package {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid cluster package: {0}")]
    Package(#[from] AuthError),
    #[error("cluster package has no intermediate for role {0}")]
    MissingIntermediate(CertRole),
    #[error("cluster package certificate is invalid: {0}")]
    Certificate(#[from] PkiError),
    #[error("transport configuration failed: {0}")]
    Transport(#[from] TransportError),
}

/// A cluster package loaded from disk.
#[derive(Clone, Debug)]
pub struct ClusterFile {
    package: ClusterPackage,
}

impl ClusterFile {
    pub fn load(path: impl AsRef<Path>) -> Result<Self, ClusterError> {
        let path = path.as_ref();
        let bytes = std::fs::read(path).map_err(|source| ClusterError::Io {
            path: path.display().to_string(),
            source,
        })?;
        Ok(Self {
            package: ClusterPackage::decode(&bytes)?,
        })
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ClusterError> {
        Ok(Self {
            package: ClusterPackage::decode(bytes)?,
        })
    }

    /// Load a package and require valid root signatures over genesis and snapshot.
    pub fn load_verified(path: impl AsRef<Path>) -> Result<Self, ClusterError> {
        let file = Self::load(path)?;
        file.verify_genesis()?;
        file.verify_snapshot_signature()?;
        Ok(file)
    }

    /// Decode a package and require valid root signatures over genesis and snapshot.
    pub fn from_bytes_verified(bytes: &[u8]) -> Result<Self, ClusterError> {
        let file = Self::from_bytes(bytes)?;
        file.verify_genesis()?;
        file.verify_snapshot_signature()?;
        Ok(file)
    }

    /// Verify the genesis signature when present; report [`AuthError::MissingGenesis`] if not.
    pub fn verify_genesis(&self) -> Result<(), ClusterError> {
        self.package
            .verify_genesis()
            .map(|_| ())
            .map_err(ClusterError::Package)
    }

    /// Verify the snapshot signature; report if missing or stale.
    pub fn verify_snapshot_signature(&self) -> Result<(), ClusterError> {
        self.package
            .verify_snapshot_signature()
            .map(|_| ())
            .map_err(ClusterError::Package)
    }

    pub fn package(&self) -> &ClusterPackage {
        &self.package
    }

    pub fn cluster_name(&self) -> &str {
        self.package.cluster.as_str()
    }

    /// DER of the role-specific intermediate that must be presented after the leaf.
    pub fn intermediate(&self, role: CertRole) -> Result<CertificateDer<'static>, ClusterError> {
        self.package
            .intermediate(role)
            .map(|der| CertificateDer::from(der.to_vec()))
            .ok_or(ClusterError::MissingIntermediate(role))
    }

    /// Build the authorizer that enforces this package's snapshot and pinned CAs.
    pub fn authorizer(&self) -> Result<Arc<SnapshotAuthorizer>, ClusterError> {
        let root = CertificateDer::from(self.package.root_der.clone());
        let pinned = self.intermediate(CertRole::Node)?;
        Ok(Arc::new(SnapshotAuthorizer::new(
            root,
            pinned,
            Arc::new(std::sync::RwLock::new(self.package.snapshot.clone())),
        )))
    }

    /// Build an endpoint config for a node identity whose leaf uses this cluster's CA.
    ///
    /// `leaf` must be the node's leaf certificate; the matching node intermediate from the
    /// package is appended. Authorization comes from the package snapshot, not a static set.
    pub fn endpoint_config(
        &self,
        leaf: CertificateDer<'static>,
        private_key: PrivateKeyDer<'static>,
        handshake_timeout: Duration,
    ) -> Result<PeerEndpointConfig, ClusterError> {
        let authorizer = self.authorizer()?;
        self.endpoint_config_with(leaf, private_key, handshake_timeout, Alpn::P2p, authorizer)
    }

    /// Build an endpoint config for `alpn` that shares one authorizer with other endpoints.
    ///
    /// The caller owns the authorizer (for example to republish snapshots into it), while
    /// the endpoint only borrows authorization decisions from it.
    pub fn endpoint_config_with(
        &self,
        leaf: CertificateDer<'static>,
        private_key: PrivateKeyDer<'static>,
        handshake_timeout: Duration,
        alpn: Alpn,
        authorizer: Arc<SnapshotAuthorizer>,
    ) -> Result<PeerEndpointConfig, ClusterError> {
        let mut chain = vec![leaf];
        chain.push(self.intermediate(CertRole::Node)?);
        let authorizer: Arc<dyn PeerAuthorizer> = authorizer;
        let config = PeerEndpointConfig::new(
            CertificateDer::from(self.package.root_der.clone()),
            chain,
            private_key,
            Vec::<NodeId>::new(),
            handshake_timeout,
        )?
        .with_alpns([alpn])?
        .with_authorizer(authorizer);
        Ok(config)
    }
}
