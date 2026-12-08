//! Certificate identities and committed authorization data.

use std::{fmt, str::FromStr};

use ring::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
use rustls::pki_types::CertificateDer;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::{
    NodeId, Role,
    signed::{P256_SPKI_PREFIX, RecordSigner},
};

pub const JOIN_REQUEST_DOMAIN: &[u8] = b"qorynth/join-request/v1";
pub const ISSUE_APPROVAL_DOMAIN: &[u8] = b"qorynth/issue-approval/v1";
pub const REGISTER_APPROVAL_DOMAIN: &[u8] = b"qorynth/register-approval/v1";
pub const SNAPSHOT_DOMAIN: &[u8] = b"qorynth/snapshot/v1";

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CertRole {
    Node,
    Seal,
    Signal,
    Bao,
    Admin,
}

impl CertRole {
    pub const ALL: [Self; 5] = [Self::Node, Self::Seal, Self::Signal, Self::Bao, Self::Admin];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Node => "node",
            Self::Seal => "seal",
            Self::Signal => "signal",
            Self::Bao => "bao",
            Self::Admin => "admin",
        }
    }
}

impl fmt::Display for CertRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CertRole {
    type Err = AuthError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "node" => Ok(Self::Node),
            "seal" => Ok(Self::Seal),
            "signal" => Ok(Self::Signal),
            "bao" => Ok(Self::Bao),
            "admin" => Ok(Self::Admin),
            _ => Err(AuthError::InvalidRole),
        }
    }
}

impl From<Role> for CertRole {
    fn from(role: Role) -> Self {
        match role {
            Role::Node => Self::Node,
            Role::Seal => Self::Seal,
            Role::Signal => Self::Signal,
        }
    }
}

impl TryFrom<CertRole> for Role {
    type Error = AuthError;

    fn try_from(role: CertRole) -> Result<Self, Self::Error> {
        match role {
            CertRole::Node => Ok(Self::Node),
            CertRole::Seal => Ok(Self::Seal),
            CertRole::Signal => Ok(Self::Signal),
            CertRole::Bao | CertRole::Admin => Err(AuthError::UnsupportedWireRole),
        }
    }
}

/// A 1–63 byte lowercase ASCII label with alphanumeric endpoints.
#[derive(Clone, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(try_from = "String")]
pub struct ClusterId(String);

impl ClusterId {
    pub fn new(value: impl Into<String>) -> Result<Self, AuthError> {
        let value = value.into();
        let bytes = value.as_bytes();
        let alphanumeric = |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit();
        if (1..=63).contains(&bytes.len())
            && bytes.first().is_some_and(alphanumeric)
            && bytes.last().is_some_and(alphanumeric)
            && bytes.iter().all(|b| alphanumeric(b) || *b == b'-')
        {
            Ok(Self(value))
        } else {
            Err(AuthError::InvalidCluster)
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ClusterId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl TryFrom<String> for ClusterId {
    type Error = AuthError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl FromStr for ClusterId {
    type Err = AuthError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::new(value)
    }
}

/// SHA-256 of the complete DER-encoded leaf certificate.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
pub struct CertFingerprint(pub [u8; 32]);

impl CertFingerprint {
    pub fn from_der(der: &[u8]) -> Self {
        Self(Sha256::digest(der).into())
    }
}

impl fmt::Display for CertFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum MemberStatus {
    Active,
    Revoked,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct AuthorizationEntry {
    pub node_id: NodeId,
    pub role: CertRole,
    pub status: MemberStatus,
    pub fingerprint: CertFingerprint,
    pub not_after_epoch_secs: u64,
    /// UTC Unix timestamp in seconds.
    pub added_at: u64,
    pub log_id: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct AuthorizationSnapshot {
    pub cluster: ClusterId,
    pub log_id: u64,
    pub entries: Vec<AuthorizationEntry>,
    pub issued_at_epoch_secs: u64,
}

impl AuthorizationSnapshot {
    /// Return the latest entry for an ID, including revoked entries.
    pub fn get(&self, node_id: &NodeId) -> Option<&AuthorizationEntry> {
        self.entries
            .iter()
            .filter(|entry| &entry.node_id == node_id)
            .max_by_key(|entry| entry.log_id)
    }

    pub fn by_fingerprint(&self, fingerprint: &CertFingerprint) -> Option<&AuthorizationEntry> {
        self.entries
            .iter()
            .filter(|entry| &entry.fingerprint == fingerprint)
            .max_by_key(|entry| entry.log_id)
    }

    /// Filter by status. The caller is responsible for checking expiry.
    pub fn active_entries(&self) -> impl Iterator<Item = &AuthorizationEntry> {
        self.entries
            .iter()
            .filter(|entry| entry.status == MemberStatus::Active)
    }
}

/// Current version of the on-disk cluster package format.
pub const CLUSTER_PACKAGE_VERSION: u32 = 3;

const GENESIS_DOMAIN: &[u8] = b"qorynth/cluster-genesis/v1";

/// One role-specific intermediate CA certificate in a cluster package.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct IntermediateRef {
    pub role: CertRole,
    /// DER-encoded intermediate CA certificate.
    pub der: Vec<u8>,
}

/// Portable cluster trust and authorization document.
///
/// The package is public data: the root and intermediate certificates, the current
/// authorization snapshot, and the format version. Private keys never belong in it.
/// The immutable genesis fields of a cluster package.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ClusterGenesis {
    pub cluster: ClusterId,
    pub root: NodeId,
    pub root_der: Vec<u8>,
    pub intermediates: Vec<IntermediateRef>,
}

/// A root-signed commitment to [`ClusterGenesis`].
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SignedGenesis {
    /// The exact postcard bytes of `ClusterGenesis`.
    pub body: Vec<u8>,
    /// The root CA's DER SubjectPublicKeyInfo.
    pub spki: Vec<u8>,
    pub signature: Vec<u8>,
}

/// A root-signed commitment to the current [`AuthorizationSnapshot`].
///
/// The snapshot changes on every membership mutation, so unlike the genesis signature this
/// one is re-issued by the root key holder on each change. It authenticates the out-of-band
/// package file; runtime agreement is still protected by Raft consensus.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SignedSnapshot {
    /// The exact postcard bytes of `AuthorizationSnapshot`.
    pub body: Vec<u8>,
    /// The root CA's DER SubjectPublicKeyInfo.
    pub spki: Vec<u8>,
    pub signature: Vec<u8>,
}

/// Portable cluster trust and authorization document.
///
/// The package is public data: the root and intermediate certificates, the current
/// authorization snapshot, and the format version. Private keys never belong in it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ClusterPackage {
    pub version: u32,
    pub cluster: ClusterId,
    pub root_der: Vec<u8>,
    pub intermediates: Vec<IntermediateRef>,
    pub snapshot: AuthorizationSnapshot,
    /// Optional root signature over the immutable genesis fields.
    pub genesis: Option<SignedGenesis>,
    /// Optional root signature over the current snapshot. Re-issued on every mutation.
    pub snapshot_signature: Option<SignedSnapshot>,
}

impl ClusterPackage {
    /// Build a package after checking that the cluster ID and role set are consistent.
    pub fn new(
        cluster: ClusterId,
        root_der: Vec<u8>,
        intermediates: Vec<IntermediateRef>,
        snapshot: AuthorizationSnapshot,
    ) -> Result<Self, AuthError> {
        let mut seen = Vec::new();
        for intermediate in &intermediates {
            if seen.contains(&intermediate.role) {
                return Err(AuthError::InvalidPackage);
            }
            seen.push(intermediate.role);
        }
        if root_der.is_empty() || snapshot.cluster != cluster {
            return Err(AuthError::InvalidPackage);
        }
        Ok(Self {
            version: CLUSTER_PACKAGE_VERSION,
            cluster,
            root_der,
            intermediates,
            snapshot,
            genesis: None,
            snapshot_signature: None,
        })
    }

    /// The immutable fields covered by the genesis signature.
    pub fn genesis_body(&self) -> Result<ClusterGenesis, AuthError> {
        let root = NodeId::from_certificate(&CertificateDer::from(self.root_der.clone()))
            .map_err(|_| AuthError::InvalidGenesis)?;
        Ok(ClusterGenesis {
            cluster: self.cluster.clone(),
            root,
            root_der: self.root_der.clone(),
            intermediates: self.intermediates.clone(),
        })
    }

    /// Sign the immutable genesis fields with the root CA key.
    pub fn sign_genesis(&mut self, signer: &dyn RecordSigner) -> Result<(), AuthError> {
        let body = self.genesis_body()?;
        if NodeId::from_spki(signer.spki_der()) != body.root {
            return Err(AuthError::InvalidGenesis);
        }
        let bytes = postcard::to_allocvec(&body).map_err(|_| AuthError::InvalidPackage)?;
        let message = [GENESIS_DOMAIN, b"\0", bytes.as_slice()].concat();
        let signature = signer
            .sign(&message)
            .map_err(|error| AuthError::Signing(error.to_string()))?;
        self.genesis = Some(SignedGenesis {
            body: bytes,
            spki: signer.spki_der().to_vec(),
            signature,
        });
        Ok(())
    }

    /// Verify the genesis signature and that it matches this package's immutable fields.
    pub fn verify_genesis(&self) -> Result<ClusterGenesis, AuthError> {
        let signed = self.genesis.as_ref().ok_or(AuthError::MissingGenesis)?;
        let point = signed
            .spki
            .strip_prefix(P256_SPKI_PREFIX)
            .filter(|point| point.len() == 65)
            .ok_or(AuthError::InvalidGenesis)?;
        let message = [GENESIS_DOMAIN, b"\0", signed.body.as_slice()].concat();
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, point)
            .verify(&message, &signed.signature)
            .map_err(|_| AuthError::InvalidGenesis)?;
        let body: ClusterGenesis =
            postcard::from_bytes(&signed.body).map_err(|_| AuthError::InvalidGenesis)?;
        let expected = self.genesis_body()?;
        if body != expected || NodeId::from_spki(&signed.spki) != expected.root {
            return Err(AuthError::InvalidGenesis);
        }
        Ok(body)
    }

    /// Sign the current snapshot with the root CA key. Call after every mutation so the
    /// distributed package file stays authenticated.
    pub fn sign_snapshot(&mut self, signer: &dyn RecordSigner) -> Result<(), AuthError> {
        let root = self.genesis_body()?.root;
        if NodeId::from_spki(signer.spki_der()) != root {
            return Err(AuthError::InvalidSnapshotSignature);
        }
        let bytes = postcard::to_allocvec(&self.snapshot).map_err(|_| AuthError::InvalidPackage)?;
        let message = [SNAPSHOT_DOMAIN, b"\0", bytes.as_slice()].concat();
        let signature = signer
            .sign(&message)
            .map_err(|error| AuthError::Signing(error.to_string()))?;
        self.snapshot_signature = Some(SignedSnapshot {
            body: bytes,
            spki: signer.spki_der().to_vec(),
            signature,
        });
        Ok(())
    }

    /// Verify the snapshot signature and that it covers the current snapshot.
    pub fn verify_snapshot_signature(&self) -> Result<AuthorizationSnapshot, AuthError> {
        let signed = self
            .snapshot_signature
            .as_ref()
            .ok_or(AuthError::MissingSnapshotSignature)?;
        let point = signed
            .spki
            .strip_prefix(P256_SPKI_PREFIX)
            .filter(|point| point.len() == 65)
            .ok_or(AuthError::InvalidSnapshotSignature)?;
        let message = [SNAPSHOT_DOMAIN, b"\0", signed.body.as_slice()].concat();
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, point)
            .verify(&message, &signed.signature)
            .map_err(|_| AuthError::InvalidSnapshotSignature)?;
        let body: AuthorizationSnapshot =
            postcard::from_bytes(&signed.body).map_err(|_| AuthError::InvalidSnapshotSignature)?;
        let root = self.genesis_body()?.root;
        if body != self.snapshot || NodeId::from_spki(&signed.spki) != root {
            return Err(AuthError::InvalidSnapshotSignature);
        }
        Ok(body)
    }

    pub fn intermediate(&self, role: CertRole) -> Option<&[u8]> {
        self.intermediates
            .iter()
            .find(|intermediate| intermediate.role == role)
            .map(|intermediate| intermediate.der.as_slice())
    }

    pub fn encode(&self) -> Result<Vec<u8>, AuthError> {
        postcard::to_allocvec(self).map_err(|_| AuthError::InvalidPackage)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, AuthError> {
        let package: Self = postcard::from_bytes(bytes).map_err(|_| AuthError::InvalidPackage)?;
        if package.version != CLUSTER_PACKAGE_VERSION || package.snapshot.cluster != package.cluster
        {
            return Err(AuthError::InvalidPackage);
        }
        Ok(package)
    }
}

/// A candidate's request to join a cluster.
///
/// Signed with the candidate's own key, which also proves possession of the key being
/// registered. The operator verifies the request, issues a leaf, and records the entry.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct JoinRequestBody {
    pub cluster: ClusterId,
    pub role: CertRole,
    /// DER SubjectPublicKeyInfo of the candidate's key.
    pub spki: Vec<u8>,
    /// Fresh random value chosen by the candidate.
    pub nonce: [u8; 16],
    pub requested_at_epoch_secs: u64,
}

/// A signed [`JoinRequestBody`] with the exact postcard bytes covered by the signature.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SignedJoinRequest {
    /// The exact postcard bytes of `JoinRequestBody`.
    pub body: Vec<u8>,
    /// The candidate's DER SubjectPublicKeyInfo.
    pub spki: Vec<u8>,
    pub signature: Vec<u8>,
}

impl SignedJoinRequest {
    pub fn encode(&self) -> Result<Vec<u8>, crate::signed::SignatureError> {
        Ok(postcard::to_allocvec(self)?)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, crate::signed::SignatureError> {
        Ok(postcard::from_bytes(bytes)?)
    }
}

/// Sign a join request. The signer must hold the key named by `body.spki`.
pub fn sign_join_request(
    body: &JoinRequestBody,
    signer: &dyn RecordSigner,
) -> Result<SignedJoinRequest, crate::signed::SignatureError> {
    let bytes = postcard::to_allocvec(body)?;
    let sender = NodeId::from_spki(&body.spki);
    let (spki, signature) = crate::signed::sign_body(JOIN_REQUEST_DOMAIN, &bytes, sender, signer)?;
    Ok(SignedJoinRequest {
        body: bytes,
        spki,
        signature,
    })
}

/// Verify the signature and bind the decoded request to the signing key.
pub fn verify_join_request(
    request: &SignedJoinRequest,
) -> Result<JoinRequestBody, crate::signed::SignatureError> {
    crate::signed::verify_body(
        JOIN_REQUEST_DOMAIN,
        &request.body,
        &request.spki,
        &request.signature,
        |body: &JoinRequestBody| NodeId::from_spki(&body.spki),
    )
}

pub fn san_uri(cluster: &ClusterId, role: CertRole, node_id: &NodeId) -> String {
    format!("qorynth://{cluster}/{role}/{node_id}")
}

pub fn parse_san_uri(uri: &str) -> Result<(NodeId, CertRole, ClusterId), AuthError> {
    let mut parts = uri
        .strip_prefix("qorynth://")
        .ok_or(AuthError::InvalidSan)?
        .split('/');
    let (Some(cluster), Some(role), Some(id), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(AuthError::InvalidSan);
    };
    Ok((parse_node_id(id)?, role.parse()?, cluster.parse()?))
}

pub fn parse_node_id(id: &str) -> Result<NodeId, AuthError> {
    fn digit(value: u8) -> Result<u8, AuthError> {
        match value {
            b'0'..=b'9' => Ok(value - b'0'),
            b'a'..=b'f' => Ok(value - b'a' + 10),
            _ => Err(AuthError::InvalidNodeId),
        }
    }

    if id.len() != 64 {
        return Err(AuthError::InvalidNodeId);
    }
    let mut bytes = [0; 32];
    let (pairs, empty) = id.as_bytes().as_chunks::<2>();
    debug_assert!(empty.is_empty(), "length is checked above");
    for (byte, pair) in bytes.iter_mut().zip(pairs) {
        *byte = (digit(pair[0])? << 4) | digit(pair[1])?;
    }
    Ok(NodeId::from_bytes(bytes))
}

#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum AuthError {
    #[error("invalid cluster ID")]
    InvalidCluster,
    #[error("invalid certificate role")]
    InvalidRole,
    #[error("certificate role has no wire role")]
    UnsupportedWireRole,
    #[error("invalid certificate SAN URI")]
    InvalidSan,
    #[error("node ID must be 64 lowercase hexadecimal digits")]
    InvalidNodeId,
    #[error("invalid cluster package")]
    InvalidPackage,
    #[error("cluster package has no genesis signature")]
    MissingGenesis,
    #[error("cluster genesis signature is invalid")]
    InvalidGenesis,
    #[error("cluster package has no snapshot signature")]
    MissingSnapshotSignature,
    #[error("cluster snapshot signature is invalid")]
    InvalidSnapshotSignature,
    #[error("cannot sign cluster genesis: {0}")]
    Signing(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn san_uri_round_trips_all_roles() {
        let cluster = ClusterId::new("cluster-01").unwrap();
        let id = NodeId::from_bytes([0xab; 32]);
        for role in CertRole::ALL {
            let uri = san_uri(&cluster, role, &id);
            assert_eq!(
                uri,
                format!("qorynth://cluster-01/{role}/{}", "ab".repeat(32))
            );
            assert_eq!(parse_san_uri(&uri), Ok((id, role, cluster.clone())));
        }
    }

    #[test]
    fn rejects_noncanonical_san_uris_and_cluster_ids() {
        let id = "ab".repeat(32);
        for uri in [
            format!("https://cluster/node/{id}"),
            format!("Qorynth://cluster/node/{id}"),
            format!("qorynth://CLUSTER/node/{id}"),
            format!("qorynth://cluster:443/node/{id}"),
            format!("qorynth://user@cluster/node/{id}"),
            format!("qorynth://cluster/Node/{id}"),
            format!("qorynth://cluster/unknown/{id}"),
            format!("qorynth://cluster/node/{}", id.to_uppercase()),
            format!("qorynth://cluster/node/{}", &id[..62]),
            format!("qorynth://cluster/node/{}%62", &id[..63]),
            format!("qorynth://cluster/node/{id}/"),
            format!("qorynth://cluster/node/{id}?x"),
            format!("qorynth://cluster/node/{id}#x"),
        ] {
            assert!(parse_san_uri(&uri).is_err(), "{uri}");
        }
        for cluster in ["", "-a", "a-", "a.b", "a_b", "例", &"a".repeat(64)] {
            assert!(ClusterId::new(cluster).is_err());
            let encoded = postcard::to_allocvec(cluster).unwrap();
            assert!(postcard::from_bytes::<ClusterId>(&encoded).is_err());
        }
        let cluster = ClusterId::new("cluster").unwrap();
        assert_eq!(
            postcard::from_bytes::<ClusterId>(&postcard::to_allocvec(&cluster).unwrap()),
            Ok(cluster)
        );
    }

    #[test]
    fn snapshot_supports_renewal_and_revoked_entries() {
        let old = AuthorizationEntry {
            node_id: NodeId::from_bytes([1; 32]),
            role: CertRole::Node,
            status: MemberStatus::Active,
            fingerprint: CertFingerprint::from_der(b"old"),
            not_after_epoch_secs: 100,
            added_at: 1,
            log_id: 1,
        };
        let renewed = AuthorizationEntry {
            fingerprint: CertFingerprint::from_der(b"renewed"),
            log_id: 2,
            ..old.clone()
        };
        let revoked = AuthorizationEntry {
            node_id: NodeId::from_bytes([3; 32]),
            status: MemberStatus::Revoked,
            fingerprint: CertFingerprint::from_der(b"revoked"),
            log_id: 3,
            ..old.clone()
        };
        let snapshot = AuthorizationSnapshot {
            cluster: ClusterId::new("cluster").unwrap(),
            log_id: 3,
            entries: vec![renewed.clone(), revoked.clone(), old.clone()],
            issued_at_epoch_secs: 10,
        };
        assert_eq!(snapshot.get(&old.node_id), Some(&renewed));
        assert_eq!(snapshot.get(&revoked.node_id), Some(&revoked));
        assert_eq!(snapshot.get(&NodeId::from_bytes([0; 32])), None);
        assert_eq!(snapshot.by_fingerprint(&old.fingerprint), Some(&old));
        assert_eq!(
            snapshot.active_entries().collect::<Vec<_>>(),
            vec![&renewed, &old]
        );
    }

    #[test]
    fn certificate_roles_convert_without_changing_wire_roles() {
        for (wire, cert) in [
            (Role::Node, CertRole::Node),
            (Role::Seal, CertRole::Seal),
            (Role::Signal, CertRole::Signal),
        ] {
            assert_eq!(CertRole::from(wire), cert);
            assert_eq!(Role::try_from(cert), Ok(wire));
        }
        for role in [CertRole::Bao, CertRole::Admin] {
            assert_eq!(Role::try_from(role), Err(AuthError::UnsupportedWireRole));
        }
    }
    #[test]
    fn genesis_signature_round_trips_and_detects_tampering() {
        use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, PKCS_ECDSA_P256_SHA256};

        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("key");
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let certificate = params.self_signed(&key).expect("root certificate");
        let signer = crate::RingSigner::from_pkcs8(&key.serialize_der()).expect("signer");

        let cluster = ClusterId::new("signed-cluster").unwrap();
        let snapshot = AuthorizationSnapshot {
            cluster: cluster.clone(),
            log_id: 0,
            entries: Vec::new(),
            issued_at_epoch_secs: 0,
        };
        let mut package =
            ClusterPackage::new(cluster, certificate.der().to_vec(), Vec::new(), snapshot)
                .expect("package");
        assert_eq!(package.verify_genesis(), Err(AuthError::MissingGenesis));

        package.sign_genesis(&signer).expect("sign");
        let genesis = package.verify_genesis().expect("verify");
        assert_eq!(
            genesis.root,
            NodeId::from_certificate(&CertificateDer::from(package.root_der.clone())).unwrap()
        );

        // The signature covers immutable genesis fields.
        let mut changed_cluster = package.clone();
        changed_cluster.cluster = ClusterId::new("other-cluster").unwrap();
        assert_eq!(
            changed_cluster.verify_genesis(),
            Err(AuthError::InvalidGenesis)
        );

        let mut changed_root = package.clone();
        changed_root.root_der.push(0);
        assert_eq!(
            changed_root.verify_genesis(),
            Err(AuthError::InvalidGenesis)
        );

        let mut broken = package.clone();
        if let Some(genesis) = &mut broken.genesis {
            genesis.signature[0] ^= 0xff;
        }
        assert_eq!(broken.verify_genesis(), Err(AuthError::InvalidGenesis));
    }

    #[test]
    fn snapshot_signature_round_trips_and_detects_tampering() {
        use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, PKCS_ECDSA_P256_SHA256};

        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("key");
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let certificate = params.self_signed(&key).expect("root certificate");
        let signer = crate::RingSigner::from_pkcs8(&key.serialize_der()).expect("signer");

        let cluster = ClusterId::new("snapshot-cluster").unwrap();
        let snapshot = AuthorizationSnapshot {
            cluster: cluster.clone(),
            log_id: 0,
            entries: Vec::new(),
            issued_at_epoch_secs: 0,
        };
        let mut package =
            ClusterPackage::new(cluster, certificate.der().to_vec(), Vec::new(), snapshot)
                .expect("package");
        assert_eq!(
            package.verify_snapshot_signature(),
            Err(AuthError::MissingSnapshotSignature)
        );

        package.sign_snapshot(&signer).expect("sign");
        package.verify_snapshot_signature().expect("verify");

        // Mutating the snapshot without re-signing is detected.
        let mut unstamped = package.clone();
        unstamped.snapshot.log_id = 99;
        assert_eq!(
            unstamped.verify_snapshot_signature(),
            Err(AuthError::InvalidSnapshotSignature)
        );

        // A non-root key cannot sign.
        let other = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("key");
        let other_signer = crate::RingSigner::from_pkcs8(&other.serialize_der()).expect("signer");
        assert_eq!(
            package.sign_snapshot(&other_signer),
            Err(AuthError::InvalidSnapshotSignature)
        );
    }

    #[test]
    fn join_request_round_trips_and_detects_tampering() {
        use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256};

        use crate::signed::SignatureError;

        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("key");
        let signer = crate::RingSigner::from_pkcs8(&key.serialize_der()).expect("signer");
        let body = JoinRequestBody {
            cluster: ClusterId::new("join-cluster").unwrap(),
            role: CertRole::Node,
            spki: key.public_key_der(),
            nonce: [7; 16],
            requested_at_epoch_secs: 1_700_000_000,
        };
        let signed = sign_join_request(&body, &signer).expect("sign");
        assert_eq!(verify_join_request(&signed).expect("verify"), body);

        // The signature covers the whole body.
        let mut tampered: JoinRequestBody = postcard::from_bytes(&signed.body).unwrap();
        tampered.role = CertRole::Admin;
        let mut swapped = signed.clone();
        swapped.body = postcard::to_allocvec(&tampered).unwrap();
        assert!(matches!(
            verify_join_request(&swapped),
            Err(SignatureError::InvalidSignature)
        ));

        // A different key cannot claim this SPKI.
        let other = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("key");
        let other_signer = crate::RingSigner::from_pkcs8(&other.serialize_der()).expect("signer");
        assert!(matches!(
            sign_join_request(&body, &other_signer),
            Err(SignatureError::IdentityMismatch)
        ));
    }
}
