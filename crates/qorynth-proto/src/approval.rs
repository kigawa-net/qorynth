//! 3-of-5 terminal approval wire types (phase 3).
//!
//! Terminals approve cluster operations with WebAuthn assertions. Each node
//! verifies an [`ApprovalCert`] independently: the signaling and approval
//! services only relay bytes and are never trusted. See
//! `docs/seal-authentication.md` §5 for the full design.
//!
//! [`ApprovalChallenge::challenge_hash`] binds what is approved, which device
//! set approved it, where in Raft history it applies, and when it expires.

use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::{NodeId, auth::ClusterId};

/// Domain separator for [`ApprovalChallenge::challenge_hash`].
const CHALLENGE_DOMAIN: &[u8] = b"qorynth/approval-challenge/v1";

/// Current version of the approval wire format.
pub const APPROVAL_WIRE_VERSION: u32 = 1;

/// SHA-256 of a terminal credential's DER SubjectPublicKeyInfo.
#[derive(
    Clone, Copy, Debug, Default, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize,
)]
pub struct DeviceId([u8; 32]);

impl DeviceId {
    pub fn from_spki(spki_der: &[u8]) -> Self {
        Self(Sha256::digest(spki_der).into())
    }

    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl std::str::FromStr for DeviceId {
    type Err = ApprovalError;

    fn from_str(id: &str) -> Result<Self, Self::Err> {
        if id.len() != 64 {
            return Err(ApprovalError::InvalidDeviceId);
        }
        let mut bytes = [0; 32];
        for (byte, pair) in bytes.iter_mut().zip(id.as_bytes().chunks(2)) {
            let digit = |value: u8| match value {
                b'0'..=b'9' => Ok(value - b'0'),
                b'a'..=b'f' => Ok(value - b'a' + 10),
                _ => Err(ApprovalError::InvalidDeviceId),
            };
            *byte = (digit(pair[0])? << 4) | digit(pair[1])?;
        }
        Ok(Self::from_bytes(bytes))
    }
}

/// Approval strictness. Higher tiers need more distinct terminals.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum ApprovalTier {
    /// Locking and other refuse-direction actions: a single terminal.
    Lock,
    /// Temporary isolation and revocation: 2 of the device set.
    Isolate,
    /// Activation, additions, resharing: 3 of the device set.
    Activate,
    /// Trust changes (device set, trust anchors, key rotation): 4 of the
    /// device set, or the offline recovery keys instead.
    TrustChange,
}

impl ApprovalTier {
    pub const ALL: [Self; 4] = [Self::Lock, Self::Isolate, Self::Activate, Self::TrustChange];

    /// How many distinct valid terminal votes this tier needs.
    pub const fn threshold(self) -> u8 {
        match self {
            Self::Lock => 1,
            Self::Isolate => 2,
            Self::Activate => 3,
            Self::TrustChange => 4,
        }
    }
}

impl fmt::Display for ApprovalTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Lock => "lock",
            Self::Isolate => "isolate",
            Self::Activate => "activate",
            Self::TrustChange => "trust-change",
        };
        f.write_str(name)
    }
}

/// What an approval authorizes. `parameters` carries operation-specific bytes
/// (for example a new epoch); `target_ids` in the challenge carries the raw
/// 32-byte IDs the operation acts on.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum ApprovalOperation {
    /// Move the cluster toward `LOCKED` (Tier L).
    LockCluster,
    /// Temporarily isolate a terminal, node, seal, or Bao endpoint (Tier S).
    Suspend { target: [u8; 32] },
    /// Move the cluster toward `ACTIVE` (Tier A).
    ActivateCluster { epoch: u64 },
    /// Admit a cluster node (Tier A).
    AddNode { node: NodeId },
    /// Reshare threshold key material to a new epoch (Tier A).
    Reshare { epoch: u64 },
    /// Replace the device set itself (Tier D).
    UpdateDeviceSet { version: u64 },
    /// Rotate long-term key material (Tier D).
    RotateKey { key_version: u64 },
}

impl ApprovalOperation {
    /// The tier that must authorize this operation.
    pub const fn tier(&self) -> ApprovalTier {
        match self {
            Self::LockCluster => ApprovalTier::Lock,
            Self::Suspend { .. } => ApprovalTier::Isolate,
            Self::ActivateCluster { .. } | Self::AddNode { .. } | Self::Reshare { .. } => {
                ApprovalTier::Activate
            }
            Self::UpdateDeviceSet { .. } | Self::RotateKey { .. } => ApprovalTier::TrustChange,
        }
    }
}

/// The exact statement terminals sign. Serialized with postcard inside
/// [`ApprovalChallenge::challenge_hash`] so every byte is covered.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ApprovalChallenge {
    pub cluster: ClusterId,
    pub operation: ApprovalOperation,
    /// Operation-specific bytes, covered by the hash.
    pub parameters: Vec<u8>,
    /// Raw 32-byte IDs the operation acts on (node or device IDs).
    pub target_ids: Vec<[u8; 32]>,
    /// Device-set version the votes must belong to.
    pub device_set_version: u64,
    /// Raft log position this approval binds to, when known.
    pub raft_index: Option<u64>,
    /// Fresh 32-byte nonce. Verifiers reject reuse.
    pub nonce: [u8; 32],
    /// UTC Unix seconds after which the approval is void.
    pub not_after_epoch_secs: u64,
}

impl ApprovalChallenge {
    /// `H(cluster ‖ operation ‖ parameters ‖ target_ids ‖ device_set_version
    /// ‖ raft_index ‖ nonce ‖ not_after)` with a domain separator.
    /// Terminals put this digest in the WebAuthn client-data challenge.
    pub fn challenge_hash(&self) -> [u8; 32] {
        let body = postcard::to_allocvec(self).expect("challenge serializes");
        let mut hasher = Sha256::new();
        hasher.update(CHALLENGE_DOMAIN);
        hasher.update(body);
        hasher.finalize().into()
    }
}

/// One WebAuthn `navigator.credentials.get` assertion, transported as-is.
/// The signature is DER-encoded ECDSA (ES256); other algorithms are rejected.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct WebauthnAssertion {
    /// Raw credential ID bytes from the authenticator.
    pub credential_id: Vec<u8>,
    /// Raw authenticator data (`rpIdHash ‖ flags ‖ signCount ‖ …`).
    pub authenticator_data: Vec<u8>,
    /// Raw `clientDataJSON` bytes (type, challenge, origin).
    pub client_data_json: Vec<u8>,
    /// DER-encoded ECDSA P-256 signature over
    /// `authenticator_data ‖ SHA-256(client_data_json)`.
    pub signature: Vec<u8>,
}

/// A challenge plus the terminal votes that authorize it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ApprovalCert {
    pub challenge: ApprovalChallenge,
    pub assertions: Vec<WebauthnAssertion>,
}

/// Offline recovery approval: `M_OF_N` independent keys sign the challenge
/// hash directly. This is the Tier D fallback when terminals are lost.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RecoveryApproval {
    pub challenge: ApprovalChallenge,
    pub signatures: Vec<RecoverySignature>,
}

/// One recovery-key signature (DER ECDSA P-256 over the challenge hash).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RecoverySignature {
    pub key_index: u8,
    pub signature: Vec<u8>,
}

/// Fixed recovery set: 2 of 3 independent offline keys (design §5.3).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RecoveryKeySet {
    pub spki_ders: [Vec<u8>; 3],
}

impl RecoveryKeySet {
    pub const THRESHOLD: usize = 2;

    pub const fn threshold() -> usize {
        Self::THRESHOLD
    }
}

/// Parsed authenticator-data header (`rpIdHash ‖ flags ‖ signCount`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuthenticatorData {
    pub rp_id_hash: [u8; 32],
    pub flags: AuthenticatorFlags,
    pub sign_count: u32,
}

/// Authenticator-data flag bits (W3C WebAuthn §6.1).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuthenticatorFlags(pub u8);

impl AuthenticatorFlags {
    /// User Present.
    pub const UP: u8 = 0x01;
    /// User Verified (PIN/biometric). Required for every Qorynth vote.
    pub const UV: u8 = 0x04;
    /// Backup Eligible. Set on syncable credentials, which Qorynth rejects.
    pub const BE: u8 = 0x08;
    /// Backed Up. Set when a syncable credential was actually backed up.
    pub const BS: u8 = 0x10;
    /// Attested credential data present.
    pub const AT: u8 = 0x40;
    /// Extension data present.
    pub const ED: u8 = 0x80;

    pub fn user_present(self) -> bool {
        self.0 & Self::UP != 0
    }

    pub fn user_verified(self) -> bool {
        self.0 & Self::UV != 0
    }

    pub fn backup_eligible(self) -> bool {
        self.0 & Self::BE != 0
    }
}

/// Split authenticator data into its fixed 37-byte header and the remainder.
pub fn parse_authenticator_data(data: &[u8]) -> Result<AuthenticatorData, ApprovalError> {
    if data.len() < 37 {
        return Err(ApprovalError::MalformedAuthenticatorData);
    }
    let mut rp_id_hash = [0; 32];
    rp_id_hash.copy_from_slice(&data[..32]);
    let flags = AuthenticatorFlags(data[32]);
    let sign_count = u32::from_be_bytes([data[33], data[34], data[35], data[36]]);
    Ok(AuthenticatorData {
        rp_id_hash,
        flags,
        sign_count,
    })
}

/// Extract a top-level string field from a flat JSON object.
///
/// `clientDataJSON` is machine-generated with string values only at the top
/// level for the fields Qorynth reads (`type`, `challenge`, `origin`), so a
/// full JSON parser would only widen the audit surface.
pub fn json_string_field(json: &[u8], name: &str) -> Option<String> {
    let text = std::str::from_utf8(json).ok()?;
    let key = format!("\"{name}\"");
    let mut rest = text;
    loop {
        let at = rest.find(&key)?;
        let mut value = rest[at + key.len()..].trim_start();
        if !value.starts_with(':') {
            rest = &rest[at + key.len()..];
            continue;
        }
        value = value[1..].trim_start();
        if !value.starts_with('"') {
            return None;
        }
        let mut out = String::new();
        let mut chars = value[1..].chars();
        loop {
            match chars.next()? {
                '"' => return Some(out),
                '\\' => out.push(chars.next()?),
                c => out.push(c),
            }
        }
    }
}

const BASE64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Base64url without padding (WebAuthn challenge encoding).
pub fn base64url_encode(raw: &[u8]) -> String {
    let mut out = String::with_capacity(raw.len().div_ceil(3) * 4);
    for chunk in raw.chunks(3) {
        let mut word = [0u8; 3];
        word[..chunk.len()].copy_from_slice(chunk);
        let n = (u32::from(word[0]) << 16) | (u32::from(word[1]) << 8) | u32::from(word[2]);
        let digits = match chunk.len() {
            1 => 2,
            2 => 3,
            _ => 4,
        };
        for shift in (0..4).take(digits) {
            let index = ((n >> (18 - 6 * shift)) & 0x3f) as usize;
            out.push(BASE64URL_ALPHABET[index] as char);
        }
    }
    out
}

/// Base64url without padding. Rejects `=` and non-alphabet bytes.
pub fn base64url_decode(text: &str) -> Result<Vec<u8>, ApprovalError> {
    if text.bytes().any(|b| b == b'=') {
        return Err(ApprovalError::MalformedChallenge);
    }
    let value = |byte: u8| match byte {
        b'A'..=b'Z' => Ok(byte - b'A'),
        b'a'..=b'z' => Ok(byte - b'a' + 26),
        b'0'..=b'9' => Ok(byte - b'0' + 52),
        b'-' => Ok(62),
        b'_' => Ok(63),
        _ => Err(ApprovalError::MalformedChallenge),
    };
    let bytes = text.as_bytes();
    if bytes.len() % 4 == 1 {
        return Err(ApprovalError::MalformedChallenge);
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.chunks(4) {
        let mut word = 0u32;
        for (i, byte) in chunk.iter().enumerate() {
            word |= u32::from(value(*byte)?) << (18 - 6 * i);
        }
        out.push((word >> 16) as u8);
        if chunk.len() > 2 {
            out.push((word >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(word as u8);
        }
    }
    Ok(out)
}

#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum ApprovalError {
    #[error("device ID must be 64 lowercase hexadecimal digits")]
    InvalidDeviceId,
    #[error("authenticator data is shorter than rpIdHash + flags + signCount")]
    MalformedAuthenticatorData,
    #[error("clientData challenge is not valid base64url")]
    MalformedChallenge,
    #[error("approval wire format needs attention: {0}")]
    Encoding(String),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::CertRole;

    fn challenge() -> ApprovalChallenge {
        ApprovalChallenge {
            cluster: ClusterId::new("cluster").unwrap(),
            operation: ApprovalOperation::ActivateCluster { epoch: 7 },
            parameters: vec![1, 2, 3],
            target_ids: vec![[9; 32]],
            device_set_version: 4,
            raft_index: Some(12),
            nonce: [5; 32],
            not_after_epoch_secs: 1_000_000,
        }
    }

    #[test]
    fn challenge_hash_covers_every_field() {
        let base = challenge();
        let hash = base.challenge_hash();
        for mutated in [
            ApprovalChallenge {
                operation: ApprovalOperation::LockCluster,
                ..base.clone()
            },
            ApprovalChallenge {
                parameters: vec![9],
                ..base.clone()
            },
            ApprovalChallenge {
                target_ids: vec![],
                ..base.clone()
            },
            ApprovalChallenge {
                device_set_version: 5,
                ..base.clone()
            },
            ApprovalChallenge {
                raft_index: None,
                ..base.clone()
            },
            ApprovalChallenge {
                nonce: [6; 32],
                ..base.clone()
            },
            ApprovalChallenge {
                not_after_epoch_secs: 1_000_001,
                ..base.clone()
            },
        ] {
            assert_ne!(mutated.challenge_hash(), hash, "{mutated:?}");
        }
        assert_eq!(base.challenge_hash(), base.challenge_hash());
    }

    #[test]
    fn operation_tiers_match_the_design() {
        use ApprovalOperation as Op;
        assert_eq!(Op::LockCluster.tier(), ApprovalTier::Lock);
        assert_eq!(
            Op::Suspend { target: [0; 32] }.tier(),
            ApprovalTier::Isolate
        );
        assert_eq!(
            Op::ActivateCluster { epoch: 1 }.tier(),
            ApprovalTier::Activate
        );
        assert_eq!(
            Op::AddNode {
                node: NodeId::from_bytes([1; 32])
            }
            .tier(),
            ApprovalTier::Activate
        );
        assert_eq!(Op::Reshare { epoch: 2 }.tier(), ApprovalTier::Activate);
        assert_eq!(
            Op::UpdateDeviceSet { version: 2 }.tier(),
            ApprovalTier::TrustChange
        );
        assert_eq!(
            Op::RotateKey { key_version: 3 }.tier(),
            ApprovalTier::TrustChange
        );
        assert_eq!(ApprovalTier::Lock.threshold(), 1);
        assert_eq!(ApprovalTier::Isolate.threshold(), 2);
        assert_eq!(ApprovalTier::Activate.threshold(), 3);
        assert_eq!(ApprovalTier::TrustChange.threshold(), 4);
        let _ = CertRole::Node;
    }

    #[test]
    fn base64url_round_trips_without_padding() {
        for len in 0..70 {
            let raw: Vec<u8> = (0..len).map(|i| (i * 7 + 3) as u8).collect();
            let text = base64url_encode(&raw);
            assert!(!text.contains('='), "{text}");
            assert_eq!(base64url_decode(&text).unwrap(), raw);
        }
        assert!(base64url_decode("abc=").is_err());
        assert!(base64url_decode("a").is_err());
        assert!(base64url_decode("ab*c").is_err());
    }

    #[test]
    fn json_field_extraction_reads_client_data() {
        let json = br#"{"type":"webauthn.get","challenge":"aGVsbG8","origin":"https://approve.example","other":1}"#;
        assert_eq!(
            json_string_field(json, "challenge").as_deref(),
            Some("aGVsbG8")
        );
        assert_eq!(
            json_string_field(json, "origin").as_deref(),
            Some("https://approve.example")
        );
        assert_eq!(
            json_string_field(json, "type").as_deref(),
            Some("webauthn.get")
        );
        assert_eq!(json_string_field(json, "missing"), None);
    }

    #[test]
    fn authenticator_data_header_parses_flags() {
        let mut data = vec![0x11; 32];
        data.extend([AuthenticatorFlags::UV | AuthenticatorFlags::UP, 0, 0, 0, 41]);
        let parsed = parse_authenticator_data(&data).unwrap();
        assert_eq!(parsed.rp_id_hash, [0x11; 32]);
        assert!(parsed.flags.user_verified());
        assert!(parsed.flags.user_present());
        assert!(!parsed.flags.backup_eligible());
        assert_eq!(parsed.sign_count, 41);
        assert!(parse_authenticator_data(&data[..36]).is_err());
    }
}
