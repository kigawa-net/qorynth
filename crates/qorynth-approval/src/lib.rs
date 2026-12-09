//! 3-of-5 terminal approval: device registry, WebAuthn verification, and
//! quorum evaluation (phase 3).
//!
//! Terminals sign an [`ApprovalChallenge`](qorynth_proto::approval::ApprovalChallenge)
//! hash with device-bound WebAuthn credentials (ES256, User Verification
//! required). Every node verifies an [`ApprovalCert`](qorynth_proto::approval::ApprovalCert)
//! independently; relays (signaling, approval service) are never trusted.
//!
//! Fail-closed rules applied here:
//! - unknown or suspended credentials reject the whole certificate;
//! - syncable credentials (`BE` flag) are rejected at enrollment and at vote time;
//! - reused nonces, expired challenges, and stale device-set versions are rejected;
//! - signature-counter regression rejects the vote (clone suspicion);
//! - device-set mutations always bump the version, invalidating in-flight approvals.

pub mod store;

mod attestation;

pub use attestation::{AttestationError, AttestedCredential, verify_packed_self_attestation};
pub use store::{ApprovalStore, ApprovalStoreError};

use qorynth_proto::{
    approval::{
        ApprovalCert, ApprovalChallenge, ApprovalError as WireError, ApprovalTier,
        RecoveryApproval, RecoveryKeySet, WebauthnAssertion, base64url_decode, json_string_field,
        parse_authenticator_data,
    },
    auth::ClusterId,
};
use ring::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// DER SubjectPublicKeyInfo prefix for id-ecPublicKey + prime256v1.
const P256_SPKI_PREFIX: &[u8] = &[
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// Policy every vote in this registry must satisfy.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ApprovalPolicy {
    pub cluster: ClusterId,
    /// WebAuthn Relying Party ID; votes must carry `SHA-256(rp_id)` as `rpIdHash`.
    pub rp_id: String,
    /// Exact-match origins accepted in `clientDataJSON`.
    pub allowed_origins: Vec<String>,
    /// AAGUIDs accepted at enrollment. Empty denies every enrollment.
    pub allowed_aaguids: Vec<[u8; 16]>,
}

/// Operator-side device-set file: the enrollment policy plus the versioned
/// set. Nodes load this at startup (and replace it on Tier D updates); the
/// authoritative runtime state additionally lives in [`ApprovalStore`].
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DeviceSetFile {
    pub policy: ApprovalPolicy,
    pub set: DeviceSet,
}

impl DeviceSetFile {
    pub fn encode(&self) -> Result<Vec<u8>, postcard::Error> {
        postcard::to_allocvec(self)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(bytes)
    }
}

/// One enrolled terminal credential.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DeviceRecord {
    pub device_id: qorynth_proto::approval::DeviceId,
    pub credential_id: Vec<u8>,
    /// DER SubjectPublicKeyInfo (P-256) of the credential.
    pub spki_der: Vec<u8>,
    pub aaguid: [u8; 16],
    pub owner_label: String,
    pub enrolled_at_epoch_secs: u64,
    pub suspended: bool,
    pub last_sign_count: u32,
}

/// The versioned terminal set. Every mutation bumps [`DeviceSet::version`],
/// which voids challenges bound to older versions.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct DeviceSet {
    pub version: u64,
    pub devices: Vec<DeviceRecord>,
}

impl DeviceSet {
    pub fn find_by_credential(&self, credential_id: &[u8]) -> Option<&DeviceRecord> {
        self.devices
            .iter()
            .find(|device| device.credential_id == credential_id)
    }

    pub fn find_by_id(&self, id: &qorynth_proto::approval::DeviceId) -> Option<&DeviceRecord> {
        self.devices.iter().find(|device| &device.device_id == id)
    }
}

/// Evidence presented at the (offline) enrollment ceremony. Attestation-chain
/// verification against vendor metadata is future work; the ceremony tooling
/// supplies the already-checked `aaguid` and `backup_eligible` values.
#[derive(Clone, Debug)]
pub struct Enrollment {
    pub credential_id: Vec<u8>,
    pub spki_der: Vec<u8>,
    pub aaguid: [u8; 16],
    /// `BE` flag observed in the enrollment authenticator data.
    pub backup_eligible: bool,
    pub owner_label: String,
}

/// Terminal set plus the policy its votes are checked against.
#[derive(Clone, Debug)]
pub struct DeviceRegistry {
    policy: ApprovalPolicy,
    set: DeviceSet,
}

impl DeviceRegistry {
    pub fn new(policy: ApprovalPolicy) -> Self {
        Self {
            policy,
            set: DeviceSet::default(),
        }
    }

    /// Rebuild from persisted parts (operator file or store snapshot).
    pub fn from_parts(policy: ApprovalPolicy, set: DeviceSet) -> Self {
        Self { policy, set }
    }

    pub fn policy(&self) -> &ApprovalPolicy {
        &self.policy
    }

    pub fn set(&self) -> &DeviceSet {
        &self.set
    }

    /// Enroll one device-bound credential. Rejects syncable credentials
    /// (`BE`), unlisted authenticators, and duplicate credential IDs or keys.
    pub fn enroll(
        &mut self,
        enrollment: Enrollment,
        now_epoch_secs: u64,
    ) -> Result<qorynth_proto::approval::DeviceId, ApprovalError> {
        if enrollment.backup_eligible {
            return Err(ApprovalError::SyncableCredential);
        }
        if !self.policy.allowed_aaguids.contains(&enrollment.aaguid) {
            return Err(ApprovalError::UnknownAuthenticator);
        }
        if enrollment.credential_id.is_empty() || enrollment.owner_label.is_empty() {
            return Err(ApprovalError::EmptyEnrollmentField);
        }
        let point = spki_point(&enrollment.spki_der)?;
        let device_id = qorynth_proto::approval::DeviceId::from_spki(&enrollment.spki_der);
        if self
            .set
            .find_by_credential(&enrollment.credential_id)
            .is_some()
        {
            return Err(ApprovalError::DuplicateCredential);
        }
        if self.set.find_by_id(&device_id).is_some() {
            return Err(ApprovalError::DuplicateCredential);
        }
        let _ = point;
        self.set.devices.push(DeviceRecord {
            device_id,
            credential_id: enrollment.credential_id,
            spki_der: enrollment.spki_der,
            aaguid: enrollment.aaguid,
            owner_label: enrollment.owner_label,
            enrolled_at_epoch_secs: now_epoch_secs,
            suspended: false,
            last_sign_count: 0,
        });
        self.set.version += 1;
        Ok(device_id)
    }

    /// Temporarily isolate a device. Takes effect for every later vote and
    /// voids in-flight approvals via the version bump.
    pub fn suspend(
        &mut self,
        id: &qorynth_proto::approval::DeviceId,
    ) -> Result<bool, ApprovalError> {
        self.set_state(id, true)
    }

    /// Lift an isolation. Like every set change, this bumps the version.
    pub fn unsuspend(
        &mut self,
        id: &qorynth_proto::approval::DeviceId,
    ) -> Result<bool, ApprovalError> {
        self.set_state(id, false)
    }

    fn set_state(
        &mut self,
        id: &qorynth_proto::approval::DeviceId,
        suspended: bool,
    ) -> Result<bool, ApprovalError> {
        let record = self
            .set
            .devices
            .iter_mut()
            .find(|device| &device.device_id == id)
            .ok_or(ApprovalError::UnknownDevice)?;
        if record.suspended == suspended {
            return Ok(false);
        }
        record.suspended = suspended;
        self.set.version += 1;
        Ok(true)
    }

    /// Verify one assertion against `expected` and return the voting device.
    /// Updates the device's signature counter on success.
    pub fn verify_assertion(
        &mut self,
        expected: &ApprovalChallenge,
        assertion: &WebauthnAssertion,
    ) -> Result<VerifiedVote, ApprovalError> {
        let expected_hash = expected.challenge_hash();
        let auth_data = parse_authenticator_data(&assertion.authenticator_data)?;
        if auth_data.rp_id_hash != Sha256::digest(self.policy.rp_id.as_bytes())[..] {
            return Err(ApprovalError::WrongRpId);
        }
        if !auth_data.flags.user_verified() {
            return Err(ApprovalError::MissingUserVerification);
        }
        if auth_data.flags.backup_eligible() {
            return Err(ApprovalError::SyncableCredential);
        }
        let client_type = json_string_field(&assertion.client_data_json, "type")
            .ok_or(ApprovalError::BadClientData)?;
        if client_type != "webauthn.get" {
            return Err(ApprovalError::BadClientData);
        }
        let origin = json_string_field(&assertion.client_data_json, "origin")
            .ok_or(ApprovalError::BadClientData)?;
        if !self
            .policy
            .allowed_origins
            .iter()
            .any(|allowed| allowed == &origin)
        {
            return Err(ApprovalError::BadOrigin);
        }
        let challenge_b64 = json_string_field(&assertion.client_data_json, "challenge")
            .ok_or(ApprovalError::BadClientData)?;
        if base64url_decode(&challenge_b64).map_err(|_| ApprovalError::BadClientData)?
            != expected_hash
        {
            return Err(ApprovalError::ChallengeMismatch);
        }

        let index = self
            .set
            .devices
            .iter()
            .position(|device| device.credential_id == assertion.credential_id)
            .ok_or(ApprovalError::UnknownCredential)?;
        if self.set.devices[index].suspended {
            return Err(ApprovalError::SuspendedDevice);
        }
        let point = spki_point(&self.set.devices[index].spki_der)?;
        let mut signing_input = assertion.authenticator_data.clone();
        signing_input.extend_from_slice(&Sha256::digest(&assertion.client_data_json));
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, point)
            .verify(&signing_input, &assertion.signature)
            .map_err(|_| ApprovalError::BadSignature)?;

        let record = &mut self.set.devices[index];
        if record.last_sign_count != 0 && auth_data.sign_count <= record.last_sign_count {
            return Err(ApprovalError::CounterRegression);
        }
        record.last_sign_count = auth_data.sign_count;
        Ok(VerifiedVote {
            device_id: record.device_id,
            sign_count: auth_data.sign_count,
        })
    }

    fn check_challenge(
        &self,
        challenge: &ApprovalChallenge,
        tier: ApprovalTier,
        now_epoch_secs: u64,
    ) -> Result<(), ApprovalError> {
        if challenge.operation.tier() != tier {
            return Err(ApprovalError::TierMismatch(challenge.operation.tier()));
        }
        if challenge.cluster != self.policy.cluster {
            return Err(ApprovalError::WrongCluster);
        }
        if challenge.device_set_version != self.set.version {
            return Err(ApprovalError::StaleDeviceSet);
        }
        if challenge.not_after_epoch_secs <= now_epoch_secs {
            return Err(ApprovalError::Expired);
        }
        Ok(())
    }

    /// Verify a full certificate: challenge freshness, every assertion,
    /// distinct-device counting, and the tier threshold.
    ///
    /// The nonce is consumed only when the quorum is reached, so votes for one
    /// challenge can be collected incrementally (a new assertion over the same
    /// challenge hash joins the same nonce) until the threshold is met.
    pub fn evaluate(
        &mut self,
        cert: &ApprovalCert,
        tier: ApprovalTier,
        nonces: &mut UsedNonces,
        now_epoch_secs: u64,
    ) -> Result<Evaluation, ApprovalError> {
        self.check_challenge(&cert.challenge, tier, now_epoch_secs)?;
        if nonces.contains(&cert.challenge.nonce) {
            return Err(ApprovalError::NonceReuse);
        }
        // One credential counts once however many assertions it attached;
        // verifying only the first keeps a duplicate from tripping the
        // clone detector on its own device.
        let mut seen: Vec<&[u8]> = Vec::with_capacity(cert.assertions.len());
        let mut votes = Vec::with_capacity(cert.assertions.len());
        for assertion in &cert.assertions {
            if seen.contains(&assertion.credential_id.as_slice()) {
                continue;
            }
            seen.push(&assertion.credential_id);
            let vote = self.verify_assertion(&cert.challenge, assertion)?;
            if !votes.contains(&vote.device_id) {
                votes.push(vote.device_id);
            }
        }
        let threshold = tier.threshold();
        if votes.len() < usize::from(threshold) {
            return Err(ApprovalError::QuorumNotReached {
                have: votes.len() as u8,
                need: threshold,
            });
        }
        nonces.check_and_insert(
            cert.challenge.nonce,
            cert.challenge.not_after_epoch_secs,
            now_epoch_secs,
        )?;
        Ok(Evaluation { tier, votes })
    }

    /// Verify a recovery-key approval (Tier D fallback for lost terminals).
    /// Counts distinct valid key signatures over the challenge hash.
    pub fn evaluate_recovery(
        &self,
        approval: &RecoveryApproval,
        keyset: &RecoveryKeySet,
        nonces: &mut UsedNonces,
        now_epoch_secs: u64,
    ) -> Result<Evaluation, ApprovalError> {
        self.check_challenge(
            &approval.challenge,
            ApprovalTier::TrustChange,
            now_epoch_secs,
        )?;
        if nonces.contains(&approval.challenge.nonce) {
            return Err(ApprovalError::NonceReuse);
        }
        let hash = approval.challenge.challenge_hash();
        let mut keys = Vec::with_capacity(approval.signatures.len());
        for signature in &approval.signatures {
            let spki = keyset
                .spki_ders
                .get(usize::from(signature.key_index))
                .ok_or(ApprovalError::UnknownRecoveryKey)?;
            let point = spki_point(spki)?;
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, point)
                .verify(&hash, &signature.signature)
                .map_err(|_| ApprovalError::BadSignature)?;
            if !keys.contains(&signature.key_index) {
                keys.push(signature.key_index);
            }
        }
        if keys.len() < RecoveryKeySet::threshold() {
            return Err(ApprovalError::QuorumNotReached {
                have: keys.len() as u8,
                need: RecoveryKeySet::threshold() as u8,
            });
        }
        nonces.check_and_insert(
            approval.challenge.nonce,
            approval.challenge.not_after_epoch_secs,
            now_epoch_secs,
        )?;
        // Recovery votes stand in for terminal votes at the TrustChange tier.
        Ok(Evaluation {
            tier: ApprovalTier::TrustChange,
            votes: Vec::new(),
        })
    }
}

/// One accepted terminal vote.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedVote {
    pub device_id: qorynth_proto::approval::DeviceId,
    pub sign_count: u32,
}

/// A certificate that satisfied its tier.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Evaluation {
    pub tier: ApprovalTier,
    pub votes: Vec<qorynth_proto::approval::DeviceId>,
}

/// Used challenge nonces with wall-clock expiry. Backed by a `Vec` (not a
/// map) so the snapshot serializes under both JSON and postcard for the
/// phase-3 persistence task.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct UsedNonces {
    entries: Vec<([u8; 32], u64)>,
}

impl UsedNonces {
    pub fn contains(&self, nonce: &[u8; 32]) -> bool {
        self.entries.iter().any(|(known, _)| known == nonce)
    }

    pub fn check_and_insert(
        &mut self,
        nonce: [u8; 32],
        not_after_epoch_secs: u64,
        now_epoch_secs: u64,
    ) -> Result<(), ApprovalError> {
        self.prune(now_epoch_secs);
        if not_after_epoch_secs <= now_epoch_secs {
            return Err(ApprovalError::Expired);
        }
        if self.entries.iter().any(|(known, _)| *known == nonce) {
            return Err(ApprovalError::NonceReuse);
        }
        self.entries.push((nonce, not_after_epoch_secs));
        Ok(())
    }

    pub fn prune(&mut self, now_epoch_secs: u64) {
        self.entries
            .retain(|(_, not_after)| *not_after > now_epoch_secs);
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

fn spki_point(spki_der: &[u8]) -> Result<&[u8], ApprovalError> {
    spki_der
        .strip_prefix(P256_SPKI_PREFIX)
        .filter(|point| point.len() == 65 && point.starts_with(&[4]))
        .ok_or(ApprovalError::NotP256)
}

#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum ApprovalError {
    #[error(
        "credential is backup-eligible (syncable); only device-bound credentials enroll or vote"
    )]
    SyncableCredential,
    #[error("authenticator AAGUID is not allow-listed")]
    UnknownAuthenticator,
    #[error("credential ID or owner label is empty")]
    EmptyEnrollmentField,
    #[error("credential ID or key is already enrolled")]
    DuplicateCredential,
    #[error("unknown device")]
    UnknownDevice,
    #[error("unknown credential")]
    UnknownCredential,
    #[error("device is suspended")]
    SuspendedDevice,
    #[error("authenticator data carries the wrong RP ID hash")]
    WrongRpId,
    #[error("assertion lacks User Verification")]
    MissingUserVerification,
    #[error("clientDataJSON is not a get assertion with a usable challenge and origin")]
    BadClientData,
    #[error("assertion origin is not allowed")]
    BadOrigin,
    #[error("clientData challenge does not match the approval challenge")]
    ChallengeMismatch,
    #[error("assertion signature is invalid")]
    BadSignature,
    #[error("signature counter went backwards; possible credential clone")]
    CounterRegression,
    #[error("credential key is not a P-256 uncompressed point")]
    NotP256,
    #[error("operation needs the {0} tier")]
    TierMismatch(ApprovalTier),
    #[error("challenge is for another cluster")]
    WrongCluster,
    #[error("challenge binds an older device-set version")]
    StaleDeviceSet,
    #[error("challenge has expired")]
    Expired,
    #[error("challenge nonce was already used")]
    NonceReuse,
    #[error("quorum not reached: {have} valid votes, need {need}")]
    QuorumNotReached { have: u8, need: u8 },
    #[error("unknown recovery key index")]
    UnknownRecoveryKey,
    #[error("approval wire: {0}")]
    Wire(#[from] WireError),
}

impl ApprovalError {
    /// True when the failure is the voter's fault (bad credential, replay)
    /// rather than the certificate simply lacking enough valid votes.
    pub fn is_vote_error(&self) -> bool {
        !matches!(
            self,
            Self::QuorumNotReached { .. }
                | Self::StaleDeviceSet
                | Self::Expired
                | Self::NonceReuse
                | Self::TierMismatch(_)
                | Self::WrongCluster
        )
    }
}
