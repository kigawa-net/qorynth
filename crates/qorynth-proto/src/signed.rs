use ring::{
    rand::SystemRandom,
    signature::{
        ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair,
        UnparsedPublicKey,
    },
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::{Candidate, NodeId, Role, decode_exact};

const RECORD_DOMAIN: &[u8] = b"qorynth/peer-record/v1";
const CONNECT_DOMAIN: &[u8] = b"qorynth/connect/v1";
const ACCEPT_DOMAIN: &[u8] = b"qorynth/accept/v1";

// DER SubjectPublicKeyInfo for id-ecPublicKey with named curve prime256v1,
// followed by a 65-byte uncompressed SEC1 point.
pub(crate) const P256_SPKI_PREFIX: &[u8] = &[
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PeerRecordBody {
    pub node_id: NodeId,
    pub role: Role,
    pub seq: u64,
    pub candidates: Vec<Candidate>,
    pub ttl_secs: u32,
    pub tombstone: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SignedRecord {
    /// The exact postcard bytes covered by the signature.
    pub body: Vec<u8>,
    pub spki: Vec<u8>,
    pub signature: Vec<u8>,
}

impl SignedRecord {
    /// The unsigned lexicographic ordering of this digest breaks same-sequence ties.
    pub fn body_hash(&self) -> [u8; 32] {
        Sha256::digest(&self.body).into()
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ConnectBody {
    pub from: NodeId,
    pub to: NodeId,
    pub nonce: [u8; 16],
    pub seq: u64,
    pub candidates: Vec<Candidate>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SignedConnect {
    /// The exact postcard bytes of ConnectBody.
    pub body: Vec<u8>,
    pub spki: Vec<u8>,
    pub signature: Vec<u8>,
    /// Signal supplies this relative lifetime on delivery over mTLS. Zero is unset
    /// on submission and expired on delivery. Apply a local cap before use.
    /// This field is outside the node signature.
    pub expires_secs: u32,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct AcceptBody {
    pub from: NodeId,
    pub to: NodeId,
    pub in_reply_to: [u8; 16],
    pub candidates: Vec<Candidate>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SignedAccept {
    /// The exact postcard bytes of AcceptBody.
    pub body: Vec<u8>,
    pub spki: Vec<u8>,
    pub signature: Vec<u8>,
}

#[derive(Debug, Error)]
pub enum SignatureError {
    #[error("invalid postcard body: {0}")]
    Postcard(#[from] postcard::Error),
    #[error("signing key does not match the body sender")]
    IdentityMismatch,
    #[error("expected a DER P-256 SPKI with an uncompressed public key")]
    InvalidSpki,
    #[error("invalid ECDSA P-256 signature")]
    InvalidSignature,
    #[error("signing failed: {0}")]
    Signing(#[source] Box<dyn std::error::Error + Send + Sync>),
}

/// A P-256 signer that returns ASN.1 DER ECDSA signatures over the supplied message.
/// Implementations provide the same DER SPKI as the corresponding node certificate.
pub trait RecordSigner {
    fn spki_der(&self) -> &[u8];
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>>;
}

/// Software signer for phase 1 and ephemeral test identities.
pub struct RingSigner {
    key: EcdsaKeyPair,
    spki: Vec<u8>,
    rng: SystemRandom,
}

impl RingSigner {
    pub fn generate() -> Result<Self, SignatureError> {
        let pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
                .map_err(|err| SignatureError::Signing(Box::new(err)))?;
        Self::from_pkcs8(pkcs8.as_ref())
    }

    pub fn from_pkcs8(pkcs8: &[u8]) -> Result<Self, SignatureError> {
        let rng = SystemRandom::new();
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8, &rng)
            .map_err(|err| SignatureError::Signing(Box::new(err)))?;
        let spki = [P256_SPKI_PREFIX, key.public_key().as_ref()].concat();
        Ok(Self { key, spki, rng })
    }
}

impl RecordSigner for RingSigner {
    fn spki_der(&self) -> &[u8] {
        &self.spki
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
        Ok(self.key.sign(&self.rng, message)?.as_ref().to_vec())
    }
}

pub fn sign_record(
    body: &PeerRecordBody,
    signer: &dyn RecordSigner,
) -> Result<SignedRecord, SignatureError> {
    let bytes = postcard::to_allocvec(body)?;
    let (spki, signature) = sign_body(RECORD_DOMAIN, &bytes, body.node_id, signer)?;
    Ok(SignedRecord {
        body: bytes,
        spki,
        signature,
    })
}

/// Verify the original bytes and bind the decoded record to the signing key.
pub fn verify_record(record: &SignedRecord) -> Result<PeerRecordBody, SignatureError> {
    verify_body(
        RECORD_DOMAIN,
        &record.body,
        &record.spki,
        &record.signature,
        |body: &PeerRecordBody| body.node_id,
    )
}

pub fn sign_connect(
    body: &ConnectBody,
    signer: &dyn RecordSigner,
) -> Result<SignedConnect, SignatureError> {
    let bytes = postcard::to_allocvec(body)?;
    let (spki, signature) = sign_body(CONNECT_DOMAIN, &bytes, body.from, signer)?;
    Ok(SignedConnect {
        body: bytes,
        spki,
        signature,
        expires_secs: 0,
    })
}

/// Verify the node-signed fields. The caller validates the Signal-supplied lifetime.
pub fn verify_connect(connect: &SignedConnect) -> Result<ConnectBody, SignatureError> {
    verify_body(
        CONNECT_DOMAIN,
        &connect.body,
        &connect.spki,
        &connect.signature,
        |body: &ConnectBody| body.from,
    )
}

pub fn sign_accept(
    body: &AcceptBody,
    signer: &dyn RecordSigner,
) -> Result<SignedAccept, SignatureError> {
    let bytes = postcard::to_allocvec(body)?;
    let (spki, signature) = sign_body(ACCEPT_DOMAIN, &bytes, body.from, signer)?;
    Ok(SignedAccept {
        body: bytes,
        spki,
        signature,
    })
}

/// Verify the node-signed fields. The caller checks the pending request nonce.
pub fn verify_accept(accept: &SignedAccept) -> Result<AcceptBody, SignatureError> {
    verify_body(
        ACCEPT_DOMAIN,
        &accept.body,
        &accept.spki,
        &accept.signature,
        |body: &AcceptBody| body.from,
    )
}

fn signing_message(domain: &[u8], body: &[u8]) -> Vec<u8> {
    [domain, b"\0", body].concat()
}

pub(crate) fn public_key(spki: &[u8]) -> Result<&[u8], SignatureError> {
    match spki.strip_prefix(P256_SPKI_PREFIX) {
        Some(point) if point.len() == 65 && point.starts_with(&[4]) => Ok(point),
        _ => Err(SignatureError::InvalidSpki),
    }
}

pub(crate) fn sign_body(
    domain: &[u8],
    body: &[u8],
    sender: NodeId,
    signer: &dyn RecordSigner,
) -> Result<(Vec<u8>, Vec<u8>), SignatureError> {
    let spki = signer.spki_der();
    public_key(spki)?;
    if NodeId::from_spki(spki) != sender {
        return Err(SignatureError::IdentityMismatch);
    }
    let signature = signer
        .sign(&signing_message(domain, body))
        .map_err(SignatureError::Signing)?;
    Ok((spki.to_vec(), signature))
}

pub(crate) fn verify_body<T: DeserializeOwned>(
    domain: &[u8],
    body: &[u8],
    spki: &[u8],
    signature: &[u8],
    sender: impl FnOnce(&T) -> NodeId,
) -> Result<T, SignatureError> {
    let key = public_key(spki)?;
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, key)
        .verify(&signing_message(domain, body), signature)
        .map_err(|_| SignatureError::InvalidSignature)?;

    let decoded = decode_exact(body)?;
    if NodeId::from_spki(spki) != sender(&decoded) {
        return Err(SignatureError::IdentityMismatch);
    }
    Ok(decoded)
}
