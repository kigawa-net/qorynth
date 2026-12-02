//! Qorynth certificate issuance and verification for a pinned cluster CA.

mod chain;
mod issuer;
mod profile;

pub use chain::{CertificateInfo, VerifiedLeaf, inspect_certificate, verify_leaf_chain};
pub use issuer::{IntermediateCa, RootCa};
pub use profile::{CaProfile, LeafProfile, LeafSubject, LeafValidity};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum PkiError {
    #[error("certificate is not issued by the required CA")]
    UnknownCa,
    #[error("certificate or issuer has the wrong role")]
    WrongRole,
    #[error("certificate SAN does not match the Qorynth profile or expected cluster")]
    SanMismatch,
    #[error("certificate has expired")]
    Expired,
    #[error("certificate is not yet valid")]
    NotYetValid,
    #[error("required extended key usage is missing or invalid")]
    MissingEku,
    #[error("required key usage is missing or invalid")]
    WrongKeyUsage,
    #[error("certificate SPKI does not match the expected identity or CA key")]
    SpkiMismatch,
    #[error("public key must be an uncompressed P-256 key")]
    UnsupportedKey,
    #[error("certificate must use ECDSA with SHA-256")]
    UnsupportedSignature,
    #[error("the chain must use the pinned intermediate CA")]
    IntermediateNotPinned,
    #[error("certificate does not meet the CA constraints")]
    InvalidCa,
    #[error("invalid certificate validity interval")]
    InvalidValidity,
    #[error("malformed DER or certificate extension")]
    Malformed,
    #[error("CSR proof of possession is invalid")]
    InvalidCsrSignature,
    #[error("certificate generation or signing failed")]
    Issuance(#[from] rcgen::Error),
}
