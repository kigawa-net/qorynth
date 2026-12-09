//! WebAuthn `packed` self-attestation verification (phase 3, P3-4).
//!
//! The enrollment ceremony submits the authenticator's `attestationObject`
//! plus the `clientData` hash it challenged. This module checks the `packed`
//! format with self attestation (the credential key certifies itself) and
//! extracts the values enrollment policy needs: AAGUID, credential ID, the
//! P-256 public key, and the Backup Eligible flag. Other attestation formats
//! are rejected as [`AttestationError::UnsupportedFormat`].
//!
//! Only the definite-length CBOR subset WebAuthn emitters produce is decoded
//! (uint, negint, bytes, text, array, map, bool, null); anything else is a
//! hard error rather than a best effort.

use qorynth_proto::approval::parse_authenticator_data;
use ring::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
use thiserror::Error;
use x509_parser::{
    oid_registry::OID_KEY_TYPE_EC_PUBLIC_KEY,
    prelude::{FromDer, X509Certificate},
};

/// Credential values recovered from a verified attestation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttestedCredential {
    pub aaguid: [u8; 16],
    pub credential_id: Vec<u8>,
    /// DER SubjectPublicKeyInfo (P-256) of the credential.
    pub spki_der: Vec<u8>,
    /// `BE` flag from the enrollment authenticator data.
    pub backup_eligible: bool,
}

/// Verify a `packed` self attestation and extract the credential.
///
/// `client_data_hash` is `SHA-256(clientDataJSON)` of the enrollment ceremony.
pub fn verify_packed_self_attestation(
    attestation_object: &[u8],
    client_data_hash: &[u8; 32],
) -> Result<AttestedCredential, AttestationError> {
    let (value, rest) = decode_item(attestation_object)?;
    if !rest.is_empty() {
        return Err(AttestationError::TrailingBytes);
    }
    let top = value.as_map()?;
    let fmt = top
        .iter()
        .find(|(key, _)| key.as_text() == Some("fmt"))
        .and_then(|(_, value)| value.as_text())
        .ok_or(AttestationError::MissingField("fmt"))?;
    if fmt != "packed" {
        return Err(AttestationError::UnsupportedFormat);
    }
    let auth_data = top
        .iter()
        .find(|(key, _)| key.as_text() == Some("authData"))
        .and_then(|(_, value)| value.as_bytes())
        .ok_or(AttestationError::MissingField("authData"))?;
    let att_stmt = top
        .iter()
        .find(|(key, _)| key.as_text() == Some("attStmt"))
        .map(|(_, value)| value.as_map())
        .ok_or(AttestationError::MissingField("attStmt"))??;
    let alg_is_es256 = att_stmt
        .iter()
        .find(|(key, _)| key.as_text() == Some("alg"))
        .and_then(|(_, value)| value.as_int())
        == Some(-7);
    if !alg_is_es256 {
        return Err(AttestationError::MissingField("attStmt.alg"));
    }
    let signature = att_stmt
        .iter()
        .find(|(key, _)| key.as_text() == Some("sig"))
        .and_then(|(_, value)| value.as_bytes())
        .ok_or(AttestationError::MissingField("attStmt.sig"))?;
    let certificates = att_stmt
        .iter()
        .find(|(key, _)| key.as_text() == Some("x5c"))
        .map(|(_, value)| value.as_array())
        .ok_or(AttestationError::MissingField("attStmt.x5c"))??;
    if certificates.len() != 1 {
        // Self attestation carries exactly the credential's own certificate.
        return Err(AttestationError::NotSelfAttested);
    }
    let cert_der = certificates[0]
        .as_bytes()
        .ok_or(AttestationError::NotSelfAttested)?;

    let header =
        parse_authenticator_data(auth_data).map_err(|_| AttestationError::BadAuthenticatorData)?;
    if auth_data.len() < 55 {
        return Err(AttestationError::BadAuthenticatorData);
    }
    if header.flags.0 & AUTHENTICATOR_FLAGS_AT != AUTHENTICATOR_FLAGS_AT {
        return Err(AttestationError::MissingAttestedCredential);
    }
    let mut aaguid = [0; 16];
    aaguid.copy_from_slice(&auth_data[37..53]);
    let credential_len = u16::from_be_bytes([auth_data[53], auth_data[54]]) as usize;
    let credential_end = 55 + credential_len;
    let cose_start = credential_end;
    if auth_data.len() < credential_end {
        return Err(AttestationError::BadAuthenticatorData);
    }
    let credential_id = auth_data[55..credential_end].to_vec();
    let (cose_key, _) =
        decode_item(&auth_data[cose_start..]).map_err(|_| AttestationError::BadCredentialKey)?;
    let (x, y) = cose_p256_point(&cose_key)?;
    let mut point = Vec::with_capacity(65);
    point.push(4);
    point.extend_from_slice(x);
    point.extend_from_slice(y);
    let spki_der = spki_of(&point);

    // The certificate must carry this exact key: self attestation, not a CA.
    let (_, cert) =
        X509Certificate::from_der(cert_der).map_err(|_| AttestationError::BadCertificate)?;
    let spki = &cert.tbs_certificate.subject_pki;
    if spki.algorithm.algorithm != OID_KEY_TYPE_EC_PUBLIC_KEY {
        return Err(AttestationError::NotSelfAttested);
    }
    if spki.subject_public_key.data.as_ref() != point {
        return Err(AttestationError::NotSelfAttested);
    }

    let mut signing_input = auth_data.to_vec();
    signing_input.extend_from_slice(client_data_hash);
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &point)
        .verify(&signing_input, signature)
        .map_err(|_| AttestationError::BadSignature)?;
    // The certificate must also be genuinely self-issued, not just carry the key.
    cert.verify_signature(Some(cert.public_key()))
        .map_err(|_| AttestationError::BadSignature)?;

    Ok(AttestedCredential {
        aaguid,
        credential_id,
        spki_der,
        backup_eligible: header.flags.0 & AUTHENTICATOR_FLAGS_BE != 0,
    })
}

const AUTHENTICATOR_FLAGS_AT: u8 = 0x40;
const AUTHENTICATOR_FLAGS_BE: u8 = 0x08;

fn spki_of(point: &[u8]) -> Vec<u8> {
    const PREFIX: &[u8] = &[
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ];
    [PREFIX, point].concat()
}

/// Extract the (x, y) coordinates from a COSE_Key for P-256 (EC2, ES256).
fn cose_p256_point(key: &Cbor) -> Result<(&[u8], &[u8]), AttestationError> {
    let entries = key.as_map()?;
    let int = |name: i64| {
        entries
            .iter()
            .find(|(key, _)| key.as_int() == Some(name))
            .and_then(|(_, value)| value.as_int())
            .ok_or(AttestationError::BadCredentialKey)
    };
    if int(1)? != 2 || int(3)? != -7 || int(-1)? != 1 {
        return Err(AttestationError::BadCredentialKey);
    }
    let bytes = |name: i64| {
        entries
            .iter()
            .find(|(key, _)| key.as_int() == Some(name))
            .and_then(|(_, value)| value.as_bytes())
            .ok_or(AttestationError::BadCredentialKey)
    };
    let x = bytes(-2)?;
    let y = bytes(-3)?;
    if x.len() != 32 || y.len() != 32 {
        return Err(AttestationError::BadCredentialKey);
    }
    Ok((x, y))
}

/// Minimal definite-length CBOR used by WebAuthn emitters.
#[derive(Clone, Debug, Eq, PartialEq)]
enum Cbor {
    Uint(u64),
    Neg(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Cbor>),
    Map(Vec<(Cbor, Cbor)>),
    Bool(bool),
    Null,
}

impl Cbor {
    fn as_map(&self) -> Result<&[(Cbor, Cbor)], AttestationError> {
        match self {
            Self::Map(entries) => Ok(entries),
            _ => Err(AttestationError::Cbor("expected map".to_owned())),
        }
    }

    fn as_array(&self) -> Result<&[Cbor], AttestationError> {
        match self {
            Self::Array(items) => Ok(items),
            _ => Err(AttestationError::Cbor("expected array".to_owned())),
        }
    }

    fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(bytes) => Some(bytes),
            _ => None,
        }
    }

    fn as_text(&self) -> Option<&str> {
        match self {
            Self::Text(text) => Some(text),
            _ => None,
        }
    }

    fn as_int(&self) -> Option<i64> {
        match self {
            Self::Uint(n) if *n <= i64::MAX as u64 => Some(*n as i64),
            Self::Neg(n) => Some(*n),
            _ => None,
        }
    }
}

fn decode_item(input: &[u8]) -> Result<(Cbor, &[u8]), AttestationError> {
    let (initial, mut rest) = input.split_first().ok_or(AttestationError::CborTruncated)?;
    let major = initial >> 5;
    let info = initial & 0x1f;
    let argument = match info {
        n @ 0..=23 => u64::from(n),
        24 => {
            let (byte, tail) = rest.split_first().ok_or(AttestationError::CborTruncated)?;
            rest = tail;
            u64::from(*byte)
        }
        25 => {
            if rest.len() < 2 {
                return Err(AttestationError::CborTruncated);
            }
            let n = u16::from_be_bytes([rest[0], rest[1]]) as u64;
            rest = &rest[2..];
            n
        }
        26 => {
            if rest.len() < 4 {
                return Err(AttestationError::CborTruncated);
            }
            let n = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]) as u64;
            rest = &rest[4..];
            n
        }
        27 => {
            if rest.len() < 8 {
                return Err(AttestationError::CborTruncated);
            }
            let n = u64::from_be_bytes(rest[..8].try_into().expect("8 bytes"));
            rest = &rest[8..];
            n
        }
        _ => return Err(AttestationError::IndefiniteLength),
    };
    match major {
        0 => Ok((Cbor::Uint(argument), rest)),
        1 => {
            let n = i64::try_from(argument).map(|n| -1 - n).unwrap_or(i64::MIN);
            Ok((Cbor::Neg(n), rest))
        }
        2 | 3 => {
            let len = usize::try_from(argument).map_err(|_| AttestationError::CborTooLarge)?;
            if rest.len() < len {
                return Err(AttestationError::CborTruncated);
            }
            let (data, tail) = rest.split_at(len);
            if major == 2 {
                Ok((Cbor::Bytes(data.to_vec()), tail))
            } else {
                let text = std::str::from_utf8(data)
                    .map_err(|_| AttestationError::Cbor("invalid text".to_owned()))?;
                Ok((Cbor::Text(text.to_owned()), tail))
            }
        }
        4 => {
            let len = usize::try_from(argument).map_err(|_| AttestationError::CborTooLarge)?;
            let mut items = Vec::with_capacity(len.min(64));
            for _ in 0..len {
                let (item, tail) = decode_item(rest)?;
                items.push(item);
                rest = tail;
            }
            Ok((Cbor::Array(items), rest))
        }
        5 => {
            let len = usize::try_from(argument).map_err(|_| AttestationError::CborTooLarge)?;
            let mut entries = Vec::with_capacity(len.min(64));
            for _ in 0..len {
                let (key, tail) = decode_item(rest)?;
                let (value, tail) = decode_item(tail)?;
                entries.push((key, value));
                rest = tail;
            }
            Ok((Cbor::Map(entries), rest))
        }
        7 => match argument {
            20 => Ok((Cbor::Bool(false), rest)),
            21 => Ok((Cbor::Bool(true), rest)),
            22 => Ok((Cbor::Null, rest)),
            _ => Err(AttestationError::Cbor(
                "unsupported simple value".to_owned(),
            )),
        },
        _ => Err(AttestationError::IndefiniteLength),
    }
}

#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum AttestationError {
    #[error("attestation CBOR is truncated")]
    CborTruncated,
    #[error("indefinite-length CBOR is not accepted")]
    IndefiniteLength,
    #[error("attestation CBOR value is too large")]
    CborTooLarge,
    #[error("attestation CBOR: {0}")]
    Cbor(String),
    #[error("trailing bytes after the attestation object")]
    TrailingBytes,
    #[error("attestation is missing {0}")]
    MissingField(&'static str),
    #[error("only packed self attestation is supported")]
    UnsupportedFormat,
    #[error("attestation certificate does not carry the credential key")]
    NotSelfAttested,
    #[error("bad authenticator data")]
    BadAuthenticatorData,
    #[error("missing attested credential data (AT flag without payload)")]
    MissingAttestedCredential,
    #[error("bad credential public key (need EC2 P-256 with 32-byte x/y)")]
    BadCredentialKey,
    #[error("bad attestation certificate")]
    BadCertificate,
    #[error("attestation signature is invalid")]
    BadSignature,
}
