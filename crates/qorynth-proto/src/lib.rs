//! Version 1 wire types, signed payloads, and framing for Qorynth.

pub mod approval;
pub mod auth;

mod frame;
mod nonce;
mod signed;
mod wire;

pub use frame::{FrameError, decode_frame, encode_frame};
pub use nonce::{NonceCache, NonceError};
pub use signed::{
    AcceptBody, ConnectBody, PeerRecordBody, RecordSigner, RingSigner, SignatureError,
    SignedAccept, SignedConnect, SignedRecord, sign_accept, sign_connect, sign_record,
    verify_accept, verify_connect, verify_record,
};
pub use wire::{
    Candidate, CandidateKind, CandidateScope, ClientMsg, RejectReason, Role, ServerMsg, SyncMsg,
};

use std::{fmt, time::Duration};

use rustls::{pki_types::CertificateDer, server::ParsedCertificate};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const ALPN_P2P: &[u8] = b"qorynth-p2p/1";
pub const ALPN_SIGNAL: &[u8] = b"qorynth-signal/1";
pub const ALPN_SIGNAL_SYNC: &[u8] = b"qorynth-signal-sync/1";
pub const ALPN_RAFT: &[u8] = b"qorynth-raft/1";

/// SHA-256 of a node's DER SubjectPublicKeyInfo, ordered by digest bytes.
#[derive(
    Clone, Copy, Debug, Default, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize,
)]
pub struct NodeId([u8; 32]);

impl NodeId {
    /// Derive an ID from a leaf certificate without authenticating the certificate.
    pub fn from_certificate(cert: &CertificateDer<'_>) -> Result<Self, rustls::Error> {
        let cert = ParsedCertificate::try_from(cert)?;
        Ok(Self::from_spki(cert.subject_public_key_info().as_ref()))
    }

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

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// Configurable defaults for phase 1 consumers.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProtocolConfig {
    pub keep_alive: Duration,
    pub idle_timeout: Duration,
    pub heartbeat_interval: Duration,
    pub record_ttl: Duration,
    pub probe_interval: Duration,
    pub probe_timeout: Duration,
    pub connect_ttl: Duration,
    pub max_seq_jump: u64,
}

impl Default for ProtocolConfig {
    fn default() -> Self {
        Self {
            keep_alive: Duration::from_secs(7),
            idle_timeout: Duration::from_secs(25),
            heartbeat_interval: Duration::from_secs(20),
            record_ttl: Duration::from_secs(60),
            probe_interval: Duration::from_millis(150),
            probe_timeout: Duration::from_secs(7),
            connect_ttl: Duration::from_secs(30),
            max_seq_jump: 100_000,
        }
    }
}

fn decode_exact<'de, T: Deserialize<'de>>(bytes: &'de [u8]) -> postcard::Result<T> {
    let (value, rest) = postcard::take_from_bytes(bytes)?;
    if !rest.is_empty() {
        return Err(postcard::Error::DeserializeBadEncoding);
    }
    Ok(value)
}
