//! TPM-backed ECDSA signing for rustls.

use std::fmt;
use std::sync::{Arc, Mutex};

use rustls::sign::Signer;
use rustls::{Error as TlsError, SignatureScheme};
use tss_esapi::handles::KeyHandle;
use tss_esapi::interface_types::algorithm::{EccSchemeAlgorithm, HashingAlgorithm};
use tss_esapi::interface_types::ecc::EccCurve;
use tss_esapi::interface_types::resource_handles::Hierarchy;
use tss_esapi::structures::{EccScheme, HashScheme, SignatureScheme as TpmSignatureScheme};
use tss_esapi::tcti_ldr::TctiNameConf;
use tss_esapi::{Context, Error as TpmError};

/// A loaded, TPM-resident P-256 signing key. The private key never leaves the TPM.
#[derive(Clone)]
pub struct TpmEcdsaKey {
    inner: Arc<Mutex<TpmKeyState>>,
}

struct TpmKeyState {
    context: Context,
    handle: KeyHandle,
    public_key: Vec<u8>,
}

impl fmt::Debug for TpmEcdsaKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TpmEcdsaKey").finish_non_exhaustive()
    }
}

impl TpmEcdsaKey {
    /// Connect via the supplied TCTI configuration and create a transient primary key.
    pub fn create(tcti: TctiNameConf) -> Result<Self, TpmError> {
        let mut context = Context::new(tcti)?;
        context.tr_set_auth(
            Hierarchy::Owner.into(),
            tss_esapi::structures::Auth::default(),
        )?;
        let public = tss_esapi::utils::create_unrestricted_signing_ecc_public(
            EccScheme::create(
                EccSchemeAlgorithm::EcDsa,
                Some(HashingAlgorithm::Sha256),
                None,
            )?,
            EccCurve::NistP256,
        )?;
        context.set_sessions((
            Some(tss_esapi::interface_types::session_handles::AuthSession::Password),
            None,
            None,
        ));
        let result = context.create_primary(Hierarchy::Owner, public, None, None, None, None)?;
        context.tr_set_auth(
            result.key_handle.into(),
            tss_esapi::structures::Auth::default(),
        )?;
        let tss_esapi::structures::Public::Ecc { unique, .. } = result.out_public else {
            return Err(TpmError::WrapperError(
                tss_esapi::WrapperErrorKind::InvalidParam,
            ));
        };
        let mut public_key = Vec::with_capacity(65);
        public_key.push(4);
        public_key.extend_from_slice(unique.x().value());
        public_key.extend_from_slice(unique.y().value());
        Ok(Self {
            inner: Arc::new(Mutex::new(TpmKeyState {
                context,
                handle: result.key_handle,
                public_key,
            })),
        })
    }

    /// Return a rustls signer using ECDSA-P256-SHA256 (TLS scheme 0x0403).
    pub fn signer(&self) -> TpmSigner {
        TpmSigner {
            inner: self.inner.clone(),
        }
    }

    /// Uncompressed SEC1 public point obtained from the TPM's public response.
    pub fn public_key_sec1(&self) -> Result<Vec<u8>, TpmError> {
        Ok(self
            .inner
            .lock()
            .map_err(|_| TpmError::WrapperError(tss_esapi::WrapperErrorKind::InvalidParam))?
            .public_key
            .clone())
    }
}

/// rustls signer which hashes TLS's message with SHA-256 and asks the TPM to sign it.
#[derive(Clone)]
pub struct TpmSigner {
    inner: Arc<Mutex<TpmKeyState>>,
}

impl fmt::Debug for TpmSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TpmSigner").finish_non_exhaustive()
    }
}

impl Signer for TpmSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, TlsError> {
        // The TPM hash command also returns the validation ticket required by TPM2_Sign.
        let data = tss_esapi::structures::MaxBuffer::try_from(message)
            .map_err(|e| TlsError::General(format!("TPM message: {e}")))?;
        let mut state = self
            .inner
            .lock()
            .map_err(|_| TlsError::General("TPM context lock poisoned".into()))?;
        state.context.clear_sessions();
        let (digest, ticket) = state
            .context
            .hash(data, HashingAlgorithm::Sha256, Hierarchy::Null)
            .map_err(|e| TlsError::General(format!("TPM hashing failed: {e}")))?;
        state.context.set_sessions((
            Some(tss_esapi::interface_types::session_handles::AuthSession::Password),
            None,
            None,
        ));
        let handle = state.handle;
        let signature = state
            .context
            .sign(
                handle,
                digest,
                TpmSignatureScheme::EcDsa {
                    hash_scheme: HashScheme::new(HashingAlgorithm::Sha256),
                },
                ticket,
            )
            .map_err(|e| TlsError::General(format!("TPM signing failed: {e}")))?;
        let tss_esapi::structures::Signature::EcDsa(signature) = signature else {
            return Err(TlsError::General(
                "TPM returned a non-ECDSA signature".into(),
            ));
        };
        Ok(ecdsa_der(
            signature.signature_r().value(),
            signature.signature_s().value(),
        ))
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_NISTP256_SHA256
    }
}

// Encode the two TPM big-endian integers in the ASN.1 DER form expected by rustls.
fn ecdsa_der(r: &[u8], s: &[u8]) -> Vec<u8> {
    fn integer(bytes: &[u8]) -> Vec<u8> {
        let first = bytes
            .iter()
            .position(|b| *b != 0)
            .unwrap_or(bytes.len().saturating_sub(1));
        let value = &bytes[first..];
        let mut out = Vec::with_capacity(value.len() + 3);
        out.push(0x02);
        out.push((value.len() + usize::from(value[0] & 0x80 != 0)) as u8);
        if value[0] & 0x80 != 0 {
            out.push(0);
        }
        out.extend_from_slice(value);
        out
    }
    let r = integer(r);
    let s = integer(s);
    let mut body = Vec::with_capacity(r.len() + s.len());
    body.extend(r);
    body.extend(s);
    let mut der = Vec::with_capacity(body.len() + 2);
    der.extend([0x30, body.len() as u8]);
    der.extend(body);
    der
}
