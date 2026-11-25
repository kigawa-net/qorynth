//! TPM-backed P-256 node identities and signing.

mod identity;

pub use identity::{
    DEFAULT_PERSISTENT_HANDLE, IdentityError, IdentityMetadata, IdentityOptions, ProofOfPossession,
    TpmIdentity,
};

use std::fmt;
use std::sync::{Arc, Mutex};

use rustls::sign::Signer;
use rustls::{Error as TlsError, SignatureScheme};
use tss_esapi::constants::tss::{TPM2_RH_NULL, TPM2_ST_HASHCHECK};
use tss_esapi::handles::KeyHandle;
use tss_esapi::interface_types::algorithm::{EccSchemeAlgorithm, HashingAlgorithm};
use tss_esapi::interface_types::resource_handles::Hierarchy;
use tss_esapi::interface_types::session_handles::AuthSession;
use tss_esapi::structures::{
    Auth, Digest, EccScheme, Public, Signature, SignatureScheme as TpmSignatureScheme,
};
use tss_esapi::tcti_ldr::TctiNameConf;
use tss_esapi::tss2_esys::TPMT_TK_HASHCHECK;
use tss_esapi::{Context, Error as TpmError, WrapperErrorKind};

/// A loaded, TPM-resident P-256 signing key. The private key never leaves the TPM.
#[derive(Clone)]
pub struct TpmEcdsaKey {
    inner: Arc<Mutex<TpmKeyState>>,
    public_key: [u8; 65],
}

struct TpmKeyState {
    context: Context,
    handle: KeyHandle,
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
        context.tr_set_auth(Hierarchy::Owner.into(), Auth::default())?;
        let public = identity::signing_template(None)?;
        context.set_sessions((Some(AuthSession::Password), None, None));
        let result = context.create_primary(Hierarchy::Owner, public, None, None, None, None)?;
        let public_key = sec1_point(&result.out_public)?;
        Self::from_loaded(context, result.key_handle, public_key, Auth::default())
    }

    fn from_loaded(
        mut context: Context,
        handle: KeyHandle,
        public_key: [u8; 65],
        auth: Auth,
    ) -> Result<Self, TpmError> {
        context.tr_set_auth(handle.into(), auth)?;
        context.set_sessions((Some(AuthSession::Password), None, None));
        Ok(Self {
            inner: Arc::new(Mutex::new(TpmKeyState { context, handle })),
            public_key,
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
        Ok(self.public_key.to_vec())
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

impl TpmSigner {
    fn sign_der(&self, message: &[u8]) -> Result<Vec<u8>, IdentityError> {
        let digest = ring::digest::digest(&ring::digest::SHA256, message);
        let digest = Digest::try_from(digest.as_ref())?;
        // An unrestricted signing key accepts the null validation ticket for a host digest.
        let ticket = TPMT_TK_HASHCHECK {
            tag: TPM2_ST_HASHCHECK,
            hierarchy: TPM2_RH_NULL,
            digest: Default::default(),
        };
        let mut state = self
            .inner
            .lock()
            .map_err(|_| IdentityError::ContextPoisoned)?;
        let handle = state.handle;
        let signature =
            state
                .context
                .sign(handle, digest, TpmSignatureScheme::Null, ticket.try_into()?)?;
        let Signature::EcDsa(signature) = signature else {
            return Err(IdentityError::InvalidSignature);
        };
        Ok(ecdsa_der(
            signature.signature_r().value(),
            signature.signature_s().value(),
        ))
    }
}

impl Signer for TpmSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, TlsError> {
        self.sign_der(message)
            .map_err(|err| TlsError::General(err.to_string()))
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_NISTP256_SHA256
    }
}

fn signing_scheme() -> Result<EccScheme, TpmError> {
    EccScheme::create(
        EccSchemeAlgorithm::EcDsa,
        Some(HashingAlgorithm::Sha256),
        None,
    )
}

fn sec1_point(public: &Public) -> Result<[u8; 65], TpmError> {
    let invalid = TpmError::WrapperError(WrapperErrorKind::WrongValueFromTpm);
    let Public::Ecc { unique, .. } = public else {
        return Err(invalid);
    };
    let mut point = [0; 65];
    point[0] = 4;
    let (x, y) = point[1..].split_at_mut(32);
    for (coordinate, field) in [(unique.x(), x), (unique.y(), y)] {
        let value = coordinate.value();
        if value.is_empty() || value.len() > field.len() {
            return Err(invalid);
        }
        let start = field.len() - value.len();
        field[start..].copy_from_slice(value);
    }
    Ok(point)
}

// Encode the two TPM big-endian integers in the ASN.1 DER form expected by rustls.
fn ecdsa_der(r: &[u8], s: &[u8]) -> Vec<u8> {
    fn integer(bytes: &[u8]) -> Vec<u8> {
        let first = bytes
            .iter()
            .position(|b| *b != 0)
            .unwrap_or(bytes.len().saturating_sub(1));
        let value = bytes
            .get(first..)
            .filter(|value| !value.is_empty())
            .unwrap_or(&[0]);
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
