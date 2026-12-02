use std::fs::{File, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use qorynth_proto::RecordSigner;
use ring::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
use rustls::pki_types::SubjectPublicKeyInfoDer;
use rustls::sign::{Signer, SigningKey};
use rustls::{SignatureAlgorithm, SignatureScheme};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tss_esapi::constants::CapabilityType;
use tss_esapi::constants::tss::{TPM2_PERSISTENT_FIRST, TPM2_PLATFORM_PERSISTENT};
use tss_esapi::handles::{KeyHandle, TpmHandle};
use tss_esapi::interface_types::algorithm::{HashingAlgorithm, PublicAlgorithm};
use tss_esapi::interface_types::ecc::EccCurve;
use tss_esapi::interface_types::key_bits::RsaKeyBits;
use tss_esapi::interface_types::resource_handles::{Hierarchy, Provision};
use tss_esapi::interface_types::session_handles::AuthSession;
use tss_esapi::structures::{
    Auth, CapabilityData, Digest, EccPoint, Public, PublicBuilder, PublicEccParametersBuilder,
    RsaExponent, SymmetricDefinitionObject,
};
use tss_esapi::tcti_ldr::TctiNameConf;
use tss_esapi::{Context, Error as TpmError};
use tss_esapi::{attributes::ObjectAttributesBuilder, handles::PersistentTpmHandle};

use crate::{TpmEcdsaKey, TpmSigner, sec1_point, signing_scheme};

pub const DEFAULT_PERSISTENT_HANDLE: u32 = 0x8101_0000;
const METADATA_HEADER: &[u8] = b"qorynth-tpm-identity\x01";
const MAX_METADATA_BYTES: u64 = 256;
const POP_DOMAIN: &[u8] = b"qorynth/tpm-pop/v1\0";

// DER SubjectPublicKeyInfo for id-ecPublicKey and prime256v1, up to the SEC1 point.
const P256_SPKI_PREFIX: &[u8] = &[
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

#[derive(Debug, Error)]
pub enum IdentityError {
    #[error("could not connect to the TPM: {0}")]
    TpmUnavailable(#[source] TpmError),
    #[error("TPM command failed: {0}")]
    Tpm(#[from] TpmError),
    #[error("invalid Owner persistent handle {0:#010x}")]
    InvalidHandle(u32),
    #[error("TPM handle {0:#010x} is occupied and has no matching local identity metadata")]
    HandleOccupied(u32),
    #[error("TPM identity is missing from persistent handle {0:#010x}")]
    HandleMissing(u32),
    #[error("identity metadata does not match the configured handle or TPM public identity")]
    IdentityMismatch,
    #[error("invalid TPM identity metadata")]
    InvalidMetadata,
    #[error("unexpected TPM capability response")]
    InvalidCapability,
    #[error("unexpected TPM signing key public parameters")]
    InvalidPublic,
    #[error("invalid ECDSA signature")]
    InvalidSignature,
    #[error("TPM context lock poisoned")]
    ContextPoisoned,
    #[error("TPM identity metadata I/O failed: {0}")]
    MetadataIo(#[from] io::Error),
    #[error("TPM identity metadata encoding failed: {0}")]
    MetadataEncoding(#[from] postcard::Error),
    #[error("system clock precedes the Unix epoch: {0}")]
    Clock(#[from] std::time::SystemTimeError),
}

/// Provisioning options. Authorization values are kept out of the metadata.
pub struct IdentityOptions {
    pub handle: u32,
    pub owner_auth: Auth,
    pub key_auth: Auth,
    /// Optional SHA-256 policy digest for the public template. The signer uses
    /// password authorization through userWithAuth, so this hook alone does not
    /// enforce PCR restrictions. Policy session support is left to a later phase.
    pub auth_policy: Option<[u8; 32]>,
}

impl Default for IdentityOptions {
    fn default() -> Self {
        Self {
            handle: DEFAULT_PERSISTENT_HANDLE,
            owner_auth: Auth::default(),
            key_auth: Auth::default(),
            auth_policy: None,
        }
    }
}

/// Public identity metadata. The file contains a versioned header and postcard data.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct IdentityMetadata {
    pub handle: u32,
    pub tpm_name: Vec<u8>,
    pub spki_der: Vec<u8>,
    /// Seconds since the Unix epoch at provisioning time.
    pub created_at: u64,
}

impl IdentityMetadata {
    pub fn load(path: impl AsRef<Path>) -> Result<Self, IdentityError> {
        let mut bytes = Vec::new();
        File::open(path)?
            .take(MAX_METADATA_BYTES + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_METADATA_BYTES {
            return Err(IdentityError::InvalidMetadata);
        }
        let data = bytes
            .strip_prefix(METADATA_HEADER)
            .ok_or(IdentityError::InvalidMetadata)?;
        let (metadata, trailing) = postcard::take_from_bytes(data)?;
        if !trailing.is_empty() {
            return Err(IdentityError::InvalidMetadata);
        }
        Ok(metadata)
    }

    /// Atomically write a new 0600 metadata file. An existing path is preserved.
    pub fn save(&self, path: impl AsRef<Path>) -> Result<(), IdentityError> {
        let path = path.as_ref();
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let data = postcard::to_allocvec(self)?;
        if (METADATA_HEADER.len() + data.len()) as u64 > MAX_METADATA_BYTES {
            return Err(IdentityError::InvalidMetadata);
        }
        let mut file = tempfile::NamedTempFile::new_in(parent)?;
        file.as_file()
            .set_permissions(Permissions::from_mode(0o600))?;
        file.write_all(METADATA_HEADER)?;
        file.write_all(&data)?;
        file.as_file().sync_all()?;
        file.persist_noclobber(path).map_err(|err| err.error)?;
        File::open(parent)?.sync_all()?;
        Ok(())
    }
}

/// A persistent node identity. Clones share a serialized TPM signing context.
#[derive(Clone, Debug)]
pub struct TpmIdentity {
    key: TpmEcdsaKey,
    metadata: IdentityMetadata,
}

impl TpmIdentity {
    /// Provision a new identity when both the metadata path and handle are vacant.
    /// If metadata already exists, validate and reopen it. Keep the metadata on
    /// failures after its publication so later calls can check this exact key.
    pub fn provision(
        tcti: TctiNameConf,
        path: impl AsRef<Path>,
        options: IdentityOptions,
    ) -> Result<Self, IdentityError> {
        let path = path.as_ref();
        let persistent = owner_handle(options.handle)?;
        match IdentityMetadata::load(path) {
            Ok(metadata) => {
                if metadata.handle != options.handle {
                    return Err(IdentityError::IdentityMismatch);
                }
                return Self::open(tcti, metadata, options.key_auth);
            }
            Err(IdentityError::MetadataIo(err)) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }

        let mut context = Context::new(tcti).map_err(IdentityError::TpmUnavailable)?;
        if handle_exists(&mut context, persistent)? {
            return Err(IdentityError::HandleOccupied(options.handle));
        }

        context.tr_set_auth(Hierarchy::Owner.into(), options.owner_auth)?;
        context.set_sessions((Some(AuthSession::Password), None, None));
        let storage_template = tss_esapi::utils::create_restricted_decryption_rsa_public(
            SymmetricDefinitionObject::AES_128_CFB,
            RsaKeyBits::Rsa2048,
            RsaExponent::default(),
        )?;
        let parent = context
            .create_primary(Hierarchy::Owner, storage_template, None, None, None, None)?
            .key_handle;
        let child = context.create(
            parent,
            signing_template(options.auth_policy)?,
            Some(options.key_auth.clone()),
            None,
            None,
            None,
        )?;
        let child_handle = context.load(parent, child.out_private, child.out_public)?;
        context.flush_context(parent.into())?;

        let (public, name, _) =
            context.execute_without_session(|context| context.read_public(child_handle))?;
        let point = identity_point(&public)?;
        let metadata = IdentityMetadata {
            handle: options.handle,
            tpm_name: name.value().to_vec(),
            spki_der: p256_spki(&point),
            created_at: SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
        };

        // Reserve the identity on disk before EvictControl. If its outcome is
        // uncertain, a retry can verify the Name or fail closed on a missing key.
        metadata.save(path)?;
        // The object argument is transient, so this command can only add a
        // mapping. The TPM rejects an occupied destination, including races.
        let handle =
            context.evict_control(Provision::Owner, child_handle.into(), persistent.into())?;
        context.flush_context(child_handle.into())?;
        let key =
            TpmEcdsaKey::from_loaded(context, KeyHandle::from(handle), point, options.key_auth)?;
        Ok(Self { key, metadata })
    }

    /// Restore an identity from disk using a fresh TPM context.
    pub fn restore(
        tcti: TctiNameConf,
        path: impl AsRef<Path>,
        key_auth: Auth,
    ) -> Result<Self, IdentityError> {
        Self::open(tcti, IdentityMetadata::load(path)?, key_auth)
    }

    /// Restore using previously loaded metadata. Both the Name and DER SPKI
    /// are compared to the public area read from the persistent handle.
    pub fn open(
        tcti: TctiNameConf,
        metadata: IdentityMetadata,
        key_auth: Auth,
    ) -> Result<Self, IdentityError> {
        let persistent = owner_handle(metadata.handle)?;
        let mut context = Context::new(tcti).map_err(IdentityError::TpmUnavailable)?;
        if !handle_exists(&mut context, persistent)? {
            return Err(IdentityError::HandleMissing(metadata.handle));
        }
        let handle = KeyHandle::from(context.tr_from_tpm_public(persistent.into())?);
        let (public, name, _) = context.read_public(handle)?;
        let point = identity_point(&public)?;
        if name.value() != metadata.tpm_name || p256_spki(&point) != metadata.spki_der {
            return Err(IdentityError::IdentityMismatch);
        }
        let key = TpmEcdsaKey::from_loaded(context, handle, point, key_auth)?;
        Ok(Self { key, metadata })
    }

    pub fn metadata(&self) -> &IdentityMetadata {
        &self.metadata
    }

    pub fn spki_der(&self) -> &[u8] {
        &self.metadata.spki_der
    }

    pub fn signer(&self) -> TpmSigner {
        self.key.signer()
    }

    /// Sign the verifier's fresh challenge for this identity.
    pub fn prove_possession(&self, challenge: &[u8]) -> Result<ProofOfPossession, IdentityError> {
        let spki_der = self.spki_der().to_vec();
        let signature_der = self.signer().sign_der(&pop_message(&spki_der, challenge))?;
        Ok(ProofOfPossession {
            spki_der,
            signature_der,
        })
    }
}

impl SigningKey for TpmIdentity {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&SignatureScheme::ECDSA_NISTP256_SHA256)
            .then(|| Box::new(self.signer()) as Box<dyn Signer>)
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(SubjectPublicKeyInfoDer::from(self.spki_der()))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }
}

impl RecordSigner for TpmIdentity {
    fn spki_der(&self) -> &[u8] {
        self.spki_der()
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
        Ok(self.signer().sign_der(message)?)
    }
}

/// Qorynth v1 proof of possession. The P-256 signature is ASN.1 DER ECDSA
/// over SHA-256 of `b"qorynth/tpm-pop/v1\0" || spki_der || challenge`.
/// The P-256 SPKI is canonical and fixed at 91 bytes. The verifier supplies
/// the original challenge, which travels separately from the proof.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProofOfPossession {
    pub spki_der: Vec<u8>,
    pub signature_der: Vec<u8>,
}

impl ProofOfPossession {
    pub fn verify(&self, challenge: &[u8]) -> Result<(), IdentityError> {
        let point = self
            .spki_der
            .strip_prefix(P256_SPKI_PREFIX)
            .filter(|point| point.len() == 65 && point.starts_with(&[4]))
            .ok_or(IdentityError::InvalidPublic)?;
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, point)
            .verify(&pop_message(&self.spki_der, challenge), &self.signature_der)
            .map_err(|_| IdentityError::InvalidSignature)
    }
}

fn pop_message(spki_der: &[u8], challenge: &[u8]) -> Vec<u8> {
    [POP_DOMAIN, spki_der, challenge].concat()
}

fn owner_handle(handle: u32) -> Result<PersistentTpmHandle, IdentityError> {
    if !(TPM2_PERSISTENT_FIRST..TPM2_PLATFORM_PERSISTENT).contains(&handle) {
        return Err(IdentityError::InvalidHandle(handle));
    }
    Ok(PersistentTpmHandle::new(handle)?)
}

fn handle_exists(
    context: &mut Context,
    handle: PersistentTpmHandle,
) -> Result<bool, IdentityError> {
    // GetCapability returns the first handle at or after this property.
    let (capability, _) = context.get_capability(CapabilityType::Handles, handle.into(), 1)?;
    let CapabilityData::Handles(handles) = capability else {
        return Err(IdentityError::InvalidCapability);
    };
    Ok(handles.first() == Some(&TpmHandle::from(handle)))
}

pub(super) fn signing_template(policy: Option<[u8; 32]>) -> Result<Public, TpmError> {
    let attributes = ObjectAttributesBuilder::new()
        .with_fixed_tpm(true)
        .with_fixed_parent(true)
        .with_sensitive_data_origin(true)
        .with_user_with_auth(true)
        .with_sign_encrypt(true)
        .build()?;
    let parameters = PublicEccParametersBuilder::new_unrestricted_signing_key(
        signing_scheme()?,
        EccCurve::NistP256,
    )
    .build()?;
    let mut public = PublicBuilder::new()
        .with_public_algorithm(PublicAlgorithm::Ecc)
        .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
        .with_object_attributes(attributes)
        .with_ecc_parameters(parameters)
        .with_ecc_unique_identifier(EccPoint::default());
    if let Some(digest) = policy {
        public = public.with_auth_policy(Digest::try_from(digest.as_slice())?);
    }
    public.build()
}

fn identity_point(public: &Public) -> Result<[u8; 65], IdentityError> {
    let Public::Ecc { parameters, .. } = public else {
        return Err(IdentityError::InvalidPublic);
    };
    let attributes = public.object_attributes();
    if public.name_hashing_algorithm() != HashingAlgorithm::Sha256
        || parameters.ecc_curve() != EccCurve::NistP256
        || parameters.ecc_scheme() != signing_scheme()?
        || !attributes.fixed_tpm()
        || !attributes.fixed_parent()
        || !attributes.sensitive_data_origin()
        || !attributes.user_with_auth()
        || !attributes.sign_encrypt()
        || attributes.decrypt()
        || attributes.restricted()
    {
        return Err(IdentityError::InvalidPublic);
    }
    Ok(sec1_point(public)?)
}

fn p256_spki(point: &[u8; 65]) -> Vec<u8> {
    [P256_SPKI_PREFIX, point].concat()
}
