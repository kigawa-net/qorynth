use qorynth_proto::{
    NodeId,
    auth::{CertRole, san_uri},
};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, Ia5String,
    IsCa, KeyIdMethod, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType,
    SubjectPublicKeyInfo,
};
use ring::rand::{SecureRandom, SystemRandom};
use rustls_pki_types::{CertificateDer, DnsName, UnixTime};
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};
use x509_parser::{
    certification_request::X509CertificationRequest, prelude::FromDer,
    x509::SubjectPublicKeyInfo as ParsedSpki,
};

use crate::{
    CaProfile, LeafProfile, LeafSubject, PkiError,
    chain::{ca_roles, certificate, check_p256, check_signature_algorithm, check_time, validity},
    profile::{CA_ROLE_URI_PREFIX, leaf_usages},
};

struct Ca {
    der: CertificateDer<'static>,
    issuer: Certificate,
    key: KeyPair,
}

pub struct RootCa(Ca);
pub struct IntermediateCa(Ca);

impl RootCa {
    /// The CA key can be local or constructed with `rcgen::KeyPair::from_remote`.
    pub fn new_self_signed(
        profile: CaProfile,
        key: KeyPair,
        now: UnixTime,
    ) -> Result<Self, PkiError> {
        let spki = key.public_key_der();
        parse_spki(&spki)?;
        let params = ca_params(&profile, 1, now, None, &spki)?;
        let issuer = params.self_signed(&key)?;
        let der = issuer.der().clone();
        certificate(&der)?
            .verify_signature(None)
            .map_err(|_| PkiError::UnknownCa)?;
        Ok(Self(Ca { der, issuer, key }))
    }

    pub fn from_certificate(der: CertificateDer<'static>, key: KeyPair) -> Result<Self, PkiError> {
        let cert = certificate(&der)?;
        if cert.subject() != cert.issuer() || cert.verify_signature(None).is_err() {
            return Err(PkiError::UnknownCa);
        }
        Ca::load(der, key, 1).map(Self)
    }

    pub fn certificate_der(&self) -> &CertificateDer<'static> {
        &self.0.der
    }

    pub fn issue_intermediate(
        &self,
        profile: CaProfile,
        key: KeyPair,
        now: UnixTime,
    ) -> Result<IntermediateCa, PkiError> {
        let root = certificate(&self.0.der)?;
        check_time(&root, now)?;
        let roles = ca_roles(&root, 1)?;
        if !profile
            .permitted_roles
            .iter()
            .all(|role| roles.contains(role))
        {
            return Err(PkiError::WrongRole);
        }
        let spki = key.public_key_der();
        parse_spki(&spki)?;
        if root.public_key().raw == spki {
            return Err(PkiError::InvalidCa);
        }
        let params = ca_params(&profile, 0, now, Some(validity(&root)?.1), &spki)?;
        let issuer = params.signed_by(&key, &self.0.issuer, &self.0.key)?;
        let der = issuer.der().clone();
        verify_issued(&der, &root, &spki)?;
        Ok(IntermediateCa(Ca { der, issuer, key }))
    }
}

impl IntermediateCa {
    /// Load an issuer certificate and its matching local or remote signer.
    pub fn from_certificate(der: CertificateDer<'static>, key: KeyPair) -> Result<Self, PkiError> {
        Ca::load(der, key, 0).map(Self)
    }

    pub fn certificate_der(&self) -> &CertificateDer<'static> {
        &self.0.der
    }

    pub fn issue_leaf(
        &self,
        subject: LeafSubject<'_>,
        profile: &LeafProfile,
        now: UnixTime,
    ) -> Result<CertificateDer<'static>, PkiError> {
        let issuer = certificate(&self.0.der)?;
        check_time(&issuer, now)?;
        if ca_roles(&issuer, 0)?.as_slice() != [profile.role] {
            return Err(PkiError::WrongRole);
        }
        let spki = subject_spki(subject)?;
        if spki == issuer.public_key().raw {
            return Err(PkiError::SpkiMismatch);
        }
        let public_key = SubjectPublicKeyInfo::from_der(&spki)?;
        let id = NodeId::from_spki(&spki);
        let common_name = format!("{}-{}", profile.role, &id.to_string()[..16]);
        let mut params = params(
            &common_name,
            profile.validity.days(),
            now,
            Some(validity(&issuer)?.1),
        )?;
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params
            .subject_alt_names
            .push(uri(san_uri(&profile.cluster, profile.role, &id))?);
        if let Some(dns) = &profile.seal_server_dns {
            if profile.role != CertRole::Seal || DnsName::try_from(dns.as_str()).is_err() {
                return Err(PkiError::SanMismatch);
            }
            params
                .subject_alt_names
                .push(SanType::DnsName(Ia5String::try_from(dns.as_str())?));
        }
        let (client, server) = leaf_usages(profile.role, profile.seal_server_dns.is_some());
        if client {
            params
                .extended_key_usages
                .push(ExtendedKeyUsagePurpose::ClientAuth);
        }
        if server {
            params
                .extended_key_usages
                .push(ExtendedKeyUsagePurpose::ServerAuth);
        }
        let leaf = params.signed_by(&public_key, &self.0.issuer, &self.0.key)?;
        verify_issued(leaf.der(), &issuer, &spki)?;
        Ok(leaf.der().clone())
    }
}

impl Ca {
    fn load(der: CertificateDer<'static>, key: KeyPair, path_len: u32) -> Result<Self, PkiError> {
        let cert = certificate(&der)?;
        ca_roles(&cert, path_len)?;
        if key.public_key_der() != cert.public_key().raw {
            return Err(PkiError::SpkiMismatch);
        }
        // rcgen 0.13 requires a Certificate to carry issuer metadata. Use a local
        // temporary key for this template, so loading a remote key never signs.
        let template_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let issuer = CertificateParams::from_ca_cert_der(&der)?.self_signed(&template_key)?;
        Ok(Self { der, issuer, key })
    }
}

fn subject_spki(subject: LeafSubject<'_>) -> Result<Vec<u8>, PkiError> {
    let spki = match subject {
        LeafSubject::Spki(der) => parse_spki(der)?,
        LeafSubject::Csr(der) => {
            let (rest, csr) =
                X509CertificationRequest::from_der(der).map_err(|_| PkiError::Malformed)?;
            if !rest.is_empty() || csr.signature_value.unused_bits != 0 {
                return Err(PkiError::Malformed);
            }
            check_signature_algorithm(&csr.signature_algorithm)?;
            let spki = csr.certification_request_info.subject_pki.clone();
            check_p256(&spki)?;
            csr.verify_signature()
                .map_err(|_| PkiError::InvalidCsrSignature)?;
            spki
        }
    };
    Ok(spki.raw.to_vec())
}

fn parse_spki(der: &[u8]) -> Result<ParsedSpki<'_>, PkiError> {
    let (rest, spki) = ParsedSpki::from_der(der).map_err(|_| PkiError::Malformed)?;
    if !rest.is_empty() {
        return Err(PkiError::Malformed);
    }
    check_p256(&spki)?;
    Ok(spki)
}

fn verify_issued(
    der: &[u8],
    issuer: &x509_parser::certificate::X509Certificate<'_>,
    spki: &[u8],
) -> Result<(), PkiError> {
    let cert = certificate(der)?;
    if cert.public_key().raw != spki {
        return Err(PkiError::SpkiMismatch);
    }
    if cert.issuer() != issuer.subject()
        || cert.verify_signature(Some(issuer.public_key())).is_err()
    {
        return Err(PkiError::UnknownCa);
    }
    Ok(())
}

fn params(
    common_name: &str,
    days: u32,
    now: UnixTime,
    issuer_end: Option<u64>,
) -> Result<CertificateParams, PkiError> {
    let epoch_time = |secs| {
        let secs = i64::try_from(secs).map_err(|_| PkiError::InvalidValidity)?;
        OffsetDateTime::from_unix_timestamp(secs).map_err(|_| PkiError::InvalidValidity)
    };
    let not_before = epoch_time(now.as_secs())?;
    let mut not_after = not_before
        .checked_add(Duration::days(i64::from(days)))
        .ok_or(PkiError::InvalidValidity)?;
    if let Some(end) = issuer_end {
        not_after = not_after.min(epoch_time(end)?);
    }
    if not_before >= not_after {
        return Err(PkiError::InvalidValidity);
    }
    let mut serial = [0; 20];
    SystemRandom::new()
        .fill(&mut serial)
        .map_err(|_| rcgen::Error::RingUnspecified)?;
    // Keep the serial positive and nonzero under RFC 5280's 20-octet limit.
    serial[0] = (serial[0] & 0x3f) | 0x40;
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, common_name);
    params.not_before = not_before;
    params.not_after = not_after;
    params.serial_number = Some(serial.to_vec().into());
    params.use_authority_key_identifier_extension = issuer_end.is_some();
    Ok(params)
}

fn ca_params(
    profile: &CaProfile,
    path_len: u8,
    now: UnixTime,
    issuer_end: Option<u64>,
    spki: &[u8],
) -> Result<CertificateParams, PkiError> {
    if !profile.is_ca || profile.path_len != path_len || profile.common_name.trim().is_empty() {
        return Err(PkiError::InvalidCa);
    }
    let roles = &profile.permitted_roles;
    if roles.is_empty()
        || (path_len == 0 && roles.len() != 1)
        || roles
            .iter()
            .enumerate()
            .any(|(i, role)| roles[..i].contains(role))
    {
        return Err(PkiError::WrongRole);
    }
    let mut params = params(&profile.common_name, profile.validity_days, now, issuer_end)?;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(path_len));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    params.key_identifier_method = KeyIdMethod::PreSpecified(Sha256::digest(spki)[..20].to_vec());
    for role in roles {
        params
            .subject_alt_names
            .push(uri(format!("{CA_ROLE_URI_PREFIX}{role}"))?);
    }
    Ok(params)
}

fn uri(value: String) -> Result<SanType, PkiError> {
    Ok(SanType::URI(Ia5String::try_from(value)?))
}
