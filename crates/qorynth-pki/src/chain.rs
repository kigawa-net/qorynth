use qorynth_proto::{
    NodeId,
    auth::{CertFingerprint, CertRole, ClusterId, parse_san_uri},
};
use rustls_pki_types::{CertificateDer, DnsName, UnixTime};
use x509_parser::{
    extensions::{GeneralName, ParsedExtension},
    oid_registry::{OID_EC_P256, OID_KEY_TYPE_EC_PUBLIC_KEY, OID_SIG_ECDSA_WITH_SHA256},
    prelude::{FromDer, X509Certificate},
    x509::{AlgorithmIdentifier, SubjectPublicKeyInfo},
};

use crate::{
    PkiError,
    profile::{CA_ROLE_URI_PREFIX, leaf_usages},
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CertificateInfo {
    pub subject: String,
    pub issuer: String,
    pub fingerprint: CertFingerprint,
    pub not_before_epoch_secs: u64,
    pub not_after_epoch_secs: u64,
    pub is_ca: bool,
    pub san_uris: Vec<String>,
    pub dns_names: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedLeaf {
    pub node_id: NodeId,
    pub role: CertRole,
    pub cluster: ClusterId,
    pub fingerprint: CertFingerprint,
    pub not_after_epoch_secs: u64,
    pub client_auth: bool,
    pub server_auth: bool,
    pub dns_name: Option<String>,
}

/// Read public certificate metadata without establishing trust.
pub fn inspect_certificate(der: &[u8]) -> Result<CertificateInfo, PkiError> {
    let cert = certificate(der)?;
    let (not_before_epoch_secs, not_after_epoch_secs) = validity(&cert)?;
    let mut san_uris = Vec::new();
    let mut dns_names = Vec::new();
    if let Some(san) = cert
        .subject_alternative_name()
        .map_err(|_| PkiError::Malformed)?
    {
        for name in &san.value.general_names {
            match name {
                GeneralName::URI(uri) => san_uris.push((*uri).to_owned()),
                GeneralName::DNSName(dns) => dns_names.push((*dns).to_owned()),
                _ => {}
            }
        }
    }
    Ok(CertificateInfo {
        subject: cert.subject().to_string(),
        issuer: cert.issuer().to_string(),
        fingerprint: CertFingerprint::from_der(der),
        not_before_epoch_secs,
        not_after_epoch_secs,
        is_ca: cert.is_ca(),
        san_uris,
        dns_names,
    })
}

/// Verify the exact Root → pinned intermediate → leaf path and the Qorynth identity.
/// Membership and connection direction are checked by the caller.
pub fn verify_leaf_chain(
    leaf_der: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
    trust_anchor_root: &CertificateDer<'_>,
    pinned_intermediate_der: &CertificateDer<'_>,
    expected: Option<(NodeId, CertRole, ClusterId)>,
    now: UnixTime,
) -> Result<VerifiedLeaf, PkiError> {
    let [intermediate_der] = intermediates else {
        return Err(PkiError::IntermediateNotPinned);
    };
    if intermediate_der != pinned_intermediate_der {
        return Err(PkiError::IntermediateNotPinned);
    }
    let root = certificate(trust_anchor_root)?;
    let intermediate = certificate(intermediate_der)?;
    let leaf = certificate(leaf_der)?;
    let root_roles = ca_roles(&root, 1)?;
    let intermediate_roles = ca_roles(&intermediate, 0)?;
    if root.public_key().raw == intermediate.public_key().raw {
        return Err(PkiError::InvalidCa);
    }
    if leaf.public_key().raw == root.public_key().raw
        || leaf.public_key().raw == intermediate.public_key().raw
    {
        return Err(PkiError::SpkiMismatch);
    }
    if root.subject() != root.issuer() || root.verify_signature(None).is_err() {
        return Err(PkiError::UnknownCa);
    }
    if intermediate.issuer() != root.subject()
        || intermediate
            .verify_signature(Some(root.public_key()))
            .is_err()
    {
        return Err(PkiError::UnknownCa);
    }
    for cert in [&root, &intermediate, &leaf] {
        check_time(cert, now)?;
    }
    check_issuer_validity(&intermediate, &root)?;
    check_issuer_validity(&leaf, &intermediate)?;

    let verified = leaf_identity(&leaf, leaf_der)?;
    if intermediate_roles.as_slice() != [verified.role] || !root_roles.contains(&verified.role) {
        return Err(PkiError::WrongRole);
    }
    if let Some((id, role, cluster)) = expected {
        if verified.cluster != cluster {
            return Err(PkiError::SanMismatch);
        }
        if verified.role != role {
            return Err(PkiError::WrongRole);
        }
        if verified.node_id != id {
            return Err(PkiError::SpkiMismatch);
        }
    }

    let anchor = webpki::anchor_from_trusted_cert(trust_anchor_root).map_err(map_webpki)?;
    let anchors = [anchor];
    let end = webpki::EndEntityCert::try_from(leaf_der).map_err(map_webpki)?;
    let usages = [
        (verified.client_auth, webpki::KeyUsage::client_auth()),
        (verified.server_auth, webpki::KeyUsage::server_auth()),
    ];
    for (_, usage) in usages.into_iter().filter(|(enabled, _)| *enabled) {
        end.verify_for_usage(
            &[webpki::ring::ECDSA_P256_SHA256],
            &anchors,
            intermediates,
            now,
            usage,
            None,
            Some(&|path| {
                let mut used = path.intermediate_certificates();
                if used
                    .next()
                    .is_some_and(|cert| cert.der() == *pinned_intermediate_der)
                    && used.next().is_none()
                {
                    Ok(())
                } else {
                    Err(webpki::Error::UnknownIssuer)
                }
            }),
        )
        .map_err(map_webpki)?;
    }
    Ok(verified)
}

fn leaf_identity(cert: &X509Certificate<'_>, der: &[u8]) -> Result<VerifiedLeaf, PkiError> {
    check_signature_algorithm(&cert.signature_algorithm)?;
    check_p256(cert.public_key())?;
    let constraints = cert.basic_constraints().map_err(|_| PkiError::Malformed)?;
    if !constraints.is_some_and(|ext| !ext.value.ca && ext.value.path_len_constraint.is_none()) {
        return Err(PkiError::InvalidCa);
    }
    check_key_usage(cert, 1)?; // digitalSignature
    let mut uri = None;
    let mut dns_name = None;
    for name in san_names(cert)? {
        match name {
            GeneralName::URI(value) if uri.is_none() => uri = Some(*value),
            GeneralName::DNSName(value) if dns_name.is_none() => {
                DnsName::try_from(*value).map_err(|_| PkiError::SanMismatch)?;
                dns_name = Some((*value).to_owned());
            }
            _ => return Err(PkiError::SanMismatch),
        }
    }
    let (node_id, role, cluster) =
        parse_san_uri(uri.ok_or(PkiError::SanMismatch)?).map_err(|_| PkiError::SanMismatch)?;
    if dns_name.is_some() && role != CertRole::Seal {
        return Err(PkiError::SanMismatch);
    }
    if node_id != NodeId::from_spki(cert.public_key().raw) {
        return Err(PkiError::SpkiMismatch);
    }

    let (client_auth, server_auth) = leaf_usages(role, dns_name.is_some());
    let eku = cert
        .extended_key_usage()
        .map_err(|_| PkiError::MissingEku)?;
    if !eku.is_some_and(|ext| {
        let eku = ext.value;
        eku.client_auth == client_auth
            && eku.server_auth == server_auth
            && !eku.any
            && !eku.code_signing
            && !eku.email_protection
            && !eku.time_stamping
            && !eku.ocsp_signing
            && eku.other.is_empty()
    }) {
        return Err(PkiError::MissingEku);
    }
    Ok(VerifiedLeaf {
        node_id,
        role,
        cluster,
        fingerprint: CertFingerprint::from_der(der),
        not_after_epoch_secs: validity(cert)?.1,
        client_auth,
        server_auth,
        dns_name,
    })
}

pub(crate) fn certificate(der: &[u8]) -> Result<X509Certificate<'_>, PkiError> {
    let (rest, cert) = X509Certificate::from_der(der).map_err(|_| PkiError::Malformed)?;
    if !rest.is_empty()
        || cert.signature_algorithm != cert.tbs_certificate.signature
        || cert.signature_value.unused_bits != 0
    {
        return Err(PkiError::Malformed);
    }
    cert.extensions_map().map_err(|_| PkiError::Malformed)?;
    if cert
        .extensions()
        .iter()
        .any(|ext| matches!(ext.parsed_extension(), ParsedExtension::ParseError { .. }))
    {
        return Err(PkiError::Malformed);
    }
    Ok(cert)
}

pub(crate) fn ca_roles(
    cert: &X509Certificate<'_>,
    path_len: u32,
) -> Result<Vec<CertRole>, PkiError> {
    check_signature_algorithm(&cert.signature_algorithm)?;
    check_p256(cert.public_key())?;
    let constraints = cert.basic_constraints().map_err(|_| PkiError::Malformed)?;
    if !constraints.is_some_and(|ext| {
        ext.critical && ext.value.ca && ext.value.path_len_constraint == Some(path_len)
    }) {
        return Err(PkiError::InvalidCa);
    }
    check_key_usage(cert, 1 << 5)?; // keyCertSign
    // Trust-anchor processing skips most extensions. Limit CA critical extensions
    // to ones enforced by this profile or by WebPKI on the trust anchor.
    if cert.extensions().iter().any(|ext| {
        ext.critical
            && !matches!(
                ext.parsed_extension(),
                ParsedExtension::BasicConstraints(_)
                    | ParsedExtension::KeyUsage(_)
                    | ParsedExtension::NameConstraints(_)
            )
    }) || cert
        .extended_key_usage()
        .map_err(|_| PkiError::Malformed)?
        .is_some()
    {
        return Err(PkiError::InvalidCa);
    }

    let mut roles = Vec::new();
    for name in san_names(cert)? {
        let GeneralName::URI(uri) = name else {
            return Err(PkiError::WrongRole);
        };
        let role = uri
            .strip_prefix(CA_ROLE_URI_PREFIX)
            .and_then(|role| role.parse().ok())
            .ok_or(PkiError::WrongRole)?;
        if roles.contains(&role) {
            return Err(PkiError::WrongRole);
        }
        roles.push(role);
    }
    if roles.is_empty() || (path_len == 0 && roles.len() != 1) {
        return Err(PkiError::WrongRole);
    }
    Ok(roles)
}

fn san_names<'a, 'der>(
    cert: &'a X509Certificate<'der>,
) -> Result<&'a [GeneralName<'der>], PkiError> {
    let san = cert
        .subject_alternative_name()
        .map_err(|_| PkiError::SanMismatch)?
        .ok_or(PkiError::SanMismatch)?;
    Ok(&san.value.general_names)
}

fn check_key_usage(cert: &X509Certificate<'_>, flags: u16) -> Result<(), PkiError> {
    let ku = cert.key_usage().map_err(|_| PkiError::WrongKeyUsage)?;
    if ku.is_some_and(|ext| ext.value.flags == flags) {
        Ok(())
    } else {
        Err(PkiError::WrongKeyUsage)
    }
}

pub(crate) fn check_p256(spki: &SubjectPublicKeyInfo<'_>) -> Result<(), PkiError> {
    let point = spki.subject_public_key.as_ref();
    if spki.algorithm.algorithm != OID_KEY_TYPE_EC_PUBLIC_KEY
        || !spki
            .algorithm
            .parameters
            .as_ref()
            .and_then(|param| param.as_oid().ok())
            .is_some_and(|oid| oid == OID_EC_P256)
        || spki.subject_public_key.unused_bits != 0
        || point.len() != 65
        || point.first() != Some(&4)
        || p256::PublicKey::from_sec1_bytes(point).is_err()
    {
        return Err(PkiError::UnsupportedKey);
    }
    Ok(())
}

pub(crate) fn check_signature_algorithm(
    algorithm: &AlgorithmIdentifier<'_>,
) -> Result<(), PkiError> {
    if algorithm.algorithm == OID_SIG_ECDSA_WITH_SHA256 && algorithm.parameters.is_none() {
        Ok(())
    } else {
        Err(PkiError::UnsupportedSignature)
    }
}

pub(crate) fn validity(cert: &X509Certificate<'_>) -> Result<(u64, u64), PkiError> {
    let time = cert.validity();
    let start =
        u64::try_from(time.not_before.timestamp()).map_err(|_| PkiError::InvalidValidity)?;
    let end = u64::try_from(time.not_after.timestamp()).map_err(|_| PkiError::InvalidValidity)?;
    if start >= end {
        return Err(PkiError::InvalidValidity);
    }
    Ok((start, end))
}

pub(crate) fn check_time(cert: &X509Certificate<'_>, now: UnixTime) -> Result<(), PkiError> {
    let (start, end) = validity(cert)?;
    if now.as_secs() < start {
        return Err(PkiError::NotYetValid);
    }
    if now.as_secs() > end {
        return Err(PkiError::Expired);
    }
    Ok(())
}

fn check_issuer_validity(
    child: &X509Certificate<'_>,
    issuer: &X509Certificate<'_>,
) -> Result<(), PkiError> {
    let (child_start, child_end) = validity(child)?;
    let (issuer_start, issuer_end) = validity(issuer)?;
    if child_start < issuer_start || child_end > issuer_end {
        return Err(PkiError::InvalidValidity);
    }
    Ok(())
}

fn map_webpki(err: webpki::Error) -> PkiError {
    match err {
        webpki::Error::UnknownIssuer | webpki::Error::InvalidSignatureForPublicKey => {
            PkiError::UnknownCa
        }
        webpki::Error::CertExpired { .. } => PkiError::Expired,
        webpki::Error::CertNotValidYet { .. } => PkiError::NotYetValid,
        webpki::Error::RequiredEkuNotFoundContext(_) => PkiError::MissingEku,
        _ => PkiError::Malformed,
    }
}
