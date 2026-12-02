use std::time::Duration;

use qorynth_pki::{
    CaProfile, IntermediateCa, LeafProfile, LeafSubject, LeafValidity, PkiError, RootCa,
    VerifiedLeaf, inspect_certificate, verify_leaf_chain,
};
use qorynth_proto::{
    NodeId,
    auth::{CertFingerprint, CertRole, ClusterId, san_uri},
};
use rcgen::{
    CertificateParams, ExtendedKeyUsagePurpose, Ia5String, IsCa, KeyPair, KeyUsagePurpose,
    PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384, RemoteKeyPair, SanType,
};
use ring::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _},
};
use rustls_pki_types::{CertificateDer, UnixTime};
use time::OffsetDateTime;

const NOW: u64 = 1_800_000_000;
const DAY: u64 = 86400;

fn unix(secs: u64) -> UnixTime {
    UnixTime::since_unix_epoch(Duration::from_secs(secs))
}

fn key() -> KeyPair {
    KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap()
}

fn cluster() -> ClusterId {
    ClusterId::new("cluster-01").unwrap()
}

struct Fixture {
    root: RootCa,
    root_key: Vec<u8>,
    intermediate: IntermediateCa,
    intermediate_key: Vec<u8>,
    leaf_key: KeyPair,
}

impl Fixture {
    fn new() -> Self {
        let root_key = key();
        let root_der = root_key.serialize_der();
        let root = RootCa::new_self_signed(CaProfile::root("Root"), root_key, unix(NOW)).unwrap();
        let intermediate_key = key();
        let intermediate_der = intermediate_key.serialize_der();
        let intermediate = root
            .issue_intermediate(
                CaProfile::intermediate("Issuer", CertRole::Node),
                intermediate_key,
                unix(NOW),
            )
            .unwrap();
        Self {
            root,
            root_key: root_der,
            intermediate,
            intermediate_key: intermediate_der,
            leaf_key: key(),
        }
    }

    fn id(&self) -> NodeId {
        NodeId::from_spki(&self.leaf_key.public_key_der())
    }

    fn issue(&self) -> CertificateDer<'static> {
        self.intermediate
            .issue_leaf(
                LeafSubject::Spki(&self.leaf_key.public_key_der()),
                &LeafProfile::new(CertRole::Node, cluster(), LeafValidity::Software),
                unix(NOW),
            )
            .unwrap()
    }

    fn verify(&self, leaf: &CertificateDer<'_>, at: u64) -> Result<VerifiedLeaf, PkiError> {
        let ca = self.intermediate.certificate_der();
        verify_leaf_chain(
            leaf,
            std::slice::from_ref(ca),
            self.root.certificate_der(),
            ca,
            None,
            unix(at),
        )
    }

    fn adversarial_leaf(
        &self,
        subject: &KeyPair,
        tweak: impl FnOnce(&mut CertificateParams),
    ) -> CertificateDer<'static> {
        sign_leaf(
            subject,
            self.id(),
            self.intermediate.certificate_der(),
            &self.intermediate_key,
            tweak,
        )
    }
}

fn sign_leaf(
    subject: &KeyPair,
    uri_id: NodeId,
    issuer: &CertificateDer<'_>,
    issuer_key: &[u8],
    tweak: impl FnOnce(&mut CertificateParams),
) -> CertificateDer<'static> {
    let issuer_key = KeyPair::try_from(issuer_key).unwrap();
    let issuer = CertificateParams::from_ca_cert_der(issuer)
        .unwrap()
        .self_signed(&issuer_key)
        .unwrap();
    let uri = san_uri(&cluster(), CertRole::Node, &uri_id);
    let mut params = CertificateParams::new(Vec::new()).unwrap();
    params.not_before = OffsetDateTime::from_unix_timestamp(NOW as i64).unwrap();
    params.not_after = OffsetDateTime::from_unix_timestamp((NOW + 90 * DAY) as i64).unwrap();
    params.is_ca = IsCa::ExplicitNoCa;
    params.subject_alt_names = vec![SanType::URI(Ia5String::try_from(uri).unwrap())];
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ClientAuth,
        ExtendedKeyUsagePurpose::ServerAuth,
    ];
    tweak(&mut params);
    params
        .signed_by(subject, &issuer, &issuer_key)
        .unwrap()
        .der()
        .clone()
}

#[test]
fn verifies_chain_and_inclusive_time_boundaries() {
    let f = Fixture::new();
    let leaf = f.issue();
    let verified = f.verify(&leaf, NOW).unwrap();
    assert_eq!(verified.node_id, f.id());
    assert_eq!(verified.cluster, cluster());
    assert_eq!(verified.role, CertRole::Node);
    assert!(verified.client_auth && verified.server_auth);
    assert_eq!(verified.fingerprint, CertFingerprint::from_der(&leaf));
    assert_eq!(verified.not_after_epoch_secs, NOW + 90 * DAY);
    assert!(f.verify(&leaf, NOW + 90 * DAY).is_ok());
    assert!(matches!(
        f.verify(&leaf, NOW + 90 * DAY + 1),
        Err(PkiError::Expired)
    ));
    assert!(matches!(
        f.verify(&leaf, NOW - 1),
        Err(PkiError::NotYetValid)
    ));

    let renewed = f.issue();
    assert_ne!(
        inspect_certificate(&leaf).unwrap().fingerprint,
        inspect_certificate(&renewed).unwrap().fingerprint
    );
}

#[test]
fn rejects_unknown_ca_and_false_pin_and_extra_intermediates() {
    let f = Fixture::new();
    let leaf = f.issue();
    let ca = f.intermediate.certificate_der();
    // Same subject DN, but a different root key.
    let other = RootCa::new_self_signed(CaProfile::root("Root"), key(), unix(NOW)).unwrap();
    assert!(matches!(
        verify_leaf_chain(
            &leaf,
            std::slice::from_ref(ca),
            other.certificate_der(),
            ca,
            None,
            unix(NOW)
        ),
        Err(PkiError::UnknownCa),
    ));
    let other_ca = f
        .root
        .issue_intermediate(
            CaProfile::intermediate("Issuer", CertRole::Node),
            key(),
            unix(NOW),
        )
        .unwrap();
    assert!(matches!(
        verify_leaf_chain(
            &leaf,
            std::slice::from_ref(ca),
            f.root.certificate_der(),
            other_ca.certificate_der(),
            None,
            unix(NOW)
        ),
        Err(PkiError::IntermediateNotPinned),
    ));
    for chain in [vec![], vec![ca.clone(), ca.clone()]] {
        assert!(matches!(
            verify_leaf_chain(&leaf, &chain, f.root.certificate_der(), ca, None, unix(NOW)),
            Err(PkiError::IntermediateNotPinned),
        ));
    }
}

#[test]
fn rejects_root_signed_leaf_with_the_genuine_intermediate_attached() {
    let f = Fixture::new();
    let direct = sign_leaf(
        &f.leaf_key,
        f.id(),
        f.root.certificate_der(),
        &f.root_key,
        |_| {},
    );
    assert!(matches!(f.verify(&direct, NOW), Err(PkiError::UnknownCa)));
}

#[test]
fn rejects_a_leaf_signed_by_an_intermediate_for_another_role() {
    let f = Fixture::new();
    let signal_key = key();
    let signal_der = signal_key.serialize_der();
    let signal = f
        .root
        .issue_intermediate(
            CaProfile::intermediate("Issuer", CertRole::Signal),
            signal_key,
            unix(NOW),
        )
        .unwrap();
    let pin = signal.certificate_der();
    let leaf = sign_leaf(&f.leaf_key, f.id(), pin, &signal_der, |_| {});
    assert!(matches!(
        verify_leaf_chain(
            &leaf,
            std::slice::from_ref(pin),
            f.root.certificate_der(),
            pin,
            None,
            unix(NOW)
        ),
        Err(PkiError::WrongRole),
    ));
    assert!(matches!(
        signal.issue_leaf(
            LeafSubject::Spki(&f.leaf_key.public_key_der()),
            &LeafProfile::new(CertRole::Node, cluster(), LeafValidity::Software),
            unix(NOW),
        ),
        Err(PkiError::WrongRole),
    ));
}

#[test]
fn checks_expected_id_role_and_cluster() {
    let f = Fixture::new();
    let leaf = f.issue();
    let ca = f.intermediate.certificate_der();
    let verify = |expected| {
        verify_leaf_chain(
            &leaf,
            std::slice::from_ref(ca),
            f.root.certificate_der(),
            ca,
            Some(expected),
            unix(NOW),
        )
    };
    assert!(verify((f.id(), CertRole::Node, cluster())).is_ok());
    assert!(matches!(
        verify((f.id(), CertRole::Node, ClusterId::new("other").unwrap())),
        Err(PkiError::SanMismatch)
    ));
    assert!(matches!(
        verify((f.id(), CertRole::Signal, cluster())),
        Err(PkiError::WrongRole)
    ));
    assert!(matches!(
        verify((NodeId::from_bytes([0; 32]), CertRole::Node, cluster())),
        Err(PkiError::SpkiMismatch)
    ));
}

#[test]
fn rejects_missing_or_invalid_key_usages() {
    let f = Fixture::new();
    for eku in [
        vec![],
        vec![ExtendedKeyUsagePurpose::ServerAuth],
        vec![ExtendedKeyUsagePurpose::Any],
    ] {
        let leaf = f.adversarial_leaf(&f.leaf_key, |params| params.extended_key_usages = eku);
        assert!(matches!(f.verify(&leaf, NOW), Err(PkiError::MissingEku)));
    }
    for ku in [
        vec![],
        vec![KeyUsagePurpose::KeyEncipherment],
        vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyCertSign,
        ],
    ] {
        let leaf = f.adversarial_leaf(&f.leaf_key, |params| params.key_usages = ku);
        assert!(matches!(f.verify(&leaf, NOW), Err(PkiError::WrongKeyUsage)));
    }
}

#[test]
fn rejects_bad_san_or_spki() {
    let f = Fixture::new();
    let missing = f.adversarial_leaf(&f.leaf_key, |params| params.subject_alt_names.clear());
    let malformed = f.adversarial_leaf(&f.leaf_key, |params| {
        params.subject_alt_names = vec![SanType::URI(
            Ia5String::try_from("qorynth://cluster-01/node/bad").unwrap(),
        )];
    });
    let duplicated = f.adversarial_leaf(&f.leaf_key, |params| {
        params
            .subject_alt_names
            .push(params.subject_alt_names[0].clone());
    });
    for leaf in [missing, malformed, duplicated] {
        assert!(matches!(f.verify(&leaf, NOW), Err(PkiError::SanMismatch)));
    }
    let spki_mismatch = f.adversarial_leaf(&key(), |_| {});
    assert!(matches!(
        f.verify(&spki_mismatch, NOW),
        Err(PkiError::SpkiMismatch)
    ));
    let p384 = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let leaf = f.adversarial_leaf(&p384, |_| {});
    assert!(matches!(
        f.verify(&leaf, NOW),
        Err(PkiError::UnsupportedKey)
    ));
    let profile = LeafProfile::new(CertRole::Node, cluster(), LeafValidity::Tpm);
    assert!(matches!(
        f.intermediate.issue_leaf(
            LeafSubject::Spki(&p384.public_key_der()),
            &profile,
            unix(NOW)
        ),
        Err(PkiError::UnsupportedKey),
    ));
    let mut invalid_spki = f.leaf_key.public_key_der();
    let len = invalid_spki.len();
    invalid_spki[len - 64..].fill(0);
    assert!(matches!(
        f.intermediate
            .issue_leaf(LeafSubject::Spki(&invalid_spki), &profile, unix(NOW)),
        Err(PkiError::UnsupportedKey),
    ));
}

#[test]
fn verifies_csr_proof_and_uses_issuer_profile() {
    let f = Fixture::new();
    let mut csr = CertificateParams::new(vec!["ignored.example".to_owned()])
        .unwrap()
        .serialize_request(&f.leaf_key)
        .unwrap()
        .der()
        .to_vec();
    let profile = LeafProfile::new(CertRole::Node, cluster(), LeafValidity::Tpm);
    let leaf = f
        .intermediate
        .issue_leaf(LeafSubject::Csr(&csr), &profile, unix(NOW))
        .unwrap();
    let info = inspect_certificate(&leaf).unwrap();
    assert_eq!(
        info.san_uris,
        [san_uri(&cluster(), CertRole::Node, &f.id())]
    );
    assert!(info.dns_names.is_empty());
    assert_eq!(info.not_after_epoch_secs, NOW + 365 * DAY);

    *csr.last_mut().unwrap() ^= 1;
    assert!(matches!(
        f.intermediate
            .issue_leaf(LeafSubject::Csr(&csr), &profile, unix(NOW)),
        Err(PkiError::InvalidCsrSignature),
    ));
}

#[test]
fn issues_role_specific_leaves_and_caps_validity() {
    let mut root_profile = CaProfile::root("Root");
    root_profile.validity_days = 34;
    let root = RootCa::new_self_signed(root_profile, key(), unix(NOW)).unwrap();
    for (role, dns, client, server) in [
        (CertRole::Signal, None, true, true),
        (CertRole::Seal, None, true, false),
        (CertRole::Seal, Some("seal.example"), false, true),
        (CertRole::Bao, None, true, false),
        (CertRole::Admin, None, true, false),
    ] {
        let ca = root
            .issue_intermediate(
                CaProfile::intermediate("Issuer", role),
                key(),
                unix(NOW + DAY),
            )
            .unwrap();
        let mut profile = LeafProfile::new(role, cluster(), LeafValidity::Tpm);
        profile.seal_server_dns = dns.map(str::to_owned);
        let leaf = ca
            .issue_leaf(
                LeafSubject::Spki(&key().public_key_der()),
                &profile,
                unix(NOW + 2 * DAY),
            )
            .unwrap();
        let ca = ca.certificate_der();
        let verified = verify_leaf_chain(
            &leaf,
            std::slice::from_ref(ca),
            root.certificate_der(),
            ca,
            None,
            unix(NOW + 2 * DAY),
        )
        .unwrap();
        assert_eq!(
            (verified.client_auth, verified.server_auth),
            (client, server)
        );
        assert_eq!(verified.dns_name.as_deref(), dns);
        assert_eq!(verified.not_after_epoch_secs, NOW + 34 * DAY);
    }
}

#[test]
fn can_use_remote_ca_signers_and_reject_mismatched_keys() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    struct Remote {
        key: EcdsaKeyPair,
        calls: Arc<AtomicUsize>,
    }

    impl RemoteKeyPair for Remote {
        fn public_key(&self) -> &[u8] {
            self.key.public_key().as_ref()
        }

        fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            self.key
                .sign(&SystemRandom::new(), msg)
                .map(|sig| sig.as_ref().to_vec())
                .map_err(|_| rcgen::Error::RemoteKeyError)
        }

        fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
            &PKCS_ECDSA_P256_SHA256
        }
    }

    let calls = Arc::new(AtomicUsize::new(0));
    let remote = |der| {
        let key =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, der, &SystemRandom::new())
                .unwrap();
        KeyPair::from_remote(Box::new(Remote {
            key,
            calls: Arc::clone(&calls),
        }))
        .unwrap()
    };
    let root_private = key().serialize_der();
    let ca_private = key().serialize_der();
    let root =
        RootCa::new_self_signed(CaProfile::root("Root"), remote(&root_private), unix(NOW)).unwrap();
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    let root =
        RootCa::from_certificate(root.certificate_der().clone(), remote(&root_private)).unwrap();
    let ca = root
        .issue_intermediate(
            CaProfile::intermediate("Node", CertRole::Node),
            remote(&ca_private),
            unix(NOW),
        )
        .unwrap();
    assert_eq!(calls.load(Ordering::Relaxed), 2);
    assert!(matches!(
        IntermediateCa::from_certificate(ca.certificate_der().clone(), key()),
        Err(PkiError::SpkiMismatch)
    ));
    let ca = IntermediateCa::from_certificate(ca.certificate_der().clone(), remote(&ca_private))
        .unwrap();
    assert_eq!(calls.load(Ordering::Relaxed), 2);
    let leaf = ca
        .issue_leaf(
            LeafSubject::Spki(&key().public_key_der()),
            &LeafProfile::new(CertRole::Node, cluster(), LeafValidity::Software),
            unix(NOW),
        )
        .unwrap();
    assert_eq!(calls.load(Ordering::Relaxed), 3);
    assert!(
        verify_leaf_chain(
            &leaf,
            std::slice::from_ref(ca.certificate_der()),
            root.certificate_der(),
            ca.certificate_der(),
            None,
            unix(NOW)
        )
        .is_ok()
    );
}
