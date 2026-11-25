use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

/// A generated CA and its signing key, suitable for creating spike certificates.
pub struct CertificateAuthority {
    certificate: rcgen::Certificate,
    key_pair: KeyPair,
    pub certificate_der: CertificateDer<'static>,
}

/// Certificate and private key for a QUIC endpoint.
pub struct Identity {
    pub certificate_der: CertificateDer<'static>,
    pub private_key: PrivateKeyDer<'static>,
}

impl CertificateAuthority {
    /// Generate a self-signed CA for local development and tests.
    pub fn generate() -> Result<Self, rcgen::Error> {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(DnType::CommonName, "Qorynth S1 Test CA");
        let key_pair = KeyPair::generate()?;
        let certificate = params.self_signed(&key_pair)?;
        let certificate_der = CertificateDer::from(certificate.der().to_vec());
        Ok(Self {
            certificate,
            key_pair,
            certificate_der,
        })
    }

    /// Sign a leaf certificate with DNS/IP subject alternative names.
    pub fn issue_leaf(&self, names: &[&str]) -> Result<Identity, rcgen::Error> {
        let mut params = CertificateParams::new(
            names
                .iter()
                .map(|name| (*name).to_owned())
                .collect::<Vec<_>>(),
        )?;
        params.distinguished_name.push(
            DnType::CommonName,
            names.first().copied().unwrap_or("localhost"),
        );
        let key_pair = KeyPair::generate()?;
        let certificate = params.signed_by(&key_pair, &self.certificate, &self.key_pair)?;
        Ok(Identity {
            certificate_der: CertificateDer::from(certificate.der().to_vec()),
            private_key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der())),
        })
    }
}
