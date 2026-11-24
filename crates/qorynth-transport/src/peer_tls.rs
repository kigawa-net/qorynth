use std::{collections::HashSet, fmt, sync::Arc, time::Duration};

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use ring::digest::{SHA256, digest};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{Resumption, verify_server_cert_signed_by_trust_anchor};
use rustls::crypto::{CryptoProvider, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ParsedCertificate, WebPkiClientVerifier};
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, RootCertStore, SignatureScheme,
};

use crate::{ALPN_PROTOCOL, TransportError};

const PEER_SIGNATURE: SignatureScheme = SignatureScheme::ECDSA_NISTP256_SHA256;

/// The full SHA-256 digest of a node's DER SubjectPublicKeyInfo.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct PeerId([u8; 32]);

impl PeerId {
    /// Derive an ID from a leaf certificate. This method does not authenticate the certificate.
    pub fn from_certificate(cert: &CertificateDer<'_>) -> Result<Self, rustls::Error> {
        Ok(Self::from_parsed(&ParsedCertificate::try_from(cert)?))
    }

    fn from_parsed(cert: &ParsedCertificate<'_>) -> Self {
        Self::from_spki(cert.subject_public_key_info().as_ref())
    }

    /// Derive an ID from a DER-encoded SubjectPublicKeyInfo.
    pub fn from_spki(spki_der: &[u8]) -> Self {
        let mut id = [0; 32];
        id.copy_from_slice(digest(&SHA256, spki_der).as_ref());
        Self(id)
    }

    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// Credentials, a trusted node membership snapshot, and a per-handshake deadline.
#[derive(Clone)]
pub struct PeerEndpointConfig {
    roots: Arc<RootCertStore>,
    identity: Arc<SingleCertAndKey>,
    provider: Arc<CryptoProvider>,
    members: Arc<HashSet<PeerId>>,
    pub(crate) local_peer_id: PeerId,
    pub(crate) handshake_timeout: Duration,
}

impl PeerEndpointConfig {
    /// Use a cluster CA and a local leaf-first certificate chain with its P-256 signing key.
    ///
    /// Supply member IDs from trusted cluster state. The deadline bounds individual connection
    /// attempts, including the server's confirmation of client authentication.
    pub fn new(
        cluster_ca: CertificateDer<'static>,
        certificate_chain: Vec<CertificateDer<'static>>,
        private_key: PrivateKeyDer<'static>,
        members: impl IntoIterator<Item = PeerId>,
        handshake_timeout: Duration,
    ) -> Result<Self, TransportError> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut roots = RootCertStore::empty();
        roots.add(cluster_ca)?;
        let identity = CertifiedKey::from_der(certificate_chain, private_key, &provider)?;
        if identity.key.choose_scheme(&[PEER_SIGNATURE]).is_none() {
            return Err(TransportError::UnsupportedLocalKey);
        }
        let local_peer_id = PeerId::from_certificate(identity.end_entity_cert()?)?;
        Ok(Self {
            roots: Arc::new(roots),
            identity: Arc::new(SingleCertAndKey::from(identity)),
            provider,
            members: Arc::new(members.into_iter().collect()),
            local_peer_id,
            handshake_timeout,
        })
    }

    pub(crate) fn server_config(&self) -> Result<quinn::ServerConfig, TransportError> {
        let webpki =
            WebPkiClientVerifier::builder_with_provider(self.roots.clone(), self.provider.clone())
                .build()?;
        let verifier = MemberClientVerifier {
            webpki,
            members: self.members.clone(),
        };
        let mut tls = rustls::ServerConfig::builder_with_provider(self.provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_client_cert_verifier(Arc::new(verifier))
            .with_cert_resolver(self.identity.clone());
        tls.alpn_protocols = vec![ALPN_PROTOCOL.to_vec()];
        tls.max_early_data_size = 0;
        tls.send_tls13_tickets = 0;
        tls.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});

        let mut config =
            quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
        let mut transport = quinn::TransportConfig::default();
        transport.max_concurrent_uni_streams(0u32.into());
        config.transport_config(Arc::new(transport));
        Ok(config)
    }

    pub(crate) fn client_config(
        &self,
        expected_peer: PeerId,
    ) -> Result<quinn::ClientConfig, TransportError> {
        if !self.members.contains(&expected_peer) {
            return Err(TransportError::NotMember(expected_peer));
        }
        let verifier = ExpectedServerVerifier {
            roots: self.roots.clone(),
            provider: self.provider.clone(),
            expected_peer,
        };
        let mut tls = rustls::ClientConfig::builder_with_provider(self.provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_client_cert_resolver(self.identity.clone());
        tls.alpn_protocols = vec![ALPN_PROTOCOL.to_vec()];
        tls.enable_sni = false;
        tls.enable_early_data = false;
        tls.resumption = Resumption::disabled();

        let mut config = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
        let mut transport = quinn::TransportConfig::default();
        transport.max_concurrent_uni_streams(1u32.into());
        config.transport_config(Arc::new(transport));
        Ok(config)
    }
}

#[derive(Debug)]
struct MemberClientVerifier {
    webpki: Arc<dyn ClientCertVerifier>,
    members: Arc<HashSet<PeerId>>,
}

impl ClientCertVerifier for MemberClientVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.webpki.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        cert: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        let verified = self.webpki.verify_client_cert(cert, intermediates, now)?;
        let peer_id = PeerId::from_certificate(cert)?;
        if !self.members.contains(&peer_id) {
            return Err(rejected_peer(TransportError::NotMember(peer_id)));
        }
        Ok(verified)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![PEER_SIGNATURE]
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        require_peer_signature(signature)?;
        self.webpki.verify_tls13_signature(message, cert, signature)
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 is disabled".into()))
    }
}

#[derive(Debug)]
struct ExpectedServerVerifier {
    roots: Arc<RootCertStore>,
    provider: Arc<CryptoProvider>,
    expected_peer: PeerId,
}

impl ServerCertVerifier for ExpectedServerVerifier {
    fn verify_server_cert(
        &self,
        cert: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let parsed = ParsedCertificate::try_from(cert)?;
        verify_server_cert_signed_by_trust_anchor(
            &parsed,
            &self.roots,
            intermediates,
            now,
            self.provider.signature_verification_algorithms.all,
        )?;
        // The expected ID has already been checked against trusted membership. Its SPKI
        // pin is the subject identity check for this dial, independent of the UDP address.
        let actual = PeerId::from_parsed(&parsed);
        if actual != self.expected_peer {
            return Err(rejected_peer(TransportError::UnexpectedPeer {
                expected: self.expected_peer,
                actual,
            }));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![PEER_SIGNATURE]
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        require_peer_signature(signature)?;
        verify_tls13_signature(
            message,
            cert,
            signature,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 is disabled".into()))
    }
}

fn require_peer_signature(signature: &DigitallySignedStruct) -> Result<(), rustls::Error> {
    if signature.scheme != PEER_SIGNATURE {
        return Err(rustls::Error::General(
            "expected an ECDSA P-256 handshake signature".into(),
        ));
    }
    Ok(())
}

fn rejected_peer(error: TransportError) -> rustls::Error {
    CertificateError::Other(rustls::OtherError(Arc::new(error))).into()
}
