use std::{
    collections::HashSet,
    sync::{Arc, Mutex, PoisonError, RwLock, RwLockReadGuard},
    time::{Duration, Instant},
};

use qorynth_proto::ProtocolConfig;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{TransportConfig, VarInt};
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

use crate::PeerAuthorizer;
use crate::authz::SharedAuthorizer;
use crate::{Alpn, PeerId, TransportError};

const PEER_SIGNATURE: SignatureScheme = SignatureScheme::ECDSA_NISTP256_SHA256;

pub(crate) type DialRejection = Arc<Mutex<Option<TransportError>>>;

/// Resource limits and address validation for incoming QUIC attempts.
#[derive(Clone, Debug)]
pub struct PeerAcceptConfig {
    /// Maximum number of admitted handshakes, including results awaiting collection.
    pub max_concurrent_handshakes: usize,
    /// Maximum number of incoming attempts Quinn can queue before admission.
    pub max_incoming: usize,
    /// Bytes Quinn can buffer per queued attempt beyond its first packet.
    pub incoming_buffer_size: u64,
    /// Bytes Quinn can buffer across all queued attempts beyond their first packets.
    pub incoming_buffer_size_total: u64,
    /// Require Retry for an attempt whose source address has yet to be validated.
    pub retry_unvalidated: bool,
}

impl Default for PeerAcceptConfig {
    fn default() -> Self {
        Self {
            max_concurrent_handshakes: 32,
            max_incoming: 64,
            incoming_buffer_size: 16 * 1024,
            incoming_buffer_size_total: 1024 * 1024,
            // Spend a round trip verifying reachability before allocating TLS state.
            retry_unvalidated: true,
        }
    }
}

/// QUIC liveness and flow-control limits for both incoming and outgoing connections.
#[derive(Clone, Debug)]
pub struct PeerTransportConfig {
    pub keep_alive: Duration,
    pub idle_timeout: Duration,
    pub max_concurrent_bidi_streams: u32,
    /// Incoming unidirectional streams. The dialer reserves one for authentication confirmation.
    pub max_concurrent_uni_streams: u32,
    pub receive_window: VarInt,
    pub stream_receive_window: VarInt,
    pub send_window: u64,
}

impl Default for PeerTransportConfig {
    fn default() -> Self {
        let protocol = ProtocolConfig::default();
        Self {
            keep_alive: protocol.keep_alive,
            idle_timeout: protocol.idle_timeout,
            max_concurrent_bidi_streams: 16,
            max_concurrent_uni_streams: 2,
            receive_window: (1024u32 * 1024).into(),
            stream_receive_window: (256u32 * 1024).into(),
            send_window: 1024 * 1024,
        }
    }
}

impl PeerTransportConfig {
    fn build(&self) -> Result<Arc<TransportConfig>, TransportError> {
        if self.max_concurrent_uni_streams == 0 {
            return Err(TransportError::InvalidTransportConfig(
                "at least one unidirectional stream is required for authentication",
            ));
        }
        if self.keep_alive.is_zero() {
            return Err(TransportError::InvalidTransportConfig(
                "keep-alive interval must be nonzero",
            ));
        }
        if self.idle_timeout.as_millis() == 0 {
            return Err(TransportError::InvalidTransportConfig(
                "idle timeout must be at least one millisecond",
            ));
        }
        let idle_timeout = self.idle_timeout.try_into().map_err(|_| {
            TransportError::InvalidTransportConfig("idle timeout exceeds the QUIC limit")
        })?;
        if Instant::now()
            .checked_add(self.keep_alive.max(self.idle_timeout))
            .is_none()
        {
            return Err(TransportError::InvalidTransportConfig(
                "timer interval exceeds the platform limit",
            ));
        }
        let mut transport = TransportConfig::default();
        transport
            .keep_alive_interval(Some(self.keep_alive))
            .max_idle_timeout(Some(idle_timeout))
            .max_concurrent_bidi_streams(self.max_concurrent_bidi_streams.into())
            .max_concurrent_uni_streams(self.max_concurrent_uni_streams.into())
            .receive_window(self.receive_window)
            .stream_receive_window(self.stream_receive_window)
            .send_window(self.send_window);
        Ok(Arc::new(transport))
    }
}

/// Credentials, shared trusted node membership, and per-connection settings.
#[derive(Clone)]
pub struct PeerEndpointConfig {
    roots: Arc<RootCertStore>,
    identity: Arc<SingleCertAndKey>,
    provider: Arc<CryptoProvider>,
    members: Arc<RwLock<HashSet<PeerId>>>,
    authorizer: Option<SharedAuthorizer>,
    transport: Arc<TransportConfig>,
    alpns: Vec<Alpn>,
    pub(crate) accept: PeerAcceptConfig,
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
            members: Arc::new(RwLock::new(members.into_iter().collect())),
            authorizer: None,
            transport: PeerTransportConfig::default().build()?,
            alpns: vec![Alpn::P2p],
            accept: PeerAcceptConfig::default(),
            local_peer_id,
            handshake_timeout,
        })
    }

    /// Replace the trusted membership for this config, its clones, and endpoints using them.
    /// To also close existing connections, call `PeerEndpoint::revoke` after this update.
    pub fn set_members(&self, members: impl IntoIterator<Item = PeerId>) {
        let members = members.into_iter().collect();
        *self.members.write().unwrap_or_else(PoisonError::into_inner) = members;
    }

    /// Return a snapshot of the current trusted membership.
    pub fn members(&self) -> HashSet<PeerId> {
        self.read_members().clone()
    }

    /// Set the application protocols this endpoint accepts and may request. The default is
    /// [`Alpn::P2p`] only. An empty list is rejected.
    pub fn with_alpns(
        mut self,
        alpns: impl IntoIterator<Item = Alpn>,
    ) -> Result<Self, TransportError> {
        let mut list: Vec<Alpn> = Vec::new();
        for alpn in alpns {
            if !list.contains(&alpn) {
                list.push(alpn);
            }
        }
        if list.is_empty() {
            return Err(TransportError::InvalidTransportConfig(
                "at least one ALPN protocol is required",
            ));
        }
        self.alpns = list;
        Ok(self)
    }

    pub(crate) fn alpns(&self) -> &[Alpn] {
        &self.alpns
    }

    /// Install a cluster authorizer. When present it replaces the static membership check on
    /// both handshake directions and decides whether a peer certificate is currently allowed.
    pub fn with_authorizer(mut self, authorizer: Arc<dyn PeerAuthorizer>) -> Self {
        self.authorizer = Some(authorizer);
        self
    }

    /// Set transport limits for endpoints subsequently bound using this config.
    pub fn with_transport_config(
        mut self,
        transport: PeerTransportConfig,
    ) -> Result<Self, TransportError> {
        self.transport = transport.build()?;
        Ok(self)
    }

    /// Set incoming admission and Retry policy for endpoints subsequently bound with this config.
    pub fn with_accept_config(mut self, accept: PeerAcceptConfig) -> Result<Self, TransportError> {
        if !(1..=tokio::sync::Semaphore::MAX_PERMITS).contains(&accept.max_concurrent_handshakes) {
            return Err(TransportError::InvalidTransportConfig(
                "concurrent handshake limit is outside the supported range",
            ));
        }
        if accept.max_incoming == 0 {
            return Err(TransportError::InvalidTransportConfig(
                "incoming attempt limit must be nonzero",
            ));
        }
        self.accept = accept;
        Ok(self)
    }

    pub(crate) fn read_members(&self) -> RwLockReadGuard<'_, HashSet<PeerId>> {
        self.members.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether cluster authorization is delegated to a [`PeerAuthorizer`].
    pub(crate) fn has_authorizer(&self) -> bool {
        self.authorizer.is_some()
    }

    pub(crate) fn server_config(&self) -> Result<quinn::ServerConfig, TransportError> {
        let tls = self.server_tls_config()?;
        let mut config =
            quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
        config
            .transport_config(self.transport.clone())
            .max_incoming(self.accept.max_incoming)
            .incoming_buffer_size(self.accept.incoming_buffer_size)
            .incoming_buffer_size_total(self.accept.incoming_buffer_size_total);
        Ok(config)
    }

    pub(crate) fn server_tls_config(&self) -> Result<rustls::ServerConfig, TransportError> {
        let webpki =
            WebPkiClientVerifier::builder_with_provider(self.roots.clone(), self.provider.clone())
                .build()?;
        let verifier = MemberClientVerifier {
            webpki,
            members: self.members.clone(),
            authorizer: self.authorizer.clone(),
        };
        let mut tls = rustls::ServerConfig::builder_with_provider(self.provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_client_cert_verifier(Arc::new(verifier))
            .with_cert_resolver(self.identity.clone());
        tls.alpn_protocols = self.alpns.iter().map(|a| a.as_bytes().to_vec()).collect();
        tls.max_early_data_size = 0;
        tls.send_tls13_tickets = 0;
        tls.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});

        Ok(tls)
    }

    #[cfg(test)]
    pub(crate) fn client_config(
        &self,
        expected_peer: PeerId,
        rejection: DialRejection,
    ) -> Result<quinn::ClientConfig, TransportError> {
        self.client_config_with_alpn(expected_peer, rejection, Alpn::P2p)
    }

    pub(crate) fn client_config_with_alpn(
        &self,
        expected_peer: PeerId,
        rejection: DialRejection,
        alpn: Alpn,
    ) -> Result<quinn::ClientConfig, TransportError> {
        let tls = self.client_tls_config_with_alpn(expected_peer, rejection, alpn)?;
        let mut config = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
        config.transport_config(self.transport.clone());
        Ok(config)
    }

    #[cfg(test)]
    pub(crate) fn client_tls_config(
        &self,
        expected_peer: PeerId,
        rejection: DialRejection,
    ) -> Result<rustls::ClientConfig, TransportError> {
        self.client_tls_config_with_alpn(expected_peer, rejection, Alpn::P2p)
    }

    pub(crate) fn client_tls_config_with_alpn(
        &self,
        expected_peer: PeerId,
        rejection: DialRejection,
        alpn: Alpn,
    ) -> Result<rustls::ClientConfig, TransportError> {
        if !self.alpns.contains(&alpn) {
            return Err(TransportError::InvalidAlpn);
        }
        if self.authorizer.is_none() && !self.read_members().contains(&expected_peer) {
            return Err(TransportError::NotMember(expected_peer));
        }
        let verifier = ExpectedServerVerifier {
            roots: self.roots.clone(),
            provider: self.provider.clone(),
            expected_peer,
            members: self.members.clone(),
            authorizer: self.authorizer.clone(),
            rejection,
        };
        let mut tls = rustls::ClientConfig::builder_with_provider(self.provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_client_cert_resolver(self.identity.clone());
        tls.alpn_protocols = vec![alpn.as_bytes().to_vec()];
        tls.enable_sni = false;
        tls.enable_early_data = false;
        tls.resumption = Resumption::disabled();

        Ok(tls)
    }
}

#[derive(Debug)]
struct MemberClientVerifier {
    webpki: Arc<dyn ClientCertVerifier>,
    members: Arc<RwLock<HashSet<PeerId>>>,
    authorizer: Option<SharedAuthorizer>,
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
        if let Some(authorizer) = &self.authorizer {
            let authorized = authorizer
                .authorize(cert, intermediates)
                .map_err(|_| CertificateError::ApplicationVerificationFailure)?;
            if authorized.node_id != peer_id {
                return Err(CertificateError::ApplicationVerificationFailure.into());
            }
            return Ok(verified);
        }
        if !self
            .members
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&peer_id)
        {
            return Err(CertificateError::ApplicationVerificationFailure.into());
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
    members: Arc<RwLock<HashSet<PeerId>>>,
    authorizer: Option<SharedAuthorizer>,
    rejection: DialRejection,
}

impl ExpectedServerVerifier {
    fn verify_identity(
        &self,
        cert: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TransportError> {
        let parsed = ParsedCertificate::try_from(cert)?;
        verify_server_cert_signed_by_trust_anchor(
            &parsed,
            &self.roots,
            intermediates,
            now,
            self.provider.signature_verification_algorithms.all,
        )?;
        // The SPKI pin authenticates the expected peer independently of its UDP address.
        let actual = PeerId::from_spki(parsed.subject_public_key_info().as_ref());
        if actual != self.expected_peer {
            return Err(TransportError::UnexpectedPeer {
                expected: self.expected_peer,
                actual,
            });
        }
        if let Some(authorizer) = &self.authorizer {
            let authorized = authorizer.authorize(cert, intermediates)?;
            if authorized.node_id != actual {
                return Err(TransportError::Authorization(
                    "authorizer returned a different peer identity".to_owned(),
                ));
            }
            return Ok(ServerCertVerified::assertion());
        }
        if !self
            .members
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&actual)
        {
            return Err(TransportError::NotMember(actual));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn record_rejection(&self, error: TransportError) -> rustls::Error {
        let alert = match &error {
            TransportError::Tls(error) => error.clone(),
            _ => CertificateError::ApplicationVerificationFailure.into(),
        };
        *self
            .rejection
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(error);
        alert
    }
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
        self.verify_identity(cert, intermediates, now)
            .map_err(|error| self.record_rejection(error))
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
        require_peer_signature(signature)
            .and_then(|()| {
                verify_tls13_signature(
                    message,
                    cert,
                    signature,
                    &self.provider.signature_verification_algorithms,
                )
            })
            .map_err(|error| self.record_rejection(error.into()))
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
