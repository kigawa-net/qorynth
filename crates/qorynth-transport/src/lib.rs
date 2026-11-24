//! QUIC transport helpers for Qorynth.

use std::{io, net::SocketAddr, sync::Arc};

use quinn::{ClientConfig as QuinnClientConfig, Endpoint, ServerConfig as QuinnServerConfig};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};

mod peer;
mod peer_tls;

pub use peer::{AuthenticatedConnection, DUPLICATE_CONNECTION_CODE, PeerEndpoint, TransportError};
pub use peer_tls::{PeerEndpointConfig, PeerTransportConfig};
pub use quinn::{RecvStream, SendStream, VarInt};

/// Compatibility alias for the shared node identity.
pub type PeerId = qorynth_proto::NodeId;

/// ALPN protocol used by Qorynth peer connections.
pub const ALPN_PROTOCOL: &[u8] = qorynth_proto::ALPN_P2P;

/// Exchange a probe datagram and receive the address observed by a remote peer.
pub async fn udp_hole_punch_probe(
    socket: &tokio::net::UdpSocket,
    peer: SocketAddr,
    payload: &[u8],
) -> io::Result<(SocketAddr, Vec<u8>)> {
    socket.send_to(payload, peer).await?;
    let mut buffer = vec![0; 2048];
    let (size, source) = socket.recv_from(&mut buffer).await?;
    buffer.truncate(size);
    Ok((source, buffer))
}

/// Create a single Quinn UDP socket and return two handles to its Quinn endpoint.
/// Cloning the endpoint preserves Quinn's internal packet demultiplexing while
/// allowing one handle to be configured for outgoing client connections.
pub fn shared_udp_endpoints(
    socket: std::net::UdpSocket,
    server_config: QuinnServerConfig,
) -> io::Result<(Endpoint, Endpoint)> {
    let runtime: Arc<dyn quinn::Runtime> = Arc::new(quinn::TokioRuntime);
    let socket = runtime.wrap_udp_socket(socket)?;
    let server = Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        Some(server_config),
        socket.clone(),
        runtime.clone(),
    )?;
    let client = server.clone();
    Ok((server, client))
}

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

/// Build a rustls server configuration that requires client certificates from `ca`.
pub fn rustls_server_config(
    ca: &CertificateAuthority,
    identity: Identity,
) -> Result<rustls::ServerConfig, Box<dyn std::error::Error + Send + Sync>> {
    let mut roots = RootCertStore::empty();
    roots.add(ca.certificate_der.clone())?;
    let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots)).build()?;
    let mut config =
        rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![identity.certificate_der], identity.private_key)?;
    config.alpn_protocols = vec![ALPN_PROTOCOL.to_vec()];
    config.max_early_data_size = 0;
    Ok(config)
}

/// Build a rustls client configuration that validates the server certificate against `ca`.
pub fn rustls_client_config(
    ca: &CertificateAuthority,
    identity: Identity,
) -> Result<rustls::ClientConfig, Box<dyn std::error::Error + Send + Sync>> {
    let mut roots = RootCertStore::empty();
    roots.add(ca.certificate_der.clone())?;
    let mut config =
        rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_root_certificates(roots)
            .with_client_auth_cert(vec![identity.certificate_der], identity.private_key)?;
    config.alpn_protocols = vec![ALPN_PROTOCOL.to_vec()];
    config.enable_early_data = false;
    Ok(config)
}

/// Convert rustls TLS configs into Quinn configs.
pub fn quinn_server_config(
    config: rustls::ServerConfig,
) -> Result<QuinnServerConfig, Box<dyn std::error::Error + Send + Sync>> {
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(config)?;
    Ok(QuinnServerConfig::with_crypto(Arc::new(crypto)))
}

/// Convert rustls TLS client config into Quinn config.
pub fn quinn_client_config(
    config: rustls::ClientConfig,
) -> Result<QuinnClientConfig, Box<dyn std::error::Error + Send + Sync>> {
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(config)?;
    Ok(QuinnClientConfig::new(Arc::new(crypto)))
}

/// Create a Quinn client endpoint bound to an ephemeral IPv4 UDP port.
pub fn quinn_client_endpoint() -> std::io::Result<Endpoint> {
    Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0)))
}

/// Construct a server name for Quinn's TLS verification path.
pub fn server_name(
    name: &str,
) -> Result<ServerName<'static>, rustls::pki_types::InvalidDnsNameError> {
    ServerName::try_from(name.to_owned())
}
