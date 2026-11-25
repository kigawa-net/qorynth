//! TLS and socket helpers for the S1 and S3 spikes.

use std::{io, net::SocketAddr, sync::Arc};

use quinn::{ClientConfig as QuinnClientConfig, Endpoint, ServerConfig as QuinnServerConfig};
use rustls::RootCertStore;

use crate::{ALPN_PROTOCOL, CertificateAuthority, Identity};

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
