use std::{
    io,
    net::{SocketAddr, UdpSocket},
    sync::Arc,
    time::Duration,
};

use quinn::crypto::rustls::{HandshakeData, NoInitialCipherSuite};
use quinn::{AsyncUdpSocket, Endpoint, Runtime};
use rustls::pki_types::CertificateDer;
use thiserror::Error;
use tokio::time::timeout;

use crate::{ALPN_PROTOCOL, PeerEndpointConfig, PeerId, RecvStream, SendStream, VarInt};

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("UDP socket error: {0}")]
    Socket(#[from] io::Error),
    #[error("a running Tokio runtime is required: {0}")]
    Runtime(#[from] tokio::runtime::TryCurrentError),
    #[error("TLS error: {0}")]
    Tls(#[from] rustls::Error),
    #[error("cannot configure TLS client certificate verification: {0}")]
    ClientVerifier(#[from] rustls::client::VerifierBuilderError),
    #[error("cannot configure QUIC encryption: {0}")]
    QuicCrypto(#[from] NoInitialCipherSuite),
    #[error("local signing key must support ECDSA P-256")]
    UnsupportedLocalKey,
    #[error("peer {0} is not an authorized member")]
    NotMember(PeerId),
    #[error("expected peer {expected}, got {actual}")]
    UnexpectedPeer { expected: PeerId, actual: PeerId },
    #[error("cannot initiate QUIC connection: {0}")]
    Connect(#[from] quinn::ConnectError),
    #[error("QUIC connection error: {0}")]
    Connection(#[from] quinn::ConnectionError),
    #[error("QUIC peer handshake timed out after {0:?}")]
    HandshakeTimeout(Duration),
    #[error("QUIC endpoint closed")]
    EndpointClosed,
    #[error("authenticated QUIC connection has no peer certificate")]
    MissingPeerCertificate,
    #[error("authenticated QUIC connection did not negotiate qorynth-p2p/1")]
    InvalidAlpn,
    #[error("cannot finish QUIC authentication confirmation: {0}")]
    ConfirmationSend(#[from] quinn::ClosedStream),
    #[error("cannot receive QUIC authentication confirmation: {0}")]
    ConfirmationReceive(#[from] quinn::ReadToEndError),
}

/// A single QUIC endpoint for both dialing and accepting peers on one UDP socket.
#[derive(Clone)]
pub struct PeerEndpoint {
    endpoint: Endpoint,
    config: Arc<PeerEndpointConfig>,
}

impl PeerEndpoint {
    /// Bind an endpoint in a Tokio runtime with I/O and time enabled.
    pub fn bind(addr: SocketAddr, config: PeerEndpointConfig) -> Result<Self, TransportError> {
        Self::from_udp_socket(UdpSocket::bind(addr)?, config)
    }

    /// Reuse a bound socket, for example after sending UDP hole-punch probes.
    pub fn from_udp_socket(
        socket: UdpSocket,
        config: PeerEndpointConfig,
    ) -> Result<Self, TransportError> {
        tokio::runtime::Handle::try_current()?;
        let socket = quinn::TokioRuntime.wrap_udp_socket(socket)?;
        Self::from_abstract_socket(socket, config)
    }

    /// Use a pre-wrapped UDP socket, including a caller-provided packet demultiplexer.
    ///
    /// Use one Quinn endpoint per socket. If probes must be received while QUIC is
    /// running, demultiplex them in the socket implementation.
    pub fn from_abstract_socket(
        socket: Arc<dyn AsyncUdpSocket>,
        config: PeerEndpointConfig,
    ) -> Result<Self, TransportError> {
        tokio::runtime::Handle::try_current()?;
        let endpoint = Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            Some(config.server_config()?),
            socket,
            Arc::new(quinn::TokioRuntime),
        )?;
        Ok(Self {
            endpoint,
            config: Arc::new(config),
        })
    }

    pub fn local_addr(&self) -> Result<SocketAddr, TransportError> {
        Ok(self.endpoint.local_addr()?)
    }

    pub fn local_peer_id(&self) -> PeerId {
        self.config.local_peer_id
    }

    /// Dial a UDP address, authenticating the specified member.
    pub async fn connect(
        &self,
        addr: SocketAddr,
        expected_peer: PeerId,
    ) -> Result<AuthenticatedConnection, TransportError> {
        let config = self.config.client_config(expected_peer)?;
        // Quinn requires a name parameter. TLS uses the pinned PeerId and sends no SNI.
        let connecting = self
            .endpoint
            .connect_with(config, addr, "qorynth.invalid")?;
        let deadline = self.config.handshake_timeout;
        timeout(deadline, async {
            let connection = AuthenticatedConnection::new(connecting.await?)?;
            // Quinn completes Connecting on the dialer before the listener has verified
            // the client certificate. The listener signals successful verification with
            // an empty, finished unidirectional stream before any application streams.
            connection.inner.accept_uni().await?.read_to_end(0).await?;
            Ok(connection)
        })
        .await
        .map_err(|_| TransportError::HandshakeTimeout(deadline))?
    }

    /// Accept the next incoming attempt. The deadline begins when an attempt arrives.
    pub async fn accept(&self) -> Result<AuthenticatedConnection, TransportError> {
        let incoming = self
            .endpoint
            .accept()
            .await
            .ok_or(TransportError::EndpointClosed)?;
        let deadline = self.config.handshake_timeout;
        timeout(deadline, async {
            let connection = AuthenticatedConnection::new(incoming.await?)?;
            connection.inner.open_uni().await?.finish()?;
            Ok(connection)
        })
        .await
        .map_err(|_| TransportError::HandshakeTimeout(deadline))?
    }

    /// Close the endpoint and all its connections with an application error code.
    pub fn close(&self, code: VarInt, reason: &[u8]) {
        self.endpoint.close(code, reason);
    }

    /// Wait until Quinn has finished sending packets for closed connections.
    pub async fn wait_idle(&self) {
        self.endpoint.wait_idle().await;
    }
}

/// A QUIC connection with a verified peer identity and the Qorynth ALPN.
#[derive(Debug)]
pub struct AuthenticatedConnection {
    inner: quinn::Connection,
    peer_id: PeerId,
}

impl AuthenticatedConnection {
    fn new(inner: quinn::Connection) -> Result<Self, TransportError> {
        let handshake = inner
            .handshake_data()
            .and_then(|data| data.downcast::<HandshakeData>().ok())
            .ok_or(TransportError::InvalidAlpn)?;
        if handshake.protocol.as_deref() != Some(ALPN_PROTOCOL) {
            return Err(TransportError::InvalidAlpn);
        }
        let certificates = inner
            .peer_identity()
            .and_then(|identity| identity.downcast::<Vec<CertificateDer<'static>>>().ok())
            .ok_or(TransportError::MissingPeerCertificate)?;
        let cert = certificates
            .first()
            .ok_or(TransportError::MissingPeerCertificate)?;
        let peer_id = PeerId::from_certificate(cert)?;
        Ok(Self { inner, peer_id })
    }

    pub fn peer_id(&self) -> PeerId {
        self.peer_id
    }

    /// Return the peer's current UDP address, which can change after migration.
    pub fn remote_address(&self) -> SocketAddr {
        self.inner.remote_address()
    }

    pub fn alpn(&self) -> &'static [u8] {
        ALPN_PROTOCOL
    }

    pub async fn open_bi(&self) -> Result<(SendStream, RecvStream), TransportError> {
        Ok(self.inner.open_bi().await?)
    }

    pub async fn accept_bi(&self) -> Result<(SendStream, RecvStream), TransportError> {
        Ok(self.inner.accept_bi().await?)
    }

    pub fn close(&self, code: VarInt, reason: &[u8]) {
        self.inner.close(code, reason);
    }

    /// Close this connection if its authenticated peer ID matches the revoked ID.
    /// The caller supplies the revocation event and the application close code.
    pub fn close_revoked(&self, revoked_peer: PeerId, code: VarInt) -> bool {
        if self.peer_id != revoked_peer {
            return false;
        }
        self.close(code, b"peer revoked");
        true
    }
}
