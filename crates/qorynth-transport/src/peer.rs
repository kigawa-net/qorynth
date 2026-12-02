use std::{
    collections::HashMap,
    io,
    net::{SocketAddr, UdpSocket},
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use quinn::crypto::rustls::{HandshakeData, NoInitialCipherSuite};
use quinn::{AsyncUdpSocket, Endpoint, Runtime};
use rustls::pki_types::CertificateDer;
use thiserror::Error;
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, mpsc},
    time::timeout,
};

use crate::{
    Alpn, PeerEndpointConfig, PeerId, RecvStream, SendStream, VarInt, peer_tls::DialRejection,
};

/// QUIC application close code for a connection that lost duplicate selection.
pub const DUPLICATE_CONNECTION_CODE: VarInt = VarInt::from_u32(0x100);

struct RegisteredConnection {
    rank: [u8; 32],
    connection: quinn::Connection,
}

/// Errors from the peer transport.
///
/// A failed [`PeerEndpoint::connect`] reports the local verifier's reason
/// (`NotMember`, `UnexpectedPeer`, or `Tls` for chain failures) when it caused the failure.
#[derive(Debug, Error)]
#[non_exhaustive]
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
    #[error("peer authorization failed: {0}")]
    Authorization(String),
    #[error("another authenticated connection to peer {0} was selected")]
    DuplicatePeer(PeerId),
    #[error("cannot derive a connection rank from the QUIC TLS session")]
    ConnectionRank,
    #[error("invalid peer transport configuration: {0}")]
    InvalidTransportConfig(&'static str),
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
    #[error("QUIC connection did not negotiate an accepted ALPN protocol")]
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
    connections: Arc<Mutex<HashMap<(PeerId, Alpn), RegisteredConnection>>>,
    handshake_slots: Arc<Semaphore>,
    results_tx: mpsc::Sender<HandshakeResult>,
    results_rx: Arc<tokio::sync::Mutex<mpsc::Receiver<HandshakeResult>>>,
}

/// A finished incoming handshake. The permit frees its slot once `accept` collects it.
type HandshakeResult = (
    Result<AuthenticatedConnection, TransportError>,
    OwnedSemaphorePermit,
);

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
    /// running, demultiplex them in the socket implementation (see [`crate::mux`]).
    pub fn from_abstract_socket(
        socket: Arc<dyn AsyncUdpSocket>,
        config: PeerEndpointConfig,
    ) -> Result<Self, TransportError> {
        tokio::runtime::Handle::try_current()?;
        // Never advertise the QUIC grease bit: peers must keep the fixed bit (0x40) set so a
        // multiplexing socket can tell QUIC from probes by the first byte (RFC 9443).
        let mut endpoint_config = quinn::EndpointConfig::default();
        endpoint_config.grease_quic_bit(false);
        let endpoint = Endpoint::new_with_abstract_socket(
            endpoint_config,
            Some(config.server_config()?),
            socket,
            Arc::new(quinn::TokioRuntime),
        )?;
        // Slots bound both running handshakes and uncollected results, so sends never block.
        let slots = config.accept.max_concurrent_handshakes;
        let (results_tx, results_rx) = mpsc::channel(slots);
        Ok(Self {
            endpoint,
            handshake_slots: Arc::new(Semaphore::new(slots)),
            results_tx,
            results_rx: Arc::new(tokio::sync::Mutex::new(results_rx)),
            config: Arc::new(config),
            connections: Arc::default(),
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
        self.connect_with_alpn(addr, expected_peer, Alpn::P2p).await
    }

    /// Dial a UDP address, authenticating the specified member and requesting `alpn`.
    ///
    /// Fails with [`TransportError::InvalidAlpn`] if `alpn` is not in this endpoint's
    /// accepted list or the server negotiates anything else.
    pub async fn connect_with_alpn(
        &self,
        addr: SocketAddr,
        expected_peer: PeerId,
        alpn: Alpn,
    ) -> Result<AuthenticatedConnection, TransportError> {
        let rejection = DialRejection::default();
        let config = self
            .config
            .client_config_with_alpn(expected_peer, rejection.clone(), alpn)?;
        // Quinn requires a name parameter. TLS uses the pinned PeerId and sends no SNI.
        let connecting = self
            .endpoint
            .connect_with(config, addr, "qorynth.invalid")?;
        let deadline = self.config.handshake_timeout;
        let result = timeout(deadline, async {
            let connection = AuthenticatedConnection::new(connecting.await?, self.config.alpns())?;
            // Quinn completes Connecting on the dialer before the listener has verified
            // the client certificate. The listener signals successful verification with
            // an empty, finished unidirectional stream before any application streams.
            connection.inner.accept_uni().await?.read_to_end(0).await?;
            self.register(connection, None)
        })
        .await;
        match result {
            Ok(Ok(connection)) => Ok(connection),
            // The verifier's own reason is more precise than the resulting TLS alert.
            Ok(Err(error)) => Err(rejection
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
                .unwrap_or(error)),
            Err(_) => Err(TransportError::HandshakeTimeout(deadline)),
        }
    }

    /// Accept the next authenticated connection or failed attempt.
    ///
    /// Each attempt completes its handshake in its own task, so a stalled attempt does not
    /// delay others. At most `max_concurrent_handshakes` attempts, counting results not yet
    /// returned here, are admitted at once. The deadline begins when an attempt arrives.
    /// Results are produced only while some caller is polling `accept`.
    pub async fn accept(&self) -> Result<AuthenticatedConnection, TransportError> {
        let mut results = self.results_rx.lock().await;
        loop {
            let admission = async {
                let permit = self
                    .handshake_slots
                    .clone()
                    .acquire_owned()
                    .await
                    .map_err(|_| TransportError::EndpointClosed)?;
                let incoming = self
                    .endpoint
                    .accept()
                    .await
                    .ok_or(TransportError::EndpointClosed)?;
                Ok::<_, TransportError>((permit, incoming))
            };
            tokio::select! {
                biased;
                Some((result, _slot)) = results.recv() => return result,
                admitted = admission => match admitted {
                    Ok((permit, incoming)) => self.start_handshake(permit, incoming),
                    Err(error) => {
                        return match results.try_recv() {
                            Ok((result, _slot)) => result,
                            Err(_) => Err(error),
                        };
                    }
                },
            }
        }
    }

    fn start_handshake(&self, permit: OwnedSemaphorePermit, incoming: quinn::Incoming) {
        // A Retry costs one round trip but keeps spoofed sources from holding handshake state.
        // It is enabled by default and can be disabled for peers whose addresses cannot be
        // validated this way.
        if self.config.accept.retry_unvalidated
            && incoming.may_retry()
            && !incoming.remote_address_validated()
        {
            // A refused Retry only drops the attempt, so there is nothing to report.
            let _ = incoming.retry();
            return;
        }
        let endpoint = self.clone();
        let deadline = self.config.handshake_timeout;
        tokio::spawn(async move {
            let result = timeout(deadline, async {
                let connection =
                    AuthenticatedConnection::new(incoming.await?, endpoint.config.alpns())?;
                let confirmation = connection.inner.open_uni().await?;
                endpoint.register(connection, Some(confirmation))
            })
            .await
            .unwrap_or(Err(TransportError::HandshakeTimeout(deadline)));
            // The channel holds one slot per permit, and `endpoint` keeps its receiver alive.
            let _ = endpoint.results_tx.send((result, permit)).await;
        });
    }

    fn register(
        &self,
        connection: AuthenticatedConnection,
        confirmation: Option<SendStream>,
    ) -> Result<AuthenticatedConnection, TransportError> {
        let peer = connection.peer_id;
        let key = (peer, connection.alpn);
        // Keep the membership read lock through registration so a handshake that raced
        // with removal cannot add a connection after set_members followed by revoke.
        // With a PeerAuthorizer, the handshake already enforced the cluster snapshot.
        if !self.config.has_authorizer() {
            let members = self.config.read_members();
            if !members.contains(&peer) {
                connection.close(0u32.into(), b"peer is not a member");
                return Err(TransportError::NotMember(peer));
            }
        }

        // Entries are keyed by peer and ALPN, so a signaling connection never displaces a
        // P2P connection. Within one key, both ends keep the connection
        // with the larger TLS exporter value so crossing dials cannot each close
        // the connection the other end selected.
        let mut rank = [0; 32];
        connection
            .inner
            .export_keying_material(&mut rank, b"EXPORTER-qorynth-p2p/1-duplicate", b"")
            .map_err(|_| TransportError::ConnectionRank)?;
        let mut connections = self
            .connections
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(error) = connection.inner.close_reason() {
            return Err(error.into());
        }
        if connections
            .get(&key)
            .is_some_and(|old| old.rank >= rank && old.connection.close_reason().is_none())
        {
            connection.close(DUPLICATE_CONNECTION_CODE, b"duplicate peer connection");
            return Err(TransportError::DuplicatePeer(peer));
        }
        if let Some(mut confirmation) = confirmation {
            confirmation.finish()?;
        }
        let inner = connection.inner.clone();
        if let Some(old) = connections.insert(
            key,
            RegisteredConnection {
                rank,
                connection: inner.clone(),
            },
        ) {
            old.connection
                .close(DUPLICATE_CONNECTION_CODE, b"duplicate peer connection");
        }

        let registry = Arc::downgrade(&self.connections);
        tokio::spawn(async move {
            inner.closed().await;
            if let Some(registry) = registry.upgrade() {
                let mut connections = registry.lock().unwrap_or_else(PoisonError::into_inner);
                if connections.get(&key).is_some_and(|registered| {
                    registered.connection.stable_id() == inner.stable_id()
                }) {
                    connections.remove(&key);
                }
            }
        });
        Ok(connection)
    }

    /// Close and unregister the peer's current connection, if present.
    ///
    /// Remove the ID from the config's membership first to reject future connections.
    pub fn revoke(&self, peer_id: PeerId, code: VarInt) {
        let mut connections = self
            .connections
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let keys: Vec<_> = connections
            .keys()
            .filter(|(peer, _)| *peer == peer_id)
            .copied()
            .collect();
        for key in keys {
            if let Some(registered) = connections.remove(&key) {
                registered.connection.close(code, b"peer revoked");
            }
        }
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
///
/// Keep this handle alive while using its streams. Dropping it closes the connection.
#[derive(Debug)]
pub struct AuthenticatedConnection {
    inner: quinn::Connection,
    peer_id: PeerId,
    alpn: Alpn,
}

impl Drop for AuthenticatedConnection {
    fn drop(&mut self) {
        // The registry and close watcher hold Quinn handles, so Quinn's implicit close
        // cannot detect when the application drops its last authenticated handle.
        if self.inner.close_reason().is_none() {
            self.inner.close(0u32.into(), b"");
        }
    }
}

impl AuthenticatedConnection {
    fn new(inner: quinn::Connection, accepted: &[Alpn]) -> Result<Self, TransportError> {
        let handshake = inner
            .handshake_data()
            .and_then(|data| data.downcast::<HandshakeData>().ok())
            .ok_or(TransportError::InvalidAlpn)?;
        let alpn = handshake
            .protocol
            .as_deref()
            .and_then(Alpn::from_bytes)
            .filter(|alpn| accepted.contains(alpn))
            .ok_or(TransportError::InvalidAlpn)?;
        let certificates = inner
            .peer_identity()
            .and_then(|identity| identity.downcast::<Vec<CertificateDer<'static>>>().ok())
            .ok_or(TransportError::MissingPeerCertificate)?;
        let cert = certificates
            .first()
            .ok_or(TransportError::MissingPeerCertificate)?;
        let peer_id = PeerId::from_certificate(cert)?;
        Ok(Self {
            inner,
            peer_id,
            alpn,
        })
    }

    pub fn peer_id(&self) -> PeerId {
        self.peer_id
    }

    /// Return the peer's current UDP address, which can change after migration.
    pub fn remote_address(&self) -> SocketAddr {
        self.inner.remote_address()
    }

    /// The negotiated ALPN protocol name.
    pub fn alpn(&self) -> &'static [u8] {
        self.alpn.as_bytes()
    }

    /// The negotiated ALPN protocol.
    pub fn negotiated_alpn(&self) -> Alpn {
        self.alpn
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

#[cfg(test)]
mod hardening_tests;
#[cfg(test)]
mod tests;
