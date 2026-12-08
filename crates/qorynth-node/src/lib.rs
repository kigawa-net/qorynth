//! Authenticated peer connections for Qorynth nodes.

pub mod authorizer;
pub mod candidates;
pub mod cluster;
pub mod connector;
pub mod discovery;
pub mod membership;
pub mod package_sync;
pub mod puncher;
pub mod signal_client;
pub mod state_store;

use std::net::SocketAddr;

pub use qorynth_transport::AuthenticatedConnection;

pub use qorynth_transport::{
    ALPN_PROTOCOL, DUPLICATE_CONNECTION_CODE, PeerEndpoint, PeerEndpointConfig, PeerId,
    PeerTransportConfig, RecvStream, SendStream, TransportError, VarInt,
};

/// A connection between two authenticated cluster members.
///
/// Keep this handle alive while using its streams. Dropping it closes the connection.
#[derive(Debug)]
pub struct PeerConnection {
    connection: AuthenticatedConnection,
}

impl From<AuthenticatedConnection> for PeerConnection {
    fn from(connection: AuthenticatedConnection) -> Self {
        Self { connection }
    }
}

impl PeerConnection {
    /// Dial the expected member at the given address.
    ///
    /// When coordinating dials, the peer with the smaller ID initiates the connection.
    pub async fn open(
        endpoint: &PeerEndpoint,
        addr: SocketAddr,
        expected_peer: PeerId,
    ) -> Result<Self, TransportError> {
        Ok(Self {
            connection: endpoint.connect(addr, expected_peer).await?,
        })
    }

    /// Accept the next connection after authenticating the remote member.
    pub async fn accept(endpoint: &PeerEndpoint) -> Result<Self, TransportError> {
        Ok(Self {
            connection: endpoint.accept().await?,
        })
    }

    pub fn peer_id(&self) -> PeerId {
        self.connection.peer_id()
    }

    pub fn remote_address(&self) -> SocketAddr {
        self.connection.remote_address()
    }

    pub fn alpn(&self) -> &'static [u8] {
        self.connection.alpn()
    }

    /// Open a bidirectional stream. The remote peer can accept it once data or FIN is sent.
    pub async fn open_bi(&self) -> Result<(SendStream, RecvStream), TransportError> {
        self.connection.open_bi().await
    }

    pub async fn accept_bi(&self) -> Result<(SendStream, RecvStream), TransportError> {
        self.connection.accept_bi().await
    }

    pub fn close(&self, code: VarInt, reason: &[u8]) {
        self.connection.close(code, reason);
    }

    /// Close this connection if its authenticated peer ID matches the revoked ID.
    pub fn close_revoked(&self, revoked_peer: PeerId, code: VarInt) -> bool {
        self.connection.close_revoked(revoked_peer, code)
    }
}
