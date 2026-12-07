//! QUIC transport helpers for Qorynth.

use std::{io, net::SocketAddr};

mod authz;
pub mod mux;
mod peer;
mod peer_tls;
#[cfg(feature = "spike")]
pub mod spike;
#[cfg(any(test, feature = "test-util"))]
mod test_util;

pub use authz::{AuthorizedPeer, PeerAuthorizer};
pub use mux::{MuxConfig, MuxSocket, ProbeHandle, ProbeKind, ProbePacket, ProbeStats};
pub use peer::{AuthenticatedConnection, DUPLICATE_CONNECTION_CODE, PeerEndpoint, TransportError};
pub use peer_tls::{PeerAcceptConfig, PeerEndpointConfig, PeerTransportConfig};
pub use quinn::{RecvStream, SendStream, VarInt};
#[cfg(any(test, feature = "test-util"))]
pub use test_util::{CertificateAuthority, Identity};

/// Compatibility alias for the shared node identity.
pub type PeerId = qorynth_proto::NodeId;

/// ALPN protocol used by Qorynth peer connections.
pub const ALPN_PROTOCOL: &[u8] = qorynth_proto::ALPN_P2P;

/// Application protocols a Qorynth endpoint can accept or request.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Alpn {
    /// Node-to-node data connections (`qorynth-p2p/1`).
    P2p,
    /// Node-to-signaling-server connections (`qorynth-signal/1`).
    Signal,
    /// Signaling-server replication connections (`qorynth-signal-sync/1`).
    SignalSync,
    /// Membership Raft RPCs (`qorynth-raft/1`).
    Raft,
}

impl Alpn {
    pub const fn as_bytes(self) -> &'static [u8] {
        match self {
            Self::P2p => qorynth_proto::ALPN_P2P,
            Self::Signal => qorynth_proto::ALPN_SIGNAL,
            Self::SignalSync => qorynth_proto::ALPN_SIGNAL_SYNC,
            Self::Raft => qorynth_proto::ALPN_RAFT,
        }
    }

    /// Map a negotiated protocol name back to a known protocol.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        [Self::P2p, Self::Signal, Self::SignalSync, Self::Raft]
            .into_iter()
            .find(|alpn| alpn.as_bytes() == bytes)
    }
}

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
