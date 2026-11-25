//! QUIC transport helpers for Qorynth.

use std::{io, net::SocketAddr};

mod peer;
mod peer_tls;
#[cfg(feature = "spike")]
pub mod spike;
#[cfg(any(test, feature = "test-util"))]
mod test_util;

pub use peer::{AuthenticatedConnection, DUPLICATE_CONNECTION_CODE, PeerEndpoint, TransportError};
pub use peer_tls::{PeerAcceptConfig, PeerEndpointConfig, PeerTransportConfig};
pub use quinn::{RecvStream, SendStream, VarInt};
#[cfg(any(test, feature = "test-util"))]
pub use test_util::{CertificateAuthority, Identity};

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
