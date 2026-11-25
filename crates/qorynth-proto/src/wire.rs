use std::net::SocketAddr;

use serde::{Deserialize, Serialize};

use crate::{NodeId, SignedAccept, SignedConnect, SignedRecord};

// Postcard uses enum declaration order and struct field order. Preserve both for v1.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum Role {
    Node,
    Seal,
    Signal,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum CandidateKind {
    Host,
    Reflexive,
    Relay,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum CandidateScope {
    Loopback,
    Lan,
    PodPrivate,
    Global,
    LinkLocal,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Candidate {
    pub kind: CandidateKind,
    pub scope: CandidateScope,
    #[serde(with = "socket_addr")]
    pub addr: SocketAddr,
    pub priority: u16,
    pub observed_by: Option<NodeId>,
}

/// Requests from a node to Signal, each on a separate bidirectional stream.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum ClientMsg {
    Register(SignedRecord),
    Lookup(NodeId),
    Connect(SignedConnect),
    Accept(SignedAccept),
    Observe,
    /// Turn this stream into the long-lived push channel. Signal answers
    /// `Acknowledged`, then keeps writing `IncomingConnect` / `IncomingAccept` frames.
    /// Appended last to keep earlier postcard variant indexes stable.
    Subscribe,
}

/// Responses share the request stream. IncomingConnect and IncomingAccept
/// are events on the long-lived server push stream.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum ServerMsg {
    Registered,
    Record(Option<SignedRecord>),
    Observed(#[serde(with = "socket_addr")] SocketAddr),
    Acknowledged,
    Rejected(RejectReason),
    IncomingConnect(SignedConnect),
    IncomingAccept(SignedAccept),
}

/// Initial record synchronization messages for M5.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum SyncMsg {
    /// Entries contain the node ID, sequence number and SHA-256 of the signed body.
    Digest(Vec<(NodeId, u64, [u8; 32])>),
    Records(Vec<SignedRecord>),
    /// Ask the peer for its current record of each node. Appended after `Records` to keep
    /// earlier postcard variant indexes stable.
    Want(Vec<NodeId>),
    /// A Connect relayed between Signals for a node subscribed to the receiving Signal.
    ForwardConnect(SignedConnect),
    /// An Accept relayed between Signals; see `ForwardConnect`.
    ForwardAccept(SignedAccept),
}

/// Reason carried by a `ServerMsg::Rejected` response.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum RejectReason {
    RateLimited,
    Unauthorized,
    IdentityMismatch,
    Stale,
    InvalidSignature,
    NotSubscribed,
    QueueFull,
    Unsupported,
}

// Serde's binary SocketAddrV6 encoding omits flowinfo and the link-local scope ID.
mod socket_addr {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    #[derive(Deserialize, Serialize)]
    enum Address {
        V4(Ipv4Addr, u16),
        V6(Ipv6Addr, u16, u32, u32),
    }

    pub(super) fn serialize<S: Serializer>(
        addr: &SocketAddr,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let value = match addr {
            SocketAddr::V4(addr) => Address::V4(*addr.ip(), addr.port()),
            SocketAddr::V6(addr) => {
                Address::V6(*addr.ip(), addr.port(), addr.flowinfo(), addr.scope_id())
            }
        };
        value.serialize(serializer)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<SocketAddr, D::Error> {
        Ok(match Address::deserialize(deserializer)? {
            Address::V4(ip, port) => SocketAddrV4::new(ip, port).into(),
            Address::V6(ip, port, flowinfo, scope_id) => {
                SocketAddrV6::new(ip, port, flowinfo, scope_id).into()
            }
        })
    }
}
