//! Simulated UDP network with NATs (RFC 4787 mapping and filtering behaviours).
//!
//! Development-only. [`SimSocket`] implements [`quinn::AsyncUdpSocket`], so a QUIC endpoint
//! (or a `MuxSocket`) can run on a virtual address. Timers use `tokio::time`, so tests may
//! `tokio::time::pause()` and `advance()`.

mod nat;
mod net;

pub use nat::{FilteringBehavior, MappingBehavior, PortAllocation, SimNat, SimNatConfig};
pub use net::{SimNet, SimSocket};
