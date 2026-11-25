use std::{
    collections::{HashMap, HashSet},
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use rand::{Rng, SeedableRng, rngs::StdRng};
use tokio::time::Instant;

use crate::net::{NetShared, Queue, SimSocket};

const PORT_MIN: u16 = 20_000;
const PORT_MAX: u16 = 60_000;

/// RFC 4787 §4.1: which destinations share one external mapping.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MappingBehavior {
    /// One mapping per internal address and port (cone NAT).
    EndpointIndependent,
    /// One mapping per internal endpoint and destination IP.
    AddressDependent,
    /// One mapping per internal endpoint and destination IP:port (symmetric NAT).
    AddressPortDependent,
}

/// RFC 4787 §5: which external sources may send through an existing mapping.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FilteringBehavior {
    /// Anyone.
    EndpointIndependent,
    /// Only IPs the internal endpoint has sent to.
    AddressDependent,
    /// Only IP:port pairs the internal endpoint has sent to.
    AddressPortDependent,
}

/// How a new mapping picks its external port.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PortAllocation {
    /// Reuse the internal port if free, else fall back to sequential.
    Preserve,
    /// Next free port, counting up from 20000.
    Sequential,
    /// Random free port in 20000..60000 (seeded, so reproducible).
    Random,
}

/// Behaviour of a [`SimNat`].
#[derive(Clone, Debug)]
pub struct SimNatConfig {
    pub mapping: MappingBehavior,
    pub filtering: FilteringBehavior,
    /// Idle time after the last *outbound* packet before a mapping disappears.
    pub mapping_timeout: Duration,
    pub port_allocation: PortAllocation,
    /// Probability in `[0, 1]` that a packet crossing the NAT is dropped.
    pub loss: f64,
    /// One-way delay added to every packet crossing the NAT.
    pub delay: Duration,
    /// Seed for loss and random port decisions.
    pub seed: u64,
}

impl SimNatConfig {
    pub fn new(mapping: MappingBehavior, filtering: FilteringBehavior) -> Self {
        Self {
            mapping,
            filtering,
            mapping_timeout: Duration::from_secs(120),
            port_allocation: PortAllocation::Sequential,
            loss: 0.0,
            delay: Duration::ZERO,
            seed: 1,
        }
    }

    /// EIM + EIF.
    pub fn full_cone() -> Self {
        Self::new(
            MappingBehavior::EndpointIndependent,
            FilteringBehavior::EndpointIndependent,
        )
    }

    /// EIM + address-dependent filtering.
    pub fn restricted_cone() -> Self {
        Self::new(
            MappingBehavior::EndpointIndependent,
            FilteringBehavior::AddressDependent,
        )
    }

    /// EIM + address-and-port-dependent filtering.
    pub fn port_restricted_cone() -> Self {
        Self::new(
            MappingBehavior::EndpointIndependent,
            FilteringBehavior::AddressPortDependent,
        )
    }

    /// APDM + APDF.
    pub fn symmetric() -> Self {
        Self::new(
            MappingBehavior::AddressPortDependent,
            FilteringBehavior::AddressPortDependent,
        )
    }

    pub fn with_port_allocation(mut self, allocation: PortAllocation) -> Self {
        self.port_allocation = allocation;
        self
    }

    pub fn with_mapping_timeout(mut self, timeout: Duration) -> Self {
        self.mapping_timeout = timeout;
        self
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct MapKey {
    internal: SocketAddr,
    /// Destination masked according to the mapping behaviour.
    remote: Option<SocketAddr>,
}

struct Mapping {
    external_port: u16,
    internal: SocketAddr,
    last_outbound: Instant,
    sent_to: HashSet<SocketAddr>,
}

struct NatState {
    cfg: SimNatConfig,
    mappings: HashMap<MapKey, Mapping>,
    by_port: HashMap<u16, MapKey>,
    hosts: HashMap<SocketAddr, Arc<Queue>>,
    next_sequential: u16,
    rng: StdRng,
}

impl NatState {
    fn purge(&mut self, now: Instant) {
        let timeout = self.cfg.mapping_timeout;
        let dead: Vec<MapKey> = self
            .mappings
            .iter()
            .filter(|(_, m)| now.saturating_duration_since(m.last_outbound) > timeout)
            .map(|(k, _)| k.clone())
            .collect();
        for key in dead {
            if let Some(m) = self.mappings.remove(&key) {
                self.by_port.remove(&m.external_port);
            }
        }
    }

    fn lost(&mut self) -> bool {
        self.cfg.loss > 0.0 && self.rng.random_bool(self.cfg.loss.clamp(0.0, 1.0))
    }

    fn sequential(&mut self, avoid: Option<u16>) -> u16 {
        loop {
            let port = self.next_sequential;
            self.next_sequential = if port >= PORT_MAX { PORT_MIN } else { port + 1 };
            if !self.by_port.contains_key(&port) && Some(port) != avoid {
                return port;
            }
        }
    }

    fn allocate(&mut self, internal_port: u16, avoid: Option<u16>, allow_preserve: bool) -> u16 {
        match self.cfg.port_allocation {
            PortAllocation::Preserve
                if allow_preserve
                    && internal_port != 0
                    && !self.by_port.contains_key(&internal_port) =>
            {
                internal_port
            }
            PortAllocation::Random => loop {
                let port = self.rng.random_range(PORT_MIN..PORT_MAX);
                if !self.by_port.contains_key(&port) && Some(port) != avoid {
                    return port;
                }
            },
            _ => self.sequential(avoid),
        }
    }

    fn key(&self, internal: SocketAddr, dst: SocketAddr) -> MapKey {
        let remote = match self.cfg.mapping {
            MappingBehavior::EndpointIndependent => None,
            MappingBehavior::AddressDependent => Some(SocketAddr::new(dst.ip(), 0)),
            MappingBehavior::AddressPortDependent => Some(dst),
        };
        MapKey { internal, remote }
    }
}

pub(crate) struct NatShared {
    public_ip: IpAddr,
    state: Mutex<NatState>,
}

impl NatShared {
    pub(crate) fn new(public_ip: IpAddr, cfg: SimNatConfig) -> Self {
        let rng = StdRng::seed_from_u64(cfg.seed);
        Self {
            public_ip,
            state: Mutex::new(NatState {
                cfg,
                mappings: HashMap::new(),
                by_port: HashMap::new(),
                hosts: HashMap::new(),
                next_sequential: PORT_MIN,
                rng,
            }),
        }
    }

    fn state(&self) -> MutexGuard<'_, NatState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Translate an outgoing datagram; `None` if it is lost.
    pub(crate) fn outbound(
        &self,
        internal: SocketAddr,
        dst: SocketAddr,
    ) -> Option<(SocketAddr, Duration)> {
        let now = Instant::now();
        let mut st = self.state();
        st.purge(now);
        if st.lost() {
            return None;
        }
        let key = st.key(internal, dst);
        if !st.mappings.contains_key(&key) {
            let port = st.allocate(internal.port(), None, true);
            st.by_port.insert(port, key.clone());
            st.mappings.insert(
                key.clone(),
                Mapping {
                    external_port: port,
                    internal,
                    last_outbound: now,
                    sent_to: HashSet::new(),
                },
            );
        }
        let delay = st.cfg.delay;
        let mapping = st.mappings.get_mut(&key)?;
        mapping.last_outbound = now;
        mapping.sent_to.insert(dst);
        Some((
            SocketAddr::new(self.public_ip, mapping.external_port),
            delay,
        ))
    }

    /// Admit an incoming datagram for `external_port`, returning the host queue.
    pub(crate) fn inbound(
        &self,
        src: SocketAddr,
        external_port: u16,
    ) -> Option<(Arc<Queue>, Duration)> {
        let now = Instant::now();
        let mut st = self.state();
        st.purge(now);
        let key = st.by_port.get(&external_port)?.clone();
        let mapping = st.mappings.get(&key)?;
        let allowed = match st.cfg.filtering {
            FilteringBehavior::EndpointIndependent => true,
            FilteringBehavior::AddressDependent => {
                mapping.sent_to.iter().any(|a| a.ip() == src.ip())
            }
            FilteringBehavior::AddressPortDependent => mapping.sent_to.contains(&src),
        };
        if !allowed {
            return None;
        }
        let queue = st.hosts.get(&mapping.internal)?.clone();
        if st.lost() {
            return None;
        }
        Some((queue, st.cfg.delay))
    }

    pub(crate) fn unbind(&self, addr: SocketAddr) {
        let mut st = self.state();
        st.hosts.remove(&addr);
        let dead: Vec<MapKey> = st
            .mappings
            .iter()
            .filter(|(_, m)| m.internal == addr)
            .map(|(k, _)| k.clone())
            .collect();
        for key in dead {
            if let Some(m) = st.mappings.remove(&key) {
                st.by_port.remove(&m.external_port);
            }
        }
    }
}

/// Handle to a simulated NAT gateway.
#[derive(Clone)]
pub struct SimNat {
    shared: Arc<NatShared>,
    net: Arc<NetShared>,
}

impl SimNat {
    pub(crate) fn new(shared: Arc<NatShared>, net: Arc<NetShared>) -> Self {
        Self { shared, net }
    }

    pub fn public_ip(&self) -> IpAddr {
        self.shared.public_ip
    }

    /// Attach a host with a private address. Private spaces are per NAT, so two NATs may
    /// both host `192.168.0.2`. Port 0 picks a free port.
    pub fn bind(&self, mut addr: SocketAddr) -> io::Result<Arc<SimSocket>> {
        let queue = SimSocket::new_queue();
        {
            let mut st = self.shared.state();
            if addr.port() == 0 {
                loop {
                    addr.set_port(SimSocket::ephemeral_port(&self.net));
                    if !st.hosts.contains_key(&addr) {
                        break;
                    }
                }
            } else if st.hosts.contains_key(&addr) {
                return Err(io::ErrorKind::AddrInUse.into());
            }
            st.hosts.insert(addr, queue.clone());
        }
        Ok(Arc::new(SimSocket::new_behind_nat(
            addr,
            queue,
            self.net.clone(),
            self.clone(),
        )))
    }

    pub(crate) fn outbound(
        &self,
        internal: SocketAddr,
        dst: SocketAddr,
    ) -> Option<(SocketAddr, Duration)> {
        self.shared.outbound(internal, dst)
    }

    pub(crate) fn unbind(&self, addr: SocketAddr) {
        self.shared.unbind(addr);
    }

    /// Move every live mapping to a fresh external port (a NAT rebinding).
    pub fn rebind(&self) {
        let mut st = self.shared.state();
        let keys: Vec<MapKey> = st.mappings.keys().cloned().collect();
        st.by_port.clear();
        for key in keys {
            let old = st.mappings.get(&key).map(|m| m.external_port);
            let internal_port = key.internal.port();
            let port = st.allocate(internal_port, old, false);
            st.by_port.insert(port, key.clone());
            if let Some(m) = st.mappings.get_mut(&key) {
                m.external_port = port;
            }
        }
    }

    /// Forget all mappings (a NAT reboot or timeout of everything).
    pub fn flush(&self) {
        let mut st = self.shared.state();
        st.mappings.clear();
        st.by_port.clear();
    }

    /// Set the packet loss probability in `[0, 1]` for traffic crossing this NAT.
    pub fn set_loss(&self, loss: f64) {
        self.shared.state().cfg.loss = loss;
    }

    /// Set the one-way delay for traffic crossing this NAT.
    pub fn set_delay(&self, delay: Duration) {
        self.shared.state().cfg.delay = delay;
    }

    pub fn set_mapping_timeout(&self, timeout: Duration) {
        self.shared.state().cfg.mapping_timeout = timeout;
    }

    /// Number of live (unexpired) mappings.
    pub fn mapping_count(&self) -> usize {
        let mut st = self.shared.state();
        st.purge(Instant::now());
        st.mappings.len()
    }
}
