use std::{
    collections::{HashMap, VecDeque},
    fmt,
    io::{self, IoSliceMut},
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex, PoisonError},
    task::{Context, Poll, Waker},
    time::Duration,
};

use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{RecvMeta, Transmit},
};

use crate::nat::{NatShared, SimNat, SimNatConfig};

const QUEUE_LIMIT: usize = 4096;
const EPHEMERAL_START: u16 = 49_152;

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Default)]
struct QueueState {
    items: VecDeque<(SocketAddr, Vec<u8>)>,
    waker: Option<Waker>,
}

/// Receive queue of one socket.
#[derive(Default)]
pub(crate) struct Queue(Mutex<QueueState>);

impl Queue {
    fn push(&self, from: SocketAddr, data: Vec<u8>) {
        let waker = {
            let mut state = lock(&self.0);
            if state.items.len() >= QUEUE_LIMIT {
                return;
            }
            state.items.push_back((from, data));
            state.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

/// Deliver after `delay` (immediately if zero).
pub(crate) fn push_later(queue: Arc<Queue>, from: SocketAddr, data: Vec<u8>, delay: Duration) {
    if delay.is_zero() {
        queue.push(from, data);
    } else {
        // Fix the deadline now so `advance()` right after sending behaves deterministically.
        let deadline = tokio::time::Instant::now() + delay;
        tokio::spawn(async move {
            tokio::time::sleep_until(deadline).await;
            queue.push(from, data);
        });
    }
}

pub(crate) struct NetShared {
    public: Mutex<HashMap<SocketAddr, Arc<Queue>>>,
    nats: Mutex<HashMap<IpAddr, Arc<NatShared>>>,
    next_port: Mutex<u16>,
}

impl NetShared {
    /// Forward a datagram whose source is already a public address.
    fn route(&self, src: SocketAddr, dst: SocketAddr, data: Vec<u8>, delay: Duration) {
        let direct = lock(&self.public).get(&dst).cloned();
        if let Some(queue) = direct {
            push_later(queue, src, data, delay);
            return;
        }
        let nat = lock(&self.nats).get(&dst.ip()).cloned();
        if let Some(nat) = nat
            && let Some((queue, extra)) = nat.inbound(src, dst.port())
        {
            push_later(queue, src, data, delay + extra);
        }
    }

    fn ephemeral(&self) -> u16 {
        let mut next = lock(&self.next_port);
        let port = *next;
        *next = if port == u16::MAX {
            EPHEMERAL_START
        } else {
            port + 1
        };
        port
    }
}

/// The virtual switch connecting public nodes and NAT gateways.
#[derive(Clone)]
pub struct SimNet(Arc<NetShared>);

impl Default for SimNet {
    fn default() -> Self {
        Self::new()
    }
}

impl SimNet {
    pub fn new() -> Self {
        Self(Arc::new(NetShared {
            public: Mutex::new(HashMap::new()),
            nats: Mutex::new(HashMap::new()),
            next_port: Mutex::new(EPHEMERAL_START),
        }))
    }

    /// Attach a node directly to the public network (no NAT). Port 0 picks a free port.
    pub fn bind_public(&self, mut addr: SocketAddr) -> io::Result<Arc<SimSocket>> {
        if lock(&self.0.nats).contains_key(&addr.ip()) {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                "address belongs to a NAT",
            ));
        }
        let queue = Arc::new(Queue::default());
        let mut public = lock(&self.0.public);
        if addr.port() == 0 {
            loop {
                addr.set_port(self.0.ephemeral());
                if !public.contains_key(&addr) {
                    break;
                }
            }
        } else if public.contains_key(&addr) {
            return Err(io::ErrorKind::AddrInUse.into());
        }
        public.insert(addr, queue.clone());
        Ok(Arc::new(SimSocket {
            addr,
            queue,
            net: self.0.clone(),
            nat: None,
        }))
    }

    /// Add a NAT gateway with the given public address; hosts attach via [`SimNat::bind`].
    pub fn add_nat(&self, public_ip: IpAddr, config: SimNatConfig) -> io::Result<SimNat> {
        if lock(&self.0.public).keys().any(|a| a.ip() == public_ip) {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                "address has public nodes",
            ));
        }
        let mut nats = lock(&self.0.nats);
        if nats.contains_key(&public_ip) {
            return Err(io::ErrorKind::AddrInUse.into());
        }
        let shared = Arc::new(NatShared::new(public_ip, config));
        nats.insert(public_ip, shared.clone());
        Ok(SimNat::new(shared, self.0.clone()))
    }
}

/// A UDP socket on a virtual address. Implements [`quinn::AsyncUdpSocket`].
pub struct SimSocket {
    addr: SocketAddr,
    queue: Arc<Queue>,
    net: Arc<NetShared>,
    nat: Option<SimNat>,
}

impl fmt::Debug for SimSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SimSocket")
            .field("addr", &self.addr)
            .finish()
    }
}

impl SimSocket {
    pub(crate) fn new_behind_nat(
        addr: SocketAddr,
        queue: Arc<Queue>,
        net: Arc<NetShared>,
        nat: SimNat,
    ) -> Self {
        Self {
            addr,
            queue,
            net,
            nat: Some(nat),
        }
    }

    pub(crate) fn new_queue() -> Arc<Queue> {
        Arc::new(Queue::default())
    }

    pub(crate) fn ephemeral_port(net: &NetShared) -> u16 {
        net.ephemeral()
    }

    /// Send one datagram (lossy; never blocks).
    pub fn send_to(&self, data: &[u8], dst: SocketAddr) {
        match &self.nat {
            None => self
                .net
                .route(self.addr, dst, data.to_vec(), Duration::ZERO),
            Some(nat) => {
                if let Some((external, delay)) = nat.outbound(self.addr, dst) {
                    self.net.route(external, dst, data.to_vec(), delay);
                }
            }
        }
    }

    /// Receive the next datagram with its source address as seen by this socket.
    pub async fn recv_from(&self) -> (SocketAddr, Vec<u8>) {
        std::future::poll_fn(|cx| {
            let mut state = lock(&self.queue.0);
            if let Some(item) = state.items.pop_front() {
                return Poll::Ready(item);
            }
            state.waker = Some(cx.waker().clone());
            Poll::Pending
        })
        .await
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }
}

impl Drop for SimSocket {
    fn drop(&mut self) {
        match &self.nat {
            None => {
                lock(&self.net.public).remove(&self.addr);
            }
            Some(nat) => nat.unbind(self.addr),
        }
    }
}

#[derive(Debug)]
struct AlwaysWritable;

impl UdpPoller for AlwaysWritable {
    fn poll_writable(self: Pin<&mut Self>, _: &mut Context) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncUdpSocket for SimSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(AlwaysWritable)
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        match transmit.segment_size {
            Some(size) if size > 0 => {
                for chunk in transmit.contents.chunks(size) {
                    self.send_to(chunk, transmit.destination);
                }
            }
            _ => self.send_to(transmit.contents, transmit.destination),
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut state = lock(&self.queue.0);
        let mut count = 0;
        while count < bufs.len().min(meta.len()) {
            let Some((from, data)) = state.items.pop_front() else {
                break;
            };
            let n = data.len().min(bufs[count].len());
            bufs[count][..n].copy_from_slice(&data[..n]);
            meta[count] = RecvMeta {
                addr: from,
                len: n,
                stride: n,
                ecn: None,
                dst_ip: None,
            };
            count += 1;
        }
        if count > 0 {
            Poll::Ready(Ok(count))
        } else {
            state.waker = Some(cx.waker().clone());
            Poll::Pending
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.addr)
    }

    fn may_fragment(&self) -> bool {
        false
    }
}
