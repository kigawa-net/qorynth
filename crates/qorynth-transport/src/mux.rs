//! One UDP socket shared by QUIC and hole-punch probes (RFC 9443-style demultiplexing).
//!
//! Every inbound datagram is classified by its first byte:
//!
//! * `byte & 0x40 != 0` — QUIC (the fixed bit). Delivered to Quinn through
//!   [`quinn::AsyncUdpSocket`].
//! * `byte == PROBE_MAGIC` (`0x10`, so inside `0x00..=0x3f`) — a Qorynth probe, handled by
//!   [`ProbeHandle`].
//! * anything else is dropped.
//!
//! A single receive task is the only reader of the inner socket; it hands QUIC datagrams to
//! Quinn through a bounded channel (overflow is dropped, as UDP would).
//!
//! Probes are small, fixed-size and never answered unless the sender proves knowledge of a
//! registered session nonce. Replies are never larger than the request, are limited to one
//! per accepted request, and acceptance is rate- and count-limited, so the socket cannot be
//! used as a reflection or amplification vector.

use std::{
    collections::HashMap,
    fmt,
    io::{self, IoSliceMut},
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
};

use quinn::{
    AsyncUdpSocket, Runtime, UdpPoller,
    udp::{EcnCodepoint, RecvMeta, Transmit},
};
use tokio::{sync::mpsc, task::JoinHandle, time::Instant};

use crate::{PeerEndpoint, PeerEndpointConfig, TransportError};

#[cfg(test)]
mod tests;

/// First byte of every probe datagram. Lies in `0x00..=0x3f`, so the QUIC fixed bit is clear.
pub const PROBE_MAGIC: u8 = 0x10;
/// Length in bytes of every probe datagram.
pub const PROBE_LEN: usize = 1 + 1 + 16 + 8;

const RECV_SLOTS: usize = 8;
const RECV_SLOT_LEN: usize = 65_535;
const QUIC_QUEUE: usize = 1024;
const PROBE_QUEUE: usize = 256;

/// Whether a probe asks for an answer or is one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProbeKind {
    Ping,
    Pong,
}

/// Fixed-length hole-punch probe: `[MAGIC, kind, session(16), from_hint(8)]`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProbePacket {
    /// Nonce shared by the two peers of one punching attempt.
    pub session: [u8; 16],
    pub kind: ProbeKind,
    /// Opaque sender hint (for example a node ID prefix). Not authenticated.
    pub from_hint: [u8; 8],
}

impl ProbePacket {
    pub fn encode(&self) -> [u8; PROBE_LEN] {
        let mut out = [0u8; PROBE_LEN];
        out[0] = PROBE_MAGIC;
        out[1] = match self.kind {
            ProbeKind::Ping => 1,
            ProbeKind::Pong => 2,
        };
        out[2..18].copy_from_slice(&self.session);
        out[18..].copy_from_slice(&self.from_hint);
        out
    }

    /// Parse a probe. Rejects any length other than [`PROBE_LEN`].
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != PROBE_LEN || bytes[0] != PROBE_MAGIC {
            return None;
        }
        let kind = match bytes[1] {
            1 => ProbeKind::Ping,
            2 => ProbeKind::Pong,
            _ => return None,
        };
        Some(Self {
            session: bytes[2..18].try_into().ok()?,
            kind,
            from_hint: bytes[18..].try_into().ok()?,
        })
    }
}

/// Limits and identity for a [`MuxSocket`].
#[derive(Clone, Copy, Debug)]
pub struct MuxConfig {
    /// Sustained accepted probes per second (all peers together). Default 50.
    pub probe_rate_per_sec: u32,
    /// Bucket size for short bursts. Default 50.
    pub probe_burst: u32,
    /// Accepted probes per registered session before it is shut off. Default 1024.
    pub max_probes_per_session: u32,
    /// `from_hint` placed in automatic Pong replies.
    pub local_hint: [u8; 8],
}

impl Default for MuxConfig {
    fn default() -> Self {
        Self {
            probe_rate_per_sec: 50,
            probe_burst: 50,
            max_probes_per_session: 1024,
            local_hint: [0; 8],
        }
    }
}

/// Counters for probe handling.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ProbeStats {
    /// Probes accepted (known session, within limits).
    pub accepted: u64,
    /// Automatic Pong replies sent.
    pub replied: u64,
    pub dropped_malformed: u64,
    pub dropped_unknown_session: u64,
    pub dropped_rate: u64,
    pub dropped_session_limit: u64,
}

#[derive(Default)]
struct Stats {
    accepted: AtomicU64,
    replied: AtomicU64,
    malformed: AtomicU64,
    unknown: AtomicU64,
    rate: AtomicU64,
    limit: AtomicU64,
}

struct Bucket {
    tokens: f64,
    last: Instant,
    rate: f64,
    burst: f64,
}

impl Bucket {
    fn take(&mut self) -> bool {
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + elapsed * self.rate).min(self.burst);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

struct Core {
    inner: Arc<dyn AsyncUdpSocket>,
    cfg: MuxConfig,
    sessions: Mutex<HashMap<[u8; 16], u32>>,
    bucket: Mutex<Bucket>,
    stats: Stats,
}

struct TaskGuard(JoinHandle<()>);

impl Drop for TaskGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct QuicDatagram {
    addr: SocketAddr,
    data: Vec<u8>,
    ecn: Option<EcnCodepoint>,
    dst_ip: Option<IpAddr>,
}

/// `AsyncUdpSocket` that gives Quinn the QUIC datagrams of a shared socket.
pub struct MuxSocket {
    core: Arc<Core>,
    quic_rx: Mutex<mpsc::Receiver<QuicDatagram>>,
    _guard: Arc<TaskGuard>,
}

impl fmt::Debug for MuxSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MuxSocket")
            .field("local_addr", &self.core.inner.local_addr())
            .finish_non_exhaustive()
    }
}

impl MuxSocket {
    /// Share a std UDP socket (set to non-blocking by Quinn's wrapper). Needs a Tokio runtime.
    pub fn new(
        socket: std::net::UdpSocket,
        config: MuxConfig,
    ) -> io::Result<(Arc<Self>, ProbeHandle)> {
        let inner = quinn::TokioRuntime.wrap_udp_socket(socket)?;
        Self::from_abstract(inner, config)
    }

    /// Share any [`AsyncUdpSocket`] (for example a simulated one). Needs a Tokio runtime.
    pub fn from_abstract(
        inner: Arc<dyn AsyncUdpSocket>,
        config: MuxConfig,
    ) -> io::Result<(Arc<Self>, ProbeHandle)> {
        let runtime = tokio::runtime::Handle::try_current().map_err(io::Error::other)?;
        let core = Arc::new(Core {
            inner,
            cfg: config,
            sessions: Mutex::new(HashMap::new()),
            bucket: Mutex::new(Bucket {
                tokens: f64::from(config.probe_burst),
                last: Instant::now(),
                rate: f64::from(config.probe_rate_per_sec),
                burst: f64::from(config.probe_burst),
            }),
            stats: Stats::default(),
        });
        let (quic_tx, quic_rx) = mpsc::channel(QUIC_QUEUE);
        let (probe_tx, probe_rx) = mpsc::channel(PROBE_QUEUE);
        let task = runtime.spawn(recv_loop(core.clone(), quic_tx, probe_tx));
        let guard = Arc::new(TaskGuard(task));
        let socket = Arc::new(Self {
            core: core.clone(),
            quic_rx: Mutex::new(quic_rx),
            _guard: guard.clone(),
        });
        let handle = ProbeHandle {
            core,
            rx: probe_rx,
            _guard: guard,
        };
        Ok((socket, handle))
    }
}

async fn recv_loop(
    core: Arc<Core>,
    quic_tx: mpsc::Sender<QuicDatagram>,
    probe_tx: mpsc::Sender<(SocketAddr, ProbePacket)>,
) {
    let mut bufs: Vec<Vec<u8>> = (0..RECV_SLOTS).map(|_| vec![0; RECV_SLOT_LEN]).collect();
    let mut metas = [RecvMeta::default(); RECV_SLOTS];
    loop {
        let result = std::future::poll_fn(|cx| {
            let mut slices: Vec<IoSliceMut<'_>> =
                bufs.iter_mut().map(|b| IoSliceMut::new(b)).collect();
            core.inner.poll_recv(cx, &mut slices, &mut metas)
        })
        .await;
        let count = match result {
            Ok(count) => count,
            Err(_) => {
                // Transient errors (for example ICMP-induced resets) must not stop the mux.
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                continue;
            }
        };
        for (buf, meta) in bufs.iter().zip(&metas).take(count) {
            let data = &buf[..meta.len.min(buf.len())];
            let stride = if meta.stride == 0 || meta.stride > data.len() {
                data.len().max(1)
            } else {
                meta.stride
            };
            for datagram in data.chunks(stride) {
                match datagram.first() {
                    Some(b) if b & 0x40 != 0 => {
                        // Full queue: drop, like a congested kernel buffer.
                        let _ = quic_tx.try_send(QuicDatagram {
                            addr: meta.addr,
                            data: datagram.to_vec(),
                            ecn: meta.ecn,
                            dst_ip: meta.dst_ip,
                        });
                    }
                    Some(&PROBE_MAGIC) => handle_probe(&core, &probe_tx, meta.addr, datagram),
                    _ => {}
                }
            }
        }
    }
}

fn handle_probe(
    core: &Core,
    probe_tx: &mpsc::Sender<(SocketAddr, ProbePacket)>,
    from: SocketAddr,
    datagram: &[u8],
) {
    let stats = &core.stats;
    let Some(packet) = ProbePacket::decode(datagram) else {
        stats.malformed.fetch_add(1, Ordering::Relaxed);
        return;
    };
    {
        let mut sessions = core.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(used) = sessions.get_mut(&packet.session) else {
            // Unknown session: stay silent and do not spend rate budget.
            stats.unknown.fetch_add(1, Ordering::Relaxed);
            return;
        };
        if *used >= core.cfg.max_probes_per_session {
            stats.limit.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let mut bucket = core.bucket.lock().unwrap_or_else(PoisonError::into_inner);
        if !bucket.take() {
            stats.rate.fetch_add(1, Ordering::Relaxed);
            return;
        }
        *used += 1;
    }
    stats.accepted.fetch_add(1, Ordering::Relaxed);
    if packet.kind == ProbeKind::Ping {
        let pong = ProbePacket {
            session: packet.session,
            kind: ProbeKind::Pong,
            from_hint: core.cfg.local_hint,
        }
        .encode();
        if send_raw(&*core.inner, from, &pong).is_ok() {
            stats.replied.fetch_add(1, Ordering::Relaxed);
        }
    }
    let _ = probe_tx.try_send((from, packet));
}

fn send_raw(socket: &dyn AsyncUdpSocket, to: SocketAddr, bytes: &[u8]) -> io::Result<()> {
    match socket.try_send(&Transmit {
        destination: to,
        ecn: None,
        contents: bytes,
        segment_size: None,
        src_ip: None,
    }) {
        // A full send buffer drops the probe, which UDP permits.
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(()),
        other => other,
    }
}

impl AsyncUdpSocket for MuxSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.core.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        self.core.inner.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut rx = self.quic_rx.lock().unwrap_or_else(PoisonError::into_inner);
        let slots = bufs.len().min(meta.len());
        let mut count = 0;
        while count < slots {
            match rx.poll_recv(cx) {
                Poll::Ready(Some(d)) => {
                    let n = d.data.len().min(bufs[count].len());
                    bufs[count][..n].copy_from_slice(&d.data[..n]);
                    meta[count] = RecvMeta {
                        addr: d.addr,
                        len: n,
                        stride: n,
                        ecn: d.ecn,
                        dst_ip: d.dst_ip,
                    };
                    count += 1;
                }
                Poll::Ready(None) if count == 0 => {
                    return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
                }
                Poll::Ready(None) | Poll::Pending => break,
            }
        }
        if count > 0 {
            Poll::Ready(Ok(count))
        } else {
            Poll::Pending
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.core.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.core.inner.max_transmit_segments()
    }

    // GRO batches are split in the receive task, so Quinn sees one datagram per slot.
    fn max_receive_segments(&self) -> usize {
        1
    }

    fn may_fragment(&self) -> bool {
        self.core.inner.may_fragment()
    }
}

/// Probe side of a [`MuxSocket`].
pub struct ProbeHandle {
    core: Arc<Core>,
    rx: mpsc::Receiver<(SocketAddr, ProbePacket)>,
    _guard: Arc<TaskGuard>,
}

impl fmt::Debug for ProbeHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProbeHandle").finish_non_exhaustive()
    }
}

impl ProbeHandle {
    /// Start answering and delivering probes that carry `session`.
    pub fn register_session(&self, session: [u8; 16]) {
        self.core
            .sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(session, 0);
    }

    pub fn unregister_session(&self, session: &[u8; 16]) {
        self.core
            .sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(session);
    }

    /// Send a probe. A full socket buffer silently drops it, as the network might.
    pub fn send(&self, to: SocketAddr, packet: &ProbePacket) -> io::Result<()> {
        send_raw(&*self.core.inner, to, &packet.encode())
    }

    /// Next accepted probe (Ping or Pong) with its source address; `None` once the socket is
    /// gone.
    pub async fn recv(&mut self) -> Option<(SocketAddr, ProbePacket)> {
        self.rx.recv().await
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.core.inner.local_addr()
    }

    pub fn stats(&self) -> ProbeStats {
        let s = &self.core.stats;
        ProbeStats {
            accepted: s.accepted.load(Ordering::Relaxed),
            replied: s.replied.load(Ordering::Relaxed),
            dropped_malformed: s.malformed.load(Ordering::Relaxed),
            dropped_unknown_session: s.unknown.load(Ordering::Relaxed),
            dropped_rate: s.rate.load(Ordering::Relaxed),
            dropped_session_limit: s.limit.load(Ordering::Relaxed),
        }
    }
}

impl PeerEndpoint {
    /// Build an endpoint whose socket is shared with hole-punch probes, with default limits.
    pub fn with_mux(
        socket: Arc<dyn AsyncUdpSocket>,
        config: PeerEndpointConfig,
    ) -> Result<(Self, ProbeHandle), TransportError> {
        Self::with_mux_config(socket, config, MuxConfig::default())
    }

    /// Like [`PeerEndpoint::with_mux`] with explicit probe limits.
    pub fn with_mux_config(
        socket: Arc<dyn AsyncUdpSocket>,
        config: PeerEndpointConfig,
        mux: MuxConfig,
    ) -> Result<(Self, ProbeHandle), TransportError> {
        let (mux_socket, handle) = MuxSocket::from_abstract(socket, mux)?;
        let endpoint = Self::from_abstract_socket(mux_socket, config)?;
        Ok((endpoint, handle))
    }
}
