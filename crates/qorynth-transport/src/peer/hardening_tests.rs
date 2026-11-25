//! Admission, negative-path and 0-RTT tests driven by minimal raw QUIC clients.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use quinn::crypto::rustls::QuicClientConfig;
use rustls::DigitallySignedStruct;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls13_signature};
use rustls::pki_types::{ServerName, UnixTime};

use super::*;
use crate::{CertificateAuthority, Identity, PeerAcceptConfig};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;
const LOOPBACK: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 0);
use crate::ALPN_PROTOCOL;

const OTHER_ALPN: &[u8] = b"qorynth-other/1";
// TLS alert descriptions as QUIC CRYPTO_ERROR codes (0x100 + alert).
const NO_APPLICATION_PROTOCOL: u64 = 0x178;
const CERTIFICATE_REQUIRED: u64 = 0x174;

/// Accepts any server certificate, optionally stalling inside the handshake first.
#[derive(Debug)]
struct Stalling {
    provider: Arc<CryptoProvider>,
    stall: Duration,
    entered: Arc<AtomicUsize>,
}

impl ServerCertVerifier for Stalling {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.entered.fetch_add(1, Ordering::SeqCst);
        // Blocks this client's own runtime thread; the server has already admitted it.
        std::thread::sleep(self.stall);
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

struct RawClient {
    alpn: Vec<Vec<u8>>,
    identity: Option<Identity>,
    stall: Duration,
    early_data: bool,
}

impl RawClient {
    fn new(identity: Identity) -> Self {
        Self {
            alpn: vec![ALPN_PROTOCOL.to_vec()],
            identity: Some(identity),
            stall: Duration::ZERO,
            early_data: false,
        }
    }

    fn config(self, entered: Arc<AtomicUsize>) -> TestResult<quinn::ClientConfig> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Stalling {
                provider,
                stall: self.stall,
                entered,
            }));
        let mut tls = match self.identity {
            Some(identity) => builder
                .with_client_auth_cert(vec![identity.certificate_der], identity.private_key)?,
            None => builder.with_no_client_auth(),
        };
        tls.alpn_protocols = self.alpn;
        tls.enable_early_data = self.early_data;
        Ok(quinn::ClientConfig::new(Arc::new(
            QuicClientConfig::try_from(tls)?,
        )))
    }

    /// Dial on a private runtime thread so a stall cannot block the test's runtime.
    fn dial_in_background(
        self,
        addr: SocketAddr,
        entered: Arc<AtomicUsize>,
    ) -> TestResult<std::thread::JoinHandle<Result<(), String>>> {
        let config = self.config(entered)?;
        Ok(std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?;
            runtime.block_on(async {
                let endpoint = Endpoint::client(LOOPBACK).map_err(|e| e.to_string())?;
                let connection = endpoint
                    .connect_with(config, addr, "qorynth.invalid")
                    .map_err(|e| e.to_string())?
                    .await
                    .map_err(|e| e.to_string())?;
                connection.close(0u32.into(), b"");
                Ok(())
            })
        }))
    }
}

struct Fixture {
    ca: CertificateAuthority,
    ids: Vec<PeerId>,
}

impl Fixture {
    fn new(count: usize) -> TestResult<(Self, Vec<Identity>)> {
        let ca = CertificateAuthority::generate()?;
        let identities = (0..count)
            .map(|_| ca.issue_leaf(&[]))
            .collect::<Result<Vec<_>, _>>()?;
        let ids = identities
            .iter()
            .map(|identity| PeerId::from_certificate(&identity.certificate_der))
            .collect::<Result<_, _>>()?;
        Ok((Self { ca, ids }, identities))
    }

    fn endpoint(
        &self,
        identity: Identity,
        deadline: Duration,
        accept: PeerAcceptConfig,
    ) -> TestResult<PeerEndpoint> {
        let config = PeerEndpointConfig::new(
            self.ca.certificate_der.clone(),
            vec![identity.certificate_der],
            identity.private_key,
            self.ids.clone(),
            deadline,
        )?
        .with_accept_config(accept)?;
        Ok(PeerEndpoint::bind(LOOPBACK, config)?)
    }
}

fn join(handle: std::thread::JoinHandle<Result<(), String>>) -> Result<(), String> {
    handle
        .join()
        .map_err(|_| "client thread panicked".to_owned())?
}

async fn wait_until_entered(entered: &AtomicUsize) -> TestResult {
    timeout(Duration::from_secs(3), async {
        while entered.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await?;
    Ok(())
}

fn tls_alert(error: &TransportError) -> Option<u64> {
    match error {
        TransportError::Connection(quinn::ConnectionError::TransportError(local)) => {
            Some(local.code.into())
        }
        TransportError::Connection(quinn::ConnectionError::ConnectionClosed(remote)) => {
            Some(remote.error_code.into())
        }
        _ => None,
    }
}

const STALL: Duration = Duration::from_millis(1500);
const SHORT: Duration = Duration::from_millis(300);

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stalled_handshake_does_not_delay_another_peer() -> TestResult {
    let (fixture, mut ids) = Fixture::new(3)?;
    let (honest, staller, server) = (ids.remove(0), ids.remove(0), ids.remove(0));
    let server = fixture.endpoint(server, Duration::from_secs(5), PeerAcceptConfig::default())?;
    let honest = fixture.endpoint(honest, Duration::from_secs(5), PeerAcceptConfig::default())?;
    let addr = server.local_addr()?;

    let entered = Arc::new(AtomicUsize::default());
    let mut stalled = RawClient::new(staller);
    stalled.stall = STALL;
    let stalled = stalled.dial_in_background(addr, entered.clone())?;

    // Drive accept() so the stalled attempt is admitted, then wait until it is mid-handshake.
    let started = Instant::now();
    let accepting = tokio::spawn({
        let server = server.clone();
        async move { server.accept().await }
    });
    wait_until_entered(&entered).await?;
    let outbound = honest.connect(addr, server.local_peer_id()).await?;
    let inbound = accepting.await??;
    assert!(
        started.elapsed() < STALL,
        "honest handshake waited for the stalled one: {:?}",
        started.elapsed()
    );
    assert_eq!(inbound.peer_id(), honest.local_peer_id());
    drop(outbound);

    // Negative control: the stalled peer is genuine, so it completes once released.
    let late = timeout(Duration::from_secs(5), server.accept()).await??;
    assert_ne!(late.peer_id(), honest.local_peer_id());
    drop(late);
    join(stalled)?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_handshakes_are_bounded_by_the_configured_slots() -> TestResult {
    let (fixture, mut ids) = Fixture::new(3)?;
    let (honest, staller, server) = (ids.remove(0), ids.remove(0), ids.remove(0));
    let accept = PeerAcceptConfig {
        max_concurrent_handshakes: 1,
        ..PeerAcceptConfig::default()
    };
    let server = fixture.endpoint(server, Duration::from_secs(5), accept)?;
    let honest = fixture.endpoint(honest, Duration::from_secs(5), PeerAcceptConfig::default())?;
    let addr = server.local_addr()?;

    let entered = Arc::new(AtomicUsize::default());
    let mut stalled = RawClient::new(staller);
    stalled.stall = STALL;
    let stalled = stalled.dial_in_background(addr, entered.clone())?;
    let accepting = tokio::spawn({
        let server = server.clone();
        async move {
            let first = server.accept().await;
            let second = server.accept().await;
            (first, second)
        }
    });
    wait_until_entered(&entered).await?;

    // The only slot is held by the stalled attempt, so this dial is admitted after it finishes.
    let started = Instant::now();
    let outbound = honest.connect(addr, server.local_peer_id()).await?;
    assert!(started.elapsed() >= STALL / 2, "{:?}", started.elapsed());
    let (first, second) = accepting.await?;
    assert_ne!(first?.peer_id(), honest.local_peer_id());
    assert_eq!(second?.peer_id(), honest.local_peer_id());
    drop(outbound);
    join(stalled)?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn accept_side_handshake_times_out_after_the_attempt_arrives() -> TestResult {
    let (fixture, mut ids) = Fixture::new(2)?;
    let (client, server) = (ids.remove(0), ids.remove(0));
    let server = fixture.endpoint(server, SHORT, PeerAcceptConfig::default())?;
    let addr = server.local_addr()?;
    let entered = Arc::new(AtomicUsize::default());
    let mut stalled = RawClient::new(client);
    stalled.stall = STALL;
    let stalled = stalled.dial_in_background(addr, entered)?;

    let error = timeout(Duration::from_secs(3), server.accept())
        .await?
        .unwrap_err();
    assert!(
        matches!(error, TransportError::HandshakeTimeout(limit) if limit == SHORT),
        "{error:?}"
    );
    // The client's own outcome is unspecified once the listener has abandoned it.
    let _ = join(stalled);
    Ok(())
}

/// Run one raw client against a fresh server and return the server's `accept` outcome.
async fn accept_from(
    configure: impl FnOnce(&mut RawClient),
    with_identity: bool,
) -> TestResult<Result<AuthenticatedConnection, TransportError>> {
    let (fixture, mut ids) = Fixture::new(2)?;
    let (client, server) = (ids.remove(0), ids.remove(0));
    let server = fixture.endpoint(server, Duration::from_secs(3), PeerAcceptConfig::default())?;
    let mut raw = RawClient::new(client);
    if !with_identity {
        raw.identity = None;
    }
    configure(&mut raw);
    let _dial = raw.dial_in_background(server.local_addr()?, Arc::default())?;
    Ok(timeout(Duration::from_secs(5), server.accept()).await?)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn alpn_mismatch_is_rejected_with_no_application_protocol() -> TestResult {
    let error = accept_from(|c| c.alpn = vec![OTHER_ALPN.to_vec()], true)
        .await?
        .unwrap_err();
    assert_eq!(
        tls_alert(&error),
        Some(NO_APPLICATION_PROTOCOL),
        "{error:?}"
    );
    // Control: only the ALPN differs from this succeeding client.
    assert!(accept_from(|_| {}, true).await?.is_ok());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_without_a_certificate_is_rejected() -> TestResult {
    let error = accept_from(|_| {}, false).await?.unwrap_err();
    assert_eq!(tls_alert(&error), Some(CERTIFICATE_REQUIRED), "{error:?}");
    // Control: presenting the member certificate succeeds.
    assert!(accept_from(|_| {}, true).await?.is_ok());
    Ok(())
}

#[test]
fn zero_rtt_and_resumption_are_disabled_in_the_tls_configs() -> TestResult {
    let (fixture, mut ids) = Fixture::new(2)?;
    let (a, b) = (ids.remove(0), ids.remove(0));
    let b_id = fixture.ids[1];
    let config = PeerEndpointConfig::new(
        fixture.ca.certificate_der.clone(),
        vec![a.certificate_der],
        a.private_key,
        fixture.ids.clone(),
        SHORT,
    )?;
    let server = config.server_tls_config()?;
    assert_eq!(server.max_early_data_size, 0);
    assert_eq!(server.send_tls13_tickets, 0);
    let client = config.client_tls_config(b_id, Default::default())?;
    assert!(!client.enable_early_data);
    // rustls does not expose `Resumption` fields; its Debug output names the disabled store.
    assert!(
        format!("{:?}", client.resumption).contains("disabled")
            || format!("{:?}", client.resumption).contains("NoClientSessionStorage"),
        "{:?}",
        client.resumption
    );
    drop(b);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_handshake_cannot_use_zero_rtt() -> TestResult {
    let (fixture, mut ids) = Fixture::new(2)?;
    let (client_identity, server) = (ids.remove(0), ids.remove(0));
    let server = fixture.endpoint(server, Duration::from_secs(3), PeerAcceptConfig::default())?;
    let addr = server.local_addr()?;
    let accepting = tokio::spawn({
        let server = server.clone();
        async move {
            // Keep accepted connections alive until the test ends.
            let mut held = Vec::new();
            while let Ok(connection) = server.accept().await {
                held.push(connection);
            }
        }
    });

    // The raw client keeps rustls's default in-memory session store and offers early data,
    // so a ticket from the first connection would enable 0-RTT on the second.
    let mut raw = RawClient::new(client_identity);
    raw.early_data = true;
    let config = raw.config(Arc::default())?;
    let client = Endpoint::client(LOOPBACK)?;
    for attempt in 0..2 {
        let connecting = client.connect_with(config.clone(), addr, "qorynth.invalid")?;
        let connecting = match connecting.into_0rtt() {
            Ok(_) => panic!("attempt {attempt} offered 0-RTT"),
            Err(connecting) => connecting,
        };
        let connection = connecting.await?;
        // Let the server's post-handshake tickets (if any) arrive before reconnecting.
        tokio::time::sleep(Duration::from_millis(100)).await;
        connection.close(0u32.into(), b"");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    accepting.abort();
    Ok(())
}
