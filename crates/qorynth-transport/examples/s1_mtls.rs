use std::error::Error;

use qorynth_transport::CertificateAuthority;
use qorynth_transport::spike::{
    quinn_client_config, quinn_client_endpoint, quinn_server_config, rustls_client_config,
    rustls_server_config,
};
use quinn::Endpoint;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error + Send + Sync>> {
    let ca = CertificateAuthority::generate()?;
    let server_identity = ca.issue_leaf(&["localhost", "127.0.0.1"])?;
    let client_identity = ca.issue_leaf(&["qorynth-client"])?;

    let server_tls = rustls_server_config(&ca, server_identity)?;
    let client_tls = rustls_client_config(&ca, client_identity)?;

    let server = Endpoint::server(quinn_server_config(server_tls)?, "127.0.0.1:0".parse()?)?;
    let server_addr = server.local_addr()?;
    let server_accept = server.clone();
    let server_task = tokio::spawn(async move {
        let incoming = server_accept
            .accept()
            .await
            .ok_or("server endpoint closed")?;
        let connection = incoming.await?;
        Ok::<_, Box<dyn Error + Send + Sync>>(connection)
    });

    let mut client = quinn_client_endpoint()?;
    client.set_default_client_config(quinn_client_config(client_tls)?);

    // Quinn 0.11 does not enable 0-RTT on ordinary connect(): only the explicit
    // Connecting::into_0rtt API permits early data. This sample never calls it.
    let connection = client.connect(server_addr, "localhost")?.await?;
    println!(
        "QUIC mTLS connected: {} -> {}",
        client.local_addr()?,
        server_addr
    );
    let handshake = connection
        .handshake_data()
        .ok_or("missing handshake data")?;
    let handshake = handshake
        .downcast::<quinn::crypto::rustls::HandshakeData>()
        .map_err(|_| "unexpected TLS handshake data")?;
    if handshake.protocol.as_deref() != Some(b"qorynth-p2p/1") {
        return Err("unexpected ALPN".into());
    }

    let server_connection = server_task.await??;
    println!("server authenticated client; negotiated ALPN qorynth-p2p/1");

    connection.close(0u32.into(), b"S1 complete");
    server_connection.close(0u32.into(), b"S1 complete");
    client.wait_idle().await;
    server.wait_idle().await;
    Ok(())
}
