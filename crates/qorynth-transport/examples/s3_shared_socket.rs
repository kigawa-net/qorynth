use qorynth_transport::spike::{
    quinn_client_config, quinn_server_config, rustls_client_config, rustls_server_config,
    shared_udp_endpoints,
};
use qorynth_transport::{CertificateAuthority, udp_hole_punch_probe};
use rand::RngCore;
use std::error::Error;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error + Send + Sync>> {
    // Simulated external peer for the hole-punch probe.
    let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let peer_addr = peer.local_addr()?;
    let peer_task = tokio::spawn(async move {
        let mut buffer = [0; 256];
        let (size, source) = peer.recv_from(&mut buffer).await?;
        let observed = source.to_string();
        peer.send_to(observed.as_bytes(), source).await?;
        Ok::<_, std::io::Error>((size, source))
    });

    let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let probe_local = udp.local_addr()?;
    let mut nonce = [0; 16];
    rand::rng().fill_bytes(&mut nonce);
    let (response_from, response) = udp_hole_punch_probe(&udp, peer_addr, &nonce).await?;
    let (received_size, observed) = peer_task.await??;
    if response_from != peer_addr
        || received_size != nonce.len()
        || response != observed.to_string().as_bytes()
    {
        return Err("hole-punch probe exchange mismatch".into());
    }
    println!(
        "hole-punch simulation: probe from {probe_local}, peer observed {observed}, reply received"
    );

    let std_socket = udp.into_std()?;
    let ca = CertificateAuthority::generate()?;
    let server_identity = ca.issue_leaf(&["localhost", "127.0.0.1"])?;
    let client_identity = ca.issue_leaf(&["qorynth-client"])?;
    let server_tls = rustls_server_config(&ca, server_identity)?;
    let client_tls = rustls_client_config(&ca, client_identity)?;
    let (server, mut client) = shared_udp_endpoints(std_socket, quinn_server_config(server_tls)?)?;
    let server_addr = server.local_addr()?;
    if client.local_addr()? != server_addr {
        return Err("endpoints do not share the same UDP address".into());
    }
    client.set_default_client_config(quinn_client_config(client_tls)?);

    let server_accept = server.clone();
    let server_task = tokio::spawn(async move {
        let incoming = server_accept
            .accept()
            .await
            .ok_or("server endpoint closed")?;
        let connection = incoming.await?;
        let (mut send, mut recv) = connection.accept_bi().await?;
        let request = recv.read_to_end(1024).await?;
        if request != b"ping" {
            return Err("unexpected QUIC request".into());
        }
        send.write_all(b"pong").await?;
        send.finish()?;
        Ok::<_, Box<dyn Error + Send + Sync>>(connection)
    });
    let connection = client.connect(server_addr, "localhost")?.await?;
    let (mut send, mut recv) = connection.open_bi().await?;
    send.write_all(b"ping").await?;
    send.finish()?;
    let response = recv.read_to_end(1024).await?;
    if response != b"pong" {
        return Err("unexpected QUIC response".into());
    }
    let server_connection = server_task.await??;
    println!("shared socket: client and server endpoints both bound at {server_addr}");
    println!("mTLS QUIC bidirectional stream: client sent ping, received pong");

    connection.close(0u32.into(), b"S3 complete");
    server_connection.close(0u32.into(), b"S3 complete");
    client.wait_idle().await;
    server.wait_idle().await;
    Ok(())
}
