use std::error::Error;
use std::str::FromStr;
use std::time::Instant;

use qorynth_tpm::TpmEcdsaKey;
use rustls::SignatureScheme;
use rustls::sign::Signer;
use tss_esapi::tcti_ldr::TctiNameConf;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    const SIGNATURE_COUNT: usize = 100;

    // Use TCTI from the environment when provided (for swtpm, e.g.
    // TCTI='swtpm:host=127.0.0.1,port=2321'); otherwise use Linux TPM device.
    let tcti = match std::env::var("TCTI") {
        Ok(value) => TctiNameConf::from_str(&value)?,
        Err(_) => {
            let device = if std::path::Path::new("/dev/tpmrm0").exists() {
                "device:/dev/tpmrm0"
            } else {
                "device:/dev/tpm0"
            };
            TctiNameConf::from_str(device)?
        }
    };
    let key = TpmEcdsaKey::create(tcti)?;
    let signer = key.signer();
    assert_eq!(signer.scheme(), SignatureScheme::ECDSA_NISTP256_SHA256);

    let message = b"Qorynth S2 TPM signer smoke test";
    let public_key = key.public_key_sec1()?;
    let verifier = ring::signature::UnparsedPublicKey::new(
        &ring::signature::ECDSA_P256_SHA256_ASN1,
        public_key,
    );
    let mut latencies_ms = Vec::with_capacity(SIGNATURE_COUNT);
    for _ in 0..SIGNATURE_COUNT {
        let start = Instant::now();
        let signature = signer.sign(message)?;
        latencies_ms.push(start.elapsed().as_secs_f64() * 1000.0);
        verifier
            .verify(message, &signature)
            .map_err(|_| "ring signature verification failed")?;
    }

    latencies_ms.sort_unstable_by(f64::total_cmp);
    let average = latencies_ms.iter().sum::<f64>() / SIGNATURE_COUNT as f64;
    // Nearest rank: round the one-based percentile rank up.
    let percentile = |percent: usize| latencies_ms[(percent * SIGNATURE_COUNT).div_ceil(100) - 1];
    println!(
        "TPM ECDSA P-256 TLS signing latency ({SIGNATURE_COUNT} samples): avg={average:.3} ms, min={:.3} ms, max={:.3} ms, p50={:.3} ms, p99={:.3} ms",
        latencies_ms[0],
        latencies_ms[SIGNATURE_COUNT - 1],
        percentile(50),
        percentile(99),
    );
    println!("{SIGNATURE_COUNT} signatures verified with TPM public key");
    Ok(())
}
