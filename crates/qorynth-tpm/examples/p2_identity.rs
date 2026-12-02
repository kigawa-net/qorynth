use std::error::Error;
use std::str::FromStr;

use qorynth_tpm::{IdentityOptions, TpmIdentity};
use tss_esapi::structures::Auth;
use tss_esapi::tcti_ldr::TctiNameConf;

fn main() -> Result<(), Box<dyn Error>> {
    let path = std::env::args_os()
        .nth(1)
        .ok_or("usage: p2_identity <metadata-file>")?;
    let tcti = std::env::var("TCTI").unwrap_or_else(|_| "device:/dev/tpmrm0".into());

    let metadata = TpmIdentity::provision(
        TctiNameConf::from_str(&tcti)?,
        &path,
        IdentityOptions::default(),
    )?
    .metadata()
    .clone();
    let restored = TpmIdentity::restore(TctiNameConf::from_str(&tcti)?, &path, Auth::default())?;
    assert_eq!(restored.metadata(), &metadata);

    let mut challenge = [0; 32];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut challenge)
        .map_err(|_| "could not generate a challenge")?;
    let proof = restored.prove_possession(&challenge)?;
    proof.verify(&challenge)?;
    println!(
        "Restored TPM identity at {:#010x} and verified its proof of possession",
        metadata.handle
    );
    Ok(())
}
