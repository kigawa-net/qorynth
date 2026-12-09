//! Terminal device-set administration (phase 3, P3-3).
//!
//! The device-set file is the operator-side record of enrollment policy plus
//! the versioned terminal set. Mutating it here is an offline ceremony step;
//! in a running cluster the corresponding changes must additionally pass the
//! Tier D approval path (Raft, phase 4).

use std::{
    error::Error,
    fs,
    path::{Path, PathBuf},
};

use clap::{Args, Subcommand};
use qorynth_approval::{ApprovalPolicy, DeviceRegistry, DeviceSetFile, Enrollment, UsedNonces};
use qorynth_proto::{approval::DeviceId, auth::ClusterId};

use crate::ca::read_one;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

#[derive(Args)]
pub struct DeviceArgs {
    #[command(subcommand)]
    command: DeviceCommand,
}

#[derive(Subcommand)]
enum DeviceCommand {
    /// Create an empty device-set file with its enrollment policy.
    Init {
        #[arg(long)]
        cluster: ClusterId,
        #[arg(long, value_name = "RP_ID")]
        rp_id: String,
        /// Repeatable allowed origins, for example https://approve.example.
        #[arg(long = "origin", required = true)]
        origins: Vec<String>,
        /// Repeatable allowed AAGUIDs (32 lowercase hex digits each).
        #[arg(long = "aaguid", value_name = "HEX", required = true)]
        aaguids: Vec<String>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Enroll one device-bound credential (rejects syncable credentials).
    Enroll {
        #[arg(long)]
        file: PathBuf,
        /// Raw credential ID (lowercase hex). Manual mode: required unless --attestation is given.
        #[arg(long, value_name = "HEX", required_unless_present = "attestation")]
        credential_id: Option<String>,
        /// DER or PEM SubjectPublicKeyInfo of the credential (P-256). Manual mode.
        #[arg(long)]
        spki: Option<PathBuf>,
        /// Authenticator AAGUID (32 lowercase hex digits). Manual mode.
        #[arg(long, value_name = "HEX")]
        aaguid: Option<String>,
        /// Owner label, for example the terminal holder's name.
        #[arg(long)]
        owner: String,
        /// Declare the credential backup-eligible. Enrollment then fails
        /// closed, demonstrating that syncable credentials are refused.
        /// Manual mode only.
        #[arg(long, default_value_t = false)]
        backup_eligible: bool,
        /// Raw attestationObject from the enrollment ceremony. When given,
        /// the credential ID, key, AAGUID and backup-eligible flag are taken
        /// from the verified packed self-attestation instead of manual flags.
        #[arg(long, conflicts_with_all = ["credential_id", "spki", "aaguid", "backup_eligible"])]
        attestation: Option<PathBuf>,
        /// SHA-256 of the ceremony clientDataJSON (64 lowercase hex digits).
        /// Required with --attestation.
        #[arg(long, value_name = "HEX", requires = "attestation")]
        client_data_hash: Option<String>,
    },
    /// Temporarily isolate a device. Takes effect for later votes and bumps
    /// the set version, voiding in-flight approvals.
    Suspend {
        #[arg(long)]
        file: PathBuf,
        #[arg(long, value_name = "HEX")]
        device_id: String,
    },
    /// Lift an isolation.
    Unsuspend {
        #[arg(long)]
        file: PathBuf,
        #[arg(long, value_name = "HEX")]
        device_id: String,
    },
    /// List the enrolled devices.
    List {
        #[arg(long)]
        file: PathBuf,
    },
    /// Verify an approval certificate file against the device set.
    ///
    /// One-shot check with fresh nonces: authoritative replay protection is
    /// the nodes' persisted nonce state, not this command.
    Verify {
        #[arg(long)]
        file: PathBuf,
        /// postcard-encoded ApprovalCert.
        #[arg(long)]
        cert: PathBuf,
    },
}

impl DeviceArgs {
    pub fn run(self) -> Result<()> {
        match self.command {
            DeviceCommand::Init {
                cluster,
                rp_id,
                origins,
                aaguids,
                out,
            } => {
                let policy = ApprovalPolicy {
                    cluster,
                    rp_id,
                    allowed_origins: origins,
                    allowed_aaguids: aaguids
                        .iter()
                        .map(|hex| parse_aaguid(hex))
                        .collect::<Result<Vec<_>>>()?,
                };
                if policy.allowed_aaguids.is_empty() {
                    return Err("at least one --aaguid is required".into());
                }
                let file = DeviceSetFile {
                    set: DeviceRegistry::new(policy.clone()).set().clone(),
                    policy,
                };
                write_file(&out, &file)?;
                println!("device set version: {}", file.set.version);
                Ok(())
            }
            DeviceCommand::Enroll {
                file,
                credential_id,
                spki,
                aaguid,
                owner,
                backup_eligible,
                attestation,
                client_data_hash,
            } => {
                let mut stored = read_file(&file)?;
                let mut registry =
                    DeviceRegistry::from_parts(stored.policy.clone(), stored.set.clone());
                let enrollment = match (attestation, credential_id, spki, aaguid) {
                    (Some(object_path), None, None, None) => {
                        let hash_hex = client_data_hash
                            .ok_or("--client-data-hash is required with --attestation")?;
                        let hash = parse_fixed_hex(&hash_hex, "client data hash", 32)?;
                        let object = fs::read(&object_path)
                            .map_err(|err| format!("reading {}: {err}", object_path.display()))?;
                        let attested =
                            qorynth_approval::verify_packed_self_attestation(&object, &hash)
                                .map_err(|err| format!("attestation rejected: {err}"))?;
                        Enrollment {
                            credential_id: attested.credential_id,
                            spki_der: attested.spki_der,
                            aaguid: attested.aaguid,
                            backup_eligible: attested.backup_eligible,
                            owner_label: owner,
                        }
                    }
                    (None, Some(credential_id), Some(spki), Some(aaguid)) => {
                        let spki_der = read_one(&spki, "PUBLIC KEY")?;
                        Enrollment {
                            credential_id: parse_hex_bytes(&credential_id, "credential ID")?,
                            spki_der,
                            aaguid: parse_aaguid(&aaguid)?,
                            backup_eligible,
                            owner_label: owner,
                        }
                    }
                    _ => {
                        return Err(
                            "give either --attestation with --client-data-hash or all of --credential-id, --spki and --aaguid".into(),
                        );
                    }
                };
                let id = registry.enroll(enrollment, now_secs()?)?;
                stored.set = registry.set().clone();
                write_file(&file, &stored)?;
                println!("enrolled device: {id}");
                Ok(())
            }
            DeviceCommand::Suspend { file, device_id } => {
                mutate_suspension(&file, &device_id, true)
            }
            DeviceCommand::Unsuspend { file, device_id } => {
                mutate_suspension(&file, &device_id, false)
            }
            DeviceCommand::List { file } => {
                let stored = read_file(&file)?;
                println!("cluster: {}", stored.policy.cluster);
                println!("rp_id: {}", stored.policy.rp_id);
                println!("version: {}", stored.set.version);
                for device in &stored.set.devices {
                    println!(
                        "{} owner={} suspended={} sign_count={}",
                        device.device_id,
                        device.owner_label,
                        device.suspended,
                        device.last_sign_count
                    );
                }
                Ok(())
            }
            DeviceCommand::Verify { file, cert } => {
                let stored = read_file(&file)?;
                let bytes =
                    fs::read(&cert).map_err(|err| format!("reading {}: {err}", cert.display()))?;
                let approval: qorynth_proto::approval::ApprovalCert = postcard::from_bytes(&bytes)
                    .map_err(|err| format!("decoding certificate: {err}"))?;
                let tier = approval.challenge.operation.tier();
                let mut registry = DeviceRegistry::from_parts(stored.policy, stored.set);
                let mut nonces = UsedNonces::default();
                let evaluation = registry.evaluate(&approval, tier, &mut nonces, now_secs()?)?;
                println!(
                    "quorum reached: {tier} with {} vote(s)",
                    evaluation.votes.len()
                );
                for vote in &evaluation.votes {
                    println!("  {vote}");
                }
                println!("note: one-shot check; nodes enforce replay protection durably");
                Ok(())
            }
        }
    }
}

fn mutate_suspension(path: &Path, device_id: &str, suspend: bool) -> Result<()> {
    let mut stored = read_file(path)?;
    let mut registry = DeviceRegistry::from_parts(stored.policy.clone(), stored.set.clone());
    let id: DeviceId = device_id
        .parse()
        .map_err(|err| format!("bad device ID: {err}"))?;
    let changed = if suspend {
        registry.suspend(&id)?
    } else {
        registry.unsuspend(&id)?
    };
    stored.set = registry.set().clone();
    write_file(path, &stored)?;
    if changed {
        println!("device set version: {}", stored.set.version);
    } else {
        println!(
            "no change (already {})",
            if suspend { "suspended" } else { "active" }
        );
    }
    Ok(())
}

fn now_secs() -> Result<u64> {
    use std::time::{SystemTime, UNIX_EPOCH};
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

fn parse_aaguid(hex: &str) -> Result<[u8; 16]> {
    if hex.len() != 32 {
        return Err(format!("AAGUID must be 32 lowercase hex digits: {hex}").into());
    }
    let mut bytes = [0; 16];
    for (slot, pair) in bytes.iter_mut().zip(hex.as_bytes().chunks(2)) {
        let pair = std::str::from_utf8(pair)?;
        *slot = u8::from_str_radix(pair, 16)?;
    }
    Ok(bytes)
}

fn parse_fixed_hex(hex: &str, what: &str, len: usize) -> Result<[u8; 32]> {
    if len != 32 {
        return Err("internal: only 32-byte hashes are supported".into());
    }
    let bytes = parse_hex_bytes(hex, what)?;
    if bytes.len() != 32 {
        return Err(format!("{what} must be 64 lowercase hex digits").into());
    }
    let mut fixed = [0; 32];
    fixed.copy_from_slice(&bytes);
    Ok(fixed)
}

fn parse_hex_bytes(hex: &str, what: &str) -> Result<Vec<u8>> {
    if !hex.len().is_multiple_of(2) || hex.is_empty() {
        return Err(format!("{what} must be non-empty lowercase hex").into());
    }
    hex.as_bytes()
        .chunks(2)
        .map(|pair| Ok(u8::from_str_radix(std::str::from_utf8(pair)?, 16)?))
        .collect()
}

fn read_file(path: &Path) -> Result<DeviceSetFile> {
    let bytes = fs::read(path).map_err(|err| format!("reading {}: {err}", path.display()))?;
    DeviceSetFile::decode(&bytes).map_err(|err| format!("decoding {}: {err}", err).into())
}

fn write_file(path: &Path, file: &DeviceSetFile) -> Result<()> {
    let bytes = file
        .encode()
        .map_err(|err| format!("encoding device set: {err}"))?;
    fs::write(path, bytes).map_err(|err| format!("writing {}: {err}", path.display()))?;
    Ok(())
}
