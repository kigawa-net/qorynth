//! Cluster package and membership administration.

use std::{
    error::Error,
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use clap::{Args, Subcommand};
use qorynth_pki::inspect_certificate;
use qorynth_proto::{
    RingSigner,
    auth::{
        AuthorizationEntry, AuthorizationSnapshot, CertFingerprint, CertRole, ClusterId,
        ClusterPackage, IntermediateRef, MemberStatus, parse_node_id, parse_san_uri,
    },
};
use rustls_pki_types::CertificateDer;

use crate::ca::{read_ca_dir, read_one};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

#[derive(Args)]
pub struct ClusterArgs {
    #[command(subcommand)]
    command: ClusterCommand,
}

#[derive(Subcommand)]
enum ClusterCommand {
    /// Assemble a public cluster package from the root and role-specific intermediates.
    Init {
        #[arg(long)]
        cluster: ClusterId,
        #[arg(long)]
        root_dir: PathBuf,
        /// Repeatable ROLE=DIR pairs, for example node=node-ca.
        #[arg(long = "intermediate", value_name = "ROLE=DIR", required = true)]
        intermediates: Vec<String>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Summarize a cluster package.
    Inspect {
        #[arg(long)]
        package: PathBuf,
    },
}

#[derive(Args)]
pub struct MemberArgs {
    #[command(subcommand)]
    command: MemberCommand,
}

#[derive(Subcommand)]
enum MemberCommand {
    /// Authorize a leaf certificate in the cluster package.
    Add {
        #[arg(long)]
        package: PathBuf,
        #[arg(long)]
        leaf: PathBuf,
        /// Overrides the role taken from the certificate SAN.
        #[arg(long)]
        role: Option<CertRole>,
    },
    /// Mark every entry for a node ID or certificate fingerprint as revoked.
    Revoke {
        #[arg(long)]
        package: PathBuf,
        #[arg(long, conflicts_with = "fingerprint")]
        node_id: Option<String>,
        #[arg(long)]
        fingerprint: Option<String>,
    },
    /// List the authorization entries.
    List {
        #[arg(long)]
        package: PathBuf,
    },
}

impl ClusterArgs {
    pub fn run(self) -> Result<()> {
        match self.command {
            ClusterCommand::Init {
                cluster,
                root_dir,
                intermediates,
                out,
            } => {
                let root_der = read_ca_dir(&root_dir, "cert", "CERTIFICATE")?;
                let mut refs = Vec::new();
                for spec in intermediates {
                    let (role, dir) = spec
                        .split_once('=')
                        .ok_or_else(|| format!("expected ROLE=DIR, got {spec}"))?;
                    let role: CertRole = role.parse()?;
                    let der = read_ca_dir(Path::new(dir), "cert", "CERTIFICATE")?;
                    refs.push(IntermediateRef { role, der });
                }
                let snapshot = AuthorizationSnapshot {
                    cluster: cluster.clone(),
                    log_id: 0,
                    entries: Vec::new(),
                    issued_at_epoch_secs: now()?,
                };
                let mut package = ClusterPackage::new(cluster, root_der, refs, snapshot)?;
                let key = read_ca_dir(&root_dir, "key", "PRIVATE KEY")?;
                let signer = RingSigner::from_pkcs8(&key)?;
                package.sign_genesis(&signer)?;
                write_package(&out, &package)?;
                println!("{}", out.display());
                Ok(())
            }
            ClusterCommand::Inspect { package } => {
                let package = read_package(&package)?;
                println!("cluster: {}", package.cluster);
                println!("version: {}", package.version);
                match package.verify_genesis() {
                    Ok(genesis) => println!("genesis: valid (root {})", genesis.root),
                    Err(qorynth_proto::auth::AuthError::MissingGenesis) => {
                        println!("genesis: unsigned")
                    }
                    Err(error) => return Err(format!("invalid genesis: {error}").into()),
                }
                println!("log_id: {}", package.snapshot.log_id);
                println!("root bytes: {}", package.root_der.len());
                for intermediate in &package.intermediates {
                    println!(
                        "intermediate {}: {} bytes",
                        intermediate.role,
                        intermediate.der.len()
                    );
                }
                println!("members: {}", package.snapshot.entries.len());
                Ok(())
            }
        }
    }
}

impl MemberArgs {
    pub fn run(self) -> Result<()> {
        match self.command {
            MemberCommand::Add {
                package,
                leaf,
                role,
            } => {
                let mut document = read_package(&package)?;
                let leaf_der: CertificateDer<'static> = read_one(&leaf, "CERTIFICATE")?.into();
                let info = inspect_certificate(&leaf_der)?;
                let san = info
                    .san_uris
                    .first()
                    .ok_or("certificate has no Qorynth SAN URI")?;
                let (node_id, san_role, _) = parse_san_uri(san)?;
                let log_id = document.snapshot.log_id + 1;
                let entry = AuthorizationEntry {
                    node_id,
                    role: role.unwrap_or(san_role),
                    status: MemberStatus::Active,
                    fingerprint: CertFingerprint::from_der(&leaf_der),
                    not_after_epoch_secs: info.not_after_epoch_secs,
                    added_at: now()?,
                    log_id,
                };
                let fingerprint = entry.fingerprint;
                document
                    .snapshot
                    .entries
                    .retain(|existing| existing.fingerprint != fingerprint);
                document.snapshot.entries.push(entry);
                document.snapshot.log_id = log_id;
                document.snapshot.issued_at_epoch_secs = now()?;
                write_package(&package, &document)?;
                println!("{node_id} active log_id={log_id}");
                Ok(())
            }
            MemberCommand::Revoke {
                package,
                node_id,
                fingerprint,
            } => {
                let mut document = read_package(&package)?;
                let node_id = node_id.map(|id| parse_node_id(&id)).transpose()?;
                let fingerprint = fingerprint
                    .map(|text| parse_fingerprint(&text))
                    .transpose()?;
                if node_id.is_none() && fingerprint.is_none() {
                    return Err("specify --node-id or --fingerprint".into());
                }
                let log_id = document.snapshot.log_id + 1;
                let mut updated = 0usize;
                for entry in &mut document.snapshot.entries {
                    let matches = match (&node_id, &fingerprint) {
                        (Some(id), _) => entry.node_id == *id,
                        (_, Some(fingerprint)) => entry.fingerprint == *fingerprint,
                        _ => false,
                    };
                    if matches {
                        entry.status = MemberStatus::Revoked;
                        entry.log_id = log_id;
                        updated += 1;
                    }
                }
                if updated == 0 {
                    return Err("no matching member entry".into());
                }
                document.snapshot.log_id = log_id;
                document.snapshot.issued_at_epoch_secs = now()?;
                write_package(&package, &document)?;
                println!("revoked {updated} entries at log_id={log_id}");
                Ok(())
            }
            MemberCommand::List { package } => {
                let document = read_package(&package)?;
                for entry in &document.snapshot.entries {
                    println!(
                        "{} {} {} {} expires={} log_id={}",
                        entry.node_id,
                        entry.role,
                        match entry.status {
                            MemberStatus::Active => "active",
                            MemberStatus::Revoked => "revoked",
                        },
                        entry.fingerprint,
                        entry.not_after_epoch_secs,
                        entry.log_id
                    );
                }
                Ok(())
            }
        }
    }
}

fn now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "system clock is before the Unix epoch")?
        .as_secs())
}

fn parse_fingerprint(text: &str) -> Result<CertFingerprint> {
    if text.len() != 64 {
        return Err("fingerprint must be 64 hexadecimal digits".into());
    }
    let mut bytes = [0u8; 32];
    for (index, pair) in text.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let pair = std::str::from_utf8(pair)?;
        bytes[index] = u8::from_str_radix(pair, 16)?;
    }
    Ok(CertFingerprint(bytes))
}

fn read_package(path: &Path) -> Result<ClusterPackage> {
    let bytes = fs::read(path).map_err(|err| format!("reading {}: {err}", path.display()))?;
    Ok(ClusterPackage::decode(&bytes)?)
}

fn write_package(path: &Path, package: &ClusterPackage) -> Result<()> {
    let bytes = package.encode()?;
    fs::write(path, bytes).map_err(|err| format!("writing {}: {err}", path.display()))?;
    Ok(())
}
