//! Cluster package and membership administration.

use std::{
    error::Error,
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use clap::{Args, Subcommand};
use qorynth_pki::{IntermediateCa, LeafProfile, LeafSubject, LeafValidity, inspect_certificate};
use qorynth_proto::{
    NodeId, RecordSigner, RingSigner,
    auth::{
        AuthorizationEntry, AuthorizationSnapshot, CertFingerprint, CertRole, ClusterId,
        ClusterPackage, IntermediateRef, JoinRequestBody, MemberStatus, SignedJoinRequest,
        parse_node_id, parse_san_uri, sign_join_request, verify_join_request,
    },
};
use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256};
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
    /// Create a package and register the founder in one step.
    Bootstrap {
        #[arg(long)]
        cluster: ClusterId,
        #[arg(long)]
        root_dir: PathBuf,
        /// Repeatable ROLE=DIR pairs, for example node=node-ca.
        #[arg(long = "intermediate", value_name = "ROLE=DIR", required = true)]
        intermediates: Vec<String>,
        /// DER or PEM SubjectPublicKeyInfo of the founder's key.
        #[arg(long)]
        spki: PathBuf,
        /// Where to write the issued founder leaf certificate (PEM).
        #[arg(long)]
        leaf_out: PathBuf,
        /// Overrides the role taken from the founder leaf's SAN.
        #[arg(long)]
        role: Option<CertRole>,
        /// Use the 365-day leaf profile.
        #[arg(long)]
        tpm: bool,
        #[arg(long)]
        out: PathBuf,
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
        /// Root CA directory holding the signing key. The mutated snapshot is re-signed.
        #[arg(long)]
        root_dir: PathBuf,
    },
    /// Create a signed join request with a new or existing key.
    Request {
        #[arg(long)]
        cluster: ClusterId,
        #[arg(long)]
        role: CertRole,
        /// Existing PKCS#8 private key (DER or PEM). A new key is generated if absent.
        #[arg(long)]
        key: Option<PathBuf>,
        /// Where to write the generated private key (PEM). Required when --key is absent.
        #[arg(long, required_unless_present = "key")]
        key_out: Option<PathBuf>,
        /// Where to write the signed request (PEM "JOIN REQUEST").
        #[arg(long)]
        out: PathBuf,
    },
    /// Verify a join request, issue its leaf, and authorize it in the package.
    Approve {
        #[arg(long)]
        package: PathBuf,
        #[arg(long)]
        request: PathBuf,
        #[arg(long)]
        intermediate_dir: PathBuf,
        /// Root CA directory holding the signing key. The mutated snapshot is re-signed.
        #[arg(long)]
        root_dir: PathBuf,
        /// Where to write the issued leaf certificate (PEM).
        #[arg(long)]
        out: PathBuf,
        /// Use the 365-day leaf profile.
        #[arg(long)]
        tpm: bool,
        /// Overrides the role taken from the request.
        #[arg(long)]
        role: Option<CertRole>,
    },
    /// Mark every entry for a node ID or certificate fingerprint as revoked.
    Revoke {
        #[arg(long)]
        package: PathBuf,
        /// Root CA directory holding the signing key. The mutated snapshot is re-signed.
        #[arg(long)]
        root_dir: PathBuf,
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
                let signer = load_root_signer(&root_dir)?;
                package.sign_genesis(&signer)?;
                package.sign_snapshot(&signer)?;
                write_package(&out, &package)?;
                println!("{}", out.display());
                Ok(())
            }
            ClusterCommand::Bootstrap {
                cluster,
                root_dir,
                intermediates,
                spki,
                leaf_out,
                role,
                tpm,
                out,
            } => {
                let root_der = read_ca_dir(&root_dir, "cert", "CERTIFICATE")?;
                let mut refs = Vec::new();
                let mut node_ca: Option<PathBuf> = None;
                for spec in intermediates {
                    let (role_name, dir) = spec
                        .split_once('=')
                        .ok_or_else(|| format!("expected ROLE=DIR, got {spec}"))?;
                    let parsed: CertRole = role_name.parse()?;
                    if parsed == CertRole::Node {
                        node_ca = Some(PathBuf::from(dir));
                    }
                    let der = read_ca_dir(Path::new(dir), "cert", "CERTIFICATE")?;
                    refs.push(IntermediateRef { role: parsed, der });
                }
                let intermediate_dir = node_ca.ok_or("bootstrap needs a node intermediate")?;
                let snapshot = AuthorizationSnapshot {
                    cluster: cluster.clone(),
                    log_id: 0,
                    entries: Vec::new(),
                    issued_at_epoch_secs: now()?,
                };
                let mut package = ClusterPackage::new(cluster.clone(), root_der, refs, snapshot)?;
                let signer = load_root_signer(&root_dir)?;
                package.sign_genesis(&signer)?;
                let spki_der = read_one(&spki, "PUBLIC KEY")?;
                let leaf = issue_leaf(
                    &intermediate_dir,
                    role.unwrap_or(CertRole::Node),
                    &cluster,
                    &spki_der,
                    tpm,
                )?;
                let pem = pem::encode(&pem::Pem::new("CERTIFICATE", leaf.as_ref()));
                write_new_file(&leaf_out, pem.as_bytes(), 0o644)?;
                let leaf_der: CertificateDer<'static> = leaf;
                let node_id = register_leaf(&mut package, &leaf_der, role)?;
                package.sign_snapshot(&signer)?;
                write_package(&out, &package)?;
                println!("{node_id} active log_id={}", package.snapshot.log_id);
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
                root_dir,
            } => {
                let mut document = read_package_verified(&package)?;
                let leaf_der: CertificateDer<'static> = read_one(&leaf, "CERTIFICATE")?.into();
                let node_id = register_leaf(&mut document, &leaf_der, role)?;
                let signer = load_root_signer(&root_dir)?;
                document.sign_snapshot(&signer)?;
                write_package(&package, &document)?;
                println!("{node_id} active log_id={}", document.snapshot.log_id);
                Ok(())
            }
            MemberCommand::Request {
                cluster,
                role,
                key,
                key_out,
                out,
            } => {
                let key_pair = match (key, key_out) {
                    (Some(path), _) => {
                        let der = read_one(&path, "PRIVATE KEY")?;
                        let key_der = rustls_pki_types::PrivatePkcs8KeyDer::from(der);
                        KeyPair::from_der_and_sign_algo(&key_der.into(), &PKCS_ECDSA_P256_SHA256)
                            .map_err(|_| "invalid P-256 private key")?
                    }
                    (None, Some(path)) => {
                        let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
                        let pem =
                            pem::encode(&pem::Pem::new("PRIVATE KEY", key_pair.serialize_der()));
                        write_new_file(&path, pem.as_bytes(), 0o600)?;
                        key_pair
                    }
                    (None, None) => return Err("specify --key or --key-out".into()),
                };
                let signer = RingSigner::from_pkcs8(&key_pair.serialize_der())
                    .map_err(|error| format!("invalid P-256 private key: {error}"))?;
                let body = JoinRequestBody {
                    cluster: cluster.clone(),
                    role,
                    spki: key_pair.public_key_der(),
                    nonce: rand::random(),
                    requested_at_epoch_secs: now()?,
                };
                let request = sign_join_request(&body, &signer)
                    .map_err(|error| format!("cannot sign join request: {error}"))?;
                let bytes = request
                    .encode()
                    .map_err(|error| format!("cannot encode join request: {error}"))?;
                let pem = pem::encode(&pem::Pem::new("JOIN REQUEST", bytes));
                write_new_file(&out, pem.as_bytes(), 0o644)?;
                println!("{} {}", NodeId::from_spki(signer.spki_der()), out.display());
                Ok(())
            }
            MemberCommand::Approve {
                package,
                request,
                intermediate_dir,
                root_dir,
                out,
                tpm,
                role,
            } => {
                let mut document = read_package_verified(&package)?;
                let bytes = read_one(&request, "JOIN REQUEST")?;
                let signed = SignedJoinRequest::decode(&bytes)
                    .map_err(|error| format!("invalid join request: {error}"))?;
                let body = verify_join_request(&signed)
                    .map_err(|error| format!("join request signature is invalid: {error}"))?;
                if body.cluster != document.cluster {
                    return Err(format!(
                        "request targets cluster {} but the package is {}",
                        body.cluster, document.cluster
                    )
                    .into());
                }
                let leaf = issue_leaf(
                    &intermediate_dir,
                    role.unwrap_or(body.role),
                    &body.cluster,
                    &body.spki,
                    tpm,
                )?;
                let role = role.unwrap_or(body.role);
                let pem = pem::encode(&pem::Pem::new("CERTIFICATE", leaf.as_ref()));
                write_new_file(&out, pem.as_bytes(), 0o644)?;
                let leaf_der: CertificateDer<'static> = leaf;
                let node_id = register_leaf(&mut document, &leaf_der, Some(role))?;
                let signer = load_root_signer(&root_dir)?;
                document.sign_snapshot(&signer)?;
                write_package(&package, &document)?;
                println!("{node_id} active log_id={}", document.snapshot.log_id);
                Ok(())
            }
            MemberCommand::Revoke {
                package,
                root_dir,
                node_id,
                fingerprint,
            } => {
                let mut document = read_package_verified(&package)?;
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
                let signer = load_root_signer(&root_dir)?;
                document.sign_snapshot(&signer)?;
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

/// Record a leaf certificate in the package snapshot, replacing any entry for the same
/// fingerprint. Returns the admitted node ID.
fn register_leaf(
    document: &mut ClusterPackage,
    leaf_der: &CertificateDer<'static>,
    role: Option<CertRole>,
) -> Result<NodeId> {
    let info = inspect_certificate(leaf_der)?;
    let san = info
        .san_uris
        .first()
        .ok_or("certificate has no Qorynth SAN URI")?;
    let (node_id, san_role, cluster) = parse_san_uri(san)?;
    if cluster != document.cluster {
        return Err(format!(
            "leaf targets cluster {cluster} but the package is {}",
            document.cluster
        )
        .into());
    }
    let log_id = document.snapshot.log_id + 1;
    let entry = AuthorizationEntry {
        node_id,
        role: role.unwrap_or(san_role),
        status: MemberStatus::Active,
        fingerprint: CertFingerprint::from_der(leaf_der),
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
    Ok(node_id)
}

fn load_root_signer(dir: &Path) -> Result<RingSigner> {
    let key = read_ca_dir(dir, "key", "PRIVATE KEY")?;
    RingSigner::from_pkcs8(&key).map_err(|error| format!("invalid P-256 root key: {error}").into())
}

/// Issue a leaf certificate for a raw SPKI with the role CA in `dir`.
fn issue_leaf(
    intermediate_dir: &Path,
    role: CertRole,
    cluster: &ClusterId,
    spki_der: &[u8],
    tpm: bool,
) -> Result<CertificateDer<'static>> {
    let (cert, key) = load_intermediate(intermediate_dir)?;
    let ca = IntermediateCa::from_certificate(cert, key)?;
    let validity = if tpm {
        LeafValidity::Tpm
    } else {
        LeafValidity::Software
    };
    let profile = LeafProfile::new(role, cluster.clone(), validity);
    ca.issue_leaf(
        LeafSubject::Spki(spki_der),
        &profile,
        rustls_pki_types::UnixTime::now(),
    )
    .map_err(|error| format!("cannot issue leaf: {error}").into())
}

fn load_intermediate(dir: &Path) -> Result<(CertificateDer<'static>, KeyPair)> {
    let cert = read_ca_dir(dir, "cert", "CERTIFICATE")?.into();
    let der = rustls_pki_types::PrivatePkcs8KeyDer::from(read_ca_dir(dir, "key", "PRIVATE KEY")?);
    let key = KeyPair::from_der_and_sign_algo(&der.into(), &PKCS_ECDSA_P256_SHA256)
        .map_err(|_| "invalid P-256 intermediate private key")?;
    Ok((cert, key))
}

fn write_new_file(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .map_err(|err| format!("writing {}: {err}", path.display()))?;
    use std::io::Write;
    file.write_all(data)
        .map_err(|err| format!("writing {}: {err}", path.display()))?;
    Ok(())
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

/// Read a package and require a valid root signature over its genesis.
///
/// Mutations (add/approve/revoke) must operate on a package the cluster root signed, so a
/// stripped or tampered genesis is rejected here instead of being distributed further.
fn read_package_verified(path: &Path) -> Result<ClusterPackage> {
    let package = read_package(path)?;
    package
        .verify_genesis()
        .map_err(|error| format!("package genesis is not signed by the root: {error}"))?;
    package
        .verify_snapshot_signature()
        .map_err(|error| format!("package snapshot is not signed by the root: {error}"))?;
    Ok(package)
}

fn write_package(path: &Path, package: &ClusterPackage) -> Result<()> {
    let bytes = package.encode()?;
    fs::write(path, bytes).map_err(|err| format!("writing {}: {err}", path.display()))?;
    Ok(())
}
