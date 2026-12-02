use std::{
    error::Error,
    fs::{self, DirBuilder, OpenOptions, Permissions},
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

use clap::{Args, Subcommand, ValueEnum};
use qorynth_pki::{
    CaProfile, IntermediateCa, LeafProfile, LeafSubject, LeafValidity, RootCa, inspect_certificate,
    verify_leaf_chain,
};
use qorynth_proto::{
    NodeId,
    auth::{CertRole, ClusterId, parse_node_id},
};
use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256};
use rustls_pki_types::{CertificateDer, PrivatePkcs8KeyDer, UnixTime};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

#[derive(Args)]
pub struct CaArgs {
    #[command(subcommand)]
    command: CaCommand,
}

#[derive(Subcommand)]
enum CaCommand {
    /// Create a self-signed cluster root and a local private key.
    Init {
        #[arg(long, default_value = "Qorynth Root CA")]
        common_name: String,
        #[command(flatten)]
        output: Output,
    },
    /// Manage the role-specific intermediate CAs.
    Intermediate {
        #[command(subcommand)]
        command: IntermediateCommand,
    },
    /// Issue a leaf certificate for a public key or a signed request.
    Issue {
        #[arg(long)]
        intermediate_dir: PathBuf,
        #[arg(long)]
        role: CertRole,
        #[arg(long)]
        cluster: ClusterId,
        /// DER or PEM SubjectPublicKeyInfo.
        #[arg(long, required_unless_present = "csr", conflicts_with = "csr")]
        spki: Option<PathBuf>,
        /// DER or PEM PKCS#10 certificate signing request.
        #[arg(long)]
        csr: Option<PathBuf>,
        /// Use the 365-day leaf profile.
        #[arg(long)]
        tpm: bool,
        /// Select the seal server profile and add this DNS SAN.
        #[arg(long)]
        seal_server_dns: Option<String>,
        #[command(flatten)]
        output: Output,
    },
    /// Display public certificate metadata (PEM or DER).
    Inspect { cert: PathBuf },
    /// Verify a leaf and the pinned intermediate against a trusted root.
    Verify {
        /// Leaf-first chain as a PEM bundle or as individual PEM or DER files.
        #[arg(long, required = true, num_args = 1..)]
        chain: Vec<PathBuf>,
        #[arg(long)]
        root: PathBuf,
        /// Trusted copy of the required intermediate certificate.
        #[arg(long)]
        pinned_intermediate: PathBuf,
        #[arg(long, value_parser = parse_node_id, requires_all = ["role", "cluster"])]
        node_id: Option<NodeId>,
        #[arg(long, requires = "node_id")]
        role: Option<CertRole>,
        #[arg(long, requires = "node_id")]
        cluster: Option<ClusterId>,
    },
}

#[derive(Subcommand)]
enum IntermediateCommand {
    /// Generate an intermediate key and have the root sign its certificate.
    Create {
        #[arg(long)]
        root_dir: PathBuf,
        #[arg(long)]
        role: CertRole,
        #[arg(long)]
        common_name: Option<String>,
        #[command(flatten)]
        output: Output,
    },
}

#[derive(Args)]
struct Output {
    /// A new output directory. Its parent must already exist.
    #[arg(long)]
    out_dir: PathBuf,
    #[arg(long, value_enum, default_value = "both")]
    format: Format,
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Pem,
    Der,
    Both,
}

impl CaArgs {
    pub fn run(self) -> Result<()> {
        let now = UnixTime::now();
        match self.command {
            CaCommand::Init {
                common_name,
                output,
            } => {
                let (key, private) = new_key()?;
                let root = RootCa::new_self_signed(CaProfile::root(common_name), key, now)?;
                output.write(root.certificate_der(), Some(private.secret_pkcs8_der()))
            }
            CaCommand::Intermediate {
                command:
                    IntermediateCommand::Create {
                        root_dir,
                        role,
                        common_name,
                        output,
                    },
            } => {
                let (cert, key) = load_ca(&root_dir)?;
                let root = RootCa::from_certificate(cert, key)?;
                let (key, private) = new_key()?;
                let common_name = common_name.unwrap_or_else(|| format!("Qorynth {role} CA"));
                let ca =
                    root.issue_intermediate(CaProfile::intermediate(common_name, role), key, now)?;
                output.write(ca.certificate_der(), Some(private.secret_pkcs8_der()))
            }
            CaCommand::Issue {
                intermediate_dir,
                role,
                cluster,
                spki,
                csr,
                tpm,
                seal_server_dns,
                output,
            } => {
                let (cert, key) = load_ca(&intermediate_dir)?;
                let ca = IntermediateCa::from_certificate(cert, key)?;
                let validity = if tpm {
                    LeafValidity::Tpm
                } else {
                    LeafValidity::Software
                };
                let mut profile = LeafProfile::new(role, cluster, validity);
                profile.seal_server_dns = seal_server_dns;
                let leaf = match (spki, csr) {
                    (Some(path), None) => {
                        let der = read_one(&path, "PUBLIC KEY")?;
                        ca.issue_leaf(LeafSubject::Spki(&der), &profile, now)?
                    }
                    (None, Some(path)) => {
                        let der = read_one(&path, "CERTIFICATE REQUEST")?;
                        ca.issue_leaf(LeafSubject::Csr(&der), &profile, now)?
                    }
                    _ => return Err("specify exactly one of --spki and --csr".into()),
                };
                output.write(&leaf, None)
            }
            CaCommand::Inspect { cert } => {
                let info = inspect_certificate(&read_one(&cert, "CERTIFICATE")?)?;
                println!("Subject: {}", info.subject);
                println!("Issuer: {}", info.issuer);
                println!("SHA-256: {}", info.fingerprint);
                println!("CA: {}", info.is_ca);
                println!("Not before (Unix): {}", info.not_before_epoch_secs);
                println!("Not after (Unix): {}", info.not_after_epoch_secs);
                for uri in info.san_uris {
                    println!("URI: {uri}");
                }
                for dns in info.dns_names {
                    println!("DNS: {dns}");
                }
                Ok(())
            }
            CaCommand::Verify {
                chain,
                root,
                pinned_intermediate,
                node_id,
                role,
                cluster,
            } => {
                let mut certs = Vec::new();
                for path in chain {
                    certs.extend(
                        read_objects(&path, "CERTIFICATE")?
                            .into_iter()
                            .map(CertificateDer::from),
                    );
                }
                let (leaf, intermediates) = certs.split_first().ok_or("empty chain")?;
                let root = read_one(&root, "CERTIFICATE")?.into();
                let pin = read_one(&pinned_intermediate, "CERTIFICATE")?.into();
                let expected = node_id
                    .zip(role)
                    .zip(cluster)
                    .map(|((id, role), cluster)| (id, role, cluster));
                let verified = verify_leaf_chain(leaf, intermediates, &root, &pin, expected, now)?;
                println!(
                    "Verified {} {} {} {}",
                    verified.cluster, verified.role, verified.node_id, verified.fingerprint
                );
                Ok(())
            }
        }
    }
}

fn new_key() -> Result<(KeyPair, PrivatePkcs8KeyDer<'static>)> {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let private = key.serialize_der().into();
    Ok((key, private))
}

fn load_ca(dir: &Path) -> Result<(CertificateDer<'static>, KeyPair)> {
    let cert = read_ca_dir(dir, "cert", "CERTIFICATE")?.into();
    let der = PrivatePkcs8KeyDer::from(read_ca_dir(dir, "key", "PRIVATE KEY")?);
    let key = KeyPair::from_der_and_sign_algo(&der.into(), &PKCS_ECDSA_P256_SHA256)
        .map_err(|_| "invalid P-256 CA private key")?;
    Ok((cert, key))
}

pub(crate) fn read_ca_dir(dir: &Path, name: &str, tag: &str) -> Result<Vec<u8>> {
    match fs::read(dir.join(format!("{name}.der"))) {
        Ok(bytes) => Ok(bytes),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            read_one(&dir.join(format!("{name}.pem")), tag)
        }
        Err(err) => Err(err.into()),
    }
}

pub(crate) fn read_one(path: &Path, tag: &str) -> Result<Vec<u8>> {
    let mut objects = read_objects(path, tag)?;
    if objects.len() == 1 {
        Ok(objects.remove(0))
    } else {
        Err(format!("expected one {tag} in {}", path.display()).into())
    }
}

fn read_objects(path: &Path, tag: &str) -> Result<Vec<Vec<u8>>> {
    let bytes = fs::read(path).map_err(|err| format!("reading {}: {err}", path.display()))?;
    if bytes.first() == Some(&0x30) {
        return Ok(vec![bytes]);
    }
    let pem_text = std::str::from_utf8(&bytes)
        .map_err(|_| format!("invalid {tag} encoding in {}", path.display()))?;
    let begin = format!("-----BEGIN {tag}-----");
    let end = format!("-----END {tag}-----");
    let mut remaining = pem_text.trim();
    let mut objects = Vec::new();
    while !remaining.is_empty() {
        if !remaining.starts_with(&begin) {
            return Err(format!("expected {tag} in {}", path.display()).into());
        }
        let (block, tail) = remaining
            .split_once(&end)
            .ok_or_else(|| format!("unterminated {tag} in {}", path.display()))?;
        let block = &remaining[..block.len() + end.len()];
        let object =
            pem::parse(block).map_err(|_| format!("invalid {tag} in {}", path.display()))?;
        objects.push(object.into_contents());
        remaining = tail.trim_start();
    }
    Ok(objects)
}

impl Output {
    fn write(&self, cert: &[u8], key: Option<&[u8]>) -> Result<()> {
        DirBuilder::new().mode(0o700).create(&self.out_dir)?;
        let mut written = Vec::new();
        let result = (|| {
            fs::set_permissions(&self.out_dir, Permissions::from_mode(0o700))?;
            if matches!(self.format, Format::Der | Format::Both) {
                self.write_file("cert.der", cert, 0o644, &mut written)?;
                if let Some(key) = key {
                    self.write_file("key.der", key, 0o600, &mut written)?;
                }
            }
            if matches!(self.format, Format::Pem | Format::Both) {
                let cert = pem::encode(&pem::Pem::new("CERTIFICATE", cert));
                self.write_file("cert.pem", cert.as_bytes(), 0o644, &mut written)?;
                if let Some(key) = key {
                    let key = pem::encode(&pem::Pem::new("PRIVATE KEY", key));
                    self.write_file("key.pem", key.as_bytes(), 0o600, &mut written)?;
                }
            }
            Ok(())
        })();
        if result.is_err() {
            for path in written {
                let _ = fs::remove_file(path);
            }
            let _ = fs::remove_dir(&self.out_dir);
        }
        result
    }

    fn write_file(
        &self,
        name: &str,
        data: &[u8],
        mode: u32,
        written: &mut Vec<PathBuf>,
    ) -> io::Result<()> {
        let path = self.out_dir.join(name);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&path)?;
        written.push(path);
        file.set_permissions(Permissions::from_mode(mode))?;
        file.write_all(data)?;
        file.sync_all()
    }
}
