use qorynth_proto::auth::{CertRole, ClusterId};

#[derive(Clone, Debug)]
pub struct CaProfile {
    pub common_name: String,
    pub validity_days: u32,
    pub is_ca: bool,
    pub path_len: u8,
    pub permitted_roles: Vec<CertRole>,
}

impl CaProfile {
    pub fn root(common_name: impl Into<String>) -> Self {
        Self {
            common_name: common_name.into(),
            validity_days: 3650,
            is_ca: true,
            path_len: 1,
            permitted_roles: CertRole::ALL.to_vec(),
        }
    }

    pub fn intermediate(common_name: impl Into<String>, role: CertRole) -> Self {
        Self {
            common_name: common_name.into(),
            validity_days: 1095,
            is_ca: true,
            path_len: 0,
            permitted_roles: vec![role],
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum LeafValidity {
    #[default]
    Software,
    Tpm,
}

impl LeafValidity {
    pub const fn days(self) -> u32 {
        match self {
            Self::Software => 90,
            Self::Tpm => 365,
        }
    }
}

#[derive(Clone, Debug)]
pub struct LeafProfile {
    pub role: CertRole,
    pub cluster: ClusterId,
    pub validity: LeafValidity,
    /// Selects the seal server profile when set, with this single DNS SAN.
    pub seal_server_dns: Option<String>,
}

impl LeafProfile {
    pub fn new(role: CertRole, cluster: ClusterId, validity: LeafValidity) -> Self {
        Self {
            role,
            cluster,
            validity,
            seal_server_dns: None,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum LeafSubject<'a> {
    /// DER SubjectPublicKeyInfo supplied through a trusted provisioning path.
    Spki(&'a [u8]),
    /// DER PKCS#10 with proof of possession. Identity and extensions come from the profile.
    Csr(&'a [u8]),
}

pub(crate) const CA_ROLE_URI_PREFIX: &str = "urn:qorynth:ca-role:";

pub(crate) fn leaf_usages(role: CertRole, seal_server: bool) -> (bool, bool) {
    match role {
        CertRole::Node | CertRole::Signal => (true, true),
        CertRole::Seal if seal_server => (false, true),
        CertRole::Seal | CertRole::Bao | CertRole::Admin => (true, false),
    }
}
