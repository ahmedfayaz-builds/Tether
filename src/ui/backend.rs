#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyAlgorithm {
    Ed25519,
    Ecdsa,
    Dsa,
    Rsa,
}

impl KeyAlgorithm {
    pub const ALL: [KeyAlgorithm; 4] = [
        KeyAlgorithm::Ed25519,
        KeyAlgorithm::Ecdsa,
        KeyAlgorithm::Dsa,
        KeyAlgorithm::Rsa,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Ed25519 => "Ed25519",
            Self::Ecdsa => "ECDSA P-256",
            Self::Dsa => "DSA",
            Self::Rsa => "RSA",
        }
    }

    pub fn ssh_name(self) -> &'static str {
        match self {
            Self::Ed25519 => "ssh-ed25519",
            Self::Ecdsa => "ecdsa-sha2-nistp256",
            Self::Dsa => "ssh-dss",
            Self::Rsa => "ssh-rsa",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyFormat {
    PpkV3,
    PpkV2,
    OpenSsh,
}

impl KeyFormat {
    pub const ALL: [KeyFormat; 3] = [KeyFormat::PpkV3, KeyFormat::PpkV2, KeyFormat::OpenSsh];

    pub fn label(self) -> &'static str {
        match self {
            Self::PpkV3 => "PPK v3",
            Self::PpkV2 => "PPK v2",
            Self::OpenSsh => "OpenSSH",
        }
    }

    pub fn extension(self) -> &'static str {
        match self {
            Self::PpkV3 | Self::PpkV2 => "ppk",
            Self::OpenSsh => "pem",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyPreview {
    pub algorithm: String,
    pub format: String,
    pub bits: u16,
    pub comment: String,
    pub fingerprint: String,
    pub public_key: String,
    pub path: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentKeyRecord {
    pub id: String,
    pub key_type: String,
    pub comment: String,
    pub fingerprint: String,
    pub loaded: bool,
    pub last_used: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeState {
    Healthy,
    Slow,
    Down,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiagSample {
    pub target: String,
    pub detail: String,
    pub latency_ms: u32,
    pub state: ProbeState,
}
