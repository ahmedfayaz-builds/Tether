use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use ssh_key::certificate::CertType;
use ssh_key::{Certificate, HashAlg, PublicKey as SshPublicKey};
use std::path::{Path, PathBuf};

type HmacSha1 = Hmac<Sha1>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownHostEntry {
    pub marker: Option<String>,
    pub hosts: String,
    pub key_type: String,
    pub key_blob: String,
    pub comment: String,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostKeyStatus {
    Match {
        key_type: String,
        comment: String,
    },
    Unknown,
    Mismatch {
        expected: Vec<String>,
        line: Option<usize>,
    },
    /// No key of the offered type is recorded, but keys of other types are. Accepting
    /// it silently would let an attacker who offers only an unpinned algorithm through.
    OtherKeyTypes {
        known: Vec<String>,
        line: Option<usize>,
    },
    /// The offered key is listed under `@revoked`.
    Revoked { line: usize },
}

#[derive(Debug, Clone)]
pub struct KnownHosts {
    pub path: PathBuf,
}

impl KnownHosts {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn default_path() -> PathBuf {
        if let Ok(p) = std::env::var("TETHER_KNOWN_HOSTS") {
            return PathBuf::from(p);
        }
        dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".ssh")
            .join("known_hosts")
    }

    pub fn host_field(host: &str, port: u16) -> String {
        // OpenSSH lowercases host names before matching and hashing.
        let lowered = host.trim().to_ascii_lowercase();
        let h = lowered.trim_start_matches('[').trim_end_matches(']');
        if port == 22 {
            h.to_string()
        } else {
            format!("[{h}]:{port}")
        }
    }

    pub fn parse(text: &str) -> Vec<KnownHostEntry> {
        let mut out = Vec::new();
        for (i, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut fields = line.split_whitespace();
            let first = match fields.next() {
                Some(f) => f,
                None => continue,
            };
            let (marker, hosts) = if first.starts_with('@') {
                (
                    Some(first.to_string()),
                    match fields.next() {
                        Some(h) => h,
                        None => continue,
                    },
                )
            } else {
                (None, first)
            };
            let key_type = match fields.next() {
                Some(k) => k.to_string(),
                None => continue,
            };
            let key_blob = match fields.next() {
                Some(k) => k.to_string(),
                None => continue,
            };
            let comment = fields.collect::<Vec<_>>().join(" ");
            out.push(KnownHostEntry {
                marker,
                hosts: hosts.to_string(),
                key_type,
                key_blob,
                comment,
                line: i + 1,
            });
        }
        out
    }

    pub fn read_entries(&self) -> Vec<KnownHostEntry> {
        std::fs::read_to_string(&self.path)
            .map(|t| Self::parse(&t))
            .unwrap_or_default()
    }

    fn host_matches_pattern(host: &str, pattern: &str) -> bool {
        let target = host.to_ascii_lowercase();
        let mut matched = false;
        for raw in pattern.split(',') {
            let p = raw.trim();
            if p.is_empty() {
                continue;
            }
            if let Some(neg) = p.strip_prefix('!') {
                if Self::glob_match(&target, &neg.to_ascii_lowercase()) {
                    return false;
                }
                continue;
            }
            if Self::glob_match(&target, &p.to_ascii_lowercase()) {
                matched = true;
            }
        }
        matched
    }

    fn glob_match(text: &str, pattern: &str) -> bool {
        let t: Vec<char> = text.chars().collect();
        let p: Vec<char> = pattern.chars().collect();
        let (mut ti, mut pi) = (0usize, 0usize);
        let (mut star, mut mark) = (None::<usize>, 0usize);
        while ti < t.len() {
            if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
                ti += 1;
                pi += 1;
            } else if pi < p.len() && p[pi] == '*' {
                star = Some(pi);
                pi += 1;
                mark = ti;
            } else if let Some(s) = star {
                pi = s + 1;
                mark += 1;
                ti = mark;
            } else {
                return false;
            }
        }
        while pi < p.len() && p[pi] == '*' {
            pi += 1;
        }
        pi == p.len()
    }

    fn entry_matches_host(entry: &KnownHostEntry, host_field: &str) -> bool {
        if let Some(rest) = entry.hosts.strip_prefix("|1|") {
            let mut parts = rest.split('|');
            let salt_b64 = match parts.next() {
                Some(s) => s,
                None => return false,
            };
            let hash_b64 = match parts.next() {
                Some(s) => s,
                None => return false,
            };
            let salt = match B64.decode(salt_b64.as_bytes()) {
                Ok(s) => s,
                Err(_) => return false,
            };
            let expected = match B64.decode(hash_b64.as_bytes()) {
                Ok(s) => s,
                Err(_) => return false,
            };
            let mut mac = <HmacSha1 as Mac>::new_from_slice(&salt).expect("HMAC accepts any key");
            mac.update(host_field.as_bytes());
            return mac.verify_slice(&expected).is_ok();
        }
        Self::host_matches_pattern(host_field, &entry.hosts)
    }

    pub fn check_text(
        text: &str,
        host_field: &str,
        key_type: &str,
        key_blob: &str,
    ) -> HostKeyStatus {
        let entries = Self::parse(text);
        for entry in &entries {
            if entry.marker.as_deref() == Some("@revoked")
                && entry.key_type == key_type
                && entry.key_blob == key_blob
                && Self::entry_matches_host(entry, host_field)
            {
                return HostKeyStatus::Revoked { line: entry.line };
            }
        }
        let mut expected = Vec::new();
        let mut expected_line = None;
        let mut other_types = Vec::new();
        let mut other_line = None;
        for entry in entries {
            if entry.marker.is_some() || !Self::entry_matches_host(&entry, host_field) {
                continue;
            }
            if entry.key_type != key_type {
                other_types.push(format!("{} {}", entry.key_type, entry.key_blob));
                other_line.get_or_insert(entry.line);
                continue;
            }
            if entry.key_blob == key_blob {
                return HostKeyStatus::Match {
                    key_type: entry.key_type,
                    comment: entry.comment,
                };
            }
            expected.push(format!("{} {}", entry.key_type, entry.key_blob));
            expected_line = Some(entry.line);
        }
        if expected.is_empty() && !other_types.is_empty() {
            HostKeyStatus::OtherKeyTypes {
                known: other_types,
                line: other_line,
            }
        } else if expected.is_empty() {
            HostKeyStatus::Unknown
        } else {
            HostKeyStatus::Mismatch {
                expected,
                line: expected_line,
            }
        }
    }

    pub fn check_certificate_text(
        text: &str,
        host_field: &str,
        principal: &str,
        cert_openssh: &str,
    ) -> HostKeyStatus {
        let Ok(cert) = Certificate::from_openssh(cert_openssh.trim()) else {
            return HostKeyStatus::Unknown;
        };
        let ca_entries: Vec<KnownHostEntry> = Self::parse(text)
            .into_iter()
            .filter(|entry| {
                entry.marker.as_deref() == Some("@cert-authority")
                    && Self::entry_matches_host(entry, host_field)
            })
            .collect();
        if ca_entries.is_empty() {
            return HostKeyStatus::Unknown;
        }
        let expected: Vec<String> = ca_entries
            .iter()
            .map(|entry| format!("{} {}", entry.key_type, entry.key_blob))
            .collect();
        let line = ca_entries.first().map(|entry| entry.line);
        let fingerprints: Vec<_> = ca_entries
            .iter()
            .filter_map(|entry| {
                SshPublicKey::from_openssh(&format!("{} {}", entry.key_type, entry.key_blob))
                    .ok()
                    .map(|key| key.fingerprint(HashAlg::Sha256))
            })
            .collect();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let validated = !fingerprints.is_empty()
            && cert.validate_at(now, fingerprints.iter()).is_ok()
            && cert.cert_type() == CertType::Host
            && cert.critical_options().is_empty();
        let principal_ok = if !validated {
            false
        } else {
            let principals = cert.valid_principals();
            principals.is_empty()
                || principals.iter().any(|pattern| {
                    Self::host_matches_pattern(principal, pattern)
                        || Self::host_matches_pattern(host_field, pattern)
                })
        };
        if validated && principal_ok {
            let key_type = cert_openssh
                .split_whitespace()
                .next()
                .unwrap_or("ssh-cert")
                .to_string();
            let comment = ca_entries
                .first()
                .map(|entry| {
                    if entry.comment.is_empty() {
                        "certificate signed by trusted CA".to_string()
                    } else {
                        format!("certificate signed by CA {}", entry.comment)
                    }
                })
                .unwrap_or_else(|| "certificate signed by trusted CA".to_string());
            HostKeyStatus::Match { key_type, comment }
        } else {
            HostKeyStatus::Mismatch { expected, line }
        }
    }

    pub fn check_certificate(&self, host: &str, port: u16, cert_openssh: &str) -> HostKeyStatus {
        let text = std::fs::read_to_string(&self.path).unwrap_or_default();
        let field = Self::host_field(host, port);
        Self::check_certificate_text(&text, &field, host, cert_openssh)
    }

    pub fn check(&self, host: &str, port: u16, key_type: &str, key_blob: &str) -> HostKeyStatus {
        let text = std::fs::read_to_string(&self.path).unwrap_or_default();
        let field = Self::host_field(host, port);
        Self::check_text(&text, &field, key_type, key_blob)
    }

    pub fn check_openssh_line(&self, host: &str, port: u16, openssh: &str) -> HostKeyStatus {
        let mut parts = openssh.split_whitespace();
        let key_type = parts.next().unwrap_or("");
        let key_blob = parts.next().unwrap_or("");
        self.check(host, port, key_type, key_blob)
    }

    pub fn append(
        &self,
        host_field: &str,
        key_type: &str,
        key_blob: &str,
        comment: &str,
    ) -> std::io::Result<()> {
        use std::io::Write;
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        writeln!(
            f,
            "{} {} {} {}",
            host_field,
            key_type,
            key_blob,
            comment.trim()
        )
    }

    pub fn trust_on_first_use(
        &self,
        host: &str,
        port: u16,
        key_type: &str,
        key_blob: &str,
        comment: &str,
    ) -> std::io::Result<HostKeyStatus> {
        let field = Self::host_field(host, port);
        let status = self.check(host, port, key_type, key_blob);
        if status == HostKeyStatus::Unknown {
            self.append(&field, key_type, key_blob, comment)?;
        }
        Ok(status)
    }
}

pub fn parse_openssh_key_line(openssh: &str) -> Option<(&str, &str)> {
    let mut it = openssh.split_whitespace();
    let ty = it.next()?;
    let blob = it.next()?;
    Some((ty, blob))
}

pub fn load_file(path: &Path) -> Vec<KnownHostEntry> {
    std::fs::read_to_string(path)
        .map(|t| KnownHosts::parse(&t))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    const BLOB: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

    #[test]
    fn plain_and_port_matching() {
        let text = format!("example.com ssh-ed25519 {BLOB} host-key\n");
        assert!(matches!(
            KnownHosts::check_text(&text, "example.com", "ssh-ed25519", BLOB),
            HostKeyStatus::Match { .. }
        ));
        assert_eq!(
            KnownHosts::check_text(&text, "[example.com]:2222", "ssh-ed25519", BLOB),
            HostKeyStatus::Unknown
        );
        assert!(matches!(
            KnownHosts::check_text(
                &format!("[example.com]:2222 ssh-ed25519 {BLOB}\n"),
                "[example.com]:2222",
                "ssh-ed25519",
                BLOB
            ),
            HostKeyStatus::Match { .. }
        ));
    }

    #[test]
    fn wildcard_negation_and_mismatch() {
        let text = format!("*.example.com,!bad.example.com ssh-ed25519 {BLOB}\n");
        assert!(matches!(
            KnownHosts::check_text(&text, "good.example.com", "ssh-ed25519", BLOB),
            HostKeyStatus::Match { .. }
        ));
        assert_eq!(
            KnownHosts::check_text(&text, "bad.example.com", "ssh-ed25519", BLOB),
            HostKeyStatus::Unknown
        );
        let other = format!("example.com ssh-ed25519 {BLOB}x\n");
        assert!(matches!(
            KnownHosts::check_text(&other, "example.com", "ssh-ed25519", BLOB),
            HostKeyStatus::Mismatch { .. }
        ));
    }

    #[test]
    fn hashed_host_matching() {
        let salt = b"0123456789abcdef";
        let host = "hashed.example";
        let mut mac = <HmacSha1 as Mac>::new_from_slice(salt).unwrap();
        mac.update(host.as_bytes());
        let digest = mac.finalize().into_bytes();
        let field = format!("|1|{}|{}", B64.encode(salt), B64.encode(digest));
        let text = format!("{field} ssh-ed25519 {BLOB}\n");
        assert!(matches!(
            KnownHosts::check_text(&text, host, "ssh-ed25519", BLOB),
            HostKeyStatus::Match { .. }
        ));
    }

    #[test]
    fn hashed_entries_match_mixed_case_host_names() {
        let salt = b"0123456789abcdef";
        let mut mac = <HmacSha1 as Mac>::new_from_slice(salt).unwrap();
        mac.update(b"hashed.example");
        let digest = mac.finalize().into_bytes();
        let text = format!(
            "|1|{}|{} ssh-ed25519 {BLOB}\n",
            B64.encode(salt),
            B64.encode(digest)
        );
        let field = KnownHosts::host_field("Hashed.EXAMPLE", 22);
        assert!(matches!(
            KnownHosts::check_text(&text, &field, "ssh-ed25519", BLOB),
            HostKeyStatus::Match { .. }
        ));
    }

    #[test]
    fn unpinned_key_type_is_not_trusted_when_other_types_are_known() {
        let text = format!("pinned.example ssh-ed25519 {BLOB}\n");
        let status =
            KnownHosts::check_text(&text, "pinned.example", "ecdsa-sha2-nistp256", "AAAAother");
        assert!(matches!(status, HostKeyStatus::OtherKeyTypes { ref known, .. } if known.len() == 1));
        // A host with nothing recorded is still simply unknown.
        assert!(matches!(
            KnownHosts::check_text(&text, "other.example", "ecdsa-sha2-nistp256", "AAAAother"),
            HostKeyStatus::Unknown
        ));
    }

    #[test]
    fn revoked_keys_are_refused() {
        let text = format!("@revoked * ssh-ed25519 {BLOB}\nrevoked.example ssh-ed25519 {BLOB}\n");
        assert!(matches!(
            KnownHosts::check_text(&text, "revoked.example", "ssh-ed25519", BLOB),
            HostKeyStatus::Revoked { line: 1 }
        ));
        // Revoked even when no plain line lists it, so trust-on-first-use cannot re-pin it.
        assert!(matches!(
            KnownHosts::check_text(&text, "new.example", "ssh-ed25519", BLOB),
            HostKeyStatus::Revoked { .. }
        ));
    }

    fn host_cert(
        subject: &ssh_key::PrivateKey,
        ca: &ssh_key::PrivateKey,
        principal: &str,
        valid_after: u64,
        valid_before: u64,
    ) -> Certificate {
        let mut builder = ssh_key::certificate::Builder::new_with_random_nonce(
            &mut rand::rngs::OsRng,
            subject.public_key().key_data().clone(),
            valid_after,
            valid_before,
        )
        .unwrap();
        builder.cert_type(CertType::Host).unwrap();
        builder.valid_principal(principal).unwrap();
        builder.comment("test host cert").unwrap();
        builder.sign(ca).unwrap()
    }

    fn generate_ed25519(comment: &str) -> ssh_key::PrivateKey {
        ssh_key::PrivateKey::random(&mut rand::rngs::OsRng, ssh_key::Algorithm::Ed25519)
            .map(|mut key| {
                key.set_comment(comment);
                key
            })
            .unwrap()
    }

    #[test]
    fn certificate_authority_trust_and_mismatch() {
        let ca = generate_ed25519("ca@example");
        let subject = generate_ed25519("host@example");
        let ca_openssh = ca.public_key().to_openssh().unwrap();
        let mut ca_parts = ca_openssh.split_whitespace();
        let ca_type = ca_parts.next().unwrap();
        let ca_blob = ca_parts.next().unwrap();
        let trusted = format!("@cert-authority host.example {ca_type} {ca_blob} corp-ca\n");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let cert = host_cert(&subject, &ca, "host.example", now - 60, now + 3600);
        let cert_text = cert.to_openssh().unwrap();
        assert!(matches!(
            KnownHosts::check_certificate_text(
                &trusted,
                "host.example",
                "host.example",
                &cert_text
            ),
            HostKeyStatus::Match { .. }
        ));
        // A plain trusted host entry must not accept a certificate.
        let plain = format!("host.example {ca_type} {ca_blob}\n");
        assert_eq!(
            KnownHosts::check_certificate_text(&plain, "host.example", "host.example", &cert_text),
            HostKeyStatus::Unknown
        );
        // Wrong CA is a mismatch.
        let other_ca = generate_ed25519("other@example");
        let other_openssh = other_ca.public_key().to_openssh().unwrap();
        let mut other_parts = other_openssh.split_whitespace();
        let wrong = format!(
            "@cert-authority host.example {} {} other-ca\n",
            other_parts.next().unwrap(),
            other_parts.next().unwrap()
        );
        assert!(matches!(
            KnownHosts::check_certificate_text(&wrong, "host.example", "host.example", &cert_text),
            HostKeyStatus::Mismatch { .. }
        ));
        // Wrong principal is a mismatch.
        let wrong_principal = host_cert(&subject, &ca, "other.example", now - 60, now + 3600)
            .to_openssh()
            .unwrap();
        assert!(matches!(
            KnownHosts::check_certificate_text(
                &trusted,
                "host.example",
                "host.example",
                &wrong_principal
            ),
            HostKeyStatus::Mismatch { .. }
        ));
        // Expired certificate is a mismatch.
        let expired = host_cert(&subject, &ca, "host.example", 1, 2)
            .to_openssh()
            .unwrap();
        assert!(matches!(
            KnownHosts::check_certificate_text(&trusted, "host.example", "host.example", &expired),
            HostKeyStatus::Mismatch { .. }
        ));
    }
}
