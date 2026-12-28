use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{anyhow, bail, Context, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

const KDF_MEMORY_KIB: u32 = 19_456;
const KDF_PASSES: u32 = 2;
const KDF_PARALLELISM: u32 = 1;

#[derive(Clone, Debug, Serialize, Deserialize)]
struct VaultEnvelope {
    version: u32,
    kdf: String,
    memory_kib: u32,
    passes: u32,
    parallelism: u32,
    salt: String,
    nonce: String,
    ciphertext: String,
}

#[derive(Clone, Debug, Default)]
pub struct Vault {
    entries: BTreeMap<String, String>,
}

impl Drop for Vault {
    fn drop(&mut self) {
        for value in self.entries.values_mut() {
            value.clear();
        }
    }
}

fn derive_key(
    passphrase: &str,
    salt: &[u8],
    memory_kib: u32,
    passes: u32,
    parallelism: u32,
) -> Result<[u8; 32]> {
    let params = Params::new(memory_kib, passes, parallelism, Some(32))
        .map_err(|e| anyhow!("invalid vault KDF parameters: {e}"))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; 32];
    argon
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|e| anyhow!("vault KDF failed: {e}"))?;
    Ok(key)
}

impl Vault {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, key: impl Into<String>, secret: impl Into<String>) {
        let key = key.into();
        assert!(!key.is_empty(), "vault key must not be empty");
        self.entries.insert(key, secret.into());
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.entries.get(key).map(|s| s.as_str())
    }

    pub fn remove(&mut self, key: &str) -> Option<String> {
        self.entries.remove(key)
    }

    pub fn keys(&self) -> Vec<String> {
        self.entries.keys().cloned().collect()
    }

    pub fn encrypt(&self, passphrase: &str) -> Result<String> {
        let mut salt = [0u8; 16];
        let mut nonce_bytes = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut salt);
        rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
        let key = derive_key(
            passphrase,
            &salt,
            KDF_MEMORY_KIB,
            KDF_PASSES,
            KDF_PARALLELISM,
        )?;
        let cipher =
            Aes256Gcm::new_from_slice(&key).map_err(|_| anyhow!("bad vault key length"))?;
        let plaintext = serde_json::to_vec(&self.entries)?;
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = cipher
            .encrypt(nonce, plaintext.as_ref())
            .map_err(|_| anyhow!("vault encryption failed"))?;
        let env = VaultEnvelope {
            version: 1,
            kdf: "argon2id".into(),
            memory_kib: KDF_MEMORY_KIB,
            passes: KDF_PASSES,
            parallelism: KDF_PARALLELISM,
            salt: B64.encode(salt),
            nonce: B64.encode(nonce_bytes),
            ciphertext: B64.encode(ciphertext),
        };
        Ok(serde_json::to_string_pretty(&env)?)
    }

    pub fn decrypt(envelope_json: &str, passphrase: &str) -> Result<Self> {
        let env: VaultEnvelope =
            serde_json::from_str(envelope_json).context("parse vault envelope")?;
        if env.version != 1 {
            bail!("unsupported vault version {}", env.version);
        }
        if env.kdf != "argon2id" {
            bail!("unsupported vault KDF {}", env.kdf);
        }
        let salt = B64.decode(env.salt.as_bytes()).context("bad vault salt")?;
        let nonce_bytes = B64
            .decode(env.nonce.as_bytes())
            .context("bad vault nonce")?;
        if nonce_bytes.len() != 12 {
            bail!("bad vault nonce length");
        }
        let ciphertext = B64
            .decode(env.ciphertext.as_bytes())
            .context("bad vault ciphertext")?;
        let key = derive_key(
            passphrase,
            &salt,
            env.memory_kib,
            env.passes,
            env.parallelism,
        )?;
        let cipher =
            Aes256Gcm::new_from_slice(&key).map_err(|_| anyhow!("bad vault key length"))?;
        let plaintext = cipher
            .decrypt(Nonce::from_slice(&nonce_bytes), ciphertext.as_ref())
            .map_err(|_| anyhow!("vault decryption failed (wrong passphrase or corrupt file)"))?;
        let entries: BTreeMap<String, String> = serde_json::from_slice(&plaintext)?;
        Ok(Self { entries })
    }

    pub fn load(path: &Path, passphrase: &str) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("read vault {}", path.display()))?;
        Self::decrypt(&text, passphrase)
    }

    pub fn save(&self, path: &Path, passphrase: &str) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let envelope = self.encrypt(passphrase)?;
        let tmp = path.with_extension("json.tmp");
        // Create the temp file owner-only before any ciphertext is written, then swap it in.
        crate::ppk::write_private_file(&tmp, envelope.as_bytes(), true)
            .with_context(|| format!("write vault {}", tmp.display()))?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    }

    pub fn default_path() -> std::path::PathBuf {
        let base = std::env::var_os("TETHER_CONFIG_DIR")
            .map(std::path::PathBuf::from)
            .or_else(|| dirs::config_dir().map(|d| d.join("Tether")))
            .unwrap_or_else(|| std::path::PathBuf::from(".tether"));
        base.join("vault.json")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_roundtrip_and_wrong_password() {
        let mut v = Vault::new();
        v.insert("prod/login", "s3cret");
        let enc = v.encrypt("master-pass").unwrap();
        assert!(!enc.contains("s3cret"));
        assert!(!enc.contains("prod/login"));
        let loaded = Vault::decrypt(&enc, "master-pass").unwrap();
        assert_eq!(loaded.get("prod/login"), Some("s3cret"));
        assert!(Vault::decrypt(&enc, "wrong-pass").is_err());
    }

    #[test]
    fn vault_save_load_is_owner_only() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.json");
        let mut v = Vault::new();
        v.insert("prod/login", "s3cret");
        v.save(&path, "master-pass").unwrap();
        // Saving again replaces the file in place.
        v.insert("prod/other", "two");
        v.save(&path, "master-pass").unwrap();
        let loaded = Vault::load(&path, "master-pass").unwrap();
        assert_eq!(loaded.get("prod/other"), Some("two"));
        assert!(!path.with_extension("json.tmp").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }
}
