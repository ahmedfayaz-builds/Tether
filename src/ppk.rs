use aes::cipher::{block_padding::NoPadding, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use argon2::{Algorithm as ArgonAlgorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use encoding::{Decode, Encode};
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use sha1::Sha1;
use sha2::Sha256;
use ssh_key::private::{
    DsaKeypair, EcdsaKeypair, Ed25519Keypair, Ed25519PrivateKey, KeypairData, RsaKeypair,
    RsaPrivateKey,
};
use ssh_key::{Algorithm, EcdsaCurve, HashAlg, LineEnding, Mpint, PrivateKey, PublicKey};

type HmacSha1 = Hmac<Sha1>;
type HmacSha256 = Hmac<Sha256>;
type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;
type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;

const V2_MAC_KEY_LABEL: &[u8] = b"putty-private-key-file-mac-key";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Argon2Header {
    pub derivation: String,
    pub memory_kib: u32,
    pub passes: u32,
    pub parallelism: u32,
    pub salt: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PpkFile {
    pub version: u8,
    pub algorithm: String,
    pub encryption: String,
    pub comment: String,
    pub public_blob: Vec<u8>,
    pub public_lines: Vec<String>,
    pub private_lines: Vec<String>,
    pub argon2: Option<Argon2Header>,
    pub mac: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct PpkSaveOptions {
    pub version: u8,
    pub passphrase: Option<String>,
    pub argon2_passes: u32,
    pub argon2_memory_kib: u32,
    pub argon2_parallelism: u32,
    pub salt: Option<[u8; 16]>,
}

impl Default for PpkSaveOptions {
    fn default() -> Self {
        Self {
            version: 3,
            passphrase: None,
            argon2_passes: 13,
            argon2_memory_kib: 8192,
            argon2_parallelism: 1,
            salt: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct PpkKey {
    pub version: u8,
    pub comment: String,
    pub private_key: PrivateKey,
}

impl PpkKey {
    pub fn public_key(&self) -> &PublicKey {
        self.private_key.public_key()
    }

    pub fn fingerprint(&self) -> String {
        self.public_key().fingerprint(HashAlg::Sha256).to_string()
    }

    pub fn public_openssh(&self) -> ssh_key::Result<String> {
        self.public_key().to_openssh()
    }

    pub fn to_openssh(&self) -> ssh_key::Result<String> {
        self.private_key
            .to_openssh(LineEnding::LF)
            .map(|s| s.to_string())
    }
}

fn read_ssh_string(data: &[u8], pos: &mut usize) -> Result<Vec<u8>, String> {
    if data.len().saturating_sub(*pos) < 4 {
        return Err("truncated SSH string length".into());
    }
    let len = u32::from_be_bytes(data[*pos..*pos + 4].try_into().unwrap()) as usize;
    *pos += 4;
    if data.len().saturating_sub(*pos) < len {
        return Err("truncated SSH string body".into());
    }
    let out = data[*pos..*pos + len].to_vec();
    *pos += len;
    Ok(out)
}

fn put_ssh_string(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
}

fn base64_lines(blob: &[u8]) -> Vec<String> {
    let encoded = B64.encode(blob);
    encoded
        .as_bytes()
        .chunks(64)
        .map(|c| String::from_utf8(c.to_vec()).unwrap())
        .collect()
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

fn parse_headers(text: &str) -> Result<PpkFile, String> {
    let normalized = text.replace("\r\n", "\n");
    let lines: Vec<&str> = normalized.split('\n').collect();
    let mut idx = 0usize;
    let first = *lines.first().ok_or("empty PPK file")?;
    let (prefix, rest) = first
        .split_once(": ")
        .ok_or("missing PuTTY-User-Key-File header")?;
    let version = match prefix {
        "PuTTY-User-Key-File-2" => 2u8,
        "PuTTY-User-Key-File-3" => 3u8,
        _ => return Err(format!("unsupported PPK version header: {prefix}")),
    };
    let mut algorithm = rest.trim().to_string();
    idx += 1;
    if algorithm.is_empty() {
        return Err("empty key algorithm".into());
    }

    let mut encryption = String::new();
    let mut comment = String::new();
    let mut public_lines = Vec::new();
    let mut private_lines = Vec::new();
    let mut mac = Vec::new();
    let mut derivation: Option<String> = None;
    let mut memory_kib = 0u32;
    let mut passes = 0u32;
    let mut parallelism = 0u32;
    let mut salt = Vec::new();

    while idx < lines.len() {
        let line = lines[idx];
        idx += 1;
        if line.trim().is_empty() {
            continue;
        }
        let (key, value) = line
            .split_once(": ")
            .or_else(|| line.split_once(':'))
            .ok_or_else(|| format!("malformed PPK header: {line}"))?;
        let value = value.trim();
        match key {
            "Encryption" => encryption = value.to_string(),
            "Comment" => comment = value.to_string(),
            "Public-Lines" => {
                let n: usize = value.parse().map_err(|_| "bad Public-Lines")?;
                for _ in 0..n {
                    let l = lines.get(idx).ok_or("truncated Public-Lines")?;
                    if l.trim().is_empty() {
                        return Err("blank base64 line in Public-Lines".into());
                    }
                    public_lines.push(l.trim().to_string());
                    idx += 1;
                }
            }
            "Private-Lines" => {
                let n: usize = value.parse().map_err(|_| "bad Private-Lines")?;
                for _ in 0..n {
                    let l = lines.get(idx).ok_or("truncated Private-Lines")?;
                    if l.trim().is_empty() {
                        return Err("blank base64 line in Private-Lines".into());
                    }
                    private_lines.push(l.trim().to_string());
                    idx += 1;
                }
            }
            "Private-MAC" | "Private-Hash" => {
                mac = hex::decode(value).map_err(|_| "bad Private-MAC hex")?;
            }
            "Key-Derivation" => derivation = Some(value.to_string()),
            "Argon2-Memory" => memory_kib = value.parse().map_err(|_| "bad Argon2-Memory")?,
            "Argon2-Passes" => passes = value.parse().map_err(|_| "bad Argon2-Passes")?,
            "Argon2-Parallelism" => {
                parallelism = value.parse().map_err(|_| "bad Argon2-Parallelism")?
            }
            "Argon2-Salt" => salt = hex::decode(value).map_err(|_| "bad Argon2-Salt hex")?,
            _ => {
                if key == "PuTTY-User-Key-File-2" || key == "PuTTY-User-Key-File-3" {
                    return Err("duplicate PPK header".into());
                }
            }
        }
    }

    if encryption.is_empty() {
        return Err("missing Encryption header".into());
    }
    if public_lines.is_empty() {
        return Err("missing Public-Lines".into());
    }
    if private_lines.is_empty() {
        return Err("missing Private-Lines".into());
    }
    if mac.is_empty() {
        return Err("missing Private-MAC".into());
    }
    let public_blob = B64
        .decode(public_lines.join("").as_bytes())
        .map_err(|_| "bad Public-Lines base64")?;
    let argon2 = if version >= 3 && encryption != "none" {
        let derivation = derivation.ok_or("missing Key-Derivation")?;
        if !matches!(derivation.as_str(), "Argon2d" | "Argon2i" | "Argon2id") {
            return Err(format!("unsupported Key-Derivation: {derivation}"));
        }
        if memory_kib == 0 || passes == 0 || parallelism == 0 || salt.is_empty() {
            return Err("incomplete Argon2 parameters".into());
        }
        Some(Argon2Header {
            derivation,
            memory_kib,
            passes,
            parallelism,
            salt,
        })
    } else {
        None
    };

    if algorithm.is_empty() {
        algorithm = String::new();
    }
    Ok(PpkFile {
        version,
        algorithm,
        encryption,
        comment,
        public_blob,
        public_lines,
        private_lines,
        argon2,
        mac,
    })
}

fn derive_v2(passphrase: &str) -> ([u8; 32], [u8; 16], [u8; 20]) {
    let mut key_material = Vec::new();
    let mut ctr = 0u32;
    while key_material.len() < 32 {
        let mut h = Sha1::new();
        use sha1::Digest;
        h.update(ctr.to_be_bytes());
        h.update(passphrase.as_bytes());
        key_material.extend_from_slice(&h.finalize());
        ctr += 1;
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&key_material[..32]);
    let iv = [0u8; 16];
    let mut mh = Sha1::new();
    use sha1::Digest;
    mh.update(V2_MAC_KEY_LABEL);
    mh.update(passphrase.as_bytes());
    let mut mac_key = [0u8; 20];
    mac_key.copy_from_slice(&mh.finalize());
    (key, iv, mac_key)
}

fn argon_algorithm(name: &str) -> Result<ArgonAlgorithm, String> {
    match name {
        "Argon2d" => Ok(ArgonAlgorithm::Argon2d),
        "Argon2i" => Ok(ArgonAlgorithm::Argon2i),
        "Argon2id" => Ok(ArgonAlgorithm::Argon2id),
        other => Err(format!("unsupported Argon2 variant: {other}")),
    }
}

fn derive_v3(passphrase: &str, header: &Argon2Header, out_len: usize) -> Result<Vec<u8>, String> {
    let params = Params::new(
        header.memory_kib,
        header.passes,
        header.parallelism,
        Some(out_len),
    )
    .map_err(|e| format!("invalid Argon2 params: {e}"))?;
    let argon = Argon2::new(argon_algorithm(&header.derivation)?, Version::V0x13, params);
    let mut out = vec![0u8; out_len];
    argon
        .hash_password_into(passphrase.as_bytes(), &header.salt, &mut out)
        .map_err(|e| format!("Argon2 derivation failed: {e}"))?;
    Ok(out)
}

fn mac_input(
    alg: &str,
    encryption: &str,
    comment: &str,
    public_blob: &[u8],
    priv_blob: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    put_ssh_string(&mut out, alg.as_bytes());
    put_ssh_string(&mut out, encryption.as_bytes());
    put_ssh_string(&mut out, comment.as_bytes());
    put_ssh_string(&mut out, public_blob);
    put_ssh_string(&mut out, priv_blob);
    out
}

fn compute_mac(version: u8, key: &[u8], input: &[u8]) -> Vec<u8> {
    if version == 2 {
        let mut mac = <HmacSha1 as Mac>::new_from_slice(key).expect("HMAC accepts any key");
        mac.update(input);
        mac.finalize().into_bytes().to_vec()
    } else {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts any key");
        mac.update(input);
        mac.finalize().into_bytes().to_vec()
    }
}

/// Every way `blob` could be a PuTTY-padded private blob: unpadded (already block
/// aligned) first, then each padding length whose bytes match.
fn putty_unpad_candidates(blob: &[u8], block: usize) -> Result<Vec<&[u8]>, String> {
    use sha1::Digest;
    if blob.is_empty() || blob.len() % block != 0 {
        return Err("private blob is not block aligned".into());
    }
    let mut out = vec![blob];
    for pad in 1..block.min(blob.len()) {
        let plain_len = blob.len() - pad;
        let digest = Sha1::digest(&blob[..plain_len]);
        if digest[..pad] == blob[plain_len..] {
            out.push(&blob[..plain_len]);
        }
    }
    Ok(out)
}

fn pad_putty(blob: &[u8], block: usize) -> Vec<u8> {
    use sha1::Digest;
    if block <= 1 {
        return blob.to_vec();
    }
    let padded_len = blob.len().div_ceil(block) * block;
    let pad = padded_len - blob.len();
    let mut out = Vec::with_capacity(padded_len);
    out.extend_from_slice(blob);
    if pad > 0 {
        let digest = Sha1::digest(blob);
        out.extend_from_slice(&digest[..pad]);
    }
    out
}

fn decrypt_cbc(key: &[u8], iv: &[u8], data: &[u8]) -> Result<Vec<u8>, String> {
    if data.is_empty() || data.len() % 16 != 0 {
        return Err("encrypted PPK blob is not a multiple of 16 bytes".into());
    }
    let mut buf = data.to_vec();
    let dec = Aes256CbcDec::new_from_slices(key, iv).map_err(|_| "bad AES key/IV length")?;
    let plain = dec
        .decrypt_padded_mut::<NoPadding>(&mut buf)
        .map_err(|_| "AES-CBC decrypt failed")?;
    Ok(plain.to_vec())
}

fn encrypt_cbc(key: &[u8], iv: &[u8], data: &[u8]) -> Result<Vec<u8>, String> {
    if data.is_empty() || data.len() % 16 != 0 {
        return Err("plaintext PPK blob is not a multiple of 16 bytes".into());
    }
    let mut buf = data.to_vec();
    let enc = Aes256CbcEnc::new_from_slices(key, iv).map_err(|_| "bad AES key/IV length")?;
    let cipher = enc
        .encrypt_padded_mut::<NoPadding>(&mut buf, data.len())
        .map_err(|_| "AES-CBC encrypt failed")?;
    Ok(cipher.to_vec())
}

fn key_parts_from_blobs(
    comment: &str,
    public_blob: &[u8],
    private_blob: &[u8],
) -> Result<PrivateKey, String> {
    let public =
        PublicKey::from_bytes(public_blob).map_err(|e| format!("bad public key blob: {e}"))?;
    match public.key_data() {
        ssh_key::public::KeyData::Rsa(pub_rsa) => {
            let mut pos = 0;
            let d = read_ssh_string(private_blob, &mut pos)?;
            let p = read_ssh_string(private_blob, &mut pos)?;
            let q = read_ssh_string(private_blob, &mut pos)?;
            let iqmp = read_ssh_string(private_blob, &mut pos)?;
            if pos != private_blob.len() {
                return Err("trailing bytes in RSA private blob".into());
            }
            let kp = RsaKeypair {
                public: pub_rsa.clone(),
                private: RsaPrivateKey {
                    d: Mpint::from_bytes(&d).map_err(|_| "bad RSA d")?,
                    iqmp: Mpint::from_bytes(&iqmp).map_err(|_| "bad RSA iqmp")?,
                    p: Mpint::from_bytes(&p).map_err(|_| "bad RSA p")?,
                    q: Mpint::from_bytes(&q).map_err(|_| "bad RSA q")?,
                },
            };
            PrivateKey::new(KeypairData::Rsa(kp), comment)
                .map_err(|e| format!("invalid RSA key: {e}"))
        }
        ssh_key::public::KeyData::Ed25519(pub_ed) => {
            let mut pos = 0;
            let seed = read_ssh_string(private_blob, &mut pos)?;
            if pos != private_blob.len() || seed.len() != 32 {
                return Err("Ed25519 private blob must contain exactly one 32-byte string".into());
            }
            let seed: [u8; 32] = seed.try_into().unwrap();
            let kp = Ed25519Keypair {
                public: pub_ed.clone(),
                private: Ed25519PrivateKey::from_bytes(&seed),
            };
            PrivateKey::new(KeypairData::Ed25519(kp), comment)
                .map_err(|e| format!("invalid Ed25519 key: {e}"))
        }
        ssh_key::public::KeyData::Dsa(pub_dsa) => {
            let mut pos = 0;
            let x = read_ssh_string(private_blob, &mut pos)?;
            if pos != private_blob.len() {
                return Err("trailing bytes in DSA private blob".into());
            }
            let mut pair_bytes = Vec::new();
            pub_dsa
                .encode(&mut pair_bytes)
                .map_err(|e| format!("bad DSA public key: {e}"))?;
            pair_bytes.extend_from_slice(&(x.len() as u32).to_be_bytes());
            pair_bytes.extend_from_slice(&x);
            let mut reader: &[u8] = &pair_bytes;
            let kp =
                DsaKeypair::decode(&mut reader).map_err(|e| format!("bad DSA keypair: {e}"))?;
            if !reader.is_empty() {
                return Err("trailing bytes in DSA keypair".into());
            }
            PrivateKey::new(KeypairData::Dsa(kp), comment)
                .map_err(|e| format!("invalid DSA key: {e}"))
        }
        ssh_key::public::KeyData::Ecdsa(pub_ec) => {
            let mut pos = 0;
            let scalar = read_ssh_string(private_blob, &mut pos)?;
            if pos != private_blob.len() {
                return Err("trailing bytes in ECDSA private blob".into());
            }
            let scalar = if scalar.len() > 1 && scalar[0] == 0 {
                &scalar[1..]
            } else {
                &scalar[..]
            };
            let curve = pub_ec.curve();
            let kp = match curve {
                EcdsaCurve::NistP256 => {
                    let sk = p256::SecretKey::from_slice(scalar)
                        .map_err(|_| "bad P-256 private scalar")?;
                    let public = sk.public_key().into();
                    EcdsaKeypair::NistP256 {
                        public,
                        private: sk.into(),
                    }
                }
                EcdsaCurve::NistP384 => {
                    let sk = p384::SecretKey::from_slice(scalar)
                        .map_err(|_| "bad P-384 private scalar")?;
                    let public = sk.public_key().into();
                    EcdsaKeypair::NistP384 {
                        public,
                        private: sk.into(),
                    }
                }
                EcdsaCurve::NistP521 => {
                    let sk = p521::SecretKey::from_slice(scalar)
                        .map_err(|_| "bad P-521 private scalar")?;
                    let public = sk.public_key().into();
                    EcdsaKeypair::NistP521 {
                        public,
                        private: sk.into(),
                    }
                }
            };
            PrivateKey::new(KeypairData::Ecdsa(kp), comment)
                .map_err(|e| format!("invalid ECDSA key: {e}"))
        }
        other => Err(format!(
            "unsupported PPK key algorithm: {:?}",
            other.algorithm()
        )),
    }
}

impl PpkFile {
    pub fn parse(text: &str) -> Result<Self, String> {
        parse_headers(text)
    }

    pub fn public_key(&self) -> Result<PublicKey, String> {
        PublicKey::from_bytes(&self.public_blob).map_err(|e| format!("bad public key blob: {e}"))
    }

    pub fn decrypt(&self, passphrase: &str) -> Result<PrivateKey, String> {
        let encrypted = B64
            .decode(self.private_lines.join("").as_bytes())
            .map_err(|_| "bad Private-Lines base64")?;
        let (cipher_key, iv, mac_key) = match (self.version, self.encryption.as_str()) {
            (2, "none") => {
                let (_, _, mk) = derive_v2("");
                (Vec::new(), Vec::new(), mk.to_vec())
            }
            (2, "aes256-cbc") => {
                let (k, iv, mk) = derive_v2(passphrase);
                (k.to_vec(), iv.to_vec(), mk.to_vec())
            }
            (3, "none") => (Vec::new(), Vec::new(), Vec::new()),
            (3, "aes256-cbc") => {
                let hdr = self.argon2.as_ref().ok_or("missing Argon2 header")?;
                let material = derive_v3(passphrase, hdr, 80)?;
                (
                    material[0..32].to_vec(),
                    material[32..48].to_vec(),
                    material[48..80].to_vec(),
                )
            }
            (v, e) => return Err(format!("unsupported PPK v{v} encryption: {e}")),
        };

        let expected_mac_len = if self.version == 2 { 20 } else { 32 };
        if self.mac.len() != expected_mac_len {
            return Err("unexpected Private-MAC length".into());
        }
        // PuTTY computes the MAC over the *decrypted* private blob, padding included
        // (sshpubk.c), so decrypt before checking it.
        let decrypted = match self.encryption.as_str() {
            "none" => encrypted,
            "aes256-cbc" => decrypt_cbc(&cipher_key, &iv, &encrypted)?,
            other => return Err(format!("unsupported PPK encryption: {other}")),
        };
        let mac = compute_mac(
            self.version,
            &mac_key,
            &mac_input(
                &self.algorithm,
                &self.encryption,
                &self.comment,
                &self.public_blob,
                &decrypted,
            ),
        );
        if !ct_eq(&mac, &self.mac) {
            return Err("PPK MAC mismatch (wrong passphrase or corrupt file)".into());
        }

        if self.encryption == "none" {
            return key_parts_from_blobs(&self.comment, &self.public_blob, &decrypted);
        }
        // The padding is 0..15 bytes taken from SHA-1 of the unpadded blob, so a shorter
        // padding can match by chance. Try every length that fits and keep the first one
        // whose fields parse exactly.
        let mut last_err = String::from("private blob is not block aligned");
        for plain in putty_unpad_candidates(&decrypted, 16)? {
            match key_parts_from_blobs(&self.comment, &self.public_blob, plain) {
                Ok(key) => return Ok(key),
                Err(err) => last_err = err,
            }
        }
        Err(last_err)
    }

    pub fn load(text: &str, passphrase: Option<&str>) -> Result<PpkKey, String> {
        let parsed = Self::parse(text)?;
        let need = parsed.encryption != "none";
        if need && passphrase.is_none() {
            return Err("PPK key is encrypted; passphrase required".into());
        }
        let private_key = parsed.decrypt(passphrase.unwrap_or(""))?;
        Ok(PpkKey {
            version: parsed.version,
            comment: parsed.comment,
            private_key,
        })
    }
}

fn private_blobs(key: &PrivateKey) -> Result<(String, Vec<u8>, Vec<u8>), String> {
    let public_blob = key
        .public_key()
        .to_bytes()
        .map_err(|e| format!("encode public key: {e}"))?;
    let alg = key.algorithm().as_str().to_string();
    match key.key_data() {
        KeypairData::Rsa(kp) => {
            let mut priv_blob = Vec::new();
            put_ssh_string(&mut priv_blob, kp.private.d.as_bytes());
            put_ssh_string(&mut priv_blob, kp.private.p.as_bytes());
            put_ssh_string(&mut priv_blob, kp.private.q.as_bytes());
            put_ssh_string(&mut priv_blob, kp.private.iqmp.as_bytes());
            Ok((alg, public_blob, priv_blob))
        }
        KeypairData::Ed25519(kp) => {
            let mut priv_blob = Vec::new();
            put_ssh_string(&mut priv_blob, &kp.private.to_bytes());
            Ok((alg, public_blob, priv_blob))
        }
        KeypairData::Dsa(kp) => {
            let mut priv_blob = Vec::new();
            put_ssh_string(&mut priv_blob, kp.private.as_mpint().as_bytes());
            Ok((alg, public_blob, priv_blob))
        }
        KeypairData::Ecdsa(kp) => {
            let mut priv_blob = Vec::new();
            let bytes = kp.private_key_bytes();
            if bytes.first().is_some_and(|b| b & 0x80 != 0) {
                let mut mpint = Vec::with_capacity(bytes.len() + 1);
                mpint.push(0);
                mpint.extend_from_slice(bytes);
                put_ssh_string(&mut priv_blob, &mpint);
            } else {
                put_ssh_string(&mut priv_blob, bytes);
            }
            Ok((alg, public_blob, priv_blob))
        }
        other => {
            let alg = other.algorithm().map_err(|e| e.to_string())?;
            Err(format!(
                "unsupported key algorithm for PPK export: {}",
                alg.as_str()
            ))
        }
    }
}

/// Write private key material to `path` so that only the current user can read it.
///
/// On Unix the file is created with mode `0600` from the start, so the key is never
/// readable by other users, even briefly. When `overwrite` is false an existing file
/// is left untouched and an `AlreadyExists` error is returned, so generating a key can
/// never silently replace one that is already in use.
pub fn write_private_file(
    path: &std::path::Path,
    data: &[u8],
    overwrite: bool,
) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true);
    if overwrite {
        opts.create(true).truncate(true);
    } else {
        opts.create_new(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    // `mode` only applies when the file is created; tighten an existing file too.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(data)?;
    file.flush()?;
    Ok(())
}

pub fn save_ppk(key: &PrivateKey, options: &PpkSaveOptions) -> Result<String, String> {
    if options.version != 2 && options.version != 3 {
        return Err("PPK version must be 2 or 3".into());
    }
    let (algorithm, public_blob, private_blob) = private_blobs(key)?;
    let comment = key.comment().to_string();
    let passphrase = options.passphrase.as_deref().filter(|p| !p.is_empty());

    // The MAC covers the plaintext private blob (padded when encrypted), as in PuTTY.
    let mut mac_blob = private_blob.clone();
    let (encryption, encrypted_blob, mac_key, argon2) = if let Some(pass) = passphrase {
        let padded = pad_putty(&private_blob, 16);
        mac_blob = padded.clone();
        if options.version == 2 {
            let (k, iv, mk) = derive_v2(pass);
            (
                "aes256-cbc".to_string(),
                encrypt_cbc(&k, &iv, &padded)?,
                mk.to_vec(),
                None,
            )
        } else {
            let salt = options.salt.unwrap_or_else(|| {
                use rand::RngCore;
                let mut s = [0u8; 16];
                OsRng.fill_bytes(&mut s);
                s
            });
            let hdr = Argon2Header {
                derivation: "Argon2id".into(),
                memory_kib: options.argon2_memory_kib,
                passes: options.argon2_passes,
                parallelism: options.argon2_parallelism,
                salt: salt.to_vec(),
            };
            let material = derive_v3(pass, &hdr, 80)?;
            let cipher = encrypt_cbc(&material[0..32], &material[32..48], &padded)?;
            (
                "aes256-cbc".to_string(),
                cipher,
                material[48..80].to_vec(),
                Some(hdr),
            )
        }
    } else if options.version == 2 {
        let (_, _, mk) = derive_v2("");
        ("none".to_string(), private_blob, mk.to_vec(), None)
    } else {
        ("none".to_string(), private_blob, Vec::new(), None)
    };

    let mac = compute_mac(
        options.version,
        &mac_key,
        &mac_input(
            &algorithm,
            &encryption,
            &comment,
            &public_blob,
            &mac_blob,
        ),
    );

    let mut out = String::new();
    out.push_str(&format!(
        "PuTTY-User-Key-File-{}: {}\n",
        options.version, algorithm
    ));
    out.push_str(&format!("Encryption: {}\n", encryption));
    out.push_str(&format!("Comment: {}\n", comment));
    out.push_str(&format!(
        "Public-Lines: {}\n",
        base64_lines(&public_blob).len()
    ));
    for line in base64_lines(&public_blob) {
        out.push_str(&line);
        out.push('\n');
    }
    if let Some(hdr) = argon2 {
        out.push_str(&format!("Key-Derivation: {}\n", hdr.derivation));
        out.push_str(&format!("Argon2-Memory: {}\n", hdr.memory_kib));
        out.push_str(&format!("Argon2-Passes: {}\n", hdr.passes));
        out.push_str(&format!("Argon2-Parallelism: {}\n", hdr.parallelism));
        out.push_str(&format!("Argon2-Salt: {}\n", hex::encode(&hdr.salt)));
    }
    let priv_lines = base64_lines(&encrypted_blob);
    out.push_str(&format!("Private-Lines: {}\n", priv_lines.len()));
    for line in priv_lines {
        out.push_str(&line);
        out.push('\n');
    }
    out.push_str(&format!("Private-MAC: {}\n", hex::encode(&mac)));
    Ok(out)
}

#[allow(deprecated)]
pub fn generate_key(algorithm: &str, bits: usize, comment: &str) -> Result<PrivateKey, String> {
    match algorithm.to_ascii_lowercase().as_str() {
        "ed25519" | "ed" => PrivateKey::random(&mut OsRng, Algorithm::Ed25519)
            .map_err(|e| format!("Ed25519 keygen failed: {e}"))
            .and_then(|mut k| {
                k.set_comment(comment);
                Ok(k)
            }),
        "rsa" => {
            if bits < 2048 {
                return Err("RSA keys below 2048 bits are refused".into());
            }
            let kp = RsaKeypair::random(&mut OsRng, bits)
                .map_err(|e| format!("RSA keygen failed: {e}"))?;
            PrivateKey::new(KeypairData::Rsa(kp), comment)
                .map_err(|e| format!("RSA key build failed: {e}"))
        }
        "dsa" | "ssh-dss" => {
            let size = match bits {
                0 | 1024 => dsa::KeySize::DSA_1024_160,
                2048 => dsa::KeySize::DSA_2048_256,
                3072 => dsa::KeySize::DSA_3072_256,
                other => {
                    return Err(format!(
                        "DSA key size must be 1024, 2048, or 3072 (got {other})"
                    ))
                }
            };
            let components = dsa::Components::generate(&mut OsRng, size);
            let signing = dsa::SigningKey::generate(&mut OsRng, components);
            let kp = DsaKeypair::try_from(&signing)
                .map_err(|e| format!("DSA keypair conversion failed: {e}"))?;
            PrivateKey::new(KeypairData::Dsa(kp), comment)
                .map_err(|e| format!("DSA key build failed: {e}"))
        }
        "ecdsa"
        | "ecdsa-sha2-nistp256"
        | "ecdsa-sha2-nistp384"
        | "ecdsa-sha2-nistp521"
        | "nistp256"
        | "nistp384"
        | "nistp521" => {
            let lowered = algorithm.to_ascii_lowercase();
            // A curve named in the algorithm wins; otherwise `-b 384`/`-b 521` pick it,
            // like ssh-keygen and PuTTYgen. Any other size means P-256.
            let curve = if lowered.contains("384") || (lowered == "ecdsa" && bits == 384) {
                EcdsaCurve::NistP384
            } else if lowered.contains("521") || (lowered == "ecdsa" && bits == 521) {
                EcdsaCurve::NistP521
            } else {
                EcdsaCurve::NistP256
            };
            let kp = EcdsaKeypair::random(&mut OsRng, curve)
                .map_err(|e| format!("ECDSA keygen failed: {e}"))?;
            PrivateKey::new(KeypairData::Ecdsa(kp), comment)
                .map_err(|e| format!("ECDSA key build failed: {e}"))
        }
        other => Err(format!("unsupported key algorithm: {other}")),
    }
}

pub fn load_private_key_text(text: &str, passphrase: Option<&str>) -> Result<PrivateKey, String> {
    if text.trim_start().starts_with("PuTTY-User-Key-File-") {
        return PpkFile::load(text, passphrase).map(|k| k.private_key);
    }
    let key = PrivateKey::from_openssh(text.trim())
        .map_err(|e| format!("cannot parse private key: {e}"))?;
    if key.is_encrypted() {
        let pass = passphrase
            .filter(|p| !p.is_empty())
            .ok_or_else(|| "encrypted OpenSSH key requires a passphrase".to_string())?;
        key.decrypt(pass)
            .map_err(|e| format!("cannot decrypt OpenSSH key: {e}"))
    } else {
        Ok(key)
    }
}

pub fn save_openssh_text(key: &PrivateKey, passphrase: Option<&str>) -> Result<String, String> {
    let exported = match passphrase.filter(|p| !p.is_empty()) {
        Some(pass) => key
            .encrypt(&mut OsRng, pass)
            .map_err(|e| format!("OpenSSH encryption failed: {e}"))?,
        None => key.clone(),
    };
    exported
        .to_openssh(LineEnding::LF)
        .map(|s| s.to_string())
        .map_err(|e| format!("OpenSSH export failed: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Throwaway keys generated by PuTTYgen 0.81 with passphrase "test", used only to
    // check that real PuTTY files load (the MAC covers the decrypted private blob).
    const PUTTYGEN_V3_ED25519: &str = r#"PuTTY-User-Key-File-3: ssh-ed25519
Encryption: aes256-cbc
Comment: fixture
Public-Lines: 2
AAAAC3NzaC1lZDI1NTE5AAAAIKxMV0F2U84MAj0ZIEQ45906Ymu+Q/ySbR6IqdEE
+auD
Key-Derivation: Argon2id
Argon2-Memory: 8192
Argon2-Passes: 34
Argon2-Parallelism: 1
Argon2-Salt: 4ae944becd1cdc56d3c5183e64baad04
Private-Lines: 1
HAhBqSHxaeLDlGtiOAcfmVk+OG9C5JXt0qobQzqiLg6A+KwJgVEDJFkwG4UCen/t
Private-MAC: a4ad48ce89d8b2427ddeadd77c58afcd965991fe3e1a5b3f04c4427f352c7d56"#;
    const PUTTYGEN_V2_ED25519: &str = r#"PuTTY-User-Key-File-2: ssh-ed25519
Encryption: aes256-cbc
Comment: fixture
Public-Lines: 2
AAAAC3NzaC1lZDI1NTE5AAAAIKRjMuF98NkjTg2SeNuaaScJx3S2aqk+I4lJVQIU
ip7f
Private-Lines: 1
rFmLZCmrFHj0T7pQZSL7JjjxFMtqaCr9GfCN6sq0sqpnF+ABD1jgFOEOEyDERxGR
Private-MAC: 7e72152bfa4c157baeb8044d4a8e94eba51732f9"#;

    #[test]
    fn loads_encrypted_keys_written_by_puttygen() {
        for (text, fingerprint) in [
            (PUTTYGEN_V3_ED25519, "SHA256:dz3HcKxKyYb2XCw/9bvrEfqvAlT+eGlg/SIggO5Lzog"),
            (PUTTYGEN_V2_ED25519, "SHA256:MxHwgcKQBxDD0002Inj0L5AAAM2q8zfkqglpRq4lrCY"),
        ] {
            let ppk = PpkFile::parse(text).unwrap();
            let key = ppk.decrypt("test").unwrap();
            assert_eq!(key.comment(), "fixture");
            assert_eq!(
                key.public_key().fingerprint(HashAlg::Sha256).to_string(),
                fingerprint
            );
            assert!(ppk.decrypt("wrong").is_err());
        }
    }

    #[test]
    fn ecdsa_bits_choose_the_curve() {
        for (bits, alg) in [
            (0, "ecdsa-sha2-nistp256"),
            (256, "ecdsa-sha2-nistp256"),
            (2048, "ecdsa-sha2-nistp256"),
            (384, "ecdsa-sha2-nistp384"),
            (521, "ecdsa-sha2-nistp521"),
        ] {
            let key = generate_key("ecdsa", bits, "c").unwrap();
            assert_eq!(key.algorithm().as_str(), alg, "bits {bits}");
        }
        let key = generate_key("nistp384", 256, "c").unwrap();
        assert_eq!(key.algorithm().as_str(), "ecdsa-sha2-nistp384");
    }

    #[test]
    fn unpad_tries_every_matching_padding_length() {
        use sha1::Digest;
        // A 15-byte blob padded with one SHA-1 byte, then a decoy where a shorter
        // padding also matches: both candidates must be offered.
        let body = [7u8; 15];
        let mut padded = body.to_vec();
        padded.push(Sha1::digest(body)[0]);
        let candidates = putty_unpad_candidates(&padded, 16).unwrap();
        assert!(candidates.contains(&&body[..]));
        assert!(candidates.contains(&&padded[..]));
        assert!(putty_unpad_candidates(&padded[..15], 16).is_err());
    }

    fn ed_key() -> PrivateKey {
        generate_key("ed25519", 0, "tether-test").unwrap()
    }

    #[test]
    fn encrypted_openssh_roundtrip() {
        let key = ed_key();
        let text = save_openssh_text(&key, Some("open-pass")).unwrap();
        assert!(text.contains("OPENSSH PRIVATE KEY"));
        let loaded = load_private_key_text(&text, Some("open-pass")).unwrap();
        assert_eq!(loaded.public_key(), key.public_key());
        assert!(load_private_key_text(&text, None).is_err());
        assert!(load_private_key_text(&text, Some("wrong")).is_err());
        let plain = save_openssh_text(&key, None).unwrap();
        assert!(plain.contains("OPENSSH PRIVATE KEY"));
        assert!(load_private_key_text(&plain, None).is_ok());
    }

    #[test]
    fn dsa_ppk_and_openssh_roundtrip() {
        let key = generate_key("dsa", 1024, "tether-dsa").unwrap();
        assert_eq!(key.algorithm().as_str(), "ssh-dss");
        let opts = PpkSaveOptions {
            passphrase: Some("dsa-pass".into()),
            argon2_passes: 1,
            argon2_memory_kib: 64,
            ..Default::default()
        };
        let ppk = save_ppk(&key, &opts).unwrap();
        assert!(ppk.contains("PuTTY-User-Key-File-3: ssh-dss"));
        let loaded = PpkFile::load(&ppk, Some("dsa-pass")).unwrap();
        assert_eq!(loaded.public_key(), key.public_key());
        assert!(PpkFile::load(&ppk, Some("wrong")).is_err());
        assert!(generate_key("dsa", 1234, "bad").is_err());
        let openssh = save_openssh_text(&key, None).unwrap();
        let reopened = load_private_key_text(&openssh, None).unwrap();
        assert_eq!(reopened.public_key(), key.public_key());
    }

    #[test]
    fn ecdsa_ppk_and_openssh_roundtrip() {
        let key = generate_key("ecdsa", 256, "tether-ecdsa").unwrap();
        assert_eq!(key.algorithm().as_str(), "ecdsa-sha2-nistp256");
        let opts = PpkSaveOptions {
            passphrase: Some("ecdsa-pass".into()),
            argon2_passes: 1,
            argon2_memory_kib: 64,
            ..Default::default()
        };
        let ppk = save_ppk(&key, &opts).unwrap();
        assert!(ppk.contains("PuTTY-User-Key-File-3: ecdsa-sha2-nistp256"));
        let loaded = PpkFile::load(&ppk, Some("ecdsa-pass")).unwrap();
        assert_eq!(loaded.public_key(), key.public_key());
        let openssh = save_openssh_text(&key, Some("ecdsa-pass")).unwrap();
        let reopened = load_private_key_text(&openssh, Some("ecdsa-pass")).unwrap();
        assert_eq!(reopened.public_key(), key.public_key());
    }

    #[test]
    fn v3_encrypted_roundtrip() {
        let key = ed_key();
        let opts = PpkSaveOptions {
            passphrase: Some("correct horse".into()),
            argon2_passes: 1,
            argon2_memory_kib: 64,
            ..Default::default()
        };
        let ppk = save_ppk(&key, &opts).unwrap();
        assert!(ppk.contains("PuTTY-User-Key-File-3: ssh-ed25519"));
        let loaded = PpkFile::load(&ppk, Some("correct horse")).unwrap();
        assert_eq!(loaded.comment, "tether-test");
        assert_eq!(loaded.public_key(), key.public_key());
        assert!(PpkFile::load(&ppk, Some("wrong")).is_err());
        assert!(PpkFile::load(&ppk, None).is_err());
    }

    #[test]
    fn v2_encrypted_roundtrip() {
        let key = ed_key();
        let opts = PpkSaveOptions {
            version: 2,
            passphrase: Some("hunter2".into()),
            ..Default::default()
        };
        let ppk = save_ppk(&key, &opts).unwrap();
        assert!(ppk.contains("PuTTY-User-Key-File-2: ssh-ed25519"));
        assert!(!ppk.contains("Argon2"));
        let loaded = PpkFile::load(&ppk, Some("hunter2")).unwrap();
        assert_eq!(loaded.public_key(), key.public_key());
        assert!(PpkFile::load(&ppk, Some("hunter3")).is_err());
    }

    #[test]
    fn unencrypted_v3_roundtrip_rsa() {
        let kp = RsaKeypair::random(&mut OsRng, 2048).unwrap();
        let key = PrivateKey::new(KeypairData::Rsa(kp), "rsa-test").unwrap();
        let ppk = save_ppk(&key, &PpkSaveOptions::default()).unwrap();
        assert!(ppk.contains("Encryption: none"));
        let loaded = PpkFile::load(&ppk, None).unwrap();
        assert_eq!(loaded.public_key(), key.public_key());
    }

    #[test]
    fn tampered_mac_rejected() {
        let ppk = save_ppk(&ed_key(), &PpkSaveOptions::default()).unwrap();
        let mut bad = ppk.clone();
        let idx = bad.find("Private-MAC: ").unwrap();
        let hex_start = idx + "Private-MAC: ".len();
        let replacement = if &bad[hex_start..hex_start + 1] == "0" {
            "1"
        } else {
            "0"
        };
        bad.replace_range(hex_start..hex_start + 1, replacement);
        assert!(PpkFile::load(&bad, None).is_err());
    }
}
