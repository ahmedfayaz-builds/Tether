use anyhow::{anyhow, bail, Context, Result};
use interprocess::local_socket::{
    tokio::{prelude::*, Stream},
    GenericFilePath, GenericNamespaced, ListenerOptions, ToFsName, ToNsName,
};
use sha2::{Digest, Sha256};
use signature::Signer as _;
use ssh_key::private::{Ed25519Keypair, Ed25519PrivateKey, KeypairData, RsaKeypair, RsaPrivateKey};
use ssh_key::{Mpint, PrivateKey};
use std::path::Path;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::RwLock;

pub const SSH_AGENT_FAILURE: u8 = 5;
pub const SSH_AGENT_SUCCESS: u8 = 6;
pub const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
pub const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
pub const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
pub const SSH_AGENT_SIGN_RESPONSE: u8 = 14;
pub const SSH_AGENTC_ADD_IDENTITY: u8 = 17;
pub const SSH_AGENTC_REMOVE_IDENTITY: u8 = 18;
pub const SSH_AGENTC_REMOVE_ALL_IDENTITIES: u8 = 19;
pub const SSH_AGENTC_LOCK: u8 = 22;
pub const SSH_AGENTC_UNLOCK: u8 = 23;
pub const SSH_AGENTC_ADD_ID_CONSTRAINED: u8 = 25;

const MAX_FRAME: usize = 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentIdentity {
    pub key_type: String,
    pub blob: Vec<u8>,
    pub comment: String,
}

impl AgentIdentity {
    pub fn fingerprint(&self) -> String {
        let digest = Sha256::digest(&self.blob);
        format!(
            "SHA256:{}",
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD_NO_PAD, digest)
        )
    }
}

pub fn default_socket_name() -> String {
    if let Ok(name) = std::env::var("TETHER_AGENT_SOCK") {
        return name;
    }
    if GenericNamespaced::is_supported() {
        "tether-agent".into()
    } else {
        "/tmp/tether-agent.sock".into()
    }
}

async fn connect_stream(socket: &str) -> Result<Stream> {
    if GenericNamespaced::is_supported() {
        let name = socket
            .to_ns_name::<GenericNamespaced>()
            .map_err(|e| anyhow!("bad agent socket name: {e}"))?;
        Stream::connect(name)
            .await
            .context("connect to agent socket")
    } else {
        let name = socket
            .to_fs_name::<GenericFilePath>()
            .map_err(|e| anyhow!("bad agent socket path: {e}"))?;
        Stream::connect(name)
            .await
            .context("connect to agent socket")
    }
}

pub async fn connect_agent_stream(socket: &str) -> Result<Stream> {
    connect_stream(socket).await
}

fn read_string(data: &[u8], pos: &mut usize) -> Result<Vec<u8>> {
    if data.len().saturating_sub(*pos) < 4 {
        bail!("truncated SSH string length");
    }
    let len = u32::from_be_bytes(data[*pos..*pos + 4].try_into().unwrap()) as usize;
    *pos += 4;
    if data.len().saturating_sub(*pos) < len {
        bail!("truncated SSH string");
    }
    let out = data[*pos..*pos + len].to_vec();
    *pos += len;
    Ok(out)
}

fn read_u32(data: &[u8], pos: &mut usize) -> Result<u32> {
    if data.len().saturating_sub(*pos) < 4 {
        bail!("truncated u32");
    }
    let v = u32::from_be_bytes(data[*pos..*pos + 4].try_into().unwrap());
    *pos += 4;
    Ok(v)
}

fn put_string(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
}

async fn read_frame<S: AsyncReadExt + Unpin>(stream: &mut S) -> Result<Vec<u8>> {
    let len = stream.read_u32().await.context("read agent frame length")? as usize;
    if len == 0 || len > MAX_FRAME {
        bail!("invalid agent frame length {len}");
    }
    let mut buf = vec![0u8; len];
    stream
        .read_exact(&mut buf)
        .await
        .context("read agent frame body")?;
    Ok(buf)
}

async fn write_frame<S: AsyncWriteExt + Unpin>(stream: &mut S, payload: &[u8]) -> Result<()> {
    if payload.is_empty() || payload.len() > MAX_FRAME {
        bail!("invalid agent response length");
    }
    stream.write_u32(payload.len() as u32).await?;
    stream.write_all(payload).await?;
    stream.flush().await?;
    Ok(())
}

#[derive(Clone)]
struct StoredKey {
    private: PrivateKey,
    blob: Vec<u8>,
    comment: String,
}

fn public_blob(key: &PrivateKey) -> Result<Vec<u8>> {
    key.public_key()
        .to_bytes()
        .map_err(|e| anyhow!("encode public key: {e}"))
}

fn key_from_identity_message(body: &[u8]) -> Result<StoredKey> {
    let mut pos = 0usize;
    let key_type = String::from_utf8(read_string(body, &mut pos)?)?;
    match key_type.as_str() {
        "ssh-ed25519" => {
            let pubkey = read_string(body, &mut pos)?;
            let privkey = read_string(body, &mut pos)?;
            let comment = String::from_utf8_lossy(&read_string(body, &mut pos)?).into_owned();
            if pubkey.len() != 32 || privkey.len() != 64 {
                bail!("invalid ed25519 identity lengths");
            }
            if &privkey[32..] != pubkey.as_slice() {
                bail!("ed25519 public half mismatch");
            }
            let seed: [u8; 32] = privkey[..32].try_into().unwrap();
            let public = ssh_key::public::Ed25519PublicKey(pubkey.try_into().unwrap());
            let kp = Ed25519Keypair {
                public,
                private: Ed25519PrivateKey::from_bytes(&seed),
            };
            let key = PrivateKey::new(KeypairData::Ed25519(kp), comment)?;
            Ok(StoredKey {
                comment: key.comment().to_string(),
                blob: public_blob(&key)?,
                private: key,
            })
        }
        "ssh-rsa" => {
            let n = read_string(body, &mut pos)?;
            let e = read_string(body, &mut pos)?;
            let d = read_string(body, &mut pos)?;
            let iqmp = read_string(body, &mut pos)?;
            let p = read_string(body, &mut pos)?;
            let q = read_string(body, &mut pos)?;
            let comment = String::from_utf8_lossy(&read_string(body, &mut pos)?).into_owned();
            let kp = RsaKeypair {
                public: ssh_key::public::RsaPublicKey {
                    e: Mpint::from_bytes(&e)?,
                    n: Mpint::from_bytes(&n)?,
                },
                private: RsaPrivateKey {
                    d: Mpint::from_bytes(&d)?,
                    iqmp: Mpint::from_bytes(&iqmp)?,
                    p: Mpint::from_bytes(&p)?,
                    q: Mpint::from_bytes(&q)?,
                },
            };
            let key = PrivateKey::new(KeypairData::Rsa(kp), comment)?;
            Ok(StoredKey {
                comment: key.comment().to_string(),
                blob: public_blob(&key)?,
                private: key,
            })
        }
        other => bail!("unsupported identity type for agent add: {other}"),
    }
}

fn encode_add_identity(key: &PrivateKey, constrained: bool) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    body.push(if constrained {
        SSH_AGENTC_ADD_ID_CONSTRAINED
    } else {
        SSH_AGENTC_ADD_IDENTITY
    });
    match key.key_data() {
        KeypairData::Ed25519(kp) => {
            let mut privkey = [0u8; 64];
            privkey[..32].copy_from_slice(&kp.private.to_bytes());
            privkey[32..].copy_from_slice(&kp.public.0);
            put_string(&mut body, b"ssh-ed25519");
            put_string(&mut body, &kp.public.0);
            put_string(&mut body, &privkey);
        }
        KeypairData::Rsa(kp) => {
            put_string(&mut body, b"ssh-rsa");
            put_string(&mut body, kp.public.n.as_bytes());
            put_string(&mut body, kp.public.e.as_bytes());
            put_string(&mut body, kp.private.d.as_bytes());
            put_string(&mut body, kp.private.iqmp.as_bytes());
            put_string(&mut body, kp.private.p.as_bytes());
            put_string(&mut body, kp.private.q.as_bytes());
        }
        other => bail!(
            "unsupported key type for agent add: {}",
            other.algorithm()?.as_str()
        ),
    }
    put_string(&mut body, key.comment().as_bytes());
    Ok(body)
}

async fn handle_identity_request(
    req_type: u8,
    body: &[u8],
    keys: &Arc<RwLock<Vec<StoredKey>>>,
) -> Vec<u8> {
    let mut reply = Vec::new();
    match req_type {
        SSH_AGENTC_REQUEST_IDENTITIES => {
            let list = keys.read().await;
            reply.push(SSH_AGENT_IDENTITIES_ANSWER);
            reply.extend_from_slice(&(list.len() as u32).to_be_bytes());
            for k in list.iter() {
                put_string(&mut reply, &k.blob);
                put_string(&mut reply, k.comment.as_bytes());
            }
        }
        SSH_AGENTC_SIGN_REQUEST => {
            let outcome = async {
                let mut pos = 0usize;
                let blob = read_string(body, &mut pos)?;
                let data = read_string(body, &mut pos)?;
                let flags = read_u32(body, &mut pos)?;
                let list = keys.read().await;
                let found = list
                    .iter()
                    .find(|k| k.blob == blob)
                    .ok_or_else(|| anyhow!("key not found"))?;
                let is_rsa = matches!(found.private.key_data(), KeypairData::Rsa(_));
                if is_rsa && (flags & 0x04) == 0 && (flags & 0x02) != 0 {
                    bail!("RSA-SHA2-256 signing flags not supported by this agent build");
                }
                let sig = found
                    .private
                    .try_sign(&data)
                    .map_err(|e| anyhow!("sign failed: {e}"))?;
                let alg = if is_rsa {
                    "rsa-sha2-512".to_string()
                } else {
                    sig.algorithm().as_str().to_string()
                };
                let mut sig_blob = Vec::new();
                put_string(&mut sig_blob, alg.as_bytes());
                put_string(&mut sig_blob, sig.as_bytes());
                let mut out = vec![SSH_AGENT_SIGN_RESPONSE];
                put_string(&mut out, &sig_blob);
                Ok::<Vec<u8>, anyhow::Error>(out)
            }
            .await;
            reply = outcome.unwrap_or_else(|_| vec![SSH_AGENT_FAILURE]);
        }
        SSH_AGENTC_ADD_IDENTITY | SSH_AGENTC_ADD_ID_CONSTRAINED => {
            reply = match key_from_identity_message(body) {
                Ok(key) => {
                    let mut list = keys.write().await;
                    let blob = key.blob.clone();
                    list.retain(|k| k.blob != blob);
                    list.push(key);
                    vec![SSH_AGENT_SUCCESS]
                }
                Err(_) => vec![SSH_AGENT_FAILURE],
            };
        }
        SSH_AGENTC_REMOVE_IDENTITY => {
            let mut pos = 0usize;
            reply = match read_string(body, &mut pos) {
                Ok(blob) => {
                    let mut list = keys.write().await;
                    let before = list.len();
                    list.retain(|k| k.blob != blob);
                    if list.len() != before {
                        vec![SSH_AGENT_SUCCESS]
                    } else {
                        vec![SSH_AGENT_FAILURE]
                    }
                }
                Err(_) => vec![SSH_AGENT_FAILURE],
            };
        }
        SSH_AGENTC_REMOVE_ALL_IDENTITIES => {
            keys.write().await.clear();
            reply = vec![SSH_AGENT_SUCCESS];
        }
        SSH_AGENTC_LOCK | SSH_AGENTC_UNLOCK => reply = vec![SSH_AGENT_FAILURE],
        _ => reply = vec![SSH_AGENT_FAILURE],
    }
    reply
}

pub async fn serve(socket: &str, initial_keys: Vec<PrivateKey>) -> Result<()> {
    let name = if GenericNamespaced::is_supported() {
        socket
            .to_ns_name::<GenericNamespaced>()
            .map_err(|e| anyhow!("bad agent socket name: {e}"))?
    } else {
        socket
            .to_fs_name::<GenericFilePath>()
            .map_err(|e| anyhow!("bad agent socket path: {e}"))?
    };
    let listener = ListenerOptions::new()
        .name(name)
        .create_tokio()
        .context("bind agent socket")?;
    let mut store = Vec::new();
    for key in initial_keys {
        store.push(StoredKey {
            blob: public_blob(&key)?,
            comment: key.comment().to_string(),
            private: key,
        });
    }
    let keys = Arc::new(RwLock::new(store));
    loop {
        let conn = listener.accept().await.context("accept agent connection")?;
        let keys = keys.clone();
        tokio::spawn(async move {
            let mut conn = conn;
            loop {
                let frame = match read_frame(&mut conn).await {
                    Ok(f) => f,
                    Err(_) => break,
                };
                let req_type = frame[0];
                let reply = handle_identity_request(req_type, &frame[1..], &keys).await;
                if write_frame(&mut conn, &reply).await.is_err() {
                    break;
                }
            }
        });
    }
}

async fn request(socket: &str, payload: &[u8]) -> Result<Vec<u8>> {
    let mut stream = connect_stream(socket).await?;
    write_frame(&mut stream, payload).await?;
    read_frame(&mut stream).await
}

pub async fn list_identities(socket: &str) -> Result<Vec<AgentIdentity>> {
    let reply = request(socket, &[SSH_AGENTC_REQUEST_IDENTITIES]).await?;
    if reply.first() != Some(&SSH_AGENT_IDENTITIES_ANSWER) {
        bail!("agent rejected identities request");
    }
    let mut pos = 1usize;
    let count = read_u32(&reply, &mut pos)? as usize;
    let mut out = Vec::with_capacity(count.min(1024));
    for _ in 0..count {
        let blob = read_string(&reply, &mut pos)?;
        let comment = String::from_utf8_lossy(&read_string(&reply, &mut pos)?).into_owned();
        let key_type = {
            let mut p = 0usize;
            String::from_utf8_lossy(&read_string(&blob, &mut p)?).into_owned()
        };
        out.push(AgentIdentity {
            key_type,
            blob,
            comment,
        });
    }
    Ok(out)
}

pub async fn add_identity(socket: &str, key: &PrivateKey) -> Result<()> {
    let payload = encode_add_identity(key, false)?;
    let reply = request(socket, &payload).await?;
    if reply.first() != Some(&SSH_AGENT_SUCCESS) {
        bail!("agent refused identity (only Ed25519/RSA unconstrained keys are supported)");
    }
    Ok(())
}

pub async fn remove_identity(socket: &str, blob: &[u8]) -> Result<()> {
    let mut payload = vec![SSH_AGENTC_REMOVE_IDENTITY];
    put_string(&mut payload, blob);
    let reply = request(socket, &payload).await?;
    if reply.first() != Some(&SSH_AGENT_SUCCESS) {
        bail!("agent refused remove_identity");
    }
    Ok(())
}

pub async fn remove_all(socket: &str) -> Result<()> {
    let reply = request(socket, &[SSH_AGENTC_REMOVE_ALL_IDENTITIES]).await?;
    if reply.first() != Some(&SSH_AGENT_SUCCESS) {
        bail!("agent refused remove_all");
    }
    Ok(())
}

pub async fn sign(socket: &str, blob: &[u8], data: &[u8], flags: u32) -> Result<Vec<u8>> {
    let mut payload = vec![SSH_AGENTC_SIGN_REQUEST];
    put_string(&mut payload, blob);
    put_string(&mut payload, data);
    payload.extend_from_slice(&flags.to_be_bytes());
    let reply = request(socket, &payload).await?;
    if reply.first() != Some(&SSH_AGENT_SIGN_RESPONSE) {
        bail!("agent refused sign request");
    }
    read_string(&reply, &mut 1usize)
}

pub fn load_key_file(path: &Path, passphrase: Option<&str>) -> Result<PrivateKey> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("read key {}", path.display()))?;
    crate::ppk::load_private_key_text(&text, passphrase).map_err(|e| anyhow!(e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use signature::Verifier as _;

    fn unique_socket() -> String {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = format!("tether-agent-test-{}-{nanos}", std::process::id());
        if GenericNamespaced::is_supported() {
            base
        } else {
            format!("/tmp/{base}.sock")
        }
    }

    #[tokio::test]
    async fn agent_add_list_sign_remove_roundtrip() {
        let socket = unique_socket();
        let key = crate::ppk::generate_key("ed25519", 0, "agent-test").unwrap();
        let pubkey = key.public_key().clone();
        let socket_for_server = socket.clone();
        let server = tokio::spawn(async move { serve(&socket_for_server, vec![]).await });
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        add_identity(&socket, &key).await.unwrap();
        let ids = list_identities(&socket).await.unwrap();
        assert_eq!(ids.len(), 1);
        assert_eq!(ids[0].comment, "agent-test");
        assert_eq!(ids[0].key_type, "ssh-ed25519");
        let data = b"sign me";
        let sig_blob = sign(&socket, &ids[0].blob, data, 0).await.unwrap();
        let mut pos = 0usize;
        let alg = read_string(&sig_blob, &mut pos).unwrap();
        let sig_bytes = read_string(&sig_blob, &mut pos).unwrap();
        assert_eq!(alg, b"ssh-ed25519");
        let sig = ssh_key::Signature::new(ssh_key::Algorithm::Ed25519, sig_bytes).unwrap();
        <ssh_key::PublicKey as signature::Verifier<ssh_key::Signature>>::verify(
            &pubkey, data, &sig,
        )
        .unwrap();
        remove_identity(&socket, &ids[0].blob).await.unwrap();
        assert!(list_identities(&socket).await.unwrap().is_empty());
        server.abort();
    }
}
