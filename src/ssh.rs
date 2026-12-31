use crate::agent;
use crate::config::{Protocol, SessionProfile, TunnelKind, TunnelProfile};
use crate::known_hosts::{HostKeyStatus, KnownHosts};
use crate::telnet::TelnetFilter;
use anyhow::{anyhow, bail, Context, Result};
use russh::client;
use russh::keys::agent::client::AgentClient;
use russh::keys::{decode_secret_key, HashAlg, PrivateKeyWithHashAlg};
use russh::{Channel, ChannelMsg, Disconnect};
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::OpenFlags;
use std::collections::HashMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{Child, ChildStdin, ChildStdout, Command as ProcessCommand};
use tokio::sync::mpsc::UnboundedReceiver;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostKeyMode {
    Strict,
    TrustOnFirstUse,
    Insecure,
    Pinned(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyboardPrompt {
    pub text: String,
    pub echo: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyboardChallenge {
    pub name: String,
    pub instructions: String,
    pub prompts: Vec<KeyboardPrompt>,
}

type KeyboardFuture = Pin<Box<dyn Future<Output = Option<Vec<String>>> + Send>>;

#[derive(Clone)]
pub struct KeyboardHandler {
    handler: Arc<dyn Fn(KeyboardChallenge) -> KeyboardFuture + Send + Sync>,
}

impl std::fmt::Debug for KeyboardHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KeyboardHandler")
    }
}

impl KeyboardHandler {
    pub fn new<F, Fut>(handler: F) -> Self
    where
        F: Fn(KeyboardChallenge) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Option<Vec<String>>> + Send + 'static,
    {
        Self {
            handler: Arc::new(move |challenge| Box::pin(handler(challenge))),
        }
    }

    pub async fn ask(&self, challenge: KeyboardChallenge) -> Option<Vec<String>> {
        (self.handler)(challenge).await
    }
}

#[derive(Clone, Debug)]
pub struct ConnectOptions {
    pub host_key_mode: HostKeyMode,
    pub known_hosts: PathBuf,
    pub password: Option<String>,
    pub key_passphrase: Option<String>,
    pub agent_socket: Option<String>,
    pub share_name: Option<String>,
    pub keyboard: Option<KeyboardHandler>,
}

impl Default for ConnectOptions {
    fn default() -> Self {
        Self {
            host_key_mode: HostKeyMode::TrustOnFirstUse,
            known_hosts: KnownHosts::default_path(),
            password: None,
            key_passphrase: None,
            agent_socket: Some(agent::default_socket_name()),
            share_name: None,
            keyboard: None,
        }
    }
}

#[derive(Clone, Debug)]
pub enum WorkerEvent {
    Data(Vec<u8>),
    Title(String),
    Status(String),
    Error(String),
    Closed(Option<u32>),
}

pub type EventSink = Arc<dyn Fn(WorkerEvent) + Send + Sync>;

#[derive(Debug)]
pub enum SessionCommand {
    Input(Vec<u8>),
    Resize(u16, u16),
    Eof,
    Close,
}

#[derive(Clone)]
pub struct ClientHandler {
    pub host: String,
    pub port: u16,
    pub known_hosts: PathBuf,
    pub mode: HostKeyMode,
    pub host_key_error: Arc<Mutex<Option<String>>>,
    pub remote_forwards: Arc<Mutex<HashMap<u32, (String, u16)>>>,
    pub proxy_session: Option<Arc<client::Handle<ClientHandler>>>,
    pub agent_socket: Option<String>,
    pub x11_target: Option<(String, u16)>,
}

struct CommandStream {
    stdin: Option<ChildStdin>,
    stdout: Option<ChildStdout>,
    child: Child,
}

impl Unpin for CommandStream {}

impl Drop for CommandStream {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
    }
}

impl AsyncRead for CommandStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.stdout.as_mut() {
            Some(stdout) => Pin::new(stdout).poll_read(cx, buf),
            None => Poll::Ready(Ok(())),
        }
    }
}

impl AsyncWrite for CommandStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.stdin.as_mut() {
            Some(stdin) => Pin::new(stdin).poll_write(cx, buf),
            None => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "proxy command stdin closed",
            ))),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        match self.stdin.as_mut() {
            Some(stdin) => Pin::new(stdin).poll_flush(cx),
            None => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.stdin.as_mut() {
            Some(stdin) => Pin::new(stdin).poll_shutdown(cx),
            None => Poll::Ready(Ok(())),
        }
    }
}

/// Expand OpenSSH ProxyCommand tokens: `%h` host, `%p` port, `%r` remote user, `%%`.
/// The host and user are refused if they contain characters a shell would interpret,
/// so a hostile host name cannot run commands (as in OpenSSH's CVE-2023-51385 fix).
fn expand_proxy_command(command: &str, host: &str, port: u16, user: &str) -> Result<String> {
    fn shell_safe(value: &str) -> bool {
        value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '[' | ']' | '@'))
    }
    let mut out = String::with_capacity(command.len());
    let mut chars = command.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('h') => {
                if !shell_safe(host) {
                    bail!("refusing to put host name {host:?} into ProxyCommand");
                }
                out.push_str(host);
            }
            Some('p') => out.push_str(&port.to_string()),
            Some('r') => {
                if !shell_safe(user) {
                    bail!("refusing to put user name {user:?} into ProxyCommand");
                }
                out.push_str(user);
            }
            Some('%') => out.push('%'),
            Some(other) => bail!("unsupported ProxyCommand token %{other} (use %h, %p, %r or %%)"),
            None => bail!("ProxyCommand ends with a lone %"),
        }
    }
    Ok(out)
}

fn spawn_proxy_command(command: &str) -> Result<CommandStream> {
    let mut process = if cfg!(windows) {
        let mut c = ProcessCommand::new("cmd");
        c.args(["/C", command]);
        c
    } else {
        let mut c = ProcessCommand::new("sh");
        c.args(["-c", command]);
        c
    };
    #[cfg(windows)]
    {
        process.creation_flags(0x0800_0000);
    }
    let mut child = process
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::inherit())
        .spawn()
        .with_context(|| format!("spawn ProxyCommand: {command}"))?;
    let stdin = child.stdin.take();
    let stdout = child.stdout.take();
    Ok(CommandStream {
        stdin,
        stdout,
        child,
    })
}

fn parse_proxy_hops(value: Option<&str>) -> Vec<String> {
    value
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"))
        .map(str::to_string)
        .collect()
}

fn parse_jump_hop(hop: &str, default_user: &str, default_port: u16) -> (String, String, u16) {
    let (user, host_port) = match hop.split_once('@') {
        Some((user, rest)) => (user.to_string(), rest),
        None => (default_user.to_string(), hop),
    };
    let (host, port) = match host_port.rsplit_once(':') {
        Some((host, port)) if port.parse::<u16>().is_ok() => (
            host.to_string(),
            port.parse::<u16>().unwrap_or(default_port),
        ),
        _ => (host_port.to_string(), default_port),
    };
    (user, host, port)
}

fn normalize_fp(fp: &str) -> String {
    fp.trim()
        .trim_start_matches("SHA256:")
        .trim_end_matches('=')
        .to_string()
}

fn host_key_status_for_openssh(
    kh: &KnownHosts,
    host: &str,
    port: u16,
    openssh: &str,
) -> HostKeyStatus {
    let mut parts = openssh.split_whitespace();
    let key_type = parts.next().unwrap_or_default();
    let key_blob = parts.next().unwrap_or_default();
    if key_type.ends_with("-cert-v01@openssh.com") {
        kh.check_certificate(host, port, openssh)
    } else {
        kh.check(host, port, key_type, key_blob)
    }
}

/// Why a host key that is not an exact match is refused, in words for the user.
fn host_key_refusal(
    status: &HostKeyStatus,
    field: &str,
    known_hosts: &Path,
    key_type: &str,
    display_fp: &str,
) -> String {
    let file = known_hosts.display();
    match status {
        HostKeyStatus::Mismatch { expected, line } => format!(
            "HOST KEY CHANGED for {field} at {file}:{}. Expected {}. Got {display_fp}",
            line.unwrap_or(0),
            expected.join(" | ")
        ),
        HostKeyStatus::OtherKeyTypes { known, line } => format!(
            "{field} offered a {key_type} host key ({display_fp}), but {file}:{} only records other key types ({}). \
             This can mean someone is intercepting the connection. Check the fingerprint with the server's owner, \
             then add it to {file} or pin it explicitly",
            line.unwrap_or(0),
            known
                .iter()
                .map(|k| k.split_whitespace().next().unwrap_or(""))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        HostKeyStatus::Revoked { line } => format!(
            "host key {display_fp} for {field} is marked @revoked in {file}:{line}; refusing to connect"
        ),
        HostKeyStatus::Match { .. } | HostKeyStatus::Unknown => {
            format!("unexpected host key state for {field}")
        }
    }
}

impl client::Handler for ClientHandler {
    type Error = anyhow::Error;

    async fn check_server_key(
        &mut self,
        key: &russh::keys::PublicKey,
    ) -> Result<bool, Self::Error> {
        let openssh = key
            .to_openssh()
            .map_err(|e| anyhow!("encode server key: {e}"))?;
        let mut parts = openssh.split_whitespace();
        let key_type = parts.next().unwrap_or_default();
        let key_blob = parts.next().unwrap_or_default();
        let display_fp = key.fingerprint(HashAlg::Sha256).to_string();
        let field = KnownHosts::host_field(&self.host, self.port);
        let check_status = |kh: &KnownHosts| -> HostKeyStatus {
            host_key_status_for_openssh(kh, &self.host, self.port, &openssh)
        };
        match &self.mode {
            HostKeyMode::Insecure => Ok(true),
            HostKeyMode::Pinned(expected) => {
                if normalize_fp(expected) == normalize_fp(&display_fp) {
                    Ok(true)
                } else {
                    let msg = format!(
                        "host key fingerprint mismatch for {field}: expected {expected}, got {display_fp}"
                    );
                    *self.host_key_error.lock().unwrap() = Some(msg.clone());
                    Err(anyhow!(msg))
                }
            }
            HostKeyMode::Strict => {
                let kh = KnownHosts::new(&self.known_hosts);
                match check_status(&kh) {
                    HostKeyStatus::Match { .. } => Ok(true),
                    HostKeyStatus::Unknown => {
                        let msg = format!(
                            "unknown host key for {field} ({display_fp}); add it to {} or pin it explicitly",
                            self.known_hosts.display()
                        );
                        *self.host_key_error.lock().unwrap() = Some(msg.clone());
                        Err(anyhow!(msg))
                    }
                    other => {
                        let msg = host_key_refusal(&other, &field, &self.known_hosts, key_type, &display_fp);
                        *self.host_key_error.lock().unwrap() = Some(msg.clone());
                        Err(anyhow!(msg))
                    }
                }
            }
            HostKeyMode::TrustOnFirstUse => {
                let kh = KnownHosts::new(&self.known_hosts);
                match check_status(&kh) {
                    HostKeyStatus::Match { .. } => Ok(true),
                    HostKeyStatus::Unknown => {
                        kh.append(&field, key_type, key_blob, "tether tofu")
                            .map_err(|e| {
                                anyhow!("cannot write {}: {e}", self.known_hosts.display())
                            })?;
                        Ok(true)
                    }
                    other => {
                        let msg = host_key_refusal(&other, &field, &self.known_hosts, key_type, &display_fp);
                        *self.host_key_error.lock().unwrap() = Some(msg.clone());
                        Err(anyhow!(msg))
                    }
                }
            }
        }
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: Channel<russh::client::Msg>,
        _connected_address: &str,
        connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        let dest = self
            .remote_forwards
            .lock()
            .unwrap()
            .get(&connected_port)
            .cloned();
        if let Some((host, port)) = dest {
            tokio::spawn(async move {
                match TcpStream::connect((host.as_str(), port)).await {
                    Ok(stream) => {
                        let _ = bridge_channel(channel, stream).await;
                    }
                    Err(_) => {
                        let _ = channel.close().await;
                    }
                }
            });
        } else {
            let _ = channel.close().await;
        }
        Ok(())
    }

    async fn server_channel_open_agent_forward(
        &mut self,
        channel: Channel<russh::client::Msg>,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        let Some(socket) = self.agent_socket.clone() else {
            let _ = channel.close().await;
            return Ok(());
        };
        tokio::spawn(async move {
            match agent::connect_agent_stream(&socket).await {
                Ok(mut agent_stream) => {
                    let mut channel_stream = channel.into_stream();
                    let _ =
                        tokio::io::copy_bidirectional(&mut channel_stream, &mut agent_stream).await;
                }
                Err(_) => {
                    let _ = channel.close().await;
                }
            }
        });
        Ok(())
    }

    async fn server_channel_open_x11(
        &mut self,
        channel: Channel<russh::client::Msg>,
        _originator_address: &str,
        _originator_port: u32,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        let Some((host, port)) = self.x11_target.clone() else {
            let _ = channel.close().await;
            return Ok(());
        };
        tokio::spawn(async move {
            match TcpStream::connect((host.as_str(), port)).await {
                Ok(stream) => {
                    let _ = bridge_channel(channel, stream).await;
                }
                Err(_) => {
                    let _ = channel.close().await;
                }
            }
        });
        Ok(())
    }
}

async fn to_russh_key(key: &ssh_key::PrivateKey) -> Result<Arc<russh::keys::PrivateKey>> {
    use ssh_key::LineEnding;
    let pem = key
        .to_openssh(LineEnding::LF)
        .map_err(|e| anyhow!("encode private key: {e}"))?;
    let decoded = decode_secret_key(&pem, None).map_err(|e| anyhow!("russh rejected key: {e}"))?;
    Ok(Arc::new(decoded))
}

async fn try_publickey(
    session: &mut client::Handle<ClientHandler>,
    user: &str,
    key: &ssh_key::PrivateKey,
    certificate: Option<&Path>,
) -> Result<bool> {
    let rk = to_russh_key(key).await?;
    if let Some(cert_path) = certificate {
        let cert = russh::keys::load_openssh_certificate(cert_path)
            .map_err(|e| anyhow!("load SSH certificate {}: {e}", cert_path.display()))?;
        let res = session.authenticate_openssh_cert(user, rk, cert).await?;
        return Ok(res.success());
    }
    let hash = session.best_supported_rsa_hash().await?.flatten();
    let res = session
        .authenticate_publickey(user, PrivateKeyWithHashAlg::new(rk, hash))
        .await?;
    Ok(res.success())
}

async fn try_agent_auth(
    session: &mut client::Handle<ClientHandler>,
    user: &str,
    socket: &str,
) -> Result<bool> {
    let stream = agent::connect_agent_stream(socket).await?;
    let mut client = AgentClient::connect(stream);
    let identities = client
        .request_identities()
        .await
        .map_err(|e| anyhow!("agent identities: {e}"))?;
    if identities.is_empty() {
        return Ok(false);
    }
    let hash = session.best_supported_rsa_hash().await?.flatten();
    for pk in identities {
        let key_hash = if pk.algorithm().is_rsa() { hash } else { None };
        match session
            .authenticate_publickey_with(user, pk, key_hash, &mut client)
            .await
        {
            Ok(res) if res.success() => return Ok(true),
            Ok(_) => continue,
            Err(e) => return Err(anyhow!("agent auth failed: {e}")),
        }
    }
    Ok(false)
}

async fn connect_authenticated(
    profile: &SessionProfile,
    opts: &ConnectOptions,
    remote_forwards: Arc<Mutex<HashMap<u32, (String, u16)>>>,
) -> Result<Arc<client::Handle<ClientHandler>>> {
    if profile.protocol != Protocol::Ssh {
        bail!("SSH requested for non-SSH protocol {:?}", profile.protocol);
    }
    if profile.host.trim().is_empty() {
        bail!("host is empty");
    }
    let host_key_error = Arc::new(Mutex::new(None::<String>));
    let x11_target = if profile.x11_forward {
        Some({
            let target = crate::x11::local_display()
                .ok_or_else(|| anyhow!("X11 forwarding requested but DISPLAY is not set"))?;
            (target.host, target.port)
        })
    } else {
        None
    };
    let port = if profile.port == 0 { 22 } else { profile.port };
    let mut handler = ClientHandler {
        host: profile.host.clone(),
        port,
        known_hosts: opts.known_hosts.clone(),
        mode: opts.host_key_mode.clone(),
        host_key_error: host_key_error.clone(),
        remote_forwards,
        proxy_session: None,
        agent_socket: if profile.agent_forward {
            Some(
                opts.agent_socket
                    .clone()
                    .unwrap_or_else(agent::default_socket_name),
            )
        } else {
            None
        },
        x11_target,
    };
    let config = client_config(profile);
    let proxy_command = profile
        .proxy_command
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let hops = parse_proxy_hops(profile.proxy_jump.as_deref());
    let result = if let Some(command) = proxy_command {
        let command = expand_proxy_command(command, &profile.host, profile.port, &profile.username)?;
        let stream = spawn_proxy_command(&command)?;
        client::connect_stream(Arc::new(config), stream, handler.clone()).await
    } else if let Some(last_hop) = hops.last() {
        let (hop_user, hop_host, hop_port) = parse_jump_hop(last_hop, &profile.username, 22);
        let mut hop_profile = profile.clone();
        hop_profile.host = hop_host;
        hop_profile.port = hop_port;
        hop_profile.username = hop_user;
        hop_profile.proxy_jump = if hops.len() > 1 {
            Some(hops[..hops.len() - 1].join(","))
        } else {
            None
        };
        hop_profile.proxy_command = None;
        hop_profile.agent_forward = false;
        hop_profile.x11_forward = false;
        let mut hop_opts = opts.clone();
        hop_opts.share_name = None;
        let hop_session = Box::pin(connect_authenticated(
            &hop_profile,
            &hop_opts,
            Arc::new(Mutex::new(HashMap::new())),
        ))
        .await?;
        let channel = hop_session
            .channel_open_direct_tcpip(profile.host.clone(), port as u32, "127.0.0.1", 0)
            .await
            .with_context(|| format!("open jump channel via {last_hop}"))?;
        let stream = channel.into_stream();
        handler.proxy_session = Some(hop_session.clone());
        client::connect_stream(Arc::new(config), stream, handler.clone()).await
    } else {
        client::connect(
            Arc::new(config),
            (profile.host.as_str(), port),
            handler.clone(),
        )
        .await
    };
    let mut session = match result {
        Ok(session) => session,
        Err(e) => {
            if let Some(msg) = host_key_error.lock().unwrap().clone() {
                bail!(msg);
            }
            return Err(anyhow!(
                "SSH connect to {}:{} failed: {e}",
                profile.host,
                port
            ));
        }
    };
    authenticate_session(&mut session, profile, opts).await?;
    let session = Arc::new(session);
    if let Some(name) = opts.share_name.as_deref() {
        crate::share::start(name, session.clone()).await?;
    }
    Ok(session)
}

/// russh client settings for a profile: keepalives and compression come from
/// the saved session instead of russh's defaults.
pub(crate) fn client_config(profile: &SessionProfile) -> client::Config {
    let mut preferred = russh::Preferred::default();
    if profile.compression {
        preferred.compression = std::borrow::Cow::Borrowed(&[
            russh::compression::ZLIB_LEGACY,
            russh::compression::ZLIB,
            russh::compression::NONE,
        ]);
    }
    client::Config {
        nodelay: true,
        keepalive_interval: (profile.keepalive_secs > 0)
            .then(|| std::time::Duration::from_secs(profile.keepalive_secs)),
        keepalive_max: 3,
        preferred,
        ..Default::default()
    }
}

/// The user name to log in as when the profile leaves it empty: the local
/// account name, as PuTTY and OpenSSH do, rather than `root`.
pub(crate) fn default_login_user() -> String {
    ["USER", "USERNAME", "LOGNAME"]
        .iter()
        .filter_map(|k| std::env::var(k).ok())
        .map(|v| v.trim().to_string())
        .find(|v| !v.is_empty())
        .unwrap_or_else(|| "root".to_string())
}

async fn authenticate_session(
    session: &mut client::Handle<ClientHandler>,
    profile: &SessionProfile,
    opts: &ConnectOptions,
) -> Result<()> {
    let fallback_user;
    let user = if profile.username.is_empty() {
        fallback_user = default_login_user();
        fallback_user.as_str()
    } else {
        profile.username.as_str()
    };
    let mut errors: Vec<String> = Vec::new();
    let mut authed = false;
    match profile.auth {
        crate::config::AuthMethod::PublicKey => {
            if let Some(path) = &profile.key_path {
                match load_private_key(
                    std::fs::read_to_string(path).unwrap_or_default(),
                    opts.key_passphrase.as_deref(),
                    path,
                ) {
                    Ok(key) => match try_publickey(
                        session,
                        user,
                        &key,
                        profile.certificate_path.as_deref(),
                    )
                    .await
                    {
                        Ok(true) => authed = true,
                        Ok(false) => {
                            errors.push(format!("public key rejected: {}", path.display()))
                        }
                        Err(e) => errors.push(format!("public key error: {e}")),
                    },
                    Err(e) => errors.push(format!("cannot load key {}: {e}", path.display())),
                }
            } else {
                errors.push("public key auth selected but no key path configured".into());
            }
            if !authed {
                authed = try_password(session, user, opts.password.as_deref(), &mut errors).await;
            }
        }
        crate::config::AuthMethod::Agent => {
            let socket = opts
                .agent_socket
                .clone()
                .unwrap_or_else(agent::default_socket_name);
            match try_agent_auth(session, user, &socket).await {
                Ok(true) => authed = true,
                Ok(false) => errors.push(format!("agent {socket} has no accepted identities")),
                Err(e) => errors.push(format!("agent auth error: {e}")),
            }
            if !authed && profile.key_path.is_some() {
                if let Some(path) = &profile.key_path {
                    if let Ok(text) = std::fs::read_to_string(path) {
                        if let Ok(key) =
                            load_private_key(text, opts.key_passphrase.as_deref(), path)
                        {
                            if let Ok(true) = try_publickey(
                                session,
                                user,
                                &key,
                                profile.certificate_path.as_deref(),
                            )
                            .await
                            {
                                authed = true;
                            }
                        }
                    }
                }
            }
            if !authed {
                authed = try_password(session, user, opts.password.as_deref(), &mut errors).await;
            }
        }
        crate::config::AuthMethod::Password => {
            authed = try_password(session, user, opts.password.as_deref(), &mut errors).await;
            if !authed {
                if let Some(path) = &profile.key_path {
                    if let Ok(text) = std::fs::read_to_string(path) {
                        if let Ok(key) =
                            load_private_key(text, opts.key_passphrase.as_deref(), path)
                        {
                            if let Ok(true) = try_publickey(
                                session,
                                user,
                                &key,
                                profile.certificate_path.as_deref(),
                            )
                            .await
                            {
                                authed = true;
                            }
                        }
                    }
                }
            }
        }
        crate::config::AuthMethod::None => {
            let res = session.authenticate_none(user).await?;
            authed = res.success();
            if !authed {
                errors.push("none authentication rejected".into());
            }
        }
    }
    if !authed && !matches!(profile.auth, crate::config::AuthMethod::None) {
        authed = try_keyboard_interactive(session, user, opts, &mut errors).await;
    }
    if !authed {
        bail!(
            "SSH authentication failed for {user}@{}: {}",
            profile.host,
            errors.join("; ")
        );
    }
    Ok(())
}

fn keyboard_answers(
    prompts: &[russh::client::Prompt],
    user: &str,
    password: Option<&str>,
) -> Option<Vec<String>> {
    let mut answers = Vec::with_capacity(prompts.len());
    for prompt in prompts {
        let text = prompt.prompt.to_ascii_lowercase();
        if !prompt.echo {
            answers.push(password?.to_string());
        } else if text.contains("user") || text.contains("login") || text.contains("name") {
            answers.push(user.to_string());
        } else {
            answers.push(String::new());
        }
    }
    Some(answers)
}

async fn try_keyboard_interactive(
    session: &mut client::Handle<ClientHandler>,
    user: &str,
    opts: &ConnectOptions,
    errors: &mut Vec<String>,
) -> bool {
    let mut response = match session
        .authenticate_keyboard_interactive_start(user, None::<String>)
        .await
    {
        Ok(response) => response,
        Err(e) => {
            errors.push(format!("keyboard-interactive error: {e}"));
            return false;
        }
    };
    for _ in 0..8 {
        match response {
            russh::client::KeyboardInteractiveAuthResponse::Success => return true,
            russh::client::KeyboardInteractiveAuthResponse::Failure { .. } => {
                errors.push("keyboard-interactive authentication rejected".into());
                return false;
            }
            russh::client::KeyboardInteractiveAuthResponse::InfoRequest {
                name,
                instructions,
                prompts,
            } => {
                let answers = if prompts.is_empty() {
                    Vec::new()
                } else if let Some(handler) = &opts.keyboard {
                    let challenge = KeyboardChallenge {
                        name: name.clone(),
                        instructions: instructions.clone(),
                        prompts: prompts
                            .iter()
                            .map(|prompt| KeyboardPrompt {
                                text: prompt.prompt.clone(),
                                echo: prompt.echo,
                            })
                            .collect(),
                    };
                    match handler.ask(challenge).await {
                        Some(answers) if answers.len() == prompts.len() => answers,
                        Some(_) => {
                            errors.push(
                                "keyboard-interactive handler returned wrong answer count".into(),
                            );
                            return false;
                        }
                        None => {
                            errors.push("keyboard-interactive prompt cancelled".into());
                            return false;
                        }
                    }
                } else {
                    match keyboard_answers(&prompts, user, opts.password.as_deref()) {
                        Some(answers) => answers,
                        None => {
                            errors.push("keyboard-interactive prompt requires a password".into());
                            return false;
                        }
                    }
                };
                response = match session
                    .authenticate_keyboard_interactive_respond(answers)
                    .await
                {
                    Ok(response) => response,
                    Err(e) => {
                        errors.push(format!("keyboard-interactive response error: {e}"));
                        return false;
                    }
                };
            }
        }
    }
    errors.push("keyboard-interactive authentication did not finish".into());
    false
}
async fn try_password(
    session: &mut client::Handle<ClientHandler>,
    user: &str,
    password: Option<&str>,
    errors: &mut Vec<String>,
) -> bool {
    if let Some(pw) = password {
        match session.authenticate_password(user, pw).await {
            Ok(res) if res.success() => return true,
            Ok(_) => errors.push("password authentication rejected".into()),
            Err(e) => errors.push(format!("password auth error: {e}")),
        }
    } else {
        errors.push("password required (use --password-file, --password-env, or prompt)".into());
    }
    false
}

fn load_private_key(
    text: String,
    passphrase: Option<&str>,
    path: &Path,
) -> Result<ssh_key::PrivateKey> {
    if text.trim().is_empty() {
        bail!("key file missing or empty");
    }
    crate::ppk::load_private_key_text(&text, passphrase)
        .map_err(|e| anyhow!("{}: {e}", path.display()))
}

fn sink_err(sink: &EventSink, msg: impl Into<String>) {
    sink(WorkerEvent::Error(msg.into()));
}

fn sink_status(sink: &EventSink, msg: impl Into<String>) {
    sink(WorkerEvent::Status(msg.into()));
}

pub async fn run_pty_session(
    profile: &SessionProfile,
    opts: &ConnectOptions,
    sink: EventSink,
    mut cmd_rx: UnboundedReceiver<SessionCommand>,
    cols: u16,
    rows: u16,
) -> Result<()> {
    let forwards = Arc::new(Mutex::new(HashMap::new()));
    let session = match connect_authenticated(profile, opts, forwards).await {
        Ok(s) => s,
        Err(e) => {
            sink_err(&sink, e.to_string());
            sink(WorkerEvent::Closed(None));
            return Err(e);
        }
    };
    sink_status(
        &sink,
        format!("connected to {}:{}", profile.host, profile.port),
    );
    let mut channel = session
        .channel_open_session()
        .await
        .context("open SSH session channel")?;
    if profile.agent_forward {
        channel
            .agent_forward(true)
            .await
            .context("request agent forwarding")?;
    }
    if profile.x11_forward {
        let request = crate::x11::local_request()?;
        channel
            .request_x11(
                false,
                false,
                request.protocol,
                request.cookie,
                request.screen,
            )
            .await
            .context("request X11 forwarding")?;
    }
    let term = if profile.terminal_type.trim().is_empty() {
        "xterm-256color"
    } else {
        profile.terminal_type.as_str()
    };
    channel
        .request_pty(false, term, cols as u32, rows as u32, 0, 0, &[])
        .await
        .context("request PTY")?;
    if let Some(cmd) = profile
        .startup_command
        .as_deref()
        .filter(|c| !c.trim().is_empty())
    {
        channel
            .exec(true, cmd)
            .await
            .context("exec startup command")?;
    } else {
        channel
            .request_shell(false)
            .await
            .context("request shell")?;
    }
    let mut exit_code: Option<u32> = None;
    loop {
        tokio::select! {
            cmd = cmd_rx.recv() => {
                match cmd {
                    Some(SessionCommand::Input(data)) => {
                        if let Err(e) = channel.data(&data[..]).await {
                            sink_err(&sink, format!("send failed: {e}"));
                            break;
                        }
                    }
                    Some(SessionCommand::Resize(c, r)) => {
                        let _ = channel.window_change(c as u32, r as u32, 0, 0).await;
                    }
                    Some(SessionCommand::Eof) => {
                        let _ = channel.eof().await;
                    }
                    Some(SessionCommand::Close) | None => {
                        let _ = channel.eof().await;
                        break;
                    }
                }
            }
            msg = channel.wait() => {
                match msg {
                    Some(ChannelMsg::Data { data }) => sink(WorkerEvent::Data(data.to_vec())),
                    Some(ChannelMsg::ExtendedData { data, .. }) => sink(WorkerEvent::Data(data.to_vec())),
                    Some(ChannelMsg::ExitStatus { exit_status }) => exit_code = Some(exit_status),
                    Some(ChannelMsg::ExitSignal { signal_name, .. }) => {
                        sink_status(&sink, format!("remote exit signal: {signal_name:?}"));
                    }
                    // OpenSSH sends EOF before exit-status, so keep reading
                    // until the channel closes to pick up the exit code.
                    Some(ChannelMsg::Eof) => {}
                    Some(ChannelMsg::Close) | None => break,
                    Some(_) => {}
                }
            }
        }
    }
    let _ = session
        .disconnect(Disconnect::ByApplication, "", "en")
        .await;
    sink(WorkerEvent::Closed(exit_code));
    Ok(())
}

pub async fn run_exec(
    profile: &SessionProfile,
    opts: &ConnectOptions,
    command: &str,
) -> Result<(u32, Vec<u8>, Vec<u8>)> {
    run_exec_with(profile, opts, command, false).await
}

/// Run one remote command. With `pty` set, a terminal is requested first,
/// like `plink -t` / `ssh -t`, so programs that need one (sudo, top) work.
pub async fn run_exec_with(
    profile: &SessionProfile,
    opts: &ConnectOptions,
    command: &str,
    pty: bool,
) -> Result<(u32, Vec<u8>, Vec<u8>)> {
    let forwards = Arc::new(Mutex::new(HashMap::new()));
    let session = connect_authenticated(profile, opts, forwards).await?;
    let mut channel = session
        .channel_open_session()
        .await
        .context("open SSH session channel")?;
    if profile.agent_forward {
        channel
            .agent_forward(true)
            .await
            .context("request agent forwarding")?;
    }
    if profile.x11_forward {
        let request = crate::x11::local_request()?;
        channel
            .request_x11(
                false,
                false,
                request.protocol,
                request.cookie,
                request.screen,
            )
            .await
            .context("request X11 forwarding")?;
    }
    if pty {
        channel
            .request_pty(
                false,
                &profile.terminal_type,
                u32::from(profile.cols),
                u32::from(profile.rows),
                0,
                0,
                &[],
            )
            .await
            .context("request pty")?;
    }
    channel
        .exec(true, command)
        .await
        .context("exec remote command")?;
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut code = 0u32;
    loop {
        match channel.wait().await {
            Some(ChannelMsg::Data { data }) => stdout.extend_from_slice(&data),
            Some(ChannelMsg::ExtendedData { data, .. }) => stderr.extend_from_slice(&data),
            Some(ChannelMsg::ExitStatus { exit_status }) => code = exit_status,
            // Exit status usually arrives after EOF; wait for the close.
            Some(ChannelMsg::Eof) => {}
            Some(ChannelMsg::Close) | None => break,
            Some(_) => {}
        }
    }
    let _ = session
        .disconnect(Disconnect::ByApplication, "", "en")
        .await;
    Ok((code, stdout, stderr))
}

pub(crate) fn split_shell_words(spec: &str) -> Result<Vec<String>> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    for ch in spec.chars() {
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            } else {
                current.push(ch);
            }
        } else if ch == '\'' || ch == '"' {
            quote = Some(ch);
        } else if ch.is_whitespace() {
            if !current.is_empty() {
                words.push(std::mem::take(&mut current));
            }
        } else {
            current.push(ch);
        }
    }
    if quote.is_some() {
        bail!("unterminated quote in local shell command");
    }
    if !current.is_empty() {
        words.push(current);
    }
    Ok(words)
}

fn local_shell_command(
    shell_spec: &str,
    startup_command: Option<&str>,
) -> Result<(String, Vec<String>)> {
    let spec = shell_spec.trim();
    let (program, mut args) = if spec.is_empty()
        || spec.eq_ignore_ascii_case("local")
        || spec.eq_ignore_ascii_case("default")
    {
        #[cfg(windows)]
        {
            (
                "powershell.exe".to_string(),
                vec!["-NoLogo".to_string(), "-NoProfile".to_string()],
            )
        }
        #[cfg(not(windows))]
        {
            let shell = std::env::var("SHELL").unwrap_or_else(|_| "sh".to_string());
            (shell, Vec::new())
        }
    } else if spec.eq_ignore_ascii_case("wsl") {
        (
            if cfg!(windows) { "wsl.exe" } else { "wsl" }.to_string(),
            Vec::new(),
        )
    } else if let Some(distro) = spec.strip_prefix("wsl:") {
        let distro = distro.trim();
        if distro.is_empty() {
            bail!("WSL distro name is empty");
        }
        (
            if cfg!(windows) { "wsl.exe" } else { "wsl" }.to_string(),
            vec!["-d".to_string(), distro.to_string()],
        )
    } else {
        let words = split_shell_words(spec)?;
        let Some((program, rest)) = words.split_first() else {
            bail!("local shell command is empty");
        };
        (program.clone(), rest.to_vec())
    };
    if let Some(command) = startup_command.map(str::trim).filter(|c| !c.is_empty()) {
        let lower = program.to_ascii_lowercase();
        if lower.contains("powershell") || lower.contains("pwsh") {
            args.push("-Command".into());
            args.push(command.to_string());
        } else if lower.ends_with("cmd") || lower.ends_with("cmd.exe") {
            args.push("/C".into());
            args.push(command.to_string());
        } else {
            args.push("-c".into());
            args.push(command.to_string());
        }
    }
    Ok((program, args))
}

async fn run_local_session(
    profile: &SessionProfile,
    sink: EventSink,
    mut cmd_rx: UnboundedReceiver<SessionCommand>,
) -> Result<()> {
    let (program, args) = local_shell_command(&profile.host, profile.startup_command.as_deref())?;
    let mut command = ProcessCommand::new(&program);
    command
        .args(&args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        command.creation_flags(0x0800_0000);
    }
    let mut child = command
        .spawn()
        .with_context(|| format!("spawn local shell {program}"))?;
    let mut stdin = child.stdin.take();
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow!("local shell stdout unavailable"))?;
    let mut stderr = child
        .stderr
        .take()
        .ok_or_else(|| anyhow!("local shell stderr unavailable"))?;
    sink_status(
        &sink,
        format!("local shell started: {} {}", program, args.join(" ")),
    );
    let (data_tx, mut data_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    let stdout_tx = data_tx.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 8192];
        loop {
            match stdout.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if stdout_tx.send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
            }
        }
    });
    let stderr_tx = data_tx.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 8192];
        loop {
            match stderr.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if stderr_tx.send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
            }
        }
    });
    drop(data_tx);
    loop {
        tokio::select! {
            cmd = cmd_rx.recv() => match cmd {
                Some(SessionCommand::Input(data)) => {
                    if let Some(writer) = stdin.as_mut() {
                        if let Err(e) = writer.write_all(&data).await {
                            sink_err(&sink, format!("local shell write failed: {e}"));
                            break;
                        }
                        let _ = writer.flush().await;
                    }
                }
                Some(SessionCommand::Eof) => {
                    stdin.take();
                }
                Some(SessionCommand::Resize(_, _)) => {}
                Some(SessionCommand::Close) | None => {
                    let _ = child.start_kill();
                    break;
                }
            },
            data = data_rx.recv() => match data {
                Some(chunk) => sink(WorkerEvent::Data(chunk)),
                None => break,
            }
        }
    }
    drop(stdin);
    let exit = child
        .wait()
        .await
        .ok()
        .and_then(|status| status.code())
        .map(|code| code as u32);
    sink(WorkerEvent::Closed(exit));
    Ok(())
}

pub async fn run_plain_session(
    profile: &SessionProfile,
    sink: EventSink,
    mut cmd_rx: UnboundedReceiver<SessionCommand>,
) -> Result<()> {
    match profile.protocol {
        Protocol::Local => return run_local_session(profile, sink, cmd_rx).await,
        Protocol::Serial => {
            return run_serial_session(profile, sink, cmd_rx).await;
        }
        Protocol::Rlogin | Protocol::Telnet | Protocol::Raw => {}
        Protocol::Ssh => bail!("SSH must use the SSH engine"),
    }
    let port = if profile.port == 0 {
        match profile.protocol {
            Protocol::Rlogin => 513,
            Protocol::Local => 0,
            _ => 23,
        }
    } else {
        profile.port
    };
    let stream = match TcpStream::connect((profile.host.as_str(), port)).await {
        Ok(s) => s,
        Err(e) => {
            sink_err(
                &sink,
                format!("connect {}:{} failed: {e}", profile.host, port),
            );
            sink(WorkerEvent::Closed(None));
            return Err(e.into());
        }
    };
    sink_status(
        &sink,
        format!(
            "connected to {}:{} ({})",
            profile.host,
            port,
            profile.protocol.as_str()
        ),
    );
    let (mut rd, mut wr) = tokio::io::split(stream);
    if profile.protocol == Protocol::Rlogin {
        let user = if profile.username.is_empty() {
            "root"
        } else {
            profile.username.as_str()
        };
        let term = if profile.terminal_type.is_empty() {
            "xterm"
        } else {
            profile.terminal_type.as_str()
        };
        let mut hello = Vec::new();
        hello.push(0);
        hello.extend_from_slice(user.as_bytes());
        hello.push(0);
        hello.extend_from_slice(user.as_bytes());
        hello.push(0);
        hello.extend_from_slice(term.as_bytes());
        hello.extend_from_slice(b"/9600");
        hello.push(0);
        wr.write_all(&hello).await?;
    }
    let mut telnet = TelnetFilter::new();
    let mut buf = vec![0u8; 16384];
    loop {
        tokio::select! {
            cmd = cmd_rx.recv() => match cmd {
                Some(SessionCommand::Input(data)) => {
                    let out = if profile.protocol == Protocol::Telnet { TelnetFilter::escape_input(&data) } else { data };
                    if wr.write_all(&out).await.is_err() { break; }
                }
                Some(SessionCommand::Eof) => {
                    let _ = wr.shutdown().await;
                }
                Some(SessionCommand::Close) | None => break,
                Some(SessionCommand::Resize(_, _)) => {}
            },
            r = rd.read(&mut buf) => match r {
                Ok(0) => break,
                Ok(n) => {
                    if profile.protocol == Protocol::Telnet {
                        let mut data = Vec::new();
                        let mut wire = Vec::new();
                        telnet.feed(&buf[..n], &mut data, &mut wire);
                        if !wire.is_empty() { let _ = wr.write_all(&wire).await; }
                        if !data.is_empty() { sink(WorkerEvent::Data(data)); }
                    } else {
                        sink(WorkerEvent::Data(buf[..n].to_vec()));
                    }
                }
                Err(e) => { sink_err(&sink, format!("read failed: {e}")); break; }
            }
        }
    }
    sink(WorkerEvent::Closed(None));
    Ok(())
}

fn run_serial_session(
    profile: &SessionProfile,
    sink: EventSink,
    mut cmd_rx: UnboundedReceiver<SessionCommand>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send>> {
    let profile = profile.clone();
    Box::pin(async move {
        let port_name = profile
            .serial_port
            .clone()
            .unwrap_or_else(|| profile.host.clone());
        if port_name.trim().is_empty() {
            bail!("serial port is empty");
        }
        let port = serialport::new(&port_name, profile.baud.max(300))
            .data_bits(serialport::DataBits::Eight)
            .parity(serialport::Parity::None)
            .stop_bits(serialport::StopBits::One)
            .timeout(Duration::from_millis(100))
            .open()
            .map_err(|e| anyhow!("open serial {port_name}: {e}"))?;
        let mut writer = port
            .try_clone()
            .map_err(|e| anyhow!("clone serial port: {e}"))?;
        sink_status(
            &sink,
            format!("opened serial {port_name} @ {}", profile.baud),
        );
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        let sink_thread = sink.clone();
        std::thread::spawn(move || {
            let mut reader = port;
            let mut buf = [0u8; 4096];
            loop {
                if tx.is_closed() {
                    break;
                }
                match reader.read(&mut buf) {
                    Ok(0) => continue,
                    Ok(n) => {
                        if tx.send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::TimedOut => continue,
                    Err(e) => {
                        sink_thread(WorkerEvent::Error(format!("serial read: {e}")));
                        break;
                    }
                }
            }
            sink_thread(WorkerEvent::Closed(None));
        });
        loop {
            tokio::select! {
                cmd = cmd_rx.recv() => match cmd {
                    Some(SessionCommand::Input(data)) => {
                        if let Err(e) = writer.write_all(&data) { sink_err(&sink, format!("serial write: {e}")); break; }
                    }
                    Some(SessionCommand::Eof) | Some(SessionCommand::Close) | None => break,
                    Some(SessionCommand::Resize(_, _)) => {}
                },
                data = rx.recv() => match data {
                    Some(d) => sink(WorkerEvent::Data(d)),
                    None => break,
                }
            }
        }
        Ok(())
    })
}

pub async fn run_share_master(
    profile: &SessionProfile,
    opts: &ConnectOptions,
    name: &str,
) -> Result<()> {
    let mut opts = opts.clone();
    opts.share_name = Some(name.to_string());
    let handle =
        connect_authenticated(profile, &opts, Arc::new(Mutex::new(HashMap::new()))).await?;
    let _ = tokio::signal::ctrl_c().await;
    let _ = handle.disconnect(Disconnect::ByApplication, "", "en").await;
    Ok(())
}

pub async fn run_exec_shared(name: &str, command: &str) -> Result<(u32, Vec<u8>, Vec<u8>)> {
    use crate::share::{ShareEvent, SharedChannel};
    let mut channel = SharedChannel::open_exec(name, command).await?;
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut code = 0u32;
    while let Some(event) = channel.next_event().await {
        match event {
            ShareEvent::Data(data) => stdout.extend_from_slice(&data),
            ShareEvent::ExtendedData(data) => stderr.extend_from_slice(&data),
            ShareEvent::ExitStatus(exit) => code = exit,
            ShareEvent::Eof => {}
            ShareEvent::Closed => break,
        }
    }
    Ok((code, stdout, stderr))
}

pub async fn run_pty_shared(
    name: &str,
    profile: &SessionProfile,
    sink: EventSink,
    mut cmd_rx: UnboundedReceiver<SessionCommand>,
    cols: u16,
    rows: u16,
) -> Result<()> {
    use crate::share::{ShareEvent, SharedChannel};
    let term = if profile.terminal_type.trim().is_empty() {
        "xterm-256color"
    } else {
        profile.terminal_type.as_str()
    };
    let mut channel = SharedChannel::open_pty(
        name,
        term,
        cols as u32,
        rows as u32,
        profile.startup_command.clone(),
    )
    .await?;
    sink_status(&sink, format!("connected via shared connection '{name}'"));
    let mut exit_code: Option<u32> = None;
    loop {
        tokio::select! {
            cmd = cmd_rx.recv() => match cmd {
                Some(SessionCommand::Input(data)) => {
                    if let Err(e) = channel.send_data(&data).await {
                        sink_err(&sink, format!("shared send failed: {e}"));
                        break;
                    }
                }
                Some(SessionCommand::Resize(cols, rows)) => {
                    let _ = channel.send_resize(cols, rows).await;
                }
                Some(SessionCommand::Eof) => {
                    let _ = channel.send_eof().await;
                }
                Some(SessionCommand::Close) | None => {
                    let _ = channel.send_close().await;
                    break;
                }
            },
            event = channel.next_event() => match event {
                Some(ShareEvent::Data(data)) => sink(WorkerEvent::Data(data)),
                Some(ShareEvent::ExtendedData(data)) => sink(WorkerEvent::Data(data)),
                Some(ShareEvent::ExitStatus(code)) => exit_code = Some(code),
                Some(ShareEvent::Eof) => {}
                Some(ShareEvent::Closed) | None => break,
            }
        }
    }
    sink(WorkerEvent::Closed(exit_code));
    Ok(())
}

pub async fn run_session(
    profile: &SessionProfile,
    opts: &ConnectOptions,
    sink: EventSink,
    cmd_rx: UnboundedReceiver<SessionCommand>,
    cols: u16,
    rows: u16,
) -> Result<()> {
    match profile.protocol {
        Protocol::Ssh => run_pty_session(profile, opts, sink, cmd_rx, cols, rows).await,
        _ => run_plain_session(profile, sink, cmd_rx).await,
    }
}

async fn bridge_channel(mut channel: Channel<russh::client::Msg>, stream: TcpStream) -> Result<()> {
    let (mut rd, mut wr) = tokio::io::split(stream);
    let mut buf = vec![0u8; 32768];
    let mut local_open = true;
    loop {
        tokio::select! {
            r = rd.read(&mut buf), if local_open => match r {
                Ok(0) => {
                    // Half-close: tell the far side we're done sending, but
                    // keep delivering its reply until it closes the channel.
                    let _ = channel.eof().await;
                    local_open = false;
                }
                Ok(n) => {
                    if channel.data(&buf[..n]).await.is_err() { break; }
                }
                Err(_) => break,
            },
            msg = channel.wait() => match msg {
                Some(ChannelMsg::Data { data }) => {
                    if wr.write_all(&data).await.is_err() { break; }
                }
                Some(ChannelMsg::Eof) => {
                    let _ = wr.shutdown().await;
                    if !local_open { break; }
                }
                Some(ChannelMsg::Close) | None => break,
                Some(_) => {}
            }
        }
    }
    let _ = wr.shutdown().await;
    Ok(())
}

async fn serve_socks5(
    mut inbound: TcpStream,
    session: Arc<client::Handle<ClientHandler>>,
) -> Result<()> {
    let mut head = [0u8; 2];
    inbound.read_exact(&mut head).await?;
    if head[0] != 5 {
        bail!("not SOCKS5");
    }
    let mut methods = vec![0u8; head[1] as usize];
    inbound.read_exact(&mut methods).await?;
    inbound.write_all(&[5, 0]).await?;
    let mut req = [0u8; 4];
    inbound.read_exact(&mut req).await?;
    if req[0] != 5 || req[1] != 1 {
        let _ = inbound.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await;
        bail!("unsupported SOCKS5 command");
    }
    let host = match req[3] {
        1 => {
            let mut ip = [0u8; 4];
            inbound.read_exact(&mut ip).await?;
            std::net::Ipv4Addr::from(ip).to_string()
        }
        3 => {
            let mut len = [0u8; 1];
            inbound.read_exact(&mut len).await?;
            let mut domain = vec![0u8; len[0] as usize];
            inbound.read_exact(&mut domain).await?;
            String::from_utf8(domain)?
        }
        4 => {
            let mut ip = [0u8; 16];
            inbound.read_exact(&mut ip).await?;
            std::net::Ipv6Addr::from(ip).to_string()
        }
        _ => {
            let _ = inbound.write_all(&[5, 8, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            bail!("bad SOCKS5 address type");
        }
    };
    let mut port_b = [0u8; 2];
    inbound.read_exact(&mut port_b).await?;
    let port = u16::from_be_bytes(port_b);
    match session
        .channel_open_direct_tcpip(host.clone(), port as u32, "127.0.0.1", 0)
        .await
    {
        Ok(channel) => {
            inbound.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            bridge_channel(channel, inbound).await
        }
        Err(e) => {
            let _ = inbound.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            Err(anyhow!("direct-tcpip failed: {e}"))
        }
    }
}

pub async fn run_tunnel(
    profile: &SessionProfile,
    opts: &ConnectOptions,
    tunnel: &TunnelProfile,
    sink: EventSink,
    mut stop_rx: UnboundedReceiver<()>,
) -> Result<()> {
    let mut forwards = HashMap::new();
    if tunnel.kind == TunnelKind::Remote {
        forwards.insert(
            tunnel.bind_port as u32,
            (tunnel.dest_host.clone(), tunnel.dest_port),
        );
    }
    let mut session =
        match connect_authenticated(profile, opts, Arc::new(Mutex::new(forwards))).await {
            Ok(s) => s,
            Err(e) => {
                sink_err(&sink, format!("tunnel {} connect failed: {e}", tunnel.name));
                return Err(e);
            }
        };
    match tunnel.kind {
        TunnelKind::Local => {
            let session = session.clone();
            let bind = format!("{}:{}", tunnel.bind_host, tunnel.bind_port);
            let listener = TcpListener::bind(&bind)
                .await
                .with_context(|| format!("bind local tunnel {bind}"))?;
            sink_status(
                &sink,
                format!(
                    "local forward listening on {bind} -> {}:{} (via {})",
                    tunnel.dest_host, tunnel.dest_port, profile.host
                ),
            );
            loop {
                tokio::select! {
                    _ = stop_rx.recv() => break,
                    accepted = listener.accept() => {
                        let (stream, origin) = match accepted { Ok(v) => v, Err(e) => { sink_err(&sink, format!("accept failed: {e}")); continue; } };
                        let session = session.clone();
                        let dest_host = tunnel.dest_host.clone();
                        let dest_port = tunnel.dest_port;
                        tokio::spawn(async move {
                            match session.channel_open_direct_tcpip(dest_host, dest_port as u32, origin.ip().to_string(), origin.port() as u32).await {
                                Ok(channel) => { let _ = bridge_channel(channel, stream).await; }
                                Err(e) => eprintln!("tunnel channel open failed: {e}"),
                            }
                        });
                    }
                }
            }
            let _ = session
                .disconnect(Disconnect::ByApplication, "", "en")
                .await;
            sink_status(&sink, format!("tunnel {} stopped", tunnel.name));
            return Ok(());
        }
        TunnelKind::Dynamic => {
            let session = session.clone();
            let bind = format!("{}:{}", tunnel.bind_host, tunnel.bind_port);
            let listener = TcpListener::bind(&bind)
                .await
                .with_context(|| format!("bind SOCKS listener {bind}"))?;
            sink_status(
                &sink,
                format!("SOCKS5 proxy listening on {bind} (via {})", profile.host),
            );
            loop {
                tokio::select! {
                    _ = stop_rx.recv() => break,
                    accepted = listener.accept() => {
                        let (stream, _) = match accepted { Ok(v) => v, Err(e) => { sink_err(&sink, format!("accept failed: {e}")); continue; } };
                        let session = session.clone();
                        tokio::spawn(async move {
                            if let Err(e) = serve_socks5(stream, session).await {
                                eprintln!("socks: {e}");
                            }
                        });
                    }
                }
            }
            let _ = session
                .disconnect(Disconnect::ByApplication, "", "en")
                .await;
            sink_status(&sink, format!("tunnel {} stopped", tunnel.name));
            return Ok(());
        }
        TunnelKind::Remote => {
            {
                let Some(session_mut) = Arc::get_mut(&mut session) else {
                    bail!("remote forward requires an exclusive SSH connection");
                };
                session_mut
                    .tcpip_forward(tunnel.bind_host.clone(), tunnel.bind_port as u32)
                    .await
                    .with_context(|| {
                        format!(
                            "request remote forward {}:{}",
                            tunnel.bind_host, tunnel.bind_port
                        )
                    })?;
            }
            sink_status(
                &sink,
                format!(
                    "remote forward {}:{} -> {}:{} requested",
                    tunnel.bind_host, tunnel.bind_port, tunnel.dest_host, tunnel.dest_port
                ),
            );
            let _ = stop_rx.recv().await;
            if let Some(session_mut) = Arc::get_mut(&mut session) {
                let _ = session_mut
                    .cancel_tcpip_forward(tunnel.bind_host.clone(), tunnel.bind_port as u32)
                    .await;
            }
            let _ = session
                .disconnect(Disconnect::ByApplication, "", "en")
                .await;
            sink_status(&sink, format!("tunnel {} stopped", tunnel.name));
        }
    }
    Ok(())
}

fn scp_shell_quote(value: &str) -> Result<String> {
    if value.is_empty() || value.contains('\0') || value.contains('\n') || value.contains('\r') {
        bail!("invalid remote path for SCP");
    }
    Ok(format!("'{}'", value.replace('\'', "'\\''")))
}

fn scp_mode_bits(meta: &std::fs::Metadata, dir: bool) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = dir;
        meta.permissions().mode() & 0o7777
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        if dir {
            0o755
        } else {
            0o644
        }
    }
}

fn scp_safe_name(name: &str) -> Result<()> {
    if !is_safe_remote_name(name) {
        bail!("unsafe SCP filename: {name:?}");
    }
    Ok(())
}

/// True when a file name sent by the server is a single plain path component, so
/// joining it onto a local folder cannot escape that folder.
fn is_safe_remote_name(name: &str) -> bool {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.chars().any(|c| c.is_control())
    {
        return false;
    }
    // On Windows "C:x" or "C:" replaces the whole path when joined.
    if cfg!(windows) && name.contains(':') {
        return false;
    }
    let mut components = Path::new(name).components();
    matches!(
        (components.next(), components.next()),
        (Some(std::path::Component::Normal(_)), None)
    )
}

/// `dir.join(name)` for a file name chosen by the remote side, refusing names that
/// would land outside `dir`.
pub(crate) fn safe_local_child(dir: &Path, name: &str) -> Result<PathBuf> {
    if !is_safe_remote_name(name) {
        bail!("refusing unsafe file name from server: {name:?}");
    }
    Ok(dir.join(name))
}

#[cfg(unix)]
fn scp_apply_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode & 0o777));
}

#[cfg(not(unix))]
fn scp_apply_mode(_path: &Path, _mode: u32) {}

async fn scp_read_line<R: AsyncRead + Unpin>(stream: &mut R) -> Result<Option<Vec<u8>>> {
    let mut out = Vec::new();
    loop {
        let mut byte = [0u8; 1];
        if stream.read(&mut byte).await? == 0 {
            if out.is_empty() {
                return Ok(None);
            }
            bail!("truncated SCP protocol line");
        }
        if byte[0] == b'\n' {
            return Ok(Some(out));
        }
        if out.len() >= 4096 {
            bail!("SCP protocol line too long");
        }
        out.push(byte[0]);
    }
}

async fn scp_read_ack<R: AsyncRead + Unpin>(stream: &mut R) -> Result<()> {
    let mut byte = [0u8; 1];
    stream.read_exact(&mut byte).await.context("read SCP ack")?;
    match byte[0] {
        0 => Ok(()),
        1 | 2 => {
            let line = scp_read_line(stream).await?.unwrap_or_default();
            bail!("scp: {}", String::from_utf8_lossy(&line));
        }
        other => bail!("unexpected SCP ack byte {other}"),
    }
}

async fn scp_write_ack<W: AsyncWrite + Unpin>(stream: &mut W) -> Result<()> {
    stream.write_all(&[0]).await?;
    stream.flush().await?;
    Ok(())
}

async fn scp_write_error<W: AsyncWrite + Unpin>(stream: &mut W, message: &str) -> Result<()> {
    let clean = message.replace(['\r', '\n'], " ");
    stream
        .write_all(format!("\x01scp: {clean}\n").as_bytes())
        .await?;
    stream.flush().await?;
    Ok(())
}

enum ScpRecord {
    Times,
    File { mode: u32, size: u64, name: String },
    Dir { mode: u32, name: String },
    End,
    TerminalZero,
}

async fn scp_read_record<R: AsyncRead + Unpin>(stream: &mut R) -> Result<Option<ScpRecord>> {
    let mut first = [0u8; 1];
    if stream.read(&mut first).await? == 0 {
        return Ok(None);
    }
    match first[0] {
        b'T' => {
            let _ = scp_read_line(stream).await?;
            Ok(Some(ScpRecord::Times))
        }
        b'C' | b'D' => {
            let line = scp_read_line(stream)
                .await?
                .ok_or_else(|| anyhow!("truncated SCP header"))?;
            let text = String::from_utf8(line).context("SCP header is not UTF-8")?;
            let (mode_str, rest) = text
                .split_once(' ')
                .ok_or_else(|| anyhow!("malformed SCP header: {text:?}"))?;
            let (size_str, name) = rest
                .split_once(' ')
                .ok_or_else(|| anyhow!("malformed SCP header: {text:?}"))?;
            scp_safe_name(name)?;
            let mode = u32::from_str_radix(mode_str, 8)
                .map_err(|_| anyhow!("bad SCP mode: {mode_str:?}"))?;
            let size: u64 = size_str
                .parse()
                .map_err(|_| anyhow!("bad SCP size: {size_str:?}"))?;
            if first[0] == b'C' {
                Ok(Some(ScpRecord::File {
                    mode,
                    size,
                    name: name.to_string(),
                }))
            } else {
                Ok(Some(ScpRecord::Dir {
                    mode,
                    name: name.to_string(),
                }))
            }
        }
        b'E' => {
            let _ = scp_read_line(stream).await?;
            Ok(Some(ScpRecord::End))
        }
        0 => Ok(Some(ScpRecord::TerminalZero)),
        1 | 2 => {
            let line = scp_read_line(stream).await?.unwrap_or_default();
            bail!("scp remote error: {}", String::from_utf8_lossy(&line));
        }
        other => bail!("unexpected SCP protocol byte {other}"),
    }
}

async fn scp_receive_file<R: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut R,
    path: &Path,
    size: u64,
    mode: u32,
) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            tokio::fs::create_dir_all(parent).await?;
        }
    }
    let mut file = match tokio::fs::File::create(path).await {
        Ok(file) => file,
        Err(e) => {
            let _ = scp_write_error(stream, &format!("{}: {e}", path.display())).await;
            bail!("cannot create {}: {e}", path.display());
        }
    };
    scp_write_ack(stream).await?;
    let mut remaining = size;
    let mut buf = vec![0u8; 65536];
    while remaining > 0 {
        let want = remaining.min(buf.len() as u64) as usize;
        let n = stream.read(&mut buf[..want]).await?;
        if n == 0 {
            bail!("unexpected EOF in SCP file data");
        }
        file.write_all(&buf[..n]).await?;
        remaining -= n as u64;
    }
    let mut term = [0u8; 1];
    stream
        .read_exact(&mut term)
        .await
        .context("read SCP data terminator")?;
    if term[0] != 0 {
        bail!("missing SCP file terminator");
    }
    file.flush().await?;
    drop(file);
    scp_apply_mode(path, mode);
    scp_write_ack(stream).await?;
    Ok(())
}

async fn scp_sink_dir<R: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut R,
    dir: &Path,
    recursive: bool,
    bytes: &mut u64,
) -> Result<()> {
    loop {
        match scp_read_record(stream).await? {
            None => bail!("unexpected EOF inside SCP directory"),
            Some(ScpRecord::Times) => scp_write_ack(stream).await?,
            Some(ScpRecord::End) => {
                scp_write_ack(stream).await?;
                return Ok(());
            }
            Some(ScpRecord::TerminalZero) => return Ok(()),
            Some(ScpRecord::File { mode, size, name }) => {
                let path = dir.join(&name);
                scp_receive_file(stream, &path, size, mode).await?;
                *bytes += size;
            }
            Some(ScpRecord::Dir { mode, name }) => {
                if !recursive {
                    bail!("received SCP directory without -r");
                }
                let path = dir.join(&name);
                tokio::fs::create_dir_all(&path).await?;
                scp_write_ack(stream).await?;
                Box::pin(scp_sink_dir(stream, &path, recursive, bytes)).await?;
                scp_apply_mode(&path, mode);
            }
        }
    }
}

async fn scp_sink_stream<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    target: &Path,
    recursive: bool,
) -> Result<u64> {
    scp_write_ack(stream).await?;
    let target_is_dir = tokio::fs::metadata(target)
        .await
        .map(|meta| meta.is_dir())
        .unwrap_or(false);
    let mut bytes = 0u64;
    loop {
        match scp_read_record(stream).await? {
            None => break,
            Some(ScpRecord::Times) => scp_write_ack(stream).await?,
            Some(ScpRecord::End) => {
                scp_write_ack(stream).await?;
                break;
            }
            Some(ScpRecord::TerminalZero) => break,
            Some(ScpRecord::File { mode, size, name }) => {
                let path = if target_is_dir {
                    target.join(&name)
                } else {
                    target.to_path_buf()
                };
                scp_receive_file(stream, &path, size, mode).await?;
                bytes += size;
            }
            Some(ScpRecord::Dir { mode, name }) => {
                if !recursive {
                    bail!("received SCP directory without -r");
                }
                let path = if target_is_dir {
                    target.join(&name)
                } else {
                    target.to_path_buf()
                };
                tokio::fs::create_dir_all(&path).await?;
                scp_write_ack(stream).await?;
                Box::pin(scp_sink_dir(stream, &path, recursive, &mut bytes)).await?;
                scp_apply_mode(&path, mode);
            }
        }
    }
    Ok(bytes)
}

async fn scp_send_entry<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    path: &Path,
    recursive: bool,
    bytes: &mut u64,
) -> Result<()> {
    let meta = tokio::fs::metadata(path)
        .await
        .with_context(|| format!("stat {}", path.display()))?;
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| anyhow!("invalid SCP source name: {}", path.display()))?;
    scp_safe_name(name)?;
    if meta.is_dir() {
        if !recursive {
            bail!("{} is a directory (use -r)", path.display());
        }
        let mode = scp_mode_bits(&meta, true);
        stream
            .write_all(format!("D{mode:04o} 0 {name}\n").as_bytes())
            .await?;
        stream.flush().await?;
        scp_read_ack(stream).await?;
        let mut entries = Vec::new();
        let mut rd = tokio::fs::read_dir(path).await?;
        while let Some(entry) = rd.next_entry().await? {
            entries.push(entry.path());
        }
        entries.sort();
        for entry in entries {
            Box::pin(scp_send_entry(stream, &entry, recursive, bytes)).await?;
        }
        stream.write_all(b"E\n").await?;
        stream.flush().await?;
        scp_read_ack(stream).await?;
    } else if meta.is_file() {
        let mode = scp_mode_bits(&meta, false);
        let size = meta.len();
        stream
            .write_all(format!("C{mode:04o} {size} {name}\n").as_bytes())
            .await?;
        stream.flush().await?;
        scp_read_ack(stream).await?;
        let mut file = tokio::fs::File::open(path).await?;
        let mut buf = vec![0u8; 65536];
        let mut sent = 0u64;
        loop {
            let n = file.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            sent += n as u64;
            if sent > size {
                bail!("{} grew during SCP transfer", path.display());
            }
            stream.write_all(&buf[..n]).await?;
        }
        if sent != size {
            bail!("{} changed size during SCP transfer", path.display());
        }
        stream.write_all(&[0]).await?;
        stream.flush().await?;
        scp_read_ack(stream).await?;
        *bytes += sent;
    } else {
        bail!("unsupported SCP source type: {}", path.display());
    }
    Ok(())
}

async fn scp_source_stream<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    paths: &[PathBuf],
    recursive: bool,
) -> Result<u64> {
    scp_read_ack(stream).await?;
    let mut bytes = 0u64;
    for path in paths {
        scp_send_entry(stream, path, recursive, &mut bytes).await?;
    }
    Ok(bytes)
}

async fn open_scp_stream(
    profile: &SessionProfile,
    opts: &ConnectOptions,
    command: &str,
) -> Result<russh::ChannelStream<russh::client::Msg>> {
    let session =
        connect_authenticated(profile, opts, Arc::new(Mutex::new(HashMap::new()))).await?;
    let channel = session
        .channel_open_session()
        .await
        .context("open SCP session channel")?;
    channel
        .exec(false, command)
        .await
        .context("start remote scp command")?;
    Ok(channel.into_stream())
}

pub async fn scp_upload(
    profile: &SessionProfile,
    opts: &ConnectOptions,
    local_paths: &[PathBuf],
    remote_target: &str,
    recursive: bool,
) -> Result<u64> {
    if local_paths.is_empty() {
        bail!("scp upload needs at least one local path");
    }
    let recurse = if recursive { "-r " } else { "" };
    let command = format!(
        "scp -t {recurse}-- {}",
        scp_shell_quote(remote_target.trim())?
    );
    let mut stream = open_scp_stream(profile, opts, &command).await?;
    let bytes = scp_source_stream(&mut stream, local_paths, recursive).await?;
    let _ = stream.shutdown().await;
    Ok(bytes)
}

pub async fn scp_download(
    profile: &SessionProfile,
    opts: &ConnectOptions,
    remote_path: &str,
    local_target: &Path,
    recursive: bool,
) -> Result<u64> {
    let recurse = if recursive { "-r " } else { "" };
    let command = format!(
        "scp -f {recurse}-- {}",
        scp_shell_quote(remote_path.trim())?
    );
    let mut stream = open_scp_stream(profile, opts, &command).await?;
    let bytes = scp_sink_stream(&mut stream, local_target, recursive).await?;
    let _ = stream.shutdown().await;
    Ok(bytes)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SftpEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
}

pub struct SftpClient {
    sftp: SftpSession,
    _session: Arc<client::Handle<ClientHandler>>,
}

impl SftpClient {
    pub async fn connect(profile: &SessionProfile, opts: &ConnectOptions) -> Result<Self> {
        let session =
            connect_authenticated(profile, opts, Arc::new(Mutex::new(HashMap::new()))).await?;
        let channel = session
            .channel_open_session()
            .await
            .context("open SFTP session channel")?;
        channel
            .request_subsystem(true, "sftp")
            .await
            .context("request sftp subsystem")?;
        let sftp = SftpSession::new(channel.into_stream())
            .await
            .context("start SFTP session")?;
        Ok(Self {
            sftp,
            _session: session,
        })
    }

    pub async fn cwd(&self) -> Result<String> {
        self.canonicalize(".").await
    }

    pub async fn canonicalize(&self, path: &str) -> Result<String> {
        self.sftp
            .canonicalize(path.to_string())
            .await
            .map_err(|e| anyhow!("canonicalize: {e}"))
    }

    pub async fn list(&self, path: &str) -> Result<Vec<SftpEntry>> {
        let mut entries = Vec::new();
        let rd = self
            .sftp
            .read_dir(path.to_string())
            .await
            .map_err(|e| anyhow!("list {path}: {e}"))?;
        for entry in rd {
            // Servers list "." and ".." too; callers never want them (recursing into
            // them would loop forever or climb out of the target folder).
            if matches!(entry.file_name().as_str(), "." | "..") {
                continue;
            }
            let meta = entry.metadata();
            entries.push(SftpEntry {
                name: entry.file_name(),
                path: entry.path(),
                is_dir: meta.is_dir(),
                size: meta.size.unwrap_or(0),
            });
        }
        entries.sort_by(|a, b| {
            b.is_dir
                .cmp(&a.is_dir)
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
        Ok(entries)
    }

    pub async fn download(&self, remote: &str, local: &Path) -> Result<u64> {
        let mut file = self
            .sftp
            .open(remote.to_string())
            .await
            .map_err(|e| anyhow!("open remote {remote}: {e}"))?;
        if let Some(parent) = local.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let mut out = tokio::fs::File::create(local)
            .await
            .with_context(|| format!("create local {}", local.display()))?;
        let mut buf = vec![0u8; 65536];
        let mut total = 0u64;
        loop {
            let n = file
                .read(&mut buf)
                .await
                .with_context(|| format!("read remote {remote}"))?;
            if n == 0 {
                break;
            }
            out.write_all(&buf[..n]).await?;
            total += n as u64;
        }
        out.flush().await?;
        Ok(total)
    }

    pub async fn upload(&self, local: &Path, remote: &str) -> Result<u64> {
        let mut input = tokio::fs::File::open(local)
            .await
            .with_context(|| format!("open local {}", local.display()))?;
        let mut out = self
            .sftp
            .open_with_flags(
                remote.to_string(),
                OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE,
            )
            .await
            .map_err(|e| anyhow!("open remote {remote}: {e}"))?;
        let mut buf = vec![0u8; 65536];
        let mut total = 0u64;
        loop {
            let n = input.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            out.write_all(&buf[..n])
                .await
                .map_err(|e| anyhow!("write remote {remote}: {e}"))?;
            total += n as u64;
        }
        out.flush()
            .await
            .map_err(|e| anyhow!("flush remote {remote}: {e}"))?;
        let _ = out.shutdown().await;
        Ok(total)
    }

    pub async fn read_file(&self, remote: &str, max_bytes: usize) -> Result<Vec<u8>> {
        crate::editor::validate_remote_path(remote)?;
        let mut file = self
            .sftp
            .open(remote.to_string())
            .await
            .map_err(|e| anyhow!("open remote {remote}: {e}"))?;
        let mut data = Vec::new();
        let mut buf = vec![0u8; 65536];
        loop {
            let n = file
                .read(&mut buf)
                .await
                .with_context(|| format!("read remote {remote}"))?;
            if n == 0 {
                break;
            }
            if data.len() + n > max_bytes {
                bail!("remote file {remote} exceeds {max_bytes} byte limit");
            }
            data.extend_from_slice(&buf[..n]);
        }
        Ok(data)
    }

    pub async fn write_file(&self, remote: &str, data: &[u8]) -> Result<u64> {
        crate::editor::validate_remote_path(remote)?;
        let mut out = self
            .sftp
            .open_with_flags(
                remote.to_string(),
                OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE,
            )
            .await
            .map_err(|e| anyhow!("open remote {remote}: {e}"))?;
        out.write_all(data)
            .await
            .map_err(|e| anyhow!("write remote {remote}: {e}"))?;
        out.flush()
            .await
            .map_err(|e| anyhow!("flush remote {remote}: {e}"))?;
        let _ = out.shutdown().await;
        Ok(data.len() as u64)
    }

    pub async fn mkdir(&self, remote: &str) -> Result<()> {
        self.sftp
            .create_dir(remote.to_string())
            .await
            .map_err(|e| anyhow!("mkdir {remote}: {e}"))
    }

    pub async fn remove_file(&self, remote: &str) -> Result<()> {
        self.sftp
            .remove_file(remote.to_string())
            .await
            .map_err(|e| anyhow!("rm {remote}: {e}"))
    }

    pub async fn remove_dir(&self, remote: &str) -> Result<()> {
        self.sftp
            .remove_dir(remote.to_string())
            .await
            .map_err(|e| anyhow!("rmdir {remote}: {e}"))
    }

    pub async fn rename(&self, from: &str, to: &str) -> Result<()> {
        self.sftp
            .rename(from.to_string(), to.to_string())
            .await
            .map_err(|e| anyhow!("rename {from} -> {to}: {e}"))
    }

    /// Change a remote file's permission bits (`chmod 644 file`).
    pub async fn chmod(&self, remote: &str, mode: u32) -> Result<()> {
        let mut attrs = russh_sftp::protocol::FileAttributes::empty();
        attrs.permissions = Some(mode & 0o7777);
        self.sftp
            .set_metadata(remote.to_string(), attrs)
            .await
            .map_err(|e| anyhow!("chmod {remote}: {e}"))
    }

    /// Whether a remote path exists and is a folder.
    pub async fn is_dir(&self, remote: &str) -> bool {
        self.sftp
            .metadata(remote.to_string())
            .await
            .map(|m| m.is_dir())
            .unwrap_or(false)
    }

    pub async fn download_recursive(&self, remote: &str, local: &Path) -> Result<u64> {
        let entries = self.list(remote).await?;
        tokio::fs::create_dir_all(local).await?;
        let mut total = 0u64;
        for e in entries {
            // Names come from the server: never let one point outside `local`.
            let dest = safe_local_child(local, &e.name)?;
            let child_remote = join_remote(remote, &e.name);
            if e.is_dir {
                total += Box::pin(self.download_recursive(&child_remote, &dest)).await?;
            } else {
                total += self.download(&child_remote, &dest).await?;
            }
        }
        Ok(total)
    }

    pub async fn upload_recursive(&self, local: &Path, remote: &str) -> Result<u64> {
        let meta = tokio::fs::metadata(local).await?;
        if meta.is_file() {
            return self.upload(local, remote).await;
        }
        if !meta.is_dir() {
            bail!("{} is neither file nor directory", local.display());
        }
        let _ = self.mkdir(remote).await;
        let mut total = 0u64;
        let mut rd = tokio::fs::read_dir(local).await?;
        while let Some(entry) = rd.next_entry().await? {
            let ft = entry.file_type().await?;
            if ft.is_symlink() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let child = join_remote(remote, &name);
            total += Box::pin(self.upload_recursive(&entry.path(), &child)).await?;
        }
        Ok(total)
    }
}

pub fn join_remote(base: &str, name: &str) -> String {
    if base.is_empty() || base == "." {
        name.to_string()
    } else if base == "/" {
        format!("/{name}")
    } else {
        format!("{}/{}", base.trim_end_matches('/'), name)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn client_config_applies_keepalive_and_compression() {
        let mut p = SessionProfile {
            keepalive_secs: 0,
            ..Default::default()
        };
        let c = client_config(&p);
        assert!(c.keepalive_interval.is_none());
        assert_eq!(c.preferred.compression[0], russh::compression::NONE);
        p.keepalive_secs = 45;
        p.compression = true;
        let c = client_config(&p);
        assert_eq!(c.keepalive_interval, Some(Duration::from_secs(45)));
        assert_eq!(c.preferred.compression[0], russh::compression::ZLIB_LEGACY);
    }

    #[test]
    fn empty_user_falls_back_to_a_local_account_name() {
        assert!(!default_login_user().is_empty());
    }

    use super::*;

    #[test]
    fn remote_join() {
        assert_eq!(join_remote("/home/u", "file.txt"), "/home/u/file.txt");
        assert_eq!(join_remote("/", "etc"), "/etc");
        assert_eq!(join_remote("foo/", "bar"), "foo/bar");
        assert_eq!(join_remote(".", "bar"), "bar");
    }

    #[test]
    fn keyboard_interactive_answers_fill_secret_and_user() {
        let prompts = [
            russh::client::Prompt {
                prompt: "Login: ".into(),
                echo: true,
            },
            russh::client::Prompt {
                prompt: "Password: ".into(),
                echo: false,
            },
        ];
        let answers = keyboard_answers(&prompts, "alice", Some("secret")).unwrap();
        assert_eq!(answers, vec!["alice", "secret"]);
        assert!(keyboard_answers(&prompts[1..], "alice", None).is_none());
    }

    #[tokio::test]
    async fn certificate_host_key_is_validated_against_ca_entry() {
        let dir = tempfile::tempdir().unwrap();
        let known_hosts = dir.path().join("known_hosts");
        let ca = ssh_key::PrivateKey::random(&mut rand::rngs::OsRng, ssh_key::Algorithm::Ed25519)
            .unwrap();
        let subject =
            ssh_key::PrivateKey::random(&mut rand::rngs::OsRng, ssh_key::Algorithm::Ed25519)
                .unwrap();
        let ca_openssh = ca.public_key().to_openssh().unwrap();
        let mut ca_parts = ca_openssh.split_whitespace();
        let ca_type = ca_parts.next().unwrap();
        let ca_blob = ca_parts.next().unwrap();
        std::fs::write(
            &known_hosts,
            format!("@cert-authority host.example {ca_type} {ca_blob} corp-ca\n"),
        )
        .unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut builder = ssh_key::certificate::Builder::new_with_random_nonce(
            &mut rand::rngs::OsRng,
            subject.public_key().key_data().clone(),
            now - 60,
            now + 3600,
        )
        .unwrap();
        builder
            .cert_type(ssh_key::certificate::CertType::Host)
            .unwrap();
        builder.valid_principal("host.example").unwrap();
        let cert = builder.sign(&ca).unwrap();
        let cert_text = cert.to_openssh().unwrap();
        let kh = KnownHosts::new(&known_hosts);
        assert!(matches!(
            host_key_status_for_openssh(&kh, "host.example", 22, &cert_text),
            HostKeyStatus::Match { .. }
        ));
        std::fs::write(&known_hosts, "host.example ssh-ed25519 AAAAplain\n").unwrap();
        assert!(matches!(
            host_key_status_for_openssh(&kh, "host.example", 22, &cert_text),
            HostKeyStatus::Unknown
        ));
    }
    async fn scp_test_line(stream: &mut tokio::io::DuplexStream) -> String {
        let mut line = Vec::new();
        loop {
            let byte = stream.read_u8().await.unwrap();
            if byte == b'\n' {
                break;
            }
            line.push(byte);
        }
        String::from_utf8(line).unwrap()
    }
    #[tokio::test]
    async fn scp_wire_upload_download_and_recursive_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("hello.txt");
        tokio::fs::write(&src, b"hello").await.unwrap();
        // Upload wire format as a source against a scripted sink.
        let (mut client, mut server) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            server.write_all(&[0]).await.unwrap();
            let header = scp_test_line(&mut server).await;
            assert!(header.starts_with('C'), "header {header:?}");
            assert!(header.ends_with(" hello.txt"), "header {header:?}");
            server.write_all(&[0]).await.unwrap();
            let mut data = vec![0u8; 6];
            server.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"hello\0");
            server.write_all(&[0]).await.unwrap();
        });
        let bytes = scp_source_stream(&mut client, &[src], false).await.unwrap();
        assert_eq!(bytes, 5);
        server_task.await.unwrap();
        // Download wire format as a sink against a scripted source.
        let (mut client, mut server) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut ready = [0u8; 1];
            server.read_exact(&mut ready).await.unwrap();
            assert_eq!(ready[0], 0);
            server.write_all(b"C0644 5 hello.txt\n").await.unwrap();
            let mut ack = [0u8; 1];
            server.read_exact(&mut ack).await.unwrap();
            assert_eq!(ack[0], 0);
            server.write_all(b"hello").await.unwrap();
            server.write_all(&[0]).await.unwrap();
            server.read_exact(&mut ack).await.unwrap();
            assert_eq!(ack[0], 0);
        });
        let downloads = dir.path().join("downloads");
        tokio::fs::create_dir_all(&downloads).await.unwrap();
        let bytes = scp_sink_stream(&mut client, &downloads, false)
            .await
            .unwrap();
        assert_eq!(bytes, 5);
        assert_eq!(
            tokio::fs::read(downloads.join("hello.txt")).await.unwrap(),
            b"hello"
        );
        server_task.await.unwrap();
        // Recursive directory upload with our source and sink over duplex.
        let tree = dir.path().join("tree");
        tokio::fs::create_dir_all(tree.join("sub")).await.unwrap();
        tokio::fs::write(tree.join("a.txt"), b"alpha")
            .await
            .unwrap();
        tokio::fs::write(tree.join("sub").join("b.bin"), b"beta")
            .await
            .unwrap();
        let dest = dir.path().join("dest");
        tokio::fs::create_dir_all(&dest).await.unwrap();
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        let dest_for_server = dest.clone();
        let server_task = tokio::spawn(async move {
            scp_sink_stream(&mut server, &dest_for_server, true)
                .await
                .unwrap()
        });
        let bytes = scp_source_stream(&mut client, &[tree], true).await.unwrap();
        let _ = tokio::io::AsyncWriteExt::shutdown(&mut client).await;
        drop(client);
        assert_eq!(bytes, 9);
        let total = tokio::time::timeout(std::time::Duration::from_secs(3), server_task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(total, 9);
        assert_eq!(
            tokio::fs::read(dest.join("tree").join("a.txt"))
                .await
                .unwrap(),
            b"alpha"
        );
        assert_eq!(
            tokio::fs::read(dest.join("tree").join("sub").join("b.bin"))
                .await
                .unwrap(),
            b"beta"
        );
        assert!(scp_safe_name("..").is_err());
        assert!(scp_safe_name("a/b").is_err());
    }

    #[test]
    fn proxy_command_tokens_expand() {
        assert_eq!(
            expand_proxy_command("ssh -W %h:%p jump", "db.internal", 2222, "ops").unwrap(),
            "ssh -W db.internal:2222 jump"
        );
        assert_eq!(
            expand_proxy_command("nc -X 5 -x proxy:1080 %h %p # %r 100%%", "10.0.0.5", 22, "me")
                .unwrap(),
            "nc -X 5 -x proxy:1080 10.0.0.5 22 # me 100%"
        );
        assert!(expand_proxy_command("ssh -W %h:%p jump", "a;rm -rf ~", 22, "ops").is_err());
        assert!(expand_proxy_command("ssh -W %h:%p -l %r j", "ok", 22, "$(id)").is_err());
        assert!(expand_proxy_command("bad %x", "ok", 22, "u").is_err());
    }

    #[test]
    fn server_file_names_cannot_escape_the_target_folder() {
        let dir = Path::new("downloads");
        assert_eq!(
            safe_local_child(dir, "report.txt").unwrap(),
            dir.join("report.txt")
        );
        for bad in [
            "", ".", "..", "../x", "a/b", "a\\b", "/etc/passwd", "x\ny",
        ] {
            assert!(safe_local_child(dir, bad).is_err(), "{bad:?} should be refused");
        }
        if cfg!(windows) {
            assert!(safe_local_child(dir, "C:evil.exe").is_err());
        } else {
            // A colon is an ordinary character in Unix file names.
            assert!(safe_local_child(dir, "10:00.log").is_ok());
        }
    }
    #[tokio::test]
    async fn local_shell_runs_command() {
        let spec = if cfg!(windows) {
            "cmd /C echo local-ok"
        } else {
            "sh -c 'echo local-ok'"
        };
        let profile = SessionProfile {
            name: "local-test".into(),
            protocol: Protocol::Local,
            host: spec.into(),
            auth: crate::config::AuthMethod::None,
            ..Default::default()
        };
        let events: Arc<Mutex<Vec<WorkerEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let events_for_sink = events.clone();
        let sink: EventSink = Arc::new(move |ev| events_for_sink.lock().unwrap().push(ev));
        let (_cmd_tx, cmd_rx) = tokio::sync::mpsc::unbounded_channel();
        let task = tokio::spawn(async move {
            run_session(&profile, &ConnectOptions::default(), sink, cmd_rx, 80, 24).await
        });
        let mut saw_output = false;
        for _ in 0..150 {
            {
                let evs = events.lock().unwrap();
                let bytes: Vec<u8> = evs
                    .iter()
                    .filter_map(|event| match event {
                        WorkerEvent::Data(data) => Some(data.clone()),
                        _ => None,
                    })
                    .flatten()
                    .collect();
                if String::from_utf8_lossy(&bytes).contains("local-ok") {
                    saw_output = true;
                }
                if evs
                    .iter()
                    .any(|event| matches!(event, WorkerEvent::Closed(_)))
                {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        assert!(saw_output, "local shell did not emit command output");
        let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
    }
}
