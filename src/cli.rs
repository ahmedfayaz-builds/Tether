use crate::agent;
use crate::config::{
    export_mobaxterm_ini, export_openssh_config, import_mobaxterm_ini, import_openssh_config,
    import_putty_reg, parse_quick_connect, profile_from_quick, AuthMethod, ConfigStore, Protocol,
    SessionProfile, TunnelKind, TunnelProfile,
};
use crate::device_creds::{self, DeviceCategory};
use crate::diag;
use crate::known_hosts::KnownHosts;
use crate::netscan;
use crate::ppk::{self, PpkFile, PpkSaveOptions};
use crate::ssh::{
    self, ConnectOptions, EventSink, HostKeyMode, SessionCommand, SftpClient, WorkerEvent,
};
use anyhow::{anyhow, bail, Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};
use ssh_key::{HashAlg, PrivateKey};
use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc::unbounded_channel;

#[derive(Parser, Debug)]
#[command(
    name = "tether",
    version,
    about = "PuTTY/MobaXterm-style terminal workspace and SSH suite"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    Gui,
    Ssh(SshArgs),
    Exec(ExecArgs),
    Sftp(SftpArgs),
    Scp(ScpArgs),
    Keygen(KeygenCmd),
    Agent(AgentCmd),
    Diag(DiagCmd),
    Import(ImportCmd),
    Export(ExportCmd),
    Share(ShareArgs),
    Tftp(TftpArgs),
    Http(HttpArgs),
    Nfs(NfsArgs),
    XServer(XServerArgs),
}

#[derive(Args, Debug, Clone)]
pub struct ConnectionArgs {
    #[arg(short = 'P', long)]
    pub port: Option<u16>,
    #[arg(short = 'l', long)]
    pub user: Option<String>,
    #[arg(long, value_enum)]
    pub protocol: Option<CliProtocol>,
    #[arg(short = 'i', long)]
    pub identity: Option<PathBuf>,
    #[arg(long = "cert", alias = "certificate", value_name = "FILE")]
    pub certificate: Option<PathBuf>,
    #[arg(long)]
    pub load: Option<String>,
    #[arg(long)]
    pub password_file: Option<PathBuf>,
    #[arg(long)]
    pub password_env: Option<String>,
    #[arg(long)]
    pub key_passphrase_file: Option<PathBuf>,
    #[arg(long)]
    pub key_passphrase_env: Option<String>,
    #[arg(long)]
    pub strict_host_key: bool,
    #[arg(long)]
    pub insecure_host_key: bool,
    #[arg(long)]
    pub host_key_fingerprint: Option<String>,
    #[arg(long)]
    pub known_hosts: Option<PathBuf>,
    #[arg(long)]
    pub agent_socket: Option<String>,
    #[arg(long, value_name = "JUMP")]
    pub proxy_jump: Option<String>,
    #[arg(long, value_name = "COMMAND")]
    pub proxy_command: Option<String>,
    #[arg(long, value_name = "FILE")]
    pub sshlog: Option<PathBuf>,
    #[arg(long, value_name = "FILE")]
    pub sshrawlog: Option<PathBuf>,
    #[arg(long, help = "Share this SSH connection or reuse an existing share")]
    pub share: bool,
    #[arg(
        long,
        default_value = "default",
        help = "Name of the local share socket"
    )]
    pub share_name: String,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum CliProtocol {
    Ssh,
    Telnet,
    Rlogin,
    Raw,
    Serial,
    Local,
}

impl From<CliProtocol> for Protocol {
    fn from(p: CliProtocol) -> Self {
        match p {
            CliProtocol::Ssh => Protocol::Ssh,
            CliProtocol::Telnet => Protocol::Telnet,
            CliProtocol::Rlogin => Protocol::Rlogin,
            CliProtocol::Raw => Protocol::Raw,
            CliProtocol::Serial => Protocol::Serial,
            CliProtocol::Local => Protocol::Local,
        }
    }
}

#[derive(Args, Debug)]
pub struct TftpArgs {
    #[arg(long, default_value = "127.0.0.1:69", value_name = "ADDR")]
    pub bind: String,
    #[arg(long, default_value = ".", value_name = "DIR")]
    pub root: PathBuf,
}

#[derive(Args, Debug)]
pub struct HttpArgs {
    #[arg(long, default_value = "127.0.0.1:8080", value_name = "ADDR")]
    pub bind: String,
    #[arg(long, default_value = ".", value_name = "DIR")]
    pub root: PathBuf,
}

#[derive(Args, Debug)]
pub struct NfsArgs {
    #[arg(long, default_value = "127.0.0.1:2049", value_name = "ADDR")]
    pub bind: String,
    #[arg(long, default_value = ".", value_name = "DIR")]
    pub root: PathBuf,
}

#[derive(Args, Debug)]
pub struct XServerArgs {
    #[arg(long, default_value_t = 0, value_name = "N")]
    pub display: u32,
    #[arg(long, value_name = "ADDR")]
    pub bind: Option<String>,
    #[arg(long, default_value = "1280x800", value_name = "WxH")]
    pub size: String,
}

#[derive(Args, Debug)]
pub struct ShareArgs {
    #[arg(
        value_name = "TARGET",
        help = "[user@]host[:port], ssh URL, or saved session name"
    )]
    pub target: Option<String>,
    #[arg(long, default_value = "default")]
    pub name: String,
    #[command(flatten)]
    pub conn: ConnectionArgs,
}

#[derive(Args, Debug)]
pub struct SshArgs {
    #[arg(
        value_name = "TARGET",
        help = "[user@]host[:port], ssh URL, or saved session name"
    )]
    pub target: Option<String>,
    #[command(flatten)]
    pub conn: ConnectionArgs,
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub command: Vec<String>,
    #[arg(
        short = 'L',
        long = "local-forward",
        value_name = "[BIND:]PORT:HOST:PORT"
    )]
    pub local_forward: Vec<String>,
    #[arg(
        short = 'R',
        long = "remote-forward",
        value_name = "[BIND:]PORT:HOST:PORT"
    )]
    pub remote_forward: Vec<String>,
    #[arg(short = 'D', long = "dynamic-forward", value_name = "[BIND:]PORT")]
    pub dynamic_forward: Vec<String>,
    #[arg(short = 'N', long)]
    pub no_shell: bool,
    #[arg(short = 'A', long)]
    pub agent_forward: bool,
    #[arg(short = 't', long)]
    pub pty: bool,
    #[arg(long)]
    pub term: Option<String>,
    #[arg(long)]
    pub cols: Option<u16>,
    #[arg(long)]
    pub rows: Option<u16>,
    #[arg(short = 'X', long)]
    pub x11: bool,
    #[arg(long)]
    pub rdp: bool,
    #[arg(long)]
    pub vnc: bool,
    #[arg(short = 'n', long = "nc", value_name = "HOST:PORT")]
    pub nc: Option<String>,
}

#[derive(Args, Debug)]
pub struct ExecArgs {
    #[arg(
        value_name = "TARGET",
        help = "[user@]host[:port], ssh URL, or saved session name"
    )]
    pub target: Option<String>,
    #[command(flatten)]
    pub conn: ConnectionArgs,
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub command: Vec<String>,
}

#[derive(Args, Debug)]
pub struct SftpArgs {
    #[arg(
        value_name = "TARGET",
        help = "[user@]host[:port], ssh URL, or saved session name"
    )]
    pub target: Option<String>,
    #[command(flatten)]
    pub conn: ConnectionArgs,
    #[arg(long, value_name = "PATH")]
    pub list: Option<String>,
    #[arg(long, num_args = 1..=2, value_name = "REMOTE [LOCAL]")]
    pub get: Option<Vec<String>>,
    #[arg(long, num_args = 2, value_name = "LOCAL REMOTE")]
    pub put: Option<Vec<String>>,
    #[arg(short = 'b', long)]
    pub batch: Option<PathBuf>,
    #[arg(long = "cmd", value_name = "COMMAND")]
    pub commands: Vec<String>,
}

#[derive(Args, Debug)]
pub struct ScpArgs {
    #[command(flatten)]
    pub conn: ConnectionArgs,
    #[arg(short = 'r', long)]
    pub recursive: bool,
    #[arg(
        short = 'O',
        long = "scp",
        alias = "legacy-scp",
        conflicts_with = "sftp",
        help = "Use the legacy SCP wire protocol instead of SFTP"
    )]
    pub legacy_scp: bool,
    #[arg(long, help = "Use the SFTP transport for scp (default)")]
    pub sftp: bool,
    #[arg(required = true, num_args = 2.., value_name = "PATH")]
    pub paths: Vec<String>,
}

#[derive(Args, Debug)]
pub struct KeygenCmd {
    #[command(subcommand)]
    pub command: KeygenSub,
}

#[derive(Subcommand, Debug)]
pub enum KeygenSub {
    Generate {
        #[arg(short = 't', long = "type", default_value = "ed25519")]
        key_type: String,
        #[arg(short = 'b', long, default_value_t = 2048)]
        bits: usize,
        #[arg(short = 'o', long)]
        output: PathBuf,
        #[arg(short = 'O', long, value_enum, default_value_t = KeyFormat::Ppk)]
        format: KeyFormat,
        #[arg(short = 'C', long, default_value = "")]
        comment: String,
        #[arg(long, value_enum, default_value_t = PpkVersion::V3)]
        ppk_version: PpkVersion,
        #[arg(long)]
        encrypt: bool,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        #[arg(long)]
        passphrase_env: Option<String>,
        #[arg(long)]
        force: bool,
    },
    Inspect {
        input: PathBuf,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        #[arg(long)]
        passphrase_env: Option<String>,
    },
    Convert {
        input: PathBuf,
        #[arg(short = 'o', long)]
        output: PathBuf,
        #[arg(short = 'O', long, value_enum, default_value_t = KeyFormat::Ppk)]
        format: KeyFormat,
        #[arg(long, value_enum, default_value_t = PpkVersion::V3)]
        ppk_version: PpkVersion,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        #[arg(long)]
        passphrase_env: Option<String>,
        #[arg(long)]
        new_passphrase_file: Option<PathBuf>,
        #[arg(long)]
        new_passphrase_env: Option<String>,
        #[arg(long)]
        encrypt: bool,
        #[arg(long)]
        force: bool,
    },
    Public {
        input: PathBuf,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        #[arg(long)]
        passphrase_env: Option<String>,
    },
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum KeyFormat {
    Ppk,
    PpkV2,
    #[value(name = "openssh", alias = "open-ssh")]
    OpenSsh,
    Public,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum PpkVersion {
    V2,
    V3,
}

#[derive(Args, Debug)]
pub struct AgentCmd {
    #[command(subcommand)]
    pub command: AgentSub,
}

#[derive(Subcommand, Debug)]
pub enum AgentSub {
    Start {
        #[arg(long, env = "TETHER_AGENT_SOCK", default_value = "tether-agent")]
        socket: String,
        #[arg(long = "key")]
        keys: Vec<PathBuf>,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        #[arg(long)]
        passphrase_env: Option<String>,
        #[arg(long, help = "Serve on PuTTY Pageant's Windows named pipe")]
        pageant: bool,
        #[arg(
            long = "openssh-config",
            value_name = "FILE",
            help = "Write IdentityAgent line for the Pageant pipe"
        )]
        openssh_config: Option<PathBuf>,
    },
    List {
        #[arg(long, env = "TETHER_AGENT_SOCK", default_value = "tether-agent")]
        socket: String,
    },
    Add {
        #[arg(long)]
        key: PathBuf,
        #[arg(long, env = "TETHER_AGENT_SOCK", default_value = "tether-agent")]
        socket: String,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        #[arg(long)]
        passphrase_env: Option<String>,
    },
    Remove {
        #[arg(long)]
        fingerprint: String,
        #[arg(long, env = "TETHER_AGENT_SOCK", default_value = "tether-agent")]
        socket: String,
    },
    #[command(name = "removeall", alias = "remove-all")]
    RemoveAll {
        #[arg(long, env = "TETHER_AGENT_SOCK", default_value = "tether-agent")]
        socket: String,
    },
}

#[derive(Args, Debug)]
pub struct DiagCmd {
    #[command(subcommand)]
    pub command: DiagSub,
}

#[derive(Subcommand, Debug)]
pub enum DiagSub {
    Dns {
        host: String,
        #[arg(long, default_value_t = 80)]
        port: u16,
    },
    Ports {
        host: String,
        #[arg(long, default_value = "22,80,443")]
        ports: String,
        #[arg(long, default_value_t = 1000)]
        timeout_ms: u64,
    },
    Ping {
        host: String,
        #[arg(long, default_value_t = 2)]
        count: u8,
    },
    Wake {
        mac: String,
        #[arg(long)]
        target: Option<String>,
        #[arg(long, default_value_t = 9)]
        port: u16,
    },
    Scan {
        /// CIDR subnet, IP range, or single IP (defaults to detected local /24)
        target: Option<String>,
        #[arg(long, default_value = "22,23,80,443,8080,8291,3389,5900")]
        ports: String,
        #[arg(long, default_value_t = 350)]
        timeout_ms: u64,
    },
    Oui {
        mac: String,
    },
    Creds {
        query: Option<String>,
        #[arg(long)]
        category: Option<String>,
    },
}

#[derive(Args, Debug)]
pub struct ImportCmd {
    #[command(subcommand)]
    pub command: ImportSub,
}

#[derive(Subcommand, Debug)]
pub enum ImportSub {
    PuttyReg { file: PathBuf },
    Openssh { file: PathBuf },
    Mobaxterm { file: PathBuf },
}

#[derive(Args, Debug)]
pub struct ExportCmd {
    #[command(subcommand)]
    pub command: ExportSub,
}

#[derive(Subcommand, Debug)]
pub enum ExportSub {
    Openssh { file: PathBuf },
    Mobaxterm { file: PathBuf },
    Toml { file: PathBuf },
}

fn config_store() -> ConfigStore {
    ConfigStore::default_store()
}

fn read_secret_file(path: &Path) -> Result<String> {
    let s = std::fs::read_to_string(path)
        .with_context(|| format!("read secret file {}", path.display()))?;
    Ok(s.trim_end_matches(['\r', '\n']).to_string())
}

fn secret_from(file: Option<&PathBuf>, env: Option<&str>) -> Result<Option<String>> {
    if let Some(p) = file {
        return Ok(Some(read_secret_file(p)?));
    }
    if let Some(name) = env {
        let v = std::env::var(name)
            .with_context(|| format!("environment variable {name} is not set"))?;
        return Ok(Some(v.trim_end_matches(['\r', '\n']).to_string()));
    }
    Ok(None)
}

fn open_log_file(path: &Option<PathBuf>) -> Result<Option<Arc<Mutex<std::fs::File>>>> {
    match path {
        Some(path) => {
            let file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .with_context(|| format!("open log {}", path.display()))?;
            Ok(Some(Arc::new(Mutex::new(file))))
        }
        None => Ok(None),
    }
}

fn with_logging(
    inner: EventSink,
    log: Option<Arc<Mutex<std::fs::File>>>,
    raw: Option<Arc<Mutex<std::fs::File>>>,
) -> EventSink {
    Arc::new(move |ev| {
        if let Some(file) = &raw {
            if let WorkerEvent::Data(data) = &ev {
                if let Ok(mut file) = file.lock() {
                    let _ = file.write_all(data);
                    let _ = file.flush();
                }
            }
        }
        if let Some(file) = &log {
            let line = match &ev {
                WorkerEvent::Status(m) => Some(format!("status: {m}\n")),
                WorkerEvent::Error(m) => Some(format!("error: {m}\n")),
                WorkerEvent::Title(t) => Some(format!("title: {t}\n")),
                WorkerEvent::Closed(code) => Some(format!("closed: {code:?}\n")),
                WorkerEvent::Data(_) => None,
            };
            if let Some(line) = line {
                if let Ok(mut file) = file.lock() {
                    let _ = file.write_all(line.as_bytes());
                    let _ = file.flush();
                }
            }
        }
        inner(ev);
    })
}

fn passphrase_from(
    file: Option<&PathBuf>,
    env: Option<&str>,
    prompt: &str,
    needed: bool,
) -> Result<Option<String>> {
    if let Some(s) = secret_from(file, env)? {
        return Ok(Some(s));
    }
    if needed && std::io::stdin().is_terminal() {
        let p = rpassword::prompt_password(prompt)?;
        return Ok(Some(p));
    }
    Ok(None)
}

fn load_key_for_cli(path: &Path, file: Option<&PathBuf>, env: Option<&str>) -> Result<PrivateKey> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("read key {}", path.display()))?;
    let is_ppk = text.trim_start().starts_with("PuTTY-User-Key-File-");
    let encrypted = if is_ppk {
        PpkFile::parse(&text)
            .map(|p| p.encryption != "none")
            .unwrap_or(false)
    } else {
        text.contains("ENCRYPTED")
    };
    let pass = passphrase_from(file, env, "Key passphrase: ", encrypted)?;
    if is_ppk && encrypted && pass.is_none() {
        bail!(
            "encrypted PPK requires --passphrase-file or --passphrase-env (or a terminal prompt)"
        );
    }
    ppk::load_private_key_text(&text, pass.as_deref()).map_err(|e| anyhow!(e))
}

fn cli_keyboard_handler() -> ssh::KeyboardHandler {
    ssh::KeyboardHandler::new(|challenge| async move {
        use std::io::Write;
        if !challenge.name.is_empty() {
            eprintln!("{}", challenge.name);
        }
        if !challenge.instructions.is_empty() {
            eprintln!("{}", challenge.instructions);
        }
        let mut answers = Vec::with_capacity(challenge.prompts.len());
        for prompt in challenge.prompts {
            let label = if prompt.text.trim().is_empty() {
                "Response: ".to_string()
            } else {
                prompt.text.clone()
            };
            let answer = if prompt.echo {
                eprint!("{label}");
                let _ = std::io::stderr().flush();
                let mut line = String::new();
                if std::io::stdin().read_line(&mut line).ok()? == 0 {
                    return None;
                }
                line.trim_end_matches(['\r', '\n']).to_string()
            } else {
                rpassword::prompt_password(&label).ok()?
            };
            answers.push(answer);
        }
        Some(answers)
    })
}

fn default_connect_options(
    profile: &SessionProfile,
    conn: &ConnectionArgs,
) -> Result<ConnectOptions> {
    let password = secret_from(conn.password_file.as_ref(), conn.password_env.as_deref())?;
    let mut password = password;
    if password.is_none() && profile.auth == AuthMethod::Password && std::io::stdin().is_terminal()
    {
        password = Some(rpassword::prompt_password(format!(
            "Password for {}@{}: ",
            profile.username, profile.host
        ))?);
    }
    let key_passphrase = passphrase_from(
        conn.key_passphrase_file.as_ref(),
        conn.key_passphrase_env.as_deref(),
        "Key passphrase: ",
        false,
    )?;
    let mode = if conn.insecure_host_key {
        HostKeyMode::Insecure
    } else if let Some(fp) = &conn.host_key_fingerprint {
        HostKeyMode::Pinned(fp.clone())
    } else if conn.strict_host_key || profile.strict_host_key {
        HostKeyMode::Strict
    } else {
        HostKeyMode::TrustOnFirstUse
    };
    Ok(ConnectOptions {
        host_key_mode: mode,
        known_hosts: conn
            .known_hosts
            .clone()
            .unwrap_or_else(KnownHosts::default_path),
        password,
        key_passphrase,
        agent_socket: conn
            .agent_socket
            .clone()
            .or_else(|| Some(agent::default_socket_name())),
        share_name: None,
        keyboard: if std::io::stdin().is_terminal() {
            Some(cli_keyboard_handler())
        } else {
            None
        },
    })
}

fn resolve_profile(
    target: Option<&str>,
    conn: &ConnectionArgs,
) -> Result<(SessionProfile, ConfigStore)> {
    let store = config_store();
    let cfg = store.load()?;
    let mut profile = if let Some(name) = &conn.load {
        cfg.find_session(name)
            .cloned()
            .ok_or_else(|| anyhow!("saved session not found: {name}"))?
    } else if let Some(target) = target {
        if let Some(p) = cfg.find_session(target) {
            p.clone()
        } else {
            let proto = conn.protocol.map(Protocol::from);
            let input = match proto {
                Some(p) if !target.contains("://") => format!("{} {}", p.as_str(), target),
                _ => target.to_string(),
            };
            profile_from_quick(parse_quick_connect(&input)?)
        }
    } else {
        bail!("no target or --load session specified");
    };
    if let Some(port) = conn.port {
        profile.port = port;
    }
    if let Some(user) = &conn.user {
        profile.username = user.clone();
    }
    if let Some(proto) = conn.protocol {
        profile.protocol = proto.into();
        if profile.port == 0 {
            profile.port = match profile.protocol {
                Protocol::Ssh => 22,
                Protocol::Telnet => 23,
                Protocol::Rlogin => 513,
                Protocol::Raw => 23,
                Protocol::Serial | Protocol::Local => 0,
            };
        }
    }
    if let Some(id) = &conn.identity {
        profile.key_path = Some(id.clone());
        profile.auth = AuthMethod::PublicKey;
    }
    if let Some(cert) = &conn.certificate {
        profile.certificate_path = Some(cert.clone());
    }
    if conn.strict_host_key {
        profile.strict_host_key = true;
    }
    if let Some(jump) = &conn.proxy_jump {
        profile.proxy_jump = (!jump.trim().is_empty() && !jump.eq_ignore_ascii_case("none"))
            .then(|| jump.trim().to_string());
    }
    if let Some(command) = &conn.proxy_command {
        profile.proxy_command = (!command.trim().is_empty()
            && !command.eq_ignore_ascii_case("none"))
        .then(|| command.trim().to_string());
    }
    if profile.name.is_empty() {
        profile.name = profile.display_name();
    }
    Ok((profile, store))
}

fn parse_forward_bind(spec: &str, kind: &str) -> Result<(String, u16)> {
    let parts: Vec<&str> = spec.split(':').collect();
    match parts.as_slice() {
        [port] => Ok((
            "127.0.0.1".into(),
            port.parse().context("invalid bind port")?,
        )),
        [host, port] => Ok((
            (*host).to_string(),
            port.parse().context("invalid bind port")?,
        )),
        _ => bail!("invalid {kind} forward bind spec: {spec}"),
    }
}

fn parse_forward_triplet(spec: &str) -> Result<(String, u16, String, u16)> {
    let parts: Vec<&str> = spec.split(':').collect();
    if parts.len() < 3 {
        bail!("forward must be [BIND:]PORT:HOST:PORT, got {spec}");
    }
    let dest_port: u16 = parts[parts.len() - 1]
        .parse()
        .context("invalid destination port")?;
    let dest_host = parts[parts.len() - 2].to_string();
    let bind_port: u16 = parts[parts.len() - 3]
        .parse()
        .context("invalid bind port")?;
    let bind_host = if parts.len() > 4 {
        parts[..parts.len() - 3].join(":")
    } else if parts.len() == 4 {
        parts[0].to_string()
    } else {
        "127.0.0.1".to_string()
    };
    Ok((bind_host, bind_port, dest_host, dest_port))
}

fn parse_typed_tunnel(spec: &str) -> Result<(String, u16, String, u16)> {
    parse_forward_triplet(spec)
}

fn build_tunnel(profile: &SessionProfile, kind: TunnelKind, spec: &str) -> Result<TunnelProfile> {
    match kind {
        TunnelKind::Local | TunnelKind::Remote => {
            let (bind_host, bind_port, dest_host, dest_port) = parse_typed_tunnel(spec)?;
            Ok(TunnelProfile {
                name: format!("{}-{}:{}", kind.as_str(), bind_host, bind_port),
                session: profile.name.clone(),
                kind,
                bind_host,
                bind_port,
                dest_host,
                dest_port,
                autostart: false,
            })
        }
        TunnelKind::Dynamic => {
            let (bind_host, bind_port) = parse_forward_bind(spec, "dynamic")?;
            Ok(TunnelProfile {
                name: format!("socks-{}:{}", bind_host, bind_port),
                session: profile.name.clone(),
                kind,
                bind_host,
                bind_port,
                dest_host: String::new(),
                dest_port: 0,
                autostart: false,
            })
        }
    }
}

async fn cmd_ssh(args: SshArgs) -> Result<i32> {
    if let Some(spec) = args.nc.as_deref() {
        return cmd_share_nc(spec, &args.conn.share_name).await;
    }
    let (mut profile, _store) = resolve_profile(args.target.as_deref(), &args.conn)?;
    if args.rdp {
        println!(
            "{}",
            crate::integrations::launch(crate::integrations::ExternalKind::Rdp, &profile.host)
                .await?
        );
        return Ok(0);
    }
    if args.vnc {
        println!(
            "{}",
            crate::integrations::launch(crate::integrations::ExternalKind::Vnc, &profile.host)
                .await?
        );
        return Ok(0);
    }
    // Flags can turn forwarding on; they must not switch off what a saved session enables.
    profile.agent_forward |= args.agent_forward;
    profile.x11_forward |= args.x11;
    if let Some(term) = &args.term {
        profile.terminal_type = term.clone();
    }
    if let Some(c) = args.cols {
        profile.cols = c;
    }
    if let Some(r) = args.rows {
        profile.rows = r;
    }
    if args.conn.share && crate::share::exists(&args.conn.share_name).await {
        if !args.command.is_empty() {
            let command = args.command.join(" ");
            let (code, stdout, stderr) =
                ssh::run_exec_shared(&args.conn.share_name, &command).await?;
            std::io::stdout().write_all(&stdout)?;
            std::io::stderr().write_all(&stderr)?;
            return Ok(code as i32);
        }
        let sink: EventSink = Arc::new(|ev| match ev {
            WorkerEvent::Data(d) => {
                let _ = std::io::stdout().write_all(&d);
                let _ = std::io::stdout().flush();
            }
            // `\r\n` so status lines start at the left margin in raw mode too.
            WorkerEvent::Error(e) | WorkerEvent::Status(e) => {
                let _ = write!(std::io::stderr(), "{e}\r\n");
            }
            WorkerEvent::Title(t) if !t.is_empty() => {
                let _ = write!(std::io::stderr(), "[title] {t}\r\n");
            }
            _ => {}
        });
        let (cmd_tx, cmd_rx) = unbounded_channel::<SessionCommand>();
        let raw = crate::rawterm::enable();
        spawn_console_input(cmd_tx.clone(), raw.is_some());
        let (cols, rows) = console_size(&args, &profile, raw.is_some(), cmd_tx.clone());
        let (sink, exit_code) = remember_exit_code(sink);
        let run = ssh::run_pty_shared(&args.conn.share_name, &profile, sink, cmd_rx, cols, rows);
        finish_session(run, cmd_tx, raw).await?;
        return Ok(exit_code.load(std::sync::atomic::Ordering::SeqCst));
    }
    let log_file = open_log_file(&args.conn.sshlog)?;
    let raw_file = open_log_file(&args.conn.sshrawlog)?;
    let mut opts = default_connect_options(&profile, &args.conn)?;
    let has_tunnels = !args.local_forward.is_empty()
        || !args.remote_forward.is_empty()
        || !args.dynamic_forward.is_empty();
    if has_tunnels || args.no_shell {
        if !args.command.is_empty() {
            bail!("tunnels/-N cannot be combined with a remote command");
        }
        let mut tunnel_specs: Vec<TunnelProfile> = Vec::new();
        for s in &args.local_forward {
            tunnel_specs.push(build_tunnel(&profile, TunnelKind::Local, s)?);
        }
        for s in &args.remote_forward {
            tunnel_specs.push(build_tunnel(&profile, TunnelKind::Remote, s)?);
        }
        for s in &args.dynamic_forward {
            tunnel_specs.push(build_tunnel(&profile, TunnelKind::Dynamic, s)?);
        }
        if tunnel_specs.is_empty() {
            bail!("-N requires at least one -L, -R, or -D forward");
        }
        let sink: EventSink = Arc::new(|ev| match ev {
            WorkerEvent::Status(m) | WorkerEvent::Error(m) => eprintln!("{m}"),
            _ => {}
        });
        let mut tasks = Vec::new();
        for t in tunnel_specs {
            let profile = profile.clone();
            let opts = opts.clone();
            let sink = sink.clone();
            tasks.push(tokio::spawn(async move {
                let (_tx, rx) = unbounded_channel::<()>();
                ssh::run_tunnel(&profile, &opts, &t, sink, rx).await
            }));
        }
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {},
            _ = async {
                for t in tasks {
                    let _ = t.await;
                }
            } => {}
        }
        return Ok(0);
    }
    if args.conn.share {
        opts.share_name = Some(args.conn.share_name.clone());
    }
    if !args.command.is_empty() {
        let command = args.command.join(" ");
        let (code, stdout, stderr) =
            ssh::run_exec_with(&profile, &opts, &command, args.pty).await?;
        std::io::stdout().write_all(&stdout)?;
        std::io::stderr().write_all(&stderr)?;
        return Ok(code as i32);
    }
    let sink: EventSink = with_logging(
        Arc::new(|ev| match ev {
            WorkerEvent::Data(d) => {
                let _ = std::io::stdout().write_all(&d);
                let _ = std::io::stdout().flush();
            }
            // `\r\n` so status lines start at the left margin in raw mode too.
            WorkerEvent::Error(e) | WorkerEvent::Status(e) => {
                let _ = write!(std::io::stderr(), "{e}\r\n");
            }
            WorkerEvent::Title(t) if !t.is_empty() => {
                let _ = write!(std::io::stderr(), "[title] {t}\r\n");
            }
            _ => {}
        }),
        log_file,
        raw_file,
    );
    let (cmd_tx, cmd_rx) = unbounded_channel::<SessionCommand>();
    // On a real console, go raw so every key (Ctrl-C, Tab, arrows) reaches the
    // server, and size the remote terminal to the window. `~.` disconnects.
    let raw = crate::rawterm::enable();
    spawn_console_input(cmd_tx.clone(), raw.is_some());
    let (cols, rows) = console_size(&args, &profile, raw.is_some(), cmd_tx.clone());
    let (sink, exit_code) = remember_exit_code(sink);
    let run = ssh::run_session(&profile, &opts, sink, cmd_rx, cols, rows);
    finish_session(run, cmd_tx, raw).await?;
    // Like plink, exit with the remote shell's exit status.
    Ok(exit_code.load(std::sync::atomic::Ordering::SeqCst))
}

/// Wrap a sink so the remote exit status, when the server sends one, is kept.
fn remember_exit_code(sink: EventSink) -> (EventSink, Arc<std::sync::atomic::AtomicI32>) {
    let code = Arc::new(std::sync::atomic::AtomicI32::new(0));
    let seen = code.clone();
    let wrapped: EventSink = Arc::new(move |ev| {
        if let WorkerEvent::Closed(Some(c)) = &ev {
            seen.store(*c as i32, std::sync::atomic::Ordering::SeqCst);
        }
        sink(ev);
    });
    (wrapped, code)
}

/// Read the local console and forward it to the session. On a raw console
/// (`interactive`), `~.` at the start of a line closes the session.
fn spawn_console_input(stdin_tx: tokio::sync::mpsc::UnboundedSender<SessionCommand>, interactive: bool) {
    tokio::spawn(async move {
        let mut stdin = tokio::io::stdin();
        let mut buf = [0u8; 4096];
        let mut escape = crate::rawterm::EscapeWatch::new();
        loop {
            match stdin.read(&mut buf).await {
                Ok(0) => {
                    let _ = stdin_tx.send(SessionCommand::Eof);
                    break;
                }
                Ok(n) => {
                    let (data, quit) = if interactive {
                        escape.filter(&buf[..n])
                    } else {
                        (buf[..n].to_vec(), false)
                    };
                    if !data.is_empty() && stdin_tx.send(SessionCommand::Input(data)).is_err() {
                        break;
                    }
                    if quit {
                        let _ = stdin_tx.send(SessionCommand::Close);
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });
}

/// The remote terminal size: the console window's when it is interactive and
/// no `--cols`/`--rows` were given. Window resizes are then followed, as
/// SIGWINCH does for OpenSSH.
fn console_size(
    args: &SshArgs,
    profile: &SessionProfile,
    interactive: bool,
    resize_tx: tokio::sync::mpsc::UnboundedSender<SessionCommand>,
) -> (u16, u16) {
    let follow = interactive && args.cols.is_none() && args.rows.is_none();
    let size = match crate::rawterm::size() {
        Some(size) if follow => size,
        _ => (profile.cols.max(1), profile.rows.max(1)),
    };
    if follow {
        tokio::spawn(async move {
            let mut last = size;
            loop {
                tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                if let Some(now) = crate::rawterm::size() {
                    if now != last {
                        last = now;
                        if resize_tx.send(SessionCommand::Resize(now.0, now.1)).is_err() {
                            break;
                        }
                    }
                }
            }
        });
    }
    size
}

/// Drive an interactive session to its end. On a raw console Ctrl-C is a
/// key for the server; otherwise it closes the session.
async fn finish_session(
    run: impl std::future::Future<Output = Result<()>>,
    cmd_tx: tokio::sync::mpsc::UnboundedSender<SessionCommand>,
    raw: Option<crate::rawterm::RawGuard>,
) -> Result<()> {
    tokio::pin!(run);
    if raw.is_some() {
        let result = run.await;
        drop(raw);
        return result;
    }
    tokio::select! {
        r = &mut run => r?,
        _ = tokio::signal::ctrl_c() => {
            let _ = cmd_tx.send(SessionCommand::Close);
            let _ = run.await;
        }
    }
    Ok(())
}

async fn cmd_share_nc(spec: &str, name: &str) -> Result<i32> {
    let (host, port) = crate::share::parse_target(spec)?;
    let stream = crate::share::connect_direct_tcpip(name, &host, port).await?;
    let (mut rd, mut wr) = tokio::io::split(stream);
    let mut stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let upstream = async {
        let _ = tokio::io::copy(&mut stdin, &mut wr).await;
        let _ = wr.shutdown().await;
    };
    let downstream = async {
        let _ = tokio::io::copy(&mut rd, &mut stdout).await;
    };
    tokio::select! {
        _ = upstream => {}
        _ = downstream => {}
    }
    Ok(0)
}

async fn cmd_tftp(args: TftpArgs) -> Result<i32> {
    let server = crate::tftp::TftpServer::bind(&args.bind, &args.root).await?;
    let addr = server.local_addr()?;
    eprintln!(
        "TFTP server listening on {addr} serving {}",
        args.root.display()
    );
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
    let run = server.serve(stop_rx);
    tokio::pin!(run);
    tokio::select! {
        result = &mut run => result?,
        _ = tokio::signal::ctrl_c() => {
            let _ = stop_tx.send(());
            let _ = run.await;
        }
    }
    Ok(0)
}

async fn cmd_http(args: HttpArgs) -> Result<i32> {
    let server = crate::http::HttpServer::bind(&args.bind, &args.root).await?;
    let addr = server.local_addr()?;
    eprintln!(
        "HTTP server listening on {addr} serving {}",
        args.root.display()
    );
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
    let run = server.serve(stop_rx);
    tokio::pin!(run);
    tokio::select! {
        result = &mut run => result?,
        _ = tokio::signal::ctrl_c() => {
            let _ = stop_tx.send(());
            let _ = run.await;
        }
    }
    Ok(0)
}

async fn cmd_nfs(args: NfsArgs) -> Result<i32> {
    let server = crate::nfs::NfsServer::bind(&args.bind, &args.root).await?;
    let addr = server.local_addr()?;
    eprintln!(
        "NFSv3 server listening on {addr} exporting {} (TCP only; no portmapper/mountd/LOCK/ACL)",
        args.root.display()
    );
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
    let run = server.serve(stop_rx);
    tokio::pin!(run);
    tokio::select! {
        result = &mut run => result?,
        _ = tokio::signal::ctrl_c() => {
            let _ = stop_tx.send(());
            let _ = run.await;
        }
    }
    Ok(0)
}

fn parse_xserver_size(value: &str) -> Result<(u16, u16)> {
    let (width, height) = value
        .split_once('x')
        .or_else(|| value.split_once('X'))
        .ok_or_else(|| anyhow!("size must be WIDTHxHEIGHT, e.g. 1280x800"))?;
    let width: u16 = width.trim().parse().context("parse X server width")?;
    let height: u16 = height.trim().parse().context("parse X server height")?;
    crate::xserver::validate_window_size(width, height)?;
    Ok((width, height))
}

async fn cmd_xserver(args: XServerArgs) -> Result<i32> {
    let port = crate::xserver::display_port(args.display)?;
    let (width, height) = parse_xserver_size(&args.size)?;
    let bind = args
        .bind
        .clone()
        .unwrap_or_else(|| format!("127.0.0.1:{port}"));
    let server = crate::xserver::X11Server::bind(&bind, args.display, width, height).await?;
    let addr = server.local_addr()?;
    eprintln!(
        "Embedded X11 server listening on {addr} for DISPLAY=:{} ({}x{}); minimal core protocol subset only",
        args.display, width, height
    );
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
    let run = server.serve(stop_rx);
    tokio::pin!(run);
    tokio::select! {
        result = &mut run => result?,
        _ = tokio::signal::ctrl_c() => {
            let _ = stop_tx.send(());
            let _ = run.await;
        }
    }
    Ok(0)
}

async fn cmd_share(args: ShareArgs) -> Result<i32> {
    let (profile, _store) = resolve_profile(args.target.as_deref(), &args.conn)?;
    let opts = default_connect_options(&profile, &args.conn)?;
    eprintln!("sharing SSH connection as '{}'", args.name);
    ssh::run_share_master(&profile, &opts, &args.name).await?;
    Ok(0)
}

async fn cmd_exec(args: ExecArgs) -> Result<i32> {
    if args.command.is_empty() {
        bail!("exec requires a remote command");
    }
    let command = args.command.join(" ");
    if args.conn.share && crate::share::exists(&args.conn.share_name).await {
        let (code, stdout, stderr) = ssh::run_exec_shared(&args.conn.share_name, &command).await?;
        std::io::stdout().write_all(&stdout)?;
        std::io::stderr().write_all(&stderr)?;
        return Ok(code as i32);
    }
    let (profile, _store) = resolve_profile(args.target.as_deref(), &args.conn)?;
    let mut opts = default_connect_options(&profile, &args.conn)?;
    if args.conn.share {
        opts.share_name = Some(args.conn.share_name.clone());
    }
    let (code, stdout, stderr) = ssh::run_exec(&profile, &opts, &command).await?;
    std::io::stdout().write_all(&stdout)?;
    std::io::stderr().write_all(&stderr)?;
    Ok(code as i32)
}

fn remote_basename(p: &str) -> String {
    p.trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or(p)
        .to_string()
}

async fn sftp_run_line(
    client: &SftpClient,
    cwd: &mut String,
    line: &str,
    keep_going: &mut bool,
) -> Result<()> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return Ok(());
    }
    // Quotes keep names with spaces together: get "My File.txt"
    let words = ssh::split_shell_words(line)?;
    let mut parts = words.iter().map(String::as_str);
    let cmd = parts.next().unwrap_or("");
    let (recursive, mut parts): (bool, Vec<&str>) = {
        let rest: Vec<&str> = parts.collect();
        let recursive = rest.first() == Some(&"-r");
        (recursive, rest.into_iter().filter(|a| *a != "-r").collect())
    };
    parts.truncate(2);
    let arg1 = parts.first().copied();
    let arg2 = parts.get(1).copied();
    if let Some(command) = cmd.strip_prefix('!') {
        let shell_line = line.trim_start().trim_start_matches('!').trim();
        let shell_line = if shell_line.is_empty() { command } else { shell_line };
        let status = if cfg!(windows) {
            std::process::Command::new("cmd").args(["/C", shell_line]).status()
        } else {
            std::process::Command::new("sh").args(["-c", shell_line]).status()
        };
        status.with_context(|| format!("run local command {shell_line}"))?;
        return Ok(());
    }
    match cmd {
        "ls" | "dir" => {
            let path = arg1.map(|p| resolve_remote(cwd, p)).unwrap_or_else(|| cwd.clone());
            let entries = client.list(&path).await?;
            for e in entries {
                println!("{:<10} {:>12}  {}", if e.is_dir { "<DIR>" } else { "-" }, e.size, e.name);
            }
        }
        "cd" => {
            let path = arg1.map(|p| resolve_remote(cwd, p)).unwrap_or_else(|| "/".into());
            *cwd = client.canonicalize(&path).await?;
            println!("Remote directory: {cwd}");
        }
        "pwd" => println!("Remote directory: {cwd}"),
        "get" => {
            let Some(remote) = arg1 else { bail!("usage: get REMOTE [LOCAL]"); };
            let remote_path = resolve_remote(cwd, remote);
            let local = arg2.map(PathBuf::from).unwrap_or_else(|| PathBuf::from(remote_basename(&remote_path)));
            let n = if recursive || client.is_dir(&remote_path).await {
                client.download_recursive(&remote_path, &local).await?
            } else {
                client.download(&remote_path, &local).await?
            };
            println!("Downloaded {remote_path} -> {} ({n} bytes)", local.display());
        }
        "put" => {
            let Some(local_s) = arg1 else { bail!("usage: put LOCAL [REMOTE]"); };
            let local = PathBuf::from(local_s);
            let remote = arg2.map(|r| resolve_remote(cwd, r)).unwrap_or_else(|| resolve_remote(cwd, &local.file_name().unwrap_or_default().to_string_lossy()));
            let meta = tokio::fs::metadata(&local).await?;
            let n = if meta.is_dir() { client.upload_recursive(&local, &remote).await? } else { client.upload(&local, &remote).await? };
            println!("Uploaded {} -> {remote} ({n} bytes)", local.display());
        }
        "mkdir" => {
            let p = arg1.ok_or_else(|| anyhow!("usage: mkdir PATH"))?;
            client.mkdir(&resolve_remote(cwd, p)).await?;
        }
        "rm" => {
            let p = arg1.ok_or_else(|| anyhow!("usage: rm PATH"))?;
            client.remove_file(&resolve_remote(cwd, p)).await?;
        }
        "rmdir" => {
            let p = arg1.ok_or_else(|| anyhow!("usage: rmdir PATH"))?;
            client.remove_dir(&resolve_remote(cwd, p)).await?;
        }
        "mv" => {
            let (Some(a), Some(b)) = (arg1, arg2) else { bail!("usage: mv FROM TO"); };
            client.rename(&resolve_remote(cwd, a), &resolve_remote(cwd, b)).await?;
        }
        "chmod" => {
            let (Some(mode), Some(path)) = (arg1, arg2) else { bail!("usage: chmod MODE PATH (octal, e.g. 644)"); };
            let mode = u32::from_str_radix(mode, 8).map_err(|_| anyhow!("chmod mode must be octal, e.g. 644"))?;
            client.chmod(&resolve_remote(cwd, path), mode).await?;
        }
        "lcd" => {
            let dir = arg1.map(PathBuf::from).or_else(dirs::home_dir).ok_or_else(|| anyhow!("usage: lcd PATH"))?;
            std::env::set_current_dir(&dir).with_context(|| format!("lcd {}", dir.display()))?;
            println!("New local directory is {}", std::env::current_dir()?.display());
        }
        "lpwd" => println!("Current local directory is {}", std::env::current_dir()?.display()),
        "exit" | "quit" | "bye" => *keep_going = false,
        "help" | "?" => println!("Commands: ls [path], cd [path], pwd, get [-r] REMOTE [LOCAL], put LOCAL [REMOTE], mkdir PATH, rm PATH, rmdir PATH, mv FROM TO, chmod MODE PATH, lcd [PATH], lpwd, !COMMAND, exit"),
        other => bail!("unknown sftp command: {other}"),
    }
    Ok(())
}

fn resolve_remote(cwd: &str, path: &str) -> String {
    if path.starts_with('/') {
        path.to_string()
    } else if path.starts_with('~') || path == "." {
        path.to_string()
    } else {
        ssh::join_remote(cwd, path)
    }
}

async fn cmd_sftp(args: SftpArgs) -> Result<i32> {
    let (profile, _store) = resolve_profile(args.target.as_deref(), &args.conn)?;
    let opts = default_connect_options(&profile, &args.conn)?;
    let client = SftpClient::connect(&profile, &opts).await?;
    let mut cwd = client.cwd().await.unwrap_or_else(|_| ".".into());
    if let Some(path) = &args.list {
        let p = resolve_remote(&cwd, path);
        cwd = client.canonicalize(&p).await.unwrap_or(p.clone());
        for e in client.list(&cwd).await? {
            println!(
                "{:<10} {:>12}  {}",
                if e.is_dir { "<DIR>" } else { "-" },
                e.size,
                e.name
            );
        }
        return Ok(0);
    }
    if let Some(get) = &args.get {
        let rp = resolve_remote(&cwd, &get[0]);
        let local = get
            .get(1)
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(remote_basename(&rp)));
        let n = client.download(&rp, &local).await?;
        println!("Downloaded {rp} -> {} ({n} bytes)", local.display());
        return Ok(0);
    }
    if let Some(put) = &args.put {
        let local = PathBuf::from(&put[0]);
        let rp = resolve_remote(&cwd, &put[1]);
        let n = client.upload(&local, &rp).await?;
        println!("Uploaded {} -> {rp} ({n} bytes)", local.display());
        return Ok(0);
    }
    let mut lines: Vec<String> = args.commands.clone();
    if let Some(file) = &args.batch {
        let text = tokio::fs::read_to_string(file)
            .await
            .with_context(|| format!("read batch {}", file.display()))?;
        lines.extend(text.lines().map(|l| l.to_string()));
    }
    if !lines.is_empty() {
        let mut keep = true;
        for line in lines {
            if let Err(e) = sftp_run_line(&client, &mut cwd, &line, &mut keep).await {
                eprintln!("error: {e}");
                if args.batch.is_some() {
                    return Ok(1);
                }
            }
            if !keep {
                break;
            }
        }
        return Ok(0);
    }
    let mut keep = true;
    let stdin = std::io::stdin();
    while keep {
        print!("sftp> ");
        std::io::stdout().flush()?;
        let mut line = String::new();
        if stdin.lock().read_line(&mut line)? == 0 {
            break;
        }
        if let Err(e) = sftp_run_line(&client, &mut cwd, &line, &mut keep).await {
            eprintln!("error: {e}");
        }
    }
    Ok(0)
}

#[derive(Debug, Clone)]
struct RemoteSpec {
    user: String,
    host: String,
    port: Option<u16>,
    path: String,
}

fn parse_remote_spec(spec: &str) -> Option<RemoteSpec> {
    if spec.len() >= 2 && spec.as_bytes()[1] == b':' && spec.as_bytes()[0].is_ascii_alphabetic() {
        return None; // Windows drive path
    }
    let (left, path) = spec.split_once(':')?;
    if left.is_empty() {
        return None;
    }
    let (user, hostport) = match left.rsplit_once('@') {
        Some((u, h)) => (u.to_string(), h),
        None => (String::new(), left),
    };
    let (host, port) = if let Some(rest) = hostport.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = rest[..end].to_string();
        let after = &rest[end + 1..];
        let port = after.strip_prefix(':').and_then(|p| p.parse().ok());
        (host, port)
    } else if let Some((h, p)) = hostport.rsplit_once(':') {
        match p.parse::<u16>() {
            Ok(n) => (h.to_string(), Some(n)),
            Err(_) => (hostport.to_string(), None),
        }
    } else {
        (hostport.to_string(), None)
    };
    Some(RemoteSpec {
        user,
        host,
        port,
        path: path.to_string(),
    })
}

fn profile_for_spec(conn: &ConnectionArgs, spec: &RemoteSpec) -> Result<SessionProfile> {
    // `--load` starts from the saved session, like `tether ssh --load`; the
    // host in the path still wins so `--load prod web2:/tmp` reaches web2.
    let mut p = match &conn.load {
        Some(name) => config_store()
            .load()?
            .find_session(name)
            .cloned()
            .ok_or_else(|| anyhow!("saved session not found: {name}"))?,
        None => {
            let mut p = SessionProfile::default();
            p.auth = AuthMethod::Password;
            p
        }
    };
    p.protocol = Protocol::Ssh;
    p.name = format!("{}@{}", spec.user, spec.host);
    p.host = spec.host.clone();
    p.port = conn.port.or(spec.port).unwrap_or(if conn.load.is_some() { p.port } else { 22 });
    if !spec.user.is_empty() {
        p.username = spec.user.clone();
    } else if let Some(user) = &conn.user {
        p.username = user.clone();
    }
    if let Some(id) = &conn.identity {
        p.key_path = Some(id.clone());
        p.auth = AuthMethod::PublicKey;
    }
    if let Some(cert) = &conn.certificate {
        p.certificate_path = Some(cert.clone());
    }
    if conn.strict_host_key {
        p.strict_host_key = true;
    }
    if let Some(jump) = &conn.proxy_jump {
        p.proxy_jump = (!jump.trim().is_empty() && !jump.eq_ignore_ascii_case("none"))
            .then(|| jump.trim().to_string());
    }
    if let Some(command) = &conn.proxy_command {
        p.proxy_command = (!command.trim().is_empty() && !command.eq_ignore_ascii_case("none"))
            .then(|| command.trim().to_string());
    }
    Ok(p)
}

async fn cmd_scp(args: ScpArgs) -> Result<i32> {
    let _ = args.sftp;
    if args.paths.len() < 2 {
        bail!("scp requires SOURCE... DEST");
    }
    let dest = args.paths.last().unwrap();
    let sources = &args.paths[..args.paths.len() - 1];
    let dest_remote = parse_remote_spec(dest);
    let source_remotes: Vec<Option<RemoteSpec>> =
        sources.iter().map(|s| parse_remote_spec(s)).collect();
    let any_remote_src = source_remotes.iter().any(|r| r.is_some());
    if args.legacy_scp {
        match (any_remote_src, dest_remote.is_some()) {
            (false, true) => {
                let spec = dest_remote.unwrap();
                let profile = profile_for_spec(&args.conn, &spec)?;
                let opts = default_connect_options(&profile, &args.conn)?;
                let local_paths: Vec<PathBuf> = sources.iter().map(PathBuf::from).collect();
                let bytes =
                    ssh::scp_upload(&profile, &opts, &local_paths, &spec.path, args.recursive)
                        .await?;
                eprintln!("SCP upload complete ({bytes} bytes)");
                return Ok(0);
            }
            (true, false) => {
                if sources.len() > 1 {
                    bail!("multiple remote sources require a local directory destination");
                }
                if source_remotes[0].is_none() {
                    bail!("cannot mix local and remote sources");
                }
                let spec = source_remotes[0].clone().unwrap();
                let profile = profile_for_spec(&args.conn, &spec)?;
                let opts = default_connect_options(&profile, &args.conn)?;
                let bytes =
                    ssh::scp_download(&profile, &opts, &spec.path, Path::new(dest), args.recursive)
                        .await?;
                eprintln!("SCP download complete ({bytes} bytes)");
                return Ok(0);
            }
            (true, true) => bail!("remote-to-remote copy is not supported; download then upload"),
            (false, false) => bail!("scp requires at least one remote path"),
        }
    }
    match (any_remote_src, dest_remote.is_some()) {
        (false, true) => {
            let spec = dest_remote.unwrap();
            let profile = profile_for_spec(&args.conn, &spec)?;
            let opts = default_connect_options(&profile, &args.conn)?;
            let client = SftpClient::connect(&profile, &opts).await?;
            let dest_is_dir = spec.path.ends_with('/') || sources.len() > 1;
            for src in sources {
                let local = Path::new(src);
                let meta = tokio::fs::metadata(local)
                    .await
                    .with_context(|| format!("stat {}", local.display()))?;
                if meta.is_dir() && !args.recursive {
                    bail!("{} is a directory (use -r)", local.display());
                }
                let remote = if dest_is_dir {
                    ssh::join_remote(
                        &spec.path,
                        &local.file_name().unwrap_or_default().to_string_lossy(),
                    )
                } else {
                    spec.path.clone()
                };
                let n = if meta.is_dir() {
                    client.upload_recursive(local, &remote).await?
                } else {
                    client.upload(local, &remote).await?
                };
                eprintln!("{} -> {remote} ({n} bytes)", local.display());
            }
            Ok(0)
        }
        (true, false) => {
            if sources.len() > 1 {
                bail!("multiple remote sources require a local directory destination");
            }
            if source_remotes[0].is_none() {
                bail!("cannot mix local and remote sources");
            }
            let spec = source_remotes[0].clone().unwrap();
            let profile = profile_for_spec(&args.conn, &spec)?;
            let opts = default_connect_options(&profile, &args.conn)?;
            let client = SftpClient::connect(&profile, &opts).await?;
            let local = Path::new(dest);
            let local_is_dir = tokio::fs::metadata(local)
                .await
                .map(|m| m.is_dir())
                .unwrap_or(false)
                || dest.ends_with('/')
                || dest.ends_with('\\');
            let is_dir = args.recursive || spec.path.ends_with('/');
            let target = if local_is_dir {
                local.join(remote_basename(&spec.path))
            } else {
                local.to_path_buf()
            };
            let n = if is_dir {
                client.download_recursive(&spec.path, &target).await?
            } else {
                client.download(&spec.path, &target).await?
            };
            eprintln!("{} -> {} ({n} bytes)", spec.path, target.display());
            Ok(0)
        }
        (true, true) => bail!("remote-to-remote copy is not supported; download then upload"),
        (false, false) => bail!("scp requires at least one remote path"),
    }
}

fn write_output(path: &Path, data: &[u8], force: bool) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    crate::ppk::write_private_file(path, data, force).map_err(|err| {
        if err.kind() == std::io::ErrorKind::AlreadyExists {
            anyhow::anyhow!("{} already exists (use --force to overwrite)", path.display())
        } else {
            anyhow::Error::new(err).context(format!("create {}", path.display()))
        }
    })?;
    Ok(())
}

fn format_private_key(
    key: &PrivateKey,
    format: KeyFormat,
    version: PpkVersion,
    passphrase: Option<&str>,
) -> Result<String> {
    let v = match version {
        PpkVersion::V2 => 2,
        PpkVersion::V3 => 3,
    };
    match format {
        KeyFormat::Ppk | KeyFormat::PpkV2 => {
            let version = if matches!(format, KeyFormat::PpkV2) {
                2
            } else {
                v
            };
            let opts = PpkSaveOptions {
                version,
                passphrase: passphrase.map(|s| s.to_string()),
                ..Default::default()
            };
            ppk::save_ppk(key, &opts).map_err(|e| anyhow!(e))
        }
        KeyFormat::OpenSsh => ppk::save_openssh_text(key, passphrase).map_err(|e| anyhow!(e)),
        KeyFormat::Public => Ok(key.public_key().to_openssh().map_err(|e| anyhow!(e))? + "\n"),
    }
}

/// `--encrypt` with an empty passphrase would silently write an unencrypted private
/// key, so refuse it for every private-key format.
fn require_encrypt_passphrase(encrypt: bool, format: KeyFormat, pass: Option<&str>) -> Result<()> {
    if encrypt && pass.unwrap_or("").is_empty() && !matches!(format, KeyFormat::Public) {
        bail!("--encrypt requires a non-empty passphrase (use --passphrase-file or --passphrase-env)");
    }
    Ok(())
}

fn cmd_keygen(cmd: KeygenCmd) -> Result<i32> {
    match cmd.command {
        KeygenSub::Generate {
            key_type,
            bits,
            output,
            format,
            comment,
            ppk_version,
            encrypt,
            passphrase_file,
            passphrase_env,
            force,
        } => {
            let pass = passphrase_from(
                passphrase_file.as_ref(),
                passphrase_env.as_deref(),
                "New key passphrase: ",
                encrypt,
            )?;
            require_encrypt_passphrase(encrypt, format, pass.as_deref())?;
            let key = ppk::generate_key(&key_type, bits, &comment).map_err(|e| anyhow!(e))?;
            let text = format_private_key(
                &key,
                format,
                ppk_version,
                if encrypt { pass.as_deref() } else { None },
            )?;
            write_output(&output, text.as_bytes(), force)?;
            eprintln!(
                "Wrote {} ({} {}",
                output.display(),
                key.algorithm().as_str(),
                key.public_key().fingerprint(HashAlg::Sha256)
            );
            println!("{}", key.public_key().to_openssh()?);
            Ok(0)
        }
        KeygenSub::Inspect {
            input,
            passphrase_file,
            passphrase_env,
        } => {
            let text = std::fs::read_to_string(&input)
                .with_context(|| format!("read {}", input.display()))?;
            let (version, comment, key) = if text.trim_start().starts_with("PuTTY-User-Key-File-") {
                let parsed = PpkFile::parse(&text).map_err(|e| anyhow!(e))?;
                let needed = parsed.encryption != "none";
                let pass = passphrase_from(
                    passphrase_file.as_ref(),
                    passphrase_env.as_deref(),
                    "Key passphrase: ",
                    needed,
                )?;
                if needed && pass.is_none() {
                    bail!("encrypted PPK requires --passphrase-file, --passphrase-env, or a terminal prompt");
                }
                let value = parsed
                    .decrypt(pass.as_deref().unwrap_or(""))
                    .map_err(|e| anyhow!(e))?;
                (Some(parsed.version), parsed.comment.clone(), value)
            } else {
                let encrypted = text.contains("ENCRYPTED");
                let pass = passphrase_from(
                    passphrase_file.as_ref(),
                    passphrase_env.as_deref(),
                    "Key passphrase: ",
                    encrypted,
                )?;
                let key =
                    ppk::load_private_key_text(&text, pass.as_deref()).map_err(|e| anyhow!(e))?;
                (None, key.comment().to_string(), key)
            };
            println!("File: {}", input.display());
            println!("Algorithm: {}", key.algorithm().as_str());
            println!(
                "Fingerprint: {}",
                key.public_key().fingerprint(HashAlg::Sha256)
            );
            println!("Comment: {comment}");
            if let Some(v) = version {
                println!("Format: PuTTY-User-Key-File-{v}");
            } else {
                println!("Format: OpenSSH");
            }
            println!("Public: {}", key.public_key().to_openssh()?);
            Ok(0)
        }
        KeygenSub::Convert {
            input,
            output,
            format,
            ppk_version,
            passphrase_file,
            passphrase_env,
            new_passphrase_file,
            new_passphrase_env,
            encrypt,
            force,
        } => {
            let key =
                load_key_for_cli(&input, passphrase_file.as_ref(), passphrase_env.as_deref())?;
            let pass = passphrase_from(
                new_passphrase_file.as_ref(),
                new_passphrase_env.as_deref(),
                "New key passphrase: ",
                encrypt,
            )?;
            require_encrypt_passphrase(encrypt, format, pass.as_deref())?;
            let text = format_private_key(
                &key,
                format,
                ppk_version,
                if encrypt { pass.as_deref() } else { None },
            )?;
            write_output(&output, text.as_bytes(), force)?;
            eprintln!("Converted {} -> {}", input.display(), output.display());
            Ok(0)
        }
        KeygenSub::Public {
            input,
            passphrase_file,
            passphrase_env,
        } => {
            let key =
                load_key_for_cli(&input, passphrase_file.as_ref(), passphrase_env.as_deref())?;
            println!("{}", key.public_key().to_openssh()?);
            Ok(0)
        }
    }
}

async fn cmd_agent(cmd: AgentCmd) -> Result<i32> {
    match cmd.command {
        AgentSub::Start {
            socket,
            keys,
            passphrase_file,
            passphrase_env,
            pageant,
            openssh_config,
        } => {
            let mut loaded = Vec::new();
            for path in keys {
                loaded.push(load_key_for_cli(
                    &path,
                    passphrase_file.as_ref(),
                    passphrase_env.as_deref(),
                )?);
            }
            if pageant {
                let pipe = agent::pageant_pipe_name()?;
                if let Some(path) = &openssh_config {
                    let content = format!("IdentityAgent \"{}\"\n", pipe.replace('\\', "\\\\"));
                    std::fs::write(path, content)
                        .with_context(|| format!("write OpenSSH config {}", path.display()))?;
                }
                eprintln!(
                    "Tether Pageant-compatible agent listening on {pipe} ({} key(s))",
                    loaded.len()
                );
                agent::serve_pageant(loaded).await?;
            } else {
                eprintln!(
                    "Tether agent listening on {socket} ({} key(s)); set TETHER_AGENT_SOCK={socket}",
                    loaded.len()
                );
                eprintln!("Use --pageant to serve on PuTTY Pageant's Windows named pipe.");
                agent::serve(&socket, loaded).await?;
            }
            Ok(0)
        }
        AgentSub::List { socket } => {
            let ids = agent::list_identities(&socket).await?;
            if ids.is_empty() {
                println!("No identities in agent at {socket}");
            }
            for id in ids {
                println!("{} {} {}", id.key_type, id.fingerprint(), id.comment);
            }
            Ok(0)
        }
        AgentSub::Add {
            key,
            socket,
            passphrase_file,
            passphrase_env,
        } => {
            let private =
                load_key_for_cli(&key, passphrase_file.as_ref(), passphrase_env.as_deref())?;
            agent::add_identity(&socket, &private).await?;
            eprintln!("Added {} to {socket}", key.display());
            Ok(0)
        }
        AgentSub::Remove {
            fingerprint,
            socket,
        } => {
            let ids = agent::list_identities(&socket).await?;
            let needle = fingerprint.trim();
            let target = ids
                .iter()
                .find(|i| {
                    i.fingerprint() == needle
                        || i.fingerprint().trim_start_matches("SHA256:")
                            == needle.trim_start_matches("SHA256:")
                        || i.comment == needle
                })
                .ok_or_else(|| anyhow!("no identity matches {fingerprint}"))?;
            agent::remove_identity(&socket, &target.blob).await?;
            Ok(0)
        }
        AgentSub::RemoveAll { socket } => {
            agent::remove_all(&socket).await?;
            Ok(0)
        }
    }
}

async fn cmd_diag(cmd: DiagCmd) -> Result<i32> {
    match cmd.command {
        DiagSub::Dns { host, port } => {
            let r = diag::dns_lookup(&host, port).await?;
            for a in r.addresses {
                println!("{a}");
            }
        }
        DiagSub::Ports {
            host,
            ports,
            timeout_ms,
        } => {
            let ports = diag::parse_ports(&ports)?;
            let results = diag::scan_ports(&host, &ports, timeout_ms).await;
            for r in results {
                if r.open {
                    println!("{}:{} open", host, r.port);
                } else if let Some(e) = r.error {
                    println!("{}:{} closed ({e})", host, r.port);
                } else {
                    println!("{}:{} closed", host, r.port);
                }
            }
        }
        DiagSub::Ping { host, count } => {
            let r = diag::ping(&host, count, 2000).await?;
            print!("{}", r.output);
            return Ok(if r.reachable { 0 } else { 1 });
        }
        DiagSub::Wake { mac, target, port } => {
            let packet = diag::wake_on_lan(&mac, target.as_deref(), port).await?;
            println!("sent {} byte magic packet for {mac}", packet.len());
        }
        DiagSub::Scan {
            target,
            ports,
            timeout_ms,
        } => {
            let spec = target
                .or_else(netscan::detect_local_subnet)
                .ok_or_else(|| anyhow!("could not detect local subnet; pass a target CIDR/IP"))?;
            let targets = netscan::parse_ip_targets(&spec)?;
            let ports = diag::parse_ports(&ports)?;
            eprintln!(
                "Scanning {} host(s) across {} port(s)...",
                targets.len(),
                ports.len()
            );
            let hosts = netscan::scan_network(&targets, &ports, timeout_ms).await;
            if hosts.is_empty() {
                println!("No active hosts discovered in {spec}");
            }
            for h in hosts {
                let mac = h.mac.as_deref().unwrap_or("-");
                let ports_str = if h.open_ports.is_empty() {
                    "-".to_string()
                } else {
                    h.open_ports
                        .iter()
                        .map(u16::to_string)
                        .collect::<Vec<_>>()
                        .join(",")
                };
                let latency = h
                    .latency_ms
                    .map(|ms| format!("{ms}ms"))
                    .unwrap_or_else(|| "-".into());
                let creds_hint = format!(
                    "{} {}",
                    h.device_hint,
                    h.hostname.as_deref().unwrap_or("")
                );
                let creds = device_creds::suggest_for_device(&h.vendor, &creds_hint);
                let cred_hint = creds
                    .first()
                    .map(|c| format!("  default={}/{}", c.username, c.password_display()))
                    .unwrap_or_default();
                let hint = if h.device_hint.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", h.device_hint)
                };
                let host_label = match &h.hostname {
                    Some(name) => format!("{} ({name})", h.ip),
                    None => h.ip.clone(),
                };
                println!(
                    "{:<24}  {:<17}  {} [{}]{}  ports={}  rtt={}{}",
                    host_label,
                    mac,
                    h.vendor,
                    h.device_type.label(),
                    hint,
                    ports_str,
                    latency,
                    cred_hint
                );
            }
        }
        DiagSub::Oui { mac } => {
            let norm = netscan::normalize_mac(&mac)
                .ok_or_else(|| anyhow!("invalid or non-unicast MAC address: {mac}"))?;
            match netscan::lookup_oui(&norm) {
                Some(info) => {
                    println!(
                        "{norm}  {} [{}]{}",
                        info.vendor,
                        info.device_type.label(),
                        if info.locally_administered {
                            " (locally administered)"
                        } else {
                            ""
                        }
                    );
                    let creds = device_creds::suggest_for_device(&info.vendor, "");
                    for c in creds {
                        println!(
                            "  default: {} {}  {}:{}  {}/{}  {}",
                            c.brand,
                            c.model,
                            c.protocol,
                            c.port,
                            c.username,
                            c.password_display(),
                            c.notes
                        );
                    }
                }
                None => println!("{norm}  Unknown vendor"),
            }
        }
        DiagSub::Creds { query, category } => {
            let cat = match category.as_deref() {
                Some(raw) => Some(
                    DeviceCategory::parse(raw)
                        .ok_or_else(|| anyhow!("unknown category: {raw}"))?,
                ),
                None => None,
            };
            let matches = device_creds::search_credentials(query.as_deref().unwrap_or(""), cat);
            if matches.is_empty() {
                println!("No matching default credentials.");
            }
            for c in matches {
                println!(
                    "{} {} [{}]  {}:{}  {}/{}  {}",
                    c.brand,
                    c.model,
                    c.category.label(),
                    c.protocol,
                    c.port,
                    c.username,
                    c.password_display(),
                    c.notes
                );
            }
        }
    }
    Ok(0)
}

fn merge_sessions(store: &ConfigStore, imported: Vec<SessionProfile>) -> Result<i32> {
    // Never replace a config we could not read: that would drop every saved session.
    let mut cfg = store.load()?;
    let count = imported.len();
    for mut p in imported {
        if p.name.trim().is_empty() {
            p.name = p.display_name();
        }
        cfg.upsert_session(p);
    }
    store.save(&cfg)?;
    println!("Imported {count} session(s) into {}", store.path.display());
    Ok(0)
}

fn cmd_import(cmd: ImportCmd) -> Result<i32> {
    let store = config_store();
    match cmd.command {
        ImportSub::PuttyReg { file } => {
            let text = std::fs::read_to_string(&file)
                .with_context(|| format!("read {}", file.display()))?;
            merge_sessions(&store, import_putty_reg(&text))
        }
        ImportSub::Openssh { file } => {
            let text = std::fs::read_to_string(&file)
                .with_context(|| format!("read {}", file.display()))?;
            merge_sessions(&store, import_openssh_config(&text))
        }
        ImportSub::Mobaxterm { file } => {
            let text = std::fs::read_to_string(&file)
                .with_context(|| format!("read {}", file.display()))?;
            merge_sessions(&store, import_mobaxterm_ini(&text))
        }
    }
}

fn cmd_export(cmd: ExportCmd) -> Result<i32> {
    let cfg = config_store().load()?;
    let (file, text) = match cmd.command {
        ExportSub::Openssh { file } => (file, export_openssh_config(&cfg.sessions)),
        ExportSub::Mobaxterm { file } => (file, export_mobaxterm_ini(&cfg.sessions)),
        ExportSub::Toml { file } => (file, toml::to_string_pretty(&cfg)?),
    };
    if let Some(parent) = file.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(&file, text).with_context(|| format!("write {}", file.display()))?;
    println!("Wrote {}", file.display());
    Ok(0)
}

// SFTP helper: use client.canonicalize(); kept here for subcommand ergonomics.

pub fn run() -> Result<i32> {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let headless_gui = raw.iter().any(|arg| {
        matches!(
            arg.as_str(),
            "--snap"
                | "--tree"
                | "--script"
                | "--list-scenes"
                | "--list-windows"
                | "--list-stories"
                | "--trace"
                | "--strip"
                | "--video"
                | "--html"
                | "--frames"
                | "--keys"
                | "--pointer"
                | "--playground"
        ) || arg.starts_with("--snap=")
    });
    if headless_gui {
        return crate::ui::run();
    }
    let cli = Cli::parse();
    let Some(command) = cli.command else {
        return crate::ui::run();
    };
    match command {
        Command::Gui => crate::ui::run(),
        Command::Keygen(c) => cmd_keygen(c),
        Command::Import(c) => cmd_import(c),
        Command::Export(c) => cmd_export(c),
        other => {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            let result = rt.block_on(async move {
                match other {
                    Command::Ssh(a) => cmd_ssh(a).await,
                    Command::Share(a) => cmd_share(a).await,
                    Command::Tftp(a) => cmd_tftp(a).await,
                    Command::Http(a) => cmd_http(a).await,
                    Command::Nfs(a) => cmd_nfs(a).await,
                    Command::XServer(a) => cmd_xserver(a).await,
                    Command::Exec(a) => cmd_exec(a).await,
                    Command::Sftp(a) => cmd_sftp(a).await,
                    Command::Scp(a) => cmd_scp(a).await,
                    Command::Agent(a) => cmd_agent(a).await,
                    Command::Diag(a) => cmd_diag(a).await,
                    _ => unreachable!(),
                }
            });
            // A console read can still be blocked waiting for a key; don't wait for
            // it, or `tether ssh` would hang after the remote shell exits.
            rt.shutdown_timeout(std::time::Duration::from_millis(200));
            result
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn import_does_not_overwrite_an_unreadable_config() {
        let dir = tempfile::tempdir().unwrap();
        let store = ConfigStore {
            path: dir.path().join("sessions.toml"),
        };
        let broken = "[[sessions]]\nname = \"prod\"\nhost = \n";
        std::fs::write(&store.path, broken).unwrap();
        let imported = vec![SessionProfile {
            name: "new".into(),
            host: "192.0.2.40".into(),
            ..Default::default()
        }];
        assert!(merge_sessions(&store, imported).is_err());
        assert_eq!(std::fs::read_to_string(&store.path).unwrap(), broken);
    }

    #[test]
    fn encrypt_needs_a_passphrase_for_every_private_format() {
        for format in [KeyFormat::Ppk, KeyFormat::OpenSsh] {
            assert!(require_encrypt_passphrase(true, format, None).is_err());
            assert!(require_encrypt_passphrase(true, format, Some("")).is_err());
            assert!(require_encrypt_passphrase(true, format, Some("long enough")).is_ok());
            assert!(require_encrypt_passphrase(false, format, None).is_ok());
        }
        assert!(require_encrypt_passphrase(true, KeyFormat::Public, None).is_ok());
    }
}
