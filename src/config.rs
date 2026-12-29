use anyhow::{Context, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Ssh,
    Telnet,
    Rlogin,
    Raw,
    Serial,
    Local,
}

impl Default for Protocol {
    fn default() -> Self {
        Self::Ssh
    }
}

impl std::fmt::Display for Protocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Protocol {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Ssh => "ssh",
            Self::Telnet => "telnet",
            Self::Rlogin => "rlogin",
            Self::Raw => "raw",
            Self::Serial => "serial",
            Self::Local => "local",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "ssh" | "ssh2" => Some(Self::Ssh),
            "telnet" => Some(Self::Telnet),
            "rlogin" => Some(Self::Rlogin),
            "raw" => Some(Self::Raw),
            "serial" => Some(Self::Serial),
            "local" | "shell" | "wsl" => Some(Self::Local),
            _ => None,
        }
    }

    pub const ALL: [Protocol; 6] = [
        Protocol::Ssh,
        Protocol::Telnet,
        Protocol::Rlogin,
        Protocol::Raw,
        Protocol::Serial,
        Protocol::Local,
    ];
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AuthMethod {
    Password,
    PublicKey,
    Agent,
    None,
}

impl Default for AuthMethod {
    fn default() -> Self {
        Self::Password
    }
}

impl std::fmt::Display for AuthMethod {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl AuthMethod {
    pub const ALL: [AuthMethod; 4] = [
        AuthMethod::Password,
        AuthMethod::PublicKey,
        AuthMethod::Agent,
        AuthMethod::None,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::PublicKey => "public key",
            Self::Agent => "agent",
            Self::None => "none",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct SessionProfile {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub folder: String,
    #[serde(default)]
    pub protocol: Protocol,
    #[serde(default = "default_host")]
    pub host: String,
    #[serde(default = "default_ssh_port")]
    pub port: u16,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub auth: AuthMethod,
    #[serde(default)]
    pub key_path: Option<PathBuf>,
    #[serde(default)]
    pub certificate_path: Option<PathBuf>,
    #[serde(default)]
    pub password_ref: Option<String>,
    #[serde(default = "default_term")]
    pub terminal_type: String,
    #[serde(default = "default_cols")]
    pub cols: u16,
    #[serde(default = "default_rows")]
    pub rows: u16,
    #[serde(default = "default_font")]
    pub font_size: f32,
    #[serde(default)]
    pub compression: bool,
    #[serde(default = "default_keepalive")]
    pub keepalive_secs: u64,
    #[serde(default)]
    pub agent_forward: bool,
    #[serde(default)]
    pub x11_forward: bool,
    #[serde(default)]
    pub proxy_jump: Option<String>,
    #[serde(default)]
    pub proxy_command: Option<String>,
    #[serde(default)]
    pub startup_command: Option<String>,
    #[serde(default)]
    pub serial_port: Option<String>,
    #[serde(default = "default_baud")]
    pub baud: u32,
    #[serde(default)]
    pub sftp_follow: bool,
    #[serde(default)]
    pub strict_host_key: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
}

fn default_host() -> String {
    String::new()
}

fn default_ssh_port() -> u16 {
    22
}

fn default_term() -> String {
    "xterm-256color".into()
}

fn default_cols() -> u16 {
    100
}

fn default_rows() -> u16 {
    30
}

fn default_font() -> f32 {
    14.0
}

fn default_keepalive() -> u64 {
    30
}

fn default_baud() -> u32 {
    9600
}

impl Default for SessionProfile {
    fn default() -> Self {
        Self {
            name: String::new(),
            folder: "User sessions".into(),
            protocol: Protocol::Ssh,
            host: default_host(),
            port: default_ssh_port(),
            username: String::new(),
            auth: AuthMethod::Password,
            key_path: None,
            certificate_path: None,
            password_ref: None,
            terminal_type: default_term(),
            cols: default_cols(),
            rows: default_rows(),
            font_size: default_font(),
            compression: false,
            keepalive_secs: default_keepalive(),
            agent_forward: false,
            x11_forward: false,
            proxy_jump: None,
            proxy_command: None,
            startup_command: None,
            serial_port: None,
            baud: default_baud(),
            sftp_follow: true,
            strict_host_key: false,
            tags: Vec::new(),
        }
    }
}

impl SessionProfile {
    pub fn display_name(&self) -> String {
        if !self.name.is_empty() {
            return self.name.clone();
        }
        let host = if self.protocol == Protocol::Serial {
            self.serial_port.clone().unwrap_or_else(|| "serial".into())
        } else {
            self.host.clone()
        };
        if self.username.is_empty() {
            format!("{}:{}", self.protocol.as_str(), host)
        } else {
            format!("{}@{}", self.username, host)
        }
    }

    pub fn target_host(&self) -> String {
        if self.protocol == Protocol::Serial {
            self.serial_port.clone().unwrap_or_else(|| "COM1".into())
        } else {
            self.host.clone()
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum TunnelKind {
    Local,
    Remote,
    Dynamic,
}

impl Default for TunnelKind {
    fn default() -> Self {
        Self::Local
    }
}

impl std::fmt::Display for TunnelKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl TunnelKind {
    pub const ALL: [TunnelKind; 3] = [TunnelKind::Local, TunnelKind::Remote, TunnelKind::Dynamic];
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Remote => "remote",
            Self::Dynamic => "dynamic",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct TunnelProfile {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub session: String,
    #[serde(default)]
    pub kind: TunnelKind,
    #[serde(default = "default_bind")]
    pub bind_host: String,
    #[serde(default)]
    pub bind_port: u16,
    #[serde(default = "default_dest")]
    pub dest_host: String,
    #[serde(default)]
    pub dest_port: u16,
    #[serde(default)]
    pub autostart: bool,
}

fn default_bind() -> String {
    "127.0.0.1".into()
}

fn default_dest() -> String {
    "127.0.0.1".into()
}

impl Default for TunnelProfile {
    fn default() -> Self {
        Self {
            name: String::new(),
            session: String::new(),
            kind: TunnelKind::Local,
            bind_host: default_bind(),
            bind_port: 8080,
            dest_host: default_dest(),
            dest_port: 80,
            autostart: false,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct MacroProfile {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub command: String,
    #[serde(default)]
    pub hotkey: String,
    #[serde(default)]
    pub append_cr: bool,
}

impl Default for MacroProfile {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            command: String::new(),
            hotkey: String::new(),
            append_cr: true,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Settings {
    #[serde(default = "default_theme")]
    pub theme: String,
    #[serde(default = "default_font")]
    pub font_size: f32,
    #[serde(default = "default_cols")]
    pub default_cols: u16,
    #[serde(default = "default_rows")]
    pub default_rows: u16,
    #[serde(default = "yes")]
    pub confirm_close: bool,
    #[serde(default = "yes")]
    pub sftp_follow: bool,
    #[serde(default)]
    pub store_passwords: bool,
    #[serde(default = "no")]
    pub strict_host_keys: bool,
    #[serde(default = "default_scrollback")]
    pub scrollback_lines: usize,
    #[serde(default = "yes")]
    pub show_cursor: bool,
    #[serde(default = "default_auto_lock")]
    pub auto_lock_minutes: u16,
}

fn default_auto_lock() -> u16 {
    15
}

fn default_theme() -> String {
    "obsidian".into()
}

fn yes() -> bool {
    true
}

fn no() -> bool {
    false
}

fn default_scrollback() -> usize {
    5000
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            theme: default_theme(),
            font_size: default_font(),
            default_cols: default_cols(),
            default_rows: default_rows(),
            confirm_close: true,
            sftp_follow: true,
            store_passwords: true,
            strict_host_keys: false,
            scrollback_lines: default_scrollback(),
            show_cursor: true,
            auto_lock_minutes: default_auto_lock(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct AppConfig {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub sessions: Vec<SessionProfile>,
    #[serde(default)]
    pub tunnels: Vec<TunnelProfile>,
    #[serde(default)]
    pub macros: Vec<MacroProfile>,
    #[serde(default)]
    pub settings: Settings,
}

fn default_version() -> u32 {
    1
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            version: 1,
            sessions: Vec::new(),
            tunnels: Vec::new(),
            macros: Vec::new(),
            settings: Settings::default(),
        }
    }
}

impl AppConfig {
    pub fn find_session(&self, name: &str) -> Option<&SessionProfile> {
        self.sessions
            .iter()
            .find(|s| s.name.eq_ignore_ascii_case(name))
    }

    pub fn find_session_mut(&mut self, name: &str) -> Option<&mut SessionProfile> {
        self.sessions
            .iter_mut()
            .find(|s| s.name.eq_ignore_ascii_case(name))
    }

    pub fn upsert_session(&mut self, profile: SessionProfile) {
        if let Some(existing) = self.find_session_mut(&profile.name) {
            *existing = profile;
        } else {
            self.sessions.push(profile);
        }
    }

    pub fn remove_session(&mut self, name: &str) {
        self.sessions.retain(|s| s.name != name);
    }

    pub fn folders(&self) -> Vec<String> {
        let mut folders: Vec<String> = Vec::new();
        for s in &self.sessions {
            let f = if s.folder.trim().is_empty() {
                "User sessions"
            } else {
                s.folder.as_str()
            };
            if !folders.iter().any(|x| x == f) {
                folders.push(f.to_string());
            }
        }
        folders.sort();
        folders
    }
}

#[derive(Clone, Debug)]
pub struct ConfigStore {
    pub path: PathBuf,
}

impl ConfigStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn default_store() -> Self {
        let base = std::env::var_os("TETHER_CONFIG_DIR")
            .map(PathBuf::from)
            .or_else(|| dirs::config_dir().map(|d| d.join("Tether")))
            .unwrap_or_else(|| PathBuf::from(".tether"));
        Self {
            path: base.join("sessions.toml"),
        }
    }

    pub fn load(&self) -> Result<AppConfig> {
        if !self.path.exists() {
            return Ok(AppConfig::default());
        }
        let text = std::fs::read_to_string(&self.path)
            .with_context(|| format!("read config {}", self.path.display()))?;
        let mut cfg: AppConfig = toml::from_str(&text)
            .with_context(|| format!("parse config {}", self.path.display()))?;
        for s in &mut cfg.sessions {
            if s.name.trim().is_empty() {
                s.name = s.display_name();
            }
        }
        Ok(cfg)
    }

    pub fn save(&self, cfg: &AppConfig) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let text = toml::to_string_pretty(cfg)?;
        let tmp = self.path.with_extension("toml.tmp");
        std::fs::write(&tmp, text)?;
        std::fs::rename(&tmp, &self.path)?;
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuickConnect {
    pub protocol: Protocol,
    pub username: String,
    pub host: String,
    pub port: u16,
}

pub fn parse_quick_connect(input: &str) -> Result<QuickConnect> {
    let input = input.trim();
    if input.is_empty() {
        anyhow::bail!("empty quick-connect target");
    }
    let (protocol, mut rest) = if let Some((scheme, rest)) = input.split_once("://") {
        let protocol = Protocol::parse(scheme)
            .ok_or_else(|| anyhow::anyhow!("unsupported URL scheme: {scheme}"))?;
        (protocol, rest.trim_end_matches('/'))
    } else {
        match input.split_once(char::is_whitespace) {
            Some((first, rest)) if Protocol::parse(first).is_some() => {
                (Protocol::parse(first).unwrap(), rest.trim())
            }
            _ => (Protocol::Ssh, input),
        }
    };
    if rest.is_empty() {
        anyhow::bail!("host is empty");
    }
    if protocol == Protocol::Serial {
        // `serial://COM3` and `serial:///COM3` name COM3, but
        // `serial:///dev/ttyUSB0` must keep its leading slash.
        let trimmed = rest.trim_start_matches('/');
        rest = if trimmed.contains('/') {
            &rest[rest.len() - trimmed.len() - 1..]
        } else {
            trimmed
        };
    }
    let default_port = match protocol {
        Protocol::Ssh => 22,
        Protocol::Telnet => 23,
        Protocol::Rlogin => 513,
        Protocol::Raw => 23,
        Protocol::Serial | Protocol::Local => 0,
    };
    if protocol == Protocol::Serial {
        return Ok(QuickConnect {
            protocol,
            username: String::new(),
            host: rest.to_string(),
            port: 0,
        });
    }
    let (username, host_port) = match rest.rsplit_once('@') {
        Some((u, h)) => (u.to_string(), h),
        None => (String::new(), rest),
    };
    let (host, port) = if let Some(rest) = host_port.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or_else(|| anyhow::anyhow!("unclosed IPv6 bracket"))?;
        let host = rest[..end].to_string();
        let after = &rest[end + 1..];
        let port = if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>().context("invalid port")?
        } else if after.is_empty() {
            default_port
        } else {
            anyhow::bail!("invalid host:port");
        };
        (host, port)
    } else if let Some((h, p)) = host_port.rsplit_once(':') {
        if p.is_empty() {
            (h.to_string(), default_port)
        } else if let Ok(port) = p.parse::<u16>() {
            (h.to_string(), port)
        } else if host_port.matches(':').count() > 1 {
            (host_port.to_string(), default_port)
        } else {
            anyhow::bail!("invalid port: {p}");
        }
    } else {
        (host_port.to_string(), default_port)
    };
    if host.is_empty() {
        anyhow::bail!("host is empty");
    }
    Ok(QuickConnect {
        protocol,
        username,
        host,
        port,
    })
}

pub fn profile_from_quick(q: QuickConnect) -> SessionProfile {
    let mut p = SessionProfile::default();
    p.protocol = q.protocol;
    p.username = q.username;
    p.host = q.host;
    p.port = q.port;
    p.name = p.display_name();
    if p.protocol == Protocol::Serial {
        p.serial_port = Some(p.host.clone());
    }
    p
}

/// Expand the path forms OpenSSH accepts in IdentityFile/CertificateFile:
/// a leading `~`, `%d` (home folder) and `%h` (host name).
fn expand_ssh_path(value: &str, host_name: Option<&str>) -> PathBuf {
    let home = dirs::home_dir().unwrap_or_default();
    let home = home.to_string_lossy();
    let value = if value == "~" {
        home.to_string()
    } else if let Some(rest) = value.strip_prefix("~/").or_else(|| value.strip_prefix("~\\")) {
        std::path::Path::new(&*home).join(rest).to_string_lossy().into_owned()
    } else {
        value.to_string()
    };
    PathBuf::from(value.replace("%d", &home).replace("%h", host_name.unwrap_or("")))
}

pub fn import_openssh_config(text: &str) -> Vec<SessionProfile> {
    #[derive(Default)]
    struct Block {
        aliases: Vec<String>,
        host_name: Option<String>,
        user: Option<String>,
        port: Option<u16>,
        identity: Option<PathBuf>,
        certificate: Option<PathBuf>,
        proxy_jump: Option<String>,
        proxy_command: Option<String>,
        compression: bool,
        forward_agent: bool,
        forward_x11: bool,
        keepalive: Option<u64>,
    }
    let mut current: Option<Block> = None;
    let flush = |b: &mut Option<Block>, out: &mut Vec<SessionProfile>| {
        if let Some(block) = b.take() {
            for alias in block.aliases {
                if alias.contains('*') || alias.contains('?') || alias == "*" {
                    continue;
                }
                let mut p = SessionProfile::default();
                p.name = alias.clone();
                p.folder = "OpenSSH import".into();
                p.host = block.host_name.clone().unwrap_or(alias);
                p.username = block.user.clone().unwrap_or_default();
                p.port = block.port.unwrap_or(22);
                p.key_path = block.identity.clone();
                p.certificate_path = block.certificate.clone();
                if block.identity.is_some() {
                    p.auth = AuthMethod::PublicKey;
                }
                p.proxy_jump = block.proxy_jump.clone();
                p.proxy_command = block.proxy_command.clone();
                p.compression = block.compression;
                p.agent_forward = block.forward_agent;
                p.x11_forward = block.forward_x11;
                if let Some(k) = block.keepalive {
                    p.keepalive_secs = k;
                }
                out.push(p);
            }
        }
    };
    let mut out = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = match line.split_once(char::is_whitespace) {
            Some((k, v)) => (
                k.to_ascii_lowercase(),
                v.trim().trim_matches('"').to_string(),
            ),
            None => (line.to_ascii_lowercase(), String::new()),
        };
        if key == "host" {
            flush(&mut current, &mut out);
            let aliases = value.split_whitespace().map(|s| s.to_string()).collect();
            current = Some(Block {
                aliases,
                ..Default::default()
            });
            continue;
        }
        let Some(block) = current.as_mut() else {
            continue;
        };
        match key.as_str() {
            "hostname" => block.host_name = Some(value),
            "user" => block.user = Some(value),
            "port" => block.port = value.parse().ok(),
            "certificatefile" => {
                block.certificate = Some(expand_ssh_path(&value, block.host_name.as_deref()));
            }
            "identityfile" => {
                block.identity = Some(expand_ssh_path(&value, block.host_name.as_deref()));
            }
            "proxyjump" => {
                if value.to_ascii_lowercase() != "none" {
                    block.proxy_jump = Some(value);
                }
            }
            "proxycommand" => {
                if value.to_ascii_lowercase() != "none" {
                    block.proxy_command = Some(value);
                }
            }
            "compression" => block.compression = value.eq_ignore_ascii_case("yes"),
            "forwardagent" => block.forward_agent = value.eq_ignore_ascii_case("yes"),
            "forwardx11" => block.forward_x11 = value.eq_ignore_ascii_case("yes"),
            "serveraliveinterval" => block.keepalive = value.parse().ok(),
            _ => {}
        }
    }
    flush(&mut current, &mut out);
    out
}

pub fn export_openssh_config(sessions: &[SessionProfile]) -> String {
    let mut out = String::new();
    for s in sessions.iter().filter(|s| s.protocol == Protocol::Ssh) {
        let alias: String = s
            .name
            .chars()
            .map(|c| if c.is_whitespace() { '-' } else { c })
            .collect();
        if alias.is_empty() {
            continue;
        }
        out.push_str(&format!("Host {alias}\n"));
        out.push_str(&format!("    HostName {}\n", s.host));
        if !s.username.is_empty() {
            out.push_str(&format!("    User {}\n", s.username));
        }
        if s.port != 0 && s.port != 22 {
            out.push_str(&format!("    Port {}\n", s.port));
        }
        if let Some(k) = &s.key_path {
            out.push_str(&format!("    IdentityFile {}\n", k.display()));
        }
        if let Some(cert) = &s.certificate_path {
            out.push_str(&format!("    CertificateFile {}\n", cert.display()));
        }
        if let Some(j) = &s.proxy_jump {
            out.push_str(&format!("    ProxyJump {j}\n"));
        }
        if let Some(c) = &s.proxy_command {
            out.push_str(&format!("    ProxyCommand {c}\n"));
        }
        if s.compression {
            out.push_str("    Compression yes\n");
        }
        if s.agent_forward {
            out.push_str("    ForwardAgent yes\n");
        }
        if s.x11_forward {
            out.push_str("    ForwardX11 yes\n");
        }
        out.push('\n');
    }
    out
}

fn reg_unescape(s: &str) -> String {
    s.replace("\\\"", "\"").replace("\\\\", "\\")
}

fn decode_putty_session_name(name: &str) -> String {
    let bytes = name.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(v) = u8::from_str_radix(&name[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn import_putty_reg(text: &str) -> Vec<SessionProfile> {
    let section_re =
        Regex::new(r#"^\[HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions\\(.+)\]$"#)
            .unwrap();
    let value_re = Regex::new(r#"^"([^"]+)"=(.*)$"#).unwrap();
    let mut out = Vec::new();
    let mut cur: Option<SessionProfile> = None;
    for raw in text.lines() {
        let line = raw.trim();
        if let Some(caps) = section_re.captures(line) {
            if let Some(p) = cur.take() {
                out.push(p);
            }
            let mut p = SessionProfile::default();
            p.name = decode_putty_session_name(&caps[1]);
            p.folder = "PuTTY import".into();
            p.host = p.name.clone();
            cur = Some(p);
            continue;
        }
        if line.starts_with('[') {
            if let Some(p) = cur.take() {
                out.push(p);
            }
            continue;
        }
        let Some(p) = cur.as_mut() else { continue };
        let Some(vc) = value_re.captures(line) else {
            continue;
        };
        let key = &vc[1];
        let val = vc[2].trim();
        match key {
            "HostName" => p.host = reg_unescape(val.trim_matches('"')),
            "UserName" => p.username = reg_unescape(val.trim_matches('"')),
            "PublicKeyFile" => {
                let k = reg_unescape(val.trim_matches('"'));
                if !k.is_empty() {
                    p.key_path = Some(PathBuf::from(k));
                    p.auth = AuthMethod::PublicKey;
                }
            }
            "Protocol" => {
                let proto = reg_unescape(val.trim_matches('"'));
                p.protocol = Protocol::parse(&proto).unwrap_or(Protocol::Ssh);
            }
            "PortNumber" => {
                if let Some(hex) = val.strip_prefix("dword:") {
                    p.port = u16::from_str_radix(hex, 16).unwrap_or(22);
                } else if let Ok(n) = val.trim_matches('"').parse() {
                    p.port = n;
                }
            }
            "Compression" => {
                p.compression = val == "dword:00000001" || val == "\"1\"";
            }
            _ => {}
        }
    }
    if let Some(p) = cur.take() {
        out.push(p);
    }
    out.into_iter()
        .filter(|p| !p.host.is_empty() || !p.name.is_empty())
        .collect()
}

pub fn export_mobaxterm_ini(sessions: &[SessionProfile]) -> String {
    let mut out = String::from("; Tether MobaXterm-style session export (best-effort, schema inferred from literals)\r\n[Bookmarks]\r\n");
    for s in sessions {
        let name = if s.name.is_empty() {
            s.display_name()
        } else {
            s.name.clone()
        };
        let (tag, port) = match s.protocol {
            Protocol::Ssh => ("#109#0", if s.port == 0 { 22 } else { s.port }),
            Protocol::Telnet => ("#100#2", if s.port == 0 { 23 } else { s.port }),
            _ => continue,
        };
        if !s.folder.trim().is_empty() && s.folder != "User sessions" {
            out.push_str(&format!("SubRep={}\\\r\n", s.folder));
        }
        out.push_str(&format!(
            "{name}={tag}%{}%{port}%{username}%%%\r\n",
            s.host,
            username = s.username
        ));
    }
    out
}

pub fn import_mobaxterm_ini(text: &str) -> Vec<SessionProfile> {
    let mut out = Vec::new();
    let mut folder = String::from("MobaXterm import");
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty()
            || line.starts_with(';')
            || line.starts_with('#')
            || line.starts_with('[')
        {
            continue;
        }
        let Some((name, value)) = line.split_once('=') else {
            continue;
        };
        let name = name.trim();
        let value = value.trim();
        if name.eq_ignore_ascii_case("SubRep") {
            let f = value.trim_end_matches('\\').trim();
            if !f.is_empty() {
                folder = f.to_string();
            }
            continue;
        }
        let (protocol, rest) = if let Some(rest) = value.strip_prefix("#109#0%") {
            (Protocol::Ssh, rest)
        } else if let Some(rest) = value.strip_prefix("#100#2%") {
            (Protocol::Telnet, rest)
        } else {
            continue;
        };
        let fields: Vec<&str> = rest.split('%').collect();
        if fields.is_empty() || fields[0].is_empty() {
            continue;
        }
        let mut p = SessionProfile::default();
        p.name = name.to_string();
        p.folder = folder.clone();
        p.protocol = protocol;
        p.host = fields[0].to_string();
        p.port = fields
            .get(1)
            .and_then(|v| v.parse().ok())
            .unwrap_or(if protocol == Protocol::Ssh { 22 } else { 23 });
        p.username = fields.get(2).map(|s| s.to_string()).unwrap_or_default();
        out.push(p);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quick_connect_parses_variants() {
        let q = parse_quick_connect("ssh alice@example.com:2222").unwrap();
        assert_eq!(q.protocol, Protocol::Ssh);
        assert_eq!(q.username, "alice");
        assert_eq!(q.host, "example.com");
        assert_eq!(q.port, 2222);
        let q = parse_quick_connect("bob@host").unwrap();
        assert_eq!(q.port, 22);
        let q = parse_quick_connect("telnet host").unwrap();
        assert_eq!(q.port, 23);
        let q = parse_quick_connect("ssh [::1]:2200").unwrap();
        assert_eq!(q.host, "::1");
        assert_eq!(q.port, 2200);
        let q = parse_quick_connect("serial:///dev/ttyUSB0").unwrap();
        assert_eq!(q.host, "/dev/ttyUSB0");
        let q = parse_quick_connect("serial:///COM4").unwrap();
        assert_eq!(q.host, "COM4");
        let q = parse_quick_connect("serial COM3").unwrap();
        assert_eq!(q.protocol, Protocol::Serial);
        let q = parse_quick_connect("ssh://alice@example.com:2200").unwrap();
        assert_eq!(q.username, "alice");
        assert_eq!(q.host, "example.com");
        assert_eq!(q.port, 2200);
        let q = parse_quick_connect("telnet://box:2323").unwrap();
        assert_eq!(q.protocol, Protocol::Telnet);
        assert_eq!(q.port, 2323);
        assert!(parse_quick_connect("ftp://host").is_err());
    }

    #[test]
    fn openssh_import_export_roundtrip() {
        let text = r#"
Host prod
  HostName prod.example.com
  User deploy
  Port 2200
  IdentityFile ~/.ssh/id_prod
  ProxyJump bastion
  Compression yes

Host *
  User ignored
"#;
        let sessions = import_openssh_config(text);
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].host, "prod.example.com");
        assert_eq!(sessions[0].port, 2200);
        assert_eq!(sessions[0].username, "deploy");
        assert_eq!(sessions[0].proxy_jump.as_deref(), Some("bastion"));
        // `~` is expanded so the key can actually be opened later.
        let key = sessions[0].key_path.as_ref().unwrap();
        assert!(!key.to_string_lossy().starts_with('~'), "{}", key.display());
        assert!(key.ends_with(std::path::Path::new(".ssh").join("id_prod")));
        let exported = export_openssh_config(&sessions);
        assert!(exported.contains("Host prod"));
        let again = import_openssh_config(&exported);
        assert_eq!(again[0].host, "prod.example.com");
    }

    #[test]
    fn store_roundtrip_and_secret_ref_only() {
        let dir = tempfile::tempdir().unwrap();
        let store = ConfigStore::new(dir.path().join("sessions.toml"));
        let mut cfg = AppConfig::default();
        cfg.upsert_session(SessionProfile {
            name: "prod".into(),
            host: "example.com".into(),
            password_ref: Some("prod/login".into()),
            ..Default::default()
        });
        store.save(&cfg).unwrap();
        let loaded = store.load().unwrap();
        assert_eq!(loaded.sessions[0].name, "prod");
        assert_eq!(
            loaded.sessions[0].password_ref.as_deref(),
            Some("prod/login")
        );
        let raw = std::fs::read_to_string(&store.path).unwrap();
        assert!(!raw.contains("password ="));
    }

    #[test]
    fn putty_reg_import() {
        let reg = r#"
[HKEY_CURRENT_USER\Software\SimonTatham\PuTTY\Sessions\prod%20box]
"HostName"="10.0.0.5"
"UserName"="root"
"PortNumber"=dword:00000016
"Protocol"="ssh"
"Compression"=dword:00000001
"#;
        let s = import_putty_reg(reg);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].name, "prod box");
        assert_eq!(s[0].host, "10.0.0.5");
        assert_eq!(s[0].port, 22);
        assert!(s[0].compression);
    }

    #[test]
    fn moba_ini_roundtrip() {
        let mut cfg = AppConfig::default();
        let mut s = SessionProfile::default();
        s.name = "box".into();
        s.host = "10.1.2.3".into();
        s.username = "admin".into();
        s.port = 2222;
        s.folder = "Lab".into();
        cfg.sessions.push(s);
        let ini = export_mobaxterm_ini(&cfg.sessions);
        assert!(ini.contains("#109#0%10.1.2.3%2222%admin"));
        let back = import_mobaxterm_ini(&ini);
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].host, "10.1.2.3");
        assert_eq!(back[0].port, 2222);
        assert_eq!(back[0].folder, "Lab");
    }
    #[test]
    fn agent_forwarding_roundtrips_config_and_openssh() {
        let mut profile = SessionProfile::default();
        profile.name = "fwd".into();
        profile.host = "example.com".into();
        profile.agent_forward = true;
        profile.x11_forward = true;
        profile.certificate_path = Some(PathBuf::from("/keys/id-cert.pub"));
        let cfg = AppConfig {
            sessions: vec![profile.clone()],
            ..Default::default()
        };
        let encoded = toml::to_string(&cfg).unwrap();
        let decoded: AppConfig = toml::from_str(&encoded).unwrap();
        assert!(decoded.sessions[0].agent_forward);
        assert!(decoded.sessions[0].x11_forward);
        assert_eq!(
            decoded.sessions[0].certificate_path.clone(),
            Some(PathBuf::from("/keys/id-cert.pub"))
        );
        let exported = export_openssh_config(&[profile]);
        assert!(exported.contains("ForwardAgent yes"));
        assert!(exported.contains("ForwardX11 yes"));
        assert!(exported.contains("CertificateFile /keys/id-cert.pub"));
        let imported = import_openssh_config(
            "Host box\n  HostName example.com\n  ForwardAgent yes\n  ForwardX11 yes\n  CertificateFile /keys/id-cert.pub\n",
        );
        assert!(imported[0].agent_forward);
        assert!(imported[0].x11_forward);
        assert_eq!(
            imported[0].certificate_path.clone(),
            Some(PathBuf::from("/keys/id-cert.pub"))
        );
    }
}
