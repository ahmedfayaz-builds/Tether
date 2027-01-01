use crate::agent::{self, AgentIdentity};
use crate::config::{
    AppConfig, AuthMethod as ConfigAuth, ConfigStore, MacroProfile, SessionProfile,
    TunnelKind as ConfigTunnelKind, TunnelProfile,
};
use crate::device_creds::{self, DeviceCategory};
use crate::diag::{self, PortResult};
use crate::editor::{self, EditTarget, TextDocument};
use crate::integrations::{self, ExternalKind};
use crate::known_hosts::{KnownHostEntry, KnownHosts};
use crate::netscan::{self, DiscoveredHost};
use crate::ppk::{self, PpkSaveOptions};
use crate::ssh::{
    self, ConnectOptions, EventSink, HostKeyMode, SessionCommand, SftpClient, SftpEntry,
    WorkerEvent,
};
use crate::terminal::Terminal;
use crate::ui::backend::{
    AgentKeyRecord, DiagSample, KeyAlgorithm, KeyFormat, KeyPreview, ProbeState,
};
use crate::ui::icons;
use crate::ui::theme::{self, Palette, ThemeKind};
use crate::vault::Vault;
use rune::{Icon, Key, KeyEvent, TextEdit, Tx, Waker};
use std::collections::HashMap;
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    Ssh,
    Sftp,
    Serial,
    Local,
    Telnet,
    Scanner,
    Tunnels,
    Keys,
    Settings,
}

impl Protocol {
    pub fn label(self) -> &'static str {
        match self {
            Self::Ssh => "SSH",
            Self::Sftp => "SFTP",
            Self::Serial => "Serial",
            Self::Local => "Local",
            Self::Telnet => "Telnet",
            Self::Scanner => "Scanner",
            Self::Tunnels => "Tunnels",
            Self::Keys => "Keys",
            Self::Settings => "Settings",
        }
    }

    pub fn badge(self) -> &'static str {
        match self {
            Self::Ssh => "SSH",
            Self::Sftp => "SFTP",
            Self::Serial => "SER",
            Self::Local => "LOC",
            Self::Telnet => "TEL",
            Self::Scanner => "NET",
            Self::Tunnels => "TUN",
            Self::Keys => "KEY",
            Self::Settings => "SET",
        }
    }

    pub fn icon(self) -> &'static Icon {
        match self {
            Self::Serial => &icons::USB,
            Self::Local => &icons::TERMINAL,
            Self::Scanner => &icons::RADAR,
            Self::Tunnels => &icons::TUNNEL,
            Self::Keys => &icons::KEY,
            Self::Settings => &icons::SLIDERS,
            Self::Sftp => &icons::FOLDER,
            Self::Ssh | Self::Telnet => &icons::TERMINAL,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Connected,
    Connecting,
    Idle,
    Error,
}

impl Status {
    pub fn label(self) -> &'static str {
        match self {
            Self::Connected => "Connected",
            Self::Connecting => "Connecting",
            Self::Idle => "Idle",
            Self::Error => "Offline",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SidebarSection {
    Hosts,
    Scanner,
    Sftp,
    Tunnels,
    Keys,
    Snippets,
    KnownHosts,
}

impl SidebarSection {
    pub const ALL: [SidebarSection; 7] = [
        SidebarSection::Hosts,
        SidebarSection::Scanner,
        SidebarSection::Sftp,
        SidebarSection::Tunnels,
        SidebarSection::Keys,
        SidebarSection::Snippets,
        SidebarSection::KnownHosts,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Hosts => "Hosts",
            Self::Scanner => "Scanner",
            Self::Sftp => "SFTP",
            Self::Tunnels => "Tunnels",
            Self::Keys => "Keychain",
            Self::Snippets => "Snippets",
            Self::KnownHosts => "Known hosts",
        }
    }

    pub fn icon(self) -> &'static Icon {
        match self {
            Self::Hosts => &icons::SERVER,
            Self::Scanner => &icons::RADAR,
            Self::Sftp => &icons::FOLDER,
            Self::Tunnels => &icons::TUNNEL,
            Self::Keys => &icons::KEY,
            Self::Snippets => &icons::CODE,
            Self::KnownHosts => &icons::SHIELD,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Session {
    pub id: String,
    pub name: String,
    pub user: String,
    pub host: String,
    pub port: u16,
    pub folder: String,
    pub tags: Vec<String>,
    pub protocol: Protocol,
    pub status: Status,
    pub last_used: String,
    pub auth: String,
    pub key_path: String,
    pub certificate_path: String,
    pub password_ref: String,
    pub agent_forward: bool,
    pub x11_forward: bool,
    pub proxy_jump: String,
    pub proxy_command: String,
    pub startup_command: String,
    pub compression: bool,
    pub terminal_type: String,
    pub font_size: u16,
    pub line_height: String,
    pub inherit_theme: bool,
    pub baud: u32,
    /// The profile this session was loaded from, so saving keeps the settings the GUI
    /// doesn't edit (strict host keys, keepalive, size, raw/rlogin protocol, ...).
    pub base: Option<SessionProfile>,
}

impl Default for Session {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            user: String::new(),
            host: String::new(),
            port: 22,
            folder: "User sessions".into(),
            tags: Vec::new(),
            protocol: Protocol::Ssh,
            status: Status::Idle,
            last_used: "Never".into(),
            auth: "Password".into(),
            key_path: String::new(),
            certificate_path: String::new(),
            password_ref: String::new(),
            agent_forward: false,
            x11_forward: false,
            proxy_jump: String::new(),
            proxy_command: String::new(),
            startup_command: String::new(),
            compression: false,
            terminal_type: "xterm-256color".into(),
            font_size: 14,
            line_height: "1.35".into(),
            inherit_theme: true,
            baud: 9600,
            base: None,
        }
    }
}

impl Session {
    pub fn endpoint(&self) -> String {
        match self.protocol {
            Protocol::Serial => format!("{} · {}", self.host, self.baud),
            _ if self.user.is_empty() => format!("{}:{}", self.host, self.port),
            _ => format!("{}@{}:{}", self.user, self.host, self.port),
        }
    }

    pub fn tags_label(&self) -> String {
        self.tags.join(", ")
    }

    pub fn to_profile(&self) -> SessionProfile {
        let auth = match self.auth.as_str() {
            "Public key" => ConfigAuth::PublicKey,
            "SSH agent" => ConfigAuth::Agent,
            "None" => ConfigAuth::None,
            _ => ConfigAuth::Password,
        };
        let base = self.base.as_ref();
        let protocol = match (self.protocol, base.map(|b| b.protocol)) {
            (Protocol::Serial, _) => crate::config::Protocol::Serial,
            (Protocol::Local, _) => crate::config::Protocol::Local,
            // The GUI shows Rlogin as Telnet and Raw as SSH; keep the saved protocol.
            (Protocol::Telnet, Some(crate::config::Protocol::Rlogin)) => {
                crate::config::Protocol::Rlogin
            }
            (Protocol::Telnet, _) => crate::config::Protocol::Telnet,
            (_, Some(crate::config::Protocol::Raw)) => crate::config::Protocol::Raw,
            _ => crate::config::Protocol::Ssh,
        };
        SessionProfile {
            name: self.name.clone(),
            folder: self.folder.clone(),
            protocol,
            host: if self.protocol == Protocol::Serial {
                String::new()
            } else {
                self.host.clone()
            },
            port: self.port,
            username: self.user.clone(),
            auth,
            key_path: (!self.key_path.trim().is_empty())
                .then(|| PathBuf::from(expand_home(self.key_path.trim()))),
            certificate_path: (!self.certificate_path.trim().is_empty())
                .then(|| PathBuf::from(expand_home(self.certificate_path.trim()))),
            password_ref: (!self.password_ref.trim().is_empty())
                .then(|| self.password_ref.trim().to_string()),
            terminal_type: self.terminal_type.clone(),
            cols: base.map_or(100, |b| b.cols),
            rows: base.map_or(30, |b| b.rows),
            font_size: self.font_size as f32,
            compression: self.compression,
            keepalive_secs: base.map_or(30, |b| b.keepalive_secs),
            agent_forward: self.agent_forward,
            x11_forward: self.x11_forward,
            proxy_jump: (!self.proxy_jump.trim().is_empty())
                .then(|| self.proxy_jump.trim().to_string()),
            proxy_command: (!self.proxy_command.trim().is_empty())
                .then(|| self.proxy_command.trim().to_string()),
            startup_command: (!self.startup_command.trim().is_empty())
                .then(|| self.startup_command.trim().to_string()),
            serial_port: (self.protocol == Protocol::Serial).then(|| self.host.clone()),
            baud: self.baud,
            sftp_follow: base.map_or(true, |b| b.sftp_follow),
            strict_host_key: base.is_some_and(|b| b.strict_host_key),
            tags: self.tags.clone(),
        }
    }

    pub fn from_profile(p: &SessionProfile) -> Self {
        let protocol = match p.protocol {
            crate::config::Protocol::Serial => Protocol::Serial,
            crate::config::Protocol::Local => Protocol::Local,
            crate::config::Protocol::Telnet | crate::config::Protocol::Rlogin => Protocol::Telnet,
            _ => Protocol::Ssh,
        };
        let auth = match p.auth {
            ConfigAuth::PublicKey => "Public key",
            ConfigAuth::Agent => "SSH agent",
            ConfigAuth::None => "None",
            ConfigAuth::Password => "Password",
        };
        let host = if protocol == Protocol::Serial {
            p.serial_port.clone().unwrap_or_else(|| p.host.clone())
        } else {
            p.host.clone()
        };
        Self {
            id: p.display_name(),
            name: p.display_name(),
            user: p.username.clone(),
            host,
            port: p.port,
            folder: if p.folder.is_empty() {
                "User sessions".into()
            } else {
                p.folder.clone()
            },
            tags: p.tags.clone(),
            protocol,
            status: Status::Idle,
            last_used: "—".into(),
            auth: auth.into(),
            key_path: p
                .key_path
                .as_ref()
                .map(|path| compress_home(&path.to_string_lossy()))
                .unwrap_or_default(),
            certificate_path: p
                .certificate_path
                .as_ref()
                .map(|path| compress_home(&path.to_string_lossy()))
                .unwrap_or_default(),
            password_ref: p.password_ref.clone().unwrap_or_default(),
            agent_forward: p.agent_forward,
            x11_forward: p.x11_forward,
            proxy_jump: p.proxy_jump.clone().unwrap_or_default(),
            proxy_command: p.proxy_command.clone().unwrap_or_default(),
            startup_command: p.startup_command.clone().unwrap_or_default(),
            compression: p.compression,
            terminal_type: p.terminal_type.clone(),
            font_size: p.font_size.round().clamp(10.0, 24.0) as u16,
            line_height: "1.35".into(),
            inherit_theme: true,
            baud: p.baud,
            base: Some(p.clone()),
        }
    }
}

fn expand_home(path: &str) -> String {
    if let Some(rest) = path.strip_prefix("~/") {
        if let Some(home) = dirs::home_dir() {
            return home.join(rest).to_string_lossy().to_string();
        }
    }
    if path == "~" {
        if let Some(home) = dirs::home_dir() {
            return home.to_string_lossy().to_string();
        }
    }
    path.to_string()
}

fn compress_home(path: &str) -> String {
    if let Some(home) = dirs::home_dir() {
        let home = home.to_string_lossy().to_string();
        if let Some(rest) = path.strip_prefix(&home) {
            let rest = rest.trim_start_matches(['\\', '/']);
            if rest.is_empty() {
                return "~".into();
            }
            return format!("~/{}", rest.replace('\\', "/"));
        }
    }
    path.to_string()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TabKind {
    Terminal,
    Sftp,
    Scanner,
    Tunnels,
    Keys,
    Settings,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScannerViewTab {
    Scan,
    Credentials,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SplitDir {
    Vertical,
    Horizontal,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PaneNode {
    Leaf(u64),
    Split {
        dir: SplitDir,
        first: Box<PaneNode>,
        second: Box<PaneNode>,
    },
}

impl PaneNode {
    pub fn leaf_ids(&self) -> Vec<u64> {
        let mut out = Vec::new();
        self.collect_leaves(&mut out);
        out
    }

    fn collect_leaves(&self, out: &mut Vec<u64>) {
        match self {
            PaneNode::Leaf(id) => out.push(*id),
            PaneNode::Split { first, second, .. } => {
                first.collect_leaves(out);
                second.collect_leaves(out);
            }
        }
    }

    pub fn first_id(&self) -> u64 {
        match self {
            PaneNode::Leaf(id) => *id,
            PaneNode::Split { first, .. } => first.first_id(),
        }
    }

    pub fn contains(&self, id: u64) -> bool {
        match self {
            PaneNode::Leaf(leaf) => *leaf == id,
            PaneNode::Split { first, second, .. } => first.contains(id) || second.contains(id),
        }
    }

    pub fn insert_split(
        root: &mut Option<PaneNode>,
        target: u64,
        dir: SplitDir,
        new_id: u64,
    ) -> bool {
        let Some(node) = root.take() else {
            return false;
        };
        let (node, inserted) = Self::insert_split_inner(node, target, dir, new_id);
        *root = Some(node);
        inserted
    }

    fn insert_split_inner(
        node: PaneNode,
        target: u64,
        dir: SplitDir,
        new_id: u64,
    ) -> (PaneNode, bool) {
        match node {
            PaneNode::Leaf(id) if id == target => (
                PaneNode::Split {
                    dir,
                    first: Box::new(PaneNode::Leaf(id)),
                    second: Box::new(PaneNode::Leaf(new_id)),
                },
                true,
            ),
            PaneNode::Leaf(id) => (PaneNode::Leaf(id), false),
            PaneNode::Split {
                dir: split_dir,
                first,
                second,
            } => {
                let (new_first, done) = Self::insert_split_inner(*first, target, dir, new_id);
                if done {
                    (
                        PaneNode::Split {
                            dir: split_dir,
                            first: Box::new(new_first),
                            second,
                        },
                        true,
                    )
                } else {
                    let (new_second, done_second) =
                        Self::insert_split_inner(*second, target, dir, new_id);
                    (
                        PaneNode::Split {
                            dir: split_dir,
                            first: Box::new(new_first),
                            second: Box::new(new_second),
                        },
                        done_second,
                    )
                }
            }
        }
    }

    pub fn remove_leaf(root: &mut Option<PaneNode>, target: u64) -> bool {
        let Some(node) = root.take() else {
            return false;
        };
        let (node, removed) = Self::remove_leaf_inner(node, target);
        *root = node;
        removed
    }

    fn remove_leaf_inner(node: PaneNode, target: u64) -> (Option<PaneNode>, bool) {
        match node {
            PaneNode::Leaf(id) if id == target => (None, true),
            PaneNode::Leaf(id) => (Some(PaneNode::Leaf(id)), false),
            PaneNode::Split { dir, first, second } => {
                let (new_first, removed) = Self::remove_leaf_inner(*first, target);
                if removed {
                    return match new_first {
                        Some(first) => (
                            Some(PaneNode::Split {
                                dir,
                                first: Box::new(first),
                                second,
                            }),
                            true,
                        ),
                        None => (Some(*second), true),
                    };
                }
                let (new_second, removed_second) = Self::remove_leaf_inner(*second, target);
                if removed_second {
                    return match new_second {
                        Some(second) => (
                            Some(PaneNode::Split {
                                dir,
                                first: Box::new(new_first.expect("untouched first pane")),
                                second: Box::new(second),
                            }),
                            true,
                        ),
                        None => (new_first, true),
                    };
                }
                (
                    Some(PaneNode::Split {
                        dir,
                        first: Box::new(new_first.expect("untouched first pane")),
                        second: Box::new(new_second.expect("untouched second pane")),
                    }),
                    false,
                )
            }
        }
    }
}

pub struct UiTab {
    pub id: u64,
    pub title: String,
    pub subtitle: String,
    pub protocol: Protocol,
    pub status: Status,
    pub kind: TabKind,
    pub panes: Vec<TerminalPane>,
    pub layout: Option<PaneNode>,
    pub active_pane: u64,
    pub profile: Option<SessionProfile>,
}

impl UiTab {
    pub fn pane(&self, id: u64) -> Option<&TerminalPane> {
        self.panes.iter().find(|pane| pane.pane_id == id)
    }

    pub fn pane_mut(&mut self, id: u64) -> Option<&mut TerminalPane> {
        self.panes.iter_mut().find(|pane| pane.pane_id == id)
    }

    pub fn active_pane_ref(&self) -> Option<&TerminalPane> {
        self.pane(self.active_pane).or_else(|| self.panes.first())
    }

    pub fn active_pane_mut(&mut self) -> Option<&mut TerminalPane> {
        let id = if self
            .panes
            .iter()
            .any(|pane| pane.pane_id == self.active_pane)
        {
            self.active_pane
        } else {
            self.panes.first()?.pane_id
        };
        self.panes.iter_mut().find(|pane| pane.pane_id == id)
    }
}

#[derive(Clone, Debug, Default)]
pub struct CommandBlock {
    pub command: String,
    pub output: String,
    pub finished: bool,
    pub exit_code: Option<i32>,
}

impl CommandBlock {
    pub fn output_lines(&self) -> Vec<String> {
        let text = self.output.trim_end_matches('\n');
        if text.is_empty() {
            Vec::new()
        } else {
            text.lines().map(|line| line.to_string()).collect()
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BlockParseState {
    Ground,
    Escape,
    Charset,
    Csi,
    Osc,
    OscEsc,
}

enum BlockEvent {
    CommandFinished { exit_code: Option<i32> },
}

#[derive(Debug)]
struct BlockOutputParser {
    state: BlockParseState,
    osc: String,
}

impl Default for BlockOutputParser {
    fn default() -> Self {
        Self {
            state: BlockParseState::Ground,
            osc: String::new(),
        }
    }
}

impl BlockOutputParser {
    fn push(&mut self, input: &str) -> (String, Vec<BlockEvent>) {
        let mut out = String::with_capacity(input.len());
        let mut events = Vec::new();
        for ch in input.chars() {
            match self.state {
                BlockParseState::Ground => {
                    if ch == '\x1b' {
                        self.state = BlockParseState::Escape;
                    } else if ch != '\r' {
                        out.push(ch);
                    }
                }
                BlockParseState::Escape => match ch {
                    ']' => {
                        self.osc.clear();
                        self.state = BlockParseState::Osc;
                    }
                    '[' => self.state = BlockParseState::Csi,
                    '(' | ')' | '*' | '+' | '#' | '%' => self.state = BlockParseState::Charset,
                    _ => self.state = BlockParseState::Ground,
                },
                BlockParseState::Charset => self.state = BlockParseState::Ground,
                BlockParseState::Csi => {
                    if ('@'..='~').contains(&ch) {
                        self.state = BlockParseState::Ground;
                    }
                }
                BlockParseState::Osc => {
                    if ch == '\x07' || ch == '\n' {
                        Self::dispatch_osc(&self.osc, &mut events);
                        self.osc.clear();
                        self.state = BlockParseState::Ground;
                    } else if ch == '\x1b' {
                        self.state = BlockParseState::OscEsc;
                    } else {
                        self.osc.push(ch);
                    }
                }
                BlockParseState::OscEsc => {
                    if ch == '\\' {
                        Self::dispatch_osc(&self.osc, &mut events);
                        self.osc.clear();
                        self.state = BlockParseState::Ground;
                    } else {
                        self.osc.push('\x1b');
                        self.osc.push(ch);
                        self.state = BlockParseState::Osc;
                    }
                }
            }
        }
        (out, events)
    }

    fn dispatch_osc(osc: &str, events: &mut Vec<BlockEvent>) {
        let fields: Vec<&str> = osc.split(';').collect();
        if !matches!(fields.first().copied(), Some("133") | Some("633")) {
            return;
        }
        if fields.get(1).copied() != Some("D") {
            return;
        }
        let exit_code = fields
            .get(2)
            .and_then(|value| value.trim().parse::<i32>().ok());
        events.push(BlockEvent::CommandFinished { exit_code });
    }
}

pub struct TerminalPane {
    pub user: String,
    pub host: String,
    pub protocol: Protocol,
    pub vt: Terminal,
    pub connected: bool,
    pub connecting: bool,
    pub status: String,
    pub error: Option<String>,
    pub live_id: Option<u64>,
    pub cols: u16,
    pub rows: u16,
    pub font_size: u16,
    pub pane_id: u64,
    pub command_blocks: Vec<CommandBlock>,
    pub selected_block: Option<usize>,
    pub show_blocks: bool,
    block_parser: BlockOutputParser,
    /// The line being typed into a local shell, which has no line editing of its own.
    pub local_line: String,
}

/// Remote shells (SSH, Telnet, serial consoles) echo what they receive, so
/// only a local shell, which runs on plain pipes, needs the command bar to
/// echo the line itself. Echoing for the others showed every command twice.
fn needs_password_prompt(profile: &SessionProfile) -> bool {
    // Only SSH takes a password up front. Telnet, Rlogin, Raw and serial
    // consoles ask for one in the terminal itself.
    profile.protocol == crate::config::Protocol::Ssh && profile.auth == ConfigAuth::Password
}

fn needs_local_echo(protocol: Protocol) -> bool {
    protocol == Protocol::Local
}

impl TerminalPane {
    pub fn new(session: &Session) -> Self {
        Self::new_with_settings(session, session.font_size, 5000)
    }

    pub fn new_with_settings(session: &Session, font_size: u16, scrollback: usize) -> Self {
        let (cols, rows) = session
            .base
            .as_ref()
            .map_or((100, 30), |b| (b.cols, b.rows));
        let cols = (cols as usize).clamp(20, 500);
        let rows = (rows as usize).clamp(5, 200);
        let mut vt = Terminal::new(cols, rows);
        vt.max_scrollback = scrollback.clamp(100, 50_000);
        let prompt = match session.protocol {
            Protocol::Serial => {
                format!("Opening {} at {} baud...\r\n", session.host, session.baud)
            }
            _ => format!(
                "Connecting to {}@{}:{}...\r\n",
                session.user, session.host, session.port
            ),
        };
        vt.feed(prompt.as_bytes());
        Self {
            user: session.user.clone(),
            host: session.host.clone(),
            protocol: session.protocol,
            vt,
            connected: false,
            connecting: true,
            status: "Connecting".into(),
            error: None,
            live_id: None,
            cols: cols as u16,
            rows: rows as u16,
            font_size: font_size.clamp(10, 24),
            pane_id: 0,
            command_blocks: Vec::new(),
            selected_block: None,
            show_blocks: false,
            block_parser: BlockOutputParser::default(),
            local_line: String::new(),
        }
    }

    pub fn lines(&self) -> Vec<String> {
        let text = self.vt.all_text();
        let mut lines: Vec<String> = text.lines().map(|line| line.to_string()).collect();
        if lines.is_empty() {
            lines.push(String::new());
        }
        lines
    }

    pub fn feed_text(&mut self, text: &str) {
        self.vt.feed(text.as_bytes());
    }

    pub fn begin_block(&mut self, command: &str) {
        if let Some(last) = self.command_blocks.last_mut() {
            last.finished = true;
        }
        self.command_blocks.push(CommandBlock {
            command: command.trim().to_string(),
            output: String::new(),
            finished: false,
            exit_code: None,
        });
        if self.command_blocks.len() > 500 {
            self.command_blocks.drain(..100);
        }
        self.selected_block = Some(self.command_blocks.len() - 1);
    }

    pub fn append_block_output(&mut self, data: &[u8]) {
        let text = String::from_utf8_lossy(data);
        let (clean, events) = self.block_parser.push(&text);
        let Some(block) = self.command_blocks.last_mut() else {
            return;
        };
        if !block.finished && !clean.is_empty() {
            block.output.push_str(&clean);
        }
        for event in events {
            match event {
                BlockEvent::CommandFinished { exit_code } => {
                    block.exit_code = exit_code;
                    block.finished = true;
                }
            }
        }
    }

    pub fn finish_block(&mut self) {
        if let Some(block) = self.command_blocks.last_mut() {
            block.finished = true;
        }
    }

    pub fn select_prev_block(&mut self) {
        if self.command_blocks.is_empty() {
            self.selected_block = None;
            return;
        }
        self.selected_block = Some(match self.selected_block {
            Some(index) if index > 0 => (index - 1).min(self.command_blocks.len() - 1),
            Some(index) => index.min(self.command_blocks.len() - 1),
            None => self.command_blocks.len() - 1,
        });
    }

    pub fn select_next_block(&mut self) {
        if self.command_blocks.is_empty() {
            self.selected_block = None;
            return;
        }
        let last = self.command_blocks.len() - 1;
        self.selected_block = Some(match self.selected_block {
            Some(index) => (index + 1).min(last),
            None => last,
        });
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DrawerTab {
    Sftp,
    Tunnels,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileSort {
    Name,
    Size,
    Modified,
}

#[derive(Clone, Debug)]
pub struct FileEntry {
    pub name: String,
    pub is_dir: bool,
    pub is_link: bool,
    pub size: u64,
    pub perms: String,
    pub modified: String,
}

impl FileEntry {
    pub fn size_label(&self) -> String {
        if self.is_dir {
            "—".into()
        } else {
            human_size(self.size)
        }
    }
}

pub fn human_size(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    }
}

#[derive(Clone, Debug)]
pub struct SftpBrowser {
    pub path: Vec<String>,
    pub selected: Option<String>,
    pub sort: FileSort,
    pub show_hidden: bool,
}

impl SftpBrowser {
    pub fn new(path: &[&str]) -> Self {
        Self {
            path: path.iter().map(|s| s.to_string()).collect(),
            selected: None,
            sort: FileSort::Name,
            show_hidden: true,
        }
    }

    pub fn breadcrumb(&self) -> String {
        if self.path.is_empty() {
            "/".into()
        } else {
            format!("/{}", self.path.join("/"))
        }
    }

    pub fn entries(&self, remote: bool) -> Vec<FileEntry> {
        if remote {
            return Vec::new();
        }
        let base = dirs::home_dir().unwrap_or_default();
        let dir = self.path.iter().fold(base, |acc, part| acc.join(part));
        let mut entries: Vec<FileEntry> = std::fs::read_dir(&dir)
            .ok()
            .into_iter()
            .flatten()
            .filter_map(|item| item.ok())
            .filter_map(|item| {
                let name = item.file_name().to_string_lossy().to_string();
                if name.starts_with('.') && !self.show_hidden {
                    return None;
                }
                let meta = item.metadata().ok()?;
                let is_dir = meta.is_dir();
                let is_link = meta.file_type().is_symlink();
                let modified = meta
                    .modified()
                    .ok()
                    .map(|t| {
                        let dt: chrono::DateTime<chrono::Local> = t.into();
                        dt.format("%m-%d %H:%M").to_string()
                    })
                    .unwrap_or_else(|| "—".into());
                let perms = if is_dir {
                    "drwxr-xr-x".into()
                } else if meta.permissions().readonly() {
                    "-r--r--r--".into()
                } else {
                    "-rw-r--r--".into()
                };
                Some(FileEntry {
                    name,
                    is_dir,
                    is_link,
                    size: if is_dir { 0 } else { meta.len() },
                    perms,
                    modified,
                })
            })
            .collect();
        match self.sort {
            FileSort::Name => entries.sort_by(|a, b| {
                b.is_dir
                    .cmp(&a.is_dir)
                    .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            }),
            FileSort::Size => {
                entries.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| b.size.cmp(&a.size)))
            }
            FileSort::Modified => entries.sort_by(|a, b| {
                b.is_dir
                    .cmp(&a.is_dir)
                    .then_with(|| b.modified.cmp(&a.modified))
            }),
        }
        entries
    }

    pub fn open(&mut self, name: &str) {
        self.path.push(name.to_string());
        self.selected = None;
    }

    pub fn up(&mut self) {
        self.path.pop();
        self.selected = None;
    }

    pub fn go_root(&mut self) {
        self.path.clear();
        self.selected = None;
    }

    pub fn go_crumb(&mut self, index: usize) {
        self.path.truncate(index);
        self.selected = None;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TunnelKind {
    Local,
    Remote,
    Dynamic,
}

impl TunnelKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Local => "LOCAL",
            Self::Remote => "REMOTE",
            Self::Dynamic => "DYNAMIC",
        }
    }

    pub fn config_kind(self) -> ConfigTunnelKind {
        match self {
            Self::Local => ConfigTunnelKind::Local,
            Self::Remote => ConfigTunnelKind::Remote,
            Self::Dynamic => ConfigTunnelKind::Dynamic,
        }
    }
}

#[derive(Clone, Debug)]
pub struct TunnelRow {
    pub id: u32,
    pub name: String,
    pub kind: TunnelKind,
    pub bind: String,
    pub dest: String,
    pub session: String,
    pub active: bool,
    pub latency_ms: u32,
    /// Start this forward when Tether opens. Saved from whether it was
    /// running when the config was last written.
    pub autostart: bool,
}

#[derive(Clone, Debug)]
pub struct MacroItem {
    pub id: u32,
    pub name: String,
    pub command: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkflowPlaceholder {
    pub name: String,
    pub default: String,
}

pub struct WorkflowParam {
    pub name: String,
    pub value: TextEdit,
}

pub struct WorkflowPrompt {
    pub snippet_name: String,
    pub template: String,
    pub params: Vec<WorkflowParam>,
    pub error: Option<String>,
}

pub fn extract_placeholders(template: &str) -> Vec<WorkflowPlaceholder> {
    let mut out: Vec<WorkflowPlaceholder> = Vec::new();
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            break;
        };
        let raw = after[..end].trim();
        let (name, default) = match raw.split_once('=') {
            Some((name, default)) => (name.trim(), default.trim()),
            None => (raw, ""),
        };
        let valid = !name.is_empty()
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
        if valid && !out.iter().any(|p| p.name == name) {
            out.push(WorkflowPlaceholder {
                name: name.to_string(),
                default: default.to_string(),
            });
        }
        rest = &after[end + 2..];
    }
    out
}

pub fn render_workflow_template(template: &str, values: &HashMap<String, String>) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            out.push_str(&rest[start..]);
            return out;
        };
        let raw = after[..end].trim();
        let (name, default) = match raw.split_once('=') {
            Some((name, default)) => (name.trim(), default.trim()),
            None => (raw, ""),
        };
        let valid = !name.is_empty()
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
        if valid {
            if let Some(value) = values.get(name).map(|v| v.trim()).filter(|v| !v.is_empty()) {
                out.push_str(value);
            } else if !default.is_empty() {
                out.push_str(default);
            } else {
                out.push_str(&rest[start..start + 2 + end + 2]);
            }
        } else {
            out.push_str(&rest[start..start + 2 + end + 2]);
        }
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettingsCategory {
    Appearance,
    Terminal,
    Keyboard,
    Security,
    Network,
}

impl SettingsCategory {
    pub const ALL: [SettingsCategory; 5] = [
        SettingsCategory::Appearance,
        SettingsCategory::Terminal,
        SettingsCategory::Keyboard,
        SettingsCategory::Security,
        SettingsCategory::Network,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Appearance => "Appearance",
            Self::Terminal => "Terminal",
            Self::Keyboard => "Keybindings",
            Self::Security => "Security & vault",
            Self::Network => "Network",
        }
    }

    pub fn icon(self) -> &'static Icon {
        match self {
            Self::Appearance => &icons::SLIDERS,
            Self::Terminal => &icons::TERMINAL,
            Self::Keyboard => &icons::KEYBOARD,
            Self::Security => &icons::SHIELD,
            Self::Network => &icons::GLOBE,
        }
    }
}

#[derive(Clone, Debug)]
pub struct SettingsState {
    pub category: SettingsCategory,
    pub font_size: u16,
    pub scrollback: u16,
    /// Draw the cursor block in terminal panes.
    pub show_cursor: bool,
    pub confirm_close: bool,
    pub vault_enabled: bool,
    pub auto_lock_minutes: u16,
    pub keepalive_secs: u16,
    pub default_terminal: String,
    pub proxy: String,
}

impl Default for SettingsState {
    fn default() -> Self {
        Self {
            category: SettingsCategory::Appearance,
            font_size: 14,
            scrollback: 10_000,
            show_cursor: true,
            confirm_close: true,
            vault_enabled: true,
            auto_lock_minutes: 15,
            keepalive_secs: 30,
            default_terminal: "xterm-256color".into(),
            proxy: "None".into(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct KeygenState {
    pub algorithm: KeyAlgorithm,
    pub format: KeyFormat,
    pub bits: u16,
    pub comment: TextEdit,
    pub passphrase: TextEdit,
    pub output: TextEdit,
    pub result: Option<Result<KeyPreview, String>>,
}

impl Default for KeygenState {
    fn default() -> Self {
        Self {
            algorithm: KeyAlgorithm::Ed25519,
            format: KeyFormat::PpkV3,
            bits: 4096,
            comment: TextEdit::default(),
            passphrase: TextEdit::default(),
            output: TextEdit::default(),
            result: None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProfileTab {
    General,
    Auth,
    Network,
    Appearance,
}

impl ProfileTab {
    pub const ALL: [ProfileTab; 4] = [
        ProfileTab::General,
        ProfileTab::Auth,
        ProfileTab::Network,
        ProfileTab::Appearance,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::General => "General",
            Self::Auth => "Auth & keys",
            Self::Network => "Network & tunnels",
            Self::Appearance => "Appearance",
        }
    }
}

#[derive(Clone, Debug)]
pub struct ProfileForm {
    pub editing: Option<String>,
    pub tab: ProfileTab,
    pub name: TextEdit,
    pub folder: TextEdit,
    pub host: TextEdit,
    pub port: TextEdit,
    pub user: TextEdit,
    pub tags: TextEdit,
    pub auth: String,
    pub key_path: TextEdit,
    pub certificate_path: TextEdit,
    pub password_ref: TextEdit,
    pub agent_forward: bool,
    pub x11_forward: bool,
    pub compression: bool,
    pub proxy_jump: TextEdit,
    pub proxy_command: TextEdit,
    pub startup_command: TextEdit,
    pub terminal_type: TextEdit,
    pub font_size: TextEdit,
    pub line_height: TextEdit,
    pub inherit_theme: bool,
    pub protocol: Protocol,
    pub baud: TextEdit,
    pub preset_query: TextEdit,
    pub preset_password: Option<String>,
    pub error: Option<String>,
}

impl ProfileForm {
    pub fn from_session(s: &Session) -> Self {
        Self {
            editing: Some(s.name.clone()),
            tab: ProfileTab::General,
            name: TextEdit::new(s.name.clone()),
            folder: TextEdit::new(s.folder.clone()),
            host: TextEdit::new(s.host.clone()),
            port: TextEdit::new(s.port.to_string()),
            user: TextEdit::new(s.user.clone()),
            tags: TextEdit::new(s.tags.join(", ")),
            auth: s.auth.clone(),
            key_path: TextEdit::new(s.key_path.clone()),
            certificate_path: TextEdit::new(s.certificate_path.clone()),
            password_ref: TextEdit::new(s.password_ref.clone()),
            agent_forward: s.agent_forward,
            x11_forward: s.x11_forward,
            compression: s.compression,
            proxy_jump: TextEdit::new(s.proxy_jump.clone()),
            proxy_command: TextEdit::new(s.proxy_command.clone()),
            startup_command: TextEdit::new(s.startup_command.clone()),
            terminal_type: TextEdit::new(s.terminal_type.clone()),
            font_size: TextEdit::new(s.font_size.to_string()),
            line_height: TextEdit::new(s.line_height.clone()),
            inherit_theme: s.inherit_theme,
            protocol: s.protocol,
            baud: TextEdit::new(s.baud.to_string()),
            preset_query: TextEdit::default(),
            preset_password: None,
            error: None,
        }
    }

    pub fn blank() -> Self {
        let mut form = Self::from_session(&Session::default());
        form.editing = None;
        form.name.replace_text("");
        form.host.replace_text("");
        form.user.replace_text("");
        form.folder.replace_text("User sessions");
        form.tags.replace_text("");
        form.key_path.replace_text("");
        form.port.replace_text("22");
        form.baud.replace_text("9600");
        form
    }
}

#[derive(Clone, Debug)]
pub struct QuickConnectForm {
    pub target: TextEdit,
    pub user: TextEdit,
    pub port: TextEdit,
    pub password: TextEdit,
    pub error: Option<String>,
}

impl QuickConnectForm {
    pub fn new() -> Self {
        Self {
            target: TextEdit::default(),
            user: TextEdit::default(),
            port: TextEdit::new("22"),
            password: TextEdit::default(),
            error: None,
        }
    }
}
#[derive(Clone, Debug)]
pub struct TunnelForm {
    pub editing: Option<u32>,
    pub name: TextEdit,
    pub session: TextEdit,
    pub bind: TextEdit,
    pub dest: TextEdit,
    pub kind: TunnelKind,
    pub error: Option<String>,
}

impl TunnelForm {
    pub fn blank() -> Self {
        Self {
            editing: None,
            name: TextEdit::default(),
            session: TextEdit::default(),
            bind: TextEdit::new("127.0.0.1:8080"),
            dest: TextEdit::new("127.0.0.1:80"),
            kind: TunnelKind::Local,
            error: None,
        }
    }

    pub fn from_row(row: &TunnelRow) -> Self {
        Self {
            editing: Some(row.id),
            name: TextEdit::new(row.name.clone()),
            session: TextEdit::new(row.session.clone()),
            bind: TextEdit::new(row.bind.clone()),
            dest: TextEdit::new(row.dest.clone()),
            kind: row.kind,
            error: None,
        }
    }
}
#[derive(Clone, Debug)]
pub struct PasswordPrompt {
    pub session: String,
    pub target: String,
    pub password: TextEdit,
    pub error: Option<String>,
    pub reconnect: bool,
}

impl PasswordPrompt {
    pub fn new(session: &str, target: &str, reconnect: bool) -> Self {
        Self {
            session: session.to_string(),
            target: target.to_string(),
            password: TextEdit::default(),
            error: None,
            reconnect,
        }
    }
}

pub struct KeyboardAnswerField {
    pub prompt: String,
    pub echo: bool,
    pub value: TextEdit,
}

pub struct EditorState {
    pub doc: TextDocument,
    pub buffer: TextEdit,
    pub profile: Option<SessionProfile>,
    pub saving: bool,
    pub error: Option<String>,
    pub status: String,
}

impl EditorState {
    pub fn new(doc: TextDocument, profile: Option<SessionProfile>) -> Self {
        let mut buffer = TextEdit::default();
        buffer.replace_text(&doc.content);
        Self {
            status: if matches!(doc.target, EditTarget::Remote(_)) {
                "Remote file".into()
            } else {
                "Local file".into()
            },
            doc,
            buffer,
            profile,
            saving: false,
            error: None,
        }
    }

    pub fn dirty(&self) -> bool {
        self.doc.is_dirty_with(&self.buffer.text)
    }
}

pub struct KeyboardPromptState {
    pub session: String,
    pub name: String,
    pub instructions: String,
    pub fields: Vec<KeyboardAnswerField>,
    pub error: Option<String>,
    pub reply: Option<tokio::sync::oneshot::Sender<Option<Vec<String>>>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToastTone {
    Info,
    Success,
    Error,
}

#[derive(Clone, Debug)]
pub struct Toast {
    pub message: String,
    pub tone: ToastTone,
    pub until: Option<f64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PaletteAction {
    OpenSession(String),
    EditSession(String),
    SelectTab(usize),
    RunSnippet(usize),
    NewProfile,
    OpenSftp,
    OpenSftpTab,
    OpenScanner,
    OpenCredentials,
    OpenWebsite,
    OpenTunnels,
    OpenKeys,
    OpenSettings,
    ToggleTheme,
    ToggleSidebar,
    QuickConnect,
    OpenKnownHosts,
    RunHistory(String),
    ToggleMacroRecording,
    LaunchX11,
    LaunchRdp,
    LaunchVnc,
    ToggleXServer,
}

#[derive(Clone, Debug)]
pub struct PaletteItem {
    pub group: &'static str,
    pub label: String,
    pub hint: String,
    pub icon: &'static Icon,
    pub action: PaletteAction,
}

enum AppEvent {
    Session(u64, WorkerEvent),
    Diagnostics(Vec<DiagSample>),
    Sftp(u64, SftpResult),
    Tunnel(u32, Result<String, String>),
    Agent(Result<Vec<AgentIdentity>, String>),
    EditorOpened(Result<(TextDocument, Option<SessionProfile>), String>),
    XServer(String),
    EditorSaved {
        content: String,
        result: Result<TextDocument, String>,
    },
    Scan(Vec<PortResult>),
    NetScan(Result<Vec<DiscoveredHost>, String>),
    External(Result<String, String>),
    KeyboardChallenge(
        ssh::KeyboardChallenge,
        tokio::sync::oneshot::Sender<Option<Vec<String>>>,
    ),
}

enum SftpResult {
    Listed {
        path: String,
        entries: Vec<SftpEntry>,
    },
    Done(String),
    Error(String),
}

enum SftpOp {
    Upload { local: PathBuf, remote: String },
    Download { remote: String, local: PathBuf },
    DownloadDir { remote: String, local: PathBuf },
    Mkdir(String),
    RemoveFile(String),
    RemoveDir(String),
}

struct LiveSession {
    cmd_tx: tokio::sync::mpsc::UnboundedSender<SessionCommand>,
}

pub struct App {
    pub theme: ThemeKind,
    pub store: Option<ConfigStore>,
    pub saved: AppConfig,
    pub sessions: Vec<Session>,
    pub expanded: Vec<String>,
    pub selected_session: Option<String>,
    pub sidebar_section: SidebarSection,
    pub sidebar_open: bool,
    pub search: TextEdit,
    pub tabs: Vec<UiTab>,
    pub active_tab: usize,
    pub quick_cmd: TextEdit,
    pub broadcast: bool,
    pub drawer_open: bool,
    pub drawer_tab: DrawerTab,
    pub follow_cd: bool,
    pub sftp_local: SftpBrowser,
    pub sftp_remote: SftpBrowser,
    pub sftp_remote_entries: Vec<FileEntry>,
    pub sftp_remote_loading: bool,
    pub sftp_remote_error: Option<String>,
    pub sftp_new_folder: TextEdit,
    pub tunnels: Vec<TunnelRow>,
    pub diag_rows: Vec<DiagSample>,
    pub diag_running: bool,
    pub diag_last: String,
    pub macros: Vec<MacroItem>,
    pub snippet_name: TextEdit,
    pub snippet_command: TextEdit,
    pub palette_open: bool,
    pub palette_query: TextEdit,
    pub palette_selected: usize,
    pub profile: Option<ProfileForm>,
    pub quick_connect: Option<QuickConnectForm>,
    pub tunnel_form: Option<TunnelForm>,
    pub password_prompt: Option<PasswordPrompt>,
    /// Tab id waiting for the user to confirm closing it (Settings > Confirm tab close).
    pub pending_close: Option<u64>,
    pub keyboard_prompt: Option<KeyboardPromptState>,
    pub workflow_prompt: Option<WorkflowPrompt>,
    pub editor: Option<EditorState>,
    pub editor_loading: bool,
    pub xserver_stop: Option<tokio::sync::oneshot::Sender<()>>,
    pub xserver_status: String,
    pub vault: Option<Vault>,
    pub vault_path: PathBuf,
    pub vault_passphrase: Option<String>,
    pub vault_pass_input: TextEdit,
    pub vault_entry_name: TextEdit,
    pub vault_entry_value: TextEdit,
    pub vault_error: Option<String>,
    pub keygen: KeygenState,
    pub agent_keys: Vec<AgentKeyRecord>,
    pub agent_blobs: HashMap<String, Vec<u8>>,
    pub agent_status: String,
    pub known_hosts: Vec<KnownHostEntry>,
    pub scan_host: TextEdit,
    pub scan_ports: TextEdit,
    pub scan_results: Vec<PortResult>,
    pub scan_running: bool,
    pub scanner_tab: ScannerViewTab,
    pub netscan_target: TextEdit,
    pub netscan_ports: TextEdit,
    pub netscan_hosts: Vec<DiscoveredHost>,
    pub netscan_running: bool,
    pub netscan_error: Option<String>,
    pub netscan_last: String,
    pub netscan_selected_ip: Option<String>,
    pub cred_query: TextEdit,
    pub cred_category: Option<DeviceCategory>,
    pub cred_target_host: TextEdit,
    ephemeral_passwords: HashMap<String, String>,
    pub wol_mac: TextEdit,
    pub wol_target: TextEdit,
    pub history: Vec<String>,
    pub history_index: Option<usize>,
    pub recording_macro: bool,
    pub recorded_commands: Vec<String>,
    pub settings: SettingsState,
    pub toast: Option<Toast>,
    pub waker: Option<Waker>,
    event_tx: Sender<AppEvent>,
    event_rx: Receiver<AppEvent>,
    live: HashMap<u64, LiveSession>,
    tunnel_stops: HashMap<u32, tokio::sync::mpsc::UnboundedSender<()>>,
    tunnels_started: bool,
    /// Last keyboard input, for locking the vault after the idle time set in
    /// Settings > Security.
    last_activity: Instant,
    next_id: u64,
}

impl Default for App {
    fn default() -> Self {
        Self::from_config(None, AppConfig::default())
    }
}

impl App {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn load() -> Self {
        let store = ConfigStore::default_store();
        let mut app = match store.load() {
            Ok(saved) => Self::from_config(Some(store), saved),
            Err(err) => {
                // Start without a store so nothing overwrites the unreadable file and
                // wipes the saved hosts, tunnels and snippets in it.
                let mut app = Self::from_config(None, AppConfig::default());
                app.toast(
                    format!("Could not read your saved hosts ({err:#}). Changes won't be saved until the file is fixed."),
                    ToastTone::Error,
                );
                app
            }
        };
        if let Ok(preview) = std::env::var("TETHER_UI_PREVIEW") {
            app.apply_preview(&preview);
        }
        app
    }

    fn from_config(store: Option<ConfigStore>, saved: AppConfig) -> Self {
        let sessions: Vec<Session> = saved.sessions.iter().map(Session::from_profile).collect();
        let tunnels: Vec<TunnelRow> = saved
            .tunnels
            .iter()
            .enumerate()
            .map(|(index, t)| TunnelRow {
                id: index as u32 + 1,
                name: t.name.clone(),
                kind: match t.kind {
                    ConfigTunnelKind::Local => TunnelKind::Local,
                    ConfigTunnelKind::Remote => TunnelKind::Remote,
                    ConfigTunnelKind::Dynamic => TunnelKind::Dynamic,
                },
                bind: format!("{}:{}", t.bind_host, t.bind_port),
                dest: format!("{}:{}", t.dest_host, t.dest_port),
                session: t.session.clone(),
                active: false,
                latency_ms: 0,
                autostart: t.autostart,
            })
            .collect();
        let macros: Vec<MacroItem> = saved
            .macros
            .iter()
            .enumerate()
            .map(|(index, m)| MacroItem {
                id: index as u32 + 1,
                name: m.name.clone(),
                command: m.command.clone(),
            })
            .collect();
        let mut settings = SettingsState {
            font_size: saved.settings.font_size.round().clamp(10.0, 24.0) as u16,
            scrollback: saved.settings.scrollback_lines.clamp(500, 50_000) as u16,
            confirm_close: saved.settings.confirm_close,
            show_cursor: saved.settings.show_cursor,
            auto_lock_minutes: match saved.settings.auto_lock_minutes {
                0 => 0,
                m => m.clamp(1, 24 * 60),
            },
            ..Default::default()
        };
        let _ = &mut settings;
        let theme_kind = theme::theme_from_config(&saved.settings.theme);
        let follow_cd = saved.settings.sftp_follow;
        let (event_tx, event_rx) = channel();
        let expanded: Vec<String> = {
            let mut folders: Vec<String> = Vec::new();
            for session in &sessions {
                if !folders.contains(&session.folder) {
                    folders.push(session.folder.clone());
                }
            }
            folders
        };
        let _ = &mut settings;
        Self {
            theme: theme_kind,
            store,
            saved,
            sessions,
            expanded,
            selected_session: None,
            sidebar_section: SidebarSection::Hosts,
            sidebar_open: true,
            search: TextEdit::default(),
            tabs: Vec::new(),
            active_tab: 0,
            quick_cmd: TextEdit::default(),
            broadcast: false,
            drawer_open: false,
            drawer_tab: DrawerTab::Sftp,
            follow_cd,
            sftp_local: SftpBrowser {
                show_hidden: false,
                ..SftpBrowser::new(&[])
            },
            sftp_remote: SftpBrowser::new(&[]),
            sftp_remote_entries: Vec::new(),
            sftp_remote_loading: false,
            sftp_remote_error: None,
            sftp_new_folder: TextEdit::default(),
            tunnels,
            diag_rows: Vec::new(),
            diag_running: false,
            diag_last: "Never".into(),
            macros,
            snippet_name: TextEdit::default(),
            snippet_command: TextEdit::default(),
            palette_open: false,
            palette_query: TextEdit::default(),
            palette_selected: 0,
            profile: None,
            quick_connect: None,
            tunnel_form: None,
            password_prompt: None,
            pending_close: None,
            keyboard_prompt: None,
            workflow_prompt: None,
            editor: None,
            editor_loading: false,
            xserver_stop: None,
            xserver_status: "Stopped".into(),
            vault: None,
            vault_path: Vault::default_path(),
            vault_passphrase: None,
            vault_pass_input: TextEdit::default(),
            vault_entry_name: TextEdit::default(),
            vault_entry_value: TextEdit::default(),
            vault_error: None,
            keygen: KeygenState::default(),
            agent_keys: Vec::new(),
            agent_blobs: HashMap::new(),
            agent_status: "No keys loaded".into(),
            known_hosts: KnownHosts::new(KnownHosts::default_path()).read_entries(),
            scan_host: TextEdit::default(),
            scan_ports: TextEdit::new("22,80,443"),
            scan_results: Vec::new(),
            scan_running: false,
            scanner_tab: ScannerViewTab::Scan,
            netscan_target: TextEdit::new(
                netscan::detect_local_subnet().unwrap_or_else(|| "192.168.1.0/24".into()),
            ),
            netscan_ports: TextEdit::new("22,23,80,443,8080,8291,3389,5900"),
            netscan_hosts: Vec::new(),
            netscan_running: false,
            netscan_error: None,
            netscan_last: "Never".into(),
            netscan_selected_ip: None,
            cred_query: TextEdit::default(),
            cred_category: None,
            cred_target_host: TextEdit::default(),
            ephemeral_passwords: HashMap::new(),
            wol_mac: TextEdit::default(),
            wol_target: TextEdit::default(),
            history: Vec::new(),
            history_index: None,
            recording_macro: false,
            recorded_commands: Vec::new(),
            settings,
            toast: None,
            waker: None,
            event_tx,
            event_rx,
            live: HashMap::new(),
            tunnel_stops: HashMap::new(),
            tunnels_started: false,
            last_activity: Instant::now(),
            next_id: 1,
        }
    }

    pub fn palette(&self) -> Palette {
        theme::palette(self.theme)
    }

    pub fn active_tab(&self) -> Option<&UiTab> {
        self.tabs.get(self.active_tab)
    }

    pub fn active_tab_mut(&mut self) -> Option<&mut UiTab> {
        self.tabs.get_mut(self.active_tab)
    }

    pub fn active_terminal(&self) -> Option<&TerminalPane> {
        self.active_tab()?.active_pane_ref()
    }

    pub fn active_terminal_mut(&mut self) -> Option<&mut TerminalPane> {
        self.active_tab_mut()?.active_pane_mut()
    }

    fn make_terminal(&self, session: &Session, pane_id: u64) -> TerminalPane {
        let font_size = if session.font_size == 14 {
            self.settings.font_size
        } else {
            session.font_size
        };
        let mut pane =
            TerminalPane::new_with_settings(session, font_size, self.settings.scrollback as usize);
        pane.pane_id = pane_id;
        pane
    }

    fn alloc_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    fn close_live_id(&mut self, live_id: Option<u64>) {
        if let Some(id) = live_id {
            if let Some(live) = self.live.remove(&id) {
                let _ = live.cmd_tx.send(SessionCommand::Close);
            }
        }
    }
    pub fn persist(&mut self) {
        let Some(store) = &self.store else {
            return;
        };
        self.saved.sessions = self.sessions.iter().map(Session::to_profile).collect();
        self.saved.macros = self
            .macros
            .iter()
            .map(|m| MacroProfile {
                id: m.id.to_string(),
                name: m.name.clone(),
                command: m.command.clone(),
                hotkey: String::new(),
                append_cr: true,
            })
            .collect();
        self.saved.tunnels = self
            .tunnels
            .iter()
            .filter_map(|row| {
                let (bind_host, bind_port) = parse_host_port(&row.bind)?;
                let (dest_host, dest_port) = parse_host_port(&row.dest)?;
                Some(TunnelProfile {
                    name: row.name.clone(),
                    session: row.session.clone(),
                    kind: row.kind.config_kind(),
                    bind_host,
                    bind_port,
                    dest_host,
                    dest_port,
                    autostart: row.autostart,
                })
            })
            .collect();
        self.saved.settings.theme = theme::theme_config_name(self.theme).into();
        self.saved.settings.font_size = self.settings.font_size as f32;
        self.saved.settings.scrollback_lines = self.settings.scrollback as usize;
        self.saved.settings.show_cursor = self.settings.show_cursor;
        self.saved.settings.auto_lock_minutes = self.settings.auto_lock_minutes;
        self.saved.settings.confirm_close = self.settings.confirm_close;
        self.saved.settings.sftp_follow = self.follow_cd;
        if let Err(err) = store.save(&self.saved) {
            self.toast(format!("Could not save settings: {err}"), ToastTone::Error);
        }
    }

    pub fn set_theme(&mut self, kind: ThemeKind) {
        self.theme = kind;
        self.persist();
    }

    pub fn apply_preview(&mut self, name: &str) {
        match name {
            "settings" => self.open_settings_tab(),
            "settings-terminal" => {
                self.open_settings_tab();
                self.settings.category = SettingsCategory::Terminal;
            }
            "settings-security" => {
                self.open_settings_tab();
                self.settings.category = SettingsCategory::Security;
            }
            "settings-keyboard" => {
                self.open_settings_tab();
                self.settings.category = SettingsCategory::Keyboard;
            }
            "keys" => self.open_keys_tab(),
            "sftp-tab" => self.open_sftp_tab(),
            "scanner" => self.open_scanner_tab(),
            "credentials" => self.open_credentials_tab(),
            "tunnels" => self.open_tunnels_tab(),
            "palette" => {
                self.palette_open = true;
                self.palette_query.replace_text("");
                self.palette_selected = 0;
            }
            "profile" => {
                self.profile = Some(ProfileForm::blank());
            }
            "quick" => {
                self.quick_connect = Some(QuickConnectForm::new());
            }
            "terminal" | "close-confirm" => {
                self.open_preview_terminal();
                if name == "close-confirm" {
                    self.request_close_tab(self.active_tab);
                }
            }
            "light" => {
                self.theme = ThemeKind::Light;
            }
            "midnight" => {
                self.theme = ThemeKind::Midnight;
            }
            "charcoal" => {
                self.theme = ThemeKind::Charcoal;
            }
            "obsidian" => {
                self.theme = ThemeKind::Obsidian;
            }
            _ => {}
        }
    }

    /// A terminal tab with sample coloured output, for headless previews of the
    /// terminal view. It is not connected to anything.
    fn open_preview_terminal(&mut self) {
        let session = Session {
            name: "web-01".into(),
            user: "deploy".into(),
            host: "web-01.example.net".into(),
            ..Default::default()
        };
        let tab_id = self.alloc_id();
        let pane_id = self.alloc_id();
        let mut pane = self.make_terminal(&session, pane_id);
        pane.connected = true;
        pane.connecting = false;
        pane.status = "Connected".into();
        pane.feed_text(concat!(
            "Last login: Mon Dec 28 09:12:44 2026 from 10.0.0.7\r\n",
            "\x1b[1;32mdeploy@web-01\x1b[0m:\x1b[1;34m~/app\x1b[0m$ ls -l --color\r\n",
            "total 24\r\n",
            "drwxr-xr-x 2 deploy deploy 4096 Dec 28 09:10 \x1b[1;34mconfig\x1b[0m\r\n",
            "-rwxr-xr-x 1 deploy deploy  812 Dec 28 09:10 \x1b[1;32mdeploy.sh\x1b[0m\r\n",
            "-rw-r--r-- 1 deploy deploy 2201 Dec 28 09:10 README.md\r\n",
            "lrwxrwxrwx 1 deploy deploy   11 Dec 28 09:10 \x1b[1;36mcurrent\x1b[0m -> releases/42\r\n",
            "\x1b[1;32mdeploy@web-01\x1b[0m:\x1b[1;34m~/app\x1b[0m$ git status -s\r\n",
            " \x1b[31mM\x1b[0m deploy.sh\r\n",
            "\x1b[32mA\x1b[0m  config/nginx.conf\r\n",
            "\x1b[1;32mdeploy@web-01\x1b[0m:\x1b[1;34m~/app\x1b[0m$ systemctl status app --no-pager\r\n",
            "\x1b[1;32m\u{25cf}\x1b[0m app.service - App server\r\n",
            "     Active: \x1b[1;32mactive (running)\x1b[0m since Mon 2026-12-28 08:00:01 UTC\r\n",
            "\x1b[2m-- warnings are shown in yellow --\x1b[0m \x1b[33mdisk 81% full\x1b[0m\r\n",
            "\x1b[1;32mdeploy@web-01\x1b[0m:\x1b[1;34m~/app\x1b[0m$ ",
        ));
        self.tabs.push(UiTab {
            id: tab_id,
            title: session.name.clone(),
            subtitle: session.endpoint(),
            protocol: Protocol::Ssh,
            status: Status::Connected,
            kind: TabKind::Terminal,
            panes: vec![pane],
            layout: Some(PaneNode::Leaf(pane_id)),
            active_pane: pane_id,
            profile: None,
        });
        self.active_tab = self.tabs.len() - 1;
    }

    fn close_tool_tabs(&mut self) {
        self.tabs.retain(|t| t.kind == TabKind::Terminal);
        self.active_tab = if self.tabs.is_empty() {
            0
        } else {
            self.active_tab.min(self.tabs.len() - 1)
        };
    }

    fn open_tool_tab(&mut self, tab: UiTab) {
        self.drawer_open = false;
        let kind = tab.kind;
        self.tabs.retain(|t| t.kind == TabKind::Terminal || t.kind == kind);
        if let Some(index) = self.tabs.iter().position(|t| t.kind == kind) {
            self.active_tab = index;
            return;
        }
        self.tabs.push(tab);
        self.active_tab = self.tabs.len() - 1;
    }

    pub fn open_settings_tab(&mut self) {
        let id = self.alloc_id();
        self.open_tool_tab(UiTab {
            id,
            title: "Settings".into(),
            subtitle: "Appearance, terminal, keybindings, security".into(),
            protocol: Protocol::Settings,
            status: Status::Idle,
            kind: TabKind::Settings,
            panes: Vec::new(),
            layout: None,
            active_pane: 0,
            profile: None,
        });
    }

    pub fn open_keys_tab(&mut self) {
        let id = self.alloc_id();
        self.open_tool_tab(UiTab {
            id,
            title: "Keys & Agent".into(),
            subtitle: "PPK · OpenSSH · agent".into(),
            protocol: Protocol::Keys,
            status: Status::Idle,
            kind: TabKind::Keys,
            panes: Vec::new(),
            layout: None,
            active_pane: 0,
            profile: None,
        });
    }

    pub fn open_tunnels_tab(&mut self) {
        let id = self.alloc_id();
        self.open_tool_tab(UiTab {
            id,
            title: "Tunnels".into(),
            subtitle: "Port forwards · diagnostics · port scan · Wake-on-LAN".into(),
            protocol: Protocol::Tunnels,
            status: Status::Idle,
            kind: TabKind::Tunnels,
            panes: Vec::new(),
            layout: None,
            active_pane: 0,
            profile: None,
        });
    }

    pub fn select_sidebar_section(&mut self, section: SidebarSection) {
        self.sidebar_section = section;
        self.drawer_open = false;
        match section {
            SidebarSection::Scanner => self.open_scanner_tab(),
            SidebarSection::Sftp => self.open_sftp_tab(),
            SidebarSection::Tunnels => self.open_tunnels_tab(),
            SidebarSection::Keys => self.open_keys_tab(),
            SidebarSection::KnownHosts => {
                self.close_tool_tabs();
                self.refresh_known_hosts();
            }
            SidebarSection::Hosts | SidebarSection::Snippets => {
                self.close_tool_tabs();
            }
        }
    }

    pub fn open_scanner_tab(&mut self) {
        self.scanner_tab = ScannerViewTab::Scan;
        self.open_or_focus_scanner_tab();
    }

    pub fn open_credentials_tab(&mut self) {
        self.scanner_tab = ScannerViewTab::Credentials;
        self.open_or_focus_scanner_tab();
    }

    fn open_or_focus_scanner_tab(&mut self) {
        let id = self.alloc_id();
        self.open_tool_tab(UiTab {
            id,
            title: "Scanner".into(),
            subtitle: "Network discovery · MAC OUI · default credentials".into(),
            protocol: Protocol::Scanner,
            status: Status::Idle,
            kind: TabKind::Scanner,
            panes: Vec::new(),
            layout: None,
            active_pane: 0,
            profile: None,
        });
    }

    pub fn open_external_url(&mut self, url: &str) {
        let url = url.trim().to_string();
        let event_tx = self.event_tx.clone();
        let waker = self.waker.clone();
        std::thread::spawn(move || {
            let result = (|| -> Result<String, String> {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| e.to_string())?;
                runtime
                    .block_on(integrations::open_url(&url))
                    .map_err(|e| e.to_string())
            })();
            let _ = event_tx.send(AppEvent::External(result));
            if let Some(wake) = &waker {
                wake();
            }
        });
    }

    pub fn detect_netscan_subnet(&mut self) {
        if let Some(subnet) = netscan::detect_local_subnet() {
            self.netscan_target.replace_text(subnet.clone());
            self.toast(format!("Detected subnet {subnet}"), ToastTone::Info);
        } else {
            self.toast("Could not auto-detect local subnet", ToastTone::Info);
        }
    }

    pub fn start_network_scan(&mut self) {
        if self.netscan_running {
            return;
        }
        let spec = self.netscan_target.text.trim().to_string();
        if spec.is_empty() {
            self.netscan_error = Some("Enter a subnet CIDR, IP range, or IP".into());
            return;
        }
        let targets = match netscan::parse_ip_targets(&spec) {
            Ok(t) => t,
            Err(err) => {
                self.netscan_error = Some(err.to_string());
                self.toast(format!("Invalid target: {err}"), ToastTone::Error);
                return;
            }
        };
        let ports_text = self.netscan_ports.text.trim();
        let ports = if ports_text.is_empty() {
            netscan::DEFAULT_SCAN_PORTS.to_vec()
        } else {
            match diag::parse_ports(ports_text) {
                Ok(p) => p,
                Err(err) => {
                    self.netscan_error = Some(err.to_string());
                    self.toast(format!("Invalid ports: {err}"), ToastTone::Error);
                    return;
                }
            }
        };
        self.netscan_running = true;
        self.netscan_error = None;
        self.netscan_hosts.clear();
        self.netscan_last = "Scanning…".into();
        let event_tx = self.event_tx.clone();
        let waker = self.waker.clone();
        std::thread::spawn(move || {
            let result = (|| -> Result<Vec<DiscoveredHost>, String> {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| e.to_string())?;
                Ok(runtime.block_on(netscan::scan_network(&targets, &ports, 350)))
            })();
            let _ = event_tx.send(AppEvent::NetScan(result));
            if let Some(wake) = &waker {
                wake();
            }
        });
    }

    pub fn connect_host_direct(
        &mut self,
        host: &str,
        port: u16,
        protocol: Protocol,
        user: &str,
        password: Option<String>,
    ) {
        let host = host.trim();
        if host.is_empty() {
            self.toast("Enter a host or IP to connect", ToastTone::Info);
            return;
        }
        let user = if user.trim().is_empty() {
            "root"
        } else {
            user.trim()
        };
        let port = if port == 0 {
            if protocol == Protocol::Telnet {
                23
            } else {
                22
            }
        } else {
            port
        };
        let name = format!("{user}@{host}:{port}");
        let session = Session {
            id: name.clone(),
            name: name.clone(),
            user: user.to_string(),
            host: host.to_string(),
            port,
            folder: "Discovered".into(),
            tags: Vec::new(),
            protocol,
            status: Status::Connecting,
            last_used: "Just now".into(),
            auth: if password.is_some() {
                "Password".into()
            } else {
                "SSH agent".into()
            },
            ..Default::default()
        };
        let tab_id = self.alloc_id();
        let pane_id = self.alloc_id();
        let terminal = self.make_terminal(&session, pane_id);
        self.tabs.push(UiTab {
            id: tab_id,
            title: name.clone(),
            subtitle: session.endpoint(),
            protocol,
            status: Status::Connecting,
            kind: TabKind::Terminal,
            panes: vec![terminal],
            layout: Some(PaneNode::Leaf(pane_id)),
            active_pane: pane_id,
            profile: Some(session.to_profile()),
        });
        self.active_tab = self.tabs.len() - 1;
        let index = self.active_tab;
        self.start_session(index, session, password);
        self.toast(format!("Connecting to {name}"), ToastTone::Info);
    }

    pub fn connect_discovered_host(&mut self, ip: &str, port: u16, cred_id: Option<&str>) {
        if let Some(cred) = cred_id.and_then(device_creds::find_by_id) {
            self.connect_with_credential(cred.id, ip);
            return;
        }
        let mut form = QuickConnectForm::new();
        form.target.replace_text(ip);
        form.port.replace_text(port.to_string());
        self.quick_connect = Some(form);
    }

    pub fn save_discovered_host_profile(&mut self, host: &DiscoveredHost, cred_id: Option<&str>) {
        let mut form = ProfileForm::blank();
        let label = if let Some(hostname) = host.hostname.as_deref().filter(|h| !h.is_empty()) {
            format!("{hostname} ({})", host.ip)
        } else if host.vendor != "Unknown" {
            format!("{} ({})", host.vendor, host.ip)
        } else {
            host.ip.clone()
        };
        form.name.replace_text(label);
        form.host.replace_text(&host.ip);
        form.folder.replace_text("Discovered");
        if host.open_ports.contains(&22) {
            form.protocol = Protocol::Ssh;
            form.port.replace_text("22");
        } else if host.open_ports.contains(&23) {
            form.protocol = Protocol::Telnet;
            form.port.replace_text("23");
        }
        self.profile = Some(form);
        if let Some(id) = cred_id {
            self.apply_credential_to_profile_form(id);
        }
    }

    pub fn apply_credential_to_profile_form(&mut self, cred_id: &str) {
        let Some(cred) = device_creds::find_by_id(cred_id) else {
            return;
        };
        if let Some(form) = self.profile.as_mut() {
            form.user.replace_text(cred.username);
            form.protocol = if cred.protocol.eq_ignore_ascii_case("telnet") {
                Protocol::Telnet
            } else {
                Protocol::Ssh
            };
            let port_str = if form.protocol == Protocol::Telnet {
                "23".to_string()
            } else if cred.protocol.eq_ignore_ascii_case("ssh") {
                cred.port.to_string()
            } else {
                "22".to_string()
            };
            form.port.replace_text(&port_str);
            form.auth = "Password".into();
            form.preset_password = Some(cred.password.to_string());
        }
        self.toast(
            format!(
                "Applied {} {} default (password stays in memory only)",
                cred.brand, cred.model
            ),
            ToastTone::Info,
        );
    }

    pub fn open_profile_with_credential(&mut self, cred_id: &str, host: Option<&str>) {
        let Some(cred) = device_creds::find_by_id(cred_id) else {
            return;
        };
        let mut form = ProfileForm::blank();
        form.name.replace_text(cred.display_title());
        form.folder.replace_text(cred.category.label());
        if let Some(h) = host.filter(|h| !h.trim().is_empty()) {
            form.host.replace_text(h.trim());
        }
        self.profile = Some(form);
        self.apply_credential_to_profile_form(cred_id);
    }

    pub fn open_quick_connect_with_credential(&mut self, cred_id: &str, host: Option<&str>) {
        let Some(cred) = device_creds::find_by_id(cred_id) else {
            return;
        };
        let mut form = QuickConnectForm::new();
        if let Some(h) = host.filter(|h| !h.trim().is_empty()) {
            form.target.replace_text(h.trim());
        }
        form.user.replace_text(cred.username);
        let port = if cred.protocol.eq_ignore_ascii_case("ssh")
            || cred.protocol.eq_ignore_ascii_case("telnet")
        {
            cred.port
        } else {
            22
        };
        form.port.replace_text(port.to_string());
        form.password.replace_text(cred.password);
        self.quick_connect = Some(form);
    }

    pub fn connect_with_credential(&mut self, cred_id: &str, host: &str) {
        let Some(cred) = device_creds::find_by_id(cred_id) else {
            return;
        };
        let host = host.trim();
        if host.is_empty() {
            self.open_quick_connect_with_credential(cred_id, None);
            return;
        }
        let protocol = if cred.protocol.eq_ignore_ascii_case("telnet") {
            Protocol::Telnet
        } else {
            Protocol::Ssh
        };
        let port = if cred.protocol.eq_ignore_ascii_case("ssh")
            || cred.protocol.eq_ignore_ascii_case("telnet")
        {
            cred.port
        } else {
            22
        };
        self.connect_host_direct(
            host,
            port,
            protocol,
            cred.username,
            Some(cred.password.to_string()),
        );
    }

    pub fn open_sftp_tab(&mut self) {
        let profile = self
            .tabs
            .get(self.active_tab)
            .and_then(|tab| tab.profile.clone())
            .or_else(|| self.tabs.iter().rev().find_map(|tab| tab.profile.clone()))
            .or_else(|| {
                self.selected_session
                    .as_deref()
                    .and_then(|name| self.sessions.iter().find(|s| s.name == name))
                    .map(|s| s.to_profile())
            });
        let id = self.alloc_id();
        self.open_tool_tab(UiTab {
            id,
            title: "SFTP".into(),
            subtitle: if profile.is_some() {
                "Remote and local files".into()
            } else {
                "Local files".into()
            },
            protocol: Protocol::Sftp,
            status: if profile.is_some() {
                Status::Connecting
            } else {
                Status::Idle
            },
            kind: TabKind::Sftp,
            panes: Vec::new(),
            layout: None,
            active_pane: 0,
            profile,
        });
        if self.sftp_remote_entries.is_empty()
            && self.sftp_remote_error.is_none()
            && self.tabs[self.active_tab].profile.is_some()
        {
            let tab_id = self.tabs[self.active_tab].id;
            self.sftp_list(tab_id, ".".into());
        }
    }

    fn active_sftp_tab(&self) -> Option<(u64, SessionProfile)> {
        match self.tabs.get(self.active_tab) {
            Some(tab) if tab.kind == TabKind::Sftp => {
                tab.profile.clone().map(|profile| (tab.id, profile))
            }
            _ => None,
        }
    }

    fn remote_base(&self) -> String {
        if self.sftp_remote.path.is_empty() {
            ".".into()
        } else {
            format!("/{}", self.sftp_remote.path.join("/"))
        }
    }

    pub fn toggle_xserver(&mut self) {
        if let Some(stop) = self.xserver_stop.take() {
            let _ = stop.send(());
            self.xserver_status = "Stopped".into();
            self.toast("Embedded X11 server stopped", ToastTone::Info);
            return;
        }
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
        let event_tx = self.event_tx.clone();
        let waker = self.waker.clone();
        self.xserver_stop = Some(stop_tx);
        self.xserver_status = "Starting 127.0.0.1:6000 (:0)...".into();
        std::thread::spawn(move || {
            let event_tx_inner = event_tx.clone();
            let waker_inner = waker.clone();
            let result = (|| -> Result<String, String> {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| e.to_string())?;
                runtime.block_on(async move {
                    let server = crate::xserver::X11Server::bind("127.0.0.1:6000", 0, 1280, 800)
                        .await
                        .map_err(|e| e.to_string())?;
                    let addr = server.local_addr().map_err(|e| e.to_string())?;
                    let _ = event_tx_inner.send(AppEvent::XServer(format!(
                        "Listening on {addr} (DISPLAY=:0)"
                    )));
                    if let Some(wake) = &waker_inner {
                        wake();
                    }
                    server.serve(stop_rx).await.map_err(|e| e.to_string())?;
                    Ok("Stopped".into())
                })
            })();
            let message = match result {
                Ok(message) => message,
                Err(error) => format!("X11 server error: {error}"),
            };
            let _ = event_tx.send(AppEvent::XServer(message));
            if let Some(wake) = &waker {
                wake();
            }
        });
    }

    pub fn open_local_editor(&mut self, path: PathBuf) {
        match editor::open_local(&path) {
            Ok(doc) => {
                let label = doc.label();
                self.editor = Some(EditorState::new(doc, None));
                self.toast(format!("Editing {label}"), ToastTone::Info);
            }
            Err(error) => self.toast(format!("Editor: {error}"), ToastTone::Error),
        }
    }

    pub fn edit_selected_local(&mut self) {
        let Some(name) = self.sftp_local.selected.clone() else {
            return;
        };
        let base = dirs::home_dir().unwrap_or_default();
        let mut path = self
            .sftp_local
            .path
            .iter()
            .fold(base, |acc, part| acc.join(part));
        path.push(name);
        self.open_local_editor(path);
    }

    pub fn edit_selected_remote(&mut self) {
        let Some(name) = self.sftp_remote.selected.clone() else {
            return;
        };
        let Some((_tab_id, profile)) = self.active_sftp_tab() else {
            self.toast("Open a host session to edit remote files", ToastTone::Error);
            return;
        };
        let remote = ssh::join_remote(&self.remote_base(), &name);
        let event_tx = self.event_tx.clone();
        let waker = self.waker.clone();
        self.editor_loading = true;
        std::thread::spawn(move || {
            let worker_profile = profile.clone();
            let result = (|| -> Result<TextDocument, String> {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| e.to_string())?;
                runtime.block_on(async move {
                    let opts = worker_connect_options();
                    let client = SftpClient::connect(&worker_profile, &opts)
                        .await
                        .map_err(|e| e.to_string())?;
                    editor::open_remote(&client, &remote)
                        .await
                        .map_err(|e| e.to_string())
                })
            })();
            let _ = event_tx.send(AppEvent::EditorOpened(
                result.map(|doc| (doc, Some(profile))),
            ));
            if let Some(wake) = &waker {
                wake();
            }
        });
    }

    pub fn save_editor(&mut self) {
        self.save_editor_with_force(false);
    }

    pub fn force_save_editor(&mut self) {
        self.save_editor_with_force(true);
    }

    fn save_editor_with_force(&mut self, force: bool) {
        let Some(state) = self.editor.as_mut() else {
            return;
        };
        let content = state.buffer.text.clone();
        match state.doc.target.clone() {
            EditTarget::Local(_) => match editor::save_local(&mut state.doc, &content, force) {
                Ok(()) => {
                    state.error = None;
                    state.status = "Saved".into();
                    self.toast("Saved file", ToastTone::Success);
                }
                Err(error) => {
                    let message = error.to_string();
                    state.error = Some(message.clone());
                    state.status = "Save failed".into();
                    self.toast(format!("Save failed: {message}"), ToastTone::Error);
                }
            },
            EditTarget::Remote(_) => {
                if state.saving {
                    return;
                }
                let Some(profile) = state.profile.clone() else {
                    state.error = Some("No SFTP host is attached to this remote file".into());
                    return;
                };
                let doc = state.doc.clone();
                state.saving = true;
                state.error = None;
                state.status = "Saving...".into();
                let event_tx = self.event_tx.clone();
                let waker = self.waker.clone();
                let saved_content = content.clone();
                let content_for_save = saved_content.clone();
                std::thread::spawn(move || {
                    let result = (|| -> Result<TextDocument, String> {
                        let runtime = tokio::runtime::Builder::new_current_thread()
                            .enable_all()
                            .build()
                            .map_err(|e| e.to_string())?;
                        runtime.block_on(async move {
                            let opts = worker_connect_options();
                            let client = SftpClient::connect(&profile, &opts)
                                .await
                                .map_err(|e| e.to_string())?;
                            let mut doc = doc;
                            editor::save_remote(&client, &mut doc, &content_for_save, force)
                                .await
                                .map_err(|e| e.to_string())?;
                            Ok(doc)
                        })
                    })();
                    let _ = event_tx.send(AppEvent::EditorSaved {
                        content: saved_content,
                        result,
                    });
                    if let Some(wake) = &waker {
                        wake();
                    }
                });
            }
        }
    }

    pub fn close_editor(&mut self) {
        if let Some(state) = self.editor.as_mut() {
            if state.dirty() {
                let message = "Unsaved changes: save or discard before closing".to_string();
                state.error = Some(message.clone());
                self.toast(message, ToastTone::Error);
                return;
            }
        }
        self.editor = None;
    }

    pub fn discard_editor(&mut self) {
        self.editor = None;
        self.toast("Discarded editor changes", ToastTone::Info);
    }

    pub fn sftp_list(&mut self, tab_id: u64, path: String) {
        let Some(profile) = self
            .tabs
            .iter()
            .find(|tab| tab.id == tab_id)
            .and_then(|tab| tab.profile.clone())
        else {
            self.sftp_remote_error = Some("Open a host session first".into());
            return;
        };
        self.sftp_remote_loading = true;
        self.sftp_remote_error = None;
        let event_tx = self.event_tx.clone();
        let waker = self.waker.clone();
        let opts = self.connect_options_for(&profile);
        std::thread::spawn(move || {
            let result = (|| -> Result<(String, Vec<SftpEntry>), String> {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| e.to_string())?;
                runtime.block_on(async move {
                    let client = SftpClient::connect(&profile, &opts)
                        .await
                        .map_err(|e| e.to_string())?;
                    let resolved = client
                        .canonicalize(&path)
                        .await
                        .unwrap_or_else(|_| path.clone());
                    let entries = client.list(&resolved).await.map_err(|e| e.to_string())?;
                    Ok((resolved, entries))
                })
            })();
            let event = match result {
                Ok((path, entries)) => SftpResult::Listed { path, entries },
                Err(error) => SftpResult::Error(error),
            };
            let _ = event_tx.send(AppEvent::Sftp(tab_id, event));
            if let Some(wake) = &waker {
                wake();
            }
        });
    }

    pub fn sftp_refresh(&mut self) {
        if let Some((tab_id, _)) = self.active_sftp_tab() {
            self.sftp_list(tab_id, self.remote_base());
        }
    }

    pub fn sftp_open_remote_dir(&mut self, name: &str) {
        if let Some((tab_id, _)) = self.active_sftp_tab() {
            let target = ssh::join_remote(&self.remote_base(), name);
            self.sftp_list(tab_id, target);
        }
    }

    pub fn sftp_remote_up(&mut self) {
        if let Some((tab_id, _)) = self.active_sftp_tab() {
            self.sftp_remote.up();
            self.sftp_list(tab_id, self.remote_base());
        }
    }

    pub fn sftp_crumb(&mut self, count: usize) {
        if let Some((tab_id, _)) = self.active_sftp_tab() {
            self.sftp_remote.go_crumb(count);
            let target = self.remote_base();
            self.sftp_list(tab_id, target);
        }
    }

    pub fn sftp_remote_root(&mut self) {
        if let Some((tab_id, _)) = self.active_sftp_tab() {
            self.sftp_remote.go_root();
            self.sftp_list(tab_id, ".".into());
        }
    }

    fn sftp_run(&mut self, tab_id: u64, label: String, op: SftpOp) {
        let Some(profile) = self
            .tabs
            .iter()
            .find(|tab| tab.id == tab_id)
            .and_then(|tab| tab.profile.clone())
        else {
            return;
        };
        let event_tx = self.event_tx.clone();
        let waker = self.waker.clone();
        let opts = self.connect_options_for(&profile);
        std::thread::spawn(move || {
            let result = (|| -> Result<(), String> {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| e.to_string())?;
                runtime.block_on(async move {
                    let client = SftpClient::connect(&profile, &opts)
                        .await
                        .map_err(|e| e.to_string())?;
                    match op {
                        SftpOp::Upload { local, remote } => if local.is_dir() {
                            client.upload_recursive(&local, &remote).await
                        } else {
                            client.upload(&local, &remote).await
                        }
                        .map(|_| ()),
                        SftpOp::Download { remote, local } => {
                            client.download(&remote, &local).await.map(|_| ())
                        }
                        SftpOp::DownloadDir { remote, local } => {
                            client.download_recursive(&remote, &local).await.map(|_| ())
                        }
                        SftpOp::Mkdir(path) => client.mkdir(&path).await,
                        SftpOp::RemoveFile(path) => client.remove_file(&path).await,
                        SftpOp::RemoveDir(path) => client.remove_dir(&path).await,
                    }
                    .map_err(|e| e.to_string())
                })
            })();
            let event = match result {
                Ok(()) => SftpResult::Done(label),
                Err(error) => SftpResult::Error(error),
            };
            let _ = event_tx.send(AppEvent::Sftp(tab_id, event));
            if let Some(wake) = &waker {
                wake();
            }
        });
    }

    pub fn sftp_upload_selected(&mut self) {
        let Some((tab_id, _)) = self.active_sftp_tab() else {
            return;
        };
        let Some(name) = self.sftp_local.selected.clone() else {
            self.toast("Select a local file or folder first", ToastTone::Info);
            return;
        };
        let local = dirs::home_dir()
            .unwrap_or_default()
            .join(self.sftp_local.path.iter().collect::<PathBuf>())
            .join(&name);
        let remote = ssh::join_remote(&self.remote_base(), &name);
        self.sftp_run(
            tab_id,
            format!("Uploaded {name}"),
            SftpOp::Upload { local, remote },
        );
    }

    pub fn sftp_download_selected(&mut self) {
        let Some((tab_id, _)) = self.active_sftp_tab() else {
            return;
        };
        let Some(name) = self.sftp_remote.selected.clone() else {
            self.toast("Select a remote file first", ToastTone::Info);
            return;
        };
        let remote = ssh::join_remote(&self.remote_base(), &name);
        let local = dirs::home_dir()
            .unwrap_or_default()
            .join(self.sftp_local.path.iter().collect::<PathBuf>())
            .join(&name);
        let is_dir = self
            .sftp_remote_entries
            .iter()
            .any(|entry| entry.name == name && entry.is_dir);
        let op = if is_dir {
            SftpOp::DownloadDir { remote, local }
        } else {
            SftpOp::Download { remote, local }
        };
        self.sftp_run(tab_id, format!("Downloaded {name}"), op);
    }

    pub fn sftp_mkdir(&mut self) {
        let Some((tab_id, _)) = self.active_sftp_tab() else {
            return;
        };
        let name = self.sftp_new_folder.text.trim().to_string();
        if name.is_empty() {
            self.toast("Enter a folder name", ToastTone::Info);
            return;
        }
        self.sftp_new_folder.replace_text("");
        let remote = ssh::join_remote(&self.remote_base(), &name);
        self.sftp_run(tab_id, format!("Created {name}"), SftpOp::Mkdir(remote));
    }

    pub fn sftp_delete_selected(&mut self) {
        let Some((tab_id, _)) = self.active_sftp_tab() else {
            return;
        };
        let Some(name) = self.sftp_remote.selected.clone() else {
            self.toast("Select a remote file first", ToastTone::Info);
            return;
        };
        let Some(entry) = self
            .sftp_remote_entries
            .iter()
            .find(|entry| entry.name == name)
            .cloned()
        else {
            return;
        };
        let remote = ssh::join_remote(&self.remote_base(), &name);
        let op = if entry.is_dir {
            SftpOp::RemoveDir(remote)
        } else {
            SftpOp::RemoveFile(remote)
        };
        self.sftp_run(tab_id, format!("Deleted {name}"), op);
    }
    pub fn toggle_folder(&mut self, folder: &str) {
        if let Some(pos) = self.expanded.iter().position(|f| f == folder) {
            self.expanded.remove(pos);
        } else {
            self.expanded.push(folder.to_string());
        }
    }

    pub fn resolve_password(&self, profile: &SessionProfile) -> Option<String> {
        if let Some(reference) = profile.password_ref.as_deref() {
            if let Some(pw) = self
                .vault
                .as_ref()
                .and_then(|vault| vault.get(reference).map(str::to_string))
            {
                return Some(pw);
            }
        }
        self.ephemeral_passwords
            .get(&profile.display_name())
            .cloned()
    }

    fn connect_options_for(&self, profile: &SessionProfile) -> ConnectOptions {
        let mut opts = worker_connect_options();
        if profile.strict_host_key || self.saved.settings.strict_host_keys {
            opts.host_key_mode = HostKeyMode::Strict;
        }
        opts.password = self.resolve_password(profile);
        let event_tx = self.event_tx.clone();
        let waker = self.waker.clone();
        opts.keyboard = Some(ssh::KeyboardHandler::new(move |challenge| {
            let event_tx = event_tx.clone();
            let waker = waker.clone();
            async move {
                let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
                if event_tx
                    .send(AppEvent::KeyboardChallenge(challenge, reply_tx))
                    .is_err()
                {
                    return None;
                }
                if let Some(wake) = &waker {
                    wake();
                }
                reply_rx.await.ok().flatten()
            }
        }));
        opts
    }

    pub fn vault_unlock(&mut self) {
        let passphrase = self.vault_pass_input.text.clone();
        if passphrase.chars().count() < 8 {
            self.vault_error = Some("Master passphrase must be at least 8 characters".into());
            return;
        }
        let vault = if self.vault_path.exists() {
            match Vault::load(&self.vault_path, &passphrase) {
                Ok(vault) => vault,
                Err(err) => {
                    self.vault_error = Some(err.to_string());
                    return;
                }
            }
        } else {
            let vault = Vault::new();
            if let Err(err) = vault.save(&self.vault_path, &passphrase) {
                self.vault_error = Some(err.to_string());
                return;
            }
            vault
        };
        self.vault = Some(vault);
        self.vault_passphrase = Some(passphrase);
        self.last_activity = Instant::now();
        self.vault_pass_input.replace_text("");
        self.vault_error = None;
        self.toast("Vault unlocked", ToastTone::Success);
    }

    /// Lock the vault once it has sat unlocked with no keyboard input for
    /// the auto-lock time. Returns true when it locked.
    pub fn vault_auto_lock_due(&mut self, now: Instant) -> bool {
        let minutes = self.settings.auto_lock_minutes;
        if self.vault.is_none() || minutes == 0 {
            return false;
        }
        if now.saturating_duration_since(self.last_activity)
            < Duration::from_secs(u64::from(minutes) * 60)
        {
            return false;
        }
        self.vault = None;
        self.vault_passphrase = None;
        self.vault_error = None;
        self.toast(
            format!("Vault locked after {minutes} minutes without input"),
            ToastTone::Info,
        );
        true
    }

    pub fn vault_lock(&mut self) {
        self.vault = None;
        self.vault_passphrase = None;
        self.vault_error = None;
        self.toast("Vault locked", ToastTone::Info);
    }

    pub fn vault_add(&mut self) {
        let name = self.vault_entry_name.text.trim().to_string();
        let value = self.vault_entry_value.text.clone();
        if name.is_empty() || value.is_empty() {
            self.vault_error = Some("Secret name and value are required".into());
            return;
        }
        let Some(pass) = self.vault_passphrase.clone() else {
            return;
        };
        let Some(vault) = self.vault.as_mut() else {
            return;
        };
        vault.insert(name.clone(), value);
        if let Err(err) = vault.save(&self.vault_path, &pass) {
            self.vault_error = Some(err.to_string());
            return;
        }
        self.vault_entry_name.replace_text("");
        self.vault_entry_value.replace_text("");
        self.vault_error = None;
        self.toast(format!("Saved secret {name}"), ToastTone::Success);
    }

    pub fn vault_remove(&mut self, name: &str) {
        let Some(pass) = self.vault_passphrase.clone() else {
            return;
        };
        let Some(vault) = self.vault.as_mut() else {
            return;
        };
        vault.remove(name);
        if let Err(err) = vault.save(&self.vault_path, &pass) {
            self.vault_error = Some(err.to_string());
            return;
        }
        self.toast(format!("Removed secret {name}"), ToastTone::Info);
    }

    pub fn vault_entries(&self) -> Vec<String> {
        let mut keys = self
            .vault
            .as_ref()
            .map(|vault| vault.keys())
            .unwrap_or_default();
        keys.sort();
        keys
    }

    pub fn reconnect_active(&mut self) {
        let tab_index = self.active_tab;
        let Some(pane_id) = self.tabs.get(tab_index).map(|tab| tab.active_pane) else {
            return;
        };
        self.reconnect_pane(tab_index, pane_id);
    }

    pub fn reconnect_pane(&mut self, tab_index: usize, pane_id: u64) {
        let Some((title, profile, pane_exists)) = self.tabs.get(tab_index).map(|tab| {
            (
                tab.title.clone(),
                tab.profile.clone(),
                tab.pane(pane_id).is_some(),
            )
        }) else {
            return;
        };
        if !pane_exists {
            return;
        }
        let Some(profile) = profile else {
            self.toast("No saved profile to reconnect", ToastTone::Info);
            return;
        };
        self.active_tab = tab_index;
        self.select_pane(tab_index, pane_id);
        let password = self.resolve_password(&profile);
        if needs_password_prompt(&profile) && password.is_none() {
            let user = if profile.username.is_empty() {
                "root"
            } else {
                profile.username.as_str()
            };
            self.password_prompt = Some(PasswordPrompt::new(
                &title,
                &format!("{user}@{}", profile.host),
                true,
            ));
            return;
        }
        self.reconnect_with_password(password);
    }

    fn reconnect_with_password(&mut self, password: Option<String>) {
        let tab_index = self.active_tab;
        let Some(pane_id) = self.tabs.get(tab_index).map(|tab| tab.active_pane) else {
            return;
        };
        self.start_password_session(tab_index, pane_id, password);
    }

    pub fn open_session(&mut self, name: &str) {
        self.selected_session = Some(name.to_string());
        if let Some(index) = self.tabs.iter().position(|tab| tab.title == name) {
            self.active_tab = index;
            return;
        }
        let Some(session) = self.sessions.iter().find(|s| s.name == name).cloned() else {
            return;
        };
        let profile = session.to_profile();
        let password = self.resolve_password(&profile);
        if needs_password_prompt(&profile) && password.is_none() {
            self.password_prompt = Some(PasswordPrompt::new(
                name,
                &format!("{}@{}", session.user, session.host),
                false,
            ));
            return;
        }
        self.open_session_with_password(name, password);
    }

    fn open_session_with_password(&mut self, name: &str, password: Option<String>) {
        let Some(session) = self.sessions.iter().find(|s| s.name == name).cloned() else {
            return;
        };
        if let Some(index) = self.tabs.iter().position(|tab| tab.title == name) {
            self.active_tab = index;
            let pane_id = self.tabs[index].active_pane;
            self.start_password_session(index, pane_id, password);
            return;
        }
        let tab_id = self.alloc_id();
        let pane_id = self.alloc_id();
        let terminal = self.make_terminal(&session, pane_id);
        self.tabs.push(UiTab {
            id: tab_id,
            title: session.name.clone(),
            subtitle: session.endpoint(),
            protocol: session.protocol,
            status: Status::Connecting,
            kind: TabKind::Terminal,
            panes: vec![terminal],
            layout: Some(PaneNode::Leaf(pane_id)),
            active_pane: pane_id,
            profile: Some(session.to_profile()),
        });
        self.active_tab = self.tabs.len() - 1;
        self.start_session(self.active_tab, session, password);
    }

    fn start_password_session(&mut self, tab_index: usize, pane_id: u64, password: Option<String>) {
        let Some((title, profile)) = self
            .tabs
            .get(tab_index)
            .map(|tab| (tab.title.clone(), tab.profile.clone()))
        else {
            return;
        };
        let Some(profile) = profile else {
            return;
        };
        let Some((slot, old_live)) = self.tabs.get(tab_index).and_then(|tab| {
            tab.panes
                .iter()
                .position(|pane| pane.pane_id == pane_id)
                .map(|slot| (slot, tab.panes[slot].live_id))
        }) else {
            return;
        };
        self.close_live_id(old_live);
        let mut session = Session::from_profile(&profile);
        if session.name.is_empty() {
            session.name = title;
        }
        let mut new_pane = self.make_terminal(&session, pane_id);
        let live_id = self.spawn_session_worker(profile, password);
        new_pane.live_id = Some(live_id);
        if let Some(tab) = self.tabs.get_mut(tab_index) {
            if slot < tab.panes.len() {
                tab.panes[slot] = new_pane;
            }
            if tab.active_pane == pane_id {
                tab.status = Status::Connecting;
            }
        }
    }
    pub fn submit_password_prompt(&mut self) {
        let Some(prompt) = self.password_prompt.as_ref() else {
            return;
        };
        let password = prompt.password.text.clone();
        if password.is_empty() {
            if let Some(prompt) = self.password_prompt.as_mut() {
                prompt.error = Some("Password is required".into());
            }
            return;
        }
        let session = prompt.session.clone();
        let reconnect = prompt.reconnect;
        self.password_prompt = None;
        if reconnect {
            self.reconnect_with_password(Some(password));
        } else {
            self.open_session_with_password(&session, Some(password));
        }
    }

    fn spawn_session_worker(&mut self, profile: SessionProfile, password: Option<String>) -> u64 {
        let (cmd_tx, cmd_rx) = tokio::sync::mpsc::unbounded_channel::<SessionCommand>();
        let live_id = self.next_id;
        self.next_id += 1;
        let event_tx = self.event_tx.clone();
        let waker = self.waker.clone();
        let sink: EventSink = Arc::new(move |event| {
            let _ = event_tx.send(AppEvent::Session(live_id, event));
            if let Some(wake) = &waker {
                wake();
            }
        });
        let mut opts = self.connect_options_for(&profile);
        if password.is_some() {
            opts.password = password;
        }
        let cols = profile.cols.clamp(20, 500);
        let rows = profile.rows.clamp(5, 200);
        self.live.insert(live_id, LiveSession { cmd_tx });
        std::thread::spawn(move || {
            let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                sink(WorkerEvent::Error("Could not start async runtime".into()));
                return;
            };
            runtime.block_on(async move {
                let result =
                    ssh::run_session(&profile, &opts, sink.clone(), cmd_rx, cols, rows).await;
                if let Err(err) = result {
                    sink(WorkerEvent::Error(format!("{err:#}")));
                }
                sink(WorkerEvent::Closed(None));
            });
        });
        live_id
    }

    fn start_session(&mut self, tab_index: usize, session: Session, password: Option<String>) {
        let profile = session.to_profile();
        let live_id = self.spawn_session_worker(profile, password);
        if let Some(tab) = self.tabs.get_mut(tab_index) {
            let active = tab.active_pane;
            let target = tab
                .panes
                .iter()
                .position(|pane| pane.pane_id == active)
                .unwrap_or(0);
            if let Some(terminal) = tab.panes.get_mut(target) {
                terminal.live_id = Some(live_id);
            }
        }
    }

    pub fn split_active(&mut self, dir: SplitDir) {
        let tab_index = self.active_tab;
        let Some(pane_id) = self.tabs.get(tab_index).map(|tab| tab.active_pane) else {
            return;
        };
        self.split_pane(tab_index, pane_id, dir);
    }

    pub fn split_pane(&mut self, tab_index: usize, target_pane: u64, dir: SplitDir) {
        let Some((title, profile, kind, exists)) = self.tabs.get(tab_index).map(|tab| {
            (
                tab.title.clone(),
                tab.profile.clone(),
                tab.kind,
                tab.pane(target_pane).is_some(),
            )
        }) else {
            return;
        };
        if kind != TabKind::Terminal || !exists {
            self.toast("Split needs an open terminal pane", ToastTone::Info);
            return;
        }
        let Some(profile) = profile else {
            self.toast("Open a host before splitting", ToastTone::Info);
            return;
        };
        let mut session = self
            .sessions
            .iter()
            .find(|s| s.name == title)
            .cloned()
            .unwrap_or_else(|| Session::from_profile(&profile));
        if session.name.is_empty() {
            session.name = title;
        }
        let new_id = self.alloc_id();
        let password = self.resolve_password(&profile);
        let mut pane = self.make_terminal(&session, new_id);
        let live_id = self.spawn_session_worker(profile, password);
        pane.live_id = Some(live_id);
        let inserted = if let Some(tab) = self.tabs.get_mut(tab_index) {
            if PaneNode::insert_split(&mut tab.layout, target_pane, dir, new_id) {
                tab.panes.push(pane);
                tab.active_pane = new_id;
                true
            } else {
                false
            }
        } else {
            false
        };
        if inserted {
            self.toast("Split opened", ToastTone::Info);
        } else {
            self.close_live_id(Some(live_id));
            self.toast("Could not split pane", ToastTone::Error);
        }
    }

    fn pane_by_id_mut(&mut self, pane_id: u64) -> Option<&mut TerminalPane> {
        self.tabs.iter_mut().find_map(|tab| tab.pane_mut(pane_id))
    }

    /// Send raw bytes to the session behind a pane. False when nothing is live.
    pub fn send_to_pane(&mut self, pane_id: u64, bytes: Vec<u8>) -> bool {
        let Some(live_id) = self.pane_by_id_mut(pane_id).and_then(|p| p.live_id) else {
            return false;
        };
        self.live
            .get(&live_id)
            .is_some_and(|live| live.cmd_tx.send(SessionCommand::Input(bytes)).is_ok())
    }

    /// A key pressed while a terminal pane has focus: encode it and send it to
    /// the session, so Ctrl-C, Tab, arrows and full-screen programs work.
    pub fn terminal_key(&mut self, pane_id: u64, ev: &KeyEvent, tx: &mut Tx) -> bool {
        let now = Instant::now();
        self.vault_auto_lock_due(now);
        self.last_activity = now;
        let Some(pane) = self.pane_by_id_mut(pane_id) else {
            return false;
        };
        if pane.live_id.is_none() {
            return false;
        }
        let app_cursor = pane.vt.app_cursor_keys;
        match crate::ui::term_input::encode_key(ev, app_cursor, tx.key_platform()) {
            crate::ui::term_input::TermKey::Send(bytes) => {
                if pane.protocol != Protocol::Local {
                    return self.send_to_pane(pane_id, bytes);
                }
                // A local shell runs on plain pipes with no line editing or
                // echo, so edit the line here and send it on Enter.
                let mut line_done = None;
                for ch in String::from_utf8_lossy(&bytes).chars() {
                    match ch {
                        '\r' => {
                            pane.vt.feed(b"\r\n");
                            line_done = Some(std::mem::take(&mut pane.local_line));
                        }
                        '\x7f' | '\x08' => {
                            if pane.local_line.pop().is_some() {
                                pane.vt.feed(b"\x08 \x08");
                            }
                        }
                        c if !c.is_control() => {
                            pane.local_line.push(c);
                            let mut buf = [0u8; 4];
                            pane.vt.feed(c.encode_utf8(&mut buf).as_bytes());
                        }
                        _ => {}
                    }
                }
                match line_done {
                    Some(line) => {
                        let newline = if cfg!(windows) { "\r\n" } else { "\n" };
                        self.send_to_pane(pane_id, format!("{line}{newline}").into_bytes())
                    }
                    None => true,
                }
            }
            crate::ui::term_input::TermKey::Paste => {
                tx.read_clipboard(move |s: &mut App, content: &rune::ClipboardContent, _tx| {
                    s.paste_into_pane(pane_id, content.text());
                });
                true
            }
            crate::ui::term_input::TermKey::Pass => false,
        }
    }

    pub fn paste_into_pane(&mut self, pane_id: u64, text: &str) {
        if text.is_empty() {
            return;
        }
        let Some(pane) = self.pane_by_id_mut(pane_id) else {
            return;
        };
        if pane.protocol == Protocol::Local {
            // Feed it through the same line editing as typing.
            let newline = if cfg!(windows) { "\r\n" } else { "\n" };
            let mut lines = Vec::new();
            for ch in text.replace("\r\n", "\n").chars() {
                if ch == '\n' {
                    pane.vt.feed(b"\r\n");
                    lines.push(format!("{}{newline}", std::mem::take(&mut pane.local_line)));
                } else if !ch.is_control() {
                    pane.local_line.push(ch);
                    let mut buf = [0u8; 4];
                    pane.vt.feed(ch.encode_utf8(&mut buf).as_bytes());
                }
            }
            for line in lines {
                self.send_to_pane(pane_id, line.into_bytes());
            }
            return;
        }
        let bytes = crate::ui::term_input::paste_bytes(text, pane.vt.bracketed_paste);
        self.send_to_pane(pane_id, bytes);
    }

    /// The pane's viewport was laid out at `w`×`h` points: fit the terminal
    /// grid to it and tell the server, as resizing a PuTTY window does.
    pub fn terminal_viewport_resized(&mut self, pane_id: u64, w: f32, h: f32) {
        let Some(pane) = self.pane_by_id_mut(pane_id) else {
            return;
        };
        let (cols, rows) =
            crate::ui::term_input::grid_for_viewport(w, h, f32::from(pane.font_size.max(10)));
        if (cols, rows) == (pane.cols, pane.rows) {
            return;
        }
        pane.cols = cols;
        pane.rows = rows;
        pane.vt.resize(usize::from(cols), usize::from(rows));
        if let Some(live_id) = pane.live_id {
            if let Some(live) = self.live.get(&live_id) {
                let _ = live.cmd_tx.send(SessionCommand::Resize(cols, rows));
            }
        }
    }

    /// Wire a pane to a fake session for tests; returns what the app sends it.
    #[cfg(test)]
    pub(crate) fn attach_test_session(
        &mut self,
        pane_id: u64,
    ) -> tokio::sync::mpsc::UnboundedReceiver<SessionCommand> {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let live_id = 9_100 + pane_id;
        self.live.insert(live_id, LiveSession { cmd_tx: tx });
        if let Some(pane) = self.pane_by_id_mut(pane_id) {
            pane.live_id = Some(live_id);
        }
        rx
    }

    /// Make the pane with this id the active one in whichever tab holds it.
    pub fn select_pane_by_id(&mut self, pane_id: u64) {
        if let Some(index) = self.tabs.iter().position(|tab| tab.pane(pane_id).is_some()) {
            self.select_pane(index, pane_id);
        }
    }

    pub fn select_pane(&mut self, tab_index: usize, pane: u64) {
        if let Some(tab) = self.tabs.get_mut(tab_index) {
            if tab.pane(pane).is_some() {
                tab.active_pane = pane;
            }
        }
    }

    pub fn close_pane(&mut self, tab_index: usize, pane_id: u64) {
        let Some(tab) = self.tabs.get(tab_index) else {
            return;
        };
        if tab.pane(pane_id).is_none() {
            return;
        }
        if tab.panes.len() <= 1 {
            self.close_tab(tab_index);
            return;
        }
        self.active_tab = tab_index;
        let mut removed_live = None;
        let mut new_active = None;
        if let Some(tab) = self.tabs.get_mut(tab_index) {
            if PaneNode::remove_leaf(&mut tab.layout, pane_id) {
                if let Some(pos) = tab.panes.iter().position(|pane| pane.pane_id == pane_id) {
                    let removed = tab.panes.remove(pos);
                    removed_live = removed.live_id;
                }
                if tab.active_pane == pane_id {
                    new_active = tab
                        .layout
                        .as_ref()
                        .map(PaneNode::first_id)
                        .or_else(|| tab.panes.first().map(|pane| pane.pane_id));
                }
            }
        }
        if let Some(id) = new_active {
            if let Some(tab) = self.tabs.get_mut(tab_index) {
                tab.active_pane = id;
            }
        }
        self.close_live_id(removed_live);
    }

    pub fn close_active_pane(&mut self) {
        let tab_index = self.active_tab;
        let Some(pane_id) = self.tabs.get(tab_index).map(|tab| tab.active_pane) else {
            return;
        };
        self.close_pane(tab_index, pane_id);
    }
    pub fn select_tab(&mut self, index: usize) {
        if index < self.tabs.len() {
            self.active_tab = index;
        }
    }

    /// Close a tab from the UI. When "Confirm tab close" is on and the tab has a live
    /// or connecting session, ask first instead of dropping the session.
    pub fn request_close_tab(&mut self, index: usize) {
        let Some(tab) = self.tabs.get(index) else {
            return;
        };
        let live = tab.panes.iter().any(|pane| pane.connected || pane.connecting);
        if self.settings.confirm_close && live {
            self.pending_close = Some(tab.id);
        } else {
            self.close_tab(index);
        }
    }

    pub fn confirm_close_tab(&mut self) {
        if let Some(id) = self.pending_close.take() {
            if let Some(index) = self.tabs.iter().position(|tab| tab.id == id) {
                self.close_tab(index);
            }
        }
    }

    pub fn close_tab(&mut self, index: usize) {
        if index >= self.tabs.len() {
            return;
        }
        let tab = self.tabs.remove(index);
        let live_ids: Vec<Option<u64>> = tab.panes.iter().map(|pane| pane.live_id).collect();
        for live_id in live_ids {
            self.close_live_id(live_id);
        }
        if self.tabs.is_empty() {
            self.active_tab = 0;
        } else if self.active_tab >= self.tabs.len() {
            self.active_tab = self.tabs.len() - 1;
        } else if self.active_tab > index {
            self.active_tab -= 1;
        }
    }

    pub fn send_command(&mut self, command: &str) -> bool {
        let command = command.trim();
        if command.is_empty() {
            return false;
        }
        if self.broadcast {
            let payload = format!("{command}\r").into_bytes();
            let ids: Vec<u64> = self.live.keys().copied().collect();
            let mut sent = false;
            for id in ids {
                if let Some(live) = self.live.get(&id) {
                    if live
                        .cmd_tx
                        .send(SessionCommand::Input(payload.clone()))
                        .is_ok()
                    {
                        sent = true;
                    }
                }
            }
            if sent {
                let echo = format!("{command}\r\n");
                for tab in &mut self.tabs {
                    for pane in &mut tab.panes {
                        if pane.live_id.is_some() && needs_local_echo(pane.protocol) {
                            pane.vt.feed(echo.as_bytes());
                            pane.begin_block(command);
                        }
                    }
                }
            }
            return sent;
        }
        let Some(live_id) = self.active_terminal().and_then(|t| t.live_id) else {
            return false;
        };
        let Some(live) = self.live.get(&live_id) else {
            return false;
        };
        let payload = format!("{command}\r").into_bytes();
        if live.cmd_tx.send(SessionCommand::Input(payload)).is_err() {
            return false;
        }
        if let Some(terminal) = self.active_terminal_mut() {
            if needs_local_echo(terminal.protocol) {
                terminal.vt.feed(format!("{command}\r\n").as_bytes());
            }
            terminal.begin_block(command);
        }
        true
    }

    pub fn toggle_blocks(&mut self) {
        if let Some(terminal) = self.active_terminal_mut() {
            terminal.show_blocks = !terminal.show_blocks;
        }
    }

    pub fn block_prev(&mut self) {
        if let Some(terminal) = self.active_terminal_mut() {
            terminal.select_prev_block();
        }
    }

    pub fn block_next(&mut self) {
        if let Some(terminal) = self.active_terminal_mut() {
            terminal.select_next_block();
        }
    }

    pub fn select_block(&mut self, index: usize) {
        if let Some(terminal) = self.active_terminal_mut() {
            if index < terminal.command_blocks.len() {
                terminal.selected_block = Some(index);
            }
        }
    }

    pub fn toggle_broadcast(&mut self) {
        self.broadcast = !self.broadcast;
        self.toast(
            if self.broadcast {
                "Broadcast input to all sessions"
            } else {
                "Broadcast off"
            },
            ToastTone::Info,
        );
    }

    pub fn submit_command(&mut self) {
        let command = self.quick_cmd.text.trim().to_string();
        if command.is_empty() {
            return;
        }
        self.quick_cmd.replace_text("");
        if self
            .history
            .last()
            .map(|last| last != &command)
            .unwrap_or(true)
        {
            self.history.push(command.clone());
        }
        if self.history.len() > 200 {
            self.history.remove(0);
        }
        self.history_index = None;
        if self.recording_macro {
            self.recorded_commands.push(command.clone());
        }
        if !self.send_command(&command) {
            self.toast("No connected session for this command", ToastTone::Error);
        } else {
            self.follow_command_cd(&command);
        }
    }

    fn follow_command_cd(&mut self, command: &str) {
        if !self.follow_cd {
            return;
        }
        let trimmed = command.trim();
        let Some(rest) = trimmed.strip_prefix("cd") else {
            return;
        };
        if !rest.is_empty() && !rest.starts_with(char::is_whitespace) {
            return;
        }
        let target = rest.trim().trim_matches('"').trim_matches('\'');
        let mut parts = if target.is_empty() || target == "~" {
            Vec::new()
        } else if target == "-" {
            return;
        } else if target.starts_with('/') {
            Vec::new()
        } else {
            self.sftp_remote.path.clone()
        };
        if !target.is_empty() && target != "~" {
            for segment in target.split('/') {
                match segment {
                    "" | "." => {}
                    ".." => {
                        parts.pop();
                    }
                    other => parts.push(other.to_string()),
                }
            }
        }
        self.sftp_remote.path = parts;
        self.sftp_remote.selected = None;
        if let Some(tab_id) = self
            .tabs
            .iter()
            .rev()
            .find(|tab| tab.kind == TabKind::Sftp)
            .map(|tab| tab.id)
        {
            self.sftp_remote_loading = true;
            self.sftp_remote_error = None;
            self.sftp_list(tab_id, self.remote_base());
        }
    }

    pub fn toggle_macro_recording(&mut self) {
        if self.recording_macro {
            self.recording_macro = false;
            let commands = std::mem::take(&mut self.recorded_commands);
            if commands.is_empty() {
                self.toast(
                    "Macro recording stopped: no commands captured",
                    ToastTone::Info,
                );
                return;
            }
            let id = self.alloc_id() as u32;
            let count = self
                .macros
                .iter()
                .filter(|m| m.name.starts_with("Macro "))
                .count()
                + 1;
            let name = format!("Macro {count}");
            self.macros.push(MacroItem {
                id,
                name: name.clone(),
                command: commands.join("\n"),
            });
            self.persist();
            self.toast(
                format!("Saved {name} ({} commands)", commands.len()),
                ToastTone::Success,
            );
        } else {
            self.recorded_commands.clear();
            self.recording_macro = true;
            self.toast(
                "Recording macro: commands sent from the command bar are captured",
                ToastTone::Info,
            );
        }
    }

    /// Start every saved forward that was running when Tether last saved.
    pub fn start_autostart_tunnels(&mut self) {
        if self.tunnels_started {
            return;
        }
        self.tunnels_started = true;
        let ids: Vec<u32> = self
            .tunnels
            .iter()
            .filter(|t| t.autostart && !t.active)
            .map(|t| t.id)
            .collect();
        for id in ids {
            self.toggle_tunnel(id);
        }
    }

    pub fn toggle_tunnel(&mut self, id: u32) {
        let Some(row) = self.tunnels.iter().find(|t| t.id == id).cloned() else {
            return;
        };
        if row.active {
            if let Some(stop) = self.tunnel_stops.remove(&id) {
                let _ = stop.send(());
            }
            if let Some(tunnel) = self.tunnels.iter_mut().find(|t| t.id == id) {
                tunnel.active = false;
                tunnel.latency_ms = 0;
                tunnel.autostart = false;
            }
            self.toast(format!("Stopped forward {}", row.name), ToastTone::Info);
            return;
        }
        let profile = self
            .sessions
            .iter()
            .find(|s| s.name == row.session)
            .map(Session::to_profile)
            .or_else(|| {
                self.tabs
                    .iter()
                    .find(|tab| tab.title == row.session)
                    .and_then(|tab| tab.profile.clone())
            });
        let Some(profile) = profile else {
            self.toast(
                format!("Save the host {} before starting this forward", row.session),
                ToastTone::Error,
            );
            return;
        };
        let Some((bind_host, bind_port)) = parse_host_port(&row.bind) else {
            self.toast("Forward bind address is invalid", ToastTone::Error);
            return;
        };
        let Some((dest_host, dest_port)) = parse_host_port(&row.dest) else {
            self.toast("Forward destination is invalid", ToastTone::Error);
            return;
        };
        let tunnel_profile = TunnelProfile {
            name: row.name.clone(),
            session: row.session.clone(),
            kind: row.kind.config_kind(),
            bind_host,
            bind_port,
            dest_host,
            dest_port,
            autostart: true,
        };
        let (stop_tx, stop_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
        let event_tx = self.event_tx.clone();
        let waker = self.waker.clone();
        let sink: EventSink = Arc::new(move |event| {
            let result = match event {
                WorkerEvent::Status(message) => Ok(message),
                WorkerEvent::Error(message) => Err(message),
                WorkerEvent::Closed(_) => Ok("stopped".into()),
                _ => return,
            };
            let _ = event_tx.send(AppEvent::Tunnel(id, result));
            if let Some(wake) = &waker {
                wake();
            }
        });
        if let Some(tunnel) = self.tunnels.iter_mut().find(|t| t.id == id) {
            tunnel.active = true;
            tunnel.latency_ms = 0;
            tunnel.autostart = true;
        }
        self.tunnel_stops.insert(id, stop_tx);
        self.toast(format!("Starting forward {}", row.name), ToastTone::Info);
        let opts = self.connect_options_for(&profile);
        std::thread::spawn(move || {
            let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            runtime.block_on(async move {
                let result =
                    ssh::run_tunnel(&profile, &opts, &tunnel_profile, sink.clone(), stop_rx).await;
                if let Err(err) = result {
                    sink(WorkerEvent::Error(format!("{err:#}")));
                }
            });
        });
    }

    pub fn open_tunnel_form(&mut self, editing: Option<u32>) {
        self.tunnel_form = Some(match editing {
            Some(id) => self
                .tunnels
                .iter()
                .find(|row| row.id == id)
                .map(TunnelForm::from_row)
                .unwrap_or_else(TunnelForm::blank),
            None => TunnelForm::blank(),
        });
    }

    pub fn save_tunnel(&mut self) {
        let Some(form) = self.tunnel_form.as_ref() else {
            return;
        };
        let name = form.name.text.trim().to_string();
        let session = form.session.text.trim().to_string();
        let bind = form.bind.text.trim().to_string();
        let dest = form.dest.text.trim().to_string();
        let error = if name.is_empty() {
            Some("Forward name is required")
        } else if session.is_empty() {
            Some("Session name is required")
        } else if parse_host_port(&bind).is_none() {
            Some("Bind must be host:port")
        } else if form.kind != TunnelKind::Dynamic && parse_host_port(&dest).is_none() {
            Some("Destination must be host:port")
        } else {
            None
        };
        if let Some(message) = error {
            if let Some(form) = self.tunnel_form.as_mut() {
                form.error = Some(message.into());
            }
            return;
        }
        let dest = if form.kind == TunnelKind::Dynamic && parse_host_port(&dest).is_none() {
            "127.0.0.1:0".into()
        } else {
            dest
        };
        let editing = form.editing;
        let kind = form.kind;
        if let Some(existing) = editing.and_then(|id| self.tunnels.iter_mut().find(|t| t.id == id))
        {
            existing.name = name.clone();
            existing.session = session;
            existing.bind = bind;
            existing.dest = dest;
            existing.kind = kind;
        } else {
            let id = self.tunnels.iter().map(|t| t.id).max().unwrap_or(0) + 1;
            self.tunnels.push(TunnelRow {
                id,
                name: name.clone(),
                kind,
                bind,
                dest,
                session,
                active: false,
                latency_ms: 0,
                autostart: false,
            });
        }
        self.tunnel_form = None;
        self.persist();
        self.toast(format!("Saved forward {name}"), ToastTone::Success);
    }

    pub fn delete_tunnel(&mut self, id: u32) {
        if let Some(stop) = self.tunnel_stops.remove(&id) {
            let _ = stop.send(());
        }
        if let Some(pos) = self.tunnels.iter().position(|t| t.id == id) {
            let row = self.tunnels.remove(pos);
            self.persist();
            self.toast(format!("Deleted forward {}", row.name), ToastTone::Info);
        }
    }
    pub fn refresh_known_hosts(&mut self) {
        self.known_hosts = KnownHosts::new(KnownHosts::default_path()).read_entries();
    }

    pub fn remove_known_host(&mut self, line: usize) {
        let path = KnownHosts::default_path();
        let Ok(text) = std::fs::read_to_string(&path) else {
            self.toast("No known_hosts file to edit", ToastTone::Info);
            return;
        };
        let kept: Vec<String> = text
            .lines()
            .enumerate()
            .filter(|(index, _)| *index + 1 != line)
            .map(|(_, value)| value.to_string())
            .collect();
        let mut output = kept.join("\n");
        if !output.is_empty() {
            output.push('\n');
        }
        if let Err(err) = std::fs::write(&path, output) {
            self.toast(
                format!("Could not update known_hosts: {err}"),
                ToastTone::Error,
            );
            return;
        }
        self.refresh_known_hosts();
        self.toast("Removed host key", ToastTone::Info);
    }

    pub fn start_port_scan(&mut self) {
        if self.scan_running {
            return;
        }
        let host = self.scan_host.text.trim().to_string();
        if host.is_empty() {
            self.toast("Enter a host to scan", ToastTone::Info);
            return;
        }
        let ports = match diag::parse_ports(&self.scan_ports.text) {
            Ok(ports) if !ports.is_empty() => ports,
            Ok(_) => {
                self.toast("Enter ports, e.g. 22,80,443", ToastTone::Info);
                return;
            }
            Err(err) => {
                self.toast(format!("Invalid ports: {err}"), ToastTone::Error);
                return;
            }
        };
        self.scan_running = true;
        self.scan_results.clear();
        let event_tx = self.event_tx.clone();
        let waker = self.waker.clone();
        std::thread::spawn(move || {
            let result = (|| -> Vec<PortResult> {
                let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    return Vec::new();
                };
                runtime.block_on(diag::scan_ports(&host, &ports, 600))
            })();
            let _ = event_tx.send(AppEvent::Scan(result));
            if let Some(wake) = &waker {
                wake();
            }
        });
    }

    pub fn send_wol(&mut self) {
        let mac = self.wol_mac.text.trim().to_string();
        if mac.is_empty() {
            self.toast("Enter a MAC address for Wake-on-LAN", ToastTone::Info);
            return;
        }
        let target = self.wol_target.text.trim().to_string();
        let target = (!target.is_empty()).then_some(target);
        let event_tx = self.event_tx.clone();
        let waker = self.waker.clone();
        std::thread::spawn(move || {
            let result = (|| -> Result<String, String> {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| e.to_string())?;
                runtime
                    .block_on(diag::wake_on_lan(&mac, target.as_deref(), 9))
                    .map(|packet| format!("Sent {} byte magic packet for {mac}", packet.len()))
                    .map_err(|e| e.to_string())
            })();
            let _ = event_tx.send(AppEvent::External(result));
            if let Some(wake) = &waker {
                wake();
            }
        });
    }

    pub fn history_move(&mut self, delta: i32) -> bool {
        if self.history.is_empty() {
            return false;
        }
        let len = self.history.len() as i32;
        let next = match self.history_index {
            Some(index) => (index as i32 + delta).clamp(-1, len - 1),
            None => {
                if delta < 0 {
                    len - 1
                } else {
                    -1
                }
            }
        };
        if next < 0 {
            self.history_index = None;
            self.quick_cmd.replace_text("");
        } else {
            self.history_index = Some(next as usize);
            if let Some(command) = self.history.get(next as usize).cloned() {
                self.quick_cmd.replace_text(command);
            }
        }
        true
    }

    pub fn handle_history_key(&mut self, ev: &KeyEvent) -> bool {
        if ev.mods.cmd || ev.mods.ctrl || ev.mods.alt || ev.mods.shift {
            return false;
        }
        match ev.key {
            Key::Up => self.history_move(-1),
            Key::Down => self.history_move(1),
            _ => false,
        }
    }

    pub fn launch_external(&mut self, kind: ExternalKind) {
        let host = self
            .selected_session
            .as_deref()
            .and_then(|name| self.sessions.iter().find(|s| s.name == name))
            .map(|session| session.host.clone())
            .or_else(|| self.active_terminal().map(|terminal| terminal.host.clone()));
        let Some(host) = host.filter(|host| !host.trim().is_empty()) else {
            self.toast("Select a saved host first", ToastTone::Info);
            return;
        };
        let event_tx = self.event_tx.clone();
        let waker = self.waker.clone();
        std::thread::spawn(move || {
            let result = (|| -> Result<String, String> {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| e.to_string())?;
                runtime
                    .block_on(integrations::launch(kind, &host))
                    .map_err(|e| e.to_string())
            })();
            let _ = event_tx.send(AppEvent::External(result));
            if let Some(wake) = &waker {
                wake();
            }
        });
    }

    pub fn start_diagnostics(&mut self) {
        if self.diag_running {
            return;
        }
        let mut targets: Vec<(String, String, u16)> = Vec::new();
        for tunnel in self.tunnels.iter().filter(|t| t.active) {
            if let Some((host, port)) = parse_host_port(&tunnel.dest) {
                targets.push((tunnel.name.clone(), host, port));
            }
        }
        for session in &self.sessions {
            if session.protocol == Protocol::Ssh && !session.host.is_empty() {
                targets.push((session.name.clone(), session.host.clone(), session.port));
            }
        }
        targets.dedup_by(|a, b| a.1 == b.1 && a.2 == b.2);
        if targets.is_empty() {
            self.toast("Add a host or forward to run checks", ToastTone::Info);
            return;
        }
        self.diag_running = true;
        self.diag_last = "Checking…".into();
        let event_tx = self.event_tx.clone();
        let waker = self.waker.clone();
        std::thread::spawn(move || {
            let mut rows = Vec::new();
            for (label, host, port) in targets {
                let started = Instant::now();
                let address = format!("{host}:{port}");
                let connected = address
                    .to_socket_addrs()
                    .ok()
                    .and_then(|mut addrs| addrs.next())
                    .map(|addr| {
                        TcpStream::connect_timeout(&addr, Duration::from_millis(600)).is_ok()
                    })
                    .unwrap_or(false);
                let elapsed = started.elapsed().as_millis() as u32;
                let (state, detail, latency) = if connected {
                    let state = if elapsed > 180 {
                        ProbeState::Slow
                    } else {
                        ProbeState::Healthy
                    };
                    (state, format!("TCP connect ok ({elapsed} ms)"), elapsed)
                } else {
                    (ProbeState::Down, "No TCP reply within 600 ms".into(), 0)
                };
                rows.push(DiagSample {
                    target: format!("{label} · {address}"),
                    detail,
                    latency_ms: latency,
                    state,
                });
            }
            let _ = event_tx.send(AppEvent::Diagnostics(rows));
            if let Some(wake) = &waker {
                wake();
            }
        });
    }

    pub fn refresh_agent(&mut self) {
        let event_tx = self.event_tx.clone();
        let waker = self.waker.clone();
        std::thread::spawn(move || {
            let result = (|| -> Result<Vec<AgentIdentity>, String> {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| e.to_string())?;
                runtime.block_on(async {
                    let socket = agent::default_socket_name();
                    agent::list_identities(&socket)
                        .await
                        .map_err(|e| e.to_string())
                })
            })();
            let _ = event_tx.send(AppEvent::Agent(result));
            if let Some(wake) = &waker {
                wake();
            }
        });
    }

    pub fn toggle_agent_key(&mut self, id: &str) {
        let Some(key) = self.agent_keys.iter().find(|key| key.id == id).cloned() else {
            return;
        };
        if !key.loaded {
            self.toast(
                "Add keys to the agent with the CLI or an SSH client",
                ToastTone::Info,
            );
            return;
        }
        if let Some(blob) = self.agent_blobs.get(id).cloned() {
            let event_tx = self.event_tx.clone();
            let waker = self.waker.clone();
            let id_owned = id.to_string();
            std::thread::spawn(move || {
                if let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    // Re-read the agent afterwards so the list shows what it really
                    // holds (before, any removal reported the agent as unreachable).
                    let result = runtime.block_on(async {
                        let socket = agent::default_socket_name();
                        let _ = agent::remove_identity(&socket, &blob).await;
                        agent::list_identities(&socket)
                            .await
                            .map_err(|e| e.to_string())
                    });
                    let _ = event_tx.send(AppEvent::Agent(result));
                } else {
                    let _ = event_tx.send(AppEvent::Agent(Err(id_owned)));
                }
                if let Some(wake) = &waker {
                    wake();
                }
            });
        }
    }

    pub fn agent_remove_all(&mut self) {
        let event_tx = self.event_tx.clone();
        let waker = self.waker.clone();
        std::thread::spawn(move || {
            if let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                let result = runtime.block_on(async {
                    let socket = agent::default_socket_name();
                    let _ = agent::remove_all(&socket).await;
                    agent::list_identities(&socket)
                        .await
                        .map_err(|e| e.to_string())
                });
                let _ = event_tx.send(AppEvent::Agent(result));
            }
            if let Some(wake) = &waker {
                wake();
            }
        });
    }
    pub fn generate_key(&mut self) {
        let comment = self.keygen.comment.text.trim().to_string();
        if comment.is_empty() {
            self.keygen.result = Some(Err("Comment is required".into()));
            return;
        }
        let passphrase = self.keygen.passphrase.text.clone();
        if !passphrase.is_empty() && passphrase.chars().count() < 8 {
            self.keygen.result = Some(Err("Passphrase must be at least 8 characters".into()));
            return;
        }
        let bits = if matches!(self.keygen.algorithm, KeyAlgorithm::Rsa | KeyAlgorithm::Dsa) {
            self.keygen.bits as usize
        } else {
            256
        };
        if self.keygen.algorithm == KeyAlgorithm::Rsa && bits < 2048 {
            self.keygen.result = Some(Err("RSA keys need at least 2048 bits".into()));
            return;
        }
        if self.keygen.algorithm == KeyAlgorithm::Dsa && !matches!(bits, 1024 | 2048 | 3072) {
            self.keygen.result = Some(Err("DSA keys need 1024, 2048, or 3072 bits".into()));
            return;
        }
        let algorithm_name = match self.keygen.algorithm {
            KeyAlgorithm::Ed25519 => "ed25519",
            KeyAlgorithm::Ecdsa => "ecdsa",
            KeyAlgorithm::Dsa => "dsa",
            KeyAlgorithm::Rsa => "rsa",
        };
        let key = match ppk::generate_key(algorithm_name, bits, &comment) {
            Ok(key) => key,
            Err(err) => {
                self.keygen.result = Some(Err(err));
                return;
            }
        };
        let public_key = key.public_key().to_openssh().unwrap_or_default();
        let fingerprint = key
            .public_key()
            .fingerprint(ssh_key::HashAlg::Sha256)
            .to_string();
        let stem: String = comment
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect();
        let default_name = format!(
            "id_{}_{}.{}",
            algorithm_name,
            stem.trim_matches('_'),
            self.keygen.format.extension()
        );
        let raw_path = self.keygen.output.text.trim();
        let display_path = if raw_path.is_empty() {
            format!("~/.tether/keys/{default_name}")
        } else {
            raw_path.to_string()
        };
        let full_path = PathBuf::from(expand_home(&display_path));
        let pass = (!passphrase.is_empty()).then_some(passphrase.clone());
        let contents = match self.keygen.format {
            KeyFormat::PpkV3 => ppk::save_ppk(
                &key,
                &PpkSaveOptions {
                    version: 3,
                    passphrase: pass,
                    ..Default::default()
                },
            ),
            KeyFormat::PpkV2 => ppk::save_ppk(
                &key,
                &PpkSaveOptions {
                    version: 2,
                    passphrase: pass,
                    ..Default::default()
                },
            ),
            KeyFormat::OpenSsh => {
                if pass.is_some() {
                    Err("OpenSSH export does not support passphrase encryption".into())
                } else {
                    key.to_openssh(ssh_key::LineEnding::LF)
                        .map(|text| text.to_string())
                        .map_err(|err| format!("OpenSSH export failed: {err}"))
                }
            }
        };
        let contents = match contents {
            Ok(value) => value,
            Err(err) => {
                self.keygen.result = Some(Err(err));
                return;
            }
        };
        let write_result = (|| -> Result<(), String> {
            if let Some(parent) = Path::new(&full_path).parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)
                        .map_err(|err| format!("Could not create key folder: {err}"))?;
                }
            }
            ppk::write_private_file(&full_path, contents.as_bytes(), false).map_err(|err| {
                if err.kind() == std::io::ErrorKind::AlreadyExists {
                    format!(
                        "A key file already exists at {}. Choose another output path or comment.",
                        full_path.display()
                    )
                } else {
                    format!("Could not write key file: {err}")
                }
            })
        })();
        if let Err(err) = write_result {
            self.keygen.result = Some(Err(err));
            return;
        }
        let preview = KeyPreview {
            algorithm: self.keygen.algorithm.label().to_string(),
            format: self.keygen.format.label().to_string(),
            bits: bits as u16,
            comment,
            fingerprint,
            public_key: public_key.trim().to_string(),
            path: full_path.to_string_lossy().to_string(),
        };
        self.keygen.passphrase.replace_text("");
        self.keygen.result = Some(Ok(preview.clone()));
        self.toast(
            format!("Generated {} key", preview.algorithm),
            ToastTone::Success,
        );
    }

    pub fn open_new_profile(&mut self) {
        self.profile = Some(ProfileForm::blank());
    }

    pub fn open_profile(&mut self, name: &str) {
        if let Some(session) = self.sessions.iter().find(|s| s.name == name) {
            self.profile = Some(ProfileForm::from_session(session));
        }
    }

    pub fn delete_session(&mut self, name: &str) {
        let Some(pos) = self.sessions.iter().position(|s| s.name == name) else {
            return;
        };
        self.sessions.remove(pos);
        if self.selected_session.as_deref() == Some(name) {
            self.selected_session = None;
        }
        self.ephemeral_passwords.remove(name);
        if self
            .profile
            .as_ref()
            .and_then(|f| f.editing.as_deref())
            == Some(name)
        {
            self.profile = None;
        }
        self.persist();
        self.toast(format!("Deleted host {name}"), ToastTone::Info);
    }

    pub fn save_profile(&mut self) {
        let Some(form) = self.profile.as_ref() else {
            return;
        };
        let name = form.name.text.trim().to_string();
        if name.is_empty() {
            if let Some(form) = self.profile.as_mut() {
                form.error = Some("Profile name is required".into());
            }
            return;
        }
        let host = form.host.text.trim().to_string();
        if host.is_empty() {
            if let Some(form) = self.profile.as_mut() {
                form.error = Some(if form.protocol == Protocol::Serial {
                    "Serial port is required".into()
                } else {
                    "Host is required".into()
                });
            }
            return;
        }
        // Names identify hosts everywhere (tunnels, `--load`, the palette), so they
        // must be unique; the saved config matches them without regard to case.
        let clash = self.sessions.iter().any(|s| {
            s.name.eq_ignore_ascii_case(&name)
                && form.editing.as_deref() != Some(s.name.as_str())
        });
        if clash {
            if let Some(form) = self.profile.as_mut() {
                form.error = Some(format!("A host named \"{name}\" already exists"));
            }
            return;
        }
        let port_text = form.port.text.trim();
        let port = if port_text.is_empty() {
            22
        } else {
            match port_text.parse::<u16>() {
                Ok(port) if port > 0 => port,
                _ => {
                    if let Some(form) = self.profile.as_mut() {
                        form.error = Some("Port must be a number from 1 to 65535".into());
                    }
                    return;
                }
            }
        };
        let baud = form.baud.text.trim().parse::<u32>().unwrap_or(9600);
        let font_size = form.font_size.text.trim().parse::<u16>().unwrap_or(14);
        let tags: Vec<String> = form
            .tags
            .text
            .split(',')
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .collect();
        let editing = form.editing.clone();
        let preset_password = form.preset_password.clone();
        if let Some(old) = editing.as_ref().filter(|old| **old != name) {
            // A rename keeps saved forwards pointing at the host.
            for tunnel in &mut self.tunnels {
                if &tunnel.session == old {
                    tunnel.session = name.clone();
                }
            }
        }
        if let Some(existing) = editing
            .as_ref()
            .and_then(|old| self.sessions.iter_mut().find(|s| &s.name == old))
        {
            existing.name = name.clone();
            existing.id = name.clone();
            existing.folder = if form.folder.text.trim().is_empty() {
                "User sessions".into()
            } else {
                form.folder.text.trim().to_string()
            };
            existing.host = host;
            existing.port = port;
            existing.baud = baud;
            existing.user = form.user.text.trim().to_string();
            existing.tags = tags;
            existing.auth = form.auth.clone();
            existing.key_path = form.key_path.text.trim().to_string();
            existing.certificate_path = form.certificate_path.text.trim().to_string();
            existing.password_ref = form.password_ref.text.trim().to_string();
            existing.agent_forward = form.agent_forward;
            existing.x11_forward = form.x11_forward;
            existing.compression = form.compression;
            existing.proxy_jump = form.proxy_jump.text.trim().to_string();
            existing.proxy_command = form.proxy_command.text.trim().to_string();
            existing.startup_command = form.startup_command.text.trim().to_string();
            existing.terminal_type = form.terminal_type.text.trim().to_string();
            existing.font_size = font_size;
            existing.line_height = form.line_height.text.trim().to_string();
            existing.inherit_theme = form.inherit_theme;
            if existing.protocol != form.protocol {
                // An explicit protocol change replaces a saved Raw/Rlogin protocol too.
                if let Some(base) = existing.base.as_mut() {
                    base.protocol = crate::config::Protocol::Ssh;
                }
            }
            existing.protocol = form.protocol;
            if !self.expanded.contains(&existing.folder) {
                self.expanded.push(existing.folder.clone());
            }
        } else {
            let session = Session {
                id: name.clone(),
                name: name.clone(),
                user: form.user.text.trim().to_string(),
                host,
                port,
                folder: if form.folder.text.trim().is_empty() {
                    "User sessions".into()
                } else {
                    form.folder.text.trim().to_string()
                },
                tags,
                protocol: form.protocol,
                status: Status::Idle,
                last_used: "—".into(),
                auth: form.auth.clone(),
                key_path: form.key_path.text.trim().to_string(),
                certificate_path: form.certificate_path.text.trim().to_string(),
                password_ref: form.password_ref.text.trim().to_string(),
                agent_forward: form.agent_forward,
                x11_forward: form.x11_forward,
                proxy_jump: form.proxy_jump.text.trim().to_string(),
                proxy_command: form.proxy_command.text.trim().to_string(),
                startup_command: form.startup_command.text.trim().to_string(),
                compression: form.compression,
                terminal_type: form.terminal_type.text.trim().to_string(),
                font_size,
                line_height: form.line_height.text.trim().to_string(),
                inherit_theme: form.inherit_theme,
                baud,
                base: None,
            };
            if !self.expanded.contains(&session.folder) {
                self.expanded.push(session.folder.clone());
            }
            self.sessions.push(session);
        }
        if let Some(pw) = preset_password {
            self.ephemeral_passwords.insert(name.clone(), pw);
        }
        self.selected_session = Some(name.clone());
        self.profile = None;
        self.persist();
        self.toast(format!("Saved profile {name}"), ToastTone::Success);
    }

    pub fn submit_quick_connect(&mut self) {
        let Some(form) = self.quick_connect.as_ref() else {
            return;
        };
        let raw = form.target.text.trim().to_string();
        if raw.is_empty() {
            if let Some(form) = self.quick_connect.as_mut() {
                form.error = Some("Enter a host or user@host".into());
            }
            return;
        }
        let (user_part, host_part) = match raw.split_once('@') {
            Some((u, h)) => (u.to_string(), h.to_string()),
            None => (form.user.text.trim().to_string(), raw),
        };
        if user_part.is_empty() {
            if let Some(form) = self.quick_connect.as_mut() {
                form.error = Some("User is required".into());
            }
            return;
        }
        let (host, port_part) = match host_part.split_once(':') {
            Some((h, p)) => (h.to_string(), Some(p.to_string())),
            None => (host_part, None),
        };
        let port = port_part
            .and_then(|p| p.parse::<u16>().ok())
            .or_else(|| form.port.text.trim().parse::<u16>().ok())
            .unwrap_or(22);
        let name = format!("{user_part}@{host}:{port}");
        let password_text = form.password.text.clone();
        let has_password = !password_text.is_empty();
        let session = Session {
            id: name.clone(),
            name: name.clone(),
            user: user_part,
            host,
            port,
            folder: "Quick connects".into(),
            tags: Vec::new(),
            protocol: Protocol::Ssh,
            status: Status::Connecting,
            last_used: "Just now".into(),
            auth: if has_password {
                "Password".into()
            } else {
                "SSH agent".into()
            },
            ..Default::default()
        };
        let tab_id = self.alloc_id();
        let pane_id = self.alloc_id();
        let terminal = self.make_terminal(&session, pane_id);
        self.tabs.push(UiTab {
            id: tab_id,
            title: name.clone(),
            subtitle: session.endpoint(),
            protocol: Protocol::Ssh,
            status: Status::Connecting,
            kind: TabKind::Terminal,
            panes: vec![terminal],
            layout: Some(PaneNode::Leaf(pane_id)),
            active_pane: pane_id,
            profile: Some(session.to_profile()),
        });
        self.active_tab = self.tabs.len() - 1;
        self.quick_connect = None;
        let index = self.active_tab;
        self.start_session(
            index,
            session,
            has_password.then_some(password_text),
        );
        self.persist();
        self.toast(format!("Connecting to {name}"), ToastTone::Info);
    }

    pub fn toast(&mut self, message: impl Into<String>, tone: ToastTone) {
        self.toast = Some(Toast {
            message: message.into(),
            tone,
            until: None,
        });
    }

    pub fn add_snippet(&mut self) {
        let name = self.snippet_name.text.trim().to_string();
        let command = self.snippet_command.text.trim().to_string();
        if name.is_empty() || command.is_empty() {
            self.toast("Snippet needs a name and command", ToastTone::Error);
            return;
        }
        let next = self.macros.iter().map(|m| m.id).max().unwrap_or(0) + 1;
        self.macros.push(MacroItem {
            id: next,
            name: name.clone(),
            command,
        });
        self.snippet_name.replace_text("");
        self.snippet_command.replace_text("");
        self.persist();
        self.toast(format!("Saved snippet {name}"), ToastTone::Success);
    }

    pub fn delete_snippet(&mut self, index: usize) {
        if index < self.macros.len() {
            let removed = self.macros.remove(index);
            self.persist();
            self.toast(format!("Deleted snippet {}", removed.name), ToastTone::Info);
        }
    }

    pub fn run_snippet(&mut self, index: usize) -> bool {
        let Some(snippet) = self.macros.get(index) else {
            return false;
        };
        let command = snippet.command.clone();
        let name = snippet.name.clone();
        let placeholders = extract_placeholders(&command);
        if !placeholders.is_empty() {
            let params = placeholders
                .into_iter()
                .map(|placeholder| {
                    let mut value = TextEdit::default();
                    if !placeholder.default.is_empty() {
                        value.replace_text(&placeholder.default);
                    }
                    WorkflowParam {
                        name: placeholder.name,
                        value,
                    }
                })
                .collect();
            self.workflow_prompt = Some(WorkflowPrompt {
                snippet_name: name,
                template: command,
                params,
                error: None,
            });
            return true;
        }
        if self.send_command(&command) {
            self.toast(format!("Ran {name}"), ToastTone::Info);
            true
        } else {
            self.toast(
                "Open a connected terminal to run snippets",
                ToastTone::Error,
            );
            false
        }
    }

    pub fn submit_workflow_prompt(&mut self) {
        let Some(prompt) = self.workflow_prompt.take() else {
            return;
        };
        let mut values = HashMap::new();
        for param in &prompt.params {
            values.insert(param.name.clone(), param.value.text.trim().to_string());
        }
        let rendered = render_workflow_template(&prompt.template, &values);
        if self.send_command(&rendered) {
            self.toast(format!("Ran {}", prompt.snippet_name), ToastTone::Info);
        } else {
            self.toast(
                "Open a connected terminal to run snippets",
                ToastTone::Error,
            );
        }
    }

    pub fn cancel_workflow_prompt(&mut self) {
        self.workflow_prompt = None;
    }

    pub fn palette_items(&self) -> Vec<PaletteItem> {
        let query = self.palette_query.text.trim().to_lowercase();
        let mut items = Vec::new();
        for session in &self.sessions {
            items.push(PaletteItem {
                group: "Hosts",
                label: format!("Connect to {}", session.name),
                hint: format!("{} · {}", session.protocol.label(), session.endpoint()),
                icon: session.protocol.icon(),
                action: PaletteAction::OpenSession(session.name.clone()),
            });
            items.push(PaletteItem {
                group: "Hosts",
                label: format!("Edit {}", session.name),
                hint: "Edit saved profile".into(),
                icon: &icons::EDIT,
                action: PaletteAction::EditSession(session.name.clone()),
            });
        }
        for (index, tab) in self.tabs.iter().enumerate() {
            items.push(PaletteItem {
                group: "Tabs",
                label: format!("Switch to {}", tab.title),
                hint: tab.subtitle.clone(),
                icon: tab.protocol.icon(),
                action: PaletteAction::SelectTab(index),
            });
        }
        for (index, snippet) in self.macros.iter().enumerate() {
            let placeholders = extract_placeholders(&snippet.command);
            items.push(PaletteItem {
                group: "Snippets",
                label: format!("Run snippet · {}", snippet.name),
                hint: if placeholders.is_empty() {
                    snippet.command.clone()
                } else {
                    format!(
                        "{} ({} input(s): {})",
                        snippet.command,
                        placeholders.len(),
                        placeholders
                            .iter()
                            .map(|p| p.name.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                },
                icon: &icons::PLAY,
                action: PaletteAction::RunSnippet(index),
            });
        }
        let mut seen_history = std::collections::HashSet::new();
        for command in self.history.iter().rev().take(20) {
            if command.trim().is_empty() || !seen_history.insert(command.clone()) {
                continue;
            }
            items.push(PaletteItem {
                group: "History",
                label: format!("Run {command}"),
                hint: "Recent command".into(),
                icon: &icons::TERMINAL,
                action: PaletteAction::RunHistory(command.clone()),
            });
        }
        for tunnel in &self.tunnels {
            items.push(PaletteItem {
                group: "Tunnels",
                label: format!("{} · {}", tunnel.name, tunnel.bind),
                hint: format!("{} → {}", tunnel.kind.label(), tunnel.dest),
                icon: &icons::TUNNEL,
                action: PaletteAction::OpenTunnels,
            });
        }
        items.extend([
            PaletteItem {
                group: "Actions",
                label: "New session profile".into(),
                hint: "Saved host profile".into(),
                icon: &icons::PLUS,
                action: PaletteAction::NewProfile,
            },
            PaletteItem {
                group: "Actions",
                label: "Quick connect".into(),
                hint: "One-off SSH session".into(),
                icon: &icons::TERMINAL,
                action: PaletteAction::QuickConnect,
            },
            PaletteItem {
                group: "Actions",
                label: "Network scanner".into(),
                hint: "Scan subnet & detect devices via MAC OUI".into(),
                icon: &icons::RADAR,
                action: PaletteAction::OpenScanner,
            },
            PaletteItem {
                group: "Actions",
                label: "Default credentials".into(),
                hint: "Browse defaults by brand, model & type".into(),
                icon: &icons::KEY,
                action: PaletteAction::OpenCredentials,
            },
            PaletteItem {
                group: "Actions",
                label: "Open ahmedfayaz.com".into(),
                hint: "Visit author website".into(),
                icon: &icons::EXTERNAL_LINK,
                action: PaletteAction::OpenWebsite,
            },
            PaletteItem {
                group: "Actions",
                label: "Open SFTP files".into(),
                hint: "Local files".into(),
                icon: &icons::FOLDER,
                action: PaletteAction::OpenSftpTab,
            },
            PaletteItem {
                group: "Actions",
                label: "Open SFTP drawer".into(),
                hint: "File drawer".into(),
                icon: &icons::PANEL_RIGHT,
                action: PaletteAction::OpenSftp,
            },
            PaletteItem {
                group: "Actions",
                label: "Keys & agent".into(),
                hint: "Generate and load keys".into(),
                icon: &icons::KEY,
                action: PaletteAction::OpenKeys,
            },
            PaletteItem {
                group: "Actions",
                label: "Open settings".into(),
                hint: "Appearance and terminal".into(),
                icon: &icons::SLIDERS,
                action: PaletteAction::OpenSettings,
            },
            PaletteItem {
                group: "Actions",
                label: "Switch theme".into(),
                hint: "Obsidian, Midnight, Charcoal, Light".into(),
                icon: &icons::STAR,
                action: PaletteAction::ToggleTheme,
            },
            PaletteItem {
                group: "Actions",
                label: "Toggle sidebar".into(),
                hint: "Show or hide sidebar".into(),
                icon: &icons::PANEL_LEFT,
                action: PaletteAction::ToggleSidebar,
            },
            PaletteItem {
                group: "Actions",
                label: "Known hosts".into(),
                hint: "Trusted host keys".into(),
                icon: &icons::SHIELD,
                action: PaletteAction::OpenKnownHosts,
            },
            PaletteItem {
                group: "Actions",
                label: "Launch X11 session".into(),
                hint: "External ssh -X".into(),
                icon: &icons::GLOBE,
                action: PaletteAction::LaunchX11,
            },
            PaletteItem {
                group: "Actions",
                label: "Launch RDP".into(),
                hint: "External mstsc".into(),
                icon: &icons::PANEL_RIGHT,
                action: PaletteAction::LaunchRdp,
            },
            PaletteItem {
                group: "Actions",
                label: "Launch VNC".into(),
                hint: "External vncviewer".into(),
                icon: &icons::GLOBE,
                action: PaletteAction::LaunchVnc,
            },
            PaletteItem {
                group: "Actions",
                label: if self.xserver_stop.is_some() {
                    "Stop embedded X11 server".into()
                } else {
                    "Start embedded X11 server".into()
                },
                hint: self.xserver_status.clone(),
                icon: &icons::GLOBE,
                action: PaletteAction::ToggleXServer,
            },
        ]);
        items.push(PaletteItem {
            group: "Actions",
            label: if self.recording_macro {
                "Stop macro recording".into()
            } else {
                "Start macro recording".into()
            },
            hint: if self.recording_macro {
                format!("{} captured commands", self.recorded_commands.len())
            } else {
                "Record command-bar input as a snippet".into()
            },
            icon: &icons::PLAY,
            action: PaletteAction::ToggleMacroRecording,
        });
        if query.is_empty() {
            return items;
        }
        items
            .into_iter()
            .filter(|item| {
                fuzzy_match(
                    &query,
                    &format!("{} {} {}", item.group, item.label, item.hint),
                )
            })
            .collect()
    }

    pub fn run_palette(&mut self, action: PaletteAction) {
        self.palette_open = false;
        self.palette_query.replace_text("");
        match action {
            PaletteAction::OpenSession(name) => self.open_session(&name),
            PaletteAction::EditSession(name) => self.open_profile(&name),
            PaletteAction::SelectTab(index) => self.select_tab(index),
            PaletteAction::RunSnippet(index) => {
                let _ = self.run_snippet(index);
            }
            PaletteAction::NewProfile => self.open_new_profile(),
            PaletteAction::QuickConnect => {
                self.quick_connect = Some(QuickConnectForm::new());
            }
            PaletteAction::OpenSftp => {
                self.drawer_open = true;
                self.drawer_tab = DrawerTab::Sftp;
            }
            PaletteAction::OpenSftpTab => self.open_sftp_tab(),
            PaletteAction::OpenScanner => self.open_scanner_tab(),
            PaletteAction::OpenCredentials => self.open_credentials_tab(),
            PaletteAction::OpenWebsite => self.open_external_url("https://ahmedfayaz.com"),
            PaletteAction::OpenTunnels => self.open_tunnels_tab(),
            PaletteAction::OpenKeys => self.open_keys_tab(),
            PaletteAction::OpenSettings => {
                self.open_settings_tab();
            }
            PaletteAction::ToggleTheme => {
                self.theme = self.theme.next();
                self.persist();
            }
            PaletteAction::ToggleSidebar => self.sidebar_open = !self.sidebar_open,
            PaletteAction::OpenKnownHosts => {
                self.sidebar_open = true;
                self.sidebar_section = SidebarSection::KnownHosts;
                self.refresh_known_hosts();
            }
            PaletteAction::RunHistory(command) => {
                self.quick_cmd.replace_text(command);
                self.submit_command();
            }
            PaletteAction::ToggleMacroRecording => self.toggle_macro_recording(),
            PaletteAction::LaunchX11 => self.launch_external(ExternalKind::X11),
            PaletteAction::LaunchRdp => self.launch_external(ExternalKind::Rdp),
            PaletteAction::LaunchVnc => self.launch_external(ExternalKind::Vnc),
            PaletteAction::ToggleXServer => self.toggle_xserver(),
        }
    }

    pub fn open_palette(&mut self) {
        self.palette_open = true;
        self.palette_query.replace_text("");
        self.palette_selected = 0;
    }

    pub fn palette_move(&mut self, delta: i32) {
        // Only the drawn results can be selected, so Up from the top never lands on
        // an item the user can't see.
        let count = self
            .palette_items()
            .len()
            .min(crate::ui::components::command_palette::PALETTE_MAX_RESULTS);
        if count == 0 {
            self.palette_selected = 0;
            return;
        }
        let current = self.palette_selected.min(count - 1) as i32;
        let next = (current + delta).rem_euclid(count as i32);
        self.palette_selected = next as usize;
    }

    pub fn palette_run_selected(&mut self) -> bool {
        let items = self.palette_items();
        if items.is_empty() {
            return false;
        }
        let index = self.palette_selected.min(items.len() - 1);
        let action = items[index].action.clone();
        self.run_palette(action);
        true
    }

    pub fn close_overlays(&mut self) {
        self.palette_open = false;
        self.profile = None;
        self.quick_connect = None;
        self.tunnel_form = None;
        self.password_prompt = None;
        self.pending_close = None;
        self.cancel_keyboard_prompt();
    }

    pub fn submit_keyboard_prompt(&mut self) {
        let Some(mut prompt) = self.keyboard_prompt.take() else {
            return;
        };
        let answers: Vec<String> = prompt.fields.iter().map(|f| f.value.text.clone()).collect();
        if let Some(reply) = prompt.reply.take() {
            let _ = reply.send(Some(answers));
        }
    }

    pub fn cancel_keyboard_prompt(&mut self) {
        if let Some(mut prompt) = self.keyboard_prompt.take() {
            if let Some(reply) = prompt.reply.take() {
                let _ = reply.send(None);
            }
        }
    }

    pub fn filtered_sessions(&self, folder: &str) -> Vec<&Session> {
        let needle = self.search.text.trim().to_lowercase();
        self.sessions
            .iter()
            .filter(|s| s.folder == folder)
            .filter(|s| {
                needle.is_empty()
                    || fuzzy_match(
                        &needle,
                        &format!("{} {} {} {}", s.name, s.host, s.user, s.tags.join(" ")),
                    )
            })
            .collect()
    }

    pub fn folder_names(&self) -> Vec<String> {
        let mut folders: Vec<String> = Vec::new();
        for session in &self.sessions {
            if !folders.iter().any(|f| f == &session.folder) {
                folders.push(session.folder.clone());
            }
        }
        folders
    }

    pub fn update_toast(&mut self, now: f64) {
        let Some(toast) = self.toast.as_mut() else {
            return;
        };
        match toast.until {
            None => toast.until = Some(now + 3.2),
            Some(until) if now >= until => self.toast = None,
            Some(_) => {}
        }
    }

    fn drain_events(&mut self) -> bool {
        let mut changed = false;
        while let Ok(event) = self.event_rx.try_recv() {
            changed = true;
            match event {
                AppEvent::Session(live_id, event) => {
                    let target = self.tabs.iter().enumerate().find_map(|(index, tab)| {
                        tab.panes
                            .iter()
                            .find(|pane| pane.live_id == Some(live_id))
                            .map(|pane| (index, pane.pane_id))
                    });
                    let Some((index, pane_id)) = target else {
                        continue;
                    };
                    let is_active = self.tabs[index].active_pane == pane_id;
                    let mut status_update = None;
                    let mut title_update = None;
                    match event {
                        WorkerEvent::Data(data) => {
                            let mut replies = Vec::new();
                            if let Some(pane) = self.tabs[index].pane_mut(pane_id) {
                                pane.append_block_output(&data);
                                pane.vt.feed(&data);
                                replies = std::mem::take(&mut pane.vt.responses);
                                pane.connected = true;
                                pane.connecting = false;
                                pane.status = "Connected".into();
                            }
                            // Answer cursor-position and device-attribute queries.
                            if !replies.is_empty() {
                                if let Some(live) = self.live.get(&live_id) {
                                    let _ = live.cmd_tx.send(SessionCommand::Input(replies));
                                }
                            }
                            if is_active {
                                status_update = Some(Status::Connected);
                            }
                        }
                        WorkerEvent::Title(title) => {
                            if is_active && !title.is_empty() {
                                title_update = Some(title);
                            }
                        }
                        WorkerEvent::Status(message) => {
                            if let Some(pane) = self.tabs[index].pane_mut(pane_id) {
                                pane.status = message;
                            }
                        }
                        WorkerEvent::Error(message) => {
                            if let Some(pane) = self.tabs[index].pane_mut(pane_id) {
                                pane.error = Some(message.clone());
                                pane.status = message.clone();
                                pane.connected = false;
                                pane.connecting = false;
                                pane.finish_block();
                                pane.feed_text(&format!("\r\n[error] {message}\r\n"));
                            }
                            if is_active {
                                status_update = Some(Status::Error);
                            }
                        }
                        WorkerEvent::Closed(code) => {
                            if let Some(pane) = self.tabs[index].pane_mut(pane_id) {
                                pane.connected = false;
                                pane.connecting = false;
                                pane.finish_block();
                                if pane.error.is_none() {
                                    pane.status = match code {
                                        Some(code) => format!("Disconnected (exit {code})"),
                                        None => "Disconnected".into(),
                                    };
                                    pane.feed_text("\r\n[disconnected]\r\n");
                                }
                            }
                            self.live.retain(|id, _| *id != live_id);
                            if is_active {
                                status_update = Some(Status::Idle);
                            }
                        }
                    }
                    if let Some(status) = status_update {
                        self.tabs[index].status = status;
                    }
                    if let Some(title) = title_update {
                        self.tabs[index].title = title.clone();
                        self.tabs[index].subtitle = title;
                    }
                    if status_update == Some(Status::Error) {
                        if let Some(session) = self
                            .sessions
                            .iter_mut()
                            .find(|s| s.name == self.tabs[index].title)
                        {
                            session.status = Status::Error;
                        }
                    }
                }
                AppEvent::Diagnostics(rows) => {
                    self.diag_rows = rows;
                    self.diag_running = false;
                    self.diag_last = "Just now".into();
                }
                AppEvent::Sftp(tab_id, event) => {
                    let tab_index = self.tabs.iter().position(|tab| tab.id == tab_id);
                    match event {
                        SftpResult::Listed { path, entries } => {
                            self.sftp_remote_loading = false;
                            self.sftp_remote_error = None;
                            self.sftp_remote.path = path
                                .split('/')
                                .filter(|part| !part.is_empty())
                                .map(|part| part.to_string())
                                .collect();
                            self.sftp_remote.selected = None;
                            self.sftp_remote_entries = entries
                                .into_iter()
                                .map(|entry| FileEntry {
                                    name: entry.name,
                                    is_dir: entry.is_dir,
                                    is_link: false,
                                    size: entry.size,
                                    perms: String::new(),
                                    modified: "—".into(),
                                })
                                .collect();
                            if let Some(index) = tab_index {
                                self.tabs[index].status = Status::Connected;
                                self.tabs[index].subtitle = format!("SFTP · {}", path);
                            }
                        }
                        SftpResult::Done(label) => {
                            self.sftp_remote_loading = false;
                            self.toast(label, ToastTone::Success);
                            let target = self.remote_base();
                            self.sftp_list(tab_id, target);
                        }
                        SftpResult::Error(error) => {
                            self.sftp_remote_loading = false;
                            if self.sftp_remote_entries.is_empty() {
                                self.sftp_remote_error = Some(error.clone());
                            }
                            if let Some(index) = tab_index {
                                self.tabs[index].status = Status::Error;
                            }
                            self.toast(error, ToastTone::Error);
                        }
                    }
                }
                AppEvent::EditorOpened(result) => {
                    self.editor_loading = false;
                    match result {
                        Ok((doc, profile)) => {
                            let label = doc.label();
                            self.editor = Some(EditorState::new(doc, profile));
                            self.toast(format!("Editing {label}"), ToastTone::Info);
                        }
                        Err(error) => {
                            self.toast(format!("Editor: {error}"), ToastTone::Error);
                        }
                    }
                }
                AppEvent::EditorSaved { content, result } => match result {
                    Ok(doc) => {
                        if let Some(state) = self.editor.as_mut() {
                            state.doc = doc;
                            state.saving = false;
                            state.error = None;
                            state.status = if state.buffer.text == content {
                                "Saved".into()
                            } else {
                                "Saved (buffer changed during save)".into()
                            };
                        }
                        self.toast("Saved remote file", ToastTone::Success);
                    }
                    Err(error) => {
                        if let Some(state) = self.editor.as_mut() {
                            state.saving = false;
                            state.status = "Save failed".into();
                            state.error = Some(error.clone());
                        }
                        self.toast(format!("Save failed: {error}"), ToastTone::Error);
                    }
                },
                AppEvent::XServer(message) => {
                    let failed = message.starts_with("X11 server error");
                    if failed || message == "Stopped" {
                        self.xserver_stop = None;
                    }
                    self.xserver_status = message.clone();
                    self.toast(
                        message,
                        if failed {
                            ToastTone::Error
                        } else {
                            ToastTone::Info
                        },
                    );
                }
                AppEvent::Scan(rows) => {
                    self.scan_results = rows;
                    self.scan_running = false;
                }
                AppEvent::NetScan(result) => {
                    self.netscan_running = false;
                    self.netscan_last = "Just now".into();
                    match result {
                        Ok(hosts) => {
                            let count = hosts.len();
                            self.netscan_error = None;
                            self.netscan_hosts = hosts;
                            self.toast(
                                format!("Discovered {count} device(s)"),
                                ToastTone::Success,
                            );
                        }
                        Err(err) => {
                            self.netscan_error = Some(err.clone());
                            self.toast(format!("Scan failed: {err}"), ToastTone::Error);
                        }
                    }
                }
                AppEvent::External(result) => match result {
                    Ok(message) => self.toast(message, ToastTone::Success),
                    Err(error) => self.toast(error, ToastTone::Error),
                },
                AppEvent::KeyboardChallenge(challenge, reply) => {
                    let session = self
                        .active_tab()
                        .map(|tab| tab.title.clone())
                        .unwrap_or_else(|| "SSH session".into());
                    self.keyboard_prompt = Some(KeyboardPromptState {
                        session,
                        name: if challenge.name.is_empty() {
                            "Authentication challenge".into()
                        } else {
                            challenge.name
                        },
                        instructions: challenge.instructions,
                        fields: challenge
                            .prompts
                            .into_iter()
                            .map(|prompt| KeyboardAnswerField {
                                prompt: prompt.text,
                                echo: prompt.echo,
                                value: TextEdit::default(),
                            })
                            .collect(),
                        error: None,
                        reply: Some(reply),
                    });
                }
                AppEvent::Agent(result) => match result {
                    Ok(identities) => {
                        self.agent_blobs.clear();
                        self.agent_keys = identities
                            .into_iter()
                            .map(|identity| {
                                let fingerprint = identity.fingerprint();
                                self.agent_blobs.insert(fingerprint.clone(), identity.blob);
                                AgentKeyRecord {
                                    id: fingerprint.clone(),
                                    key_type: identity.key_type,
                                    comment: identity.comment,
                                    fingerprint,
                                    loaded: true,
                                    last_used: "—".into(),
                                }
                            })
                            .collect();
                        self.agent_status = if self.agent_keys.is_empty() {
                            "No keys loaded".into()
                        } else {
                            format!(
                                "{} of {} keys loaded",
                                self.agent_keys.len(),
                                self.agent_keys.len()
                            )
                        };
                    }
                    Err(_) => {
                        self.agent_keys.clear();
                        self.agent_blobs.clear();
                        self.agent_status = "Agent socket not reachable".into();
                        self.toast("No running SSH agent found", ToastTone::Info);
                    }
                },
                AppEvent::Tunnel(id, result) => match result {
                    Ok(message) => {
                        if message.contains("listening") || message.contains("requested") {
                            self.toast(format!("Forward ready: {message}"), ToastTone::Success);
                        }
                        if message.contains("stopped") {
                            self.tunnel_stops.remove(&id);
                            if let Some(tunnel) = self.tunnels.iter_mut().find(|t| t.id == id) {
                                tunnel.active = false;
                            }
                        }
                    }
                    Err(error) => {
                        if let Some(tunnel) = self.tunnels.iter_mut().find(|t| t.id == id) {
                            tunnel.active = false;
                        }
                        self.tunnel_stops.remove(&id);
                        self.toast(format!("Forward failed: {error}"), ToastTone::Error);
                    }
                },
            }
        }
        changed
    }
}

fn worker_connect_options() -> ConnectOptions {
    ConnectOptions {
        host_key_mode: HostKeyMode::TrustOnFirstUse,
        known_hosts: KnownHosts::default_path(),
        password: None,
        key_passphrase: None,
        agent_socket: Some(agent::default_socket_name()),
        share_name: None,
        keyboard: None,
    }
}

fn parse_host_port(value: &str) -> Option<(String, u16)> {
    let (host, port) = value.rsplit_once(':')?;
    let port = port.parse::<u16>().ok()?;
    Some((host.trim().to_string(), port))
}

pub fn setup(s: &mut App, waker: Waker) {
    s.waker = Some(waker);
    s.start_autostart_tunnels();
}

pub fn poll(s: &mut App, now: f64, _tx: &mut Tx) -> bool {
    let locked = s.vault_auto_lock_due(Instant::now());
    let had_events = s.drain_events() || locked;
    let had_toast = s.toast.is_some();
    s.update_toast(now);
    had_events || had_toast || s.toast.is_some()
}

pub fn on_key(s: &mut App, ev: &KeyEvent, tx: &mut Tx) -> bool {
    let now = Instant::now();
    s.vault_auto_lock_due(now);
    s.last_activity = now;
    // While a dialog is open (a password or 2FA prompt, an editor, a confirmation),
    // global shortcuts must not switch tabs or open other views behind it: a password
    // typed into the prompt would otherwise go to whatever tab became active.
    let dialog_open = s.profile.is_some()
        || s.quick_connect.is_some()
        || s.tunnel_form.is_some()
        || s.password_prompt.is_some()
        || s.keyboard_prompt.is_some()
        || s.pending_close.is_some();
    if dialog_open && (ev.mods.cmd || matches!(ev.key, Key::Command(_))) {
        return false;
    }
    // With nothing else focused, typing goes to the active terminal, the same as when
    // the terminal itself has focus (Ctrl+Shift chords stay app shortcuts).
    if !dialog_open && !s.palette_open && tx.focused().is_none() {
        let pane_id = s
            .active_tab()
            .and_then(|tab| tab.active_pane_ref())
            .map(|pane| pane.pane_id);
        if let Some(pane_id) = pane_id {
            if s.terminal_key(pane_id, ev, tx) {
                return true;
            }
        }
    }
    if ev.is_command('k') {
        if s.palette_open {
            s.palette_open = false;
        } else {
            s.open_palette();
            tx.focus("palette-input", true);
        }
        return true;
    }
    if ev.is_command('b') {
        s.sidebar_open = !s.sidebar_open;
        return true;
    }
    if ev.is_command('n') {
        if ev.mods.shift {
            s.quick_connect = Some(QuickConnectForm::new());
        } else {
            s.open_new_profile();
        }
        return true;
    }
    if ev.is_command(',') {
        s.open_settings_tab();
        return true;
    }
    if s.palette_open && !ev.mods.cmd {
        match ev.key {
            Key::Down => {
                s.palette_move(1);
                return true;
            }
            Key::Up => {
                s.palette_move(-1);
                return true;
            }
            Key::Enter => {
                if s.palette_run_selected() {
                    return true;
                }
            }
            Key::Escape => {
                s.palette_open = false;
                return true;
            }
            _ => {}
        }
    }
    if ev.key == Key::Escape {
        if s.palette_open
            || s.profile.is_some()
            || s.quick_connect.is_some()
            || s.tunnel_form.is_some()
            || s.password_prompt.is_some()
            || s.keyboard_prompt.is_some()
            || s.pending_close.is_some()
        {
            s.close_overlays();
            return true;
        }
    }
    false
}

pub fn fuzzy_match(query: &str, haystack: &str) -> bool {
    if query.is_empty() {
        return true;
    }
    let hay = haystack.to_lowercase();
    if hay.contains(query) {
        return true;
    }
    let mut chars = hay.chars();
    query.chars().all(|q| chars.any(|h| h == q))
}

pub fn scene_obsidian(app: &mut App) {
    app.apply_preview("obsidian");
}
pub fn scene_midnight(app: &mut App) {
    app.apply_preview("midnight");
}
pub fn scene_charcoal(app: &mut App) {
    app.apply_preview("charcoal");
}
pub fn scene_terminal(app: &mut App) {
    app.apply_preview("terminal");
}
pub fn scene_close_confirm(app: &mut App) {
    app.apply_preview("close-confirm");
}
pub fn scene_light(app: &mut App) {
    app.apply_preview("light");
}
pub fn scene_keys(app: &mut App) {
    app.apply_preview("keys");
}
pub fn scene_settings(app: &mut App) {
    app.apply_preview("settings");
}
pub fn scene_settings_terminal(app: &mut App) {
    app.apply_preview("settings-terminal");
}
pub fn scene_settings_security(app: &mut App) {
    app.apply_preview("settings-security");
}
pub fn scene_settings_keyboard(app: &mut App) {
    app.apply_preview("settings-keyboard");
}
pub fn scene_sftp_tab(app: &mut App) {
    app.apply_preview("sftp-tab");
}
pub fn scene_scanner(app: &mut App) {
    app.apply_preview("scanner");
}
pub fn scene_credentials(app: &mut App) {
    app.apply_preview("credentials");
}
pub fn scene_tunnels(app: &mut App) {
    app.apply_preview("tunnels");
}
pub fn scene_palette(app: &mut App) {
    app.apply_preview("palette");
}
pub fn scene_profile(app: &mut App) {
    app.apply_preview("profile");
}
pub fn scene_quick(app: &mut App) {
    app.apply_preview("quick");
}

pub const SCENES: &[(&str, fn(&mut App))] = &[
    ("settings", scene_settings),
    ("settings-terminal", scene_settings_terminal),
    ("settings-security", scene_settings_security),
    ("settings-keyboard", scene_settings_keyboard),
    ("keys", scene_keys),
    ("sftp-tab", scene_sftp_tab),
    ("scanner", scene_scanner),
    ("credentials", scene_credentials),
    ("tunnels", scene_tunnels),
    ("palette", scene_palette),
    ("profile", scene_profile),
    ("quick", scene_quick),
    ("obsidian", scene_obsidian),
    ("midnight", scene_midnight),
    ("charcoal", scene_charcoal),
    ("light", scene_light),
    ("terminal", scene_terminal),
    ("close-confirm", scene_close_confirm),
];

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_session() -> Session {
        Session {
            id: "edge-box".into(),
            name: "edge-box".into(),
            user: "ops".into(),
            host: "192.0.2.10".into(),
            port: 2222,
            folder: "User sessions".into(),
            protocol: Protocol::Ssh,
            auth: "Public key".into(),
            key_path: "~/.tether/keys/edge.ppk".into(),
            ..Default::default()
        }
    }

    /// A preview terminal wired to a fake live session; returns the pane id and
    /// the receiving end of what the app sends to it.
    fn live_terminal(
        app: &mut App,
        protocol: Protocol,
    ) -> (u64, tokio::sync::mpsc::UnboundedReceiver<SessionCommand>) {
        app.open_preview_terminal();
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let live_id = 9_000;
        app.live.insert(live_id, LiveSession { cmd_tx: tx });
        let tab = app.tabs.last_mut().unwrap();
        let pane = tab.panes.first_mut().unwrap();
        pane.live_id = Some(live_id);
        pane.protocol = protocol;
        (pane.pane_id, rx)
    }

    fn inputs(rx: &mut tokio::sync::mpsc::UnboundedReceiver<SessionCommand>) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        while let Ok(cmd) = rx.try_recv() {
            if let SessionCommand::Input(bytes) = cmd {
                out.push(bytes);
            }
        }
        out
    }

    #[test]
    fn keys_in_the_terminal_go_straight_to_the_session() {
        let mut app = App::default();
        let (pane_id, mut rx) = live_terminal(&mut app, Protocol::Ssh);
        let mut tx = Tx::default();
        let ctrl = rune::Mods { ctrl: true, cmd: true, ..rune::Mods::NONE };
        let press = |key| KeyEvent { key, mods: rune::Mods::NONE };
        assert!(app.terminal_key(pane_id, &press(Key::Text("q".into())), &mut tx));
        assert!(app.terminal_key(pane_id, &press(Key::Tab), &mut tx));
        assert!(app.terminal_key(pane_id, &KeyEvent { key: Key::Command('c'), mods: ctrl }, &mut tx));
        assert_eq!(inputs(&mut rx), vec![b"q".to_vec(), b"\t".to_vec(), vec![3]]);
        // vim switches the arrows to application mode.
        app.pane_by_id_mut(pane_id).unwrap().vt.feed(b"\x1b[?1h");
        assert!(app.terminal_key(pane_id, &press(Key::Up), &mut tx));
        assert_eq!(inputs(&mut rx), vec![b"\x1bOA".to_vec()]);
    }

    #[test]
    fn unfocused_typing_goes_to_the_active_terminal() {
        let mut app = App::default();
        let (_, mut rx) = live_terminal(&mut app, Protocol::Ssh);
        let mut tx = Tx::default();
        let ev = KeyEvent { key: Key::Text("x".into()), mods: rune::Mods::NONE };
        assert!(on_key(&mut app, &ev, &mut tx));
        assert_eq!(inputs(&mut rx), vec![b"x".to_vec()]);
    }

    #[test]
    fn local_shell_keys_are_edited_and_sent_as_a_line() {
        let mut app = App::default();
        let (pane_id, mut rx) = live_terminal(&mut app, Protocol::Local);
        let mut tx = Tx::default();
        for key in [
            Key::Text("l".into()),
            Key::Text("x".into()),
            Key::Backspace,
            Key::Text("s".into()),
        ] {
            app.terminal_key(pane_id, &KeyEvent { key, mods: rune::Mods::NONE }, &mut tx);
        }
        assert!(inputs(&mut rx).is_empty(), "nothing is sent before Enter");
        app.terminal_key(pane_id, &KeyEvent { key: Key::Enter, mods: rune::Mods::NONE }, &mut tx);
        let newline = if cfg!(windows) { "\r\n" } else { "\n" };
        assert_eq!(inputs(&mut rx), vec![format!("ls{newline}").into_bytes()]);
    }

    #[test]
    fn pane_resize_reaches_the_session() {
        let mut app = App::default();
        let (pane_id, mut rx) = live_terminal(&mut app, Protocol::Ssh);
        app.terminal_viewport_resized(pane_id, 43.0 + 8.4 * 120.0, 31.0 + 19.5 * 40.0);
        let pane = app.pane_by_id_mut(pane_id).unwrap();
        assert_eq!((pane.cols, pane.rows), (120, 40));
        assert_eq!((pane.vt.cols, pane.vt.rows), (120, 40));
        assert!(matches!(rx.try_recv(), Ok(SessionCommand::Resize(120, 40))));
        // The same size again sends nothing.
        app.terminal_viewport_resized(pane_id, 43.0 + 8.4 * 120.0, 31.0 + 19.5 * 40.0);
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn bracketed_paste_is_wrapped() {
        let mut app = App::default();
        let (pane_id, mut rx) = live_terminal(&mut app, Protocol::Ssh);
        app.pane_by_id_mut(pane_id).unwrap().vt.feed(b"\x1b[?2004h");
        app.paste_into_pane(pane_id, "echo a\necho b");
        assert_eq!(inputs(&mut rx), vec![b"\x1b[200~echo a\recho b\x1b[201~".to_vec()]);
    }

    #[test]
    fn terminal_queries_are_answered() {
        let mut app = App::default();
        let (_, mut rx) = live_terminal(&mut app, Protocol::Ssh);
        app.event_tx
            .send(AppEvent::Session(9_000, WorkerEvent::Data(b"\x1b[2J\x1b[3;7H\x1b[6n".to_vec())))
            .unwrap();
        app.drain_events();
        assert_eq!(inputs(&mut rx), vec![b"\x1b[3;7R".to_vec()]);
    }

    #[test]
    fn command_bar_echoes_only_for_local_shells() {
        assert!(needs_local_echo(Protocol::Local));
        for protocol in [Protocol::Ssh, Protocol::Telnet, Protocol::Serial] {
            assert!(!needs_local_echo(protocol), "{protocol:?} echoes remotely");
        }
    }

    #[test]
    fn only_ssh_password_sessions_prompt_before_connecting() {
        let mut p = SessionProfile {
            auth: ConfigAuth::Password,
            ..Default::default()
        };
        assert!(needs_password_prompt(&p));
        p.protocol = crate::config::Protocol::Telnet;
        assert!(!needs_password_prompt(&p));
        p.protocol = crate::config::Protocol::Ssh;
        p.auth = ConfigAuth::PublicKey;
        assert!(!needs_password_prompt(&p));
    }

    #[test]
    fn terminal_uses_the_saved_size() {
        let mut session = sample_session();
        let mut base = session.to_profile();
        base.cols = 132;
        base.rows = 43;
        session.base = Some(base);
        let pane = TerminalPane::new(&session);
        assert_eq!((pane.cols, pane.rows), (132, 43));
    }

    #[test]
    fn vault_locks_after_idle_time() {
        let mut app = App {
            vault: Some(Vault::new()),
            ..Default::default()
        };
        app.settings.auto_lock_minutes = 5;
        let start = app.last_activity;
        assert!(!app.vault_auto_lock_due(start + Duration::from_secs(4 * 60)));
        assert!(app.vault.is_some());
        assert!(app.vault_auto_lock_due(start + Duration::from_secs(5 * 60 + 1)));
        assert!(app.vault.is_none());
    }

    #[test]
    fn running_forwards_are_saved_to_start_next_time() {
        let mut cfg = AppConfig::default();
        cfg.tunnels.push(TunnelProfile {
            name: "db".into(),
            session: "nowhere".into(),
            kind: ConfigTunnelKind::Local,
            bind_host: "127.0.0.1".into(),
            bind_port: 15432,
            dest_host: "db".into(),
            dest_port: 5432,
            autostart: true,
        });
        let app = App::from_config(None, cfg);
        assert!(app.tunnels[0].autostart);
        assert!(!app.tunnels[0].active, "starts only once the UI is set up");
    }

    #[test]
    fn clean_app_starts_empty_with_obsidian_theme() {
        let app = App::default();
        assert!(app.sessions.is_empty());
        assert!(app.tabs.is_empty());
        assert!(app.tunnels.is_empty());
        assert!(app.macros.is_empty());
        assert_eq!(app.theme, ThemeKind::Obsidian);
        assert!(!app.drawer_open);
    }

    #[test]
    fn tool_navigation_replaces_tool_tabs_and_preserves_terminals() {
        let mut app = App::default();
        app.apply_preview("terminal");
        assert_eq!(app.tabs.len(), 1);
        assert_eq!(app.tabs[0].kind, TabKind::Terminal);

        for (section, expected_kind) in [
            (SidebarSection::Scanner, TabKind::Scanner),
            (SidebarSection::Sftp, TabKind::Sftp),
            (SidebarSection::Tunnels, TabKind::Tunnels),
            (SidebarSection::Keys, TabKind::Keys),
        ] {
            app.select_sidebar_section(section);
            assert_eq!(app.tabs.len(), 2, "expected 1 terminal + 1 tool tab for {section:?}");
            assert_eq!(app.tabs[0].kind, TabKind::Terminal);
            assert_eq!(app.active_tab().unwrap().kind, expected_kind);
            assert!(!app.drawer_open);
        }

        app.select_sidebar_section(SidebarSection::Hosts);
        assert_eq!(app.tabs.len(), 1);
        assert_eq!(app.tabs[0].kind, TabKind::Terminal);
        assert!(!app.drawer_open);
    }

    #[test]
    fn preview_scenes_open_clean_views_and_themes() {
        let mut app = App::default();
        app.apply_preview("settings-terminal");
        assert_eq!(app.settings.category, SettingsCategory::Terminal);
        assert_eq!(app.active_tab().unwrap().kind, TabKind::Settings);
        app.apply_preview("keys");
        assert_eq!(app.active_tab().unwrap().kind, TabKind::Keys);
        app.apply_preview("sftp-tab");
        assert_eq!(app.active_tab().unwrap().kind, TabKind::Sftp);
        app.apply_preview("tunnels");
        assert_eq!(app.active_tab().unwrap().kind, TabKind::Tunnels);
        assert!(!app.drawer_open);
        app.apply_preview("palette");
        assert!(app.palette_open);
        app.apply_preview("profile");
        assert!(app.profile.is_some());
        app.apply_preview("light");
        assert_eq!(app.theme, ThemeKind::Light);
        app.apply_preview("charcoal");
        assert_eq!(app.theme, ThemeKind::Charcoal);
    }

    #[test]
    fn persist_keeps_profile_settings_the_gui_does_not_edit() {
        let dir = tempfile::tempdir().unwrap();
        let store = ConfigStore {
            path: dir.path().join("sessions.toml"),
        };
        let mut cfg = AppConfig::default();
        cfg.sessions.push(SessionProfile {
            name: "raw-box".into(),
            protocol: crate::config::Protocol::Raw,
            host: "192.0.2.20".into(),
            port: 7000,
            keepalive_secs: 90,
            cols: 132,
            rows: 50,
            strict_host_key: true,
            sftp_follow: false,
            ..Default::default()
        });
        cfg.sessions.push(SessionProfile {
            name: "old-box".into(),
            protocol: crate::config::Protocol::Rlogin,
            host: "192.0.2.21".into(),
            port: 513,
            ..Default::default()
        });
        store.save(&cfg).unwrap();
        let mut app = App::from_config(Some(store.clone()), store.load().unwrap());
        // Any GUI change saves the whole file.
        app.set_theme(ThemeKind::Light);
        let reloaded = store.load().unwrap();
        let raw = reloaded.find_session("raw-box").unwrap();
        assert_eq!(raw.protocol, crate::config::Protocol::Raw);
        assert_eq!(raw.keepalive_secs, 90);
        assert_eq!((raw.cols, raw.rows), (132, 50));
        assert!(raw.strict_host_key);
        assert!(!raw.sftp_follow);
        let old = reloaded.find_session("old-box").unwrap();
        assert_eq!(old.protocol, crate::config::Protocol::Rlogin);
    }

    #[test]
    fn strict_profiles_connect_in_strict_host_key_mode() {
        let app = App::default();
        let mut profile = SessionProfile {
            name: "strict".into(),
            host: "192.0.2.30".into(),
            ..Default::default()
        };
        assert!(matches!(
            app.connect_options_for(&profile).host_key_mode,
            HostKeyMode::TrustOnFirstUse
        ));
        profile.strict_host_key = true;
        assert!(matches!(
            app.connect_options_for(&profile).host_key_mode,
            HostKeyMode::Strict
        ));
    }

    #[test]
    fn profile_save_persists_fields_and_reloads() {
        let mut app = App::default();
        app.open_new_profile();
        {
            let form = app.profile.as_mut().unwrap();
            form.name.replace_text("edge-box");
            form.host.replace_text("192.0.2.10");
            form.port.replace_text("2222");
            form.user.replace_text("ops");
            form.tags.replace_text("edge, prod");
            form.key_path.replace_text("~/.tether/keys/edge.ppk");
            form.proxy_jump.replace_text("bastion");
            form.startup_command.replace_text("tmux attach");
            form.auth = "SSH agent".into();
            form.agent_forward = true;
            form.compression = true;
            form.font_size.replace_text("16");
            form.inherit_theme = false;
        }
        app.save_profile();
        assert!(app.profile.is_none());
        let saved = app.sessions.iter().find(|s| s.name == "edge-box").unwrap();
        assert_eq!(saved.port, 2222);
        assert_eq!(saved.auth, "SSH agent");
        assert!(saved.agent_forward);
        assert!(saved.compression);
        assert_eq!(saved.font_size, 16);
        let reopened = App::from_config(None, {
            let mut cfg = AppConfig::default();
            cfg.sessions = app.sessions.iter().map(Session::to_profile).collect();
            cfg
        });
        let loaded = reopened
            .sessions
            .iter()
            .find(|s| s.name == "edge-box")
            .unwrap();
        assert_eq!(loaded.host, "192.0.2.10");
        assert_eq!(loaded.key_path, "~/.tether/keys/edge.ppk");
        assert_eq!(loaded.startup_command, "tmux attach");
        assert_eq!(loaded.tags, vec!["edge".to_string(), "prod".to_string()]);
    }

    #[test]
    fn palette_filters_saved_hosts_and_snippets() {
        let mut app = App::default();
        app.sessions.push(sample_session());
        app.macros.push(MacroItem {
            id: 1,
            name: "Check nginx".into(),
            command: "sudo nginx -t".into(),
        });
        app.palette_open = true;
        app.palette_query.replace_text("nginx");
        let items = app.palette_items();
        assert!(items.iter().any(|i| i.label.contains("Check nginx")));
        app.palette_query.replace_text("edge-box");
        let items = app.palette_items();
        assert!(items.iter().any(|i| i.label.contains("edge-box")));
    }

    #[test]
    fn snippets_persist_and_run_requires_live_terminal() {
        let mut app = App::default();
        app.snippet_name.replace_text("Disk usage");
        app.snippet_command.replace_text("df -h");
        app.add_snippet();
        assert_eq!(app.macros.len(), 1);
        assert_eq!(app.macros[0].command, "df -h");
        assert!(!app.run_snippet(0));
        app.delete_snippet(0);
        assert!(app.macros.is_empty());
    }

    #[test]
    fn sftp_browser_navigation_uses_relative_home_path() {
        let mut browser = SftpBrowser::new(&[]);
        browser.open("Documents");
        browser.open("nested");
        assert_eq!(browser.breadcrumb(), "/Documents/nested");
        browser.up();
        assert_eq!(browser.breadcrumb(), "/Documents");
        browser.go_crumb(1);
        assert_eq!(browser.breadcrumb(), "/Documents");
        browser.go_root();
        assert_eq!(browser.breadcrumb(), "/");
    }

    #[test]
    fn tunnel_and_agent_toggles_update_state() {
        let mut app = App::default();
        app.sessions.push(Session {
            name: "edge-box".into(),
            host: "127.0.0.1".into(),
            port: 1,
            auth: "Public key".into(),
            ..Default::default()
        });
        app.tunnels.push(TunnelRow {
            id: 1,
            name: "web".into(),
            kind: TunnelKind::Local,
            bind: "127.0.0.1:8080".into(),
            dest: "127.0.0.1:80".into(),
            session: "edge-box".into(),
            active: false,
            latency_ms: 0,
            autostart: false,
        });
        app.toggle_tunnel(1);
        assert!(app.tunnels[0].active);
        app.agent_keys.push(AgentKeyRecord {
            id: "k1".into(),
            key_type: "ssh-ed25519".into(),
            comment: "ops@edge".into(),
            fingerprint: "SHA256:test".into(),
            loaded: false,
            last_used: "—".into(),
        });
        app.toggle_agent_key("k1");
        assert!(!app.agent_keys[0].loaded);
        assert_eq!(app.agent_status, "No keys loaded");
    }

    #[test]
    fn keygen_generates_real_file_and_validates() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("id_test.ppk");
        let mut app = App::default();
        app.keygen.comment.replace_text("");
        app.generate_key();
        assert!(app.keygen.result.as_ref().unwrap().is_err());
        app.keygen.comment.replace_text("ops@edge");
        app.keygen
            .output
            .replace_text(path.to_string_lossy().to_string());
        app.generate_key();
        let preview = app.keygen.result.as_ref().unwrap().as_ref().unwrap();
        assert!(preview.fingerprint.starts_with("SHA256:"));
        assert!(preview.public_key.starts_with("ssh-ed25519"));
        let contents = std::fs::read_to_string(&path).unwrap();
        assert!(contents.contains("PuTTY-User-Key-File-3"));
        assert_eq!(app.keygen.passphrase.text, "");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "private key must be owner-only");
        }
    }

    #[test]
    fn keygen_refuses_to_overwrite_existing_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("id_existing.ppk");
        std::fs::write(&path, "existing key").unwrap();
        let mut app = App::default();
        app.keygen.comment.replace_text("ops@edge");
        app.keygen
            .output
            .replace_text(path.to_string_lossy().to_string());
        app.generate_key();
        let err = app.keygen.result.as_ref().unwrap().as_ref().unwrap_err();
        assert!(err.contains("already exists"), "unexpected error: {err}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "existing key");
    }

    #[test]
    fn quick_connect_validates_and_adds_session_tab() {
        let mut app = App::default();
        app.quick_connect = Some(QuickConnectForm::new());
        app.submit_quick_connect();
        assert!(app.quick_connect.as_ref().unwrap().error.is_some());
        let form = app.quick_connect.as_mut().unwrap();
        form.target.replace_text("root@127.0.0.1:1");
        form.user.replace_text("root");
        app.submit_quick_connect();
        assert!(app.quick_connect.is_none());
        assert_eq!(app.active_tab().unwrap().title, "root@127.0.0.1:1");
    }

    #[test]
    fn closing_a_live_tab_asks_first_when_confirm_close_is_on() {
        let mut app = App::default();
        app.open_preview_terminal();
        assert!(app.settings.confirm_close);
        app.request_close_tab(0);
        assert!(app.pending_close.is_some());
        assert_eq!(app.tabs.len(), 1);
        // Escape / "Keep open" leaves the tab.
        app.close_overlays();
        assert!(app.pending_close.is_none());
        assert_eq!(app.tabs.len(), 1);
        app.request_close_tab(0);
        app.confirm_close_tab();
        assert!(app.tabs.is_empty());
        // With the setting off, or once the session has ended, it closes at once.
        app.open_preview_terminal();
        app.settings.confirm_close = false;
        app.request_close_tab(0);
        assert!(app.tabs.is_empty());
        app.settings.confirm_close = true;
        app.open_preview_terminal();
        app.tabs[0].panes[0].connected = false;
        app.tabs[0].panes[0].connecting = false;
        app.request_close_tab(0);
        assert!(app.tabs.is_empty());
    }

    #[test]
    fn profile_names_must_be_unique_and_ports_valid() {
        let mut app = App::default();
        app.sessions.push(sample_session());
        app.open_new_profile();
        {
            let form = app.profile.as_mut().unwrap();
            form.name.replace_text("Edge-Box");
            form.host.replace_text("192.0.2.11");
        }
        app.save_profile();
        let error = app.profile.as_ref().unwrap().error.clone().unwrap();
        assert!(error.contains("already exists"), "{error}");
        {
            let form = app.profile.as_mut().unwrap();
            form.name.replace_text("edge-2");
            form.port.replace_text("70000");
        }
        app.save_profile();
        let error = app.profile.as_ref().unwrap().error.clone().unwrap();
        assert!(error.contains("Port"), "{error}");
        app.profile.as_mut().unwrap().port.replace_text("2200");
        app.save_profile();
        assert!(app.profile.is_none());
        assert_eq!(app.sessions.len(), 2);
    }

    #[test]
    fn renaming_a_host_keeps_its_forwards() {
        let mut app = App::default();
        app.sessions.push(sample_session());
        app.tunnels.push(TunnelRow {
            id: 1,
            name: "db".into(),
            kind: TunnelKind::Local,
            bind: "127.0.0.1:5432".into(),
            dest: "10.0.0.5:5432".into(),
            session: "edge-box".into(),
            active: false,
            latency_ms: 0,
            autostart: false,
        });
        app.open_profile("edge-box");
        app.profile.as_mut().unwrap().name.replace_text("edge-renamed");
        app.save_profile();
        assert!(app.profile.is_none());
        assert_eq!(app.tunnels[0].session, "edge-renamed");
    }

    #[test]
    fn palette_selection_stays_within_drawn_results() {
        let mut app = App::default();
        for i in 0..80 {
            app.sessions.push(Session {
                name: format!("host-{i:02}"),
                host: format!("192.0.2.{i}"),
                ..Default::default()
            });
        }
        app.open_palette();
        assert!(app.palette_items().len() > crate::ui::components::command_palette::PALETTE_MAX_RESULTS);
        app.palette_move(-1);
        assert_eq!(
            app.palette_selected,
            crate::ui::components::command_palette::PALETTE_MAX_RESULTS - 1
        );
    }

    #[test]
    fn palette_keyboard_selection_runs_action() {
        let mut app = App::default();
        app.open_palette();
        let count = app.palette_items().len();
        app.palette_move(1);
        assert_eq!(app.palette_selected, 1);
        app.palette_move(-1);
        assert_eq!(app.palette_selected, 0);
        app.palette_move(-1);
        assert_eq!(app.palette_selected, count - 1);
        app.palette_move(1);
        assert_eq!(app.palette_selected, 0);
        assert!(app.palette_run_selected());
        assert!(app.profile.is_some());
        assert!(!app.palette_open);
    }

    #[test]
    fn opening_a_host_spawns_terminal_and_reports_failure() {
        let mut app = App::default();
        app.sessions.push(Session {
            id: "local-refused".into(),
            name: "local-refused".into(),
            user: "root".into(),
            host: "127.0.0.1".into(),
            port: 1,
            auth: "Public key".into(),
            folder: "User sessions".into(),
            ..Default::default()
        });
        app.open_session("local-refused");
        let tab = app.active_tab().unwrap();
        assert_eq!(tab.kind, TabKind::Terminal);
        assert!(tab.active_pane_ref().unwrap().connecting);
        let deadline = Instant::now() + Duration::from_secs(4);
        while Instant::now() < deadline {
            app.drain_events();
            let terminal = app.active_terminal().unwrap();
            if terminal.error.is_some() || !terminal.connecting {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        app.drain_events();
        let terminal = app.active_terminal().unwrap();
        assert!(terminal.error.is_some() || !terminal.connecting);
    }

    #[test]
    fn theme_palettes_are_distinct_and_dark() {
        for kind in [
            ThemeKind::Obsidian,
            ThemeKind::Midnight,
            ThemeKind::Charcoal,
        ] {
            let p = theme::palette(kind);
            assert!(p.dark);
            assert!(p.bg.r < 0.05 && p.bg.g < 0.05 && p.bg.b < 0.05);
        }
        let light = theme::palette(ThemeKind::Light);
        assert!(!light.dark);
        assert!(light.bg.r > 0.8);
    }
    #[test]
    fn closing_split_tab_closes_both_live_workers() {
        let mut app = App::default();
        let session = sample_session();
        let mut primary = TerminalPane::new(&session);
        primary.pane_id = 1;
        primary.live_id = Some(1);
        let mut secondary = TerminalPane::new(&session);
        secondary.pane_id = 2;
        secondary.live_id = Some(2);
        let (tx1, mut rx1) = tokio::sync::mpsc::unbounded_channel();
        let (tx2, mut rx2) = tokio::sync::mpsc::unbounded_channel();
        app.live.insert(1, LiveSession { cmd_tx: tx1 });
        app.live.insert(2, LiveSession { cmd_tx: tx2 });
        app.tabs.push(UiTab {
            id: 10,
            title: session.name.clone(),
            subtitle: session.endpoint(),
            protocol: session.protocol,
            status: Status::Connecting,
            kind: TabKind::Terminal,
            panes: vec![primary, secondary],
            layout: Some(PaneNode::Split {
                dir: SplitDir::Vertical,
                first: Box::new(PaneNode::Leaf(1)),
                second: Box::new(PaneNode::Leaf(2)),
            }),
            active_pane: 1,
            profile: Some(session.to_profile()),
        });
        app.close_tab(0);
        assert!(app.live.is_empty());
        assert!(matches!(rx1.try_recv(), Ok(SessionCommand::Close)));
        assert!(matches!(rx2.try_recv(), Ok(SessionCommand::Close)));
    }

    #[test]
    fn quick_connect_tab_reconnects_without_saved_session() {
        let mut app = App::default();
        let session = Session {
            name: "u@127.0.0.1:1".into(),
            user: "u".into(),
            host: "127.0.0.1".into(),
            port: 1,
            auth: "Public key".into(),
            ..Default::default()
        };
        let mut pane = TerminalPane::new(&session);
        pane.pane_id = 1;
        pane.live_id = Some(99);
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        app.live.insert(99, LiveSession { cmd_tx: tx });
        app.tabs.push(UiTab {
            id: 11,
            title: session.name.clone(),
            subtitle: session.endpoint(),
            protocol: Protocol::Ssh,
            status: Status::Idle,
            kind: TabKind::Terminal,
            panes: vec![pane],
            layout: Some(PaneNode::Leaf(1)),
            active_pane: 1,
            profile: Some(session.to_profile()),
        });
        app.reconnect_pane(0, 1);
        assert!(matches!(rx.try_recv(), Ok(SessionCommand::Close)));
        assert_eq!(app.live.len(), 1);
        assert!(!app.live.contains_key(&99));
        app.close_tab(0);
        assert!(app.live.is_empty());
    }

    #[test]
    fn history_commands_appear_in_palette_and_dedupe() {
        let mut app = App::default();
        app.history.push("uptime".into());
        app.quick_cmd.replace_text("uptime");
        app.submit_command();
        assert_eq!(app.history.len(), 1);
        let items = app.palette_items();
        assert!(items
            .iter()
            .any(|item| matches!(&item.action, PaletteAction::RunHistory(cmd) if cmd == "uptime")));
    }

    #[test]
    fn terminal_pane_applies_font_and_scrollback_settings() {
        let session = Session {
            font_size: 18,
            ..Default::default()
        };
        let pane = TerminalPane::new_with_settings(&session, 16, 12_000);
        assert_eq!(pane.font_size, 16);
        assert_eq!(pane.vt.max_scrollback, 12_000);
    }
    #[test]
    fn keyboard_prompt_event_roundtrip_and_cancel() {
        let mut app = App::default();
        let challenge = ssh::KeyboardChallenge {
            name: "MFA".into(),
            instructions: "Enter code".into(),
            prompts: vec![ssh::KeyboardPrompt {
                text: "Verification code: ".into(),
                echo: true,
            }],
        };
        let (tx, mut rx) = tokio::sync::oneshot::channel();
        app.event_tx
            .send(AppEvent::KeyboardChallenge(challenge.clone(), tx))
            .unwrap();
        app.drain_events();
        let prompt = app.keyboard_prompt.as_ref().unwrap();
        assert_eq!(prompt.name, "MFA");
        assert_eq!(prompt.fields.len(), 1);
        assert!(prompt.fields[0].echo);
        app.keyboard_prompt.as_mut().unwrap().fields[0]
            .value
            .replace_text("654321");
        app.submit_keyboard_prompt();
        assert!(app.keyboard_prompt.is_none());
        assert_eq!(rx.try_recv().unwrap(), Some(vec!["654321".to_string()]));
        let (tx, mut rx) = tokio::sync::oneshot::channel();
        app.event_tx
            .send(AppEvent::KeyboardChallenge(challenge, tx))
            .unwrap();
        app.drain_events();
        assert!(app.keyboard_prompt.is_some());
        app.cancel_keyboard_prompt();
        assert!(app.keyboard_prompt.is_none());
        assert_eq!(rx.try_recv().unwrap(), None);
    }
    #[test]
    fn nested_split_tree_inserts_and_collapses() {
        let mut root = Some(PaneNode::Leaf(1));
        assert!(PaneNode::insert_split(&mut root, 1, SplitDir::Vertical, 2));
        assert!(PaneNode::insert_split(
            &mut root,
            1,
            SplitDir::Horizontal,
            3
        ));
        let node = root.clone().unwrap();
        assert_eq!(node.leaf_ids(), vec![1, 3, 2]);
        assert!(node.contains(3));
        assert!(PaneNode::remove_leaf(&mut root, 3));
        assert_eq!(root.as_ref().unwrap().leaf_ids(), vec![1, 2]);
        assert!(PaneNode::remove_leaf(&mut root, 1));
        assert_eq!(root, Some(PaneNode::Leaf(2)));
        assert!(PaneNode::remove_leaf(&mut root, 2));
        assert!(root.is_none());
    }
    #[test]
    fn split_pane_builds_nested_layout_and_close_collapses() {
        let mut app = App::default();
        let session = sample_session();
        let tab_id = app.alloc_id();
        let pane_id = app.alloc_id();
        let mut pane = TerminalPane::new(&session);
        pane.pane_id = pane_id;
        app.tabs.push(UiTab {
            id: tab_id,
            title: session.name.clone(),
            subtitle: session.endpoint(),
            protocol: Protocol::Ssh,
            status: Status::Idle,
            kind: TabKind::Terminal,
            panes: vec![pane],
            layout: Some(PaneNode::Leaf(pane_id)),
            active_pane: pane_id,
            profile: Some(session.to_profile()),
        });
        app.split_active(SplitDir::Vertical);
        assert_eq!(app.tabs[0].panes.len(), 2);
        let first_split_pane = app.tabs[0].active_pane;
        app.split_pane(0, pane_id, SplitDir::Horizontal);
        assert_eq!(app.tabs[0].panes.len(), 3);
        let nested_pane = app.tabs[0].active_pane;
        assert_eq!(
            app.tabs[0].layout.as_ref().unwrap().leaf_ids(),
            vec![pane_id, nested_pane, first_split_pane]
        );
        app.close_pane(0, nested_pane);
        assert_eq!(app.tabs[0].panes.len(), 2);
        assert!(app.tabs[0].active_pane_ref().is_some());
        app.close_pane(0, pane_id);
        assert_eq!(app.tabs[0].panes.len(), 1);
        let remaining = app.tabs[0].active_pane;
        app.close_pane(0, remaining);
        assert!(app.tabs.is_empty());
    }
    #[test]
    fn macro_recorder_captures_commands() {
        let mut app = App::default();
        app.toggle_macro_recording();
        assert!(app.recording_macro);
        app.quick_cmd.replace_text("uptime");
        app.submit_command();
        app.quick_cmd.replace_text("df -h");
        app.submit_command();
        assert_eq!(app.recorded_commands.len(), 2);
        app.toggle_macro_recording();
        assert!(!app.recording_macro);
        assert_eq!(app.macros.len(), 1);
        assert_eq!(app.macros[0].name, "Macro 1");
        assert!(app.macros[0].command.contains("uptime"));
        assert!(app.macros[0].command.contains("df -h"));
    }
    #[test]
    fn follow_cd_updates_remote_path() {
        let mut app = App::default();
        app.follow_cd = true;
        app.sftp_remote.path = vec!["home".into(), "user".into()];
        app.follow_command_cd("cd /etc/nginx");
        assert_eq!(app.sftp_remote.path, vec!["etc", "nginx"]);
        app.follow_command_cd("cd ../conf.d");
        assert_eq!(app.sftp_remote.path, vec!["etc", "conf.d"]);
        app.follow_command_cd("cd");
        assert!(app.sftp_remote.path.is_empty());
    }

    #[test]
    fn command_blocks_capture_output_and_navigate() {
        let session = sample_session();
        let mut pane = TerminalPane::new(&session);
        pane.begin_block("echo one");
        pane.append_block_output(b"\x1b[32mone\x1b[0m\r\nsecond\r\n");
        pane.begin_block("false");
        pane.append_block_output(b"error text\r\n");
        pane.finish_block();
        assert_eq!(pane.command_blocks.len(), 2);
        assert!(pane.command_blocks[0].finished);
        assert_eq!(
            pane.command_blocks[0].output_lines(),
            vec!["one".to_string(), "second".to_string()]
        );
        assert_eq!(pane.command_blocks[1].command, "false");
        assert!(pane.command_blocks[1].finished);
        assert!(pane.command_blocks[1].output.contains("error text"));
        pane.selected_block = Some(0);
        pane.select_next_block();
        assert_eq!(pane.selected_block, Some(1));
        pane.select_next_block();
        assert_eq!(pane.selected_block, Some(1));
        pane.select_prev_block();
        assert_eq!(pane.selected_block, Some(0));
    }

    #[test]
    fn osc133_markers_capture_exit_code_and_strip_from_output() {
        let session = sample_session();
        let mut pane = TerminalPane::new(&session);
        pane.begin_block("false");
        pane.append_block_output(b"line one\r\n\x1b]133;D;1\x07");
        assert!(pane.command_blocks[0].finished);
        assert_eq!(pane.command_blocks[0].exit_code, Some(1));
        assert!(!pane.command_blocks[0].output.contains("133"));
        assert_eq!(
            pane.command_blocks[0].output_lines(),
            vec!["line one".to_string()]
        );

        pane.begin_block("echo split");
        pane.append_block_output(b"part ");
        pane.append_block_output(b"\x1b]133;");
        pane.append_block_output(b"D;0\x1b\\");
        assert_eq!(pane.command_blocks[1].exit_code, Some(0));
        assert!(pane.command_blocks[1].finished);
        assert_eq!(pane.command_blocks[1].output, "part ");

        pane.begin_block("osc633");
        pane.append_block_output(b"\x1b]633;D;127;other\x07");
        assert_eq!(pane.command_blocks[2].exit_code, Some(127));
        assert!(pane.command_blocks[2].output.is_empty());
    }

    #[test]
    fn osc133_a_b_c_markers_do_not_leak_into_output() {
        let session = sample_session();
        let mut pane = TerminalPane::new(&session);
        pane.begin_block("ls");
        pane.append_block_output(b"\x1b]133;A\x07$ \x1b]133;B\x07ls\n\x1b]133;C\x07file.txt\n");
        assert!(!pane.command_blocks[0].finished);
        assert_eq!(pane.command_blocks[0].exit_code, None);
        assert_eq!(
            pane.command_blocks[0].output_lines(),
            vec!["$ ls".to_string(), "file.txt".to_string()]
        );
    }

    #[test]
    fn submitted_commands_create_blocks_and_toggle_view() {
        let mut app = App::default();
        let session = sample_session();
        let mut pane = TerminalPane::new(&session);
        pane.pane_id = 7;
        pane.live_id = Some(7);
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        app.live.insert(7, LiveSession { cmd_tx: tx });
        app.tabs.push(UiTab {
            id: 70,
            title: session.name.clone(),
            subtitle: session.endpoint(),
            protocol: Protocol::Ssh,
            status: Status::Connected,
            kind: TabKind::Terminal,
            panes: vec![pane],
            layout: Some(PaneNode::Leaf(7)),
            active_pane: 7,
            profile: Some(session.to_profile()),
        });
        app.quick_cmd.replace_text("uptime");
        app.submit_command();
        let pane = app.tabs[0].pane(7).unwrap();
        assert_eq!(pane.command_blocks.len(), 1);
        assert_eq!(pane.command_blocks[0].command, "uptime");
        assert_eq!(pane.selected_block, Some(0));
        assert!(!pane.show_blocks);
        app.toggle_blocks();
        assert!(app.tabs[0].pane(7).unwrap().show_blocks);
        match rx.try_recv().unwrap() {
            SessionCommand::Input(bytes) => assert_eq!(bytes, b"uptime\r"),
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn editor_close_guards_unsaved_changes_and_saves_locally() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("note.txt");
        std::fs::write(&path, "start").unwrap();
        let mut app = App::default();
        app.open_local_editor(path.clone());
        assert!(app.editor.is_some());
        assert!(!app.editor.as_ref().unwrap().dirty());
        app.editor
            .as_mut()
            .unwrap()
            .buffer
            .replace_text("edited content");
        assert!(app.editor.as_ref().unwrap().dirty());
        app.close_editor();
        assert!(app.editor.is_some());
        assert!(app
            .editor
            .as_ref()
            .unwrap()
            .error
            .as_deref()
            .unwrap()
            .contains("Unsaved changes"));
        app.save_editor();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "edited content");
        assert!(!app.editor.as_ref().unwrap().dirty());
        app.close_editor();
        assert!(app.editor.is_none());

        let binary = dir.path().join("blob.bin");
        std::fs::write(&binary, [0x00, 0xFF]).unwrap();
        app.open_local_editor(binary);
        assert!(app.editor.is_none());
    }

    #[test]
    fn workflow_template_placeholders_and_substitution() {
        let placeholders =
            extract_placeholders("ssh {{user}}@{{host=10.0.0.1}} && echo {{user}} {{missing}}");
        assert_eq!(
            placeholders,
            vec![
                WorkflowPlaceholder {
                    name: "user".into(),
                    default: String::new()
                },
                WorkflowPlaceholder {
                    name: "host".into(),
                    default: "10.0.0.1".into()
                },
                WorkflowPlaceholder {
                    name: "missing".into(),
                    default: String::new()
                }
            ]
        );
        let mut values = HashMap::new();
        values.insert("user".into(), "root".into());
        values.insert("host".into(), "example.com".into());
        assert_eq!(
            render_workflow_template(
                "ssh {{user}}@{{host=10.0.0.1}} && echo {{user}} {{missing}}",
                &values
            ),
            "ssh root@example.com && echo root {{missing}}"
        );
        values.remove("host");
        assert_eq!(
            render_workflow_template("ssh {{host=10.0.0.1}}", &values),
            "ssh 10.0.0.1"
        );
        assert!(extract_placeholders("echo plain").is_empty());
    }

    #[test]
    fn parameterized_snippet_prompts_and_runs_substituted_command() {
        let mut app = App::default();
        app.macros.push(MacroItem {
            id: 1,
            name: "Ping host".into(),
            command: "ping -c 1 {{host}}".into(),
        });
        assert!(app.run_snippet(0));
        let prompt = app.workflow_prompt.as_ref().unwrap();
        assert_eq!(prompt.params.len(), 1);
        assert_eq!(prompt.params[0].name, "host");
        assert!(prompt.params[0].value.text.is_empty());

        let session = sample_session();
        let mut pane = TerminalPane::new(&session);
        pane.pane_id = 9;
        pane.live_id = Some(9);
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        app.live.insert(9, LiveSession { cmd_tx: tx });
        app.tabs.push(UiTab {
            id: 90,
            title: session.name.clone(),
            subtitle: session.endpoint(),
            protocol: Protocol::Ssh,
            status: Status::Connected,
            kind: TabKind::Terminal,
            panes: vec![pane],
            layout: Some(PaneNode::Leaf(9)),
            active_pane: 9,
            profile: Some(session.to_profile()),
        });
        app.workflow_prompt.as_mut().unwrap().params[0]
            .value
            .replace_text("10.0.0.5");
        app.submit_workflow_prompt();
        assert!(app.workflow_prompt.is_none());
        match rx.try_recv().unwrap() {
            SessionCommand::Input(bytes) => assert_eq!(bytes, b"ping -c 1 10.0.0.5\r"),
            other => panic!("unexpected command: {other:?}"),
        }
        assert_eq!(
            app.tabs[0].pane(9).unwrap().command_blocks[0].command,
            "ping -c 1 10.0.0.5"
        );
    }

    #[test]
    fn scanner_and_credentials_tabs_and_preset_keep_secrets_out_of_config() {
        let dir = tempfile::tempdir().unwrap();
        let store = ConfigStore::new(dir.path().join("sessions.toml"));
        let mut app = App::from_config(Some(store.clone()), AppConfig::default());

        app.open_scanner_tab();
        assert_eq!(app.active_tab().unwrap().kind, TabKind::Scanner);
        assert_eq!(app.scanner_tab, ScannerViewTab::Scan);

        app.open_credentials_tab();
        assert_eq!(app.active_tab().unwrap().kind, TabKind::Scanner);
        assert_eq!(app.scanner_tab, ScannerViewTab::Credentials);

        app.open_profile_with_credential("raspberry-pi", Some("192.168.1.50"));
        assert!(app.profile.is_some());
        {
            let form = app.profile.as_ref().unwrap();
            assert_eq!(form.user.text, "pi");
            assert_eq!(form.host.text, "192.168.1.50");
            assert_eq!(form.preset_password.as_deref(), Some("raspberry"));
        }
        app.save_profile();
        let saved_text = std::fs::read_to_string(&store.path).unwrap();
        assert!(
            !saved_text.contains("raspberry"),
            "preset password must never be written to sessions.toml"
        );
        let profile = app.sessions[0].to_profile();
        assert_eq!(app.resolve_password(&profile).as_deref(), Some("raspberry"));
    }

    #[test]
    fn quick_connect_with_credential_populates_fields() {
        let mut app = App::default();
        app.open_quick_connect_with_credential("dell-idrac", Some("10.0.0.9"));
        let form = app.quick_connect.as_ref().unwrap();
        assert_eq!(form.target.text, "10.0.0.9");
        assert_eq!(form.user.text, "root");
        assert_eq!(form.port.text, "22");
        assert_eq!(form.password.text, "calvin");
    }

    #[test]
    fn delete_session_removes_host_and_persists() {
        let dir = tempfile::tempdir().unwrap();
        let store = ConfigStore::new(dir.path().join("sessions.toml"));
        let mut app = App::from_config(Some(store.clone()), AppConfig::default());
        app.open_profile_with_credential("raspberry-pi", Some("192.168.1.50"));
        app.save_profile();
        let name = app.sessions[0].name.clone();
        assert_eq!(app.sessions.len(), 1);
        app.open_profile(&name);
        assert_eq!(
            app.profile.as_ref().and_then(|f| f.editing.as_deref()),
            Some(name.as_str())
        );
        app.delete_session(&name);
        assert!(app.sessions.is_empty());
        assert!(app.profile.is_none());
        let reloaded = store.load().unwrap();
        assert!(reloaded.sessions.is_empty());
    }
}
