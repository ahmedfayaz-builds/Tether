use anyhow::{anyhow, Result};
use std::process::Stdio;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExternalKind {
    Rdp,
    Vnc,
    X11,
}

impl ExternalKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Rdp => "RDP (mstsc)",
            Self::Vnc => "VNC viewer",
            Self::X11 => "X11 (xauth/ssh -X)",
        }
    }
}

pub fn command_for(kind: ExternalKind, host: &str) -> Option<(String, Vec<String>)> {
    let host = host.trim();
    if host.is_empty()
        || host.starts_with('-')
        || host.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return None;
    }
    match kind {
        ExternalKind::Rdp => Some(("mstsc".into(), vec![format!("/v:{host}")])),
        ExternalKind::Vnc => Some(("vncviewer".into(), vec![host.to_string()])),
        ExternalKind::X11 => Some((
            "ssh".into(),
            vec!["-X".into(), "-Y".into(), host.to_string()],
        )),
    }
}

pub async fn launch(kind: ExternalKind, host: &str) -> Result<String> {
    let (program, args) = command_for(kind, host).ok_or_else(|| anyhow!("host is empty"))?;
    let mut cmd = tokio::process::Command::new(&program);
    cmd.args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    match cmd.spawn() {
        Ok(child) => Ok(format!(
            "{program} launched externally (pid {})",
            child.id().unwrap_or(0)
        )),
        Err(e) => Err(anyhow!(
            "external backend {program} is not bundled with Tether and could not be launched: {e}"
        )),
    }
}

pub fn open_url_command(url: &str) -> Option<(String, Vec<String>)> {
    let url = url.trim();
    if url.is_empty()
        || url.chars().any(|c| c.is_control() || c.is_whitespace())
        || !(url.starts_with("https://") || url.starts_with("http://"))
    {
        return None;
    }
    #[cfg(windows)]
    {
        Some((
            "rundll32.exe".into(),
            vec!["url.dll,FileProtocolHandler".into(), url.to_string()],
        ))
    }
    #[cfg(target_os = "macos")]
    {
        Some(("open".into(), vec![url.to_string()]))
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        Some(("xdg-open".into(), vec![url.to_string()]))
    }
}

pub async fn open_url(url: &str) -> Result<String> {
    let url = url.trim();
    let (program, args) =
        open_url_command(url).ok_or_else(|| anyhow!("invalid or unsupported URL: {url}"))?;
    let mut cmd = tokio::process::Command::new(&program);
    cmd.args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        cmd.creation_flags(0x0800_0000);
    }
    cmd.spawn()
        .map(|_| format!("Opened {url}"))
        .map_err(|e| anyhow!("failed to open {url} via {program}: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_external_commands_without_shell_interpolation() {
        let (p, a) = command_for(ExternalKind::Rdp, "host.example").unwrap();
        assert_eq!(p, "mstsc");
        assert_eq!(a, vec!["/v:host.example"]);
        let (p, a) = command_for(ExternalKind::X11, "box").unwrap();
        assert_eq!(p, "ssh");
        assert_eq!(a, vec!["-X", "-Y", "box"]);
        assert!(command_for(ExternalKind::Vnc, "  ").is_none());
    }

    #[test]
    fn builds_url_open_commands_and_rejects_unsafe_urls() {
        let (prog, args) = open_url_command("https://ahmedfayaz.com").unwrap();
        assert!(!prog.is_empty());
        assert_eq!(args.last().map(String::as_str), Some("https://ahmedfayaz.com"));
        assert!(open_url_command("http://example.com").is_some());
        assert!(open_url_command("javascript:alert(1)").is_none());
        assert!(open_url_command("https://example.com foo").is_none());
        assert!(open_url_command("https://example.com\nbar").is_none());
        assert!(open_url_command("   ").is_none());
    }
}
