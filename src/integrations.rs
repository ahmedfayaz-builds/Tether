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
}
