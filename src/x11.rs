use anyhow::{anyhow, bail, Result};
use rand::RngCore;
use std::path::PathBuf;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisplayTarget {
    pub host: String,
    pub display: u32,
    pub screen: u32,
    pub port: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct X11Request {
    pub protocol: String,
    pub cookie: String,
    pub screen: u32,
    pub target: DisplayTarget,
}

pub fn parse_display(value: &str) -> Option<DisplayTarget> {
    let value = value.trim();
    let (host, rest) = match value.rsplit_once(':') {
        Some((host, rest)) => (host, rest),
        None => return None,
    };
    let (display_part, screen_part) = match rest.split_once('.') {
        Some((display, screen)) => (display, Some(screen)),
        None => (rest, None),
    };
    let display: u32 = display_part.parse().ok()?;
    let screen: u32 = match screen_part {
        Some(screen) => screen.parse().ok()?,
        None => 0,
    };
    let port = 6000u16.checked_add(u16::try_from(display).ok()?)?;
    let host = match host {
        "" | "unix" => "127.0.0.1".to_string(),
        other => other.trim_matches(['[', ']']).to_string(),
    };
    Some(DisplayTarget {
        host,
        display,
        screen,
        port,
    })
}

pub fn local_display() -> Option<DisplayTarget> {
    std::env::var("DISPLAY")
        .ok()
        .and_then(|value| parse_display(&value))
}

fn xauthority_path() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("XAUTHORITY") {
        if !path.trim().is_empty() {
            return Some(PathBuf::from(path));
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            return Some(PathBuf::from(home).join(".Xauthority"));
        }
    }
    std::env::var("USERPROFILE")
        .ok()
        .filter(|home| !home.trim().is_empty())
        .map(|home| PathBuf::from(home).join(".Xauthority"))
}

fn read_xauthority_string(data: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
    let len = u16::from_be_bytes(data.get(*pos..*pos + 2)?.try_into().ok()?) as usize;
    *pos += 2;
    let out = data.get(*pos..*pos + len)?.to_vec();
    *pos += len;
    Some(out)
}

pub fn parse_xauthority_cookie(data: &[u8], display: u32) -> Option<Vec<u8>> {
    let mut pos = 0usize;
    let display_text = display.to_string();
    while pos < data.len() {
        let entry_start = pos;
        let _family = data.get(pos..pos + 2)?;
        pos += 2;
        let _address = read_xauthority_string(data, &mut pos)?;
        let entry_display = read_xauthority_string(data, &mut pos)?;
        let name = read_xauthority_string(data, &mut pos)?;
        let cookie = read_xauthority_string(data, &mut pos)?;
        if String::from_utf8_lossy(&entry_display) == display_text
            && String::from_utf8_lossy(&name) == "MIT-MAGIC-COOKIE-1"
            && !cookie.is_empty()
        {
            return Some(cookie);
        }
        if pos <= entry_start {
            break;
        }
    }
    None
}

fn hex_upper(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn cookie_for_display(display: u32) -> Option<String> {
    let path = xauthority_path()?;
    let data = std::fs::read(path).ok()?;
    parse_xauthority_cookie(&data, display).map(|cookie| hex_upper(&cookie))
}

pub fn request_for(display: DisplayTarget) -> X11Request {
    let cookie = cookie_for_display(display.display).unwrap_or_else(|| {
        let mut bytes = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        hex_upper(&bytes)
    });
    X11Request {
        protocol: "MIT-MAGIC-COOKIE-1".to_string(),
        cookie,
        screen: display.screen,
        target: display,
    }
}

pub fn local_request() -> Result<X11Request> {
    let display = local_display()
        .ok_or_else(|| anyhow!("X11 forwarding requested but DISPLAY is not set"))?;
    if display.host.is_empty() {
        bail!("invalid DISPLAY target");
    }
    Ok(request_for(display))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put_string(out: &mut Vec<u8>, bytes: &[u8]) {
        out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
        out.extend_from_slice(bytes);
    }

    fn xauth_entry(display: &str, name: &str, cookie: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&256u16.to_be_bytes());
        put_string(&mut out, b"localhost");
        put_string(&mut out, display.as_bytes());
        put_string(&mut out, name.as_bytes());
        put_string(&mut out, cookie);
        out
    }

    #[test]
    fn parses_display_variants() {
        let local = parse_display(":0").unwrap();
        assert_eq!(local.host, "127.0.0.1");
        assert_eq!(local.port, 6000);
        let remote = parse_display("localhost:10.2").unwrap();
        assert_eq!(remote.host, "localhost");
        assert_eq!(remote.display, 10);
        assert_eq!(remote.screen, 2);
        assert_eq!(remote.port, 6010);
        assert!(parse_display("not-a-display").is_none());
    }

    #[test]
    fn extracts_matching_xauthority_cookie() {
        let mut data = xauth_entry("0", "MIT-MAGIC-COOKIE-1", &[0xAA; 16]);
        data.extend(xauth_entry("10", "MIT-MAGIC-COOKIE-1", &[0x11; 16]));
        assert_eq!(parse_xauthority_cookie(&data, 0), Some(vec![0xAA; 16]));
        assert_eq!(parse_xauthority_cookie(&data, 10), Some(vec![0x11; 16]));
        assert_eq!(parse_xauthority_cookie(&data, 9), None);
    }
}
