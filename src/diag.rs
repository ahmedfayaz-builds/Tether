use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::time::Duration;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DnsResult {
    pub host: String,
    pub addresses: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PortResult {
    pub port: u16,
    pub open: bool,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PingResult {
    pub host: String,
    pub reachable: bool,
    pub output: String,
}

pub async fn dns_lookup(host: &str, port: u16) -> Result<DnsResult> {
    let iter = tokio::net::lookup_host((host, port))
        .await
        .with_context(|| format!("resolve {host}"))?;
    let mut addresses: Vec<String> = iter.map(|a| a.to_string()).collect();
    addresses.sort();
    addresses.dedup();
    if addresses.is_empty() {
        bail!("no addresses found for {host}");
    }
    Ok(DnsResult {
        host: host.to_string(),
        addresses,
    })
}

pub fn parse_ports(spec: &str) -> Result<Vec<u16>> {
    let mut ports = Vec::new();
    for part in spec.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
        if let Some((a, b)) = part.split_once('-') {
            let start: u16 = a
                .trim()
                .parse()
                .with_context(|| format!("invalid port range start: {a}"))?;
            let end: u16 = b
                .trim()
                .parse()
                .with_context(|| format!("invalid port range end: {b}"))?;
            if start == 0 || end < start {
                bail!("invalid port range {part}");
            }
            for p in start..=end {
                ports.push(p);
                if ports.len() > 4096 {
                    bail!("port list exceeds 4096 entries");
                }
            }
        } else {
            let p: u16 = part
                .parse()
                .with_context(|| format!("invalid port: {part}"))?;
            if p == 0 {
                bail!("port 0 is not valid for scanning");
            }
            ports.push(p);
            if ports.len() > 4096 {
                bail!("port list exceeds 4096 entries");
            }
        }
    }
    if ports.is_empty() {
        bail!("no ports specified");
    }
    ports.sort_unstable();
    ports.dedup();
    Ok(ports)
}

pub async fn scan_ports(host: &str, ports: &[u16], timeout_ms: u64) -> Vec<PortResult> {
    let mut set = tokio::task::JoinSet::new();
    let timeout = Duration::from_millis(timeout_ms.clamp(50, 30_000));
    for &port in ports.iter().take(4096) {
        let host = host.to_string();
        set.spawn(async move {
            let target: SocketAddr = match tokio::time::timeout(
                Duration::from_secs(5),
                tokio::net::lookup_host((host.as_str(), port)),
            )
            .await
            {
                Ok(Ok(mut addrs)) => match addrs.next() {
                    Some(a) => a,
                    None => {
                        return PortResult {
                            port,
                            open: false,
                            error: Some("no address".into()),
                        }
                    }
                },
                Ok(Err(e)) => {
                    return PortResult {
                        port,
                        open: false,
                        error: Some(e.to_string()),
                    }
                }
                Err(_) => {
                    return PortResult {
                        port,
                        open: false,
                        error: Some("dns timeout".into()),
                    }
                }
            };
            match tokio::time::timeout(timeout, tokio::net::TcpStream::connect(target)).await {
                Ok(Ok(_)) => PortResult {
                    port,
                    open: true,
                    error: None,
                },
                Ok(Err(e)) => PortResult {
                    port,
                    open: false,
                    error: Some(e.to_string()),
                },
                Err(_) => PortResult {
                    port,
                    open: false,
                    error: Some("timeout".into()),
                },
            }
        });
    }
    let mut out = Vec::new();
    while let Some(res) = set.join_next().await {
        match res {
            Ok(r) => out.push(r),
            Err(e) => out.push(PortResult {
                port: 0,
                open: false,
                error: Some(e.to_string()),
            }),
        }
    }
    out.sort_by_key(|r| r.port);
    out
}

pub fn parse_mac(input: &str) -> Result<[u8; 6]> {
    let hex: String = input
        .chars()
        .filter(|c| *c != ':' && *c != '-' && *c != '.' && !c.is_whitespace())
        .collect();
    if hex.len() != 12 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        bail!("invalid MAC address (expected aa:bb:cc:dd:ee:ff)");
    }
    let mut mac = [0u8; 6];
    for (index, byte) in mac.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16)?;
    }
    Ok(mac)
}

pub fn magic_packet(mac: [u8; 6]) -> Vec<u8> {
    let mut packet = Vec::with_capacity(102);
    packet.extend_from_slice(&[0xFF; 6]);
    for _ in 0..16 {
        packet.extend_from_slice(&mac);
    }
    packet
}

pub async fn wake_on_lan(mac: &str, target: Option<&str>, port: u16) -> Result<Vec<u8>> {
    let mac = parse_mac(mac)?;
    let packet = magic_packet(mac);
    let socket = tokio::net::UdpSocket::bind("0.0.0.0:0").await?;
    socket.set_broadcast(true)?;
    let dest = match target.filter(|addr| addr.parse::<std::net::Ipv4Addr>().is_ok()) {
        Some(addr) => format!("{addr}:{port}"),
        None => format!("255.255.255.255:{port}"),
    };
    socket.send_to(&packet, &dest).await?;
    Ok(packet)
}
pub async fn ping(host: &str, count: u8, timeout_ms: u64) -> Result<PingResult> {
    if host.is_empty()
        || host.starts_with('-')
        || host.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        bail!("invalid ping host: {host}");
    }
    let count = count.clamp(1, 10);
    let mut cmd = tokio::process::Command::new("ping");
    #[cfg(windows)]
    {
        cmd.arg("-n")
            .arg(count.to_string())
            .arg("-w")
            .arg(timeout_ms.clamp(100, 30_000).to_string())
            .creation_flags(0x0800_0000);
    }
    #[cfg(not(windows))]
    {
        cmd.arg("-c")
            .arg(count.to_string())
            .arg("-W")
            .arg(((timeout_ms / 1000).max(1)).to_string());
    }
    cmd.arg(host);
    cmd.kill_on_drop(true);
    let output = tokio::time::timeout(Duration::from_secs(count as u64 * 3 + 3), cmd.output())
        .await
        .context("ping timed out")?
        .context("failed to launch ping (not installed?)")?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(PingResult {
        host: host.to_string(),
        reachable: output.status.success(),
        output: text,
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn parses_mac_and_builds_magic_packet() {
        let mac = parse_mac("AA:BB:CC:DD:EE:FF").unwrap();
        assert_eq!(mac, [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
        let packet = magic_packet(mac);
        assert_eq!(packet.len(), 102);
        assert_eq!(&packet[..6], &[0xFF; 6]);
        assert_eq!(&packet[6..12], &mac);
        assert!(parse_mac("not-a-mac").is_err());
    }

    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn parses_port_lists() {
        assert_eq!(
            parse_ports("22,80, 443, 8000-8002,80").unwrap(),
            vec![22, 80, 443, 8000, 8001, 8002]
        );
        assert!(parse_ports("").is_err());
        assert!(parse_ports("100-50").is_err());
        assert!(parse_ports("0").is_err());
        assert!(parse_ports("1-5000").is_err());
    }

    #[tokio::test]
    async fn scans_open_and_closed_ports() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = closed.local_addr().unwrap().port();
        drop(closed);
        let results = scan_ports("127.0.0.1", &[port, closed_port], 300).await;
        let open = results.iter().find(|r| r.port == port).unwrap();
        assert!(open.open);
        let down = results.iter().find(|r| r.port == closed_port).unwrap();
        assert!(!down.open);
    }

    #[tokio::test]
    async fn resolves_localhost() {
        let r = dns_lookup("localhost", 80).await.unwrap();
        assert!(!r.addresses.is_empty());
    }
}
