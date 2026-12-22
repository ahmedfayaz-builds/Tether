use anyhow::{anyhow, bail, Context, Result};
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::oneshot;

const OP_RRQ: u16 = 1;
const OP_WRQ: u16 = 2;
const OP_DATA: u16 = 3;
const OP_ACK: u16 = 4;
const OP_ERROR: u16 = 5;
const OP_OACK: u16 = 6;

const ERR_NOT_FOUND: u16 = 1;
const ERR_ACCESS: u16 = 2;
const ERR_ILLEGAL: u16 = 4;
const ERR_OPTION: u16 = 8;

const DEFAULT_BLOCK_SIZE: usize = 512;
const MAX_BLOCK_SIZE: usize = 8192;
const DEFAULT_TIMEOUT_MS: u64 = 1000;
const MAX_RETRIES: u8 = 5;

struct Request {
    opcode: u16,
    filename: String,
    mode: String,
    options: Vec<(String, String)>,
}

fn parse_cstr(packet: &[u8], pos: &mut usize) -> Result<String> {
    let start = *pos;
    let end = packet[start..]
        .iter()
        .position(|byte| *byte == 0)
        .ok_or_else(|| anyhow!("unterminated string in TFTP packet"))?;
    *pos = start + end + 1;
    Ok(String::from_utf8_lossy(&packet[start..start + end]).to_string())
}

fn parse_request(packet: &[u8]) -> Result<Request> {
    if packet.len() < 4 {
        bail!("short TFTP request");
    }
    let opcode = u16::from_be_bytes([packet[0], packet[1]]);
    let mut pos = 2;
    let filename = parse_cstr(packet, &mut pos)?;
    let mode = parse_cstr(packet, &mut pos)?.to_ascii_lowercase();
    let mut options = Vec::new();
    while pos < packet.len() {
        let name = parse_cstr(packet, &mut pos)?;
        if name.is_empty() {
            break;
        }
        let value = parse_cstr(packet, &mut pos)?;
        options.push((name.to_ascii_lowercase(), value));
    }
    Ok(Request {
        opcode,
        filename,
        mode,
        options,
    })
}

fn safe_join(root: &Path, name: &str) -> Result<PathBuf> {
    if name.is_empty() || name.contains('\0') {
        bail!("empty or invalid filename");
    }
    let path = Path::new(name);
    if path.is_absolute() {
        bail!("absolute paths are not allowed");
    }
    let mut out = root.to_path_buf();
    for component in path.components() {
        match component {
            Component::Normal(part) => out.push(part),
            _ => bail!("path traversal is not allowed"),
        }
    }
    Ok(out)
}

fn data_packet(block: u16, data: &[u8]) -> Vec<u8> {
    let mut packet = Vec::with_capacity(4 + data.len());
    packet.extend_from_slice(&OP_DATA.to_be_bytes());
    packet.extend_from_slice(&block.to_be_bytes());
    packet.extend_from_slice(data);
    packet
}

fn ack_packet(block: u16) -> [u8; 4] {
    let mut packet = [0u8; 4];
    packet[..2].copy_from_slice(&OP_ACK.to_be_bytes());
    packet[2..].copy_from_slice(&block.to_be_bytes());
    packet
}

fn error_packet(code: u16, message: &str) -> Vec<u8> {
    let mut packet = Vec::with_capacity(4 + message.len() + 1);
    packet.extend_from_slice(&OP_ERROR.to_be_bytes());
    packet.extend_from_slice(&code.to_be_bytes());
    packet.extend_from_slice(message.as_bytes());
    packet.push(0);
    packet
}

fn oack_packet(options: &[(String, String)]) -> Vec<u8> {
    let mut packet = OP_OACK.to_be_bytes().to_vec();
    for (name, value) in options {
        packet.extend_from_slice(name.as_bytes());
        packet.push(0);
        packet.extend_from_slice(value.as_bytes());
        packet.push(0);
    }
    packet
}

fn encode_netascii(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    for &byte in data {
        match byte {
            b'\n' => {
                out.push(b'\r');
                out.push(b'\n');
            }
            b'\r' => {
                out.push(b'\r');
                out.push(0);
            }
            other => out.push(other),
        }
    }
    out
}

fn decode_netascii(input: &[u8], pending_cr: &mut bool, out: &mut Vec<u8>) {
    for &byte in input {
        if *pending_cr {
            *pending_cr = false;
            match byte {
                b'\n' => out.push(b'\n'),
                0 => out.push(b'\r'),
                other => {
                    out.push(b'\r');
                    if other == b'\r' {
                        *pending_cr = true;
                    } else {
                        out.push(other);
                    }
                }
            }
            continue;
        }
        if byte == b'\r' {
            *pending_cr = true;
        } else {
            out.push(byte);
        }
    }
}

fn negotiate(
    options: &[(String, String)],
    read_size: Option<u64>,
) -> (Vec<(String, String)>, usize, u64) {
    let mut accepted = Vec::new();
    let mut block_size = DEFAULT_BLOCK_SIZE;
    let mut timeout_ms = DEFAULT_TIMEOUT_MS;
    for (name, value) in options {
        match name.as_str() {
            "blksize" => {
                if let Ok(size) = value.parse::<usize>() {
                    if (8..=MAX_BLOCK_SIZE).contains(&size) {
                        block_size = size;
                        accepted.push(("blksize".into(), size.to_string()));
                    }
                }
            }
            "timeout" => {
                if let Ok(seconds) = value.parse::<u8>() {
                    if (1..=255).contains(&seconds) {
                        timeout_ms = seconds as u64 * 1000;
                        accepted.push(("timeout".into(), seconds.to_string()));
                    }
                }
            }
            "tsize" => {
                if let Some(size) = read_size {
                    accepted.push(("tsize".into(), size.to_string()));
                } else if value.parse::<u64>().is_ok() {
                    accepted.push(("tsize".into(), value.clone()));
                }
            }
            _ => {}
        }
    }
    (accepted, block_size, timeout_ms)
}

async fn send_and_wait_ack(
    socket: &UdpSocket,
    packet: &[u8],
    block: u16,
    timeout_ms: u64,
) -> Result<()> {
    for _ in 0..=MAX_RETRIES {
        socket.send(packet).await?;
        let deadline = Duration::from_millis(timeout_ms);
        loop {
            let mut buf = [0u8; 1024];
            match tokio::time::timeout(deadline, socket.recv(&mut buf)).await {
                Ok(Ok(n)) => {
                    let reply = &buf[..n];
                    if n >= 4 && u16::from_be_bytes([reply[0], reply[1]]) == OP_ACK {
                        if u16::from_be_bytes([reply[2], reply[3]]) == block {
                            return Ok(());
                        }
                        continue;
                    }
                    if n >= 4 && u16::from_be_bytes([reply[0], reply[1]]) == OP_ERROR {
                        let message = String::from_utf8_lossy(&reply[4..]);
                        bail!("TFTP client error: {}", message.trim_end_matches('\0'));
                    }
                }
                Ok(Err(e)) => return Err(e.into()),
                Err(_) => break,
            }
        }
    }
    bail!("timed out waiting for ACK {block}")
}

async fn handle_read(socket: UdpSocket, root: Arc<PathBuf>, request: Request) -> Result<()> {
    let candidate = match safe_join(&root, &request.filename) {
        Ok(path) => path,
        Err(e) => {
            let _ = socket.send(&error_packet(ERR_ACCESS, &e.to_string())).await;
            return Ok(());
        }
    };
    let canonical = match tokio::fs::canonicalize(&candidate).await {
        Ok(path) if path.starts_with(root.as_ref()) => path,
        Ok(_) => {
            let _ = socket.send(&error_packet(ERR_ACCESS, "outside root")).await;
            return Ok(());
        }
        Err(_) => {
            let _ = socket
                .send(&error_packet(ERR_NOT_FOUND, "file not found"))
                .await;
            return Ok(());
        }
    };
    let raw = match tokio::fs::read(&canonical).await {
        Ok(data) => data,
        Err(e) => {
            let _ = socket.send(&error_packet(ERR_ACCESS, &e.to_string())).await;
            return Ok(());
        }
    };
    let data = if request.mode == "netascii" {
        encode_netascii(&raw)
    } else if request.mode == "octet" {
        raw
    } else {
        let _ = socket
            .send(&error_packet(ERR_ILLEGAL, "unsupported transfer mode"))
            .await;
        return Ok(());
    };
    let (accepted, block_size, timeout_ms) = negotiate(&request.options, Some(data.len() as u64));
    if !accepted.is_empty() {
        let oack = oack_packet(&accepted);
        if let Err(e) = send_and_wait_ack(&socket, &oack, 0, timeout_ms).await {
            let _ = socket.send(&error_packet(ERR_OPTION, &e.to_string())).await;
            return Ok(());
        }
    }
    let mut block = 1u16;
    let mut offset = 0usize;
    loop {
        let end = (offset + block_size).min(data.len());
        let chunk = &data[offset..end];
        let packet = data_packet(block, chunk);
        if let Err(e) = send_and_wait_ack(&socket, &packet, block, timeout_ms).await {
            let _ = socket.send(&error_packet(0, &e.to_string())).await;
            return Ok(());
        }
        offset = end;
        if chunk.len() < block_size {
            break;
        }
        block = block.wrapping_add(1);
    }
    Ok(())
}

async fn handle_write(socket: UdpSocket, root: Arc<PathBuf>, request: Request) -> Result<()> {
    let candidate = match safe_join(&root, &request.filename) {
        Ok(path) => path,
        Err(e) => {
            let _ = socket.send(&error_packet(ERR_ACCESS, &e.to_string())).await;
            return Ok(());
        }
    };
    let parent = candidate.parent().unwrap_or(root.as_ref());
    if let Err(e) = tokio::fs::create_dir_all(parent).await {
        let _ = socket.send(&error_packet(ERR_ACCESS, &e.to_string())).await;
        return Ok(());
    }
    let canonical_parent = match tokio::fs::canonicalize(parent).await {
        Ok(path) if path.starts_with(root.as_ref()) => path,
        _ => {
            let _ = socket.send(&error_packet(ERR_ACCESS, "outside root")).await;
            return Ok(());
        }
    };
    let target = canonical_parent.join(candidate.file_name().unwrap_or_default());
    if candidate.exists()
        && tokio::fs::symlink_metadata(&candidate)
            .await
            .map(|meta| meta.file_type().is_symlink())
            .unwrap_or(false)
    {
        let _ = socket
            .send(&error_packet(ERR_ACCESS, "refusing to overwrite symlink"))
            .await;
        return Ok(());
    }
    let mut file = match tokio::fs::File::create(&target).await {
        Ok(file) => file,
        Err(e) => {
            let _ = socket.send(&error_packet(ERR_ACCESS, &e.to_string())).await;
            return Ok(());
        }
    };
    let (accepted, block_size, timeout_ms) = negotiate(&request.options, None);
    let mut last_ack = None;
    if !accepted.is_empty() {
        if socket.send(&oack_packet(&accepted)).await.is_err() {
            return Ok(());
        }
    } else {
        if socket.send(&ack_packet(0)).await.is_err() {
            return Ok(());
        }
        last_ack = Some(0u16);
    }
    let netascii = request.mode == "netascii";
    let mut pending_cr = false;
    let mut expected = 1u16;
    let mut retries = 0u8;
    let mut buf = vec![0u8; block_size + 4];
    let mut finished = false;
    while !finished {
        match tokio::time::timeout(Duration::from_millis(timeout_ms), socket.recv(&mut buf)).await {
            Ok(Ok(n)) => {
                retries = 0;
                let packet = &buf[..n];
                if n >= 4 && u16::from_be_bytes([packet[0], packet[1]]) == OP_ERROR {
                    bail!("TFTP client error");
                }
                if n < 4 || u16::from_be_bytes([packet[0], packet[1]]) != OP_DATA {
                    continue;
                }
                let block = u16::from_be_bytes([packet[2], packet[3]]);
                if block == expected {
                    let payload = &packet[4..];
                    if netascii {
                        let mut decoded = Vec::with_capacity(payload.len());
                        decode_netascii(payload, &mut pending_cr, &mut decoded);
                        tokio::io::AsyncWriteExt::write_all(&mut file, &decoded).await?;
                    } else {
                        tokio::io::AsyncWriteExt::write_all(&mut file, payload).await?;
                    }
                    socket.send(&ack_packet(block)).await?;
                    last_ack = Some(block);
                    if payload.len() < block_size {
                        finished = true;
                    } else {
                        expected = expected.wrapping_add(1);
                    }
                } else if Some(block) == last_ack {
                    socket.send(&ack_packet(block)).await?;
                }
            }
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => {
                if retries >= MAX_RETRIES {
                    let _ = socket.send(&error_packet(0, "transfer timed out")).await;
                    break;
                }
                retries += 1;
                if let Some(block) = last_ack {
                    let _ = socket.send(&ack_packet(block)).await;
                } else {
                    let _ = socket.send(&oack_packet(&accepted)).await;
                }
            }
        }
    }
    if netascii && pending_cr {
        tokio::io::AsyncWriteExt::write_all(&mut file, b"\r").await?;
    }
    tokio::io::AsyncWriteExt::flush(&mut file).await?;
    Ok(())
}

async fn handle_packet(root: Arc<PathBuf>, packet: Vec<u8>, peer: SocketAddr) {
    let request = match parse_request(&packet) {
        Ok(request) => request,
        Err(_) => return,
    };
    if request.opcode != OP_RRQ && request.opcode != OP_WRQ {
        return;
    }
    let bind_addr = if peer.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = match UdpSocket::bind(bind_addr).await {
        Ok(socket) => socket,
        Err(_) => return,
    };
    if socket.connect(peer).await.is_err() {
        return;
    }
    if request.opcode == OP_RRQ {
        let _ = handle_read(socket, root, request).await;
    } else {
        let _ = handle_write(socket, root, request).await;
    }
}

pub struct TftpServer {
    socket: UdpSocket,
    root: Arc<PathBuf>,
}

impl TftpServer {
    pub async fn bind(bind: &str, root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        tokio::fs::create_dir_all(&root)
            .await
            .with_context(|| format!("create TFTP root {}", root.display()))?;
        let root = tokio::fs::canonicalize(&root)
            .await
            .with_context(|| format!("canonicalize TFTP root {}", root.display()))?;
        let socket = UdpSocket::bind(bind)
            .await
            .with_context(|| format!("bind TFTP server on {bind}"))?;
        Ok(Self {
            socket,
            root: Arc::new(root),
        })
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub async fn serve(self, mut stop: oneshot::Receiver<()>) -> Result<()> {
        let mut buf = vec![0u8; 4096];
        loop {
            tokio::select! {
                _ = &mut stop => break,
                result = self.socket.recv_from(&mut buf) => {
                    let (size, peer) = result.with_context(|| "receive TFTP datagram")?;
                    let packet = buf[..size].to_vec();
                    let root = self.root.clone();
                    tokio::spawn(async move {
                        handle_packet(root, packet, peer).await;
                    });
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn recv_packet(socket: &UdpSocket, buf: &mut [u8]) -> (usize, SocketAddr) {
        tokio::time::timeout(Duration::from_secs(2), socket.recv_from(buf))
            .await
            .unwrap()
            .unwrap()
    }

    #[tokio::test]
    async fn tftp_read_write_and_path_safety() {
        let dir = tempfile::tempdir().unwrap();
        tokio::fs::write(dir.path().join("hello.txt"), b"hello tftp")
            .await
            .unwrap();
        let server = TftpServer::bind("127.0.0.1:0", dir.path()).await.unwrap();
        let addr = server.local_addr().unwrap();
        let (stop_tx, stop_rx) = oneshot::channel();
        let task = tokio::spawn(async move { server.serve(stop_rx).await });
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut buf = [0u8; 2048];

        let mut rrq = vec![0, OP_RRQ as u8];
        rrq.extend_from_slice(b"hello.txt\x00octet\x00");
        client.send_to(&rrq, addr).await.unwrap();
        let (n, transfer) = recv_packet(&client, &mut buf).await;
        let data = buf[..n].to_vec();
        assert_eq!(&data[..2], &[0, OP_DATA as u8]);
        assert_eq!(&data[2..4], &[0, 1]);
        assert_eq!(&data[4..], b"hello tftp");
        client.send_to(&ack_packet(1), transfer).await.unwrap();

        let mut wrq = vec![0, OP_WRQ as u8];
        wrq.extend_from_slice(b"upload.txt\x00octet\x00");
        client.send_to(&wrq, addr).await.unwrap();
        let (n, transfer) = recv_packet(&client, &mut buf).await;
        assert_eq!(u16::from_be_bytes([buf[0], buf[1]]), OP_ACK);
        assert_eq!(u16::from_be_bytes([buf[2], buf[3]]), 0);
        assert!(n >= 4);
        client
            .send_to(&data_packet(1, b"uploaded"), transfer)
            .await
            .unwrap();
        let (n, _) = recv_packet(&client, &mut buf).await;
        assert!(n >= 4);
        assert_eq!(u16::from_be_bytes([buf[2], buf[3]]), 1);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            tokio::fs::read(dir.path().join("upload.txt"))
                .await
                .unwrap(),
            b"uploaded"
        );

        let mut bad = vec![0, OP_RRQ as u8];
        bad.extend_from_slice(b"../outside.txt\x00octet\x00");
        client.send_to(&bad, addr).await.unwrap();
        let (n, _) = recv_packet(&client, &mut buf).await;
        assert!(n >= 4);
        assert_eq!(u16::from_be_bytes([buf[0], buf[1]]), OP_ERROR);
        assert_eq!(u16::from_be_bytes([buf[2], buf[3]]), ERR_ACCESS);

        let mut opt = vec![0, OP_RRQ as u8];
        opt.extend_from_slice(b"hello.txt\x00octet\x00blksize\x001024\x00");
        client.send_to(&opt, addr).await.unwrap();
        let (n, transfer) = recv_packet(&client, &mut buf).await;
        assert!(n >= 2);
        assert_eq!(u16::from_be_bytes([buf[0], buf[1]]), OP_OACK);
        client.send_to(&ack_packet(0), transfer).await.unwrap();
        let (n, _) = recv_packet(&client, &mut buf).await;
        assert!(n >= 4);
        assert_eq!(u16::from_be_bytes([buf[0], buf[1]]), OP_DATA);

        let _ = stop_tx.send(());
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }
}
