use crate::ssh::ClientHandler;
use anyhow::{anyhow, bail, Context, Result};
use interprocess::local_socket::tokio::{prelude::*, Listener, Stream};
use interprocess::local_socket::{
    GenericFilePath, GenericNamespaced, ListenerOptions, ToFsName, ToNsName,
};
use russh::{Channel, ChannelMsg};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, WriteHalf};
use tokio::sync::mpsc;

const MAX_LINE: usize = 8192;
const MAX_FRAME: usize = 1024 * 1024;

const CLIENT_DATA: u8 = 1;
const CLIENT_RESIZE: u8 = 2;
const CLIENT_EOF: u8 = 3;
const CLIENT_CLOSE: u8 = 4;

const SERVER_DATA: u8 = 1;
const SERVER_EXTENDED: u8 = 2;
const SERVER_EXIT: u8 = 3;
const SERVER_EOF: u8 = 4;
const SERVER_CLOSE: u8 = 5;

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum ShareRequest {
    DirectTcp {
        host: String,
        port: u16,
    },
    Exec {
        command: String,
    },
    Pty {
        term: String,
        cols: u32,
        rows: u32,
        startup_command: Option<String>,
    },
}

#[derive(Serialize, Deserialize)]
struct ShareReply {
    ok: bool,
    error: Option<String>,
}

pub enum ShareEvent {
    Data(Vec<u8>),
    ExtendedData(Vec<u8>),
    ExitStatus(u32),
    Eof,
    Closed,
}

enum ClientFrame {
    Data(Vec<u8>),
    Resize(u32, u32),
    Eof,
    Close,
}

pub struct SharedChannel {
    writer: WriteHalf<Stream>,
    events: mpsc::UnboundedReceiver<ShareEvent>,
}

impl SharedChannel {
    async fn open(name: &str, request: ShareRequest) -> Result<Self> {
        let stream = open_request(name, request).await?;
        let (mut reader, writer) = tokio::io::split(stream);
        let (tx, events) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            loop {
                let mut head = [0u8; 5];
                if reader.read_exact(&mut head).await.is_err() {
                    break;
                }
                let len = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
                if len > MAX_FRAME {
                    break;
                }
                let mut payload = vec![0u8; len];
                if len > 0 && reader.read_exact(&mut payload).await.is_err() {
                    break;
                }
                let event = match head[0] {
                    SERVER_DATA => ShareEvent::Data(payload),
                    SERVER_EXTENDED => ShareEvent::ExtendedData(payload),
                    SERVER_EXIT if len == 4 => ShareEvent::ExitStatus(u32::from_be_bytes([
                        payload[0], payload[1], payload[2], payload[3],
                    ])),
                    SERVER_EOF => ShareEvent::Eof,
                    SERVER_CLOSE => {
                        let _ = tx.send(ShareEvent::Closed);
                        break;
                    }
                    _ => continue,
                };
                if tx.send(event).is_err() {
                    break;
                }
            }
        });
        Ok(Self { writer, events })
    }

    pub async fn open_exec(name: &str, command: &str) -> Result<Self> {
        Self::open(
            name,
            ShareRequest::Exec {
                command: command.to_string(),
            },
        )
        .await
    }

    pub async fn open_pty(
        name: &str,
        term: &str,
        cols: u32,
        rows: u32,
        startup_command: Option<String>,
    ) -> Result<Self> {
        Self::open(
            name,
            ShareRequest::Pty {
                term: term.to_string(),
                cols,
                rows,
                startup_command,
            },
        )
        .await
    }

    pub async fn send_data(&mut self, data: &[u8]) -> Result<()> {
        write_frame(&mut self.writer, CLIENT_DATA, data).await
    }

    pub async fn send_resize(&mut self, cols: u16, rows: u16) -> Result<()> {
        let mut payload = [0u8; 8];
        payload[..4].copy_from_slice(&(cols as u32).to_be_bytes());
        payload[4..].copy_from_slice(&(rows as u32).to_be_bytes());
        write_frame(&mut self.writer, CLIENT_RESIZE, &payload).await
    }

    pub async fn send_eof(&mut self) -> Result<()> {
        write_frame(&mut self.writer, CLIENT_EOF, &[]).await
    }

    pub async fn send_close(&mut self) -> Result<()> {
        let _ = write_frame(&mut self.writer, CLIENT_CLOSE, &[]).await;
        let _ = self.writer.shutdown().await;
        Ok(())
    }

    pub async fn next_event(&mut self) -> Option<ShareEvent> {
        self.events.recv().await
    }
}

pub fn parse_target(spec: &str) -> Result<(String, u16)> {
    let spec = spec.trim();
    if spec.is_empty() {
        bail!("empty share target");
    }
    if let Some(rest) = spec.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| anyhow!("bad bracketed host: {spec}"))?;
        let port = tail
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .ok_or_else(|| anyhow!("missing or invalid port: {spec}"))?;
        if host.trim().is_empty() || port == 0 {
            bail!("invalid share target: {spec}");
        }
        return Ok((host.to_string(), port));
    }
    let (host, port) = spec
        .rsplit_once(':')
        .ok_or_else(|| anyhow!("share target must be HOST:PORT"))?;
    let port: u16 = port
        .parse()
        .map_err(|_| anyhow!("invalid port in share target: {spec}"))?;
    if host.trim().is_empty() || port == 0 {
        bail!("invalid share target: {spec}");
    }
    Ok((host.to_string(), port))
}

fn socket_name(name: &str) -> Result<String> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        bail!("invalid share name (use letters, numbers, - or _, max 64 chars)");
    }
    if GenericNamespaced::is_supported() {
        Ok(format!("tether-share-{trimmed}"))
    } else {
        Ok(std::env::temp_dir()
            .join(format!("tether-share-{trimmed}.sock"))
            .to_string_lossy()
            .to_string())
    }
}

async fn connect_socket(socket: &str) -> Result<Stream> {
    if GenericNamespaced::is_supported() {
        let name = socket
            .to_ns_name::<GenericNamespaced>()
            .map_err(|e| anyhow!("bad share socket name: {e}"))?;
        Stream::connect(name)
            .await
            .context("connect to share socket")
    } else {
        let name = socket
            .to_fs_name::<GenericFilePath>()
            .map_err(|e| anyhow!("bad share socket path: {e}"))?;
        Stream::connect(name)
            .await
            .context("connect to share socket")
    }
}

async fn read_line(stream: &mut Stream) -> Result<String> {
    let mut line = Vec::new();
    loop {
        let mut byte = [0u8; 1];
        let n = stream.read(&mut byte).await?;
        if n == 0 {
            bail!("share socket closed before reply");
        }
        if byte[0] == b'\n' {
            break;
        }
        if line.len() >= MAX_LINE {
            bail!("share protocol line too long");
        }
        line.push(byte[0]);
    }
    String::from_utf8(line).context("share protocol is not UTF-8")
}

async fn write_reply(stream: &mut Stream, reply: &ShareReply) -> Result<()> {
    let line = serde_json::to_string(reply)?;
    stream.write_all(line.as_bytes()).await?;
    stream.write_all(b"\n").await?;
    stream.flush().await?;
    Ok(())
}

async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    kind: u8,
    payload: &[u8],
) -> Result<()> {
    if payload.len() > MAX_FRAME {
        bail!("share frame too large");
    }
    let mut header = [0u8; 5];
    header[0] = kind;
    header[1..].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    writer.write_all(&header).await?;
    if !payload.is_empty() {
        writer.write_all(payload).await?;
    }
    writer.flush().await?;
    Ok(())
}

async fn read_client_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Option<ClientFrame>> {
    let mut head = [0u8; 5];
    if reader.read_exact(&mut head).await.is_err() {
        return Ok(None);
    }
    let len = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
    if len > MAX_FRAME {
        bail!("share frame too large");
    }
    let mut payload = vec![0u8; len];
    if len > 0 && reader.read_exact(&mut payload).await.is_err() {
        return Ok(None);
    }
    match head[0] {
        CLIENT_DATA => Ok(Some(ClientFrame::Data(payload))),
        CLIENT_RESIZE if len == 8 => Ok(Some(ClientFrame::Resize(
            u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]),
            u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]),
        ))),
        CLIENT_EOF => Ok(Some(ClientFrame::Eof)),
        CLIENT_CLOSE => Ok(Some(ClientFrame::Close)),
        _ => Ok(None),
    }
}

async fn bridge_framed(mut channel: Channel<russh::client::Msg>, conn: Stream) {
    let (mut reader, mut writer) = tokio::io::split(conn);
    let (frame_tx, mut frame_rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            match read_client_frame(&mut reader).await {
                Ok(Some(frame)) => {
                    if frame_tx.send(frame).is_err() {
                        break;
                    }
                }
                _ => break,
            }
        }
    });
    loop {
        tokio::select! {
            msg = channel.wait() => match msg {
                Some(ChannelMsg::Data { data }) => {
                    if write_frame(&mut writer, SERVER_DATA, &data).await.is_err() {
                        break;
                    }
                }
                Some(ChannelMsg::ExtendedData { data, .. }) => {
                    if write_frame(&mut writer, SERVER_EXTENDED, &data).await.is_err() {
                        break;
                    }
                }
                Some(ChannelMsg::ExitStatus { exit_status }) => {
                    let _ = write_frame(&mut writer, SERVER_EXIT, &exit_status.to_be_bytes()).await;
                }
                Some(ChannelMsg::Eof) => {
                    let _ = write_frame(&mut writer, SERVER_EOF, &[]).await;
                }
                Some(ChannelMsg::Close) | None => {
                    let _ = write_frame(&mut writer, SERVER_CLOSE, &[]).await;
                    break;
                }
                _ => {}
            },
            frame = frame_rx.recv() => match frame {
                Some(ClientFrame::Data(data)) => {
                    if channel.data(&data[..]).await.is_err() {
                        break;
                    }
                }
                Some(ClientFrame::Resize(cols, rows)) => {
                    let _ = channel.window_change(cols, rows, 0, 0).await;
                }
                Some(ClientFrame::Eof) => {
                    let _ = channel.eof().await;
                }
                Some(ClientFrame::Close) | None => {
                    let _ = channel.eof().await;
                    let _ = channel.close().await;
                    break;
                }
            }
        }
    }
}

async fn serve_client(mut conn: Stream, handle: Arc<russh::client::Handle<ClientHandler>>) {
    let line = match read_line(&mut conn).await {
        Ok(line) => line,
        Err(_) => return,
    };
    let request: ShareRequest = match serde_json::from_str(&line) {
        Ok(request) => request,
        Err(e) => {
            let _ = write_reply(
                &mut conn,
                &ShareReply {
                    ok: false,
                    error: Some(format!("invalid share request: {e}")),
                },
            )
            .await;
            return;
        }
    };
    match request {
        ShareRequest::DirectTcp { host, port } => {
            if host.trim().is_empty() || port == 0 {
                let _ = write_reply(
                    &mut conn,
                    &ShareReply {
                        ok: false,
                        error: Some("invalid direct-tcpip target".into()),
                    },
                )
                .await;
                return;
            }
            let channel = match handle
                .channel_open_direct_tcpip(host, port as u32, "127.0.0.1", 0)
                .await
            {
                Ok(channel) => channel,
                Err(e) => {
                    let _ = write_reply(
                        &mut conn,
                        &ShareReply {
                            ok: false,
                            error: Some(format!("shared channel open failed: {e}")),
                        },
                    )
                    .await;
                    return;
                }
            };
            if write_reply(
                &mut conn,
                &ShareReply {
                    ok: true,
                    error: None,
                },
            )
            .await
            .is_err()
            {
                return;
            }
            let mut channel_stream = channel.into_stream();
            let _ = tokio::io::copy_bidirectional(&mut channel_stream, &mut conn).await;
        }
        ShareRequest::Exec { command } => {
            let channel = match handle.channel_open_session().await {
                Ok(channel) => channel,
                Err(e) => {
                    let _ = write_reply(
                        &mut conn,
                        &ShareReply {
                            ok: false,
                            error: Some(format!("open shared session failed: {e}")),
                        },
                    )
                    .await;
                    return;
                }
            };
            if let Err(e) = channel.exec(false, command).await {
                let _ = write_reply(
                    &mut conn,
                    &ShareReply {
                        ok: false,
                        error: Some(format!("shared exec request failed: {e}")),
                    },
                )
                .await;
                return;
            }
            if write_reply(
                &mut conn,
                &ShareReply {
                    ok: true,
                    error: None,
                },
            )
            .await
            .is_err()
            {
                let _ = channel.close().await;
                return;
            }
            bridge_framed(channel, conn).await;
        }
        ShareRequest::Pty {
            term,
            cols,
            rows,
            startup_command,
        } => {
            let channel = match handle.channel_open_session().await {
                Ok(channel) => channel,
                Err(e) => {
                    let _ = write_reply(
                        &mut conn,
                        &ShareReply {
                            ok: false,
                            error: Some(format!("open shared session failed: {e}")),
                        },
                    )
                    .await;
                    return;
                }
            };
            let term = if term.trim().is_empty() {
                "xterm-256color"
            } else {
                term.as_str()
            };
            if let Err(e) = channel
                .request_pty(false, term, cols.max(1), rows.max(1), 0, 0, &[])
                .await
            {
                let _ = write_reply(
                    &mut conn,
                    &ShareReply {
                        ok: false,
                        error: Some(format!("shared PTY request failed: {e}")),
                    },
                )
                .await;
                let _ = channel.close().await;
                return;
            }
            let request_result = match startup_command
                .as_deref()
                .map(str::trim)
                .filter(|command| !command.is_empty())
            {
                Some(command) => channel.exec(false, command).await,
                None => channel.request_shell(false).await,
            };
            if let Err(e) = request_result {
                let _ = write_reply(
                    &mut conn,
                    &ShareReply {
                        ok: false,
                        error: Some(format!("shared session request failed: {e}")),
                    },
                )
                .await;
                let _ = channel.close().await;
                return;
            }
            if write_reply(
                &mut conn,
                &ShareReply {
                    ok: true,
                    error: None,
                },
            )
            .await
            .is_err()
            {
                let _ = channel.close().await;
                return;
            }
            bridge_framed(channel, conn).await;
        }
    }
}

pub async fn start(name: &str, handle: Arc<russh::client::Handle<ClientHandler>>) -> Result<()> {
    let socket = socket_name(name)?;
    let socket_label = socket.clone();
    let name = if GenericNamespaced::is_supported() {
        socket
            .to_ns_name::<GenericNamespaced>()
            .map_err(|e| anyhow!("bad share socket name: {e}"))?
    } else {
        socket
            .to_fs_name::<GenericFilePath>()
            .map_err(|e| anyhow!("bad share socket path: {e}"))?
    };
    let listener: Listener = ListenerOptions::new()
        .name(name)
        .create_tokio()
        .with_context(|| format!("bind share socket for '{socket_label}'"))?;
    tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok(conn) => {
                    let handle = handle.clone();
                    tokio::spawn(async move {
                        serve_client(conn, handle).await;
                    });
                }
                Err(_) => break,
            }
        }
    });
    Ok(())
}

async fn open_request(name: &str, request: ShareRequest) -> Result<Stream> {
    let socket = socket_name(name)?;
    let mut stream = connect_socket(&socket).await?;
    let line = serde_json::to_string(&request)?;
    stream.write_all(line.as_bytes()).await?;
    stream.write_all(b"\n").await?;
    stream.flush().await?;
    let line = read_line(&mut stream).await?;
    let reply: ShareReply = serde_json::from_str(&line).context("invalid share broker reply")?;
    if !reply.ok {
        bail!(
            "{}",
            reply
                .error
                .unwrap_or_else(|| "share broker rejected request".into())
        );
    }
    Ok(stream)
}

pub async fn connect_direct_tcpip(name: &str, host: &str, port: u16) -> Result<Stream> {
    open_request(
        name,
        ShareRequest::DirectTcp {
            host: host.to_string(),
            port,
        },
    )
    .await
}

pub async fn exists(name: &str) -> bool {
    let Ok(socket) = socket_name(name) else {
        return false;
    };
    connect_socket(&socket).await.is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_share_targets_and_names() {
        assert_eq!(
            parse_target("db.internal:5432").unwrap(),
            ("db.internal".into(), 5432)
        );
        assert_eq!(
            parse_target("[2001:db8::1]:22").unwrap(),
            ("2001:db8::1".into(), 22)
        );
        assert!(parse_target("host").is_err());
        assert!(parse_target("host:0").is_err());
        assert!(parse_target(":22").is_err());
        assert!(socket_name("default").is_ok());
        assert!(socket_name("../bad").is_err());
        assert!(socket_name("").is_err());
    }
}
