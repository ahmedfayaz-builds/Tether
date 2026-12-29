use anyhow::{bail, Context, Result};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

pub const ROOT_WINDOW: u32 = 0x0400_0020;
pub const ROOT_COLORMAP: u32 = 0x0400_0021;
pub const ROOT_VISUAL: u32 = 0x0400_0022;
pub const MAX_DISPLAY_NUMBER: u32 = 59535;
const VENDOR: &str = "Tether X11";
const MAX_CLIENTS: usize = 64;
const MAX_REQUEST_BYTES: usize = 65535 * 4;

const BAD_REQUEST: u8 = 1;
const BAD_VALUE: u8 = 2;
const BAD_WINDOW: u8 = 3;
const BAD_DRAWABLE: u8 = 9;
const BAD_ACCESS: u8 = 10;

pub fn validate_display(display: u32) -> Result<u16> {
    if display > MAX_DISPLAY_NUMBER {
        bail!("display number {display} is out of range (0..={MAX_DISPLAY_NUMBER})");
    }
    Ok((6000 + display) as u16)
}

pub fn display_port(display: u32) -> Result<u16> {
    validate_display(display)
}

pub fn display_socket_path(display: u32) -> Result<PathBuf> {
    validate_display(display)?;
    let path = PathBuf::from(format!("/tmp/.X11-unix/X{display}"));
    validate_display_socket_path(&path)?;
    Ok(path)
}

pub fn validate_display_socket_path(path: &Path) -> Result<()> {
    let text = path.to_string_lossy();
    if !text.starts_with('/') {
        bail!(
            "X11 display socket path must be absolute: {}",
            path.display()
        );
    }
    if text.contains('\0') || text.contains('\\') {
        bail!(
            "X11 display socket path contains invalid characters: {}",
            path.display()
        );
    }
    if text
        .split('/')
        .any(|segment| segment == ".." || segment == ".")
    {
        bail!(
            "X11 display socket path contains traversal: {}",
            path.display()
        );
    }
    if text.len() > 108 {
        bail!("X11 display socket path is too long");
    }
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            bail!(
                "X11 display socket path must not be a symlink: {}",
                path.display()
            );
        }
    }
    Ok(())
}

pub fn validate_window_size(width: u16, height: u16) -> Result<()> {
    if width == 0 || height == 0 || width > 16384 || height > 16384 {
        bail!("window size must be within 1..=16384 pixels, got {width}x{height}");
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Order {
    Msb,
    Lsb,
}

impl Order {
    fn u16(self, bytes: &[u8]) -> u16 {
        match self {
            Self::Msb => u16::from_be_bytes([bytes[0], bytes[1]]),
            Self::Lsb => u16::from_le_bytes([bytes[0], bytes[1]]),
        }
    }

    fn u32(self, bytes: &[u8]) -> u32 {
        match self {
            Self::Msb => u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            Self::Lsb => u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        }
    }

    fn put_u16(self, out: &mut Vec<u8>, value: u16) {
        match self {
            Self::Msb => out.extend_from_slice(&value.to_be_bytes()),
            Self::Lsb => out.extend_from_slice(&value.to_le_bytes()),
        }
    }

    fn put_u32(self, out: &mut Vec<u8>, value: u32) {
        match self {
            Self::Msb => out.extend_from_slice(&value.to_be_bytes()),
            Self::Lsb => out.extend_from_slice(&value.to_le_bytes()),
        }
    }
}

fn put_i16(order: Order, out: &mut Vec<u8>, value: i16) {
    order.put_u16(out, value as u16);
}

fn put_pad(out: &mut Vec<u8>, count: usize) {
    out.extend(std::iter::repeat_n(0u8, count));
}

#[derive(Clone, Debug)]
struct WindowState {
    x: i16,
    y: i16,
    width: u16,
    height: u16,
    mapped: bool,
}

struct ServerState {
    order: Order,
    sequence: u16,
    windows: HashMap<u32, WindowState>,
    root_width: u16,
    root_height: u16,
}

impl ServerState {
    fn new(order: Order, root_width: u16, root_height: u16) -> Self {
        let mut windows = HashMap::new();
        windows.insert(
            ROOT_WINDOW,
            WindowState {
                x: 0,
                y: 0,
                width: root_width,
                height: root_height,
                mapped: true,
            },
        );
        Self {
            order,
            sequence: 0,
            windows,
            root_width,
            root_height,
        }
    }

    fn next_sequence(&mut self) -> u16 {
        let value = self.sequence;
        self.sequence = self.sequence.wrapping_add(1);
        value
    }

    fn error(&self, code: u8, bad_value: u32, minor: u16, major: u8) -> Vec<u8> {
        let mut out = Vec::with_capacity(32);
        out.push(0);
        out.push(code);
        self.order.put_u16(&mut out, self.sequence);
        self.order.put_u32(&mut out, bad_value);
        self.order.put_u16(&mut out, minor);
        out.push(major);
        put_pad(&mut out, 21);
        out
    }

    fn setup_reply(&self) -> Vec<u8> {
        let mut extra = Vec::new();
        self.order.put_u32(&mut extra, 1);
        self.order.put_u32(&mut extra, 0x0400_0000);
        self.order.put_u32(&mut extra, 0x03ff_ffff);
        self.order.put_u32(&mut extra, 256);
        self.order.put_u16(&mut extra, VENDOR.len() as u16);
        self.order.put_u16(&mut extra, 65535);
        extra.push(1);
        extra.push(1);
        extra.push(0);
        extra.push(0);
        extra.push(32);
        extra.push(32);
        extra.push(8);
        extra.push(255);
        put_pad(&mut extra, 4);
        extra.extend_from_slice(VENDOR.as_bytes());
        let vendor_pad = (4 - VENDOR.len() % 4) % 4;
        put_pad(&mut extra, vendor_pad);
        extra.push(24);
        extra.push(32);
        extra.push(32);
        put_pad(&mut extra, 5);
        self.order.put_u32(&mut extra, ROOT_WINDOW);
        self.order.put_u32(&mut extra, ROOT_COLORMAP);
        self.order.put_u32(&mut extra, 0x00ff_ffff);
        self.order.put_u32(&mut extra, 0);
        self.order.put_u32(&mut extra, 0);
        self.order.put_u16(&mut extra, self.root_width);
        self.order.put_u16(&mut extra, self.root_height);
        let width_mm = ((self.root_width as u32 * 254) / 960).max(1) as u16;
        let height_mm = ((self.root_height as u32 * 254) / 960).max(1) as u16;
        self.order.put_u16(&mut extra, width_mm);
        self.order.put_u16(&mut extra, height_mm);
        self.order.put_u16(&mut extra, 1);
        self.order.put_u16(&mut extra, 1);
        self.order.put_u32(&mut extra, ROOT_VISUAL);
        extra.push(0);
        extra.push(0);
        extra.push(24);
        extra.push(1);
        extra.push(24);
        extra.push(0);
        self.order.put_u16(&mut extra, 1);
        put_pad(&mut extra, 4);
        self.order.put_u32(&mut extra, ROOT_VISUAL);
        extra.push(4);
        extra.push(8);
        self.order.put_u16(&mut extra, 256);
        self.order.put_u32(&mut extra, 0x00ff_0000);
        self.order.put_u32(&mut extra, 0x0000_ff00);
        self.order.put_u32(&mut extra, 0x0000_00ff);
        put_pad(&mut extra, 4);

        let mut out = Vec::with_capacity(8 + extra.len());
        out.push(1);
        out.push(0);
        self.order.put_u16(&mut out, 11);
        self.order.put_u16(&mut out, 0);
        self.order.put_u16(&mut out, (extra.len() / 4) as u16);
        out.extend_from_slice(&extra);
        out
    }

    fn handle_request(&mut self, opcode: u8, data: u8, body: &[u8]) -> Option<Vec<u8>> {
        let sequence = self.next_sequence();
        let order = self.order;
        match opcode {
            127 => None,
            1 => {
                // CreateWindow: wid, parent, x, y, width, height, border, class, visual, mask...
                if body.len() < 28 {
                    return Some(self.bad_request_body(sequence, opcode));
                }
                let wid = order.u32(&body[0..4]);
                let parent = order.u32(&body[4..8]);
                let x = order.u16(&body[8..10]) as i16;
                let y = order.u16(&body[10..12]) as i16;
                let width = order.u16(&body[12..14]);
                let height = order.u16(&body[14..16]);
                if wid == ROOT_WINDOW || wid == 0 {
                    return Some(self.error(BAD_VALUE, wid, data as u16, opcode));
                }
                if !self.windows.contains_key(&parent) {
                    return Some(self.error(BAD_WINDOW, parent, data as u16, opcode));
                }
                if validate_window_size(width, height).is_err() {
                    return Some(self.error(
                        BAD_VALUE,
                        ((width as u32) << 16) | height as u32,
                        data as u16,
                        opcode,
                    ));
                }
                if self.windows.contains_key(&wid) {
                    return Some(self.error(BAD_VALUE, wid, data as u16, opcode));
                }
                self.windows.insert(
                    wid,
                    WindowState {
                        x,
                        y,
                        width,
                        height,
                        mapped: false,
                    },
                );
                None
            }
            4 => {
                if body.len() < 4 {
                    return Some(self.bad_request_body(sequence, opcode));
                }
                let wid = order.u32(&body[0..4]);
                if wid == ROOT_WINDOW {
                    return Some(self.error(BAD_ACCESS, wid, data as u16, opcode));
                }
                if self.windows.remove(&wid).is_none() {
                    return Some(self.error(BAD_WINDOW, wid, data as u16, opcode));
                }
                None
            }
            8 | 10 => {
                if body.len() < 4 {
                    return Some(self.bad_request_body(sequence, opcode));
                }
                let wid = order.u32(&body[0..4]);
                match self.windows.get_mut(&wid) {
                    Some(window) => {
                        window.mapped = opcode == 8;
                        None
                    }
                    None => Some(self.error(BAD_WINDOW, wid, data as u16, opcode)),
                }
            }
            14 => {
                if body.len() < 4 {
                    return Some(self.bad_request_body(sequence, opcode));
                }
                let drawable = order.u32(&body[0..4]);
                let Some(window) = self.windows.get(&drawable).cloned() else {
                    return Some(self.error(BAD_DRAWABLE, drawable, data as u16, opcode));
                };
                let mut out = Vec::with_capacity(32);
                out.push(1);
                out.push(24);
                order.put_u16(&mut out, sequence);
                order.put_u32(&mut out, 0);
                order.put_u32(&mut out, ROOT_WINDOW);
                put_i16(order, &mut out, window.x);
                put_i16(order, &mut out, window.y);
                order.put_u16(&mut out, window.width);
                order.put_u16(&mut out, window.height);
                order.put_u16(&mut out, 0);
                put_pad(&mut out, 10);
                Some(out)
            }
            43 => {
                let mut out = Vec::with_capacity(32);
                out.push(1);
                out.push(0);
                order.put_u16(&mut out, sequence);
                order.put_u32(&mut out, 0);
                order.put_u32(&mut out, ROOT_WINDOW);
                put_pad(&mut out, 20);
                Some(out)
            }
            55 => {
                if body.len() < 8 {
                    return Some(self.bad_request_body(sequence, opcode));
                }
                let drawable = order.u32(&body[4..8]);
                if !self.windows.contains_key(&drawable) {
                    return Some(self.error(BAD_DRAWABLE, drawable, data as u16, opcode));
                }
                None
            }
            16 => {
                if body.len() < 4 {
                    return Some(self.bad_request_body(sequence, opcode));
                }
                let len = order.u16(&body[2..4]) as usize;
                let name = body.get(4..4 + len).unwrap_or(&[]);
                let mut hash = 1u32;
                for byte in name {
                    hash = hash.wrapping_mul(33).wrapping_add(*byte as u32);
                }
                if hash == 0 {
                    hash = 1;
                }
                let mut out = Vec::with_capacity(32);
                out.push(1);
                out.push(0);
                order.put_u16(&mut out, sequence);
                order.put_u32(&mut out, 0);
                order.put_u32(&mut out, hash);
                put_pad(&mut out, 20);
                Some(out)
            }
            98 => {
                let mut out = Vec::with_capacity(32);
                out.push(1);
                out.push(0);
                order.put_u16(&mut out, sequence);
                order.put_u32(&mut out, 0);
                out.push(0);
                out.push(0);
                out.push(0);
                out.push(0);
                put_pad(&mut out, 20);
                Some(out)
            }
            _ => Some(self.error(BAD_REQUEST, 0, data as u16, opcode)),
        }
    }

    fn bad_request_body(&self, _sequence: u16, _opcode: u8) -> Vec<u8> {
        let mut out = Vec::with_capacity(32);
        out.push(0);
        out.push(BAD_REQUEST);
        self.order.put_u16(&mut out, self.sequence);
        self.order.put_u32(&mut out, 0);
        self.order.put_u16(&mut out, 0);
        out.push(0);
        put_pad(&mut out, 21);
        out
    }
}

async fn write_packet(stream: &mut TcpStream, bytes: &[u8]) -> Result<()> {
    stream.write_all(bytes).await?;
    stream.flush().await?;
    Ok(())
}

async fn handle_client(mut stream: TcpStream, root_width: u16, root_height: u16) -> Result<()> {
    let mut head = [0u8; 8];
    tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut head)).await??;
    let order = match head[0] {
        b'B' => Order::Msb,
        b'l' => Order::Lsb,
        other => bail!("invalid X11 byte order byte {other:#x}"),
    };
    let major = order.u16(&head[2..4]);
    let _minor = order.u16(&head[4..6]);
    if major != 11 {
        bail!("unsupported X11 protocol major version {major}");
    }
    let auth_name_len = order.u16(&head[6..8]) as usize;
    if auth_name_len > 1024 {
        bail!("X11 auth name too long");
    }
    let auth_name_padded = auth_name_len + (4 - auth_name_len % 4) % 4;
    let mut scratch = vec![0u8; auth_name_padded];
    if auth_name_padded > 0 {
        stream.read_exact(&mut scratch).await?;
    }
    let mut auth_len_bytes = [0u8; 2];
    stream.read_exact(&mut auth_len_bytes).await?;
    let auth_data_len = order.u16(&auth_len_bytes) as usize;
    if auth_data_len > 1024 {
        bail!("X11 auth data too long");
    }
    let auth_data_padded = auth_data_len + (4 - auth_data_len % 4) % 4;
    let mut auth_data = vec![0u8; auth_data_padded];
    if auth_data_padded > 0 {
        stream.read_exact(&mut auth_data).await?;
    }

    let mut state = ServerState::new(order, root_width, root_height);
    write_packet(&mut stream, &state.setup_reply()).await?;

    loop {
        let mut header = [0u8; 4];
        match stream.read_exact(&mut header).await {
            Ok(_) => {}
            Err(_) => break,
        }
        let opcode = header[0];
        let data = header[1];
        let words = order.u16(&header[2..4]) as usize;
        if words == 0 {
            let error = state.error(BAD_REQUEST, 0, 0, opcode);
            let _ = write_packet(&mut stream, &error).await;
            break;
        }
        let body_len = (words - 1) * 4;
        if body_len > MAX_REQUEST_BYTES {
            break;
        }
        let mut body = vec![0u8; body_len];
        if body_len > 0 {
            if stream.read_exact(&mut body).await.is_err() {
                break;
            }
        }
        if let Some(reply) = state.handle_request(opcode, data, &body) {
            if write_packet(&mut stream, &reply).await.is_err() {
                break;
            }
        }
    }
    Ok(())
}

pub struct X11Server {
    listener: TcpListener,
    display: u32,
    width: u16,
    height: u16,
    clients: Arc<AtomicUsize>,
}

impl X11Server {
    pub async fn bind(bind: &str, display: u32, width: u16, height: u16) -> Result<Self> {
        validate_display(display)?;
        validate_window_size(width, height)?;
        let listener = TcpListener::bind(bind)
            .await
            .with_context(|| format!("bind X11 server on {bind}"))?;
        Ok(Self {
            listener,
            display,
            width,
            height,
            clients: Arc::new(AtomicUsize::new(0)),
        })
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub fn display(&self) -> u32 {
        self.display
    }

    pub fn root_size(&self) -> (u16, u16) {
        (self.width, self.height)
    }

    pub async fn serve(self, mut stop: oneshot::Receiver<()>) -> Result<()> {
        loop {
            tokio::select! {
                _ = &mut stop => break,
                accepted = self.listener.accept() => {
                    let (stream, _peer) = accepted.context("accept X11 connection")?;
                    if self.clients.load(Ordering::SeqCst) >= MAX_CLIENTS {
                        drop(stream);
                        continue;
                    }
                    self.clients.fetch_add(1, Ordering::SeqCst);
                    let clients = self.clients.clone();
                    let width = self.width;
                    let height = self.height;
                    tokio::spawn(async move {
                        let _ = handle_client(stream, width, height).await;
                        clients.fetch_sub(1, Ordering::SeqCst);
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
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn display_socket_and_window_guards() {
        assert_eq!(validate_display(0).unwrap(), 6000);
        assert_eq!(display_port(10).unwrap(), 6010);
        assert!(validate_display(MAX_DISPLAY_NUMBER + 1).is_err());
        let socket = display_socket_path(0).unwrap();
        assert_eq!(socket, PathBuf::from("/tmp/.X11-unix/X0"));
        assert!(validate_display_socket_path(&socket).is_ok());
        assert!(validate_display_socket_path(Path::new("../.X11-unix/X0")).is_err());
        assert!(validate_display_socket_path(Path::new("/tmp/.X11-unix/../X0")).is_err());
        assert!(validate_display_socket_path(Path::new("relative/X0")).is_err());
        let too_long = format!("/tmp/{}", "a".repeat(120));
        assert!(validate_display_socket_path(Path::new(&too_long)).is_err());
        assert!(validate_window_size(800, 600).is_ok());
        assert!(validate_window_size(0, 600).is_err());
        assert!(validate_window_size(20000, 600).is_err());
    }

    #[tokio::test]
    async fn x11_server_setup_root_geometry_and_error_guard() {
        let server = X11Server::bind("127.0.0.1:0", 0, 800, 600).await.unwrap();
        let addr = server.local_addr().unwrap();
        let (stop_tx, stop_rx) = oneshot::channel();
        let task = tokio::spawn(async move { server.serve(stop_rx).await });
        let mut stream = TcpStream::connect(addr).await.unwrap();

        let setup = [b'B', 0, 0, 11, 0, 0, 0, 0, 0, 0];
        stream.write_all(&setup).await.unwrap();
        let mut head = [0u8; 8];
        tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut head))
            .await
            .expect("setup head timeout")
            .unwrap();
        assert_eq!(head[0], 1);
        assert_eq!(u16::from_be_bytes([head[2], head[3]]), 11);
        let extra_len = u16::from_be_bytes([head[6], head[7]]) as usize * 4;
        let mut extra = vec![0u8; extra_len];
        tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut extra))
            .await
            .expect("setup extra timeout")
            .unwrap();
        let vendor_len = u16::from_be_bytes([extra[16], extra[17]]) as usize;
        assert_eq!(&extra[32..32 + vendor_len], VENDOR.as_bytes());
        let vendor_padded = vendor_len + (4 - vendor_len % 4) % 4;
        let screen = 32 + vendor_padded + 8;
        let width = u16::from_be_bytes([extra[screen + 20], extra[screen + 21]]);
        let height = u16::from_be_bytes([extra[screen + 22], extra[screen + 23]]);
        assert_eq!((width, height), (800, 600));

        let mut geometry = vec![14, 0, 0, 2];
        geometry.extend_from_slice(&ROOT_WINDOW.to_be_bytes());
        stream.write_all(&geometry).await.unwrap();
        let mut reply = [0u8; 32];
        tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut reply))
            .await
            .expect("geometry timeout")
            .unwrap();
        assert_eq!(reply[0], 1);
        assert_eq!(u16::from_be_bytes([reply[16], reply[17]]), 800);
        assert_eq!(u16::from_be_bytes([reply[18], reply[19]]), 600);

        let bad_drawable = 0x0400_0099u32;
        let mut geometry = vec![14, 0, 0, 2];
        geometry.extend_from_slice(&bad_drawable.to_be_bytes());
        stream.write_all(&geometry).await.unwrap();
        let mut err = [0u8; 32];
        tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut err))
            .await
            .expect("error timeout")
            .unwrap();
        assert_eq!(err[0], 0);
        assert_eq!(err[1], BAD_DRAWABLE);
        assert_eq!(
            u32::from_be_bytes([err[4], err[5], err[6], err[7]]),
            bad_drawable
        );

        let mut create = vec![1, 0, 0, 8];
        create.extend_from_slice(&0x0400_0050u32.to_be_bytes());
        create.extend_from_slice(&ROOT_WINDOW.to_be_bytes());
        create.extend_from_slice(&0i16.to_be_bytes());
        create.extend_from_slice(&0i16.to_be_bytes());
        create.extend_from_slice(&20000u16.to_be_bytes());
        create.extend_from_slice(&100u16.to_be_bytes());
        create.extend_from_slice(&0u16.to_be_bytes());
        create.extend_from_slice(&1u16.to_be_bytes());
        create.extend_from_slice(&ROOT_VISUAL.to_be_bytes());
        create.extend_from_slice(&0u32.to_be_bytes());
        stream.write_all(&create).await.unwrap();
        let mut err = [0u8; 32];
        tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut err))
            .await
            .expect("error timeout")
            .unwrap();
        assert_eq!(err[0], 0);
        assert_eq!(err[1], BAD_VALUE);

        let _ = stop_tx.send(());
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }
}
