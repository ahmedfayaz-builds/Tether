use anyhow::{Context, Result};
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

pub struct HttpServer {
    listener: TcpListener,
    root: Arc<PathBuf>,
}

fn percent_decode(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let high = (bytes[i + 1] as char).to_digit(16)?;
            let low = (bytes[i + 2] as char).to_digit(16)?;
            out.push((high * 16 + low) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Some(out)
}

fn safe_path(root: &Path, request_path: &str) -> Option<PathBuf> {
    let path_only = request_path.split('?').next().unwrap_or("/");
    let decoded = String::from_utf8(percent_decode(path_only)?).ok()?;
    if decoded.contains('\0') {
        return None;
    }
    let mut out = root.to_path_buf();
    for component in Path::new(&decoded).components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(part) => out.push(part),
            _ => return None,
        }
    }
    Some(out)
}

fn content_type(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|ext| ext.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" => "application/javascript; charset=utf-8",
        "json" => "application/json; charset=utf-8",
        "txt" | "log" | "md" => "text/plain; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "pdf" => "application/pdf",
        "zip" => "application/zip",
        "wasm" => "application/wasm",
        _ => "application/octet-stream",
    }
}

fn status_line(code: u16) -> &'static str {
    match code {
        200 => "200 OK",
        400 => "400 Bad Request",
        403 => "403 Forbidden",
        404 => "404 Not Found",
        405 => "405 Method Not Allowed",
        500 => "500 Internal Server Error",
        _ => "200 OK",
    }
}

async fn send_response(
    stream: &mut TcpStream,
    code: u16,
    content_type: &str,
    body: &[u8],
    head_only: bool,
) -> Result<()> {
    let header = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n",
        status_line(code),
        content_type,
        body.len()
    );
    stream.write_all(header.as_bytes()).await?;
    if !head_only {
        stream.write_all(body).await?;
    }
    stream.shutdown().await?;
    Ok(())
}

fn html_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

async fn directory_listing(path: &Path, display: &str) -> Result<Vec<u8>> {
    let mut entries = Vec::new();
    let mut reader = tokio::fs::read_dir(path).await?;
    while let Some(entry) = reader.next_entry().await? {
        let name = entry.file_name().to_string_lossy().to_string();
        let is_dir = entry
            .file_type()
            .await
            .map(|kind| kind.is_dir())
            .unwrap_or(false);
        entries.push((is_dir, name));
    }
    entries.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let mut html = String::from("<!doctype html><html><head><meta charset=\"utf-8\"><title>Index</title></head><body><h1>Index of ");
    html.push_str(&html_escape(display));
    html.push_str("</h1><ul>");
    if display != "/" {
        html.push_str("<li><a href=\"../\">../</a></li>");
    }
    for (is_dir, name) in entries {
        let suffix = if is_dir { "/" } else { "" };
        let href = format!("{}{}", percent_encode(&name), suffix);
        html.push_str(&format!(
            "<li><a href=\"{}\">{}{}</a></li>",
            href,
            html_escape(&name),
            suffix
        ));
    }
    html.push_str("</ul></body></html>");
    Ok(html.into_bytes())
}

fn percent_encode(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

async fn handle_connection(mut stream: TcpStream, root: Arc<PathBuf>) {
    let _ = handle_inner(&mut stream, root).await;
}

async fn handle_inner(stream: &mut TcpStream, root: Arc<PathBuf>) -> Result<()> {
    let mut buf = Vec::new();
    let deadline = Duration::from_secs(10);
    loop {
        let mut chunk = [0u8; 1024];
        let read = tokio::time::timeout(deadline, stream.read(&mut chunk)).await;
        let Ok(Ok(n)) = read else {
            return Ok(());
        };
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
        if buf.len() > 16 * 1024 {
            send_response(stream, 400, "text/plain", b"request too large", false).await?;
            return Ok(());
        }
    }
    let text = String::from_utf8_lossy(&buf);
    let line = text.lines().next().unwrap_or("");
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("/");
    if method != "GET" && method != "HEAD" {
        send_response(stream, 405, "text/plain", b"method not allowed", false).await?;
        return Ok(());
    }
    let head_only = method == "HEAD";
    let Some(candidate) = safe_path(&root, target) else {
        send_response(stream, 403, "text/plain", b"forbidden", head_only).await?;
        return Ok(());
    };
    let canonical = match tokio::fs::canonicalize(&candidate).await {
        Ok(path) if path.starts_with(root.as_ref()) => path,
        Ok(_) => {
            send_response(stream, 403, "text/plain", b"forbidden", head_only).await?;
            return Ok(());
        }
        Err(_) => {
            send_response(stream, 404, "text/plain", b"not found", head_only).await?;
            return Ok(());
        }
    };
    if canonical.is_dir() {
        let index = canonical.join("index.html");
        if index.is_file() {
            // index.html may itself be a link that points outside the served folder.
            match tokio::fs::canonicalize(&index).await {
                Ok(real) if real.starts_with(root.as_ref()) => {
                    return serve_file(stream, &real, head_only).await;
                }
                _ => {
                    send_response(stream, 403, "text/plain", b"forbidden", head_only).await?;
                    return Ok(());
                }
            }
        }
        let display = candidate
            .strip_prefix(root.as_ref())
            .map(|path| format!("/{}", path.to_string_lossy().replace('\\', "/")))
            .unwrap_or_else(|_| "/".into());
        let body = match directory_listing(&canonical, &display).await {
            Ok(body) => body,
            Err(e) => {
                send_response(
                    stream,
                    500,
                    "text/plain",
                    e.to_string().as_bytes(),
                    head_only,
                )
                .await?;
                return Ok(());
            }
        };
        send_response(stream, 200, "text/html; charset=utf-8", &body, head_only).await?;
        return Ok(());
    }
    serve_file(stream, &canonical, head_only).await
}

async fn serve_file(stream: &mut TcpStream, path: &Path, head_only: bool) -> Result<()> {
    match tokio::fs::read(path).await {
        Ok(body) => {
            send_response(stream, 200, content_type(path), &body, head_only).await?;
            Ok(())
        }
        Err(e) => {
            send_response(
                stream,
                500,
                "text/plain",
                e.to_string().as_bytes(),
                head_only,
            )
            .await?;
            Ok(())
        }
    }
}

impl HttpServer {
    pub async fn bind(bind: &str, root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        tokio::fs::create_dir_all(&root)
            .await
            .with_context(|| format!("create HTTP root {}", root.display()))?;
        let root = tokio::fs::canonicalize(&root)
            .await
            .with_context(|| format!("canonicalize HTTP root {}", root.display()))?;
        let listener = TcpListener::bind(bind)
            .await
            .with_context(|| format!("bind HTTP server on {bind}"))?;
        Ok(Self {
            listener,
            root: Arc::new(root),
        })
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub async fn serve(self, mut stop: oneshot::Receiver<()>) -> Result<()> {
        loop {
            tokio::select! {
                _ = &mut stop => break,
                accepted = self.listener.accept() => {
                    let (stream, _peer) = accepted.context("accept HTTP connection")?;
                    let root = self.root.clone();
                    tokio::spawn(async move {
                        handle_connection(stream, root).await;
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

    async fn request(addr: SocketAddr, raw: &str) -> String {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(raw.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        String::from_utf8_lossy(&response).to_string()
    }

    #[tokio::test]
    async fn serves_files_head_and_guards_traversal() {
        let dir = tempfile::tempdir().unwrap();
        tokio::fs::write(dir.path().join("hello.txt"), b"hello http")
            .await
            .unwrap();
        tokio::fs::write(dir.path().join("index.html"), b"<h1>index</h1>")
            .await
            .unwrap();
        let server = HttpServer::bind("127.0.0.1:0", dir.path()).await.unwrap();
        let addr = server.local_addr().unwrap();
        let (stop_tx, stop_rx) = oneshot::channel();
        let task = tokio::spawn(async move { server.serve(stop_rx).await });

        let response = request(addr, "GET /hello.txt HTTP/1.1\r\nHost: x\r\n\r\n").await;
        assert!(response.starts_with("HTTP/1.1 200 OK"));
        assert!(response.contains("Content-Type: text/plain"));
        assert!(response.ends_with("hello http"));

        let head = request(addr, "HEAD /hello.txt HTTP/1.1\r\nHost: x\r\n\r\n").await;
        assert!(head.starts_with("HTTP/1.1 200 OK"));
        assert!(head.ends_with("\r\n\r\n"));

        let root = request(addr, "GET / HTTP/1.1\r\nHost: x\r\n\r\n").await;
        assert!(root.contains("<h1>index</h1>"));

        let missing = request(addr, "GET /nope.txt HTTP/1.1\r\nHost: x\r\n\r\n").await;
        assert!(missing.starts_with("HTTP/1.1 404 Not Found"));

        let traversal = request(addr, "GET /%2e%2e/secret.txt HTTP/1.1\r\nHost: x\r\n\r\n").await;
        assert!(traversal.starts_with("HTTP/1.1 403 Forbidden"));

        let _ = stop_tx.send(());
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn index_link_pointing_outside_root_is_refused() {
        let outside = tempfile::tempdir().unwrap();
        let secret = outside.path().join("secret.txt");
        tokio::fs::write(&secret, b"top secret").await.unwrap();
        let dir = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(&secret, dir.path().join("index.html")).unwrap();
        let server = HttpServer::bind("127.0.0.1:0", dir.path()).await.unwrap();
        let addr = server.local_addr().unwrap();
        let (stop_tx, stop_rx) = oneshot::channel();
        let task = tokio::spawn(async move { server.serve(stop_rx).await });

        let root = request(addr, "GET / HTTP/1.1\r\nHost: x\r\n\r\n").await;
        assert!(root.starts_with("HTTP/1.1 403 Forbidden"), "{root}");
        assert!(!root.contains("top secret"));

        let _ = stop_tx.send(());
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }
}
