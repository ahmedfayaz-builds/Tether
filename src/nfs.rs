use anyhow::{bail, Context, Result};
use std::fs::{self, Metadata, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

const NFS_PROGRAM: u32 = 100003;
const NFS_VERSION: u32 = 3;

const NFSPROC3_NULL: u32 = 0;
const NFSPROC3_GETATTR: u32 = 1;
const NFSPROC3_LOOKUP: u32 = 3;
const NFSPROC3_READ: u32 = 6;
const NFSPROC3_WRITE: u32 = 7;
const NFSPROC3_CREATE: u32 = 8;
const NFSPROC3_REMOVE: u32 = 12;
const NFSPROC3_READDIR: u32 = 16;

const NFS3_OK: u32 = 0;
const NFS3ERR_NOENT: u32 = 2;
const NFS3ERR_IO: u32 = 5;
const NFS3ERR_ACCES: u32 = 13;
const NFS3ERR_EXIST: u32 = 17;
const NFS3ERR_NOTDIR: u32 = 20;
const NFS3ERR_ISDIR: u32 = 21;
const NFS3ERR_INVAL: u32 = 22;
const NFS3ERR_NAMETOOLONG: u32 = 63;
const NFS3ERR_BADHANDLE: u32 = 10001;

const MAX_READ: u32 = 64 * 1024;
const MAX_WRITE: usize = 1024 * 1024;
const WRITE_VERF: u64 = 0x5445_5448_4552_3031;

fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn put_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn put_bool(out: &mut Vec<u8>, value: bool) {
    put_u32(out, u32::from(value));
}

fn put_opaque(out: &mut Vec<u8>, data: &[u8]) {
    put_u32(out, data.len() as u32);
    out.extend_from_slice(data);
    let pad = (4 - data.len() % 4) % 4;
    out.extend(std::iter::repeat_n(0u8, pad));
}

fn put_string(out: &mut Vec<u8>, value: &str) {
    put_opaque(out, value.as_bytes());
}

struct Xdr<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Xdr<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn u32(&mut self) -> Result<u32> {
        if self.data.len().saturating_sub(self.pos) < 4 {
            bail!("truncated XDR u32");
        }
        let value = u32::from_be_bytes(self.data[self.pos..self.pos + 4].try_into().unwrap());
        self.pos += 4;
        Ok(value)
    }

    fn u64(&mut self) -> Result<u64> {
        if self.data.len().saturating_sub(self.pos) < 8 {
            bail!("truncated XDR u64");
        }
        let value = u64::from_be_bytes(self.data[self.pos..self.pos + 8].try_into().unwrap());
        self.pos += 8;
        Ok(value)
    }

    fn skip(&mut self, len: usize) -> Result<()> {
        let padded = len + (4 - len % 4) % 4;
        if self.data.len().saturating_sub(self.pos) < padded {
            bail!("truncated XDR padding");
        }
        self.pos += padded;
        Ok(())
    }

    fn opaque(&mut self) -> Result<&'a [u8]> {
        let len = self.u32()? as usize;
        let padded = len + (4 - len % 4) % 4;
        if self.data.len().saturating_sub(self.pos) < padded {
            bail!("truncated XDR opaque");
        }
        let value = &self.data[self.pos..self.pos + len];
        self.pos += padded;
        Ok(value)
    }

    fn string(&mut self) -> Result<String> {
        let bytes = self.opaque()?;
        String::from_utf8(bytes.to_vec()).map_err(|_| anyhow::anyhow!("non-UTF-8 XDR string"))
    }

    fn skip_auth(&mut self) -> Result<()> {
        let _flavor = self.u32()?;
        let len = self.u32()? as usize;
        self.skip(len)
    }

    fn skip_sattr(&mut self) -> Result<()> {
        for _ in 0..3 {
            if self.u32()? != 0 {
                self.u32()?;
            }
        }
        if self.u32()? != 0 {
            self.u64()?;
        }
        for _ in 0..2 {
            let how = self.u32()?;
            if how == 2 {
                self.u32()?;
                self.u32()?;
            }
        }
        Ok(())
    }
}

fn encode_handle(rel: &str) -> Vec<u8> {
    rel.as_bytes().to_vec()
}

fn decode_handle(bytes: &[u8]) -> Result<String, u32> {
    let rel = std::str::from_utf8(bytes).map_err(|_| NFS3ERR_BADHANDLE)?;
    if rel.contains('\0') {
        return Err(NFS3ERR_BADHANDLE);
    }
    let mut parts = Vec::new();
    for part in rel.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." || part.contains('\\') {
            return Err(NFS3ERR_BADHANDLE);
        }
        if Path::new(part)
            .components()
            .any(|c| !matches!(c, Component::Normal(_)))
        {
            return Err(NFS3ERR_BADHANDLE);
        }
        parts.push(part);
    }
    Ok(parts.join("/"))
}

fn resolve_handle(root: &Path, handle: &[u8]) -> Result<PathBuf, u32> {
    let rel = decode_handle(handle)?;
    let candidate = if rel.is_empty() {
        root.to_path_buf()
    } else {
        root.join(&rel)
    };
    let canonical = fs::canonicalize(&candidate).map_err(|error| match error.kind() {
        std::io::ErrorKind::NotFound => NFS3ERR_NOENT,
        std::io::ErrorKind::PermissionDenied => NFS3ERR_ACCES,
        _ => NFS3ERR_IO,
    })?;
    if !canonical.starts_with(root) {
        return Err(NFS3ERR_ACCES);
    }
    Ok(canonical)
}

fn validate_name(name: &str) -> Result<(), u32> {
    if name.is_empty() || name == "." || name == ".." {
        return Err(NFS3ERR_INVAL);
    }
    if name.len() > 255 {
        return Err(NFS3ERR_NAMETOOLONG);
    }
    if name.contains('/') || name.contains('\\') || name.contains('\0') {
        return Err(NFS3ERR_INVAL);
    }
    Ok(())
}

fn child_handle(dir_handle: &[u8], name: &str) -> Result<String, u32> {
    validate_name(name)?;
    let dir_rel = decode_handle(dir_handle)?;
    if dir_rel.is_empty() {
        Ok(name.to_string())
    } else {
        Ok(format!("{dir_rel}/{name}"))
    }
}

fn encode_attrs(meta: &Metadata, out: &mut Vec<u8>) {
    let kind = if meta.is_dir() {
        2u32
    } else if meta.is_file() {
        1u32
    } else {
        5u32
    };
    put_u32(out, kind);
    put_u32(out, if meta.is_dir() { 0o755 } else { 0o644 });
    put_u32(out, 1);
    put_u32(out, 0);
    put_u32(out, 0);
    put_u64(out, if meta.is_dir() { 0 } else { meta.len() });
    put_u64(out, meta.len());
    put_u32(out, 0);
    put_u32(out, 0);
    put_u64(out, 0);
    put_u64(out, 1);
    let time = |value: std::io::Result<SystemTime>| -> (u32, u32) {
        value
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| (d.as_secs() as u32, d.subsec_nanos()))
            .unwrap_or((0, 0))
    };
    let atime = time(meta.accessed());
    let mtime = time(meta.modified());
    let ctime = time(meta.created());
    for (secs, nanos) in [atime, mtime, ctime] {
        put_u32(out, secs);
        put_u32(out, nanos);
    }
}

fn encode_wcc(out: &mut Vec<u8>) {
    put_bool(out, false);
    put_bool(out, false);
}

fn attr_status(meta: &Metadata) -> (u32, Vec<u8>) {
    let mut out = Vec::new();
    put_u32(&mut out, NFS3_OK);
    encode_attrs(meta, &mut out);
    (NFS3_OK, out)
}

fn nfs_error(status: u32) -> (u32, Vec<u8>) {
    let mut out = Vec::new();
    put_u32(&mut out, status);
    (status, out)
}

fn handle_getattr(root: &Path, args: &[u8]) -> Result<(u32, Vec<u8>), anyhow::Error> {
    let mut x = Xdr::new(args);
    let handle = x.opaque()?;
    match resolve_handle(root, handle) {
        Ok(path) => match fs::metadata(&path) {
            Ok(meta) => Ok(attr_status(&meta)),
            Err(error) => Ok(nfs_error(io_status(&error))),
        },
        Err(status) => Ok(nfs_error(status)),
    }
}

fn handle_lookup(root: &Path, args: &[u8]) -> Result<(u32, Vec<u8>), anyhow::Error> {
    let mut x = Xdr::new(args);
    let dir_handle = x.opaque()?;
    let name = x.string()?;
    let child = match child_handle(dir_handle, &name) {
        Ok(child) => child,
        Err(status) => {
            let mut body = Vec::new();
            put_u32(&mut body, status);
            return Ok((status, body));
        }
    };
    let dir = match resolve_handle(root, dir_handle) {
        Ok(path) => path,
        Err(status) => return Ok(nfs_error(status)),
    };
    if !dir.is_dir() {
        return Ok(nfs_error(NFS3ERR_NOTDIR));
    }
    let target = dir.join(&name);
    let canonical = match fs::canonicalize(&target) {
        Ok(path) if path.starts_with(root) => path,
        Ok(_) => return Ok(nfs_error(NFS3ERR_ACCES)),
        Err(error) => return Ok(nfs_error(io_status(&error))),
    };
    let Ok(_meta) = fs::metadata(&canonical) else {
        return Ok(nfs_error(NFS3ERR_NOENT));
    };
    let mut body = Vec::new();
    put_u32(&mut body, NFS3_OK);
    put_bool(&mut body, true);
    put_opaque(&mut body, &encode_handle(&child));
    put_bool(&mut body, false);
    Ok((NFS3_OK, body))
}

fn handle_read(root: &Path, args: &[u8]) -> Result<(u32, Vec<u8>), anyhow::Error> {
    let mut x = Xdr::new(args);
    let handle = x.opaque()?;
    let offset = x.u64()?;
    let count = x.u32()?.min(MAX_READ);
    let path = match resolve_handle(root, handle) {
        Ok(path) => path,
        Err(status) => return Ok(nfs_error(status)),
    };
    if path.is_dir() {
        return Ok(nfs_error(NFS3ERR_ISDIR));
    }
    let mut file = match fs::File::open(&path) {
        Ok(file) => file,
        Err(error) => return Ok(nfs_error(io_status(&error))),
    };
    if file.seek(SeekFrom::Start(offset)).is_err() {
        return Ok(nfs_error(NFS3ERR_IO));
    }
    let mut data = vec![0u8; count as usize];
    let mut filled = 0usize;
    while filled < data.len() {
        match file.read(&mut data[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(error) => return Ok(nfs_error(io_status(&error))),
        }
    }
    data.truncate(filled);
    let file_len = file.metadata().map(|m| m.len()).unwrap_or(0);
    let eof = offset + filled as u64 >= file_len;
    let mut body = Vec::new();
    put_u32(&mut body, NFS3_OK);
    put_u32(&mut body, data.len() as u32);
    put_bool(&mut body, eof);
    put_opaque(&mut body, &data);
    Ok((NFS3_OK, body))
}

fn handle_write(root: &Path, args: &[u8]) -> Result<(u32, Vec<u8>), anyhow::Error> {
    let mut x = Xdr::new(args);
    let handle = x.opaque()?;
    let offset = x.u64()?;
    let count = x.u32()? as usize;
    let _stable = x.u32()?;
    let data = x.opaque()?;
    if count != data.len() || data.len() > MAX_WRITE {
        return Ok(nfs_error(NFS3ERR_INVAL));
    }
    let path = match resolve_handle(root, handle) {
        Ok(path) => path,
        Err(status) => return Ok(nfs_error(status)),
    };
    if path.is_dir() {
        return Ok(nfs_error(NFS3ERR_ISDIR));
    }
    let mut file = match OpenOptions::new().write(true).open(&path) {
        Ok(file) => file,
        Err(error) => return Ok(nfs_error(io_status(&error))),
    };
    if file.seek(SeekFrom::Start(offset)).is_err() || file.write_all(data).is_err() {
        return Ok(nfs_error(NFS3ERR_IO));
    }
    let mut body = Vec::new();
    put_u32(&mut body, NFS3_OK);
    encode_wcc(&mut body);
    put_u32(&mut body, data.len() as u32);
    put_u32(&mut body, 2);
    put_u64(&mut body, WRITE_VERF);
    Ok((NFS3_OK, body))
}

fn handle_create(root: &Path, args: &[u8]) -> Result<(u32, Vec<u8>), anyhow::Error> {
    let mut x = Xdr::new(args);
    let dir_handle = x.opaque()?;
    let name = x.string()?;
    let how = x.u32()?;
    if how == 2 {
        let _verf = x.opaque()?;
    } else {
        x.skip_sattr()?;
    }
    let child = match child_handle(dir_handle, &name) {
        Ok(child) => child,
        Err(status) => return Ok(nfs_error(status)),
    };
    let dir = match resolve_handle(root, dir_handle) {
        Ok(path) => path,
        Err(status) => return Ok(nfs_error(status)),
    };
    if !dir.is_dir() {
        return Ok(nfs_error(NFS3ERR_NOTDIR));
    }
    let parent = match fs::canonicalize(&dir) {
        Ok(path) if path.starts_with(root) => path,
        Ok(_) => return Ok(nfs_error(NFS3ERR_ACCES)),
        Err(error) => return Ok(nfs_error(io_status(&error))),
    };
    let target = parent.join(&name);
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&target)
    {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            return Ok(nfs_error(NFS3ERR_EXIST));
        }
        Err(error) => return Ok(nfs_error(io_status(&error))),
    }
    let mut body = Vec::new();
    put_u32(&mut body, NFS3_OK);
    put_bool(&mut body, true);
    put_opaque(&mut body, &encode_handle(&child));
    put_bool(&mut body, false);
    Ok((NFS3_OK, body))
}

fn handle_remove(root: &Path, args: &[u8]) -> Result<(u32, Vec<u8>), anyhow::Error> {
    let mut x = Xdr::new(args);
    let dir_handle = x.opaque()?;
    let name = x.string()?;
    if let Err(status) = child_handle(dir_handle, &name) {
        return Ok(nfs_error(status));
    }
    let dir = match resolve_handle(root, dir_handle) {
        Ok(path) => path,
        Err(status) => return Ok(nfs_error(status)),
    };
    if !dir.is_dir() {
        return Ok(nfs_error(NFS3ERR_NOTDIR));
    }
    let target = dir.join(&name);
    let canonical = match fs::canonicalize(&target) {
        Ok(path) if path.starts_with(root) => path,
        Ok(_) => return Ok(nfs_error(NFS3ERR_ACCES)),
        Err(error) => return Ok(nfs_error(io_status(&error))),
    };
    if canonical.is_dir() {
        return Ok(nfs_error(NFS3ERR_ISDIR));
    }
    if let Err(error) = fs::remove_file(&canonical) {
        return Ok(nfs_error(io_status(&error)));
    }
    let mut body = Vec::new();
    put_u32(&mut body, NFS3_OK);
    encode_wcc(&mut body);
    Ok((NFS3_OK, body))
}

fn handle_readdir(root: &Path, args: &[u8]) -> Result<(u32, Vec<u8>), anyhow::Error> {
    let mut x = Xdr::new(args);
    let handle = x.opaque()?;
    let cookie = x.u64()?;
    let _verf = x.opaque()?;
    let _count = x.u32()?;
    let dir = match resolve_handle(root, handle) {
        Ok(path) => path,
        Err(status) => return Ok(nfs_error(status)),
    };
    if !dir.is_dir() {
        return Ok(nfs_error(NFS3ERR_NOTDIR));
    }
    let mut entries: Vec<String> = match fs::read_dir(&dir) {
        Ok(reader) => reader
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().to_string())
            .collect(),
        Err(error) => return Ok(nfs_error(io_status(&error))),
    };
    entries.sort();
    let start = cookie as usize;
    let mut body = Vec::new();
    put_u32(&mut body, NFS3_OK);
    put_bool(&mut body, false);
    put_opaque(&mut body, &[0u8; 8]);
    let mut index = start;
    while index < entries.len() && index < start + 512 {
        let name = &entries[index];
        put_bool(&mut body, true);
        put_u64(&mut body, (index + 1) as u64);
        put_string(&mut body, name);
        put_u64(&mut body, (index + 1) as u64);
        index += 1;
    }
    put_bool(&mut body, false);
    put_bool(&mut body, index >= entries.len());
    Ok((NFS3_OK, body))
}

fn io_status(error: &std::io::Error) -> u32 {
    use std::io::ErrorKind::*;
    match error.kind() {
        NotFound => NFS3ERR_NOENT,
        PermissionDenied => NFS3ERR_ACCES,
        AlreadyExists => NFS3ERR_EXIST,
        _ => NFS3ERR_IO,
    }
}

fn dispatch(root: &Path, proc_number: u32, args: &[u8]) -> (u32, Vec<u8>) {
    let outcome = match proc_number {
        NFSPROC3_NULL => Ok((NFS3_OK, Vec::new())),
        NFSPROC3_GETATTR => handle_getattr(root, args),
        NFSPROC3_LOOKUP => handle_lookup(root, args),
        NFSPROC3_READ => handle_read(root, args),
        NFSPROC3_WRITE => handle_write(root, args),
        NFSPROC3_CREATE => handle_create(root, args),
        NFSPROC3_REMOVE => handle_remove(root, args),
        NFSPROC3_READDIR => handle_readdir(root, args),
        _ => {
            let mut body = Vec::new();
            put_u32(&mut body, NFS3ERR_INVAL);
            Ok((NFS3ERR_INVAL, body))
        }
    };
    outcome.unwrap_or_else(|_| {
        let mut body = Vec::new();
        put_u32(&mut body, NFS3ERR_INVAL);
        (NFS3ERR_INVAL, body)
    })
}

fn accepted_reply(xid: u32, accept_stat: u32, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    put_u32(&mut out, xid);
    put_u32(&mut out, 1);
    put_u32(&mut out, 0);
    put_u32(&mut out, 0);
    put_u32(&mut out, 0);
    put_u32(&mut out, accept_stat);
    out.extend_from_slice(body);
    out
}

fn process_record(root: &Path, record: &[u8]) -> Option<Vec<u8>> {
    let mut x = Xdr::new(record);
    let xid = x.u32().ok()?;
    let msg_type = x.u32().ok()?;
    if msg_type != 0 {
        return None;
    }
    let _rpcvers = x.u32().ok()?;
    let program = x.u32().ok()?;
    let version = x.u32().ok()?;
    let proc_number = x.u32().ok()?;
    x.skip_auth().ok()?;
    x.skip_auth().ok()?;
    if program != NFS_PROGRAM {
        return Some(accepted_reply(xid, 1, &[]));
    }
    if version != NFS_VERSION {
        let mut body = Vec::new();
        put_u32(&mut body, NFS_VERSION);
        put_u32(&mut body, NFS_VERSION);
        return Some(accepted_reply(xid, 2, &body));
    }
    let args = &record[x.pos..];
    let (_, body) = dispatch(root, proc_number, args);
    Some(accepted_reply(xid, 0, &body))
}

async fn read_record(stream: &mut TcpStream) -> Result<Option<Vec<u8>>> {
    let mut record = Vec::new();
    loop {
        let header = match tokio::time::timeout(Duration::from_secs(30), stream.read_u32()).await {
            Ok(Ok(value)) => value,
            _ => return Ok(None),
        };
        let last = header & 0x8000_0000 != 0;
        let len = (header & 0x7fff_ffff) as usize;
        if len > 16 * 1024 * 1024 || record.len() + len > 32 * 1024 * 1024 {
            bail!("RPC record too large");
        }
        let mut fragment = vec![0u8; len];
        stream.read_exact(&mut fragment).await?;
        record.extend_from_slice(&fragment);
        if last {
            return Ok(Some(record));
        }
    }
}

async fn write_record(stream: &mut TcpStream, payload: &[u8]) -> Result<()> {
    let header = 0x8000_0000u32 | payload.len() as u32;
    stream.write_u32(header).await?;
    stream.write_all(payload).await?;
    stream.flush().await?;
    Ok(())
}

async fn handle_connection(mut stream: TcpStream, root: Arc<PathBuf>) {
    while let Ok(Some(record)) = read_record(&mut stream).await {
        let Some(reply) = process_record(root.as_ref(), &record) else {
            break;
        };
        if write_record(&mut stream, &reply).await.is_err() {
            break;
        }
    }
}

pub struct NfsServer {
    listener: TcpListener,
    root: Arc<PathBuf>,
}

impl NfsServer {
    pub async fn bind(bind: &str, root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        tokio::fs::create_dir_all(&root)
            .await
            .with_context(|| format!("create NFS export root {}", root.display()))?;
        let root = tokio::fs::canonicalize(&root)
            .await
            .with_context(|| format!("canonicalize NFS export root {}", root.display()))?;
        let listener = TcpListener::bind(bind)
            .await
            .with_context(|| format!("bind NFS server on {bind}"))?;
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
                    let (stream, _peer) = accepted.context("accept NFS connection")?;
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
    use tokio::net::TcpStream as TestStream;

    fn call_header(xid: u32, proc_number: u32) -> Vec<u8> {
        let mut out = Vec::new();
        put_u32(&mut out, xid);
        put_u32(&mut out, 0);
        put_u32(&mut out, 2);
        put_u32(&mut out, NFS_PROGRAM);
        put_u32(&mut out, NFS_VERSION);
        put_u32(&mut out, proc_number);
        put_u32(&mut out, 0);
        put_u32(&mut out, 0);
        put_u32(&mut out, 0);
        put_u32(&mut out, 0);
        out
    }

    async fn send_rpc(addr: SocketAddr, proc_number: u32, args: &[u8]) -> Vec<u8> {
        let mut request = call_header(42, proc_number);
        request.extend_from_slice(args);
        let mut stream = TestStream::connect(addr).await.unwrap();
        write_record(&mut stream, &request).await.unwrap();
        let record = read_record(&mut stream).await.unwrap().unwrap();
        let mut x = Xdr::new(&record);
        assert_eq!(x.u32().unwrap(), 42);
        assert_eq!(x.u32().unwrap(), 1);
        assert_eq!(x.u32().unwrap(), 0);
        x.skip_auth().unwrap();
        assert_eq!(x.u32().unwrap(), 0);
        record[x.pos..].to_vec()
    }

    #[test]
    fn handle_guards_reject_traversal_and_escape() {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        fs::create_dir(root.join("sub")).unwrap();
        fs::write(root.join("sub/file.txt"), "x").unwrap();
        assert!(resolve_handle(&root, b"sub/file.txt").is_ok());
        assert_eq!(resolve_handle(&root, b"../outside"), Err(NFS3ERR_BADHANDLE));
        assert_eq!(
            resolve_handle(&root, b"sub/../../outside"),
            Err(NFS3ERR_BADHANDLE)
        );
        assert_eq!(resolve_handle(&root, b"nope.txt"), Err(NFS3ERR_NOENT));
        assert_eq!(validate_name("../x"), Err(NFS3ERR_INVAL));
        assert_eq!(validate_name("a/b"), Err(NFS3ERR_INVAL));
        assert_eq!(child_handle(b"sub", "file.txt").unwrap(), "sub/file.txt");
        assert_eq!(decode_handle(b"/sub//file.txt").unwrap(), "sub/file.txt");
        assert_eq!(decode_handle(b"sub\\..\\x"), Err(NFS3ERR_BADHANDLE));
    }

    #[tokio::test]
    async fn nfs_server_roundtrips_create_write_read_lookup_readdir_remove() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("seed.txt"), "seed").unwrap();
        let server = NfsServer::bind("127.0.0.1:0", dir.path()).await.unwrap();
        let addr = server.local_addr().unwrap();
        let (stop_tx, stop_rx) = oneshot::channel();
        let task = tokio::spawn(async move { server.serve(stop_rx).await });

        let null_body = send_rpc(addr, NFSPROC3_NULL, &[]).await;
        assert!(null_body.is_empty());

        let mut create_args = Vec::new();
        put_opaque(&mut create_args, b"");
        put_string(&mut create_args, "new.txt");
        put_u32(&mut create_args, 0);
        // sattr3 with no attributes set
        for _ in 0..4 {
            put_bool(&mut create_args, false);
        }
        put_u32(&mut create_args, 0);
        put_u32(&mut create_args, 0);
        let body = send_rpc(addr, NFSPROC3_CREATE, &create_args).await;
        let mut reply = Xdr::new(&body);
        assert_eq!(reply.u32().unwrap(), NFS3_OK);
        assert!(reply.u32().unwrap() != 0);
        let fh = reply.opaque().unwrap().to_vec();

        let mut write_args = Vec::new();
        put_opaque(&mut write_args, &fh);
        put_u64(&mut write_args, 0);
        put_u32(&mut write_args, 5);
        put_u32(&mut write_args, 0);
        put_opaque(&mut write_args, b"hello");
        let body = send_rpc(addr, NFSPROC3_WRITE, &write_args).await;
        let mut reply = Xdr::new(&body);
        assert_eq!(reply.u32().unwrap(), NFS3_OK);
        let _ = reply.u32().unwrap();
        let _ = reply.u32().unwrap();
        assert_eq!(reply.u32().unwrap(), 5);

        let mut read_args = Vec::new();
        put_opaque(&mut read_args, &fh);
        put_u64(&mut read_args, 0);
        put_u32(&mut read_args, 64);
        let body = send_rpc(addr, NFSPROC3_READ, &read_args).await;
        let mut reply = Xdr::new(&body);
        assert_eq!(reply.u32().unwrap(), NFS3_OK);
        assert_eq!(reply.u32().unwrap(), 5);
        assert_eq!(reply.u32().unwrap(), 1);
        assert_eq!(reply.opaque().unwrap(), b"hello");

        let mut lookup_args = Vec::new();
        put_opaque(&mut lookup_args, b"");
        put_string(&mut lookup_args, "seed.txt");
        let body = send_rpc(addr, NFSPROC3_LOOKUP, &lookup_args).await;
        let mut reply = Xdr::new(&body);
        assert_eq!(reply.u32().unwrap(), NFS3_OK);
        assert_ne!(reply.u32().unwrap(), 0);
        assert_eq!(reply.opaque().unwrap(), b"seed.txt");

        let mut getattr_args = Vec::new();
        put_opaque(&mut getattr_args, &fh);
        let body = send_rpc(addr, NFSPROC3_GETATTR, &getattr_args).await;
        let mut reply = Xdr::new(&body);
        assert_eq!(reply.u32().unwrap(), NFS3_OK);
        assert_eq!(reply.u32().unwrap(), 1);
        for _ in 0..4 {
            let _ = reply.u32().unwrap();
        }
        assert_eq!(reply.u64().unwrap(), 5);

        let mut readdir_args = Vec::new();
        put_opaque(&mut readdir_args, b"");
        put_u64(&mut readdir_args, 0);
        put_opaque(&mut readdir_args, &[0u8; 8]);
        put_u32(&mut readdir_args, 4096);
        let body = send_rpc(addr, NFSPROC3_READDIR, &readdir_args).await;
        let mut reply = Xdr::new(&body);
        assert_eq!(reply.u32().unwrap(), NFS3_OK);
        assert_eq!(reply.u32().unwrap(), 0);
        let _verf = reply.opaque().unwrap();
        let mut names = Vec::new();
        while reply.u32().unwrap() != 0 {
            let _id = reply.u64().unwrap();
            names.push(reply.string().unwrap());
            let _cookie = reply.u64().unwrap();
        }
        assert!(names.contains(&"new.txt".to_string()));
        assert!(names.contains(&"seed.txt".to_string()));
        assert_eq!(reply.u32().unwrap(), 1);

        let mut remove_args = Vec::new();
        put_opaque(&mut remove_args, b"");
        put_string(&mut remove_args, "new.txt");
        let body = send_rpc(addr, NFSPROC3_REMOVE, &remove_args).await;
        let mut reply = Xdr::new(&body);
        assert_eq!(reply.u32().unwrap(), NFS3_OK);
        assert!(!dir.path().join("new.txt").exists());

        let mut escape_args = Vec::new();
        put_opaque(&mut escape_args, b"");
        put_string(&mut escape_args, "..");
        let body = send_rpc(addr, NFSPROC3_LOOKUP, &escape_args).await;
        let mut reply = Xdr::new(&body);
        assert_eq!(reply.u32().unwrap(), NFS3ERR_INVAL);

        let _ = stop_tx.send(());
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }
}
