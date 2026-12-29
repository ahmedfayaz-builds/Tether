use crate::ssh::SftpClient;
use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

pub const MAX_EDITOR_BYTES: usize = 2 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EditTarget {
    Local(PathBuf),
    Remote(String),
}

#[derive(Clone, Debug)]
pub struct TextDocument {
    pub target: EditTarget,
    pub content: String,
    saved_hash: String,
}

impl TextDocument {
    pub fn label(&self) -> String {
        match &self.target {
            EditTarget::Local(path) => path.display().to_string(),
            EditTarget::Remote(remote) => remote.clone(),
        }
    }

    pub fn is_dirty_with(&self, content: &str) -> bool {
        hash_bytes(content.as_bytes()) != self.saved_hash
    }

    pub fn mark_saved(&mut self, content: &str) {
        self.content = content.to_string();
        self.saved_hash = hash_bytes(content.as_bytes());
    }
}

fn hash_bytes(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn decode_text(bytes: Vec<u8>, label: &str) -> Result<String> {
    if bytes.len() > MAX_EDITOR_BYTES {
        bail!(
            "{label} is too large for the built-in editor ({} byte limit)",
            MAX_EDITOR_BYTES
        );
    }
    if bytes.contains(&0) {
        bail!("{label} looks like a binary file; the text editor only opens UTF-8 text");
    }
    String::from_utf8(bytes).map_err(|_| anyhow::anyhow!("{label} is not valid UTF-8 text"))
}

fn validate_content(content: &str) -> Result<()> {
    if content.len() > MAX_EDITOR_BYTES {
        bail!("edited content is too large ({MAX_EDITOR_BYTES} byte limit)",);
    }
    if content.contains('\0') {
        bail!("edited content contains a NUL byte; refusing to save binary data");
    }
    Ok(())
}

pub fn validate_remote_path(remote: &str) -> Result<()> {
    if remote.trim().is_empty() {
        bail!("remote path is empty");
    }
    if remote.contains('\0') {
        bail!("remote path contains a NUL byte");
    }
    if remote.chars().any(|c| c.is_control()) {
        bail!("remote path contains control characters");
    }
    Ok(())
}

fn write_local_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create parent directory for {}", path.display()))?;
        }
    }
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("document");
    let temp = path.with_file_name(format!(
        ".{file_name}.tether-edit-{}.tmp",
        std::process::id()
    ));
    std::fs::write(&temp, bytes)
        .with_context(|| format!("write temporary file {}", temp.display()))?;
    if let Err(rename_error) = std::fs::rename(&temp, path) {
        let _ = std::fs::remove_file(&temp);
        return Err(rename_error).with_context(|| format!("replace {}", path.display()));
    }
    Ok(())
}

pub fn open_local(path: &Path) -> Result<TextDocument> {
    let meta = std::fs::metadata(path).with_context(|| format!("stat {}", path.display()))?;
    if !meta.is_file() {
        bail!("{} is not a regular file", path.display());
    }
    if meta.len() as usize > MAX_EDITOR_BYTES {
        bail!(
            "{} is too large for the built-in editor ({} byte limit)",
            path.display(),
            MAX_EDITOR_BYTES
        );
    }
    let bytes = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
    let label = path.display().to_string();
    let content = decode_text(bytes, &label)?;
    Ok(TextDocument {
        saved_hash: hash_bytes(content.as_bytes()),
        target: EditTarget::Local(path.to_path_buf()),
        content,
    })
}

pub fn save_local(doc: &mut TextDocument, content: &str, force: bool) -> Result<()> {
    let EditTarget::Local(path) = doc.target.clone() else {
        bail!("document is not a local file");
    };
    validate_content(content)?;
    if path.exists() {
        let existing = std::fs::read(&path)
            .with_context(|| format!("read {} before saving", path.display()))?;
        if hash_bytes(&existing) != doc.saved_hash && !force {
            bail!(
                "{} changed on disk since it was opened; reload or force save to overwrite",
                path.display()
            );
        }
    }
    write_local_atomic(&path, content.as_bytes())?;
    doc.mark_saved(content);
    Ok(())
}

pub async fn open_remote(sftp: &SftpClient, remote: &str) -> Result<TextDocument> {
    validate_remote_path(remote)?;
    let bytes = sftp.read_file(remote, MAX_EDITOR_BYTES).await?;
    let content = decode_text(bytes, remote)?;
    Ok(TextDocument {
        saved_hash: hash_bytes(content.as_bytes()),
        target: EditTarget::Remote(remote.to_string()),
        content,
    })
}

pub async fn save_remote(
    sftp: &SftpClient,
    doc: &mut TextDocument,
    content: &str,
    force: bool,
) -> Result<()> {
    let EditTarget::Remote(remote) = doc.target.clone() else {
        bail!("document is not a remote file");
    };
    validate_remote_path(&remote)?;
    validate_content(content)?;
    match sftp.read_file(&remote, MAX_EDITOR_BYTES).await {
        Ok(existing) => {
            if hash_bytes(&existing) != doc.saved_hash && !force {
                bail!(
                    "{remote} changed on disk since it was opened; reload or force save to overwrite"
                );
            }
        }
        Err(_) => {}
    }
    sftp.write_file(&remote, content.as_bytes()).await?;
    doc.mark_saved(content);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_editor_opens_edits_and_saves_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notes.txt");
        std::fs::write(&path, "hello\nworld\n").unwrap();
        let mut doc = open_local(&path).unwrap();
        assert_eq!(doc.content, "hello\nworld\n");
        assert!(!doc.is_dirty_with(&doc.content));
        assert!(doc.is_dirty_with("changed"));
        save_local(&mut doc, "updated\ncontent\n", false).unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "updated\ncontent\n"
        );
        assert_eq!(doc.content, "updated\ncontent\n");
        assert!(!doc.is_dirty_with("updated\ncontent\n"));
    }

    #[test]
    fn local_editor_guards_binary_large_directory_and_conflicts() {
        let dir = tempfile::tempdir().unwrap();
        let binary = dir.path().join("blob.bin");
        std::fs::write(&binary, [0x00, 0x01, 0x02]).unwrap();
        assert!(open_local(&binary).is_err());

        let invalid = dir.path().join("bad.txt");
        std::fs::write(&invalid, [0xFF, 0xFE]).unwrap();
        assert!(open_local(&invalid).is_err());

        assert!(open_local(dir.path()).is_err());

        let big = dir.path().join("big.txt");
        std::fs::write(&big, vec![b'a'; MAX_EDITOR_BYTES + 1]).unwrap();
        assert!(open_local(&big).is_err());

        let path = dir.path().join("conflict.txt");
        std::fs::write(&path, "original").unwrap();
        let mut doc = open_local(&path).unwrap();
        std::fs::write(&path, "changed elsewhere").unwrap();
        let error = save_local(&mut doc, "my edit", false).unwrap_err();
        assert!(error.to_string().contains("changed on disk"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "changed elsewhere");
        save_local(&mut doc, "my edit", true).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "my edit");
        assert!(save_local(&mut doc, "bad\0text", true).is_err());
    }

    #[test]
    fn remote_path_validation_rejects_empty_and_control_characters() {
        assert!(validate_remote_path("/etc/hosts").is_ok());
        assert!(validate_remote_path("").is_err());
        assert!(validate_remote_path("   ").is_err());
        assert!(validate_remote_path("/tmp/bad\0name").is_err());
        assert!(validate_remote_path("/tmp/bad\nname").is_err());
    }
}
