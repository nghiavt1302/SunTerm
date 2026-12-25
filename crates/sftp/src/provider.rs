use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use async_trait::async_trait;
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::FileAttributes;
use tc_ssh::{SshConnection, SshError};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite};

/// Error type for local and remote SFTP filesystem operations.
#[derive(Debug, Error)]
pub enum SftpError {
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    #[error("sftp protocol error: {0}")]
    Protocol(#[from] russh_sftp::client::error::Error),

    #[error("ssh error: {0}")]
    Ssh(#[from] SshError),

    #[error("transfer cancelled")]
    Cancelled,

    #[error("invalid path: {0}")]
    InvalidPath(String),
}

pub type SftpResult<T> = Result<T, SftpError>;

/// Unified metadata entry returned by both [`LocalFsProvider`] and [`SftpFsProvider`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
    pub permissions: Option<u32>,
    pub modified: Option<i64>,
}

/// Abstract asynchronous filesystem provider powering Dual-Pane SFTP (`Local <-> Remote` and `Remote <-> Remote`).
#[async_trait]
pub trait FileSystemProvider: Send + Sync {
    /// Human-readable label for this pane (e.g. `"Local"` or `"prod-api"`).
    fn label(&self) -> &str;

    /// Default initial directory for this provider (e.g. home directory).
    async fn default_path(&self) -> SftpResult<String>;

    /// List entries inside `path` (sorted directories first, then by name).
    async fn list_dir(&self, path: &str) -> SftpResult<Vec<FsEntry>>;

    /// Query metadata for a single file or directory.
    async fn stat(&self, path: &str) -> SftpResult<FsEntry>;

    /// Create a directory at `path`.
    async fn mkdir(&self, path: &str) -> SftpResult<()>;

    /// Remove a file or directory at `path`.
    async fn remove(&self, path: &str, is_dir: bool) -> SftpResult<()>;

    /// Rename or move a file or directory.
    async fn rename(&self, from: &str, to: &str) -> SftpResult<()>;

    /// Change POSIX permissions (mode bits, e.g. `0o755`) on `path`.
    async fn chmod(&self, path: &str, mode: u32) -> SftpResult<()>;

    /// Read the entire contents of a file into memory.
    async fn read_file(&self, path: &str) -> SftpResult<Vec<u8>>;

    /// Write `data` to `path`, creating or truncating the file.
    async fn write_file(&self, path: &str, data: &[u8]) -> SftpResult<()>;

    /// Open a streaming reader for `path` (used by [`crate::TransferQueue`] for chunked transfers).
    async fn open_read(&self, path: &str) -> SftpResult<Box<dyn AsyncRead + Unpin + Send>>;

    /// Open a streaming writer for `path`, creating or truncating it.
    async fn open_write(&self, path: &str) -> SftpResult<Box<dyn AsyncWrite + Unpin + Send>>;

    /// Resolve `path` to its canonical absolute path.
    async fn canonicalize(&self, path: &str) -> SftpResult<String>;
}

/// Local macOS/Unix filesystem implementation of [`FileSystemProvider`].
#[derive(Debug, Clone)]
pub struct LocalFsProvider {
    label: String,
    root: PathBuf,
}

impl LocalFsProvider {
    /// Create a local filesystem provider defaulting to `dirs::home_dir()`.
    pub fn new() -> Self {
        let root = dirs::home_dir().unwrap_or_else(|| PathBuf::from("/"));
        Self {
            label: "Local".to_string(),
            root,
        }
    }

    /// Create a local filesystem provider with a custom label and starting directory.
    pub fn with_root(label: impl Into<String>, root: impl Into<PathBuf>) -> Self {
        Self {
            label: label.into(),
            root: root.into(),
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }
}

impl Default for LocalFsProvider {
    fn default() -> Self {
        Self::new()
    }
}

fn local_metadata_to_entry(name: String, path: &Path, meta: &std::fs::Metadata) -> FsEntry {
    #[cfg(unix)]
    let permissions = {
        use std::os::unix::fs::PermissionsExt;
        Some(meta.permissions().mode() & 0o7777)
    };
    #[cfg(not(unix))]
    let permissions = None;

    let modified = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64);

    FsEntry {
        name,
        path: path.to_string_lossy().into_owned(),
        is_dir: meta.is_dir(),
        size: meta.len(),
        permissions,
        modified,
    }
}

fn sort_entries(entries: &mut [FsEntry]) {
    entries.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
}

#[async_trait]
impl FileSystemProvider for LocalFsProvider {
    fn label(&self) -> &str {
        &self.label
    }

    async fn default_path(&self) -> SftpResult<String> {
        Ok(self.root.to_string_lossy().into_owned())
    }

    async fn list_dir(&self, path: &str) -> SftpResult<Vec<FsEntry>> {
        let mut read_dir = tokio::fs::read_dir(path).await?;
        let mut entries = Vec::new();
        while let Some(entry) = read_dir.next_entry().await? {
            let entry_path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if let Ok(meta) = entry.metadata().await {
                entries.push(local_metadata_to_entry(name, &entry_path, &meta));
            }
        }
        sort_entries(&mut entries);
        Ok(entries)
    }

    async fn stat(&self, path: &str) -> SftpResult<FsEntry> {
        let p = Path::new(path);
        let meta = tokio::fs::metadata(p).await?;
        let name = p
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.to_string());
        Ok(local_metadata_to_entry(name, p, &meta))
    }

    async fn mkdir(&self, path: &str) -> SftpResult<()> {
        tokio::fs::create_dir_all(path).await?;
        Ok(())
    }

    async fn remove(&self, path: &str, is_dir: bool) -> SftpResult<()> {
        if is_dir {
            tokio::fs::remove_dir_all(path).await?;
        } else {
            tokio::fs::remove_file(path).await?;
        }
        Ok(())
    }

    async fn rename(&self, from: &str, to: &str) -> SftpResult<()> {
        tokio::fs::rename(from, to).await?;
        Ok(())
    }

    async fn chmod(&self, path: &str, mode: u32) -> SftpResult<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = std::fs::Permissions::from_mode(mode);
            tokio::fs::set_permissions(path, perms).await?;
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let _ = (path, mode);
            Ok(())
        }
    }

    async fn read_file(&self, path: &str) -> SftpResult<Vec<u8>> {
        Ok(tokio::fs::read(path).await?)
    }

    async fn write_file(&self, path: &str, data: &[u8]) -> SftpResult<()> {
        tokio::fs::write(path, data).await?;
        Ok(())
    }

    async fn open_read(&self, path: &str) -> SftpResult<Box<dyn AsyncRead + Unpin + Send>> {
        let file = tokio::fs::File::open(path).await?;
        Ok(Box::new(file))
    }

    async fn open_write(&self, path: &str) -> SftpResult<Box<dyn AsyncWrite + Unpin + Send>> {
        let file = tokio::fs::File::create(path).await?;
        Ok(Box::new(file))
    }

    async fn canonicalize(&self, path: &str) -> SftpResult<String> {
        let resolved = tokio::fs::canonicalize(path).await?;
        Ok(resolved.to_string_lossy().into_owned())
    }
}

/// Remote SFTP filesystem implementation wrapping [`russh_sftp::client::SftpSession`].
pub struct SftpFsProvider {
    label: String,
    session: SftpSession,
}

impl SftpFsProvider {
    /// Open an SFTP subsystem on an existing [`SshConnection`] and initialize [`SftpSession`].
    pub async fn from_ssh(label: impl Into<String>, conn: &SshConnection) -> SftpResult<Self> {
        let channel = conn.open_sftp_channel().await?;
        let session = SftpSession::new(channel.into_stream()).await?;
        Ok(Self {
            label: label.into(),
            session,
        })
    }

    /// Wrap an already-initialized [`SftpSession`].
    pub fn from_session(label: impl Into<String>, session: SftpSession) -> Self {
        Self {
            label: label.into(),
            session,
        }
    }

    /// Access the underlying `russh_sftp` session.
    pub fn session(&self) -> &SftpSession {
        &self.session
    }

    /// Gracefully close the SFTP session.
    pub async fn close(&self) -> SftpResult<()> {
        self.session.close().await?;
        Ok(())
    }
}

fn sftp_attrs_to_entry(name: String, path: String, attrs: &FileAttributes) -> FsEntry {
    FsEntry {
        name,
        path,
        is_dir: attrs.is_dir(),
        size: attrs.size.unwrap_or(0),
        permissions: attrs.permissions.map(|p| p & 0o7777),
        modified: attrs.mtime.map(i64::from),
    }
}

#[async_trait]
impl FileSystemProvider for SftpFsProvider {
    fn label(&self) -> &str {
        &self.label
    }

    async fn default_path(&self) -> SftpResult<String> {
        self.canonicalize(".").await
    }

    async fn list_dir(&self, path: &str) -> SftpResult<Vec<FsEntry>> {
        let read_dir = self.session.read_dir(path).await?;
        let mut entries: Vec<FsEntry> = read_dir
            .map(|entry| {
                let name = entry.file_name().to_string();
                let full_path = entry.path().to_string();
                let attrs = entry.metadata();
                sftp_attrs_to_entry(name, full_path, &attrs)
            })
            .collect();
        sort_entries(&mut entries);
        Ok(entries)
    }

    async fn stat(&self, path: &str) -> SftpResult<FsEntry> {
        let attrs = self.session.metadata(path).await?;
        let name = path
            .rsplit('/')
            .find(|s| !s.is_empty())
            .unwrap_or(path)
            .to_string();
        Ok(sftp_attrs_to_entry(name, path.to_string(), &attrs))
    }

    async fn mkdir(&self, path: &str) -> SftpResult<()> {
        self.session.create_dir(path).await?;
        Ok(())
    }

    async fn remove(&self, path: &str, is_dir: bool) -> SftpResult<()> {
        if is_dir {
            self.session.remove_dir(path).await?;
        } else {
            self.session.remove_file(path).await?;
        }
        Ok(())
    }

    async fn rename(&self, from: &str, to: &str) -> SftpResult<()> {
        self.session.rename(from, to).await?;
        Ok(())
    }

    async fn chmod(&self, path: &str, mode: u32) -> SftpResult<()> {
        let attrs = FileAttributes {
            permissions: Some(mode),
            ..Default::default()
        };
        self.session.set_metadata(path, attrs).await?;
        Ok(())
    }

    async fn read_file(&self, path: &str) -> SftpResult<Vec<u8>> {
        Ok(self.session.read(path).await?)
    }

    async fn write_file(&self, path: &str, data: &[u8]) -> SftpResult<()> {
        self.session.write(path, data).await?;
        Ok(())
    }

    async fn open_read(&self, path: &str) -> SftpResult<Box<dyn AsyncRead + Unpin + Send>> {
        let file = self.session.open(path).await?;
        Ok(Box::new(file))
    }

    async fn open_write(&self, path: &str) -> SftpResult<Box<dyn AsyncWrite + Unpin + Send>> {
        let file = self.session.create(path).await?;
        Ok(Box::new(file))
    }

    async fn canonicalize(&self, path: &str) -> SftpResult<String> {
        let canonical = self.session.canonicalize(path).await?;
        Ok(canonical.to_string())
    }
}
