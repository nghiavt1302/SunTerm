use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use async_trait::async_trait;
use tc_ssh::SshConnection;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::provider::{FileSystemProvider, FsEntry, SftpError, SftpResult};

/// Safely quote an arbitrary string for POSIX `sh` using single-quote escaping.
///
/// Every embedded single quote `'` is replaced with `'\''`, preventing any shell
/// expansion, command substitution, or injection regardless of input characters.
pub fn sh_quote(s: &str) -> String {
    let mut quoted = String::with_capacity(s.len() + 2);
    quoted.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            quoted.push_str("'\\''");
        } else {
            quoted.push(ch);
        }
    }
    quoted.push('\'');
    quoted
}

/// Parse a 10-character POSIX `ls -l` permission string (e.g. `drwxr-xr-x` or `-rw-r--r--@`)
/// into its 12-bit Unix permission mode (e.g. `0o755`, `0o644`).
fn parse_mode_string(mode: &str) -> Option<u32> {
    let bytes = mode.as_bytes();
    if bytes.len() < 10 {
        return None;
    }
    match bytes[0] {
        b'-' | b'd' | b'l' | b'c' | b'b' | b'p' | b's' => {}
        _ => return None,
    }

    let mut bits: u32 = 0;
    // Owner
    if bytes[1] == b'r' {
        bits |= 0o400;
    }
    if bytes[2] == b'w' {
        bits |= 0o200;
    }
    match bytes[3] {
        b'x' => bits |= 0o100,
        b's' => bits |= 0o4100,
        b'S' => bits |= 0o4000,
        _ => {}
    }
    // Group
    if bytes[4] == b'r' {
        bits |= 0o040;
    }
    if bytes[5] == b'w' {
        bits |= 0o020;
    }
    match bytes[6] {
        b'x' => bits |= 0o010,
        b's' => bits |= 0o2010,
        b'S' => bits |= 0o2000,
        _ => {}
    }
    // Other
    if bytes[7] == b'r' {
        bits |= 0o004;
    }
    if bytes[8] == b'w' {
        bits |= 0o002;
    }
    match bytes[9] {
        b'x' => bits |= 0o001,
        b't' => bits |= 0o1001,
        b'T' => bits |= 0o1000,
        _ => {}
    }

    Some(bits)
}

/// Consume one whitespace-delimited token from `input`, returning `(token, remainder)`
/// where `remainder` starts right after the token (preserving leading spaces).
fn take_token(input: &str) -> Option<(&str, &str)> {
    let trimmed = input.trim_start_matches([' ', '\t']);
    if trimmed.is_empty() {
        return None;
    }
    match trimmed.find([' ', '\t']) {
        Some(idx) => Some((&trimmed[..idx], &trimmed[idx..])),
        None => Some((trimmed, "")),
    }
}

fn parse_ls_line(parent_path: &str, line: &str, is_stat: bool) -> Option<FsEntry> {
    let line = line.trim_end_matches('\r');
    if line.is_empty() || line.starts_with("total ") {
        return None;
    }

    // Col 1: mode (e.g. drwxr-xr-x)
    let (mode_str, rest) = take_token(line)?;
    let permissions = parse_mode_string(mode_str)?;
    let is_dir = mode_str.starts_with('d');
    let is_symlink = mode_str.starts_with('l');

    // Col 2: link count
    let (_links, rest) = take_token(rest)?;
    // Col 3: owner
    let (_owner, rest) = take_token(rest)?;
    // Col 4: group
    let (_group, rest) = take_token(rest)?;
    // Col 5: size (or major, minor for device nodes)
    let (size_tok, rest) = take_token(rest)?;
    let (size, rest) = if size_tok.ends_with(',') {
        let (_minor, rest2) = take_token(rest)?;
        (0u64, rest2)
    } else {
        (size_tok.parse::<u64>().unwrap_or(0), rest)
    };

    // Col 6: either Unix timestamp (from `--time-style=+%s`) or Month + Day + Time/Year
    let (tok6, rest_after_6) = take_token(rest)?;
    let (modified, name_rest) = if let Ok(ts) = tok6.parse::<i64>() {
        (Some(ts), rest_after_6)
    } else {
        // Fallback standard `ls -la`: Mon DD HH:MM (or YYYY)
        let (_day, rest7) = take_token(rest_after_6)?;
        let (_time_or_year, rest8) = take_token(rest7)?;
        (None, rest8)
    };

    // Strip the single space separating the timestamp/date from the filename.
    let raw_name = name_rest
        .strip_prefix(' ')
        .or_else(|| name_rest.strip_prefix('\t'))
        .unwrap_or(name_rest);

    let name_part = if is_symlink {
        raw_name
            .split_once(" -> ")
            .map(|(lhs, _)| lhs)
            .unwrap_or(raw_name)
    } else {
        raw_name
    };

    if name_part.is_empty() {
        return None;
    }
    if !is_stat && (name_part == "." || name_part == "..") {
        return None;
    }

    let (name, full_path) = if is_stat {
        let display_name = parent_path
            .rsplit('/')
            .find(|s| !s.is_empty())
            .unwrap_or(parent_path)
            .to_string();
        (display_name, parent_path.to_string())
    } else {
        let joined = if parent_path == "/" {
            format!("/{name_part}")
        } else {
            format!("{}/{}", parent_path.trim_end_matches('/'), name_part)
        };
        (name_part.to_string(), joined)
    };

    Some(FsEntry {
        name,
        path: full_path,
        is_dir,
        size,
        permissions: Some(permissions),
        modified,
    })
}

/// Parse the output of `ls -la --time-style=+%s` (or standard `ls -la`) into sorted [`FsEntry`] items.
///
/// Skips `.`, `..`, and `total N` header lines. Entries are sorted directories-first,
/// then case-insensitively by name.
pub fn parse_ls_output(parent_path: &str, output: &str) -> Vec<FsEntry> {
    let mut entries: Vec<FsEntry> = output
        .lines()
        .filter_map(|line| parse_ls_line(parent_path, line, false))
        .collect();

    entries.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });

    entries
}

/// Execute a remote shell command via `sudo` over an [`SshConnection`].
async fn exec_sudo(
    conn: &SshConnection,
    password: Option<&str>,
    cmd: &str,
    payload: Option<&[u8]>,
) -> SftpResult<Vec<u8>> {
    let (full_cmd, stdin_data) = if let Some(pw) = password {
        // `-k` forces sudo to always read exactly one password line from stdin,
        // so any subsequent bytes in `payload` are passed cleanly to the child command.
        let mut buf = Vec::with_capacity(pw.len() + 1 + payload.map_or(0, |p| p.len()));
        buf.extend_from_slice(pw.as_bytes());
        buf.push(b'\n');
        if let Some(data) = payload {
            buf.extend_from_slice(data);
        }
        (format!("sudo -k -S -p '' sh -c {}", sh_quote(cmd)), Some(buf))
    } else {
        (
            format!("sudo -n sh -c {}", sh_quote(cmd)),
            payload.map(|p| p.to_vec()),
        )
    };

    let (stdout, stderr, exit_code) = conn
        .exec_with_stdin(&full_cmd, stdin_data.as_deref())
        .await?;

    match exit_code {
        Some(0) | None => Ok(stdout),
        Some(code) => {
            let err_msg = String::from_utf8_lossy(&stderr).trim().to_string();
            Err(SftpError::Io(io::Error::other(format!(
                "sudo command failed (exit {code}): {err_msg}"
            ))))
        }
    }
}

/// Root-elevated remote [`FileSystemProvider`] executing filesystem operations via `sudo`
/// over an existing [`SshConnection`].
pub struct SudoSftpProvider {
    label: String,
    conn: Arc<SshConnection>,
    password: Option<String>,
}

impl SudoSftpProvider {
    /// Create a new `sudo`-backed filesystem provider over an authenticated [`SshConnection`].
    ///
    /// Pass `sudo_password = None` for passwordless `NOPASSWD` sudo (`sudo -n`).
    pub fn new(
        label: impl Into<String>,
        conn: Arc<SshConnection>,
        sudo_password: Option<String>,
    ) -> Self {
        Self {
            label: label.into(),
            conn,
            password: sudo_password,
        }
    }

    async fn run_sudo(&self, cmd: &str, payload: Option<&[u8]>) -> SftpResult<Vec<u8>> {
        exec_sudo(&self.conn, self.password.as_deref(), cmd, payload).await
    }
}

#[async_trait]
impl FileSystemProvider for SudoSftpProvider {
    fn label(&self) -> &str {
        &self.label
    }

    async fn default_path(&self) -> SftpResult<String> {
        match self
            .run_sudo("test -d /root && echo /root || echo /", None)
            .await
        {
            Ok(out) => {
                let p = String::from_utf8_lossy(&out).trim().to_string();
                if p.is_empty() {
                    Ok("/".to_string())
                } else {
                    Ok(p)
                }
            }
            Err(_) => Ok("/".to_string()),
        }
    }

    async fn list_dir(&self, path: &str) -> SftpResult<Vec<FsEntry>> {
        let q = sh_quote(path);
        let cmd = format!("ls -la --time-style=+%s {q} 2>/dev/null || ls -la {q}");
        let out = self.run_sudo(&cmd, None).await?;
        let text = String::from_utf8_lossy(&out);
        Ok(parse_ls_output(path, &text))
    }

    async fn stat(&self, path: &str) -> SftpResult<FsEntry> {
        let q = sh_quote(path);
        let cmd = format!("ls -ld --time-style=+%s {q} 2>/dev/null || ls -ld {q}");
        let out = self.run_sudo(&cmd, None).await?;
        let text = String::from_utf8_lossy(&out);
        text.lines()
            .find_map(|line| parse_ls_line(path, line, true))
            .ok_or_else(|| SftpError::InvalidPath(format!("failed to stat path: {path}")))
    }

    async fn mkdir(&self, path: &str) -> SftpResult<()> {
        self.run_sudo(&format!("mkdir -p {}", sh_quote(path)), None)
            .await?;
        Ok(())
    }

    async fn remove(&self, path: &str, is_dir: bool) -> SftpResult<()> {
        let flag = if is_dir { "-rf" } else { "-f" };
        self.run_sudo(&format!("rm {flag} {}", sh_quote(path)), None)
            .await?;
        Ok(())
    }

    async fn rename(&self, from: &str, to: &str) -> SftpResult<()> {
        self.run_sudo(&format!("mv {} {}", sh_quote(from), sh_quote(to)), None)
            .await?;
        Ok(())
    }

    async fn chmod(&self, path: &str, mode: u32) -> SftpResult<()> {
        self.run_sudo(
            &format!("chmod {:o} {}", mode & 0o7777, sh_quote(path)),
            None,
        )
        .await?;
        Ok(())
    }

    async fn read_file(&self, path: &str) -> SftpResult<Vec<u8>> {
        self.run_sudo(&format!("cat {}", sh_quote(path)), None)
            .await
    }

    async fn write_file(&self, path: &str, data: &[u8]) -> SftpResult<()> {
        self.run_sudo(&format!("cat > {}", sh_quote(path)), Some(data))
            .await?;
        Ok(())
    }

    async fn open_read(&self, path: &str) -> SftpResult<Box<dyn AsyncRead + Unpin + Send>> {
        let data = self.read_file(path).await?;
        Ok(Box::new(io::Cursor::new(data)))
    }

    async fn open_write(&self, path: &str) -> SftpResult<Box<dyn AsyncWrite + Unpin + Send>> {
        Ok(Box::new(SudoWriteBuffer {
            conn: self.conn.clone(),
            password: self.password.clone(),
            path: path.to_string(),
            buf: Vec::new(),
            commit_fut: None,
            committed: false,
        }))
    }

    async fn canonicalize(&self, path: &str) -> SftpResult<String> {
        let q = sh_quote(path);
        let out = self
            .run_sudo(&format!("realpath {q} 2>/dev/null || readlink -f {q}"), None)
            .await?;
        let resolved = String::from_utf8_lossy(&out).trim().to_string();
        if resolved.is_empty() {
            Err(SftpError::InvalidPath(path.to_string()))
        } else {
            Ok(resolved)
        }
    }
}

/// Buffered [`AsyncWrite`] implementation for [`SudoSftpProvider`] that flushes the
/// accumulated bytes remotely via `sudo sh -c 'cat > <path>'` on `flush()` / `shutdown()`.
struct SudoWriteBuffer {
    conn: Arc<SshConnection>,
    password: Option<String>,
    path: String,
    buf: Vec<u8>,
    commit_fut: Option<Pin<Box<dyn Future<Output = io::Result<()>> + Send>>>,
    committed: bool,
}

impl SudoWriteBuffer {
    fn poll_commit(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.committed {
            return Poll::Ready(Ok(()));
        }
        if self.commit_fut.is_none() {
            let conn = self.conn.clone();
            let password = self.password.clone();
            let path = self.path.clone();
            let data = self.buf.clone();
            self.commit_fut = Some(Box::pin(async move {
                let cmd = format!("cat > {}", sh_quote(&path));
                exec_sudo(&conn, password.as_deref(), &cmd, Some(&data))
                    .await
                    .map(|_| ())
                    .map_err(|e| io::Error::other(e.to_string()))
            }));
        }
        let fut = self.commit_fut.as_mut().expect("commit_fut initialized");
        match fut.as_mut().poll(cx) {
            Poll::Ready(res) => {
                self.commit_fut = None;
                if res.is_ok() {
                    self.committed = true;
                }
                Poll::Ready(res)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for SudoWriteBuffer {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.buf.extend_from_slice(buf);
        self.committed = false;
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_commit(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_commit(cx)
    }
}
