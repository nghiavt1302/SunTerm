use std::path::{Path, PathBuf};

use async_trait::async_trait;
use tc_core::{CoreError, CoreResult, Protocol, SessionBackend, SessionEvent, SessionId, SessionState};
use tokio::sync::mpsc;

use crate::local_pty::{LocalPtyBackend, LocalPtyConfig};

fn find_binary(name: &str) -> Option<PathBuf> {
    let candidates = [
        PathBuf::from("/opt/homebrew/bin").join(name),
        PathBuf::from("/usr/local/bin").join(name),
    ];

    for candidate in candidates {
        if is_executable(&candidate) {
            return Some(candidate);
        }
    }

    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if is_executable(&candidate) {
            return Some(candidate);
        }
    }

    None
}

#[cfg(unix)]
fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    path.metadata()
        .map(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable(path: &Path) -> bool {
    path.is_file()
}

/// Locate the `mosh-client` binary in Homebrew, `/usr/local/bin`, or `PATH`.
pub fn find_mosh_client() -> Option<PathBuf> {
    find_binary("mosh-client")
}

/// Locate the `mosh` CLI binary in Homebrew, `/usr/local/bin`, or `PATH`.
pub fn find_mosh_cli() -> Option<PathBuf> {
    find_binary("mosh")
}

/// Parameters for launching `mosh-client` directly after SSH bootstrap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MoshParams {
    pub ip: String,
    pub udp_port: u16,
    pub key: String,
    pub cols: u16,
    pub rows: u16,
}

/// Parameters for launching the `mosh` CLI wrapper directly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MoshCliParams {
    pub host: String,
    pub user: Option<String>,
    pub ssh_port: Option<u16>,
    pub port_range: Option<String>,
    pub cols: u16,
    pub rows: u16,
}

/// Mosh session backend spawning `mosh-client` (or `mosh` CLI) inside a local PTY.
pub struct MoshBackend {
    inner: LocalPtyBackend,
}

impl MoshBackend {
    /// Spawn `mosh-client <ip> <udp_port>` with `MOSH_KEY` set in the environment.
    pub fn spawn(params: MoshParams) -> CoreResult<Self> {
        if params.ip.is_empty() {
            return Err(CoreError::InvalidTarget("mosh server IP cannot be empty".to_string()));
        }
        if params.key.is_empty() {
            return Err(CoreError::InvalidTarget("mosh key cannot be empty".to_string()));
        }

        let client_path = find_mosh_client().ok_or_else(|| {
            CoreError::Protocol(
                "mosh-client not found in /opt/homebrew/bin, /usr/local/bin, or PATH".to_string(),
            )
        })?;

        let mut config = LocalPtyConfig::command(
            client_path.to_string_lossy().into_owned(),
            vec![params.ip, params.udp_port.to_string()],
            params.cols,
            params.rows,
        );
        config.env.push(("MOSH_KEY".to_string(), params.key));

        let inner = LocalPtyBackend::spawn(config)?;
        Ok(Self { inner })
    }

    /// Spawn the `mosh` CLI directly for a given host/user/port.
    pub fn spawn_cli(params: MoshCliParams) -> CoreResult<Self> {
        if params.host.is_empty() {
            return Err(CoreError::InvalidTarget("mosh host cannot be empty".to_string()));
        }

        let mosh_path = find_mosh_cli().ok_or_else(|| {
            CoreError::Protocol(
                "mosh CLI not found in /opt/homebrew/bin, /usr/local/bin, or PATH".to_string(),
            )
        })?;

        let mut args = Vec::new();
        if let Some(range) = params.port_range.filter(|r| !r.is_empty()) {
            args.push("-p".to_string());
            args.push(range);
        }
        if let Some(ssh_port) = params.ssh_port {
            args.push(format!("--ssh=ssh -p {ssh_port}"));
        }

        let target = match params.user.filter(|u| !u.is_empty()) {
            Some(user) => format!("{user}@{}", params.host),
            None => params.host,
        };
        args.push(target);

        let config = LocalPtyConfig::command(
            mosh_path.to_string_lossy().into_owned(),
            args,
            params.cols,
            params.rows,
        );

        let inner = LocalPtyBackend::spawn(config)?;
        Ok(Self { inner })
    }
}

#[async_trait]
impl SessionBackend for MoshBackend {
    fn session_id(&self) -> SessionId {
        self.inner.session_id()
    }

    fn protocol(&self) -> Protocol {
        Protocol::Mosh
    }

    fn state(&self) -> SessionState {
        self.inner.state()
    }

    async fn write(&self, data: &[u8]) -> CoreResult<()> {
        self.inner.write(data).await
    }

    async fn resize(&self, cols: u16, rows: u16) -> CoreResult<()> {
        self.inner.resize(cols, rows).await
    }

    async fn close(&self) -> CoreResult<()> {
        self.inner.close().await
    }

    fn take_events(&self) -> Option<mpsc::UnboundedReceiver<SessionEvent>> {
        self.inner.take_events()
    }
}
