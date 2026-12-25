use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};

use async_trait::async_trait;
use portable_pty::{Child, CommandBuilder, MasterPty, PtySize, native_pty_system};
use tc_core::{CoreError, CoreResult, Protocol, SessionBackend, SessionEvent, SessionId, SessionState};
use tokio::sync::mpsc;
use tracing::{debug, warn};

const READ_BUFFER_SIZE: usize = 4096;

/// Configuration for spawning a local PTY session.
#[derive(Debug, Clone)]
pub struct LocalPtyConfig {
    /// Executable to spawn. When `None`, uses `$SHELL` (fallback `/bin/zsh`) with `-l`.
    pub program: Option<String>,
    /// Command-line arguments passed to the executable.
    pub args: Vec<String>,
    /// Optional initial working directory.
    pub cwd: Option<PathBuf>,
    /// Extra environment variables merged on top of defaults (`TERM`, `COLORTERM`).
    pub env: Vec<(String, String)>,
    /// Initial terminal width in columns.
    pub cols: u16,
    /// Initial terminal height in rows.
    pub rows: u16,
}

impl Default for LocalPtyConfig {
    fn default() -> Self {
        Self {
            program: None,
            args: Vec::new(),
            cwd: None,
            env: Vec::new(),
            cols: 80,
            rows: 24,
        }
    }
}

impl LocalPtyConfig {
    pub fn with_size(cols: u16, rows: u16) -> Self {
        Self {
            cols,
            rows,
            ..Self::default()
        }
    }

    pub fn command(program: impl Into<String>, args: Vec<String>, cols: u16, rows: u16) -> Self {
        Self {
            program: Some(program.into()),
            args,
            cols,
            rows,
            ..Self::default()
        }
    }
}

/// Session backend backed by a local pseudo-terminal (`portable-pty`).
pub struct LocalPtyBackend {
    id: SessionId,
    state: Arc<RwLock<SessionState>>,
    master: Arc<Mutex<Option<Box<dyn MasterPty + Send>>>>,
    writer: Arc<Mutex<Option<Box<dyn Write + Send>>>>,
    child: Arc<Mutex<Option<Box<dyn Child + Send + Sync>>>>,
    events: Mutex<Option<mpsc::UnboundedReceiver<SessionEvent>>>,
    tx: mpsc::UnboundedSender<SessionEvent>,
}

impl LocalPtyBackend {
    /// Spawn a local PTY using the provided configuration.
    pub fn spawn(config: LocalPtyConfig) -> CoreResult<Self> {
        let pty_system = native_pty_system();
        let pair = pty_system
            .openpty(PtySize {
                rows: config.rows.max(1),
                cols: config.cols.max(1),
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|e| CoreError::Protocol(format!("failed to open PTY: {e}")))?;

        let (program, args) = match config.program {
            Some(prog) => (prog, config.args),
            None => {
                let shell = std::env::var("SHELL")
                    .ok()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "/bin/zsh".to_string());
                (shell, vec!["-l".to_string()])
            }
        };

        let mut cmd = CommandBuilder::new(&program);
        for arg in &args {
            cmd.arg(arg);
        }
        if let Some(cwd) = &config.cwd {
            cmd.cwd(cwd);
        }

        cmd.env("TERM", "xterm-256color");
        cmd.env("COLORTERM", "truecolor");
        for (key, value) in &config.env {
            cmd.env(key, value);
        }

        let child = pair
            .slave
            .spawn_command(cmd)
            .map_err(|e| CoreError::Protocol(format!("failed to spawn '{program}': {e}")))?;
        drop(pair.slave);

        let reader = pair
            .master
            .try_clone_reader()
            .map_err(|e| CoreError::Protocol(format!("failed to clone PTY reader: {e}")))?;
        let writer = pair
            .master
            .take_writer()
            .map_err(|e| CoreError::Protocol(format!("failed to take PTY writer: {e}")))?;

        let id = SessionId::new();
        let (tx, rx) = mpsc::unbounded_channel();
        let state = Arc::new(RwLock::new(SessionState::Connected));
        let child = Arc::new(Mutex::new(Some(child)));

        let _ = tx.send(SessionEvent::StateChanged(SessionState::Connected));

        let reader_tx = tx.clone();
        let reader_state = Arc::clone(&state);
        let reader_child = Arc::clone(&child);

        std::thread::Builder::new()
            .name(format!("tc-pty-reader-{id}"))
            .spawn(move || {
                run_reader_loop(reader, reader_tx, reader_state, reader_child);
            })
            .map_err(CoreError::Io)?;

        Ok(Self {
            id,
            state,
            master: Arc::new(Mutex::new(Some(pair.master))),
            writer: Arc::new(Mutex::new(Some(writer))),
            child,
            events: Mutex::new(Some(rx)),
            tx,
        })
    }

    /// Spawn the user's default login shell (`$SHELL`, fallback `/bin/zsh`, with `-l`).
    pub fn spawn_default(cols: u16, rows: u16) -> CoreResult<Self> {
        Self::spawn(LocalPtyConfig::with_size(cols, rows))
    }

    /// Convenience helper to spawn a specific command with string slice arguments.
    pub fn spawn_command(program: &str, args: &[&str], cols: u16, rows: u16) -> CoreResult<Self> {
        let owned_args = args.iter().map(|s| (*s).to_string()).collect();
        Self::spawn(LocalPtyConfig::command(program, owned_args, cols, rows))
    }
}

fn run_reader_loop(
    mut reader: Box<dyn Read + Send>,
    tx: mpsc::UnboundedSender<SessionEvent>,
    state: Arc<RwLock<SessionState>>,
    child: Arc<Mutex<Option<Box<dyn Child + Send + Sync>>>>,
) {
    let mut buf = [0u8; READ_BUFFER_SIZE];

    loop {
        match reader.read(&mut buf) {
            Ok(0) => {
                debug!("PTY reader reached EOF");
                break;
            }
            Ok(n) => {
                if tx.send(SessionEvent::Output(buf[..n].to_vec())).is_err() {
                    debug!("PTY event receiver dropped; stopping reader thread");
                    break;
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => {
                // On macOS, EIO is commonly returned when the slave PTY closes.
                if err.raw_os_error() == Some(5) {
                    debug!("PTY reader received EIO (slave closed)");
                } else {
                    warn!(error = %err, "PTY reader error");
                }
                break;
            }
        }
    }

    let exit_code = child
        .lock()
        .ok()
        .and_then(|mut guard| guard.take())
        .and_then(|mut proc| proc.wait().ok())
        .map(|status| status.exit_code() as i32);

    if let Ok(mut guard) = state.write() {
        *guard = SessionState::Disconnected;
    }

    let _ = tx.send(SessionEvent::StateChanged(SessionState::Disconnected));
    let _ = tx.send(SessionEvent::Exited(exit_code));
}

#[async_trait]
impl SessionBackend for LocalPtyBackend {
    fn session_id(&self) -> SessionId {
        self.id
    }

    fn protocol(&self) -> Protocol {
        Protocol::Local
    }

    fn state(&self) -> SessionState {
        self.state
            .read()
            .map(|s| s.clone())
            .unwrap_or(SessionState::Disconnected)
    }

    async fn write(&self, data: &[u8]) -> CoreResult<()> {
        let mut guard = self
            .writer
            .lock()
            .map_err(|_| CoreError::Protocol("PTY writer lock poisoned".to_string()))?;
        let writer = guard.as_mut().ok_or(CoreError::NotConnected)?;
        writer.write_all(data)?;
        writer.flush()?;
        Ok(())
    }

    async fn resize(&self, cols: u16, rows: u16) -> CoreResult<()> {
        let guard = self
            .master
            .lock()
            .map_err(|_| CoreError::Protocol("PTY master lock poisoned".to_string()))?;
        let master = guard.as_ref().ok_or(CoreError::NotConnected)?;
        master
            .resize(PtySize {
                rows: rows.max(1),
                cols: cols.max(1),
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|e| CoreError::Protocol(format!("failed to resize PTY: {e}")))?;
        Ok(())
    }

    async fn close(&self) -> CoreResult<()> {
        if let Ok(mut guard) = self.writer.lock() {
            guard.take();
        }
        if let Ok(mut guard) = self.master.lock() {
            guard.take();
        }
        if let Ok(mut guard) = self.child.lock() {
            if let Some(mut child) = guard.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
        if let Ok(mut guard) = self.state.write() {
            if *guard != SessionState::Disconnected {
                *guard = SessionState::Disconnected;
                let _ = self
                    .tx
                    .send(SessionEvent::StateChanged(SessionState::Disconnected));
            }
        }
        Ok(())
    }

    fn take_events(&self) -> Option<mpsc::UnboundedReceiver<SessionEvent>> {
        self.events.lock().ok().and_then(|mut guard| guard.take())
    }
}
