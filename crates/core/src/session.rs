use std::fmt;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::models::Protocol;

/// Unique identifier for an active terminal or protocol session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SessionId(Uuid);

impl SessionId {
    pub fn new() -> Self {
        Self(Uuid::now_v7())
    }

    pub fn from_uuid(id: Uuid) -> Self {
        Self(id)
    }

    pub fn as_uuid(&self) -> Uuid {
        self.0
    }
}

impl Default for SessionId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Lifecycle state for a `SessionBackend`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SessionState {
    Connecting,
    Connected,
    Disconnected,
    Failed(String),
}

/// Lightweight target description used when opening a new session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionTarget {
    pub label: String,
    pub protocol: Protocol,
    pub hostname: Option<String>,
    pub port: Option<u16>,
    pub username: Option<String>,
}

/// Asynchronous events emitted by a `SessionBackend` toward the terminal UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionEvent {
    Output(Vec<u8>),
    StateChanged(SessionState),
    TitleChanged(String),
    Exited(Option<i32>),
}

/// Shared error type for core domain and session operations.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("session not connected")]
    NotConnected,

    #[error("invalid session target: {0}")]
    InvalidTarget(String),

    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    #[error("protocol error: {0}")]
    Protocol(String),

    #[error("not implemented: {0}")]
    NotImplemented(&'static str),
}

pub type CoreResult<T> = Result<T, CoreError>;

/// Common interface implemented by Local PTY, SSH, Mosh, Serial, and Telnet backends.
#[async_trait]
pub trait SessionBackend: Send + Sync {
    fn session_id(&self) -> SessionId;
    fn protocol(&self) -> Protocol;
    fn state(&self) -> SessionState;

    async fn write(&self, data: &[u8]) -> CoreResult<()>;
    async fn resize(&self, cols: u16, rows: u16) -> CoreResult<()>;
    async fn close(&self) -> CoreResult<()>;

    /// Take ownership of the single-consumer event stream for this session.
    /// Returns `None` if the stream has already been taken.
    fn take_events(&self) -> Option<mpsc::UnboundedReceiver<SessionEvent>>;
}
