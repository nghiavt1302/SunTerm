use tc_core::CoreError;
use thiserror::Error;

/// Error type for SSH connections, authentication, host key verification, and tunneling.
#[derive(Debug, Error)]
pub enum SshError {
    #[error("ssh protocol error: {0}")]
    Russh(#[from] russh::Error),

    #[error("ssh key error: {0}")]
    Key(#[from] russh::keys::Error),

    #[error("ssh key encoding error: {0}")]
    SshKey(#[from] russh::keys::ssh_key::Error),

    #[error("vault error: {0}")]
    Vault(#[from] tc_vault::VaultError),

    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    #[error("authentication failed: {0}")]
    AuthFailed(String),

    #[error("host key rejected for {hostname}:{port} ({fingerprint})")]
    HostKeyRejected {
        hostname: String,
        port: u16,
        fingerprint: String,
    },

    #[error("host key changed for {hostname}:{port}: expected {expected}, got {actual}")]
    HostKeyChanged {
        hostname: String,
        port: u16,
        expected: String,
        actual: String,
    },

    #[error("ssh agent error: {0}")]
    Agent(String),

    #[error("ssh channel error: {0}")]
    Channel(String),

    #[error("port forward error: {0}")]
    Forward(String),

    #[error("socks5 error: {0}")]
    Socks5(String),

    #[error("invalid ssh configuration: {0}")]
    InvalidConfig(String),

    #[error("ssh connection closed")]
    Disconnected,
}

pub type SshResult<T> = Result<T, SshError>;

impl From<SshError> for CoreError {
    fn from(err: SshError) -> Self {
        match err {
            SshError::Io(io_err) => CoreError::Io(io_err),
            SshError::Disconnected => CoreError::NotConnected,
            other => CoreError::Protocol(other.to_string()),
        }
    }
}
