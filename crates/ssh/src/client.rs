use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use russh::client::{self, AuthResult, ChannelOpenHandle, KeyboardInteractiveAuthResponse};
use russh::keys::agent::client::AgentClient;
use russh::keys::agent::AgentIdentity;
use russh::keys::{PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{Channel, ChannelMsg, Disconnect};
use tc_core::{CoreError, CoreResult, Protocol, SessionBackend, SessionEvent, SessionId, SessionState};
use tokio::io::copy_bidirectional;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tracing::{debug, warn};

use crate::auth::{
    compute_public_key_fingerprint, KeyboardInteractivePrompt, KeyboardInteractiveRequest, SshAuth,
};
use crate::error::{SshError, SshResult};
use crate::known_hosts::{
    AcceptAllHostKeyVerifier, HostKeyChallenge, HostKeyDecision, HostKeyVerifier,
};

/// Target destination for an active remote port forwarding (`-R`) listener.
#[derive(Clone)]
pub struct RemoteForwardTarget {
    pub target_host: String,
    pub target_port: u16,
    pub active_connections: Arc<AtomicUsize>,
}

/// Shared registry mapping `(bind_address, bind_port)` to remote forward targets.
pub type RemoteForwardRegistry = Arc<RwLock<HashMap<(String, u16), RemoteForwardTarget>>>;

/// Configuration for establishing an SSH connection (with optional `ProxyJump` bastion chain).
#[derive(Clone)]
pub struct SshConnectConfig {
    pub hostname: String,
    pub port: u16,
    pub username: String,
    pub auth: SshAuth,
    pub jump_host: Option<Box<SshConnectConfig>>,
    pub keepalive_secs: Option<u32>,
    pub cols: u16,
    pub rows: u16,
    pub host_key_verifier: Option<Arc<dyn HostKeyVerifier>>,
}

impl SshConnectConfig {
    pub fn new(
        hostname: impl Into<String>,
        port: u16,
        username: impl Into<String>,
        auth: SshAuth,
    ) -> Self {
        Self {
            hostname: hostname.into(),
            port,
            username: username.into(),
            auth,
            jump_host: None,
            keepalive_secs: Some(30),
            cols: 80,
            rows: 24,
            host_key_verifier: None,
        }
    }

    pub fn with_jump_host(mut self, jump: SshConnectConfig) -> Self {
        self.jump_host = Some(Box::new(jump));
        self
    }

    pub fn with_keepalive(mut self, secs: Option<u32>) -> Self {
        self.keepalive_secs = secs;
        self
    }

    pub fn with_size(mut self, cols: u16, rows: u16) -> Self {
        self.cols = cols;
        self.rows = rows;
        self
    }

    pub fn with_host_key_verifier(mut self, verifier: Arc<dyn HostKeyVerifier>) -> Self {
        self.host_key_verifier = Some(verifier);
        self
    }
}

/// Internal `russh::client::Handler` implementation.
pub struct SshClientHandler {
    hostname: String,
    port: u16,
    verifier: Arc<dyn HostKeyVerifier>,
    remote_forwards: RemoteForwardRegistry,
}

impl client::Handler for SshClientHandler {
    type Error = SshError;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let pubkey = server_public_key.public_key();
        let key_type = pubkey.algorithm().as_str().to_string();
        let fingerprint = compute_public_key_fingerprint(&pubkey);
        let public_key = pubkey.to_openssh().unwrap_or_default();

        let challenge = HostKeyChallenge {
            hostname: self.hostname.clone(),
            port: self.port,
            key_type,
            fingerprint: fingerprint.clone(),
            public_key,
            previous_fingerprint: None,
        };

        match self.verifier.verify(challenge).await? {
            HostKeyDecision::AcceptOnce | HostKeyDecision::AcceptAndTrust => Ok(true),
            HostKeyDecision::Reject => Err(SshError::HostKeyRejected {
                hostname: self.hostname.clone(),
                port: self.port,
                fingerprint,
            }),
        }
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: Channel<client::Msg>,
        connected_address: &str,
        connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        let port = connected_port as u16;
        let target = {
            let map = self.remote_forwards.read().unwrap_or_else(|e| e.into_inner());
            map.get(&(connected_address.to_string(), port))
                .or_else(|| map.get(&("".to_string(), port)))
                .or_else(|| map.get(&("0.0.0.0".to_string(), port)))
                .or_else(|| map.get(&("127.0.0.1".to_string(), port)))
                .or_else(|| map.get(&("localhost".to_string(), port)))
                .cloned()
        };

        let Some(target) = target else {
            warn!(
                "rejected unexpected remote forwarded-tcpip channel on {}:{}",
                connected_address, port
            );
            let _ = reply
                .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        };

        reply.accept().await;

        tokio::spawn(async move {
            target.active_connections.fetch_add(1, Ordering::Relaxed);
            let addr = format!("{}:{}", target.target_host, target.target_port);
            match TcpStream::connect(&addr).await {
                Ok(mut local_stream) => {
                    let mut ssh_stream = channel.into_stream();
                    if let Err(err) = copy_bidirectional(&mut ssh_stream, &mut local_stream).await {
                        debug!("remote forward relay ended ({addr}): {err}");
                    }
                }
                Err(err) => {
                    warn!("remote forward failed to connect to {addr}: {err}");
                    let _ = channel.close().await;
                }
            }
            target.active_connections.fetch_sub(1, Ordering::Relaxed);
        });

        Ok(())
    }
}

/// An authenticated SSH connection capable of opening shells, SFTP subsystems,
/// executing commands, and managing port forwards.
pub struct SshConnection {
    handle: Arc<client::Handle<SshClientHandler>>,
    _jump_connection: Option<Box<SshConnection>>,
    remote_forwards: RemoteForwardRegistry,
    hostname: String,
    port: u16,
    username: String,
}

impl SshConnection {
    /// Connect and authenticate to the target SSH server, recursively chaining
    /// through any configured `jump_host` (`ProxyJump`) bastions.
    pub async fn connect(config: SshConnectConfig) -> SshResult<Self> {
        if config.hostname.trim().is_empty() {
            return Err(SshError::InvalidConfig("hostname cannot be empty".into()));
        }
        if config.username.trim().is_empty() {
            return Err(SshError::InvalidConfig("username cannot be empty".into()));
        }

        let mut russh_cfg = client::Config::default();
        russh_cfg.keepalive_interval = config
            .keepalive_secs
            .filter(|&s| s > 0)
            .map(|s| Duration::from_secs(u64::from(s)));
        russh_cfg.keepalive_max = 3;
        let russh_cfg = Arc::new(russh_cfg);

        let remote_forwards: RemoteForwardRegistry = Arc::new(RwLock::new(HashMap::new()));
        let verifier = config
            .host_key_verifier
            .clone()
            .unwrap_or_else(|| Arc::new(AcceptAllHostKeyVerifier));

        let handler = SshClientHandler {
            hostname: config.hostname.clone(),
            port: config.port,
            verifier,
            remote_forwards: remote_forwards.clone(),
        };

        let (mut handle, jump_connection) = if let Some(jump_cfg) = config.jump_host {
            let jump = Box::pin(Self::connect(*jump_cfg)).await?;
            let tunnel = jump
                .open_direct_tcpip(&config.hostname, config.port, "127.0.0.1", 0)
                .await?;
            let handle =
                client::connect_stream(russh_cfg, tunnel.into_stream(), handler).await?;
            (handle, Some(Box::new(jump)))
        } else {
            let handle =
                client::connect(russh_cfg, (config.hostname.as_str(), config.port), handler)
                    .await?;
            (handle, None)
        };

        authenticate(&mut handle, &config.username, &config.auth).await?;

        Ok(Self {
            handle: Arc::new(handle),
            _jump_connection: jump_connection,
            remote_forwards,
            hostname: config.hostname,
            port: config.port,
            username: config.username,
        })
    }

    pub fn hostname(&self) -> &str {
        &self.hostname
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn username(&self) -> &str {
        &self.username
    }

    pub fn is_closed(&self) -> bool {
        self.handle.is_closed()
    }

    /// Open an interactive PTY (`xterm-256color`) shell session implementing [`SessionBackend`].
    pub async fn open_shell(&self, cols: u16, rows: u16) -> SshResult<SshSessionBackend> {
        let channel = self.handle.channel_open_session().await?;
        channel
            .request_pty(false, "xterm-256color", cols as u32, rows as u32, 0, 0, &[])
            .await?;
        channel.request_shell(true).await?;

        Ok(SshSessionBackend::new(channel))
    }

    /// Open a new SSH channel with the `"sftp"` subsystem requested (for `tc-sftp`).
    pub async fn open_sftp_channel(&self) -> SshResult<Channel<client::Msg>> {
        let channel = self.handle.channel_open_session().await?;
        channel.request_subsystem(true, "sftp").await?;
        Ok(channel)
    }

    /// Execute a single non-interactive command and return its combined UTF-8 output.
    /// Useful for Mosh bootstrap (`mosh-server new`), remote probing, etc.
    pub async fn exec_command(&self, cmd: &str) -> SshResult<String> {
        let mut channel = self.handle.channel_open_session().await?;
        channel.exec(true, cmd.as_bytes().to_vec()).await?;

        let mut output = Vec::new();
        while let Some(msg) = channel.wait().await {
            match msg {
                ChannelMsg::Data { data } => output.extend_from_slice(&data),
                ChannelMsg::ExtendedData { data, .. } => output.extend_from_slice(&data),
                ChannelMsg::Eof | ChannelMsg::Close => break,
                _ => {}
            }
        }
        let _ = channel.close().await;

        Ok(String::from_utf8_lossy(&output).into_owned())
    }

    /// Execute a single non-interactive command with optional stdin payload,
    /// returning `(stdout, stderr, exit_code)`.
    pub async fn exec_with_stdin(
        &self,
        cmd: &str,
        stdin_data: Option<&[u8]>,
    ) -> SshResult<(Vec<u8>, Vec<u8>, Option<u32>)> {
        let mut channel = self.handle.channel_open_session().await?;
        channel.exec(true, cmd.as_bytes().to_vec()).await?;

        if let Some(bytes) = stdin_data {
            if !bytes.is_empty() {
                channel.data(bytes).await?;
            }
            channel.eof().await?;
        }

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut exit_code = None;

        while let Some(msg) = channel.wait().await {
            match msg {
                ChannelMsg::Data { data } => stdout.extend_from_slice(&data),
                ChannelMsg::ExtendedData { data, ext: 1 } => stderr.extend_from_slice(&data),
                ChannelMsg::ExitStatus { exit_status } => exit_code = Some(exit_status),
                ChannelMsg::Close => break,
                _ => {}
            }
        }
        let _ = channel.close().await;

        Ok((stdout, stderr, exit_code))
    }

    /// Open a `direct-tcpip` forwarding channel (`-L` / SOCKS5 / ProxyJump).
    pub async fn open_direct_tcpip(
        &self,
        target_host: &str,
        target_port: u16,
        originator_host: &str,
        originator_port: u16,
    ) -> SshResult<Channel<client::Msg>> {
        let channel = self
            .handle
            .channel_open_direct_tcpip(
                target_host,
                u32::from(target_port),
                originator_host,
                u32::from(originator_port),
            )
            .await?;
        Ok(channel)
    }

    /// Request the remote SSH server to listen for forwarded TCP connections (`-R`).
    /// Returns the actual bound port (important when `bind_port == 0`).
    pub async fn tcpip_forward(&self, bind_address: &str, bind_port: u16) -> SshResult<u16> {
        let bound = self
            .handle
            .tcpip_forward(bind_address, u32::from(bind_port))
            .await?;
        Ok(if bound == 0 { bind_port } else { bound as u16 })
    }

    /// Cancel a previously requested remote TCP port forward (`-R`).
    pub async fn cancel_tcpip_forward(&self, bind_address: &str, bind_port: u16) -> SshResult<()> {
        self.handle
            .cancel_tcpip_forward(bind_address, u32::from(bind_port))
            .await?;
        Ok(())
    }

    /// Register a local target for incoming remote forwarded connections (`-R`).
    pub(crate) fn register_remote_forward(
        &self,
        bind_address: String,
        bind_port: u16,
        target: RemoteForwardTarget,
    ) {
        let mut map = self
            .remote_forwards
            .write()
            .unwrap_or_else(|e| e.into_inner());
        map.insert((bind_address, bind_port), target);
    }

    /// Unregister a remote forward target.
    pub(crate) fn unregister_remote_forward(&self, bind_address: &str, bind_port: u16) {
        let mut map = self
            .remote_forwards
            .write()
            .unwrap_or_else(|e| e.into_inner());
        map.remove(&(bind_address.to_string(), bind_port));
    }

    /// Gracefully disconnect the SSH session.
    pub async fn disconnect(&self) -> SshResult<()> {
        self.handle
            .disconnect(Disconnect::ByApplication, "client disconnect", "en")
            .await?;
        Ok(())
    }
}

async fn authenticate(
    handle: &mut client::Handle<SshClientHandler>,
    username: &str,
    auth: &SshAuth,
) -> SshResult<()> {
    match auth {
        SshAuth::Password(password) => {
            let res = handle
                .authenticate_password(username, password.expose_secret())
                .await?;
            ensure_auth_success(res, "password authentication rejected")
        }
        SshAuth::PrivateKey { pem, passphrase } => {
            let key = russh::keys::decode_secret_key(
                pem.expose_secret(),
                passphrase.as_ref().map(|p| p.expose_secret()),
            )?;
            let hash_alg = if key.algorithm().is_rsa() {
                handle.best_supported_rsa_hash().await?.flatten()
            } else {
                None
            };
            let key_with_hash = PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg);
            let res = handle.authenticate_publickey(username, key_with_hash).await?;
            ensure_auth_success(res, "public key authentication rejected")
        }
        SshAuth::Agent => {
            let mut agent = AgentClient::connect_env()
                .await
                .map_err(|e| SshError::Agent(e.to_string()))?;
            let identities = agent
                .request_identities()
                .await
                .map_err(|e| SshError::Agent(e.to_string()))?;
            if identities.is_empty() {
                return Err(SshError::AuthFailed(
                    "ssh-agent has no loaded identities".into(),
                ));
            }
            let rsa_hash = handle.best_supported_rsa_hash().await?.flatten();
            for identity in identities {
                let res = match identity {
                    AgentIdentity::PublicKey { key, .. } => {
                        let hash_alg = if key.algorithm().is_rsa() {
                            rsa_hash
                        } else {
                            None
                        };
                        handle
                            .authenticate_publickey_with(username, key, hash_alg, &mut agent)
                            .await
                            .map_err(|e| SshError::Agent(e.to_string()))?
                    }
                    AgentIdentity::Certificate { certificate, .. } => {
                        let hash_alg = if certificate.public_key().algorithm().is_rsa() {
                            rsa_hash
                        } else {
                            None
                        };
                        handle
                            .authenticate_certificate_with(
                                username,
                                certificate,
                                hash_alg,
                                &mut agent,
                            )
                            .await
                            .map_err(|e| SshError::Agent(e.to_string()))?
                    }
                };
                if res.success() {
                    return Ok(());
                }
            }
            Err(SshError::AuthFailed(
                "no identity in ssh-agent was accepted by server".into(),
            ))
        }
        SshAuth::KeyboardInteractive { callback } => {
            let mut response = handle
                .authenticate_keyboard_interactive_start(username, None)
                .await?;
            loop {
                match response {
                    KeyboardInteractiveAuthResponse::Success => return Ok(()),
                    KeyboardInteractiveAuthResponse::Failure { .. } => {
                        return Err(SshError::AuthFailed(
                            "keyboard-interactive authentication rejected".into(),
                        ));
                    }
                    KeyboardInteractiveAuthResponse::InfoRequest {
                        name,
                        instructions,
                        prompts,
                    } => {
                        let req = KeyboardInteractiveRequest {
                            name,
                            instructions,
                            prompts: prompts
                                .into_iter()
                                .map(|p| KeyboardInteractivePrompt {
                                    prompt: p.prompt,
                                    echo: p.echo,
                                })
                                .collect(),
                        };
                        let Some(answers) = (callback)(req).await else {
                            return Err(SshError::AuthFailed(
                                "keyboard-interactive authentication cancelled".into(),
                            ));
                        };
                        response = handle
                            .authenticate_keyboard_interactive_respond(answers)
                            .await?;
                    }
                }
            }
        }
    }
}

fn ensure_auth_success(res: AuthResult, msg: &str) -> SshResult<()> {
    if res.success() {
        Ok(())
    } else {
        Err(SshError::AuthFailed(msg.to_string()))
    }
}

enum ShellCommand {
    Write(Vec<u8>),
    Resize(u16, u16),
    Close,
}

/// Interactive SSH shell session implementing [`tc_core::SessionBackend`].
pub struct SshSessionBackend {
    id: SessionId,
    state: Arc<RwLock<SessionState>>,
    cmd_tx: mpsc::UnboundedSender<ShellCommand>,
    events_rx: Mutex<Option<mpsc::UnboundedReceiver<SessionEvent>>>,
}

impl SshSessionBackend {
    fn new(mut channel: Channel<client::Msg>) -> Self {
        let id = SessionId::new();
        let state = Arc::new(RwLock::new(SessionState::Connected));
        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<ShellCommand>();
        let (event_tx, event_rx) = mpsc::unbounded_channel::<SessionEvent>();

        let _ = event_tx.send(SessionEvent::StateChanged(SessionState::Connected));
        let task_state = state.clone();

        tokio::spawn(async move {
            let mut exit_code: Option<i32> = None;

            loop {
                tokio::select! {
                    msg = channel.wait() => {
                        match msg {
                            Some(ChannelMsg::Data { data }) => {
                                let _ = event_tx.send(SessionEvent::Output(data.to_vec()));
                            }
                            Some(ChannelMsg::ExtendedData { data, .. }) => {
                                let _ = event_tx.send(SessionEvent::Output(data.to_vec()));
                            }
                            Some(ChannelMsg::ExitStatus { exit_status }) => {
                                exit_code = Some(exit_status as i32);
                            }
                            Some(ChannelMsg::Eof | ChannelMsg::Close) | None => {
                                break;
                            }
                            _ => {}
                        }
                    }
                    cmd = cmd_rx.recv() => {
                        match cmd {
                            Some(ShellCommand::Write(bytes)) => {
                                if let Err(err) = channel.data(&bytes[..]).await {
                                    warn!("ssh shell write failed: {err}");
                                    break;
                                }
                            }
                            Some(ShellCommand::Resize(cols, rows)) => {
                                if let Err(err) = channel.window_change(cols as u32, rows as u32, 0, 0).await {
                                    warn!("ssh shell resize failed: {err}");
                                }
                            }
                            Some(ShellCommand::Close) | None => {
                                let _ = channel.eof().await;
                                let _ = channel.close().await;
                                break;
                            }
                        }
                    }
                }
            }

            {
                let mut guard = task_state.write().unwrap_or_else(|e| e.into_inner());
                *guard = SessionState::Disconnected;
            }
            let _ = event_tx.send(SessionEvent::StateChanged(SessionState::Disconnected));
            let _ = event_tx.send(SessionEvent::Exited(exit_code));
        });

        Self {
            id,
            state,
            cmd_tx,
            events_rx: Mutex::new(Some(event_rx)),
        }
    }
}

#[async_trait]
impl SessionBackend for SshSessionBackend {
    fn session_id(&self) -> SessionId {
        self.id
    }

    fn protocol(&self) -> Protocol {
        Protocol::Ssh
    }

    fn state(&self) -> SessionState {
        self.state.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    async fn write(&self, data: &[u8]) -> CoreResult<()> {
        self.cmd_tx
            .send(ShellCommand::Write(data.to_vec()))
            .map_err(|_| CoreError::NotConnected)
    }

    async fn resize(&self, cols: u16, rows: u16) -> CoreResult<()> {
        self.cmd_tx
            .send(ShellCommand::Resize(cols, rows))
            .map_err(|_| CoreError::NotConnected)
    }

    async fn close(&self) -> CoreResult<()> {
        let _ = self.cmd_tx.send(ShellCommand::Close);
        Ok(())
    }

    fn take_events(&self) -> Option<mpsc::UnboundedReceiver<SessionEvent>> {
        self.events_rx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
    }
}
