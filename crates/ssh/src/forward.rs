use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};

use tc_core::{ForwardType, PortForwardRule};
use tokio::io::{copy_bidirectional, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tracing::{debug, warn};
use uuid::Uuid;

use crate::client::{RemoteForwardTarget, SshConnection};
use crate::error::{SshError, SshResult};

/// Live operational status of an SSH port forward tunnel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TunnelStatus {
    Active,
    Stopped,
    Error(String),
}

/// Snapshot of an active or stopped port forward tunnel for UI display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelInfo {
    pub id: Uuid,
    pub label: String,
    pub forward_type: ForwardType,
    pub bind_address: String,
    pub bind_port: u16,
    pub target_host: Option<String>,
    pub target_port: Option<u16>,
    pub status: TunnelStatus,
    pub active_connections: usize,
}

/// Parsed RFC 1928 SOCKS5 `CONNECT` request target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socks5Request {
    pub host: String,
    pub port: u16,
}

/// Parse an RFC 1928 SOCKS5 request buffer (`VER | CMD | RSV | ATYP | DST.ADDR | DST.PORT`).
///
/// Only `VER = 0x05` and `CMD = 0x01` (`CONNECT`) are supported.
/// Supports IPv4 (`0x01`), Domain (`0x03`), and IPv6 (`0x04`).
pub fn parse_socks5_request(buf: &[u8]) -> SshResult<Socks5Request> {
    if buf.len() < 4 {
        return Err(SshError::Socks5("truncated socks5 request header".into()));
    }
    if buf[0] != 0x05 {
        return Err(SshError::Socks5(format!(
            "unsupported socks version: {}",
            buf[0]
        )));
    }
    if buf[1] != 0x01 {
        return Err(SshError::Socks5(format!(
            "unsupported socks5 command: {} (only CONNECT is supported)",
            buf[1]
        )));
    }
    let atyp = buf[3];
    let (host, port_offset) = match atyp {
        0x01 => {
            // IPv4: 4 bytes + 2 bytes port
            if buf.len() < 4 + 4 + 2 {
                return Err(SshError::Socks5("truncated ipv4 socks5 request".into()));
            }
            let ip = Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]);
            (ip.to_string(), 8)
        }
        0x03 => {
            // Domain: 1 byte length + domain + 2 bytes port
            if buf.len() < 5 {
                return Err(SshError::Socks5("truncated domain length".into()));
            }
            let len = buf[4] as usize;
            if len == 0 || buf.len() < 5 + len + 2 {
                return Err(SshError::Socks5("invalid or truncated domain".into()));
            }
            let domain = std::str::from_utf8(&buf[5..5 + len])
                .map_err(|_| SshError::Socks5("non-utf8 domain name".into()))?;
            (domain.to_string(), 5 + len)
        }
        0x04 => {
            // IPv6: 16 bytes + 2 bytes port
            if buf.len() < 4 + 16 + 2 {
                return Err(SshError::Socks5("truncated ipv6 socks5 request".into()));
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[4..20]);
            let ip = Ipv6Addr::from(octets);
            (ip.to_string(), 20)
        }
        other => {
            return Err(SshError::Socks5(format!(
                "unsupported address type: 0x{other:02x}"
            )));
        }
    };

    let port = u16::from_be_bytes([buf[port_offset], buf[port_offset + 1]]);
    Ok(Socks5Request { host, port })
}

/// Handle to a single running port forwarding tunnel.
pub struct ActiveTunnel {
    id: Uuid,
    label: String,
    forward_type: ForwardType,
    bind_address: String,
    bind_port: u16,
    target_host: Option<String>,
    target_port: Option<u16>,
    status: Arc<RwLock<TunnelStatus>>,
    active_connections: Arc<AtomicUsize>,
    stop_tx: watch::Sender<bool>,
    remote_cleanup: Option<(Arc<SshConnection>, String, u16)>,
}

impl ActiveTunnel {
    pub fn id(&self) -> Uuid {
        self.id
    }

    pub fn info(&self) -> TunnelInfo {
        TunnelInfo {
            id: self.id,
            label: self.label.clone(),
            forward_type: self.forward_type,
            bind_address: self.bind_address.clone(),
            bind_port: self.bind_port,
            target_host: self.target_host.clone(),
            target_port: self.target_port,
            status: self.status.read().unwrap_or_else(|e| e.into_inner()).clone(),
            active_connections: self.active_connections.load(Ordering::Relaxed),
        }
    }

    /// Stop this tunnel and release its local listener or remote forward registration.
    pub fn stop(&self) {
        let _ = self.stop_tx.send(true);
        {
            let mut st = self.status.write().unwrap_or_else(|e| e.into_inner());
            *st = TunnelStatus::Stopped;
        }
        if let Some((conn, bind_addr, bind_port)) = &self.remote_cleanup {
            conn.unregister_remote_forward(bind_addr, *bind_port);
            let conn = conn.clone();
            let bind_addr = bind_addr.clone();
            let bind_port = *bind_port;
            tokio::spawn(async move {
                let _ = conn.cancel_tcpip_forward(&bind_addr, bind_port).await;
            });
        }
    }
}

/// Manages lifecycle and live metrics of Local (`-L`), Remote (`-R`), and Dynamic SOCKS5 (`-D`) tunnels.
#[derive(Default)]
pub struct PortForwardManager {
    tunnels: RwLock<HashMap<Uuid, ActiveTunnel>>,
}

impl PortForwardManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// Start a tunnel from a saved [`PortForwardRule`].
    pub async fn start_rule(
        &self,
        rule: &PortForwardRule,
        conn: Arc<SshConnection>,
    ) -> SshResult<Uuid> {
        match rule.forward_type {
            ForwardType::Local => {
                let target_host = rule
                    .target_host
                    .clone()
                    .ok_or_else(|| SshError::Forward("local forward requires target_host".into()))?;
                let target_port = rule
                    .target_port
                    .ok_or_else(|| SshError::Forward("local forward requires target_port".into()))?;
                self.start_local(
                    rule.id,
                    rule.label.clone(),
                    rule.bind_address.clone(),
                    rule.bind_port,
                    target_host,
                    target_port,
                    conn,
                )
                .await
            }
            ForwardType::Remote => {
                let target_host = rule.target_host.clone().ok_or_else(|| {
                    SshError::Forward("remote forward requires target_host".into())
                })?;
                let target_port = rule.target_port.ok_or_else(|| {
                    SshError::Forward("remote forward requires target_port".into())
                })?;
                self.start_remote(
                    rule.id,
                    rule.label.clone(),
                    rule.bind_address.clone(),
                    rule.bind_port,
                    target_host,
                    target_port,
                    conn,
                )
                .await
            }
            ForwardType::Dynamic => {
                self.start_dynamic(
                    rule.id,
                    rule.label.clone(),
                    rule.bind_address.clone(),
                    rule.bind_port,
                    conn,
                )
                .await
            }
        }
    }

    /// Start a Local (`-L`) port forward: binds locally and relays via `direct-tcpip`.
    #[allow(clippy::too_many_arguments)]
    pub async fn start_local(
        &self,
        id: Uuid,
        label: String,
        bind_address: String,
        bind_port: u16,
        target_host: String,
        target_port: u16,
        conn: Arc<SshConnection>,
    ) -> SshResult<Uuid> {
        let listener = TcpListener::bind((bind_address.as_str(), bind_port)).await?;
        let actual_port = listener.local_addr()?.port();

        let status = Arc::new(RwLock::new(TunnelStatus::Active));
        let active_connections = Arc::new(AtomicUsize::new(0));
        let (stop_tx, mut stop_rx) = watch::channel(false);

        let task_status = status.clone();
        let task_conns = active_connections.clone();
        let task_target_host = target_host.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((mut local_stream, peer_addr)) => {
                                let conn = conn.clone();
                                let target_host = task_target_host.clone();
                                let conns = task_conns.clone();
                                tokio::spawn(async move {
                                    conns.fetch_add(1, Ordering::Relaxed);
                                    match conn
                                        .open_direct_tcpip(
                                            &target_host,
                                            target_port,
                                            &peer_addr.ip().to_string(),
                                            peer_addr.port(),
                                        )
                                        .await
                                    {
                                        Ok(channel) => {
                                            let mut ssh_stream = channel.into_stream();
                                            if let Err(err) = copy_bidirectional(&mut local_stream, &mut ssh_stream).await {
                                                debug!("local forward relay ended: {err}");
                                            }
                                        }
                                        Err(err) => {
                                            warn!("local forward open_direct_tcpip failed: {err}");
                                        }
                                    }
                                    conns.fetch_sub(1, Ordering::Relaxed);
                                });
                            }
                            Err(err) => {
                                let mut st = task_status.write().unwrap_or_else(|e| e.into_inner());
                                *st = TunnelStatus::Error(err.to_string());
                                break;
                            }
                        }
                    }
                }
            }
        });

        let tunnel = ActiveTunnel {
            id,
            label,
            forward_type: ForwardType::Local,
            bind_address,
            bind_port: actual_port,
            target_host: Some(target_host),
            target_port: Some(target_port),
            status,
            active_connections,
            stop_tx,
            remote_cleanup: None,
        };
        self.insert(tunnel);
        Ok(id)
    }

    /// Start a Remote (`-R`) port forward: asks the SSH server to listen and forwards incoming channels locally.
    #[allow(clippy::too_many_arguments)]
    pub async fn start_remote(
        &self,
        id: Uuid,
        label: String,
        bind_address: String,
        bind_port: u16,
        target_host: String,
        target_port: u16,
        conn: Arc<SshConnection>,
    ) -> SshResult<Uuid> {
        let active_connections = Arc::new(AtomicUsize::new(0));
        let bound_port = conn.tcpip_forward(&bind_address, bind_port).await?;

        conn.register_remote_forward(
            bind_address.clone(),
            bound_port,
            RemoteForwardTarget {
                target_host: target_host.clone(),
                target_port,
                active_connections: active_connections.clone(),
            },
        );

        let (stop_tx, _stop_rx) = watch::channel(false);
        let tunnel = ActiveTunnel {
            id,
            label,
            forward_type: ForwardType::Remote,
            bind_address: bind_address.clone(),
            bind_port: bound_port,
            target_host: Some(target_host),
            target_port: Some(target_port),
            status: Arc::new(RwLock::new(TunnelStatus::Active)),
            active_connections,
            stop_tx,
            remote_cleanup: Some((conn, bind_address, bound_port)),
        };
        self.insert(tunnel);
        Ok(id)
    }

    /// Start a Dynamic SOCKS5 (`-D`) proxy: binds locally, speaks minimal RFC 1928 SOCKS5 (no-auth `CONNECT`),
    /// and relays each connection through `direct-tcpip`.
    pub async fn start_dynamic(
        &self,
        id: Uuid,
        label: String,
        bind_address: String,
        bind_port: u16,
        conn: Arc<SshConnection>,
    ) -> SshResult<Uuid> {
        let listener = TcpListener::bind((bind_address.as_str(), bind_port)).await?;
        let actual_port = listener.local_addr()?.port();

        let status = Arc::new(RwLock::new(TunnelStatus::Active));
        let active_connections = Arc::new(AtomicUsize::new(0));
        let (stop_tx, mut stop_rx) = watch::channel(false);

        let task_status = status.clone();
        let task_conns = active_connections.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, peer_addr)) => {
                                let conn = conn.clone();
                                let conns = task_conns.clone();
                                tokio::spawn(async move {
                                    conns.fetch_add(1, Ordering::Relaxed);
                                    if let Err(err) = handle_socks5_client(stream, peer_addr, conn).await {
                                        debug!("socks5 connection ended: {err}");
                                    }
                                    conns.fetch_sub(1, Ordering::Relaxed);
                                });
                            }
                            Err(err) => {
                                let mut st = task_status.write().unwrap_or_else(|e| e.into_inner());
                                *st = TunnelStatus::Error(err.to_string());
                                break;
                            }
                        }
                    }
                }
            }
        });

        let tunnel = ActiveTunnel {
            id,
            label,
            forward_type: ForwardType::Dynamic,
            bind_address,
            bind_port: actual_port,
            target_host: None,
            target_port: None,
            status,
            active_connections,
            stop_tx,
            remote_cleanup: None,
        };
        self.insert(tunnel);
        Ok(id)
    }

    fn insert(&self, tunnel: ActiveTunnel) {
        let mut map = self.tunnels.write().unwrap_or_else(|e| e.into_inner());
        if let Some(prev) = map.insert(tunnel.id, tunnel) {
            prev.stop();
        }
    }

    /// Stop a single tunnel by ID.
    pub fn stop(&self, id: Uuid) -> SshResult<()> {
        let map = self.tunnels.read().unwrap_or_else(|e| e.into_inner());
        if let Some(tunnel) = map.get(&id) {
            tunnel.stop();
            Ok(())
        } else {
            Err(SshError::Forward(format!("tunnel not found: {id}")))
        }
    }

    /// Stop and remove a tunnel by ID.
    pub fn remove(&self, id: Uuid) -> Option<TunnelInfo> {
        let mut map = self.tunnels.write().unwrap_or_else(|e| e.into_inner());
        map.remove(&id).map(|t| {
            t.stop();
            t.info()
        })
    }

    /// Stop all active tunnels.
    pub fn stop_all(&self) {
        let map = self.tunnels.read().unwrap_or_else(|e| e.into_inner());
        for tunnel in map.values() {
            tunnel.stop();
        }
    }

    /// List snapshots of all tracked tunnels.
    pub fn list(&self) -> Vec<TunnelInfo> {
        let map = self.tunnels.read().unwrap_or_else(|e| e.into_inner());
        map.values().map(ActiveTunnel::info).collect()
    }

    /// Get snapshot of a specific tunnel.
    pub fn get(&self, id: Uuid) -> Option<TunnelInfo> {
        let map = self.tunnels.read().unwrap_or_else(|e| e.into_inner());
        map.get(&id).map(ActiveTunnel::info)
    }
}

async fn handle_socks5_client(
    mut stream: TcpStream,
    peer_addr: std::net::SocketAddr,
    conn: Arc<SshConnection>,
) -> SshResult<()> {
    // 1. Greeting: VER (1) | NMETHODS (1) | METHODS (NMETHODS)
    let mut header = [0u8; 2];
    stream.read_exact(&mut header).await?;
    if header[0] != 0x05 {
        return Err(SshError::Socks5(format!(
            "unsupported socks version: {}",
            header[0]
        )));
    }
    let nmethods = header[1] as usize;
    let mut methods = vec![0u8; nmethods];
    stream.read_exact(&mut methods).await?;

    if !methods.contains(&0x00) {
        let _ = stream.write_all(&[0x05, 0xFF]).await;
        return Err(SshError::Socks5(
            "client does not support no-authentication method".into(),
        ));
    }
    // Reply: VER=5, METHOD=0x00 (NO AUTHENTICATION REQUIRED)
    stream.write_all(&[0x05, 0x00]).await?;

    // 2. Request: VER | CMD | RSV | ATYP | DST.ADDR | DST.PORT
    let mut req_head = [0u8; 4];
    stream.read_exact(&mut req_head).await?;

    let mut req_buf = Vec::with_capacity(32);
    req_buf.extend_from_slice(&req_head);

    match req_head[3] {
        0x01 => {
            let mut rest = [0u8; 6];
            stream.read_exact(&mut rest).await?;
            req_buf.extend_from_slice(&rest);
        }
        0x03 => {
            let mut len_buf = [0u8; 1];
            stream.read_exact(&mut len_buf).await?;
            req_buf.push(len_buf[0]);
            let mut rest = vec![0u8; len_buf[0] as usize + 2];
            stream.read_exact(&mut rest).await?;
            req_buf.extend_from_slice(&rest);
        }
        0x04 => {
            let mut rest = [0u8; 18];
            stream.read_exact(&mut rest).await?;
            req_buf.extend_from_slice(&rest);
        }
        other => {
            // Reply: Address type not supported (0x08)
            let _ = stream
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err(SshError::Socks5(format!(
                "unsupported address type: 0x{other:02x}"
            )));
        }
    }

    let req = match parse_socks5_request(&req_buf) {
        Ok(req) => req,
        Err(err) => {
            let _ = stream
                .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err(err);
        }
    };

    // 3. Open direct-tcpip channel over SSH
    let channel = match conn
        .open_direct_tcpip(
            &req.host,
            req.port,
            &peer_addr.ip().to_string(),
            peer_addr.port(),
        )
        .await
    {
        Ok(ch) => ch,
        Err(err) => {
            // Reply: General SOCKS server failure (0x01)
            let _ = stream
                .write_all(&[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err(err);
        }
    };

    // 4. Reply: Succeeded (0x00), bound 0.0.0.0:0
    stream
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;

    // 5. Bidirectional relay
    let mut ssh_stream = channel.into_stream();
    let _ = copy_bidirectional(&mut stream, &mut ssh_stream).await;
    Ok(())
}
