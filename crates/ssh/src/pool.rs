use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use tokio::sync::Mutex as AsyncMutex;
use uuid::Uuid;

use crate::client::{SshConnectConfig, SshConnection};
use crate::error::SshResult;

/// Thread-safe, `Clone`-able pool of authenticated SSH connections keyed by host UUID.
///
/// Uses a per-host async mutex so concurrent callers targeting the same `host_id`
/// never race to open duplicate SSH connections.
#[derive(Clone, Default)]
pub struct SshConnectionPool {
    connections: Arc<RwLock<HashMap<Uuid, Arc<SshConnection>>>>,
    connect_locks: Arc<RwLock<HashMap<Uuid, Arc<AsyncMutex<()>>>>>,
}

impl SshConnectionPool {
    /// Create a new empty connection pool.
    pub fn new() -> Self {
        Self::default()
    }

    /// Return an existing live connection for `host_id`, or establish a new one using `cfg`,
    /// cache it, and return it.
    pub async fn get_or_connect(
        &self,
        host_id: Uuid,
        cfg: SshConnectConfig,
    ) -> SshResult<Arc<SshConnection>> {
        if let Some(conn) = self.get_if_alive(host_id) {
            return Ok(conn);
        }

        let host_lock = self.host_lock(host_id);
        let _guard = host_lock.lock().await;

        // Re-check after acquiring the per-host lock in case another task just connected.
        if let Some(conn) = self.get_if_alive(host_id) {
            return Ok(conn);
        }

        let conn = Arc::new(SshConnection::connect(cfg).await?);
        self.insert(host_id, Arc::clone(&conn));
        Ok(conn)
    }

    /// Return the cached connection for `host_id` if present and still open.
    pub fn get_if_alive(&self, host_id: Uuid) -> Option<Arc<SshConnection>> {
        let map = self.connections.read().unwrap_or_else(|e| e.into_inner());
        map.get(&host_id)
            .filter(|conn| !conn.is_closed())
            .cloned()
    }

    /// Insert (or replace) a connection for `host_id`.
    pub fn insert(&self, host_id: Uuid, conn: Arc<SshConnection>) {
        let mut map = self.connections.write().unwrap_or_else(|e| e.into_inner());
        map.insert(host_id, conn);
    }

    /// Return `true` if `host_id` has a cached connection that is still open.
    pub fn is_connected(&self, host_id: Uuid) -> bool {
        self.get_if_alive(host_id).is_some()
    }

    /// Remove `host_id` from the pool without calling `disconnect()`.
    pub fn invalidate(&self, host_id: Uuid) {
        let mut map = self.connections.write().unwrap_or_else(|e| e.into_inner());
        map.remove(&host_id);
    }

    /// Remove `host_id` from the pool and gracefully disconnect it if present.
    pub async fn disconnect(&self, host_id: Uuid) {
        let conn = {
            let mut map = self.connections.write().unwrap_or_else(|e| e.into_inner());
            map.remove(&host_id)
        };
        if let Some(conn) = conn {
            let _ = conn.disconnect().await;
        }
    }

    /// Remove and gracefully disconnect all cached connections.
    pub async fn disconnect_all(&self) {
        let conns: Vec<Arc<SshConnection>> = {
            let mut map = self.connections.write().unwrap_or_else(|e| e.into_inner());
            map.drain().map(|(_, conn)| conn).collect()
        };
        for conn in conns {
            let _ = conn.disconnect().await;
        }
    }

    /// Return the number of currently open cached connections.
    pub fn active_count(&self) -> usize {
        let map = self.connections.read().unwrap_or_else(|e| e.into_inner());
        map.values().filter(|conn| !conn.is_closed()).count()
    }

    fn host_lock(&self, host_id: Uuid) -> Arc<AsyncMutex<()>> {
        {
            let locks = self.connect_locks.read().unwrap_or_else(|e| e.into_inner());
            if let Some(lock) = locks.get(&host_id) {
                return Arc::clone(lock);
            }
        }
        let mut locks = self
            .connect_locks
            .write()
            .unwrap_or_else(|e| e.into_inner());
        Arc::clone(
            locks
                .entry(host_id)
                .or_insert_with(|| Arc::new(AsyncMutex::new(()))),
        )
    }
}
