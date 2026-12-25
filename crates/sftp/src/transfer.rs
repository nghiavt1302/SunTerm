use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{watch, Notify};
use uuid::Uuid;

use crate::provider::{FileSystemProvider, SftpError};

const CHUNK_SIZE: usize = 64 * 1024;

/// Direction of a file transfer between two panes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferDirection {
    Upload,
    Download,
    RemoteToRemote,
    LocalToLocal,
}

/// Lifecycle state of a queued transfer item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferStatus {
    Queued,
    InProgress,
    Paused,
    Completed,
    Cancelled,
    Failed(String),
}

impl TransferStatus {
    pub fn is_finished(&self) -> bool {
        matches!(self, Self::Completed | Self::Cancelled | Self::Failed(_))
    }
}

/// Snapshot of a single file transfer item for UI progress display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferItem {
    pub id: Uuid,
    pub direction: TransferDirection,
    pub source_name: String,
    pub source_path: String,
    pub dest_path: String,
    pub bytes_transferred: u64,
    pub total_bytes: u64,
    pub bytes_per_sec: u64,
    pub status: TransferStatus,
}

impl TransferItem {
    /// Progress ratio in `[0.0, 1.0]`.
    pub fn progress(&self) -> f32 {
        if self.total_bytes == 0 {
            if self.status == TransferStatus::Completed {
                1.0
            } else {
                0.0
            }
        } else {
            (self.bytes_transferred as f64 / self.total_bytes as f64).clamp(0.0, 1.0) as f32
        }
    }
}

struct TransferRecord {
    item: TransferItem,
    cancelled: Arc<AtomicBool>,
    pause_tx: watch::Sender<bool>,
    done: Arc<Notify>,
}

/// Asynchronous file transfer queue supporting streaming copies between ANY two
/// [`FileSystemProvider`] instances (`Local <-> Remote`, `Remote A <-> Remote B`, `Local <-> Local`).
#[derive(Clone, Default)]
pub struct TransferQueue {
    inner: Arc<RwLock<QueueInner>>,
    rate_limit: Arc<AtomicU64>,
}

#[derive(Default)]
struct QueueInner {
    order: Vec<Uuid>,
    records: HashMap<Uuid, TransferRecord>,
}

impl TransferQueue {
    pub fn new() -> Self {
        Self::default()
    }

    /// Enqueue and immediately start streaming a file from `source:source_path` to `dest:dest_path`.
    pub fn enqueue(
        &self,
        direction: TransferDirection,
        source: Arc<dyn FileSystemProvider>,
        source_path: impl Into<String>,
        dest: Arc<dyn FileSystemProvider>,
        dest_path: impl Into<String>,
    ) -> Uuid {
        let id = Uuid::now_v7();
        let source_path = source_path.into();
        let dest_path = dest_path.into();
        let source_name = source_path
            .rsplit(['/', '\\'])
            .find(|s| !s.is_empty())
            .unwrap_or(&source_path)
            .to_string();

        let cancelled = Arc::new(AtomicBool::new(false));
        let (pause_tx, pause_rx) = watch::channel(false);
        let done = Arc::new(Notify::new());

        let item = TransferItem {
            id,
            direction,
            source_name,
            source_path: source_path.clone(),
            dest_path: dest_path.clone(),
            bytes_transferred: 0,
            total_bytes: 0,
            bytes_per_sec: 0,
            status: TransferStatus::Queued,
        };

        {
            let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
            guard.order.push(id);
            guard.records.insert(
                id,
                TransferRecord {
                    item,
                    cancelled: cancelled.clone(),
                    pause_tx,
                    done: done.clone(),
                },
            );
        }

        let inner = self.inner.clone();
        let rate_limit = self.rate_limit.clone();
        tokio::spawn(async move {
            let result = run_transfer(
                id,
                &inner,
                source,
                &source_path,
                dest,
                &dest_path,
                &cancelled,
                pause_rx,
                &rate_limit,
            )
            .await;

            {
                let mut guard = inner.write().unwrap_or_else(|e| e.into_inner());
                if let Some(rec) = guard.records.get_mut(&id) {
                    rec.item.bytes_per_sec = 0;
                    rec.item.status = match result {
                        Ok(()) => TransferStatus::Completed,
                        Err(SftpError::Cancelled) => TransferStatus::Cancelled,
                        Err(err) => TransferStatus::Failed(err.to_string()),
                    };
                }
            }
            done.notify_waiters();
        });

        id
    }

    /// Pause an in-flight or queued transfer.
    pub fn pause(&self, id: Uuid) {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if let Some(rec) = guard.records.get_mut(&id) {
            let _ = rec.pause_tx.send(true);
            if matches!(
                rec.item.status,
                TransferStatus::InProgress | TransferStatus::Queued
            ) {
                rec.item.status = TransferStatus::Paused;
                rec.item.bytes_per_sec = 0;
            }
        }
    }

    /// Resume a previously paused transfer.
    pub fn resume(&self, id: Uuid) {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if let Some(rec) = guard.records.get_mut(&id) {
            let _ = rec.pause_tx.send(false);
            if rec.item.status == TransferStatus::Paused {
                rec.item.status = TransferStatus::InProgress;
            }
        }
    }

    /// Set the global per-transfer bandwidth limit in bytes/sec (`None` = unlimited).
    pub fn set_rate_limit(&self, bytes_per_sec: Option<u64>) {
        self.rate_limit
            .store(bytes_per_sec.unwrap_or(0), Ordering::Relaxed);
    }

    /// Return the current bandwidth limit in bytes/sec (`None` = unlimited).
    pub fn rate_limit(&self) -> Option<u64> {
        let v = self.rate_limit.load(Ordering::Relaxed);
        if v == 0 {
            None
        } else {
            Some(v)
        }
    }

    /// Request cancellation of an in-flight or queued transfer.
    pub fn cancel(&self, id: Uuid) -> bool {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if let Some(rec) = guard.records.get_mut(&id) {
            rec.cancelled.store(true, Ordering::SeqCst);
            if !rec.item.status.is_finished() {
                rec.item.status = TransferStatus::Cancelled;
                rec.item.bytes_per_sec = 0;
            }
            true
        } else {
            false
        }
    }

    /// Return a snapshot of all transfer items in insertion order.
    pub fn list(&self) -> Vec<TransferItem> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        guard
            .order
            .iter()
            .filter_map(|id| guard.records.get(id).map(|r| r.item.clone()))
            .collect()
    }

    /// Return a snapshot of a single transfer item.
    pub fn get(&self, id: Uuid) -> Option<TransferItem> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        guard.records.get(&id).map(|r| r.item.clone())
    }

    /// Wait until a transfer reaches a finished state (`Completed`, `Cancelled`, or `Failed`).
    pub async fn wait_for(&self, id: Uuid) -> Option<TransferItem> {
        let done = {
            let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
            let rec = guard.records.get(&id)?;
            if rec.item.status.is_finished() {
                return Some(rec.item.clone());
            }
            rec.done.clone()
        };
        done.notified().await;
        self.get(id)
    }

    /// Remove all completed, cancelled, and failed items from the queue.
    pub fn clear_finished(&self) {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let records = &mut guard.records;
        let finished_ids: Vec<Uuid> = records
            .iter()
            .filter(|(_, r)| r.item.status.is_finished())
            .map(|(id, _)| *id)
            .collect();
        for id in &finished_ids {
            records.remove(id);
        }
        guard.order.retain(|id| !finished_ids.contains(id));
    }
}

async fn wait_if_paused(
    id: Uuid,
    inner: &Arc<RwLock<QueueInner>>,
    cancelled: &AtomicBool,
    pause_rx: &mut watch::Receiver<bool>,
) -> Result<(), SftpError> {
    if !*pause_rx.borrow() {
        return Ok(());
    }
    {
        let mut guard = inner.write().unwrap_or_else(|e| e.into_inner());
        if let Some(rec) = guard.records.get_mut(&id) {
            if !rec.item.status.is_finished() {
                rec.item.status = TransferStatus::Paused;
                rec.item.bytes_per_sec = 0;
            }
        }
    }
    while *pause_rx.borrow() {
        if cancelled.load(Ordering::SeqCst) {
            return Err(SftpError::Cancelled);
        }
        tokio::select! {
            res = pause_rx.changed() => {
                if res.is_err() {
                    break;
                }
            }
            _ = tokio::time::sleep(Duration::from_millis(100)) => {
                if cancelled.load(Ordering::SeqCst) {
                    return Err(SftpError::Cancelled);
                }
            }
        }
    }
    if cancelled.load(Ordering::SeqCst) {
        return Err(SftpError::Cancelled);
    }
    {
        let mut guard = inner.write().unwrap_or_else(|e| e.into_inner());
        if let Some(rec) = guard.records.get_mut(&id) {
            if rec.item.status == TransferStatus::Paused {
                rec.item.status = TransferStatus::InProgress;
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_transfer(
    id: Uuid,
    inner: &Arc<RwLock<QueueInner>>,
    source: Arc<dyn FileSystemProvider>,
    source_path: &str,
    dest: Arc<dyn FileSystemProvider>,
    dest_path: &str,
    cancelled: &AtomicBool,
    mut pause_rx: watch::Receiver<bool>,
    rate_limit: &AtomicU64,
) -> Result<(), SftpError> {
    if cancelled.load(Ordering::SeqCst) {
        return Err(SftpError::Cancelled);
    }

    let total_bytes = source.stat(source_path).await.map(|e| e.size).unwrap_or(0);
    {
        let mut guard = inner.write().unwrap_or_else(|e| e.into_inner());
        if let Some(rec) = guard.records.get_mut(&id) {
            rec.item.total_bytes = total_bytes;
            if rec.item.status == TransferStatus::Queued {
                rec.item.status = if *pause_rx.borrow() {
                    TransferStatus::Paused
                } else {
                    TransferStatus::InProgress
                };
            }
        }
    }

    wait_if_paused(id, inner, cancelled, &mut pause_rx).await?;

    let mut reader = source.open_read(source_path).await?;
    let mut writer = dest.open_write(dest_path).await?;
    let mut buf = vec![0u8; CHUNK_SIZE];
    let mut transferred: u64 = 0;
    let mut smoothed_bps: u64 = 0;

    loop {
        if cancelled.load(Ordering::SeqCst) {
            return Err(SftpError::Cancelled);
        }

        wait_if_paused(id, inner, cancelled, &mut pause_rx).await?;

        let chunk_start = Instant::now();
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }

        if cancelled.load(Ordering::SeqCst) {
            return Err(SftpError::Cancelled);
        }

        writer.write_all(&buf[..n]).await?;
        transferred += n as u64;

        if cancelled.load(Ordering::SeqCst) {
            return Err(SftpError::Cancelled);
        }

        let limit = rate_limit.load(Ordering::Relaxed);
        if limit > 0 {
            let min_duration = Duration::from_secs_f64(n as f64 / limit as f64);
            let chunk_elapsed = chunk_start.elapsed();
            if let Some(mut remaining) = min_duration.checked_sub(chunk_elapsed) {
                while !remaining.is_zero() {
                    if cancelled.load(Ordering::SeqCst) {
                        return Err(SftpError::Cancelled);
                    }
                    if *pause_rx.borrow() {
                        break;
                    }
                    let step = remaining.min(Duration::from_millis(50));
                    tokio::time::sleep(step).await;
                    remaining = remaining.saturating_sub(step);
                }
            }
        }

        let total_chunk_secs = chunk_start.elapsed().as_secs_f64().max(1e-6);
        let instant_bps = (n as f64 / total_chunk_secs) as u64;
        smoothed_bps = if smoothed_bps == 0 {
            instant_bps
        } else {
            (smoothed_bps * 7 + instant_bps * 3) / 10
        };

        let mut guard = inner.write().unwrap_or_else(|e| e.into_inner());
        if let Some(rec) = guard.records.get_mut(&id) {
            rec.item.bytes_transferred = transferred;
            rec.item.bytes_per_sec = smoothed_bps;
            if rec.item.total_bytes < transferred {
                rec.item.total_bytes = transferred;
            }
        }
    }

    writer.flush().await?;
    let _ = writer.shutdown().await;
    Ok(())
}
