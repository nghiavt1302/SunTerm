use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use chrono::Utc;
use sha2::{Digest, Sha256};
use tc_core::LocalEditor;
use tokio::sync::oneshot;
use tracing::{debug, warn};
use uuid::Uuid;

use crate::provider::{FileSystemProvider, SftpError, SftpResult};

const POLL_INTERVAL: Duration = Duration::from_millis(500);
const DEBOUNCE_DELAY: Duration = Duration::from_millis(300);

/// Lifecycle status of a locally edited remote file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalEditStatus {
    Downloading,
    Watching,
    Syncing,
    Synced,
    Error(String),
}

/// Snapshot of an active "Edit Locally" session for UI display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalEditEntry {
    pub id: Uuid,
    pub pane_label: String,
    pub remote_path: String,
    pub local_path: PathBuf,
    pub file_name: String,
    pub status: LocalEditStatus,
    pub last_synced_at: Option<i64>,
}

struct EditRecord {
    entry: LocalEditEntry,
    temp_dir: PathBuf,
    cancel_tx: Option<oneshot::Sender<()>>,
}

#[derive(Default)]
struct ManagerInner {
    order: Vec<Uuid>,
    records: HashMap<Uuid, EditRecord>,
}

/// Manages temporary local copies of remote SFTP files, watches them for edits,
/// and automatically uploads changes back to the remote [`FileSystemProvider`].
#[derive(Clone, Default)]
pub struct LocalEditManager {
    inner: Arc<Mutex<ManagerInner>>,
}

impl LocalEditManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// Download `remote_path` into an isolated temp directory, optionally open it
    /// in `editor`, and watch for local modifications to auto-sync back to `provider`.
    pub fn start_edit(
        &self,
        provider: Arc<dyn FileSystemProvider>,
        remote_path: String,
        file_name: String,
        editor: LocalEditor,
        open_in_editor: bool,
        tokio_handle: &tokio::runtime::Handle,
    ) -> Uuid {
        let id = Uuid::now_v7();
        let safe_name = sanitize_file_name(&file_name);
        let temp_dir = std::env::temp_dir()
            .join("terminalclient-edit")
            .join(id.to_string());
        let local_path = temp_dir.join(&safe_name);
        let pane_label = provider.label().to_string();

        let (cancel_tx, cancel_rx) = oneshot::channel();

        let entry = LocalEditEntry {
            id,
            pane_label,
            remote_path: remote_path.clone(),
            local_path: local_path.clone(),
            file_name: safe_name,
            status: LocalEditStatus::Downloading,
            last_synced_at: None,
        };

        {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.order.push(id);
            guard.records.insert(
                id,
                EditRecord {
                    entry,
                    temp_dir: temp_dir.clone(),
                    cancel_tx: Some(cancel_tx),
                },
            );
        }

        let inner = self.inner.clone();
        tokio_handle.spawn(async move {
            run_edit_watcher(
                id,
                inner,
                provider,
                remote_path,
                temp_dir,
                local_path,
                editor,
                open_in_editor,
                cancel_rx,
            )
            .await;
        });

        id
    }

    /// Re-open the local temporary file for an active edit session in `editor`.
    pub fn open_again(&self, id: Uuid, editor: &LocalEditor) -> SftpResult<()> {
        let local_path = {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let rec = guard.records.get(&id).ok_or_else(|| {
                SftpError::InvalidPath(format!("local edit session {id} not found"))
            })?;
            rec.entry.local_path.clone()
        };
        open_file_in_editor(&local_path, editor)
    }

    /// Stop watching an edit session and remove its isolated temporary directory.
    pub fn stop_edit(&self, id: Uuid) {
        let (cancel_tx, temp_dir) = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.order.retain(|existing| *existing != id);
            match guard.records.remove(&id) {
                Some(mut rec) => (rec.cancel_tx.take(), Some(rec.temp_dir)),
                None => (None, None),
            }
        };

        if let Some(tx) = cancel_tx {
            let _ = tx.send(());
        }
        if let Some(dir) = temp_dir {
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// Cancel all active watchers and remove all isolated temporary directories.
    pub fn stop_all(&self) {
        let drained: Vec<(Option<oneshot::Sender<()>>, PathBuf)> = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.order.clear();
            guard
                .records
                .drain()
                .map(|(_, mut rec)| (rec.cancel_tx.take(), rec.temp_dir))
                .collect()
        };

        for (cancel_tx, dir) in drained {
            if let Some(tx) = cancel_tx {
                let _ = tx.send(());
            }
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// Snapshot of all active local edit sessions in insertion order.
    pub fn list(&self) -> Vec<LocalEditEntry> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .order
            .iter()
            .filter_map(|id| guard.records.get(id).map(|r| r.entry.clone()))
            .collect()
    }
}

/// Launch `path` using macOS `open` (optionally targeting a specific app via `-a`).
pub fn open_file_in_editor(path: &Path, editor: &LocalEditor) -> SftpResult<()> {
    let mut cmd = Command::new("open");
    if let Some(app_name) = editor.macos_app_name() {
        cmd.arg("-a").arg(app_name);
    }
    let status = cmd.arg(path).status()?;
    if !status.success() {
        return Err(SftpError::InvalidPath(format!(
            "failed to open '{}' with {}",
            path.display(),
            editor.label()
        )));
    }
    Ok(())
}

fn sanitize_file_name(name: &str) -> String {
    let base = name
        .rsplit(['/', '\\'])
        .find(|segment| !segment.is_empty())
        .unwrap_or("file");
    let cleaned: String = base
        .chars()
        .map(|c| if c == '\0' { '_' } else { c })
        .collect();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        "file".to_string()
    } else {
        cleaned
    }
}

fn sha256_digest(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().into()
}

fn file_sig(meta: &std::fs::Metadata) -> (Option<SystemTime>, u64) {
    (meta.modified().ok(), meta.len())
}

fn update_status(inner: &Arc<Mutex<ManagerInner>>, id: Uuid, status: LocalEditStatus) {
    let mut guard = inner.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(rec) = guard.records.get_mut(&id) {
        rec.entry.status = status;
    }
}

fn update_synced(inner: &Arc<Mutex<ManagerInner>>, id: Uuid) {
    let mut guard = inner.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(rec) = guard.records.get_mut(&id) {
        rec.entry.status = LocalEditStatus::Synced;
        rec.entry.last_synced_at = Some(Utc::now().timestamp());
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_edit_watcher(
    id: Uuid,
    inner: Arc<Mutex<ManagerInner>>,
    provider: Arc<dyn FileSystemProvider>,
    remote_path: String,
    temp_dir: PathBuf,
    local_path: PathBuf,
    editor: LocalEditor,
    open_in_editor: bool,
    mut cancel_rx: oneshot::Receiver<()>,
) {
    if let Err(err) = tokio::fs::create_dir_all(&temp_dir).await {
        update_status(&inner, id, LocalEditStatus::Error(err.to_string()));
        return;
    }

    let initial_bytes = match provider.read_file(&remote_path).await {
        Ok(bytes) => bytes,
        Err(err) => {
            update_status(&inner, id, LocalEditStatus::Error(err.to_string()));
            return;
        }
    };

    if let Err(err) = tokio::fs::write(&local_path, &initial_bytes).await {
        update_status(&inner, id, LocalEditStatus::Error(err.to_string()));
        return;
    }

    let mut last_hash = sha256_digest(&initial_bytes);
    let mut last_sig = tokio::fs::metadata(&local_path)
        .await
        .ok()
        .map(|m| file_sig(&m));

    if open_in_editor {
        if let Err(err) = open_file_in_editor(&local_path, &editor) {
            warn!(%id, error = %err, "failed to launch local editor");
        }
    }

    update_status(&inner, id, LocalEditStatus::Watching);

    let mut interval = tokio::time::interval(POLL_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // Consume the immediate first tick so we don't poll right after writing.
    interval.tick().await;

    loop {
        tokio::select! {
            _ = &mut cancel_rx => {
                debug!(%id, "local edit watcher cancelled");
                break;
            }
            _ = interval.tick() => {
                let meta = match tokio::fs::metadata(&local_path).await {
                    Ok(m) => m,
                    Err(_) => {
                        // Atomic editors (Vim, VS Code, Zed) may briefly unlink before rename.
                        continue;
                    }
                };
                let current_sig = Some(file_sig(&meta));
                if current_sig == last_sig {
                    continue;
                }

                let Ok(probe_bytes) = tokio::fs::read(&local_path).await else {
                    continue;
                };
                let probe_hash = sha256_digest(&probe_bytes);
                if probe_hash == last_hash {
                    last_sig = current_sig;
                    continue;
                }

                // Debounce so the editor finishes flushing / renaming.
                tokio::select! {
                    _ = &mut cancel_rx => {
                        debug!(%id, "local edit watcher cancelled during debounce");
                        break;
                    }
                    _ = tokio::time::sleep(DEBOUNCE_DELAY) => {}
                }

                let Ok(final_bytes) = tokio::fs::read(&local_path).await else {
                    continue;
                };
                let final_sig = tokio::fs::metadata(&local_path)
                    .await
                    .ok()
                    .map(|m| file_sig(&m));
                let final_hash = sha256_digest(&final_bytes);
                if final_hash == last_hash {
                    last_sig = final_sig;
                    continue;
                }

                update_status(&inner, id, LocalEditStatus::Syncing);
                match provider.write_file(&remote_path, &final_bytes).await {
                    Ok(()) => {
                        last_hash = final_hash;
                        last_sig = final_sig;
                        update_synced(&inner, id);
                    }
                    Err(err) => {
                        warn!(%id, error = %err, "failed to sync local edit to remote");
                        last_sig = final_sig;
                        update_status(&inner, id, LocalEditStatus::Error(err.to_string()));
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;
    use crate::provider::LocalFsProvider;

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn make_temp_dir(name: &str) -> PathBuf {
        let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "tc_sftp_local_edit_{}_{}_{}",
            name,
            std::process::id(),
            n
        ))
    }

    async fn wait_for_entry(
        manager: &LocalEditManager,
        id: Uuid,
        timeout: Duration,
        predicate: impl Fn(&LocalEditEntry) -> bool,
    ) -> LocalEditEntry {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if let Some(entry) = manager.list().into_iter().find(|e| e.id == id) {
                if predicate(&entry) {
                    return entry;
                }
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for local edit condition"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    #[tokio::test]
    async fn local_edit_downloads_watches_and_auto_syncs_changes() {
        let remote_root = make_temp_dir("remote");
        std::fs::create_dir_all(&remote_root).expect("create remote root");
        let remote_file = remote_root.join("config.toml");
        std::fs::write(&remote_file, b"initial = true\n").expect("write remote file");

        let provider: Arc<dyn FileSystemProvider> =
            Arc::new(LocalFsProvider::with_root("MockRemote", &remote_root));
        let manager = LocalEditManager::new();
        let handle = tokio::runtime::Handle::current();

        let id = manager.start_edit(
            provider.clone(),
            remote_file.to_string_lossy().into_owned(),
            "config.toml".to_string(),
            LocalEditor::SystemDefault,
            false,
            &handle,
        );

        let entry = wait_for_entry(&manager, id, Duration::from_secs(5), |e| {
            e.status == LocalEditStatus::Watching
        })
        .await;
        assert_eq!(entry.pane_label, "MockRemote");
        assert_eq!(entry.file_name, "config.toml");
        assert_eq!(
            std::fs::read(&entry.local_path).expect("read local copy"),
            b"initial = true\n"
        );

        // Simulate atomic write-temp-and-rename (as VS Code / Zed / Vim do).
        let temp_swap = entry.local_path.with_extension("toml.tmp");
        std::fs::write(&temp_swap, b"updated = \"atomic\"\n").expect("write swap");
        std::fs::rename(&temp_swap, &entry.local_path).expect("atomic rename");

        let synced = wait_for_entry(&manager, id, Duration::from_secs(5), |e| {
            e.status == LocalEditStatus::Synced
        })
        .await;
        assert!(synced.last_synced_at.is_some());
        assert_eq!(
            std::fs::read(&remote_file).expect("read updated remote"),
            b"updated = \"atomic\"\n"
        );

        let isolated_dir = entry.local_path.parent().expect("temp dir").to_path_buf();
        manager.stop_edit(id);
        assert!(manager.list().is_empty());
        assert!(!isolated_dir.exists(), "temp dir should be removed on stop");

        let _ = std::fs::remove_dir_all(&remote_root);
    }

    #[test]
    fn sanitize_file_name_strips_traversal() {
        assert_eq!(sanitize_file_name("../../etc/passwd"), "passwd");
        assert_eq!(sanitize_file_name("foo/bar\\baz.txt"), "baz.txt");
        assert_eq!(sanitize_file_name(".."), "file");
        assert_eq!(sanitize_file_name(""), "file");
    }
}
