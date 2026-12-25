use std::collections::{HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Local};
use gpui::{
    AppContext, Context, Entity, ExternalPaths, InteractiveElement, IntoElement, ParentElement,
    Render, SharedString, StatefulInteractiveElement, Styled, WeakEntity, Window, div, hsla,
    prelude::FluentBuilder, px,
};
use tc_core::{Host, LocalEditor, Protocol};
use tc_sftp::{
    FileSystemProvider, FsEntry, LocalEditEntry, LocalEditManager, LocalEditStatus,
    LocalFsProvider, SftpFsProvider, SudoSftpProvider, TransferDirection, TransferItem,
    TransferQueue, TransferStatus,
};
use tc_ssh::{HostKeyVerifier, SshConnection, SshConnectionPool};
use tc_vault::Vault;
use uuid::Uuid;

use crate::ssh_helper::{build_ssh_config_for_host, expand_tilde};
use crate::text_input::TextInput;
use crate::theme::{SharedTheme, ThemePalette};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PaneSide {
    Left,
    Right,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SortColumn {
    Name,
    Size,
    UpdatedAt,
}

#[derive(Debug, Clone)]
struct DropConflict {
    side: PaneSide,
    source_path: PathBuf,
    dest_dir: String,
    file_name: String,
    is_dir: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConflictAction {
    Overwrite,
    KeepBoth,
    Skip,
    OverwriteAll,
    KeepBothAll,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PaneSource {
    Local,
    Remote { host_id: Uuid, label: String },
}

impl PaneSource {
    fn label(&self) -> String {
        match self {
            Self::Local => "Local (macOS)".to_string(),
            Self::Remote { label, .. } => format!("SSH: {label}"),
        }
    }

    fn is_remote(&self) -> bool {
        matches!(self, Self::Remote { .. })
    }
}

struct SftpPaneState {
    source: PaneSource,
    provider: Option<Arc<dyn FileSystemProvider>>,
    ssh_conn: Option<Arc<SshConnection>>,
    sudo_mode: bool,
    current_path: String,
    path_input: Entity<TextInput>,
    entries: Vec<FsEntry>,
    selected_path: Option<String>,
    sort_column: SortColumn,
    sort_ascending: bool,
    loading: bool,
    error: Option<String>,
    show_source_picker: bool,
    show_mkdir: bool,
    mkdir_input: Entity<TextInput>,
}

impl SftpPaneState {
    fn new(side: PaneSide, theme: SharedTheme, cx: &mut Context<SftpTabView>) -> Self {
        let view = cx.entity().downgrade();
        let path_input = cx.new(|cx| {
            TextInput::new("/path/to/directory", false, theme.clone(), cx).on_submit(
                move |raw_path, _window, cx| {
                    let _ = view.update(cx, |this, cx| {
                        this.navigate_to_input_path(side, raw_path, cx);
                    });
                },
            )
        });
        let mkdir_input = cx.new(|cx| TextInput::new("New folder name...", false, theme, cx));
        Self {
            source: PaneSource::Local,
            provider: None,
            ssh_conn: None,
            sudo_mode: false,
            current_path: String::new(),
            path_input,
            entries: Vec::new(),
            selected_path: None,
            sort_column: SortColumn::Name,
            sort_ascending: true,
            loading: false,
            error: None,
            show_source_picker: false,
            show_mkdir: false,
            mkdir_input,
        }
    }

    fn selected_entry(&self) -> Option<&FsEntry> {
        let sel = self.selected_path.as_deref()?;
        self.entries.iter().find(|e| e.path == sel)
    }
}

/// Dedicated Dual-Pane SFTP browser tab (`Local <-> Remote`, `Remote <-> Remote`, `Local <-> Local`)
/// with a live bottom Transfer Queue panel.
pub struct SftpTabView {
    vault: Arc<Vault>,
    tokio_handle: tokio::runtime::Handle,
    verifier: Arc<dyn HostKeyVerifier>,
    ssh_pool: SshConnectionPool,
    theme: SharedTheme,
    local_editor: Arc<Mutex<LocalEditor>>,
    left: SftpPaneState,
    right: SftpPaneState,
    transfer_queue: TransferQueue,
    transfer_items: Vec<TransferItem>,
    local_edit_manager: LocalEditManager,
    local_edit_entries: Vec<LocalEditEntry>,
    pending_conflicts: VecDeque<DropConflict>,
    _poll_task: gpui::Task<()>,
}

impl Drop for SftpTabView {
    fn drop(&mut self) {
        self.local_edit_manager.stop_all();
    }
}

impl SftpTabView {
    pub fn new(
        vault: Arc<Vault>,
        tokio_handle: tokio::runtime::Handle,
        verifier: Arc<dyn HostKeyVerifier>,
        ssh_pool: SshConnectionPool,
        theme: SharedTheme,
        local_editor: Arc<Mutex<LocalEditor>>,
        initial_right_host: Option<Host>,
        cx: &mut Context<Self>,
    ) -> Self {
        let left = SftpPaneState::new(PaneSide::Left, theme.clone(), cx);
        let right = SftpPaneState::new(PaneSide::Right, theme.clone(), cx);
        let transfer_queue = TransferQueue::new();
        let local_edit_manager = LocalEditManager::new();

        // Periodically poll TransferQueue and LocalEditManager for live updates while tab is open.
        let queue_bg = transfer_queue.clone();
        let edit_mgr_bg = local_edit_manager.clone();
        let poll_task = cx.spawn(async move |this: WeakEntity<Self>, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(250))
                    .await;
                let items = queue_bg.list();
                let edits = edit_mgr_bg.list();
                let ok = this.update(cx, |view, cx| {
                    let mut changed = false;

                    if view.transfer_items != items {
                        let newly_completed = items.iter().any(|item| {
                            item.status == TransferStatus::Completed
                                && view
                                    .transfer_items
                                    .iter()
                                    .find(|old| old.id == item.id)
                                    .map(|old| old.status != TransferStatus::Completed)
                                    .unwrap_or(true)
                        });
                        view.transfer_items = items;
                        if newly_completed {
                            view.refresh_pane(PaneSide::Left, cx);
                            view.refresh_pane(PaneSide::Right, cx);
                        }
                        changed = true;
                    }

                    if view.local_edit_entries != edits {
                        let newly_synced = edits.iter().any(|entry| {
                            let old = view
                                .local_edit_entries
                                .iter()
                                .find(|old| old.id == entry.id);
                            let became_synced = entry.status == LocalEditStatus::Synced
                                && old
                                    .map(|o| o.status != LocalEditStatus::Synced)
                                    .unwrap_or(true);
                            let synced_time_updated = entry.last_synced_at.is_some()
                                && old
                                    .map(|o| o.last_synced_at != entry.last_synced_at)
                                    .unwrap_or(true);
                            became_synced || synced_time_updated
                        });
                        view.local_edit_entries = edits;
                        if newly_synced {
                            if view.left.source.is_remote() {
                                view.refresh_pane(PaneSide::Left, cx);
                            }
                            if view.right.source.is_remote() {
                                view.refresh_pane(PaneSide::Right, cx);
                            }
                        }
                        changed = true;
                    }

                    if changed {
                        cx.notify();
                    }
                });
                if ok.is_err() {
                    break;
                }
            }
        });

        let mut view = Self {
            vault,
            tokio_handle,
            verifier,
            ssh_pool,
            theme,
            local_editor,
            left,
            right,
            transfer_queue,
            transfer_items: Vec::new(),
            local_edit_manager,
            local_edit_entries: Vec::new(),
            pending_conflicts: VecDeque::new(),
            _poll_task: poll_task,
        };

        // Initialize left pane to Local macOS filesystem.
        view.connect_local(PaneSide::Left, cx);

        // Initialize right pane to initial SSH host if provided, otherwise Local.
        if let Some(host) = initial_right_host {
            view.connect_remote(PaneSide::Right, host, cx);
        } else {
            view.connect_local(PaneSide::Right, cx);
        }

        view
    }

    fn pane(&self, side: PaneSide) -> &SftpPaneState {
        match side {
            PaneSide::Left => &self.left,
            PaneSide::Right => &self.right,
        }
    }

    fn pane_mut(&mut self, side: PaneSide) -> &mut SftpPaneState {
        match side {
            PaneSide::Left => &mut self.left,
            PaneSide::Right => &mut self.right,
        }
    }

    fn connect_local(&mut self, side: PaneSide, cx: &mut Context<Self>) {
        let provider: Arc<dyn FileSystemProvider> = Arc::new(LocalFsProvider::new());
        {
            let pane = self.pane_mut(side);
            pane.source = PaneSource::Local;
            pane.provider = Some(provider.clone());
            pane.ssh_conn = None;
            pane.sudo_mode = false;
            pane.loading = true;
            pane.error = None;
            pane.show_source_picker = false;
            pane.selected_path = None;
        }
        cx.notify();

        let (tx, rx) = flume::bounded(1);
        self.tokio_handle.spawn(async move {
            let res = async {
                let path = provider.default_path().await?;
                let entries = provider.list_dir(&path).await?;
                Ok::<_, tc_sftp::SftpError>((path, entries))
            }
            .await;
            let _ = tx.send(res);
        });

        cx.spawn(async move |this: WeakEntity<Self>, cx| {
            if let Ok(result) = rx.recv_async().await {
                let _ = this.update(cx, |view, cx| {
                    let pane = view.pane_mut(side);
                    pane.loading = false;
                    match result {
                        Ok((path, mut entries)) => {
                            sort_pane_entries(&mut entries, pane.sort_column, pane.sort_ascending);
                            pane.current_path = path.clone();
                            pane.entries = entries;
                            pane.error = None;
                            let path_input = pane.path_input.clone();
                            path_input.update(cx, |inp, cx| inp.set_value(path, cx));
                        }
                        Err(err) => {
                            pane.error = Some(err.to_string());
                        }
                    }
                    cx.notify();
                });
            }
        })
        .detach();
    }

    fn connect_remote(&mut self, side: PaneSide, host: Host, cx: &mut Context<Self>) {
        let label = host.label.clone();
        let host_id = host.id;
        {
            let pane = self.pane_mut(side);
            pane.source = PaneSource::Remote {
                host_id,
                label: label.clone(),
            };
            pane.provider = None;
            pane.ssh_conn = None;
            pane.sudo_mode = false;
            pane.entries.clear();
            pane.selected_path = None;
            pane.loading = true;
            pane.error = None;
            pane.show_source_picker = false;
        }
        cx.notify();

        let cfg = match build_ssh_config_for_host(&host, &self.vault, self.verifier.clone()) {
            Ok(cfg) => cfg,
            Err(err) => {
                let pane = self.pane_mut(side);
                pane.loading = false;
                pane.error = Some(err);
                cx.notify();
                return;
            }
        };

        let ssh_pool = self.ssh_pool.clone();
        let (tx, rx) = flume::bounded(1);
        self.tokio_handle.spawn(async move {
            let res = async {
                let conn = ssh_pool
                    .get_or_connect(host_id, cfg)
                    .await
                    .map_err(|e| format!("SSH connect failed: {e}"))?;
                let sftp = SftpFsProvider::from_ssh(label, &conn)
                    .await
                    .map_err(|e| format!("SFTP open failed: {e}"))?;
                let provider: Arc<dyn FileSystemProvider> = Arc::new(sftp);
                let path = provider
                    .default_path()
                    .await
                    .unwrap_or_else(|_| "/".to_string());
                let entries = provider
                    .list_dir(&path)
                    .await
                    .map_err(|e| format!("List directory failed: {e}"))?;
                Ok::<_, String>((conn, provider, path, entries))
            }
            .await;
            let _ = tx.send(res);
        });

        cx.spawn(async move |this: WeakEntity<Self>, cx| {
            if let Ok(result) = rx.recv_async().await {
                let _ = this.update(cx, |view, cx| {
                    let pane = view.pane_mut(side);
                    pane.loading = false;
                    match result {
                        Ok((conn, provider, path, mut entries)) => {
                            sort_pane_entries(&mut entries, pane.sort_column, pane.sort_ascending);
                            pane.ssh_conn = Some(conn);
                            pane.provider = Some(provider);
                            pane.current_path = path.clone();
                            pane.entries = entries;
                            pane.error = None;
                            let path_input = pane.path_input.clone();
                            path_input.update(cx, |inp, cx| inp.set_value(path, cx));
                        }
                        Err(err) => {
                            pane.error = Some(err);
                        }
                    }
                    cx.notify();
                });
            }
        })
        .detach();
    }

    fn navigate_to(&mut self, side: PaneSide, path: String, cx: &mut Context<Self>) {
        let Some(provider) = self.pane(side).provider.clone() else {
            return;
        };
        {
            let pane = self.pane_mut(side);
            pane.loading = true;
            pane.error = None;
            pane.selected_path = None;
        }
        cx.notify();

        let (tx, rx) = flume::bounded(1);
        self.tokio_handle.spawn(async move {
            let res = async {
                let canonical = provider
                    .canonicalize(&path)
                    .await
                    .unwrap_or_else(|_| path.clone());
                let entries = provider.list_dir(&canonical).await?;
                Ok::<_, tc_sftp::SftpError>((canonical, entries))
            }
            .await;
            let _ = tx.send(res);
        });

        cx.spawn(async move |this: WeakEntity<Self>, cx| {
            if let Ok(result) = rx.recv_async().await {
                let _ = this.update(cx, |view, cx| {
                    let pane = view.pane_mut(side);
                    pane.loading = false;
                    match result {
                        Ok((canonical, mut entries)) => {
                            sort_pane_entries(&mut entries, pane.sort_column, pane.sort_ascending);
                            pane.current_path = canonical.clone();
                            pane.entries = entries;
                            pane.error = None;
                            let path_input = pane.path_input.clone();
                            path_input.update(cx, |inp, cx| inp.set_value(canonical, cx));
                        }
                        Err(err) => {
                            pane.error = Some(err.to_string());
                        }
                    }
                    cx.notify();
                });
            }
        })
        .detach();
    }

    fn navigate_to_input_path(&mut self, side: PaneSide, raw_path: String, cx: &mut Context<Self>) {
        let trimmed = raw_path.trim();
        if trimmed.is_empty() {
            return;
        }
        let Some(provider) = self.pane(side).provider.clone() else {
            return;
        };
        let target = if !self.pane(side).source.is_remote() && trimmed.starts_with('~') {
            expand_tilde(trimmed).to_string_lossy().into_owned()
        } else {
            trimmed.to_string()
        };

        {
            let pane = self.pane_mut(side);
            pane.loading = true;
            pane.error = None;
            pane.selected_path = None;
        }
        cx.notify();

        let target_for_err = target.clone();
        let (tx, rx) = flume::bounded(1);
        self.tokio_handle.spawn(async move {
            let res = async {
                let resolved = provider
                    .canonicalize(&target)
                    .await
                    .unwrap_or_else(|_| target.clone());
                let entries = provider.list_dir(&resolved).await?;
                Ok::<_, tc_sftp::SftpError>((resolved, entries))
            }
            .await;
            let _ = tx.send(res);
        });

        cx.spawn(async move |this: WeakEntity<Self>, cx| {
            if let Ok(result) = rx.recv_async().await {
                let _ = this.update(cx, |view, cx| {
                    let pane = view.pane_mut(side);
                    pane.loading = false;
                    match result {
                        Ok((resolved, mut entries)) => {
                            sort_pane_entries(&mut entries, pane.sort_column, pane.sort_ascending);
                            pane.current_path = resolved.clone();
                            pane.entries = entries;
                            pane.error = None;
                            let path_input = pane.path_input.clone();
                            path_input.update(cx, |inp, cx| inp.set_value(resolved, cx));
                        }
                        Err(err) => {
                            // Keep user's typed text intact in `path_input` so they can fix typos.
                            pane.error = Some(format!("Cannot open '{target_for_err}': {err}"));
                        }
                    }
                    cx.notify();
                });
            }
        })
        .detach();
    }

    fn toggle_sort(&mut self, side: PaneSide, column: SortColumn, cx: &mut Context<Self>) {
        let pane = self.pane_mut(side);
        if pane.sort_column == column {
            pane.sort_ascending = !pane.sort_ascending;
        } else {
            pane.sort_column = column;
            pane.sort_ascending = true;
        }
        sort_pane_entries(&mut pane.entries, pane.sort_column, pane.sort_ascending);
        cx.notify();
    }

    fn handle_external_drop(
        &mut self,
        side: PaneSide,
        paths: &[PathBuf],
        cx: &mut Context<Self>,
    ) {
        if paths.is_empty() {
            return;
        }
        if self.pane(side).provider.is_none() || self.pane(side).current_path.is_empty() {
            self.pane_mut(side).error =
                Some("Connect to a filesystem before dropping files.".to_string());
            cx.notify();
            return;
        }

        let dest_dir = self.pane(side).current_path.clone();
        let existing_names: HashSet<String> = self
            .pane(side)
            .entries
            .iter()
            .map(|e| e.name.clone())
            .collect();

        for source_path in paths {
            let Some(file_name) = source_path
                .file_name()
                .and_then(|n| n.to_str())
                .map(ToString::to_string)
            else {
                continue;
            };
            let is_dir = source_path.is_dir();

            if existing_names.contains(&file_name) {
                self.pending_conflicts.push_back(DropConflict {
                    side,
                    source_path: source_path.clone(),
                    dest_dir: dest_dir.clone(),
                    file_name,
                    is_dir,
                });
            } else {
                self.enqueue_external_transfer(
                    side,
                    source_path.clone(),
                    dest_dir.clone(),
                    file_name,
                    is_dir,
                    cx,
                );
            }
        }

        cx.notify();
    }

    fn enqueue_external_transfer(
        &mut self,
        side: PaneSide,
        source_path: PathBuf,
        dest_dir: String,
        target_name: String,
        is_dir: bool,
        cx: &mut Context<Self>,
    ) {
        let Some(dst_provider) = self.pane(side).provider.clone() else {
            return;
        };
        let direction = if self.pane(side).source.is_remote() {
            TransferDirection::Upload
        } else {
            TransferDirection::LocalToLocal
        };
        let src_provider: Arc<dyn FileSystemProvider> = Arc::new(LocalFsProvider::new());
        let dest_path = join_remote_path(&dest_dir, &target_name);

        if !is_dir {
            let _guard = self.tokio_handle.enter();
            self.transfer_queue.enqueue(
                direction,
                src_provider,
                source_path.to_string_lossy().into_owned(),
                dst_provider,
                dest_path,
            );
            self.transfer_items = self.transfer_queue.list();
            cx.notify();
            return;
        }

        // Recursive directory upload/copy: create destination subdirectories and enqueue all files.
        let queue = self.transfer_queue.clone();
        let (tx, rx) = flume::bounded(1);
        self.tokio_handle.spawn(async move {
            let res = enqueue_directory_recursive(
                direction,
                src_provider,
                dst_provider,
                queue,
                source_path,
                dest_path,
            )
            .await;
            let _ = tx.send(res);
        });

        cx.spawn(async move |this: WeakEntity<Self>, cx| {
            if let Ok(result) = rx.recv_async().await {
                let _ = this.update(cx, |view, cx| {
                    view.transfer_items = view.transfer_queue.list();
                    match result {
                        Ok(enqueued_files) => {
                            if enqueued_files == 0 {
                                view.refresh_pane(side, cx);
                            }
                        }
                        Err(err) => {
                            view.pane_mut(side).error =
                                Some(format!("Directory upload failed: {err}"));
                        }
                    }
                    cx.notify();
                });
            }
        })
        .detach();
    }

    fn resolve_conflict(&mut self, action: ConflictAction, cx: &mut Context<Self>) {
        match action {
            ConflictAction::Overwrite => {
                if let Some(conflict) = self.pending_conflicts.pop_front() {
                    self.enqueue_external_transfer(
                        conflict.side,
                        conflict.source_path,
                        conflict.dest_dir,
                        conflict.file_name,
                        conflict.is_dir,
                        cx,
                    );
                }
            }
            ConflictAction::KeepBoth => {
                if let Some(conflict) = self.pending_conflicts.pop_front() {
                    let existing: HashSet<String> = self
                        .pane(conflict.side)
                        .entries
                        .iter()
                        .map(|e| e.name.clone())
                        .collect();
                    let new_name = unique_keep_both_name(&conflict.file_name, &existing);
                    self.enqueue_external_transfer(
                        conflict.side,
                        conflict.source_path,
                        conflict.dest_dir,
                        new_name,
                        conflict.is_dir,
                        cx,
                    );
                }
            }
            ConflictAction::Skip => {
                let _ = self.pending_conflicts.pop_front();
            }
            ConflictAction::OverwriteAll => {
                let conflicts: Vec<DropConflict> = self.pending_conflicts.drain(..).collect();
                for conflict in conflicts {
                    self.enqueue_external_transfer(
                        conflict.side,
                        conflict.source_path,
                        conflict.dest_dir,
                        conflict.file_name,
                        conflict.is_dir,
                        cx,
                    );
                }
            }
            ConflictAction::KeepBothAll => {
                let conflicts: Vec<DropConflict> = self.pending_conflicts.drain(..).collect();
                let mut left_existing: HashSet<String> = self
                    .left
                    .entries
                    .iter()
                    .map(|e| e.name.clone())
                    .collect();
                let mut right_existing: HashSet<String> = self
                    .right
                    .entries
                    .iter()
                    .map(|e| e.name.clone())
                    .collect();
                for conflict in conflicts {
                    let existing = match conflict.side {
                        PaneSide::Left => &mut left_existing,
                        PaneSide::Right => &mut right_existing,
                    };
                    let new_name = unique_keep_both_name(&conflict.file_name, existing);
                    existing.insert(new_name.clone());
                    self.enqueue_external_transfer(
                        conflict.side,
                        conflict.source_path,
                        conflict.dest_dir,
                        new_name,
                        conflict.is_dir,
                        cx,
                    );
                }
            }
        }
        cx.notify();
    }

    fn toggle_sudo_mode(&mut self, side: PaneSide, cx: &mut Context<Self>) {
        let (host_id, label, conn, currently_sudo, current_path) = {
            let pane = self.pane(side);
            let PaneSource::Remote { host_id, label } = &pane.source else {
                return;
            };
            (
                *host_id,
                label.clone(),
                pane.ssh_conn.clone(),
                pane.sudo_mode,
                pane.current_path.clone(),
            )
        };

        let Some(conn) = conn else {
            self.pane_mut(side).error = Some("No active SSH connection for Sudo mode.".to_string());
            cx.notify();
            return;
        };

        let target_path = if current_path.is_empty() {
            "/".to_string()
        } else {
            current_path
        };

        if !currently_sudo {
            let pw = self
                .vault
                .get_host_password(&host_id.to_string())
                .ok()
                .flatten()
                .map(|s| s.expose_secret().to_string());
            let sudo_provider: Arc<dyn FileSystemProvider> =
                Arc::new(SudoSftpProvider::new(format!("{label} (sudo)"), conn, pw));
            {
                let pane = self.pane_mut(side);
                pane.sudo_mode = true;
                pane.provider = Some(sudo_provider);
                pane.error = None;
            }
            self.navigate_to(side, target_path, cx);
        } else {
            {
                let pane = self.pane_mut(side);
                pane.sudo_mode = false;
                pane.loading = true;
                pane.error = None;
            }
            cx.notify();

            let (tx, rx) = flume::bounded(1);
            self.tokio_handle.spawn(async move {
                let res = SftpFsProvider::from_ssh(label, &conn)
                    .await
                    .map(|sftp| Arc::new(sftp) as Arc<dyn FileSystemProvider>)
                    .map_err(|e| format!("Failed to switch back to SFTP: {e}"));
                let _ = tx.send(res);
            });

            cx.spawn(async move |this: WeakEntity<Self>, cx| {
                if let Ok(result) = rx.recv_async().await {
                    let _ = this.update(cx, |view, cx| match result {
                        Ok(provider) => {
                            view.pane_mut(side).provider = Some(provider);
                            view.navigate_to(side, target_path, cx);
                        }
                        Err(err) => {
                            let pane = view.pane_mut(side);
                            pane.loading = false;
                            pane.sudo_mode = true;
                            pane.error = Some(err);
                            cx.notify();
                        }
                    });
                }
            })
            .detach();
        }
    }

    fn refresh_pane(&mut self, side: PaneSide, cx: &mut Context<Self>) {
        let path = self.pane(side).current_path.clone();
        if !path.is_empty() {
            self.navigate_to(side, path, cx);
        }
    }

    fn navigate_up(&mut self, side: PaneSide, cx: &mut Context<Self>) {
        let current = self.pane(side).current_path.clone();
        let parent = parent_path(&current);
        self.navigate_to(side, parent, cx);
    }

    fn create_folder(&mut self, side: PaneSide, cx: &mut Context<Self>) {
        let folder_name = self.pane(side).mkdir_input.read(cx).value().trim().to_string();
        if folder_name.is_empty() {
            return;
        }
        let Some(provider) = self.pane(side).provider.clone() else {
            return;
        };
        let current = self.pane(side).current_path.clone();
        let target_path = join_remote_path(&current, &folder_name);

        self.pane(side).mkdir_input.update(cx, |inp, cx| inp.clear(cx));
        self.pane_mut(side).show_mkdir = false;
        cx.notify();

        let (tx, rx) = flume::bounded(1);
        self.tokio_handle.spawn(async move {
            let res = provider.mkdir(&target_path).await;
            let _ = tx.send(res);
        });

        cx.spawn(async move |this: WeakEntity<Self>, cx| {
            if let Ok(result) = rx.recv_async().await {
                let _ = this.update(cx, |view, cx| {
                    match result {
                        Ok(()) => view.refresh_pane(side, cx),
                        Err(err) => {
                            view.pane_mut(side).error = Some(format!("Mkdir failed: {err}"));
                            cx.notify();
                        }
                    }
                });
            }
        })
        .detach();
    }

    fn delete_selected(&mut self, side: PaneSide, cx: &mut Context<Self>) {
        let Some(provider) = self.pane(side).provider.clone() else {
            return;
        };
        let Some(entry) = self.pane(side).selected_entry().cloned() else {
            return;
        };

        let (tx, rx) = flume::bounded(1);
        self.tokio_handle.spawn(async move {
            let res = provider.remove(&entry.path, entry.is_dir).await;
            let _ = tx.send(res);
        });

        cx.spawn(async move |this: WeakEntity<Self>, cx| {
            if let Ok(result) = rx.recv_async().await {
                let _ = this.update(cx, |view, cx| match result {
                    Ok(()) => view.refresh_pane(side, cx),
                    Err(err) => {
                        view.pane_mut(side).error = Some(format!("Delete failed: {err}"));
                        cx.notify();
                    }
                });
            }
        })
        .detach();
    }

    fn enqueue_copy(&mut self, from_side: PaneSide, cx: &mut Context<Self>) {
        let to_side = match from_side {
            PaneSide::Left => PaneSide::Right,
            PaneSide::Right => PaneSide::Left,
        };

        let Some(src_provider) = self.pane(from_side).provider.clone() else {
            return;
        };
        let Some(dst_provider) = self.pane(to_side).provider.clone() else {
            return;
        };
        let Some(entry) = self.pane(from_side).selected_entry().cloned() else {
            self.pane_mut(from_side).error = Some("Select a file to transfer".to_string());
            cx.notify();
            return;
        };
        if entry.is_dir {
            self.pane_mut(from_side).error =
                Some("Select a file (directory recursive copy not yet supported)".to_string());
            cx.notify();
            return;
        }

        let dst_dir = self.pane(to_side).current_path.clone();
        if dst_dir.is_empty() {
            return;
        }
        let dst_path = join_remote_path(&dst_dir, &entry.name);

        let direction = match (
            self.pane(from_side).source.is_remote(),
            self.pane(to_side).source.is_remote(),
        ) {
            (false, true) => TransferDirection::Upload,
            (true, false) => TransferDirection::Download,
            (true, true) => TransferDirection::RemoteToRemote,
            (false, false) => TransferDirection::LocalToLocal,
        };

        // TransferQueue::enqueue spawns on the current Tokio runtime context.
        let _guard = self.tokio_handle.enter();
        self.transfer_queue
            .enqueue(direction, src_provider, entry.path, dst_provider, dst_path);
        self.transfer_items = self.transfer_queue.list();
        cx.notify();
    }

    fn edit_selected_locally(&mut self, side: PaneSide, cx: &mut Context<Self>) {
        let (is_remote, provider, selected_file) = {
            let pane = self.pane(side);
            let file = pane
                .selected_entry()
                .filter(|e| !e.is_dir)
                .map(|e| (e.path.clone(), e.name.clone()));
            (pane.source.is_remote(), pane.provider.clone(), file)
        };
        if !is_remote {
            return;
        }
        let (Some(provider), Some((remote_path, file_name))) = (provider, selected_file) else {
            return;
        };

        let editor = self
            .local_editor
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        self.local_edit_manager.start_edit(
            provider,
            remote_path,
            file_name,
            editor,
            true,
            &self.tokio_handle,
        );
        self.local_edit_entries = self.local_edit_manager.list();
        cx.notify();
    }

    fn render_pane(
        &self,
        side: PaneSide,
        palette: ThemePalette,
        ssh_hosts: &[Host],
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let pane = self.pane(side);
        let side_key = match side {
            PaneSide::Left => 0usize,
            PaneSide::Right => 1usize,
        };
        let copy_label = match side {
            PaneSide::Left => "Copy →",
            PaneSide::Right => "← Copy",
        };
        let has_selected_file = pane.selected_entry().map(|e| !e.is_dir).unwrap_or(false);
        let has_selected = pane.selected_path.is_some();

        div()
            .flex()
            .flex_col()
            .flex_1()
            .h_full()
            .min_w(px(280.0))
            .bg(palette.bg)
            .border_1()
            .border_color(palette.border)
            .rounded(px(6.0))
            .overflow_hidden()
            // Top source & action bar
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .px(px(10.0))
                    .py(px(8.0))
                    .bg(palette.surface)
                    .border_b_1()
                    .border_color(palette.border)
                    .gap(px(6.0))
                    .child(
                        div()
                            .id(("sftp-source-btn", side_key))
                            .px(px(8.0))
                            .py(px(4.0))
                            .rounded(px(5.0))
                            .bg(palette.accent_soft)
                            .text_xs()
                            .text_color(palette.accent)
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                let p = this.pane_mut(side);
                                p.show_source_picker = !p.show_source_picker;
                                cx.notify();
                            }))
                            .child(format!("{} ▾", pane.source.label())),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap(px(4.0))
                            .when(pane.source.is_remote(), |el| {
                                let is_sudo = pane.sudo_mode;
                                el.child(
                                    div()
                                        .id(("sftp-sudo-toggle", side_key))
                                        .px(px(8.0))
                                        .py(px(4.0))
                                        .rounded(px(10.0))
                                        .bg(if is_sudo {
                                            palette.danger_soft
                                        } else {
                                            palette.bg
                                        })
                                        .border_1()
                                        .border_color(if is_sudo {
                                            palette.warning
                                        } else {
                                            palette.border
                                        })
                                        .text_xs()
                                        .text_color(if is_sudo {
                                            palette.warning
                                        } else {
                                            palette.text_muted
                                        })
                                        .hover(|s| s.bg(palette.hover).text_color(palette.text))
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.toggle_sudo_mode(side, cx);
                                        }))
                                        .child(if is_sudo { "Sudo ON" } else { "Sudo" }),
                                )
                            })
                            .child(
                                div()
                                    .id(("sftp-up", side_key))
                                    .px(px(7.0))
                                    .py(px(4.0))
                                    .rounded(px(4.0))
                                    .bg(palette.bg)
                                    .border_1()
                                    .border_color(palette.border)
                                    .text_xs()
                                    .text_color(palette.text)
                                    .hover(|s| s.bg(palette.hover))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.navigate_up(side, cx);
                                    }))
                                    .child("Up .."),
                            )
                            .child(
                                div()
                                    .id(("sftp-refresh", side_key))
                                    .px(px(7.0))
                                    .py(px(4.0))
                                    .rounded(px(4.0))
                                    .bg(palette.bg)
                                    .border_1()
                                    .border_color(palette.border)
                                    .text_xs()
                                    .text_color(palette.text)
                                    .hover(|s| s.bg(palette.hover))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.refresh_pane(side, cx);
                                    }))
                                    .child("Refresh"),
                            )
                            .child(
                                div()
                                    .id(("sftp-mkdir-toggle", side_key))
                                    .px(px(7.0))
                                    .py(px(4.0))
                                    .rounded(px(4.0))
                                    .bg(palette.bg)
                                    .border_1()
                                    .border_color(palette.border)
                                    .text_xs()
                                    .text_color(palette.text)
                                    .hover(|s| s.bg(palette.hover))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let p = this.pane_mut(side);
                                        p.show_mkdir = !p.show_mkdir;
                                        cx.notify();
                                    }))
                                    .child("+ Folder"),
                            ),
                    ),
            )
            // Source picker dropdown (when open)
            .when(pane.show_source_picker, |el| {
                let hosts_cloned: Vec<Host> = ssh_hosts.to_vec();
                el.child(
                    div()
                        .flex()
                        .flex_col()
                        .p(px(8.0))
                        .gap(px(4.0))
                        .bg(palette.sidebar)
                        .border_b_1()
                        .border_color(palette.border)
                        .child(
                            div()
                                .text_xs()
                                .text_color(palette.text_muted)
                                .child("Select filesystem source:"),
                        )
                        .child(
                            div()
                                .id(("sftp-pick-local", side_key))
                                .px(px(8.0))
                                .py(px(5.0))
                                .rounded(px(4.0))
                                .text_xs()
                                .text_color(palette.text)
                                .hover(|s| s.bg(palette.hover))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.connect_local(side, cx);
                                }))
                                .child("💻 Local (macOS)"),
                        )
                        .children(hosts_cloned.into_iter().enumerate().map(|(idx, host)| {
                            let label = format!(
                                "🖥 {} ({}@{})",
                                host.label,
                                host.username.as_deref().unwrap_or("user"),
                                host.hostname.as_deref().unwrap_or("")
                            );
                            div()
                                .id(("sftp-pick-host", side_key * 1000 + idx))
                                .px(px(8.0))
                                .py(px(5.0))
                                .rounded(px(4.0))
                                .text_xs()
                                .text_color(palette.text)
                                .hover(|s| s.bg(palette.hover))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.connect_remote(side, host.clone(), cx);
                                }))
                                .child(label)
                        })),
                )
            })
            // Inline mkdir form
            .when(pane.show_mkdir, |el| {
                el.child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap(px(6.0))
                        .px(px(10.0))
                        .py(px(6.0))
                        .bg(palette.sidebar)
                        .border_b_1()
                        .border_color(palette.border)
                        .child(div().flex_1().child(pane.mkdir_input.clone()))
                        .child(
                            div()
                                .id(("sftp-mkdir-create", side_key))
                                .px(px(10.0))
                                .py(px(5.0))
                                .rounded(px(5.0))
                                .bg(palette.accent)
                                .text_xs()
                                .text_color(gpui::rgb(0xffffff))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.create_folder(side, cx);
                                }))
                                .child("Create"),
                        ),
                )
            })
            // Path & Transfer action row
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .px(px(10.0))
                    .py(px(6.0))
                    .bg(palette.titlebar)
                    .border_b_1()
                    .border_color(palette.border)
                    .gap(px(8.0))
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(100.0))
                            .child(pane.path_input.clone()),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .flex_shrink_0()
                            .gap(px(4.0))
                            .when(pane.source.is_remote(), |el| {
                                el.child(
                                    div()
                                        .id(("sftp-edit-locally", side_key))
                                        .px(px(8.0))
                                        .py(px(3.0))
                                        .rounded(px(4.0))
                                        .bg(if has_selected_file {
                                            palette.accent_soft
                                        } else {
                                            palette.surface
                                        })
                                        .border_1()
                                        .border_color(if has_selected_file {
                                            palette.accent
                                        } else {
                                            palette.border
                                        })
                                        .text_xs()
                                        .text_color(if has_selected_file {
                                            palette.accent
                                        } else {
                                            palette.text_muted
                                        })
                                        .when(has_selected_file, |btn| {
                                            btn.cursor_pointer().on_click(cx.listener(
                                                move |this, _, _, cx| {
                                                    this.edit_selected_locally(side, cx);
                                                },
                                            ))
                                        })
                                        .child("Edit Locally"),
                                )
                            })
                            .child(
                                div()
                                    .id(("sftp-copy", side_key))
                                    .px(px(8.0))
                                    .py(px(3.0))
                                    .rounded(px(4.0))
                                    .bg(if has_selected_file {
                                        palette.accent
                                    } else {
                                        palette.surface
                                    })
                                    .text_xs()
                                    .text_color(if has_selected_file {
                                        gpui::rgb(0xffffff).into()
                                    } else {
                                        palette.text_muted
                                    })
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.enqueue_copy(side, cx);
                                    }))
                                    .child(copy_label),
                            )
                            .child(
                                div()
                                    .id(("sftp-delete", side_key))
                                    .px(px(8.0))
                                    .py(px(3.0))
                                    .rounded(px(4.0))
                                    .bg(if has_selected {
                                        palette.danger_soft
                                    } else {
                                        palette.surface
                                    })
                                    .text_xs()
                                    .text_color(if has_selected {
                                        palette.danger
                                    } else {
                                        palette.text_muted
                                    })
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.delete_selected(side, cx);
                                    }))
                                    .child("Delete"),
                            ),
                    ),
            )
            // Error banner
            .when_some(pane.error.clone(), |el, err| {
                el.child(
                    div()
                        .px(px(10.0))
                        .py(px(6.0))
                        .bg(palette.danger_soft)
                        .text_xs()
                        .text_color(palette.danger)
                        .child(err),
                )
            })
            // Table column header row
            .child({
                let sort_indicator = |col: SortColumn| -> &'static str {
                    if pane.sort_column == col {
                        if pane.sort_ascending {
                            " ▲"
                        } else {
                            " ▼"
                        }
                    } else {
                        ""
                    }
                };
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .px(px(12.0))
                    .py(px(5.0))
                    .gap(px(8.0))
                    .bg(palette.surface)
                    .border_b_1()
                    .border_color(palette.border)
                    .text_xs()
                    .text_color(palette.text_muted)
                    .child(
                        div()
                            .id(("sftp-sort-name", side_key))
                            .flex_1()
                            .min_w(px(100.0))
                            .overflow_hidden()
                            .cursor_pointer()
                            .hover(|s| s.text_color(palette.text))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.toggle_sort(side, SortColumn::Name, cx);
                            }))
                            .child(format!("Name{}", sort_indicator(SortColumn::Name))),
                    )
                    .child(
                        div()
                            .id(("sftp-sort-size", side_key))
                            .w(px(76.0))
                            .flex_shrink_0()
                            .flex()
                            .justify_end()
                            .cursor_pointer()
                            .hover(|s| s.text_color(palette.text))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.toggle_sort(side, SortColumn::Size, cx);
                            }))
                            .child(format!("Size{}", sort_indicator(SortColumn::Size))),
                    )
                    .child(
                        div()
                            .w(px(76.0))
                            .flex_shrink_0()
                            .flex()
                            .justify_end()
                            .child("Permissions"),
                    )
                    .child(
                        div()
                            .id(("sftp-sort-updated", side_key))
                            .w(px(126.0))
                            .flex_shrink_0()
                            .flex()
                            .justify_end()
                            .cursor_pointer()
                            .hover(|s| s.text_color(palette.text))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.toggle_sort(side, SortColumn::UpdatedAt, cx);
                            }))
                            .child(format!(
                                "Updated At{}",
                                sort_indicator(SortColumn::UpdatedAt)
                            )),
                    )
            })
            // Entries list (external drag-and-drop target)
            .child(
                div()
                    .id(("sftp-list", side_key))
                    .flex()
                    .flex_col()
                    .flex_1()
                    .overflow_y_scroll()
                    .p(px(4.0))
                    .gap(px(1.0))
                    .border_2()
                    .border_color(gpui::transparent_black())
                    .drag_over::<ExternalPaths>(move |style, _, _, _| {
                        style.border_color(palette.accent).bg(palette.accent_soft)
                    })
                    .on_drop(cx.listener(move |this, paths: &ExternalPaths, _, cx| {
                        this.handle_external_drop(side, paths.paths(), cx);
                    }))
                    .when(pane.loading, |el| {
                        el.child(
                            div()
                                .p(px(12.0))
                                .text_xs()
                                .text_color(palette.text_muted)
                                .child("Loading directory..."),
                        )
                    })
                    .when(!pane.loading && pane.entries.is_empty(), |el| {
                        el.child(
                            div()
                                .p(px(12.0))
                                .text_xs()
                                .text_color(palette.text_muted)
                                .child("Directory is empty. Drag files here to upload."),
                        )
                    })
                    .children(pane.entries.iter().enumerate().map(|(idx, entry)| {
                        let is_selected = pane.selected_path.as_deref() == Some(entry.path.as_str());
                        let entry_path = entry.path.clone();
                        let entry_is_dir = entry.is_dir;
                        let icon = if entry.is_dir { "📁" } else { "📄" };
                        let size_str = if entry.is_dir {
                            "—".to_string()
                        } else {
                            format_size(entry.size)
                        };
                        let perm_str = format_permissions(entry.permissions);
                        let updated_str = format_updated_at(entry.modified);

                        div()
                            .id(("sftp-entry", side_key * 100_000 + idx))
                            .flex()
                            .flex_row()
                            .items_center()
                            .px(px(6.0))
                            .py(px(4.0))
                            .gap(px(8.0))
                            .rounded(px(4.0))
                            .bg(if is_selected {
                                palette.accent_soft
                            } else {
                                palette.bg
                            })
                            .hover(|s| s.bg(palette.hover))
                            .cursor_pointer()
                            .text_xs()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                let already_selected = this.pane(side).selected_path.as_deref()
                                    == Some(entry_path.as_str());
                                if already_selected && entry_is_dir {
                                    this.navigate_to(side, entry_path.clone(), cx);
                                } else {
                                    this.pane_mut(side).selected_path = Some(entry_path.clone());
                                    cx.notify();
                                }
                            }))
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap(px(6.0))
                                    .flex_1()
                                    .min_w(px(100.0))
                                    .overflow_hidden()
                                    .text_color(if is_selected {
                                        palette.accent
                                    } else {
                                        palette.text
                                    })
                                    .child(icon)
                                    .child(entry.name.clone()),
                            )
                            .child(
                                div()
                                    .w(px(76.0))
                                    .flex_shrink_0()
                                    .flex()
                                    .justify_end()
                                    .text_color(palette.text_muted)
                                    .child(size_str),
                            )
                            .child(
                                div()
                                    .w(px(76.0))
                                    .flex_shrink_0()
                                    .flex()
                                    .justify_end()
                                    .font_family(SharedString::from("Menlo"))
                                    .text_color(palette.text_muted)
                                    .child(perm_str),
                            )
                            .child(
                                div()
                                    .w(px(126.0))
                                    .flex_shrink_0()
                                    .flex()
                                    .justify_end()
                                    .text_color(palette.text_muted)
                                    .child(updated_str),
                            )
                    })),
            )
    }

    fn render_conflict_modal(
        &self,
        conflict: &DropConflict,
        remaining: usize,
        palette: ThemePalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let title = if conflict.is_dir {
            "Folder already exists"
        } else {
            "File already exists"
        };
        let message = format!(
            "\"{}\" already exists in {}. What would you like to do?",
            conflict.file_name, conflict.dest_dir
        );

        div()
            .id("sftp-conflict-backdrop")
            .absolute()
            .inset_0()
            .flex()
            .items_center()
            .justify_center()
            .bg(hsla(0.0, 0.0, 0.0, 0.55))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .w(px(460.0))
                    .p(px(18.0))
                    .gap(px(12.0))
                    .rounded(px(8.0))
                    .bg(palette.surface)
                    .border_1()
                    .border_color(palette.border)
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_sm()
                                    .text_color(palette.text)
                                    .child(title),
                            )
                            .when(remaining > 1, |el| {
                                el.child(
                                    div()
                                        .px(px(6.0))
                                        .py(px(2.0))
                                        .rounded(px(4.0))
                                        .bg(palette.accent_soft)
                                        .text_xs()
                                        .text_color(palette.accent)
                                        .child(format!("{remaining} conflicts remaining")),
                                )
                            }),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(palette.text_muted)
                            .child(message),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_end()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .id("sftp-conflict-skip")
                                    .px(px(12.0))
                                    .py(px(6.0))
                                    .rounded(px(5.0))
                                    .bg(palette.bg)
                                    .border_1()
                                    .border_color(palette.border)
                                    .text_xs()
                                    .text_color(palette.text)
                                    .hover(|s| s.bg(palette.hover))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.resolve_conflict(ConflictAction::Skip, cx);
                                    }))
                                    .child("Skip"),
                            )
                            .child(
                                div()
                                    .id("sftp-conflict-keep-both")
                                    .px(px(12.0))
                                    .py(px(6.0))
                                    .rounded(px(5.0))
                                    .bg(palette.accent)
                                    .text_xs()
                                    .text_color(gpui::rgb(0xffffff))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.resolve_conflict(ConflictAction::KeepBoth, cx);
                                    }))
                                    .child("Keep Both"),
                            )
                            .child(
                                div()
                                    .id("sftp-conflict-overwrite")
                                    .px(px(12.0))
                                    .py(px(6.0))
                                    .rounded(px(5.0))
                                    .bg(palette.danger)
                                    .text_xs()
                                    .text_color(gpui::rgb(0xffffff))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.resolve_conflict(ConflictAction::Overwrite, cx);
                                    }))
                                    .child("Overwrite"),
                            ),
                    )
                    .when(remaining > 1, |el| {
                        el.child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .justify_end()
                                .gap(px(8.0))
                                .pt(px(4.0))
                                .border_t_1()
                                .border_color(palette.border)
                                .child(
                                    div()
                                        .id("sftp-conflict-keep-both-all")
                                        .px(px(10.0))
                                        .py(px(4.0))
                                        .rounded(px(4.0))
                                        .bg(palette.accent_soft)
                                        .text_xs()
                                        .text_color(palette.accent)
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.resolve_conflict(ConflictAction::KeepBothAll, cx);
                                        }))
                                        .child("Keep Both All"),
                                )
                                .child(
                                    div()
                                        .id("sftp-conflict-overwrite-all")
                                        .px(px(10.0))
                                        .py(px(4.0))
                                        .rounded(px(4.0))
                                        .bg(palette.danger_soft)
                                        .text_xs()
                                        .text_color(palette.danger)
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.resolve_conflict(ConflictAction::OverwriteAll, cx);
                                        }))
                                        .child("Overwrite All"),
                                ),
                        )
                    }),
            )
    }

    fn render_local_edits_bar(
        &self,
        palette: ThemePalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        div()
            .flex()
            .flex_col()
            .w_full()
            .bg(palette.surface)
            .border_t_1()
            .border_color(palette.border)
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .px(px(12.0))
                    .py(px(5.0))
                    .bg(palette.titlebar)
                    .border_b_1()
                    .border_color(palette.border)
                    .text_xs()
                    .child(
                        div()
                            .text_color(palette.text)
                            .child(format!(
                                "Local Edits (Auto-Sync) ({})",
                                self.local_edit_entries.len()
                            )),
                    ),
            )
            .child(
                div()
                    .id("sftp-local-edits-list")
                    .flex()
                    .flex_col()
                    .max_h(px(110.0))
                    .overflow_y_scroll()
                    .p(px(6.0))
                    .gap(px(4.0))
                    .children(self.local_edit_entries.iter().enumerate().map(|(idx, entry)| {
                        let entry_id = entry.id;
                        let (status_text, status_color) = match &entry.status {
                            LocalEditStatus::Downloading => {
                                ("Downloading".to_string(), palette.accent)
                            }
                            LocalEditStatus::Watching => {
                                ("Watching".to_string(), palette.text_muted)
                            }
                            LocalEditStatus::Syncing => {
                                ("Syncing...".to_string(), palette.warning)
                            }
                            LocalEditStatus::Synced => {
                                let label = match entry.last_synced_at.and_then(format_time_hms) {
                                    Some(hms) => format!("Synced {hms}"),
                                    None => "Synced".to_string(),
                                };
                                (label, palette.success)
                            }
                            LocalEditStatus::Error(err) => {
                                (format!("Error({err})"), palette.danger)
                            }
                        };

                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .px(px(8.0))
                            .py(px(4.0))
                            .rounded(px(4.0))
                            .bg(palette.bg)
                            .border_1()
                            .border_color(palette.border)
                            .gap(px(10.0))
                            .text_xs()
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap(px(8.0))
                                    .flex_1()
                                    .overflow_hidden()
                                    .child(
                                        div()
                                            .text_color(palette.text)
                                            .child(entry.file_name.clone()),
                                    )
                                    .child(
                                        div()
                                            .text_color(palette.text_muted)
                                            .overflow_hidden()
                                            .child(entry.remote_path.clone()),
                                    ),
                            )
                            .child(div().text_color(status_color).child(status_text))
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap(px(4.0))
                                    .child(
                                        div()
                                            .id(("sftp-edit-open", idx))
                                            .px(px(7.0))
                                            .py(px(2.0))
                                            .rounded(px(3.0))
                                            .bg(palette.accent_soft)
                                            .text_color(palette.accent)
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, _cx| {
                                                let editor = this
                                                    .local_editor
                                                    .lock()
                                                    .unwrap_or_else(|e| e.into_inner())
                                                    .clone();
                                                if let Err(err) = this
                                                    .local_edit_manager
                                                    .open_again(entry_id, &editor)
                                                {
                                                    tracing::warn!(
                                                        "failed to reopen local edit file: {err}"
                                                    );
                                                }
                                            }))
                                            .child("Open"),
                                    )
                                    .child(
                                        div()
                                            .id(("sftp-edit-stop", idx))
                                            .px(px(7.0))
                                            .py(px(2.0))
                                            .rounded(px(3.0))
                                            .bg(palette.danger_soft)
                                            .text_color(palette.danger)
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.local_edit_manager.stop_edit(entry_id);
                                                this.local_edit_entries =
                                                    this.local_edit_manager.list();
                                                cx.notify();
                                            }))
                                            .child("Stop"),
                                    ),
                            )
                    })),
            )
    }

    fn render_transfer_queue(
        &self,
        palette: ThemePalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let current_limit = self.transfer_queue.rate_limit();
        let limit_options: [(&str, Option<u64>); 4] = [
            ("Unlimited", None),
            ("1 MB/s", Some(1_048_576)),
            ("5 MB/s", Some(5 * 1_048_576)),
            ("20 MB/s", Some(20 * 1_048_576)),
        ];

        div()
            .flex()
            .flex_col()
            .h(px(150.0))
            .w_full()
            .bg(palette.surface)
            .border_t_1()
            .border_color(palette.border)
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .px(px(12.0))
                    .py(px(6.0))
                    .bg(palette.titlebar)
                    .border_b_1()
                    .border_color(palette.border)
                    .text_xs()
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap(px(10.0))
                            .child(
                                div()
                                    .text_color(palette.text)
                                    .child(format!(
                                        "Transfer Queue ({})",
                                        self.transfer_items.len()
                                    )),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap(px(4.0))
                                    .child(
                                        div()
                                            .text_color(palette.text_muted)
                                            .child("Limit:"),
                                    )
                                    .children(limit_options.into_iter().enumerate().map(
                                        |(idx, (label, limit))| {
                                            let active = current_limit == limit;
                                            div()
                                                .id(("sftp-rate-limit", idx))
                                                .px(px(6.0))
                                                .py(px(1.0))
                                                .rounded(px(4.0))
                                                .bg(if active {
                                                    palette.accent_soft
                                                } else {
                                                    palette.surface
                                                })
                                                .border_1()
                                                .border_color(if active {
                                                    palette.accent
                                                } else {
                                                    palette.border
                                                })
                                                .text_color(if active {
                                                    palette.accent
                                                } else {
                                                    palette.text_muted
                                                })
                                                .hover(|s| {
                                                    s.bg(palette.hover).text_color(palette.text)
                                                })
                                                .cursor_pointer()
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.transfer_queue.set_rate_limit(limit);
                                                    cx.notify();
                                                }))
                                                .child(label)
                                        },
                                    )),
                            ),
                    )
                    .child(
                        div()
                            .id("sftp-clear-finished")
                            .px(px(8.0))
                            .py(px(2.0))
                            .rounded(px(4.0))
                            .bg(palette.surface)
                            .border_1()
                            .border_color(palette.border)
                            .text_color(palette.text_muted)
                            .hover(|s| s.bg(palette.hover).text_color(palette.text))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.transfer_queue.clear_finished();
                                this.transfer_items = this.transfer_queue.list();
                                cx.notify();
                            }))
                            .child("Clear Finished"),
                    ),
            )
            .child(
                div()
                    .id("sftp-queue-list")
                    .flex()
                    .flex_col()
                    .flex_1()
                    .overflow_y_scroll()
                    .p(px(6.0))
                    .gap(px(4.0))
                    .when(self.transfer_items.is_empty(), |el| {
                        el.child(
                            div()
                                .px(px(8.0))
                                .py(px(8.0))
                                .text_xs()
                                .text_color(palette.text_muted)
                                .child("No transfers yet. Select a file and click 'Copy →' or '← Copy'."),
                        )
                    })
                    .children(self.transfer_items.iter().enumerate().map(|(idx, item)| {
                        let item_id = item.id;
                        let pct = (item.progress() * 100.0).round() as u32;
                        let dir_badge = match item.direction {
                            TransferDirection::Upload => "UPLOAD",
                            TransferDirection::Download => "DOWNLOAD",
                            TransferDirection::RemoteToRemote => "R↔R",
                            TransferDirection::LocalToLocal => "L↔L",
                        };
                        let live_speed = if item.status == TransferStatus::InProgress
                            && item.bytes_per_sec > 0
                        {
                            Some(format_speed(item.bytes_per_sec))
                        } else {
                            None
                        };
                        let is_paused = item.status == TransferStatus::Paused;
                        let can_pause = matches!(
                            item.status,
                            TransferStatus::InProgress | TransferStatus::Queued
                        );
                        let (status_text, status_color) = match &item.status {
                            TransferStatus::Queued => ("Queued".to_string(), palette.text_muted),
                            TransferStatus::InProgress => (format!("{pct}%"), palette.accent),
                            TransferStatus::Paused => ("Paused".to_string(), palette.warning),
                            TransferStatus::Completed => ("Done".to_string(), palette.success),
                            TransferStatus::Cancelled => ("Cancelled".to_string(), palette.warning),
                            TransferStatus::Failed(e) => (format!("Failed: {e}"), palette.danger),
                        };
                        let can_cancel = !item.status.is_finished();

                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .px(px(8.0))
                            .py(px(4.0))
                            .rounded(px(4.0))
                            .bg(palette.bg)
                            .border_1()
                            .border_color(palette.border)
                            .gap(px(10.0))
                            .text_xs()
                            .child(
                                div()
                                    .px(px(5.0))
                                    .py(px(1.0))
                                    .rounded(px(3.0))
                                    .bg(palette.accent_soft)
                                    .text_color(palette.accent)
                                    .child(dir_badge),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .overflow_hidden()
                                    .text_color(palette.text)
                                    .child(format!(
                                        "{}  ({} / {})",
                                        item.source_name,
                                        format_size(item.bytes_transferred),
                                        format_size(item.total_bytes)
                                    )),
                            )
                            .when_some(live_speed, |el, speed| {
                                el.child(
                                    div()
                                        .text_color(palette.text_muted)
                                        .child(speed),
                                )
                            })
                            .child(if is_paused {
                                div()
                                    .px(px(6.0))
                                    .py(px(1.0))
                                    .rounded(px(3.0))
                                    .bg(palette.warning_soft)
                                    .text_color(palette.warning)
                                    .child(status_text)
                            } else {
                                div().text_color(status_color).child(status_text)
                            })
                            .when(can_pause, |el| {
                                el.child(
                                    div()
                                        .id(("sftp-pause", idx))
                                        .px(px(6.0))
                                        .py(px(2.0))
                                        .rounded(px(3.0))
                                        .bg(palette.warning_soft)
                                        .text_color(palette.warning)
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.transfer_queue.pause(item_id);
                                            this.transfer_items = this.transfer_queue.list();
                                            cx.notify();
                                        }))
                                        .child("Pause"),
                                )
                            })
                            .when(is_paused, |el| {
                                el.child(
                                    div()
                                        .id(("sftp-resume", idx))
                                        .px(px(6.0))
                                        .py(px(2.0))
                                        .rounded(px(3.0))
                                        .bg(palette.accent_soft)
                                        .text_color(palette.accent)
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.transfer_queue.resume(item_id);
                                            this.transfer_items = this.transfer_queue.list();
                                            cx.notify();
                                        }))
                                        .child("Resume"),
                                )
                            })
                            .when(can_cancel, |el| {
                                el.child(
                                    div()
                                        .id(("sftp-cancel", idx))
                                        .px(px(6.0))
                                        .py(px(2.0))
                                        .rounded(px(3.0))
                                        .bg(palette.danger_soft)
                                        .text_color(palette.danger)
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.transfer_queue.cancel(item_id);
                                            this.transfer_items = this.transfer_queue.list();
                                            cx.notify();
                                        }))
                                        .child("Cancel"),
                                )
                            })
                    })),
            )
    }
}

impl Render for SftpTabView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let palette = self.theme.palette();
        let ssh_hosts: Vec<Host> = self
            .vault
            .list_hosts()
            .unwrap_or_default()
            .into_iter()
            .filter(|h| h.protocol == Protocol::Ssh)
            .collect();

        div()
            .relative()
            .flex()
            .flex_col()
            .size_full()
            .bg(palette.bg)
            .child(
                div()
                    .flex()
                    .flex_row()
                    .flex_1()
                    .w_full()
                    .p(px(8.0))
                    .gap(px(8.0))
                    .overflow_hidden()
                    .child(self.render_pane(PaneSide::Left, palette, &ssh_hosts, cx))
                    .child(self.render_pane(PaneSide::Right, palette, &ssh_hosts, cx)),
            )
            .when(!self.local_edit_entries.is_empty(), |el| {
                el.child(self.render_local_edits_bar(palette, cx))
            })
            .child(self.render_transfer_queue(palette, cx))
            .when_some(self.pending_conflicts.front().cloned(), |el, conflict| {
                let remaining = self.pending_conflicts.len();
                el.child(self.render_conflict_modal(&conflict, remaining, palette, cx))
            })
    }
}

async fn enqueue_directory_recursive(
    direction: TransferDirection,
    src_provider: Arc<dyn FileSystemProvider>,
    dst_provider: Arc<dyn FileSystemProvider>,
    queue: TransferQueue,
    src_root: PathBuf,
    dst_root: String,
) -> Result<usize, String> {
    let mut stack: Vec<(PathBuf, String)> = vec![(src_root, dst_root)];
    let mut enqueued_files = 0usize;

    while let Some((src_dir, dst_dir)) = stack.pop() {
        if let Err(mkdir_err) = dst_provider.mkdir(&dst_dir).await {
            let already_dir = dst_provider
                .stat(&dst_dir)
                .await
                .map(|entry| entry.is_dir)
                .unwrap_or(false);
            if !already_dir {
                return Err(format!("Failed to create '{}': {mkdir_err}", dst_dir));
            }
        }

        let mut read_dir = tokio::fs::read_dir(&src_dir)
            .await
            .map_err(|e| format!("Failed to read '{}': {e}", src_dir.display()))?;
        while let Some(entry) = read_dir
            .next_entry()
            .await
            .map_err(|e| format!("Failed to iterate '{}': {e}", src_dir.display()))?
        {
            let entry_path = entry.path();
            let file_name = entry.file_name().to_string_lossy().into_owned();
            let child_dst = join_remote_path(&dst_dir, &file_name);
            let meta = entry
                .metadata()
                .await
                .map_err(|e| format!("Failed to stat '{}': {e}", entry_path.display()))?;
            if meta.is_dir() {
                stack.push((entry_path, child_dst));
            } else if meta.is_file() {
                queue.enqueue(
                    direction,
                    src_provider.clone(),
                    entry_path.to_string_lossy().into_owned(),
                    dst_provider.clone(),
                    child_dst,
                );
                enqueued_files += 1;
            }
        }
    }

    Ok(enqueued_files)
}

fn sort_pane_entries(entries: &mut [FsEntry], column: SortColumn, ascending: bool) {
    entries.sort_by(|a, b| {
        b.is_dir.cmp(&a.is_dir).then_with(|| {
            let ord = match column {
                SortColumn::Name => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
                SortColumn::Size => a.size.cmp(&b.size),
                SortColumn::UpdatedAt => a.modified.unwrap_or(0).cmp(&b.modified.unwrap_or(0)),
            };
            let ord = if ascending { ord } else { ord.reverse() };
            ord.then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        })
    });
}

fn unique_keep_both_name(name: &str, existing: &HashSet<String>) -> String {
    let path = Path::new(name);
    let (stem, ext) = match (
        path.file_stem().and_then(|s| s.to_str()),
        path.extension().and_then(|e| e.to_str()),
    ) {
        (Some(stem), Some(ext)) => (stem, Some(ext)),
        _ => (name, None),
    };

    for idx in 1usize.. {
        let candidate = match ext {
            Some(ext) => format!("{stem} ({idx}).{ext}"),
            None => format!("{stem} ({idx})"),
        };
        if !existing.contains(&candidate) {
            return candidate;
        }
    }

    unreachable!("infinite range always finds a non-colliding filename")
}

fn format_permissions(mode: Option<u32>) -> String {
    let Some(m) = mode else {
        return "---------".to_string();
    };
    let bits = [
        (0o400, 'r'),
        (0o200, 'w'),
        (0o100, 'x'),
        (0o040, 'r'),
        (0o020, 'w'),
        (0o010, 'x'),
        (0o004, 'r'),
        (0o002, 'w'),
        (0o001, 'x'),
    ];
    bits.iter()
        .map(|&(mask, ch)| if m & mask != 0 { ch } else { '-' })
        .collect()
}

fn format_updated_at(modified: Option<i64>) -> String {
    let Some(ts) = modified else {
        return "-".to_string();
    };
    let Some(utc) = DateTime::from_timestamp(ts, 0) else {
        return "-".to_string();
    };
    utc.with_timezone(&Local)
        .format("%Y-%m-%d %H:%M")
        .to_string()
}

fn format_time_hms(ts: i64) -> Option<String> {
    let utc = DateTime::from_timestamp(ts, 0)?;
    Some(utc.with_timezone(&Local).format("%H:%M:%S").to_string())
}

fn parent_path(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return "/".to_string();
    }
    match trimmed.rsplit_once('/') {
        Some(("", _)) | None => "/".to_string(),
        Some((parent, _)) => parent.to_string(),
    }
}

fn join_remote_path(dir: &str, name: &str) -> String {
    let trimmed = dir.trim_end_matches('/');
    if trimmed.is_empty() {
        format!("/{name}")
    } else {
        format!("{trimmed}/{name}")
    }
}

fn format_size(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = KB * 1024;
    const GB: u64 = MB * 1024;
    if bytes >= GB {
        format!("{:.1} GB", bytes as f64 / GB as f64)
    } else if bytes >= MB {
        format!("{:.1} MB", bytes as f64 / MB as f64)
    } else if bytes >= KB {
        format!("{:.1} KB", bytes as f64 / KB as f64)
    } else {
        format!("{bytes} B")
    }
}

fn format_speed(bytes_per_sec: u64) -> String {
    format!("{}/s", format_size(bytes_per_sec))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unique_keep_both_name_generates_non_colliding_names() {
        let mut existing = HashSet::from(["photo.png".to_string(), "Makefile".to_string()]);
        assert_eq!(unique_keep_both_name("photo.png", &existing), "photo (1).png");

        existing.insert("photo (1).png".to_string());
        assert_eq!(unique_keep_both_name("photo.png", &existing), "photo (2).png");

        assert_eq!(unique_keep_both_name("Makefile", &existing), "Makefile (1)");

        existing.insert(".env".to_string());
        assert_eq!(unique_keep_both_name(".env", &existing), ".env (1)");
    }

    #[test]
    fn format_updated_at_formats_timestamps_and_handles_none() {
        assert_eq!(format_updated_at(None), "-");

        let ts = 1_700_000_000i64;
        let expected = DateTime::from_timestamp(ts, 0)
            .unwrap()
            .with_timezone(&Local)
            .format("%Y-%m-%d %H:%M")
            .to_string();
        let actual = format_updated_at(Some(ts));
        assert_eq!(actual, expected);
        assert_eq!(actual.len(), 16);
    }

    #[test]
    fn format_permissions_formats_posix_mode() {
        assert_eq!(format_permissions(Some(0o755)), "rwxr-xr-x");
        assert_eq!(format_permissions(Some(0o644)), "rw-r--r--");
        assert_eq!(format_permissions(None), "---------");
    }
}
