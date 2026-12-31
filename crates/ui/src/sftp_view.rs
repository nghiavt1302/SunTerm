use std::collections::{HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Local};
use gpui::{
    AppContext, ClickEvent, ClipboardItem, Context, Entity, ExternalPaths, Focusable,
    InteractiveElement, IntoElement, KeyDownEvent, MouseButton, MouseDownEvent, ParentElement,
    Pixels, Point, Render, SharedString, StatefulInteractiveElement, Styled, WeakEntity, Window,
    anchored, deferred, div, hsla, prelude::FluentBuilder, px,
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

use crate::file_editor::{CodeEditor, EditorLanguage};
use crate::ssh_helper::{build_ssh_config_for_host, expand_tilde};
use crate::text_input::TextInput;
use crate::theme::{SharedTheme, ThemePalette};

const MAX_EDITOR_FILE_BYTES: u64 = 2 * 1024 * 1024;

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
struct InternalSftpDrag {
    source_side: PaneSide,
    entries: Vec<FsEntry>,
}

struct DragGhostView {
    label: String,
    is_dir: bool,
    palette: ThemePalette,
}

impl Render for DragGhostView {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        let icon = if self.is_dir { "📁" } else { "📄" };
        div()
            .flex()
            .flex_row()
            .items_center()
            .gap(px(6.0))
            .px(px(10.0))
            .py(px(5.0))
            .rounded(px(6.0))
            .bg(self.palette.surface)
            .border_1()
            .border_color(self.palette.accent)
            .shadow_md()
            .text_xs()
            .text_color(self.palette.text)
            .child(icon)
            .child(self.label.clone())
    }
}

#[derive(Debug, Clone)]
enum ConflictSource {
    External(PathBuf),
    Pane {
        source_side: PaneSide,
        source_path: String,
    },
}

#[derive(Debug, Clone)]
struct DropConflict {
    side: PaneSide,
    source: ConflictSource,
    dest_dir: String,
    file_name: String,
    is_dir: bool,
}

struct FileEditorModalState {
    side: PaneSide,
    file_path: String,
    file_name: String,
    provider: Arc<dyn FileSystemProvider>,
    saved_content: String,
    editor: Entity<CodeEditor>,
    loading: bool,
    saving: bool,
    dirty: bool,
    error: Option<String>,
    status_msg: Option<String>,
    confirm_discard: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConflictAction {
    Overwrite,
    KeepBoth,
    Skip,
    OverwriteAll,
    KeepBothAll,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CreateItemKind {
    Folder,
    File,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CreateItemModal {
    side: PaneSide,
    kind: CreateItemKind,
}

#[derive(Debug, Clone)]
struct SftpContextMenu {
    side: PaneSide,
    position: Point<Pixels>,
    target_entry: Option<FsEntry>,
}

#[derive(Debug, Clone)]
struct ChmodModalState {
    side: PaneSide,
    entry: FsEntry,
    mode: u32,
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
    selected_paths: HashSet<String>,
    selection_anchor: Option<String>,
    primary_selected: Option<String>,
    sort_column: SortColumn,
    sort_ascending: bool,
    loading: bool,
    error: Option<String>,
    show_source_picker: bool,
    show_hidden: bool,
    show_filter: bool,
    filter_input: Entity<TextInput>,
    filter_query: String,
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
        let view_filter_change = cx.entity().downgrade();
        let view_filter_esc = cx.entity().downgrade();
        let filter_input = cx.new(|cx| {
            TextInput::new("Filter files...", false, theme.clone(), cx)
                .on_change(move |val, window, cx| {
                    let query = val.to_string();
                    let view = view_filter_change.clone();
                    window.defer(cx, move |_window, cx| {
                        let _ = view.update(cx, |this, cx| {
                            this.pane_mut(side).filter_query = query;
                            cx.notify();
                        });
                    });
                })
                .on_escape(move |window, cx| {
                    let view = view_filter_esc.clone();
                    window.defer(cx, move |_window, cx| {
                        let _ = view.update(cx, |this, cx| {
                            let pane = this.pane_mut(side);
                            pane.show_filter = false;
                            pane.filter_query.clear();
                            let input = pane.filter_input.clone();
                            input.update(cx, |inp, cx| inp.clear(cx));
                            cx.notify();
                        });
                    });
                })
        });
        Self {
            source: PaneSource::Local,
            provider: None,
            ssh_conn: None,
            sudo_mode: false,
            current_path: String::new(),
            path_input,
            entries: Vec::new(),
            selected_paths: HashSet::new(),
            selection_anchor: None,
            primary_selected: None,
            sort_column: SortColumn::Name,
            sort_ascending: true,
            loading: false,
            error: None,
            show_source_picker: false,
            show_hidden: false,
            show_filter: false,
            filter_input,
            filter_query: String::new(),
        }
    }

    fn clear_selection(&mut self) {
        self.selected_paths.clear();
        self.selection_anchor = None;
        self.primary_selected = None;
    }

    fn select_single(&mut self, path: String) {
        self.selected_paths.clear();
        self.selected_paths.insert(path.clone());
        self.selection_anchor = Some(path.clone());
        self.primary_selected = Some(path);
    }

    fn toggle_select(&mut self, path: String) {
        if self.selected_paths.remove(&path) {
            if self.primary_selected.as_deref() == Some(path.as_str()) {
                self.primary_selected = self
                    .entries
                    .iter()
                    .find(|e| self.selected_paths.contains(&e.path))
                    .map(|e| e.path.clone())
                    .or_else(|| self.selected_paths.iter().next().cloned());
            }
            if self.selection_anchor.as_deref() == Some(path.as_str()) {
                self.selection_anchor = self.primary_selected.clone();
            }
        } else {
            self.selected_paths.insert(path.clone());
            self.selection_anchor = Some(path.clone());
            self.primary_selected = Some(path);
        }
    }

    fn select_range(&mut self, target_path: &str, visible_paths: &[String]) {
        let anchor = self
            .selection_anchor
            .as_deref()
            .unwrap_or(target_path);
        let range = compute_selection_range(visible_paths, anchor, target_path);
        self.selected_paths = range.into_iter().collect();
        if self.selection_anchor.is_none() {
            self.selection_anchor = Some(target_path.to_string());
        }
        self.primary_selected = Some(target_path.to_string());
    }

    fn visible_paths(&self) -> Vec<String> {
        self.entries
            .iter()
            .filter(|e| {
                is_entry_visible(&e.name, self.show_hidden)
                    && matches_filter(&e.name, &self.filter_query)
            })
            .map(|e| e.path.clone())
            .collect()
    }

    fn selected_entries(&self) -> Vec<FsEntry> {
        self.entries
            .iter()
            .filter(|e| self.selected_paths.contains(&e.path))
            .cloned()
            .collect()
    }

    fn selected_entry(&self) -> Option<&FsEntry> {
        if let Some(primary) = self.primary_selected.as_deref() {
            if let Some(entry) = self.entries.iter().find(|e| e.path == primary) {
                return Some(entry);
            }
        }
        self.entries
            .iter()
            .find(|e| self.selected_paths.contains(&e.path))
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
    queue_expanded: bool,
    local_edit_manager: LocalEditManager,
    local_edit_entries: Vec<LocalEditEntry>,
    pending_conflicts: VecDeque<DropConflict>,
    context_menu: Option<SftpContextMenu>,
    create_modal: Option<CreateItemModal>,
    create_input: Entity<TextInput>,
    rename_modal: Option<(PaneSide, FsEntry)>,
    rename_input: Entity<TextInput>,
    chmod_modal: Option<ChmodModalState>,
    chmod_input: Entity<TextInput>,
    confirm_delete: Option<(PaneSide, Vec<FsEntry>)>,
    file_editor_modal: Option<FileEditorModalState>,
    embedded_in_ssh: bool,
    sync_with_terminal: bool,
    split_ratio: f32,
    dragging_split: Option<(f32, f32)>,
    panes_width: Arc<Mutex<f32>>,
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
        let view_for_submit = cx.entity().downgrade();
        let view_for_esc = cx.entity().downgrade();
        let create_input = cx.new(|cx| {
            TextInput::new("name.ext", false, theme.clone(), cx)
                .on_submit(move |_, _window, cx| {
                    let _ = view_for_submit.update(cx, |this, cx| {
                        this.submit_create_item(cx);
                    });
                })
                .on_escape(move |_window, cx| {
                    let _ = view_for_esc.update(cx, |this, cx| {
                        this.create_modal = None;
                        cx.notify();
                    });
                })
        });
        let view_rename_submit = cx.entity().downgrade();
        let view_rename_esc = cx.entity().downgrade();
        let rename_input = cx.new(|cx| {
            TextInput::new("New name", false, theme.clone(), cx)
                .on_submit(move |_, window, cx| {
                    let view = view_rename_submit.clone();
                    window.defer(cx, move |_window, cx| {
                        let _ = view.update(cx, |this, cx| {
                            this.submit_rename_item(cx);
                        });
                    });
                })
                .on_escape(move |window, cx| {
                    let view = view_rename_esc.clone();
                    window.defer(cx, move |_window, cx| {
                        let _ = view.update(cx, |this, cx| {
                            this.rename_modal = None;
                            cx.notify();
                        });
                    });
                })
        });
        let view_chmod_change = cx.entity().downgrade();
        let view_chmod_submit = cx.entity().downgrade();
        let view_chmod_esc = cx.entity().downgrade();
        let chmod_input = cx.new(|cx| {
            TextInput::new("0644", false, theme.clone(), cx)
                .on_change(move |val, window, cx| {
                    let raw = val.to_string();
                    let view = view_chmod_change.clone();
                    window.defer(cx, move |_window, cx| {
                        let _ = view.update(cx, |this, cx| {
                            if let Some(parsed) = parse_octal_mode(&raw) {
                                if let Some(modal) = this.chmod_modal.as_mut() {
                                    modal.mode = parsed;
                                    cx.notify();
                                }
                            }
                        });
                    });
                })
                .on_submit(move |_, window, cx| {
                    let view = view_chmod_submit.clone();
                    window.defer(cx, move |_window, cx| {
                        let _ = view.update(cx, |this, cx| {
                            this.submit_chmod(cx);
                        });
                    });
                })
                .on_escape(move |window, cx| {
                    let view = view_chmod_esc.clone();
                    window.defer(cx, move |_window, cx| {
                        let _ = view.update(cx, |this, cx| {
                            this.chmod_modal = None;
                            cx.notify();
                        });
                    });
                })
        });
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
                        let became_non_empty = view.transfer_items.is_empty() && !items.is_empty();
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
                        if became_non_empty {
                            view.queue_expanded = true;
                        }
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
            queue_expanded: false,
            local_edit_manager,
            local_edit_entries: Vec::new(),
            pending_conflicts: VecDeque::new(),
            context_menu: None,
            create_modal: None,
            create_input,
            rename_modal: None,
            rename_input,
            chmod_modal: None,
            chmod_input,
            confirm_delete: None,
            file_editor_modal: None,
            embedded_in_ssh: false,
            sync_with_terminal: false,
            split_ratio: 0.5,
            dragging_split: None,
            panes_width: Arc::new(Mutex::new(1000.0)),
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

    pub fn with_terminal_sync(mut self, enabled: bool) -> Self {
        self.embedded_in_ssh = true;
        self.sync_with_terminal = enabled;
        self
    }

    pub fn sync_remote_cwd(&mut self, path: String, cx: &mut Context<Self>) {
        if self.sync_with_terminal
            && self.right.source.is_remote()
            && self.right.current_path != path
        {
            self.navigate_to(PaneSide::Right, path, cx);
        }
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
            pane.clear_selection();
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
            pane.clear_selection();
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
            pane.clear_selection();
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
            pane.clear_selection();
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
                    source: ConflictSource::External(source_path.clone()),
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

    fn handle_internal_drop(
        &mut self,
        dest_side: PaneSide,
        drag: &InternalSftpDrag,
        cx: &mut Context<Self>,
    ) {
        if drag.source_side == dest_side {
            return;
        }
        if self.pane(drag.source_side).provider.is_none()
            || self.pane(drag.source_side).current_path.is_empty()
            || self.pane(dest_side).provider.is_none()
            || self.pane(dest_side).current_path.is_empty()
        {
            self.pane_mut(dest_side).error =
                Some("Both panes must be connected before dragging files.".to_string());
            cx.notify();
            return;
        }

        let dest_dir = self.pane(dest_side).current_path.clone();
        let existing_names: HashSet<String> = self
            .pane(dest_side)
            .entries
            .iter()
            .map(|e| e.name.clone())
            .collect();

        for entry in &drag.entries {
            if existing_names.contains(&entry.name) {
                self.pending_conflicts.push_back(DropConflict {
                    side: dest_side,
                    source: ConflictSource::Pane {
                        source_side: drag.source_side,
                        source_path: entry.path.clone(),
                    },
                    dest_dir: dest_dir.clone(),
                    file_name: entry.name.clone(),
                    is_dir: entry.is_dir,
                });
            } else {
                self.enqueue_pane_transfer(
                    drag.source_side,
                    dest_side,
                    entry.path.clone(),
                    dest_dir.clone(),
                    entry.name.clone(),
                    entry.is_dir,
                    cx,
                );
            }
        }

        cx.notify();
    }

    fn enqueue_pane_transfer(
        &mut self,
        source_side: PaneSide,
        dest_side: PaneSide,
        source_path: String,
        dest_dir: String,
        target_name: String,
        is_dir: bool,
        cx: &mut Context<Self>,
    ) {
        let Some(src_provider) = self.pane(source_side).provider.clone() else {
            return;
        };
        let Some(dst_provider) = self.pane(dest_side).provider.clone() else {
            return;
        };
        let direction = match (
            self.pane(source_side).source.is_remote(),
            self.pane(dest_side).source.is_remote(),
        ) {
            (false, true) => TransferDirection::Upload,
            (true, false) => TransferDirection::Download,
            (true, true) => TransferDirection::RemoteToRemote,
            (false, false) => TransferDirection::LocalToLocal,
        };
        let dest_path = join_remote_path(&dest_dir, &target_name);

        self.queue_expanded = true;

        if !is_dir {
            let _guard = self.tokio_handle.enter();
            self.transfer_queue.enqueue(
                direction,
                src_provider,
                source_path,
                dst_provider,
                dest_path,
            );
            self.transfer_items = self.transfer_queue.list();
            cx.notify();
            return;
        }

        let queue = self.transfer_queue.clone();
        let (tx, rx) = flume::bounded(1);
        self.tokio_handle.spawn(async move {
            let res = enqueue_provider_directory_recursive(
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
                                view.refresh_pane(dest_side, cx);
                            }
                        }
                        Err(err) => {
                            view.pane_mut(dest_side).error =
                                Some(format!("Directory transfer failed: {err}"));
                        }
                    }
                    cx.notify();
                });
            }
        })
        .detach();
    }

    fn enqueue_conflict_transfer(
        &mut self,
        conflict: DropConflict,
        target_name: String,
        cx: &mut Context<Self>,
    ) {
        match conflict.source {
            ConflictSource::External(source_path) => {
                self.enqueue_external_transfer(
                    conflict.side,
                    source_path,
                    conflict.dest_dir,
                    target_name,
                    conflict.is_dir,
                    cx,
                );
            }
            ConflictSource::Pane {
                source_side,
                source_path,
            } => {
                self.enqueue_pane_transfer(
                    source_side,
                    conflict.side,
                    source_path,
                    conflict.dest_dir,
                    target_name,
                    conflict.is_dir,
                    cx,
                );
            }
        }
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

        self.queue_expanded = true;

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
                    let target_name = conflict.file_name.clone();
                    self.enqueue_conflict_transfer(conflict, target_name, cx);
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
                    self.enqueue_conflict_transfer(conflict, new_name, cx);
                }
            }
            ConflictAction::Skip => {
                let _ = self.pending_conflicts.pop_front();
            }
            ConflictAction::OverwriteAll => {
                let conflicts: Vec<DropConflict> = self.pending_conflicts.drain(..).collect();
                for conflict in conflicts {
                    let target_name = conflict.file_name.clone();
                    self.enqueue_conflict_transfer(conflict, target_name, cx);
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
                    self.enqueue_conflict_transfer(conflict, new_name, cx);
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

    fn open_create_modal(
        &mut self,
        side: PaneSide,
        kind: CreateItemKind,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.context_menu = None;
        self.create_modal = Some(CreateItemModal { side, kind });
        self.create_input.update(cx, |inp, cx| inp.clear(cx));
        let fh = self.create_input.read(cx).focus_handle(cx);
        window.defer(cx, move |window, cx| {
            window.focus(&fh, cx);
        });
        cx.notify();
    }

    fn submit_create_item(&mut self, cx: &mut Context<Self>) {
        let Some(modal) = self.create_modal else {
            return;
        };
        let raw_name = self.create_input.read(cx).value().to_string();
        let name = match validate_new_entry_name(&raw_name) {
            Ok(valid) => valid,
            Err(err) => {
                self.pane_mut(modal.side).error = Some(err.to_string());
                cx.notify();
                return;
            }
        };
        let Some(provider) = self.pane(modal.side).provider.clone() else {
            self.create_modal = None;
            cx.notify();
            return;
        };
        let current = self.pane(modal.side).current_path.clone();
        let is_dotfile = name.starts_with('.');
        let target_path = join_remote_path(&current, name);

        self.create_input.update(cx, |inp, cx| inp.clear(cx));
        self.create_modal = None;
        self.pane_mut(modal.side).error = None;
        cx.notify();

        let (tx, rx) = flume::bounded(1);
        let path_for_task = target_path.clone();
        self.tokio_handle.spawn(async move {
            let res = match modal.kind {
                CreateItemKind::Folder => provider.mkdir(&path_for_task).await,
                CreateItemKind::File => provider.write_file(&path_for_task, &[]).await,
            };
            let _ = tx.send(res);
        });

        let side = modal.side;
        let kind = modal.kind;
        cx.spawn(async move |this: WeakEntity<Self>, cx| {
            if let Ok(result) = rx.recv_async().await {
                let _ = this.update(cx, |view, cx| match result {
                    Ok(()) => {
                        if is_dotfile {
                            view.pane_mut(side).show_hidden = true;
                        }
                        view.pane_mut(side).select_single(target_path);
                        view.refresh_pane(side, cx);
                    }
                    Err(err) => {
                        let label = match kind {
                            CreateItemKind::Folder => "Create folder failed",
                            CreateItemKind::File => "Create file failed",
                        };
                        view.pane_mut(side).error = Some(format!("{label}: {err}"));
                        cx.notify();
                    }
                });
            }
        })
        .detach();
    }

    fn submit_rename_item(&mut self, cx: &mut Context<Self>) {
        let Some((side, entry)) = self.rename_modal.clone() else {
            return;
        };
        let raw_name = self.rename_input.read(cx).value().to_string();
        let new_name = match validate_new_entry_name(&raw_name) {
            Ok(valid) => valid.to_string(),
            Err(err) => {
                self.pane_mut(side).error = Some(err.to_string());
                cx.notify();
                return;
            }
        };
        if new_name == entry.name {
            self.rename_modal = None;
            cx.notify();
            return;
        }
        let Some(provider) = self.pane(side).provider.clone() else {
            self.rename_modal = None;
            cx.notify();
            return;
        };

        let parent = parent_path(&entry.path);
        let new_path = join_remote_path(&parent, &new_name);
        let is_dotfile = new_name.starts_with('.');

        self.rename_modal = None;
        self.pane_mut(side).error = None;
        cx.notify();

        let from_path = entry.path.clone();
        let to_path = new_path.clone();
        let (tx, rx) = flume::bounded(1);
        self.tokio_handle.spawn(async move {
            let res = provider.rename(&from_path, &to_path).await;
            let _ = tx.send(res);
        });

        cx.spawn(async move |this: WeakEntity<Self>, cx| {
            if let Ok(result) = rx.recv_async().await {
                let _ = this.update(cx, |view, cx| match result {
                    Ok(()) => {
                        if is_dotfile {
                            view.pane_mut(side).show_hidden = true;
                        }
                        view.refresh_pane(side, cx);
                        view.pane_mut(side).select_single(new_path);
                    }
                    Err(err) => {
                        view.pane_mut(side).error = Some(format!("Rename failed: {err}"));
                        cx.notify();
                    }
                });
            }
        })
        .detach();
    }

    fn submit_chmod(&mut self, cx: &mut Context<Self>) {
        let Some(modal) = self.chmod_modal.clone() else {
            return;
        };
        let raw = self.chmod_input.read(cx).value().to_string();
        let Some(mode) = parse_octal_mode(&raw) else {
            self.pane_mut(modal.side).error =
                Some("Invalid octal mode (expected 3–4 octal digits, e.g. 755).".to_string());
            cx.notify();
            return;
        };
        let Some(provider) = self.pane(modal.side).provider.clone() else {
            self.chmod_modal = None;
            cx.notify();
            return;
        };

        self.chmod_modal = None;
        self.pane_mut(modal.side).error = None;
        cx.notify();

        let path = modal.entry.path;
        let side = modal.side;
        let (tx, rx) = flume::bounded(1);
        self.tokio_handle.spawn(async move {
            let res = provider.chmod(&path, mode).await;
            let _ = tx.send(res);
        });

        cx.spawn(async move |this: WeakEntity<Self>, cx| {
            if let Ok(result) = rx.recv_async().await {
                let _ = this.update(cx, |view, cx| match result {
                    Ok(()) => view.refresh_pane(side, cx),
                    Err(err) => {
                        view.pane_mut(side).error = Some(format!("chmod failed: {err}"));
                        cx.notify();
                    }
                });
            }
        })
        .detach();
    }

    fn delete_entries(&mut self, side: PaneSide, entries: Vec<FsEntry>, cx: &mut Context<Self>) {
        if entries.is_empty() {
            return;
        }
        let Some(provider) = self.pane(side).provider.clone() else {
            return;
        };

        let (tx, rx) = flume::bounded(1);
        self.tokio_handle.spawn(async move {
            let mut errors = Vec::new();
            for entry in entries {
                if let Err(err) = provider.remove(&entry.path, entry.is_dir).await {
                    errors.push(format!("{}: {err}", entry.name));
                }
            }
            let _ = tx.send(errors);
        });

        cx.spawn(async move |this: WeakEntity<Self>, cx| {
            if let Ok(errors) = rx.recv_async().await {
                let _ = this.update(cx, |view, cx| {
                    view.pane_mut(side).clear_selection();
                    view.refresh_pane(side, cx);
                    if !errors.is_empty() {
                        view.pane_mut(side).error =
                            Some(format!("Delete failed: {}", errors.join("; ")));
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

        let entries = self.pane(from_side).selected_entries();
        if entries.is_empty() {
            self.pane_mut(from_side).error = Some("Select a file or folder to transfer".to_string());
            cx.notify();
            return;
        }

        let dst_dir = self.pane(to_side).current_path.clone();
        if dst_dir.is_empty() || self.pane(to_side).provider.is_none() {
            return;
        }

        for entry in entries {
            self.enqueue_pane_transfer(
                from_side,
                to_side,
                entry.path,
                dst_dir.clone(),
                entry.name,
                entry.is_dir,
                cx,
            );
        }
    }

    fn open_builtin_editor(
        &mut self,
        side: PaneSide,
        entry: FsEntry,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if entry.is_dir {
            return;
        }
        if entry.size > MAX_EDITOR_FILE_BYTES {
            self.pane_mut(side).error = Some(format!(
                "Cannot open '{}': file is too large ({}, max 2.0 MB).",
                entry.name,
                format_size(entry.size)
            ));
            cx.notify();
            return;
        }
        let Some(provider) = self.pane(side).provider.clone() else {
            return;
        };

        let view_change = cx.entity().downgrade();
        let view_save = cx.entity().downgrade();
        let view_escape = cx.entity().downgrade();
        let language = EditorLanguage::from_filename(&entry.name);
        let editor = cx.new(|cx| {
            let mut ed = CodeEditor::new(String::new(), self.theme.clone(), cx)
                .on_change(move |_window, cx| {
                    let _ = view_change.update(cx, |this, cx| {
                        if let Some(modal) = this.file_editor_modal.as_mut() {
                            let current = modal.editor.read(cx).text();
                            modal.dirty = current != modal.saved_content;
                            modal.status_msg = None;
                            cx.notify();
                        }
                    });
                })
                .on_save(move |_window, cx| {
                    let _ = view_save.update(cx, |this, cx| {
                        this.save_builtin_editor(false, cx);
                    });
                })
                .on_escape(move |_window, cx| {
                    let _ = view_escape.update(cx, |this, cx| {
                        this.request_close_builtin_editor(cx);
                    });
                });
            ed.set_language(language, cx);
            ed
        });

        let file_path = entry.path.clone();
        self.pane_mut(side).error = None;
        self.file_editor_modal = Some(FileEditorModalState {
            side,
            file_path: file_path.clone(),
            file_name: entry.name,
            provider: provider.clone(),
            saved_content: String::new(),
            editor,
            loading: true,
            saving: false,
            dirty: false,
            error: None,
            status_msg: None,
            confirm_discard: false,
        });
        cx.notify();

        let path_for_task = file_path.clone();
        let (tx, rx) = flume::bounded(1);
        self.tokio_handle.spawn(async move {
            let res = provider.read_file(&path_for_task).await;
            let _ = tx.send(res);
        });

        cx.spawn_in(window, async move |this: WeakEntity<Self>, cx| {
            if let Ok(result) = rx.recv_async().await {
                let _ = this.update_in(cx, |view, window, cx| {
                    let Some(modal) = view.file_editor_modal.as_mut() else {
                        return;
                    };
                    if modal.file_path != file_path {
                        return;
                    }
                    match result {
                        Ok(bytes) => match String::from_utf8(bytes) {
                            Ok(text) => {
                                let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
                                modal.saved_content = normalized.clone();
                                let editor = modal.editor.clone();
                                editor.update(cx, |e, cx| e.set_text(normalized, cx));
                                modal.loading = false;
                                modal.dirty = false;
                                let fh = editor.read(cx).focus_handle(cx);
                                window.defer(cx, move |window, cx| {
                                    window.focus(&fh, cx);
                                });
                            }
                            Err(_) => {
                                modal.loading = false;
                                modal.error = Some(
                                    "Cannot edit binary file in built-in text editor.".to_string(),
                                );
                            }
                        },
                        Err(err) => {
                            modal.loading = false;
                            modal.error = Some(format!("Failed to read file: {err}"));
                        }
                    }
                    cx.notify();
                });
            }
        })
        .detach();
    }

    fn save_builtin_editor(&mut self, close_after: bool, cx: &mut Context<Self>) {
        let Some(modal) = self.file_editor_modal.as_mut() else {
            return;
        };
        if modal.loading || modal.saving {
            return;
        }
        let content = modal.editor.read(cx).text().to_string();
        let provider = modal.provider.clone();
        let file_path = modal.file_path.clone();
        let side = modal.side;
        modal.saving = true;
        modal.error = None;
        modal.status_msg = None;
        cx.notify();

        let bytes = content.as_bytes().to_vec();
        let path_for_task = file_path.clone();
        let (tx, rx) = flume::bounded(1);
        self.tokio_handle.spawn(async move {
            let res = provider.write_file(&path_for_task, &bytes).await;
            let _ = tx.send(res);
        });

        cx.spawn(async move |this: WeakEntity<Self>, cx| {
            if let Ok(result) = rx.recv_async().await {
                let _ = this.update(cx, |view, cx| {
                    let Some(modal) = view.file_editor_modal.as_mut() else {
                        return;
                    };
                    if modal.file_path != file_path {
                        return;
                    }
                    match result {
                        Ok(()) => {
                            modal.saved_content = content;
                            modal.dirty = modal.editor.read(cx).text() != modal.saved_content;
                            modal.saving = false;
                            modal.confirm_discard = false;
                            modal.status_msg = Some("Saved".to_string());
                            if close_after && !modal.dirty {
                                view.file_editor_modal = None;
                            }
                            view.refresh_pane(side, cx);
                        }
                        Err(err) => {
                            modal.saving = false;
                            modal.error = Some(format!("Save failed: {err}"));
                        }
                    }
                    cx.notify();
                });
            }
        })
        .detach();
    }

    fn request_close_builtin_editor(&mut self, cx: &mut Context<Self>) {
        let Some(modal) = self.file_editor_modal.as_mut() else {
            return;
        };
        if !modal.dirty {
            self.file_editor_modal = None;
        } else {
            modal.confirm_discard = true;
        }
        cx.notify();
    }

    #[allow(dead_code)]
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

        div()
            .flex()
            .flex_col()
            .flex_1()
            .size_full()
            .min_w(px(0.0))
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
                            .when(self.embedded_in_ssh && side == PaneSide::Right, |el| {
                                let sync_on = self.sync_with_terminal;
                                el.child(
                                    div()
                                        .id("sftp-sync-cd-toggle")
                                        .px(px(7.0))
                                        .py(px(4.0))
                                        .rounded(px(4.0))
                                        .bg(if sync_on {
                                            palette.accent_soft
                                        } else {
                                            palette.bg
                                        })
                                        .border_1()
                                        .border_color(if sync_on {
                                            palette.accent
                                        } else {
                                            palette.border
                                        })
                                        .text_xs()
                                        .text_color(if sync_on {
                                            palette.accent
                                        } else {
                                            palette.text_muted
                                        })
                                        .hover(|s| s.bg(palette.hover).text_color(palette.text))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.sync_with_terminal = !this.sync_with_terminal;
                                            cx.notify();
                                        }))
                                        .child("⇄ Sync cd"),
                                )
                            })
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
                            .child({
                                let show_filter = pane.show_filter;
                                let filter_active =
                                    show_filter || !pane.filter_query.trim().is_empty();
                                div()
                                    .id(("sftp-filter-toggle", side_key))
                                    .px(px(7.0))
                                    .py(px(4.0))
                                    .rounded(px(4.0))
                                    .bg(if filter_active {
                                        palette.accent_soft
                                    } else {
                                        palette.bg
                                    })
                                    .border_1()
                                    .border_color(if filter_active {
                                        palette.accent
                                    } else {
                                        palette.border
                                    })
                                    .text_xs()
                                    .text_color(if filter_active {
                                        palette.accent
                                    } else {
                                        palette.text_muted
                                    })
                                    .hover(|s| s.bg(palette.hover).text_color(palette.text))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        let p = this.pane_mut(side);
                                        p.show_filter = !p.show_filter;
                                        if p.show_filter {
                                            let fh = p.filter_input.read(cx).focus_handle(cx);
                                            window.defer(cx, move |window, cx| {
                                                window.focus(&fh, cx);
                                            });
                                        } else {
                                            p.filter_query.clear();
                                            let input = p.filter_input.clone();
                                            input.update(cx, |inp, cx| inp.clear(cx));
                                        }
                                        cx.notify();
                                    }))
                                    .child("🔍")
                            })
                            .child({
                                let show_hidden = pane.show_hidden;
                                div()
                                    .id(("sftp-hidden-toggle", side_key))
                                    .px(px(7.0))
                                    .py(px(4.0))
                                    .rounded(px(4.0))
                                    .bg(if show_hidden {
                                        palette.accent_soft
                                    } else {
                                        palette.bg
                                    })
                                    .border_1()
                                    .border_color(if show_hidden {
                                        palette.accent
                                    } else {
                                        palette.border
                                    })
                                    .text_xs()
                                    .text_color(if show_hidden {
                                        palette.accent
                                    } else {
                                        palette.text_muted
                                    })
                                    .hover(|s| s.bg(palette.hover).text_color(palette.text))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let p = this.pane_mut(side);
                                        p.show_hidden = !p.show_hidden;
                                        cx.notify();
                                    }))
                                    .child(if show_hidden {
                                        "☑ Hidden"
                                    } else {
                                        "☐ Hidden"
                                    })
                            })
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
            // Path navigation row
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .px(px(10.0))
                    .py(px(6.0))
                    .bg(palette.titlebar)
                    .border_b_1()
                    .border_color(palette.border)
                    .gap(px(6.0))
                    .child(
                        div()
                            .id(("sftp-up", side_key))
                            .w(px(28.0))
                            .h(px(26.0))
                            .flex_shrink_0()
                            .flex()
                            .items_center()
                            .justify_center()
                            .rounded(px(4.0))
                            .bg(palette.bg)
                            .border_1()
                            .border_color(palette.border)
                            .text_sm()
                            .text_color(palette.text)
                            .hover(|s| s.bg(palette.hover))
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.navigate_up(side, cx);
                            }))
                            .child("←"),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(100.0))
                            .child(pane.path_input.clone()),
                    ),
            )
            // Compact filter row (when enabled)
            .when(pane.show_filter, |el| {
                el.child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .px(px(10.0))
                        .py(px(4.0))
                        .bg(palette.surface)
                        .border_b_1()
                        .border_color(palette.border)
                        .gap(px(6.0))
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(80.0))
                                .child(pane.filter_input.clone()),
                        )
                        .child(
                            div()
                                .id(("sftp-filter-close", side_key))
                                .px(px(6.0))
                                .py(px(3.0))
                                .rounded(px(4.0))
                                .bg(palette.bg)
                                .border_1()
                                .border_color(palette.border)
                                .text_xs()
                                .text_color(palette.text_muted)
                                .hover(|s| s.bg(palette.hover).text_color(palette.text))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    let p = this.pane_mut(side);
                                    p.show_filter = false;
                                    p.filter_query.clear();
                                    let input = p.filter_input.clone();
                                    input.update(cx, |inp, cx| inp.clear(cx));
                                    cx.notify();
                                }))
                                .child("✕"),
                        ),
                )
            })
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
                    .drag_over::<InternalSftpDrag>(move |style, _, _, _| {
                        style.border_color(palette.accent).bg(palette.accent_soft)
                    })
                    .on_drop(cx.listener(move |this, drag: &InternalSftpDrag, _, cx| {
                        this.handle_internal_drop(side, drag, cx);
                    }))
                    .on_mouse_down(
                        MouseButton::Right,
                        cx.listener(move |this, event: &MouseDownEvent, _, cx| {
                            this.context_menu = Some(SftpContextMenu {
                                side,
                                position: event.position,
                                target_entry: None,
                            });
                            cx.notify();
                        }),
                    )
                    .when(pane.loading, |el| {
                        el.child(
                            div()
                                .p(px(12.0))
                                .text_xs()
                                .text_color(palette.text_muted)
                                .child("Loading directory..."),
                        )
                    })
                    .when(
                        !pane.loading
                            && pane.entries.iter().all(|e| {
                                !(is_entry_visible(&e.name, pane.show_hidden)
                                    && matches_filter(&e.name, &pane.filter_query))
                            }),
                        |el| {
                            let msg = if pane.entries.is_empty() {
                                "Directory is empty. Drag files here to upload."
                            } else if !pane.filter_query.trim().is_empty() {
                                "No items match filter."
                            } else {
                                "Only hidden items in this folder. Enable 'Hidden' to view."
                            };
                            el.child(
                                div()
                                    .p(px(12.0))
                                    .text_xs()
                                    .text_color(palette.text_muted)
                                    .child(msg),
                            )
                        },
                    )
                    .children(
                        pane.entries
                            .iter()
                            .filter(|e| {
                                is_entry_visible(&e.name, pane.show_hidden)
                                    && matches_filter(&e.name, &pane.filter_query)
                            })
                            .enumerate()
                            .map(|(idx, entry)| {
                        let is_selected = pane.selected_paths.contains(&entry.path);
                        let drag_entries = if is_selected {
                            let sel = pane.selected_entries();
                            if sel.is_empty() {
                                vec![entry.clone()]
                            } else {
                                sel
                            }
                        } else {
                            vec![entry.clone()]
                        };
                        let entry_path = entry.path.clone();
                        let entry_for_ctx = entry.clone();
                        let entry_for_click = entry.clone();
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
                            .on_drag(
                                InternalSftpDrag {
                                    source_side: side,
                                    entries: drag_entries,
                                },
                                move |drag, _, _, cx| {
                                    let (label, is_dir) = if drag.entries.len() > 1 {
                                        (format!("{} items", drag.entries.len()), false)
                                    } else if let Some(first) = drag.entries.first() {
                                        (first.name.clone(), first.is_dir)
                                    } else {
                                        ("0 items".to_string(), false)
                                    };
                                    cx.new(move |_| DragGhostView {
                                        label,
                                        is_dir,
                                        palette,
                                    })
                                },
                            )
                            .on_mouse_down(
                                MouseButton::Right,
                                cx.listener(move |this, event: &MouseDownEvent, _, cx| {
                                    cx.stop_propagation();
                                    if !this.pane(side).selected_paths.contains(&entry_for_ctx.path)
                                    {
                                        this.pane_mut(side)
                                            .select_single(entry_for_ctx.path.clone());
                                    }
                                    this.context_menu = Some(SftpContextMenu {
                                        side,
                                        position: event.position,
                                        target_entry: Some(entry_for_ctx.clone()),
                                    });
                                    cx.notify();
                                }),
                            )
                            .on_click(cx.listener(move |this, event: &ClickEvent, window, cx| {
                                this.context_menu = None;
                                let modifiers = event.modifiers();
                                if modifiers.platform {
                                    this.pane_mut(side).toggle_select(entry_path.clone());
                                    cx.notify();
                                } else if modifiers.shift {
                                    let visible = this.pane(side).visible_paths();
                                    this.pane_mut(side).select_range(&entry_path, &visible);
                                    cx.notify();
                                } else {
                                    this.pane_mut(side).select_single(entry_path.clone());
                                    if event.click_count() >= 2 {
                                        if entry_is_dir {
                                            this.navigate_to(side, entry_path.clone(), cx);
                                        } else {
                                            this.open_builtin_editor(
                                                side,
                                                entry_for_click.clone(),
                                                window,
                                                cx,
                                            );
                                        }
                                    } else {
                                        cx.notify();
                                    }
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

    fn render_context_menu(
        &self,
        menu: &SftpContextMenu,
        palette: ThemePalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let side = menu.side;
        let selected_entries = self.pane(side).selected_entries();
        let selected_count = selected_entries.len();
        let copy_label = if selected_count > 1 {
            match side {
                PaneSide::Left => format!("Copy {selected_count} items →"),
                PaneSide::Right => format!("← Copy {selected_count} items"),
            }
        } else {
            match side {
                PaneSide::Left => "Copy to Right →".to_string(),
                PaneSide::Right => "← Copy to Left".to_string(),
            }
        };
        let delete_label = if selected_count > 1 {
            format!("Delete ({selected_count} items)")
        } else {
            "Delete".to_string()
        };
        let target_is_file = menu.target_entry.as_ref().map(|e| !e.is_dir).unwrap_or(false);
        let has_target = menu.target_entry.is_some();
        let single_target = has_target && selected_count == 1;

        let item_row = |id: &'static str, label: String, is_danger: bool| {
            let text_color = if is_danger {
                palette.danger
            } else {
                palette.text
            };
            let hover_bg = if is_danger {
                palette.danger_soft
            } else {
                palette.hover
            };
            div()
                .id(id)
                .px(px(10.0))
                .py(px(6.0))
                .rounded(px(4.0))
                .text_xs()
                .text_color(text_color)
                .hover(move |s| s.bg(hover_bg))
                .cursor_pointer()
                .child(label)
        };

        div()
            .id("sftp-ctx-backdrop")
            .absolute()
            .inset_0()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    this.context_menu = None;
                    cx.notify();
                }),
            )
            .on_mouse_down(
                MouseButton::Right,
                cx.listener(|this, _, _, cx| {
                    this.context_menu = None;
                    cx.notify();
                }),
            )
            .child(deferred(
                anchored()
                    .position(menu.position)
                    .snap_to_window_with_margin(px(8.0))
                    .child(
                        div()
                            .id("sftp-ctx-menu")
                            .flex()
                            .flex_col()
                            .w(px(205.0))
                            .p(px(4.0))
                            .gap(px(2.0))
                            .rounded(px(6.0))
                            .bg(palette.surface)
                            .border_1()
                            .border_color(palette.border)
                            .shadow_lg()
                            .on_mouse_down(MouseButton::Left, |_, _, cx| {
                                cx.stop_propagation();
                            })
                            .on_mouse_down(MouseButton::Right, |_, _, cx| {
                                cx.stop_propagation();
                            })
                            .when(single_target && target_is_file, |el| {
                                let entry = menu.target_entry.clone();
                                el.child(
                                    item_row("sftp-ctx-edit-file", "Edit File".to_string(), false)
                                        .on_click(cx.listener(move |this, _, window, cx| {
                                            this.context_menu = None;
                                            if let Some(entry) = entry.clone() {
                                                this.open_builtin_editor(side, entry, window, cx);
                                            }
                                        })),
                                )
                            })
                            .when(has_target, |el| {
                                let entry_for_rename = menu.target_entry.clone();
                                let entry_for_chmod = menu.target_entry.clone();
                                let paths_for_copy: Vec<String> = if selected_entries.is_empty() {
                                    menu.target_entry
                                        .iter()
                                        .map(|e| e.path.clone())
                                        .collect()
                                } else {
                                    selected_entries.iter().map(|e| e.path.clone()).collect()
                                };
                                el.child(
                                    item_row("sftp-ctx-copy", copy_label.clone(), false).on_click(
                                        cx.listener(move |this, _, _, cx| {
                                            this.context_menu = None;
                                            this.enqueue_copy(side, cx);
                                        }),
                                    ),
                                )
                                .when(single_target, |el| {
                                    el.child(
                                        item_row("sftp-ctx-rename", "Rename...".to_string(), false)
                                            .on_click(cx.listener(move |this, _, window, cx| {
                                                this.context_menu = None;
                                                if let Some(entry) = entry_for_rename.clone() {
                                                    let current_name = entry.name.clone();
                                                    this.rename_modal = Some((side, entry));
                                                    this.rename_input.update(cx, |inp, cx| {
                                                        inp.set_value(current_name, cx);
                                                    });
                                                    let fh = this
                                                        .rename_input
                                                        .read(cx)
                                                        .focus_handle(cx);
                                                    window.defer(cx, move |window, cx| {
                                                        window.focus(&fh, cx);
                                                    });
                                                    cx.notify();
                                                }
                                            })),
                                    )
                                    .child(
                                        item_row(
                                            "sftp-ctx-chmod",
                                            "Permissions (chmod)...".to_string(),
                                            false,
                                        )
                                        .on_click(cx.listener(move |this, _, window, cx| {
                                            this.context_menu = None;
                                            if let Some(entry) = entry_for_chmod.clone() {
                                                let mode =
                                                    entry.permissions.unwrap_or(0o644) & 0o7777;
                                                this.chmod_modal = Some(ChmodModalState {
                                                    side,
                                                    entry,
                                                    mode,
                                                });
                                                this.chmod_input.update(cx, |inp, cx| {
                                                    inp.set_value(format!("{mode:03o}"), cx);
                                                });
                                                let fh =
                                                    this.chmod_input.read(cx).focus_handle(cx);
                                                window.defer(cx, move |window, cx| {
                                                    window.focus(&fh, cx);
                                                });
                                                cx.notify();
                                            }
                                        })),
                                    )
                                })
                                .child(
                                    item_row("sftp-ctx-copy-path", "Copy Path".to_string(), false)
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.context_menu = None;
                                            if !paths_for_copy.is_empty() {
                                                cx.write_to_clipboard(ClipboardItem::new_string(
                                                    paths_for_copy.join("\n"),
                                                ));
                                            }
                                            cx.notify();
                                        })),
                                )
                            })
                            .when(has_target, |el| {
                                let entries_for_delete = if selected_entries.is_empty() {
                                    menu.target_entry.clone().into_iter().collect()
                                } else {
                                    selected_entries.clone()
                                };
                                el.child(
                                    item_row("sftp-ctx-delete", delete_label.clone(), true)
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.context_menu = None;
                                            if !entries_for_delete.is_empty() {
                                                this.confirm_delete =
                                                    Some((side, entries_for_delete.clone()));
                                                cx.notify();
                                            }
                                        })),
                                )
                                .child(
                                    div()
                                        .h(px(1.0))
                                        .my(px(2.0))
                                        .mx(px(4.0))
                                        .bg(palette.border),
                                )
                            })
                            .child(
                                item_row("sftp-ctx-new-file", "New File...".to_string(), false)
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        this.open_create_modal(
                                            side,
                                            CreateItemKind::File,
                                            window,
                                            cx,
                                        );
                                    })),
                            )
                            .child(
                                item_row(
                                    "sftp-ctx-new-folder",
                                    "New Folder...".to_string(),
                                    false,
                                )
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    this.open_create_modal(
                                        side,
                                        CreateItemKind::Folder,
                                        window,
                                        cx,
                                    );
                                })),
                            )
                            .when(!has_target, |el| {
                                el.child(
                                    div()
                                        .h(px(1.0))
                                        .my(px(2.0))
                                        .mx(px(4.0))
                                        .bg(palette.border),
                                )
                                .child(
                                    item_row("sftp-ctx-refresh", "Refresh".to_string(), false)
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.context_menu = None;
                                            this.refresh_pane(side, cx);
                                        })),
                                )
                            }),
                    ),
            ))
    }

    fn render_file_editor_modal(
        &self,
        modal: &FileEditorModalState,
        palette: ThemePalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let (line, col) = modal.editor.read(cx).cursor_line_col();
        let line_count = modal.editor.read(cx).line_count();
        let can_save = !modal.loading && !modal.saving;

        let status_badge: Option<(String, gpui::Hsla)> = if modal.saving {
            Some(("Saving...".to_string(), palette.warning))
        } else if let Some(msg) = &modal.status_msg {
            Some((msg.clone(), palette.success))
        } else if modal.dirty {
            Some(("Modified".to_string(), palette.warning))
        } else {
            None
        };

        div()
            .id("sftp-editor-backdrop")
            .absolute()
            .inset_0()
            .flex()
            .items_center()
            .justify_center()
            .p(px(28.0))
            .bg(hsla(0.0, 0.0, 0.0, 0.55))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    this.request_close_builtin_editor(cx);
                }),
            )
            .child(
                div()
                    .id("sftp-editor-dialog")
                    .flex()
                    .flex_col()
                    .w(px(900.0))
                    .max_w_full()
                    .h(px(620.0))
                    .max_h_full()
                    .rounded(px(8.0))
                    .bg(palette.surface)
                    .border_1()
                    .border_color(palette.border)
                    .shadow_lg()
                    .overflow_hidden()
                    .on_mouse_down(MouseButton::Left, |_, _, cx| {
                        cx.stop_propagation();
                    })
                    // Header
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .px(px(14.0))
                            .py(px(10.0))
                            .gap(px(12.0))
                            .bg(palette.titlebar)
                            .border_b_1()
                            .border_color(palette.border)
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .flex_1()
                                    .min_w(px(0.0))
                                    .gap(px(2.0))
                                    .child(
                                        div()
                                            .flex()
                                            .flex_row()
                                            .items_center()
                                            .gap(px(6.0))
                                            .text_sm()
                                            .text_color(palette.text)
                                            .child(modal.file_name.clone())
                                            .when(modal.dirty, |el| {
                                                el.child(
                                                    div()
                                                        .text_color(palette.warning)
                                                        .child("•"),
                                                )
                                            }),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(palette.text_muted)
                                            .overflow_hidden()
                                            .child(modal.file_path.clone()),
                                    ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .flex_shrink_0()
                                    .gap(px(8.0))
                                    .child(
                                        div()
                                            .id("sftp-editor-save")
                                            .px(px(12.0))
                                            .py(px(5.0))
                                            .rounded(px(5.0))
                                            .bg(if can_save {
                                                palette.accent
                                            } else {
                                                palette.accent_soft
                                            })
                                            .text_xs()
                                            .text_color(if can_save {
                                                palette.accent_fg
                                            } else {
                                                palette.text_muted
                                            })
                                            .when(can_save, |el| el.cursor_pointer())
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.save_builtin_editor(false, cx);
                                            }))
                                            .child(if modal.saving {
                                                "Saving..."
                                            } else {
                                                "Save (⌘S)"
                                            }),
                                    )
                                    .child(
                                        div()
                                            .id("sftp-editor-close")
                                            .px(px(10.0))
                                            .py(px(5.0))
                                            .rounded(px(5.0))
                                            .bg(palette.bg)
                                            .border_1()
                                            .border_color(palette.border)
                                            .text_xs()
                                            .text_color(palette.text)
                                            .hover(|s| s.bg(palette.hover))
                                            .cursor_pointer()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.request_close_builtin_editor(cx);
                                            }))
                                            .child("Close (✕)"),
                                    ),
                            ),
                    )
                    // Optional error bar
                    .when_some(modal.error.clone(), |el, err| {
                        el.child(
                            div()
                                .px(px(14.0))
                                .py(px(6.0))
                                .bg(palette.danger_soft)
                                .border_b_1()
                                .border_color(palette.border)
                                .text_xs()
                                .text_color(palette.danger)
                                .child(err),
                        )
                    })
                    // Optional confirm-discard bar
                    .when(modal.confirm_discard, |el| {
                        el.child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .justify_between()
                                .px(px(14.0))
                                .py(px(8.0))
                                .gap(px(10.0))
                                .bg(palette.warning_soft)
                                .border_b_1()
                                .border_color(palette.border)
                                .text_xs()
                                .child(
                                    div()
                                        .text_color(palette.warning)
                                        .child("You have unsaved changes."),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .flex_row()
                                        .items_center()
                                        .gap(px(6.0))
                                        .child(
                                            div()
                                                .id("sftp-editor-discard")
                                                .px(px(10.0))
                                                .py(px(4.0))
                                                .rounded(px(4.0))
                                                .bg(palette.danger_soft)
                                                .text_color(palette.danger)
                                                .cursor_pointer()
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    this.file_editor_modal = None;
                                                    cx.notify();
                                                }))
                                                .child("Discard"),
                                        )
                                        .child(
                                            div()
                                                .id("sftp-editor-save-close")
                                                .px(px(10.0))
                                                .py(px(4.0))
                                                .rounded(px(4.0))
                                                .bg(palette.accent)
                                                .text_color(palette.accent_fg)
                                                .cursor_pointer()
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    this.save_builtin_editor(true, cx);
                                                }))
                                                .child("Save & Close"),
                                        )
                                        .child(
                                            div()
                                                .id("sftp-editor-cancel-discard")
                                                .px(px(10.0))
                                                .py(px(4.0))
                                                .rounded(px(4.0))
                                                .bg(palette.bg)
                                                .border_1()
                                                .border_color(palette.border)
                                                .text_color(palette.text)
                                                .hover(|s| s.bg(palette.hover))
                                                .cursor_pointer()
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    if let Some(m) =
                                                        this.file_editor_modal.as_mut()
                                                    {
                                                        m.confirm_discard = false;
                                                        cx.notify();
                                                    }
                                                }))
                                                .child("Cancel"),
                                        ),
                                ),
                        )
                    })
                    // Editor body
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .flex_1()
                            .min_h(px(0.0))
                            .w_full()
                            .bg(palette.bg)
                            .when(modal.loading, |el| {
                                el.items_center().justify_center().child(
                                    div()
                                        .text_xs()
                                        .text_color(palette.text_muted)
                                        .child("Loading file..."),
                                )
                            })
                            .when(!modal.loading, |el| {
                                el.child(
                                    div()
                                        .flex_1()
                                        .min_h(px(0.0))
                                        .size_full()
                                        .child(modal.editor.clone()),
                                )
                            }),
                    )
                    // Footer
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .px(px(14.0))
                            .py(px(6.0))
                            .bg(palette.titlebar)
                            .border_t_1()
                            .border_color(palette.border)
                            .text_xs()
                            .child(
                                div()
                                    .text_color(palette.text_muted)
                                    .child(format!("Ln {line}, Col {col} • {line_count} lines")),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap(px(12.0))
                                    .when_some(status_badge, |el, (label, color)| {
                                        el.child(div().text_color(color).child(label))
                                    })
                                    .child(div().text_color(palette.text_muted).child(format!(
                                        "UTF-8 • LF • {}",
                                        modal.editor.read(cx).language().label()
                                    ))),
                            ),
                    ),
            )
    }

    fn render_create_modal(
        &self,
        modal: &CreateItemModal,
        palette: ThemePalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let current_dir = self.pane(modal.side).current_path.clone();
        let (title, hint) = match modal.kind {
            CreateItemKind::File => (
                "Create New File",
                "Enter file name with extension (e.g. notes.txt, config.yaml):",
            ),
            CreateItemKind::Folder => ("Create New Folder", "Enter folder name:"),
        };

        div()
            .id("sftp-create-backdrop")
            .absolute()
            .inset_0()
            .flex()
            .items_center()
            .justify_center()
            .bg(hsla(0.0, 0.0, 0.0, 0.55))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    this.create_modal = None;
                    cx.notify();
                }),
            )
            .child(
                div()
                    .id("sftp-create-dialog")
                    .flex()
                    .flex_col()
                    .w(px(400.0))
                    .p(px(18.0))
                    .gap(px(12.0))
                    .rounded(px(8.0))
                    .bg(palette.surface)
                    .border_1()
                    .border_color(palette.border)
                    .on_mouse_down(MouseButton::Left, |_, _, cx| {
                        cx.stop_propagation();
                    })
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(4.0))
                            .child(div().text_sm().text_color(palette.text).child(title))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(palette.text_muted)
                                    .child(format!("In: {current_dir}")),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(6.0))
                            .child(div().text_xs().text_color(palette.text_muted).child(hint))
                            .child(self.create_input.clone()),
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
                                    .id("sftp-create-cancel")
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
                                        this.create_modal = None;
                                        cx.notify();
                                    }))
                                    .child("Cancel"),
                            )
                            .child(
                                div()
                                    .id("sftp-create-submit")
                                    .px(px(12.0))
                                    .py(px(6.0))
                                    .rounded(px(5.0))
                                    .bg(palette.accent)
                                    .text_xs()
                                    .text_color(palette.accent_fg)
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.submit_create_item(cx);
                                    }))
                                    .child("Create"),
                            ),
                    ),
            )
    }

    fn render_rename_modal(
        &self,
        entry: &FsEntry,
        palette: ThemePalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let title = if entry.is_dir {
            "Rename Folder"
        } else {
            "Rename File"
        };

        div()
            .id("sftp-rename-backdrop")
            .absolute()
            .inset_0()
            .flex()
            .items_center()
            .justify_center()
            .bg(hsla(0.0, 0.0, 0.0, 0.55))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    this.rename_modal = None;
                    cx.notify();
                }),
            )
            .child(
                div()
                    .id("sftp-rename-dialog")
                    .flex()
                    .flex_col()
                    .w(px(400.0))
                    .p(px(18.0))
                    .gap(px(12.0))
                    .rounded(px(8.0))
                    .bg(palette.surface)
                    .border_1()
                    .border_color(palette.border)
                    .on_mouse_down(MouseButton::Left, |_, _, cx| {
                        cx.stop_propagation();
                    })
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(4.0))
                            .child(div().text_sm().text_color(palette.text).child(title))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(palette.text_muted)
                                    .child(format!("Current: {}", entry.name)),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(palette.text_muted)
                                    .child("Enter new name:"),
                            )
                            .child(self.rename_input.clone()),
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
                                    .id("sftp-rename-cancel")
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
                                        this.rename_modal = None;
                                        cx.notify();
                                    }))
                                    .child("Cancel"),
                            )
                            .child(
                                div()
                                    .id("sftp-rename-submit")
                                    .px(px(12.0))
                                    .py(px(6.0))
                                    .rounded(px(5.0))
                                    .bg(palette.accent)
                                    .text_xs()
                                    .text_color(palette.accent_fg)
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.submit_rename_item(cx);
                                    }))
                                    .child("Rename"),
                            ),
                    ),
            )
    }

    fn render_chmod_modal(
        &self,
        modal: &ChmodModalState,
        palette: ThemePalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let mode = modal.mode;
        let symbolic = format_permissions(Some(mode));
        let raw_octal = self.chmod_input.read(cx).value().to_string();
        let octal_valid = parse_octal_mode(&raw_octal).is_some();

        let rows: [(&str, [(u32, &'static str); 3]); 3] = [
            (
                "Owner",
                [
                    (0o400, "sftp-chmod-or"),
                    (0o200, "sftp-chmod-ow"),
                    (0o100, "sftp-chmod-ox"),
                ],
            ),
            (
                "Group",
                [
                    (0o040, "sftp-chmod-gr"),
                    (0o020, "sftp-chmod-gw"),
                    (0o010, "sftp-chmod-gx"),
                ],
            ),
            (
                "Other",
                [
                    (0o004, "sftp-chmod-tr"),
                    (0o002, "sftp-chmod-tw"),
                    (0o001, "sftp-chmod-tx"),
                ],
            ),
        ];

        div()
            .id("sftp-chmod-backdrop")
            .absolute()
            .inset_0()
            .flex()
            .items_center()
            .justify_center()
            .bg(hsla(0.0, 0.0, 0.0, 0.55))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    this.chmod_modal = None;
                    cx.notify();
                }),
            )
            .child(
                div()
                    .id("sftp-chmod-dialog")
                    .flex()
                    .flex_col()
                    .w(px(420.0))
                    .p(px(18.0))
                    .gap(px(12.0))
                    .rounded(px(8.0))
                    .bg(palette.surface)
                    .border_1()
                    .border_color(palette.border)
                    .on_mouse_down(MouseButton::Left, |_, _, cx| {
                        cx.stop_propagation();
                    })
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(4.0))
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
                                            .child("Permissions (chmod)"),
                                    )
                                    .child(
                                        div()
                                            .px(px(8.0))
                                            .py(px(2.0))
                                            .rounded(px(4.0))
                                            .bg(palette.bg)
                                            .border_1()
                                            .border_color(palette.border)
                                            .font_family(SharedString::from("Menlo"))
                                            .text_xs()
                                            .text_color(palette.accent)
                                            .child(format!("{symbolic} ({mode:03o})")),
                                    ),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(palette.text_muted)
                                    .child(modal.entry.name.clone()),
                            ),
                    )
                    // 3x3 permission checkbox grid
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .p(px(10.0))
                            .gap(px(8.0))
                            .rounded(px(6.0))
                            .bg(palette.bg)
                            .border_1()
                            .border_color(palette.border)
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .text_xs()
                                    .text_color(palette.text_muted)
                                    .child(div().w(px(72.0)).child(""))
                                    .child(div().flex_1().child("Read (4)"))
                                    .child(div().flex_1().child("Write (2)"))
                                    .child(div().flex_1().child("Execute (1)")),
                            )
                            .children(rows.into_iter().map(|(label, bits)| {
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .text_xs()
                                    .child(
                                        div()
                                            .w(px(72.0))
                                            .text_color(palette.text)
                                            .child(label),
                                    )
                                    .children(bits.into_iter().map(|(bit, id)| {
                                        let checked = (mode & bit) != 0;
                                        div()
                                            .flex_1()
                                            .child(
                                                div()
                                                    .id(id)
                                                    .w(px(22.0))
                                                    .h(px(22.0))
                                                    .flex()
                                                    .items_center()
                                                    .justify_center()
                                                    .rounded(px(4.0))
                                                    .bg(if checked {
                                                        palette.accent_soft
                                                    } else {
                                                        palette.surface
                                                    })
                                                    .border_1()
                                                    .border_color(if checked {
                                                        palette.accent
                                                    } else {
                                                        palette.border
                                                    })
                                                    .text_color(if checked {
                                                        palette.accent
                                                    } else {
                                                        palette.text_muted
                                                    })
                                                    .hover(|s| s.bg(palette.hover))
                                                    .cursor_pointer()
                                                    .on_click(cx.listener(move |this, _, _, cx| {
                                                        if let Some(m) = this.chmod_modal.as_mut() {
                                                            m.mode ^= bit;
                                                            let octal = format!("{:03o}", m.mode);
                                                            this.chmod_input.update(
                                                                cx,
                                                                |inp, cx| inp.set_value(octal, cx),
                                                            );
                                                            cx.notify();
                                                        }
                                                    }))
                                                    .child(if checked { "✓" } else { "" }),
                                            )
                                    }))
                            })),
                    )
                    // Octal input field
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(palette.text_muted)
                                    .child("Octal mode (e.g. 755 or 0644):"),
                            )
                            .child(self.chmod_input.clone())
                            .when(!octal_valid, |el| {
                                el.child(
                                    div()
                                        .text_xs()
                                        .text_color(palette.danger)
                                        .child("Enter 3 or 4 octal digits (0–7)."),
                                )
                            }),
                    )
                    // Footer buttons
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_end()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .id("sftp-chmod-cancel")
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
                                        this.chmod_modal = None;
                                        cx.notify();
                                    }))
                                    .child("Cancel"),
                            )
                            .child(
                                div()
                                    .id("sftp-chmod-apply")
                                    .px(px(12.0))
                                    .py(px(6.0))
                                    .rounded(px(5.0))
                                    .bg(if octal_valid {
                                        palette.accent
                                    } else {
                                        palette.accent_soft
                                    })
                                    .text_xs()
                                    .text_color(if octal_valid {
                                        palette.accent_fg
                                    } else {
                                        palette.text_muted
                                    })
                                    .when(octal_valid, |el| el.cursor_pointer())
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.submit_chmod(cx);
                                    }))
                                    .child("Apply"),
                            ),
                    ),
            )
    }

    fn render_confirm_delete_modal(
        &self,
        side: PaneSide,
        entries: &[FsEntry],
        palette: ThemePalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let entries_for_delete = entries.to_vec();
        let message = if entries.len() == 1 {
            let entry = &entries[0];
            if entry.is_dir {
                format!(
                    "Are you sure you want to delete \"{}\"? This will permanently delete the folder and all of its contents.",
                    entry.name
                )
            } else {
                format!("Are you sure you want to delete \"{}\"?", entry.name)
            }
        } else {
            let has_dir = entries.iter().any(|e| e.is_dir);
            if has_dir {
                format!(
                    "Delete {} selected items? Selected folders and all of their contents will be permanently deleted.",
                    entries.len()
                )
            } else {
                format!("Delete {} selected items?", entries.len())
            }
        };

        div()
            .id("sftp-confirm-delete-backdrop")
            .absolute()
            .inset_0()
            .flex()
            .items_center()
            .justify_center()
            .bg(hsla(0.0, 0.0, 0.0, 0.55))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    this.confirm_delete = None;
                    cx.notify();
                }),
            )
            .child(
                div()
                    .id("sftp-confirm-delete-dialog")
                    .flex()
                    .flex_col()
                    .w(px(400.0))
                    .p(px(18.0))
                    .gap(px(12.0))
                    .rounded(px(8.0))
                    .bg(palette.surface)
                    .border_1()
                    .border_color(palette.border)
                    .on_mouse_down(MouseButton::Left, |_, _, cx| {
                        cx.stop_propagation();
                    })
                    .child(
                        div()
                            .text_sm()
                            .text_color(palette.text)
                            .child("Confirm Delete"),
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
                                    .id("sftp-confirm-delete-cancel")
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
                                        this.confirm_delete = None;
                                        cx.notify();
                                    }))
                                    .child("Cancel"),
                            )
                            .child(
                                div()
                                    .id("sftp-confirm-delete-submit")
                                    .px(px(12.0))
                                    .py(px(6.0))
                                    .rounded(px(5.0))
                                    .bg(palette.danger)
                                    .text_xs()
                                    .text_color(gpui::rgb(0xffffff))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.confirm_delete = None;
                                        this.delete_entries(side, entries_for_delete.clone(), cx);
                                        cx.notify();
                                    }))
                                    .child("Delete"),
                            ),
                    ),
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

        let queue_chevron = if self.queue_expanded { "▾" } else { "▴" };

        div()
            .flex()
            .flex_col()
            .when(self.queue_expanded, |el| el.h(px(150.0)))
            .w_full()
            .bg(palette.surface)
            .border_t_1()
            .border_color(palette.border)
            .child(
                div()
                    .id("sftp-queue-header")
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .h(px(26.0))
                    .px(px(12.0))
                    .bg(palette.titlebar)
                    .when(self.queue_expanded, |el| {
                        el.border_b_1().border_color(palette.border)
                    })
                    .text_xs()
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.queue_expanded = !this.queue_expanded;
                        cx.notify();
                    }))
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap(px(10.0))
                            .child(div().text_color(palette.text).child(format!(
                                "Transfer Queue ({}) {}",
                                self.transfer_items.len(),
                                queue_chevron
                            )))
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
                                                    cx.stop_propagation();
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
                                cx.stop_propagation();
                                this.transfer_queue.clear_finished();
                                this.transfer_items = this.transfer_queue.list();
                                cx.notify();
                            }))
                            .child("Clear Finished"),
                    ),
            )
            .when(self.queue_expanded, |el| {
                el.child(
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
            })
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

        let is_dragging_split = self.dragging_split.is_some();
        let panes_width_for_canvas = self.panes_width.clone();

        div()
            .relative()
            .flex()
            .flex_col()
            .size_full()
            .bg(palette.bg)
            .capture_key_down(cx.listener(|this, event: &KeyDownEvent, _window, cx| {
                if let Some((side, entries)) = this.confirm_delete.clone() {
                    match event.keystroke.key.as_str() {
                        "escape" => {
                            this.confirm_delete = None;
                            cx.notify();
                            cx.stop_propagation();
                        }
                        "enter" => {
                            this.confirm_delete = None;
                            this.delete_entries(side, entries, cx);
                            cx.notify();
                            cx.stop_propagation();
                        }
                        _ => {}
                    }
                }
            }))
            .on_mouse_move(cx.listener(|this, event: &gpui::MouseMoveEvent, _window, cx| {
                if let Some((start_x, start_ratio)) = this.dragging_split {
                    let width = *this.panes_width.lock().unwrap_or_else(|e| e.into_inner());
                    this.split_ratio =
                        clamp_split_ratio(start_ratio, f32::from(event.position.x) - start_x, width);
                    cx.notify();
                }
            }))
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(|this, _: &gpui::MouseUpEvent, _window, cx| {
                    if this.dragging_split.take().is_some() {
                        cx.notify();
                    }
                }),
            )
            .on_mouse_up_out(
                MouseButton::Left,
                cx.listener(|this, _: &gpui::MouseUpEvent, _window, cx| {
                    if this.dragging_split.take().is_some() {
                        cx.notify();
                    }
                }),
            )
            .child(
                div()
                    .relative()
                    .flex()
                    .flex_row()
                    .flex_1()
                    .w_full()
                    .p(px(8.0))
                    .overflow_hidden()
                    .child(
                        div()
                            .absolute()
                            .top_0()
                            .left_0()
                            .right_0()
                            .h(px(0.0))
                            .child(
                                gpui::canvas(
                                    move |bounds, _window, _cx| {
                                        let w = f32::from(bounds.size.width);
                                        if w > 0.0 {
                                            if let Ok(mut guard) = panes_width_for_canvas.lock() {
                                                *guard = w;
                                            }
                                        }
                                    },
                                    |_, _, _, _| {},
                                )
                                .w_full()
                                .h(px(0.0)),
                            ),
                    )
                    .child(
                        div()
                            .w(gpui::relative(self.split_ratio))
                            .min_w(px(200.0))
                            .h_full()
                            .flex()
                            .flex_col()
                            .overflow_hidden()
                            .child(self.render_pane(PaneSide::Left, palette, &ssh_hosts, cx)),
                    )
                    .child(
                        div()
                            .id("sftp-pane-divider")
                            .group("sftp-pane-divider-group")
                            .w(px(8.0))
                            .h_full()
                            .flex_shrink_0()
                            .flex()
                            .items_center()
                            .justify_center()
                            .cursor(gpui::CursorStyle::ResizeLeftRight)
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, event: &MouseDownEvent, _window, cx| {
                                    cx.stop_propagation();
                                    if event.click_count == 2 {
                                        this.split_ratio = 0.5;
                                        this.dragging_split = None;
                                    } else {
                                        this.dragging_split = Some((
                                            f32::from(event.position.x),
                                            this.split_ratio,
                                        ));
                                    }
                                    cx.notify();
                                }),
                            )
                            .child(
                                div()
                                    .w(px(2.0))
                                    .h_full()
                                    .rounded(px(1.0))
                                    .bg(if is_dragging_split {
                                        palette.accent
                                    } else {
                                        gpui::transparent_black()
                                    })
                                    .group_hover("sftp-pane-divider-group", |s| {
                                        s.bg(palette.accent)
                                    }),
                            ),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(200.0))
                            .h_full()
                            .flex()
                            .flex_col()
                            .overflow_hidden()
                            .child(self.render_pane(PaneSide::Right, palette, &ssh_hosts, cx)),
                    ),
            )
            .when(!self.local_edit_entries.is_empty(), |el| {
                el.child(self.render_local_edits_bar(palette, cx))
            })
            .child(self.render_transfer_queue(palette, cx))
            .when_some(self.pending_conflicts.front().cloned(), |el, conflict| {
                let remaining = self.pending_conflicts.len();
                el.child(self.render_conflict_modal(&conflict, remaining, palette, cx))
            })
            .when_some(self.create_modal, |el, modal| {
                el.child(self.render_create_modal(&modal, palette, cx))
            })
            .when_some(self.rename_modal.as_ref(), |el, (_side, entry)| {
                el.child(self.render_rename_modal(entry, palette, cx))
            })
            .when_some(self.chmod_modal.as_ref(), |el, modal| {
                el.child(self.render_chmod_modal(modal, palette, cx))
            })
            .when_some(self.confirm_delete.as_ref(), |el, (side, entries)| {
                el.child(self.render_confirm_delete_modal(*side, entries, palette, cx))
            })
            .when_some(self.file_editor_modal.as_ref(), |el, modal| {
                el.child(self.render_file_editor_modal(modal, palette, cx))
            })
            .when_some(self.context_menu.clone(), |el, menu| {
                el.child(self.render_context_menu(&menu, palette, cx))
            })
    }
}

pub(crate) fn clamp_split_ratio(start_ratio: f32, delta_px: f32, total_px: f32) -> f32 {
    (start_ratio + delta_px / total_px.max(300.0)).clamp(0.20, 0.80)
}

pub(crate) fn parse_octal_mode(raw: &str) -> Option<u32> {
    let trimmed = raw.trim();
    if !(3..=4).contains(&trimmed.len()) {
        return None;
    }
    if !trimmed.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return None;
    }
    let mode = u32::from_str_radix(trimmed, 8).ok()?;
    if mode > 0o7777 {
        return None;
    }
    Some(mode)
}

pub(crate) fn compute_selection_range(
    visible_paths: &[String],
    anchor: &str,
    target: &str,
) -> Vec<String> {
    let Some(target_idx) = visible_paths.iter().position(|p| p == target) else {
        return Vec::new();
    };
    let Some(anchor_idx) = visible_paths.iter().position(|p| p == anchor) else {
        return vec![target.to_string()];
    };
    let (lo, hi) = if anchor_idx <= target_idx {
        (anchor_idx, target_idx)
    } else {
        (target_idx, anchor_idx)
    };
    visible_paths[lo..=hi].to_vec()
}

async fn enqueue_provider_directory_recursive(
    direction: TransferDirection,
    src_provider: Arc<dyn FileSystemProvider>,
    dst_provider: Arc<dyn FileSystemProvider>,
    queue: TransferQueue,
    src_root: String,
    dst_root: String,
) -> Result<usize, String> {
    let mut stack: Vec<(String, String)> = vec![(src_root, dst_root)];
    let mut enqueued_files = 0usize;

    while let Some((src_dir, dst_dir)) = stack.pop() {
        if let Err(mkdir_err) = dst_provider.mkdir(&dst_dir).await {
            let already_dir = dst_provider
                .stat(&dst_dir)
                .await
                .map(|entry| entry.is_dir)
                .unwrap_or(false);
            if !already_dir {
                return Err(format!("Failed to create '{dst_dir}': {mkdir_err}"));
            }
        }

        let entries = src_provider
            .list_dir(&src_dir)
            .await
            .map_err(|e| format!("Failed to list '{src_dir}': {e}"))?;
        for entry in entries {
            if entry.name == "." || entry.name == ".." {
                continue;
            }
            let child_dst = join_remote_path(&dst_dir, &entry.name);
            if entry.is_dir {
                stack.push((entry.path, child_dst));
            } else {
                queue.enqueue(
                    direction,
                    src_provider.clone(),
                    entry.path,
                    dst_provider.clone(),
                    child_dst,
                );
                enqueued_files += 1;
            }
        }
    }

    Ok(enqueued_files)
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

fn is_entry_visible(name: &str, show_hidden: bool) -> bool {
    show_hidden || !name.starts_with('.')
}

fn matches_filter(name: &str, query: &str) -> bool {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return true;
    }
    name.to_lowercase().contains(&trimmed.to_lowercase())
}

fn validate_new_entry_name(raw: &str) -> Result<&str, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Name cannot be empty.");
    }
    if trimmed == "." || trimmed == ".." {
        return Err("Name cannot be '.' or '..'.");
    }
    if trimmed.contains('/') || trimmed.contains('\\') {
        return Err("Name cannot contain path separators.");
    }
    Ok(trimmed)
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

    #[test]
    fn validate_new_entry_name_cases() {
        assert_eq!(validate_new_entry_name("notes.txt"), Ok("notes.txt"));
        assert_eq!(validate_new_entry_name("  config.yaml  "), Ok("config.yaml"));
        assert_eq!(validate_new_entry_name(".env"), Ok(".env"));
        assert!(validate_new_entry_name("").is_err());
        assert!(validate_new_entry_name("   ").is_err());
        assert!(validate_new_entry_name(".").is_err());
        assert!(validate_new_entry_name("..").is_err());
        assert!(validate_new_entry_name("dir/file.txt").is_err());
        assert!(validate_new_entry_name("dir\\file.txt").is_err());
    }

    #[test]
    fn is_entry_visible_respects_show_hidden() {
        assert!(is_entry_visible("notes.txt", false));
        assert!(is_entry_visible("notes.txt", true));
        assert!(!is_entry_visible(".env", false));
        assert!(!is_entry_visible(".git", false));
        assert!(is_entry_visible(".env", true));
        assert!(is_entry_visible(".git", true));
    }

    #[test]
    fn matches_filter_case_insensitive() {
        assert!(matches_filter("README.md", ""));
        assert!(matches_filter("README.md", "   "));
        assert!(matches_filter("README.md", "read"));
        assert!(matches_filter("README.md", "ME.MD"));
        assert!(matches_filter("config.yaml", "  YAML "));
        assert!(!matches_filter("config.yaml", "json"));
    }

    #[test]
    fn clamp_split_ratio_bounds() {
        assert!((clamp_split_ratio(0.5, 0.0, 1000.0) - 0.5).abs() < 1e-6);
        assert!((clamp_split_ratio(0.5, 100.0, 1000.0) - 0.6).abs() < 1e-6);
        assert!((clamp_split_ratio(0.5, -100.0, 1000.0) - 0.4).abs() < 1e-6);
        // Clamp at upper and lower bounds
        assert!((clamp_split_ratio(0.5, 800.0, 1000.0) - 0.80).abs() < 1e-6);
        assert!((clamp_split_ratio(0.5, -800.0, 1000.0) - 0.20).abs() < 1e-6);
        // Floor total_px at 300.0
        assert!((clamp_split_ratio(0.5, 60.0, 0.0) - 0.70).abs() < 1e-6);
    }

    #[test]
    fn parse_octal_mode_cases() {
        assert_eq!(parse_octal_mode("755"), Some(0o755));
        assert_eq!(parse_octal_mode("0644"), Some(0o644));
        assert_eq!(parse_octal_mode("  600  "), Some(0o600));
        assert_eq!(parse_octal_mode("4755"), Some(0o4755));
        assert_eq!(parse_octal_mode("7777"), Some(0o7777));
        assert_eq!(parse_octal_mode("000"), Some(0o000));

        assert_eq!(parse_octal_mode(""), None);
        assert_eq!(parse_octal_mode("75"), None);
        assert_eq!(parse_octal_mode("00755"), None);
        assert_eq!(parse_octal_mode("758"), None);
        assert_eq!(parse_octal_mode("999"), None);
        assert_eq!(parse_octal_mode("rwx"), None);
        assert_eq!(parse_octal_mode("-755"), None);
    }

    #[test]
    fn compute_selection_range_cases() {
        let visible: Vec<String> = ["/a", "/b", "/c", "/d", "/e"]
            .into_iter()
            .map(String::from)
            .collect();

        // Forward range
        assert_eq!(
            compute_selection_range(&visible, "/b", "/d"),
            vec!["/b", "/c", "/d"]
        );
        // Reverse range
        assert_eq!(
            compute_selection_range(&visible, "/d", "/b"),
            vec!["/b", "/c", "/d"]
        );
        // Single item (anchor == target)
        assert_eq!(compute_selection_range(&visible, "/c", "/c"), vec!["/c"]);
        // Missing anchor falls back to target alone
        assert_eq!(
            compute_selection_range(&visible, "/missing", "/c"),
            vec!["/c"]
        );
        // Missing target yields empty range
        assert!(compute_selection_range(&visible, "/a", "/missing").is_empty());
    }
}
