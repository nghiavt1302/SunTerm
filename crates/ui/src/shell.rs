use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use gpui::{
    App, AppContext, Context, CursorStyle, Entity, FocusHandle, Focusable, InteractiveElement,
    IntoElement, KeyDownEvent, MouseButton, MouseDownEvent, MouseMoveEvent, MouseUpEvent,
    ParentElement, Render, SharedString, StatefulInteractiveElement, Styled, WeakEntity, Window,
    div, prelude::FluentBuilder, px,
};
use tc_core::{
    AuthMethod, ForwardType, Group, HighlightRule, Host, HostEnvironment, HostViewMode, KnownHost,
    LocalEditor, LoginScriptStep, PortForwardRule, Protocol, SessionBackend, SessionState, Snippet,
    SshKeyMeta, TerminalPrefs, default_highlight_rules,
};
use tc_protocols::{
    LocalPtyBackend, LocalPtyConfig, LoginScriptBackend, MoshBackend, MoshCliParams, SerialBackend,
    SerialConfig, SerialPortInfo, TelnetBackend, TelnetConfig, list_serial_ports,
};
use tc_ssh::{
    HostKeyDecision, HostKeyVerifier, HostMonitor, PortForwardManager, SshAuth, SshConnectConfig,
    SshConnection, SshConnectionPool, TunnelStatus,
};
use tc_terminal::{TerminalColorScheme, TerminalView, keystroke_to_bytes};
use tc_vault::{Vault, VaultStatus};
use tracing::error;
use uuid::Uuid;

use crate::actions::{
    CheckForUpdates, CloseTab, LockVault, NewSftpTab, NewTab, NextTab, PrevTab, Quit, SelectTab1,
    SelectTab2, SelectTab3, SelectTab4, SelectTab5, SelectTab6, SelectTab7, SelectTab8, SelectTab9,
    SplitHorizontal, SplitVertical, ToggleBroadcast, ToggleQuickConnect, ToggleSidebar,
    ToggleTheme,
};
use crate::drawers::{ActiveDrawer, ConfirmDeleteTarget, ToastNotice};
use crate::quick_connect::{PaletteItem, build_palette_items};
use crate::sftp_view::SftpTabView;
use crate::split_pane::{PaneId, SplitAxis, TerminalTab};
use crate::ssh_helper::{
    HostKeyPromptRequest, QuickConnectTarget, build_ssh_config_for_host,
    create_vault_host_key_verifier,
};
use crate::text_input::TextInput;
use crate::theme::{SharedTheme, ThemeMode, ThemePalette};
use crate::updater::{self, ReleaseInfo, UpdateCheckResult, UpdateProgress};

/// Primary navigation sections inside the collapsible sidebar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SidebarSection {
    Hosts,
    Sftp,
    Keychain,
    PortFwd,
    Snippets,
    KnownHosts,
    Settings,
}

impl SidebarSection {
    pub(crate) const PRIMARY: [Self; 6] = [
        Self::Hosts,
        Self::Sftp,
        Self::Keychain,
        Self::PortFwd,
        Self::Snippets,
        Self::KnownHosts,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Hosts => "Hosts",
            Self::Sftp => "SFTP",
            Self::Keychain => "Keychain",
            Self::PortFwd => "Port Fwd",
            Self::Snippets => "Snippets",
            Self::KnownHosts => "Known Hosts",
            Self::Settings => "Settings",
        }
    }

    pub fn icon(self) -> &'static str {
        match self {
            Self::Hosts => "⊞",
            Self::Sftp => "⇄",
            Self::Keychain => "⚷",
            Self::PortFwd => "⇌",
            Self::Snippets => "✦",
            Self::KnownHosts => "◈",
            Self::Settings => "⚙",
        }
    }
}

/// Inline connection test state for the Add Host form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostTestStatus {
    Testing,
    Success(String),
    Failed(String),
}

/// UI state for the in-app auto-updater.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateUiState {
    Idle,
    Checking,
    UpToDate,
    Available(ReleaseInfo),
    Installing { release: ReleaseInfo, stage: String },
    Error(String),
}

/// Content backing a top-level tab.
pub enum TabContent {
    Vault,
    Terminal(TerminalTab),
    Sftp(Entity<SftpTabView>),
}

/// Top tab bar entry. Index 0 is always the fixed Vault tab.
pub struct TabItem {
    pub id: usize,
    pub title: SharedString,
    pub closable: bool,
    pub content: TabContent,
}

impl TabItem {
    pub fn is_vault(&self) -> bool {
        matches!(self.content, TabContent::Vault)
    }
}

/// Drag payload for reordering top-level tabs.
#[derive(Debug, Clone)]
struct TabDrag {
    tab_id: usize,
}

/// Floating ghost preview shown while dragging a tab.
struct TabDragGhost {
    title: SharedString,
    palette: ThemePalette,
}

impl Render for TabDragGhost {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .px(px(10.0))
            .py(px(4.0))
            .rounded(px(6.0))
            .bg(self.palette.tab_active)
            .border_1()
            .border_color(self.palette.accent)
            .text_xs()
            .text_color(self.palette.text)
            .child(self.title.clone())
    }
}

/// Target for the close-tab / quit-app confirmation modal when active SSH sessions exist.
#[derive(Debug, Clone)]
pub(crate) enum CloseConfirmTarget {
    CloseTab(usize, String),
    QuitApp(usize),
}

/// Active drag operation for resizing split panes or the SSH/SFTP divider.
#[derive(Debug, Clone)]
pub(crate) enum ShellResizeDrag {
    SshSftp {
        tab_id: usize,
        start_y: f32,
        start_height: f32,
    },
    TerminalSplit {
        tab_id: usize,
        path: Vec<bool>,
        axis: SplitAxis,
        start_pos: f32,
        start_ratio: f32,
    },
}

/// Root GPUI view for SunTerm.
pub struct AppShell {
    pub(crate) focus_handle: FocusHandle,
    pub(crate) tokio_rt: Arc<tokio::runtime::Runtime>,
    pub(crate) vault: Arc<Vault>,
    pub(crate) ssh_pool: SshConnectionPool,
    pub(crate) forward_manager: Arc<PortForwardManager>,
    pub(crate) host_key_verifier: Arc<dyn HostKeyVerifier>,
    pub(crate) theme: SharedTheme,
    pub(crate) theme_mode: ThemeMode,
    pub(crate) terminal_scheme: TerminalColorScheme,
    pub(crate) terminal_prefs: TerminalPrefs,
    pub(crate) highlight_rules: Vec<HighlightRule>,
    pub(crate) local_editor: Arc<Mutex<LocalEditor>>,
    pub(crate) sidebar_open: bool,
    pub(crate) active_section: SidebarSection,
    pub(crate) tabs: Vec<TabItem>,
    pub(crate) active_tab_id: usize,
    pub(crate) last_terminal_tab_id: Option<usize>,
    pub(crate) next_tab_id: usize,

    // Cached vault data (reloaded on unlock & mutations)
    pub(crate) vault_initialized: bool,
    pub(crate) vault_status: VaultStatus,
    pub(crate) hosts: Vec<Host>,
    pub(crate) groups: Vec<Group>,
    pub(crate) ssh_keys: Vec<SshKeyMeta>,
    pub(crate) port_forwards: Vec<PortForwardRule>,
    pub(crate) snippets: Vec<Snippet>,
    pub(crate) known_hosts: Vec<KnownHost>,
    pub(crate) serial_ports: Vec<SerialPortInfo>,
    pub(crate) selected_group_filter: Option<Uuid>,
    pub(crate) tunnel_ssh_conns: HashMap<Uuid, Arc<SshConnection>>,

    // Floating toast notification
    pub(crate) toast: Option<ToastNotice>,
    pub(crate) toast_seq: u64,

    // Slide-over Drawer & Confirm Delete Modal
    pub(crate) active_drawer: ActiveDrawer,
    pub(crate) confirm_delete: Option<ConfirmDeleteTarget>,

    // Hosts view search, filter & layout mode
    pub(crate) host_search_input: Entity<TextInput>,
    pub(crate) host_search_query: String,
    pub(crate) host_protocol_filter: Option<Protocol>,
    pub(crate) host_view_mode: HostViewMode,

    // Group form input
    pub(crate) group_name_input: Entity<TextInput>,

    // Terminal snippets drawer search
    pub(crate) terminal_snippet_search_input: Entity<TextInput>,
    pub(crate) terminal_snippet_query: String,

    // Vault Unlock / Create form
    pub(crate) vault_pw_input: Entity<TextInput>,
    pub(crate) vault_pw_confirm_input: Entity<TextInput>,
    pub(crate) vault_enable_keychain: bool,
    pub(crate) vault_unlocking: bool,
    pub(crate) vault_pw_autofocused: bool,
    pub(crate) vault_error: Option<String>,

    // Host Form drawer state
    pub(crate) host_protocol: Protocol,
    pub(crate) host_auth_method: AuthMethod,
    pub(crate) host_environment: HostEnvironment,
    pub(crate) host_selected_key_id: Option<Uuid>,
    pub(crate) host_selected_jump_id: Option<Uuid>,
    pub(crate) host_selected_group_id: Option<Uuid>,
    pub(crate) host_label_input: Entity<TextInput>,
    pub(crate) host_hostname_input: Entity<TextInput>,
    pub(crate) host_port_input: Entity<TextInput>,
    pub(crate) host_username_input: Entity<TextInput>,
    pub(crate) host_password_input: Entity<TextInput>,
    pub(crate) host_key_path_input: Entity<TextInput>,
    pub(crate) host_key_passphrase_input: Entity<TextInput>,
    pub(crate) host_tags_input: Entity<TextInput>,
    pub(crate) host_baud_input: Entity<TextInput>,
    pub(crate) host_login_scripts: Vec<LoginScriptStep>,
    pub(crate) host_script_expect_input: Entity<TextInput>,
    pub(crate) host_script_send_input: Entity<TextInput>,
    pub(crate) host_script_is_regex: bool,
    pub(crate) host_test_status: Option<HostTestStatus>,

    // Import SSH Key drawer inputs
    pub(crate) key_name_input: Entity<TextInput>,
    pub(crate) key_pem_input: Entity<TextInput>,
    pub(crate) key_passphrase_input: Entity<TextInput>,

    // Port Forward drawer inputs
    pub(crate) pf_type: ForwardType,
    pub(crate) pf_host_id: Option<Uuid>,
    pub(crate) pf_label_input: Entity<TextInput>,
    pub(crate) pf_bind_addr_input: Entity<TextInput>,
    pub(crate) pf_bind_port_input: Entity<TextInput>,
    pub(crate) pf_target_host_input: Entity<TextInput>,
    pub(crate) pf_target_port_input: Entity<TextInput>,

    // Snippet drawer inputs & variable runner
    pub(crate) snippet_name_input: Entity<TextInput>,
    pub(crate) snippet_category_input: Entity<TextInput>,
    pub(crate) snippet_script_input: Entity<TextInput>,
    pub(crate) running_snippet: Option<Snippet>,
    pub(crate) snippet_var_inputs: Vec<(String, Entity<TextInput>)>,

    // Settings Backup & Highlight Rule form
    pub(crate) backup_path_input: Entity<TextInput>,
    pub(crate) backup_password_input: Entity<TextInput>,
    pub(crate) hl_name_input: Entity<TextInput>,
    pub(crate) hl_pattern_input: Entity<TextInput>,
    pub(crate) hl_selected_color: u32,
    pub(crate) hl_bold: bool,

    // Quick Connect (Cmd+K) modal
    pub(crate) quick_connect_open: bool,
    pub(crate) quick_connect_input: Entity<TextInput>,
    pub(crate) quick_connect_query: String,
    pub(crate) quick_connect_selected_idx: usize,

    // TOFU Host Key Verification modal
    pub(crate) pending_host_key: Option<HostKeyPromptRequest>,
    _tofu_task: gpui::Task<()>,
    _monitor_task: gpui::Task<()>,

    // Software auto-updater state
    pub(crate) update_status: UpdateUiState,
    pub(crate) update_modal_open: bool,
    _update_check_task: gpui::Task<()>,

    // Active splitter drag state
    pub(crate) active_resize: Option<ShellResizeDrag>,

    // Auto-reconnect tasks per SSH tab_id
    pub(crate) reconnect_tasks: HashMap<usize, gpui::Task<()>>,

    // Confirm close active SSH tab / quit app modal
    pub(crate) close_confirm: Option<CloseConfirmTarget>,
}

impl AppShell {
    pub fn new(cx: &mut Context<Self>) -> Self {
        let tokio_rt = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_name("tc-tokio")
                .build()
                .expect("failed to initialize Tokio multi-thread runtime"),
        );

        let vault_path = Vault::default_path();
        let vault = Arc::new(
            Vault::open(&vault_path).unwrap_or_else(|err| {
                error!("failed to open vault at {}: {err}; falling back to temp", vault_path.display());
                let fallback = std::env::temp_dir().join("sunterm-fallback.db");
                Vault::open(&fallback).expect("failed to open fallback vault")
            }),
        );
        let vault_initialized = vault.is_initialized().unwrap_or(false);
        let vault_status = vault.status();
        let terminal_prefs = vault.load_terminal_prefs().unwrap_or_default();
        let highlight_rules = vault
            .load_highlight_rules()
            .unwrap_or_else(|_| default_highlight_rules());
        let local_editor = Arc::new(Mutex::new(terminal_prefs.local_editor.clone()));

        let (tofu_tx, tofu_rx) = flume::unbounded::<HostKeyPromptRequest>();
        let host_key_verifier = create_vault_host_key_verifier(vault.clone(), tofu_tx);

        // Background GPUI task receiving TOFU host key prompts from russh handshakes.
        let tofu_task = cx.spawn(async move |this: WeakEntity<Self>, cx| {
            while let Ok(req) = tofu_rx.recv_async().await {
                let ok = this.update(cx, |shell, cx| {
                    // Reject any superseded pending request cleanly
                    if let Some(prev) = shell.pending_host_key.replace(req) {
                        let _ = prev.respond.send(HostKeyDecision::Reject);
                    }
                    cx.notify();
                });
                if ok.is_err() {
                    break;
                }
            }
        });

        // Lightweight 2s timer that triggers a UI redraw ONLY while the active tab
        // is an SSH terminal tab with live host monitoring enabled.
        let monitor_task = cx.spawn(async move |this: WeakEntity<Self>, cx| {
            loop {
                cx.background_executor().timer(Duration::from_secs(2)).await;
                let ok = this.update(cx, |shell, cx| {
                    let active_has_monitor = shell
                        .tabs
                        .iter()
                        .find(|t| t.id == shell.active_tab_id)
                        .map(|t| {
                            matches!(
                                &t.content,
                                TabContent::Terminal(tt)
                                    if tt.show_monitor && tt.host_monitor.is_some()
                            )
                        })
                        .unwrap_or(false);
                    if active_has_monitor {
                        cx.notify();
                    }
                });
                if ok.is_err() {
                    break;
                }
            }
        });

        // Silent background update check: 2.5s after launch, then every 30 minutes if enabled.
        let tokio_rt_for_update = tokio_rt.clone();
        let update_check_task = cx.spawn(async move |this: WeakEntity<Self>, cx| {
            let mut wait_duration = Duration::from_millis(2500);
            loop {
                cx.background_executor().timer(wait_duration).await;
                wait_duration = Duration::from_secs(30 * 60);

                let should_run = match this.update(cx, |shell, _| {
                    shell.terminal_prefs.auto_check_updates
                        && matches!(
                            shell.update_status,
                            UpdateUiState::Idle | UpdateUiState::UpToDate | UpdateUiState::Error(_)
                        )
                }) {
                    Ok(flag) => flag,
                    Err(_) => break,
                };
                if !should_run {
                    continue;
                }

                let (tx, rx) = flume::bounded(1);
                tokio_rt_for_update.spawn_blocking(move || {
                    let _ = tx.send(updater::check_latest_release_blocking());
                });
                if let Ok(Ok(UpdateCheckResult::UpdateAvailable(info))) = rx.recv_async().await {
                    let updated = this.update(cx, |shell, cx| {
                        if matches!(
                            shell.update_status,
                            UpdateUiState::Idle | UpdateUiState::UpToDate | UpdateUiState::Error(_)
                        ) && shell.terminal_prefs.skipped_update_version.as_deref()
                            != Some(info.version.as_str())
                        {
                            let ver = info.version.clone();
                            shell.update_status = UpdateUiState::Available(info);
                            shell.show_toast(
                                format!(
                                    "SunTerm v{ver} is available. Click ⬆ v{ver} in the titlebar to update."
                                ),
                                false,
                                cx,
                            );
                            cx.notify();
                        }
                    });
                    if updated.is_err() {
                        break;
                    }
                }
            }
        });

        let theme = SharedTheme::with_accent(ThemeMode::Dark, terminal_prefs.accent_color);
        let host_view_mode = terminal_prefs.host_view_mode;
        let weak_shell = cx.entity().downgrade();

        // Helper closures for drawer keyboard shortcuts (Cmd+Enter to submit, Esc to close).
        let make_cmd_enter = |weak: WeakEntity<Self>| {
            move |_window: &mut Window, cx: &mut App| {
                let _ = weak.update(cx, |shell, cx| {
                    shell.submit_active_drawer(cx);
                });
            }
        };
        let make_drawer_esc = |weak: WeakEntity<Self>| {
            move |_window: &mut Window, cx: &mut App| {
                let _ = weak.update(cx, |shell, cx| {
                    shell.close_drawer(cx);
                });
            }
        };
        let make_focus_field =
            |weak: WeakEntity<Self>,
             picker: fn(&AppShell) -> Entity<TextInput>| {
                move |window: &mut Window, cx: &mut App| {
                    let _ = weak.update(cx, |shell, cx| {
                        let fh = picker(shell).read(cx).focus_handle(cx);
                        window.focus(&fh, cx);
                    });
                }
            };

        // Vault inputs
        let weak_for_pw = weak_shell.clone();
        let vault_pw_input = cx.new(|cx| {
            TextInput::new("Master Password", true, theme.clone(), cx).on_submit(
                move |_, _window, cx| {
                    let _ = weak_for_pw.update(cx, |shell, cx| {
                        if shell.vault_initialized {
                            shell.submit_vault_unlock(cx);
                        } else {
                            shell.submit_vault_create(cx);
                        }
                    });
                },
            )
        });
        let weak_for_pw_confirm = weak_shell.clone();
        let vault_pw_confirm_input = cx.new(|cx| {
            TextInput::new("Confirm Master Password", true, theme.clone(), cx).on_submit(
                move |_, _window, cx| {
                    let _ = weak_for_pw_confirm.update(cx, |shell, cx| {
                        if shell.vault_initialized {
                            shell.submit_vault_unlock(cx);
                        } else {
                            shell.submit_vault_create(cx);
                        }
                    });
                },
            )
        });

        // Hosts search input
        let weak_host_search = weak_shell.clone();
        let host_search_input = cx.new(|cx| {
            TextInput::new("Search hosts by label, hostname, user, tags...", false, theme.clone(), cx)
                .on_change(move |val, _window, cx| {
                    let q = val.to_string();
                    let _ = weak_host_search.update(cx, |shell, cx| {
                        shell.host_search_query = q;
                        cx.notify();
                    });
                })
        });

        // Group form input
        let weak_group_submit = weak_shell.clone();
        let group_name_input = cx.new(|cx| {
            TextInput::new("Group name (e.g. Production)", false, theme.clone(), cx)
                .on_submit(move |_, _window, cx| {
                    let _ = weak_group_submit.update(cx, |shell, cx| {
                        shell.save_group_form(cx);
                    });
                })
                .on_cmd_enter(make_cmd_enter(weak_shell.clone()))
                .on_escape(make_drawer_esc(weak_shell.clone()))
        });

        // Terminal snippets search input
        let weak_ts_search = weak_shell.clone();
        let terminal_snippet_search_input = cx.new(|cx| {
            TextInput::new("Search snippets...", false, theme.clone(), cx)
                .on_change(move |val, _window, cx| {
                    let q = val.to_string();
                    let _ = weak_ts_search.update(cx, |shell, cx| {
                        shell.terminal_snippet_query = q;
                        cx.notify();
                    });
                })
                .on_escape(make_drawer_esc(weak_shell.clone()))
        });

        // Host Form inputs with Tab / Shift+Tab focus chain & Cmd+Enter submit
        let host_label_input = cx.new(|cx| {
            TextInput::new("Label (e.g. prod-api-1)", false, theme.clone(), cx)
                .on_tab(make_focus_field(weak_shell.clone(), |s| {
                    s.host_hostname_input.clone()
                }))
                .on_cmd_enter(make_cmd_enter(weak_shell.clone()))
                .on_escape(make_drawer_esc(weak_shell.clone()))
        });
        let weak_host_next_from_hostname = weak_shell.clone();
        let host_hostname_input = cx.new(|cx| {
            TextInput::new("Hostname / IP or /dev/cu.*", false, theme.clone(), cx)
                .on_tab(move |window, cx| {
                    let _ = weak_host_next_from_hostname.update(cx, |shell, cx| {
                        let next = if shell.host_protocol == Protocol::Serial {
                            shell.host_baud_input.clone()
                        } else {
                            shell.host_port_input.clone()
                        };
                        let fh = next.read(cx).focus_handle(cx);
                        window.focus(&fh, cx);
                    });
                })
                .on_shift_tab(make_focus_field(weak_shell.clone(), |s| {
                    s.host_label_input.clone()
                }))
                .on_cmd_enter(make_cmd_enter(weak_shell.clone()))
                .on_escape(make_drawer_esc(weak_shell.clone()))
        });
        let host_port_input = cx.new(|cx| {
            TextInput::new("Port (default 22)", false, theme.clone(), cx)
                .with_value("22")
                .on_tab(make_focus_field(weak_shell.clone(), |s| {
                    s.host_username_input.clone()
                }))
                .on_shift_tab(make_focus_field(weak_shell.clone(), |s| {
                    s.host_hostname_input.clone()
                }))
                .on_cmd_enter(make_cmd_enter(weak_shell.clone()))
                .on_escape(make_drawer_esc(weak_shell.clone()))
        });
        let weak_host_next_from_user = weak_shell.clone();
        let host_username_input = cx.new(|cx| {
            TextInput::new("Username", false, theme.clone(), cx)
                .with_value(crate::ssh_helper::default_username())
                .on_tab(move |window, cx| {
                    let _ = weak_host_next_from_user.update(cx, |shell, cx| {
                        let next = if shell.host_protocol == Protocol::Ssh {
                            match shell.host_auth_method {
                                AuthMethod::Password => Some(shell.host_password_input.clone()),
                                AuthMethod::Key => Some(shell.host_key_path_input.clone()),
                                _ => Some(shell.host_tags_input.clone()),
                            }
                        } else {
                            Some(shell.host_tags_input.clone())
                        };
                        if let Some(inp) = next {
                            let fh = inp.read(cx).focus_handle(cx);
                            window.focus(&fh, cx);
                        }
                    });
                })
                .on_shift_tab(make_focus_field(weak_shell.clone(), |s| {
                    s.host_port_input.clone()
                }))
                .on_cmd_enter(make_cmd_enter(weak_shell.clone()))
                .on_escape(make_drawer_esc(weak_shell.clone()))
        });
        let host_password_input = cx.new(|cx| {
            TextInput::new("Password (optional)", true, theme.clone(), cx)
                .on_tab(make_focus_field(weak_shell.clone(), |s| {
                    s.host_tags_input.clone()
                }))
                .on_shift_tab(make_focus_field(weak_shell.clone(), |s| {
                    s.host_username_input.clone()
                }))
                .on_cmd_enter(make_cmd_enter(weak_shell.clone()))
                .on_escape(make_drawer_esc(weak_shell.clone()))
        });
        let host_key_path_input = cx.new(|cx| {
            TextInput::new(
                "Key file path (e.g. ~/.ssh/id_ed25519)",
                false,
                theme.clone(),
                cx,
            )
            .on_tab(make_focus_field(weak_shell.clone(), |s| {
                s.host_key_passphrase_input.clone()
            }))
            .on_shift_tab(make_focus_field(weak_shell.clone(), |s| {
                s.host_username_input.clone()
            }))
            .on_cmd_enter(make_cmd_enter(weak_shell.clone()))
            .on_escape(make_drawer_esc(weak_shell.clone()))
        });
        let host_key_passphrase_input = cx.new(|cx| {
            TextInput::new("Key passphrase (optional)", true, theme.clone(), cx)
                .on_tab(make_focus_field(weak_shell.clone(), |s| {
                    s.host_tags_input.clone()
                }))
                .on_shift_tab(make_focus_field(weak_shell.clone(), |s| {
                    s.host_key_path_input.clone()
                }))
                .on_cmd_enter(make_cmd_enter(weak_shell.clone()))
                .on_escape(make_drawer_esc(weak_shell.clone()))
        });
        let weak_host_prev_from_tags = weak_shell.clone();
        let host_tags_input = cx.new(|cx| {
            TextInput::new("Tags (comma separated)", false, theme.clone(), cx)
                .on_shift_tab(move |window, cx| {
                    let _ = weak_host_prev_from_tags.update(cx, |shell, cx| {
                        let prev = if shell.host_protocol == Protocol::Serial {
                            shell.host_baud_input.clone()
                        } else if shell.host_protocol == Protocol::Ssh {
                            match shell.host_auth_method {
                                AuthMethod::Password => shell.host_password_input.clone(),
                                AuthMethod::Key => shell.host_key_passphrase_input.clone(),
                                _ => shell.host_username_input.clone(),
                            }
                        } else {
                            shell.host_username_input.clone()
                        };
                        let fh = prev.read(cx).focus_handle(cx);
                        window.focus(&fh, cx);
                    });
                })
                .on_cmd_enter(make_cmd_enter(weak_shell.clone()))
                .on_escape(make_drawer_esc(weak_shell.clone()))
        });
        let host_baud_input = cx.new(|cx| {
            TextInput::new("Baud rate (e.g. 115200)", false, theme.clone(), cx)
                .with_value("115200")
                .on_tab(make_focus_field(weak_shell.clone(), |s| {
                    s.host_tags_input.clone()
                }))
                .on_shift_tab(make_focus_field(weak_shell.clone(), |s| {
                    s.host_hostname_input.clone()
                }))
                .on_cmd_enter(make_cmd_enter(weak_shell.clone()))
                .on_escape(make_drawer_esc(weak_shell.clone()))
        });
        let host_script_expect_input = cx.new(|cx| {
            TextInput::new("Expect prompt...", false, theme.clone(), cx)
                .on_tab(make_focus_field(weak_shell.clone(), |s| {
                    s.host_script_send_input.clone()
                }))
                .on_escape(make_drawer_esc(weak_shell.clone()))
        });
        let host_script_send_input = cx.new(|cx| {
            TextInput::new("Send command...", false, theme.clone(), cx)
                .on_shift_tab(make_focus_field(weak_shell.clone(), |s| {
                    s.host_script_expect_input.clone()
                }))
                .on_escape(make_drawer_esc(weak_shell.clone()))
        });

        // Import SSH Key inputs with Tab / Shift+Tab & Cmd+Enter
        let key_name_input = cx.new(|cx| {
            TextInput::new("Key Name (e.g. deploy-key)", false, theme.clone(), cx)
                .on_tab(make_focus_field(weak_shell.clone(), |s| {
                    s.key_pem_input.clone()
                }))
                .on_cmd_enter(make_cmd_enter(weak_shell.clone()))
                .on_escape(make_drawer_esc(weak_shell.clone()))
        });
        let key_pem_input = cx.new(|cx| {
            TextInput::new("Paste OpenSSH / PEM private key", false, theme.clone(), cx)
                .on_tab(make_focus_field(weak_shell.clone(), |s| {
                    s.key_passphrase_input.clone()
                }))
                .on_shift_tab(make_focus_field(weak_shell.clone(), |s| {
                    s.key_name_input.clone()
                }))
                .on_cmd_enter(make_cmd_enter(weak_shell.clone()))
                .on_escape(make_drawer_esc(weak_shell.clone()))
        });
        let key_passphrase_input = cx.new(|cx| {
            TextInput::new("Passphrase (optional)", true, theme.clone(), cx)
                .on_shift_tab(make_focus_field(weak_shell.clone(), |s| {
                    s.key_pem_input.clone()
                }))
                .on_cmd_enter(make_cmd_enter(weak_shell.clone()))
                .on_escape(make_drawer_esc(weak_shell.clone()))
        });

        // Port Forward inputs with Tab / Shift+Tab & Cmd+Enter
        let pf_label_input = cx.new(|cx| {
            TextInput::new("Tunnel Label (e.g. pg-tunnel)", false, theme.clone(), cx)
                .on_tab(make_focus_field(weak_shell.clone(), |s| {
                    s.pf_bind_addr_input.clone()
                }))
                .on_cmd_enter(make_cmd_enter(weak_shell.clone()))
                .on_escape(make_drawer_esc(weak_shell.clone()))
        });
        let pf_bind_addr_input = cx.new(|cx| {
            TextInput::new("Bind Address", false, theme.clone(), cx)
                .with_value("127.0.0.1")
                .on_tab(make_focus_field(weak_shell.clone(), |s| {
                    s.pf_bind_port_input.clone()
                }))
                .on_shift_tab(make_focus_field(weak_shell.clone(), |s| {
                    s.pf_label_input.clone()
                }))
                .on_cmd_enter(make_cmd_enter(weak_shell.clone()))
                .on_escape(make_drawer_esc(weak_shell.clone()))
        });
        let weak_pf_next_from_bind = weak_shell.clone();
        let pf_bind_port_input = cx.new(|cx| {
            TextInput::new("Bind Port (e.g. 5432)", false, theme.clone(), cx)
                .on_tab(move |window, cx| {
                    let _ = weak_pf_next_from_bind.update(cx, |shell, cx| {
                        if shell.pf_type != ForwardType::Dynamic {
                            let fh = shell.pf_target_host_input.read(cx).focus_handle(cx);
                            window.focus(&fh, cx);
                        }
                    });
                })
                .on_shift_tab(make_focus_field(weak_shell.clone(), |s| {
                    s.pf_bind_addr_input.clone()
                }))
                .on_cmd_enter(make_cmd_enter(weak_shell.clone()))
                .on_escape(make_drawer_esc(weak_shell.clone()))
        });
        let pf_target_host_input = cx.new(|cx| {
            TextInput::new("Target Host", false, theme.clone(), cx)
                .with_value("127.0.0.1")
                .on_tab(make_focus_field(weak_shell.clone(), |s| {
                    s.pf_target_port_input.clone()
                }))
                .on_shift_tab(make_focus_field(weak_shell.clone(), |s| {
                    s.pf_bind_port_input.clone()
                }))
                .on_cmd_enter(make_cmd_enter(weak_shell.clone()))
                .on_escape(make_drawer_esc(weak_shell.clone()))
        });
        let pf_target_port_input = cx.new(|cx| {
            TextInput::new("Target Port (e.g. 5432)", false, theme.clone(), cx)
                .on_shift_tab(make_focus_field(weak_shell.clone(), |s| {
                    s.pf_target_host_input.clone()
                }))
                .on_cmd_enter(make_cmd_enter(weak_shell.clone()))
                .on_escape(make_drawer_esc(weak_shell.clone()))
        });

        // Snippet inputs with Tab / Shift+Tab & Cmd+Enter
        let snippet_name_input = cx.new(|cx| {
            TextInput::new("Snippet Name", false, theme.clone(), cx)
                .on_tab(make_focus_field(weak_shell.clone(), |s| {
                    s.snippet_category_input.clone()
                }))
                .on_cmd_enter(make_cmd_enter(weak_shell.clone()))
                .on_escape(make_drawer_esc(weak_shell.clone()))
        });
        let snippet_category_input = cx.new(|cx| {
            TextInput::new("Category (e.g. ops)", false, theme.clone(), cx)
                .on_tab(make_focus_field(weak_shell.clone(), |s| {
                    s.snippet_script_input.clone()
                }))
                .on_shift_tab(make_focus_field(weak_shell.clone(), |s| {
                    s.snippet_name_input.clone()
                }))
                .on_cmd_enter(make_cmd_enter(weak_shell.clone()))
                .on_escape(make_drawer_esc(weak_shell.clone()))
        });
        let snippet_script_input = cx.new(|cx| {
            TextInput::new(
                "Command / Script (supports {{var}})",
                false,
                theme.clone(),
                cx,
            )
            .on_shift_tab(make_focus_field(weak_shell.clone(), |s| {
                s.snippet_category_input.clone()
            }))
            .on_cmd_enter(make_cmd_enter(weak_shell.clone()))
            .on_escape(make_drawer_esc(weak_shell.clone()))
        });

        // Backup inputs
        let default_backup = dirs::desktop_dir()
            .unwrap_or_else(|| std::path::PathBuf::from("."))
            .join("sunterm-backup.tvault")
            .to_string_lossy()
            .into_owned();
        let backup_path_input = cx.new(|cx| {
            TextInput::new("Backup .tvault path", false, theme.clone(), cx)
                .with_value(default_backup)
        });
        let backup_password_input =
            cx.new(|cx| TextInput::new("Backup encryption password", true, theme.clone(), cx));
        let hl_name_input =
            cx.new(|cx| TextInput::new("Rule name (e.g. HTTP 5xx)", false, theme.clone(), cx));
        let hl_pattern_input = cx.new(|cx| {
            TextInput::new(r"Regex pattern (e.g. \b5\d\d\b)", false, theme.clone(), cx)
        });

        // Quick Connect (Cmd+K) input with ArrowUp / ArrowDown / Enter / Esc
        let weak_qc_change = weak_shell.clone();
        let weak_qc_submit = weak_shell.clone();
        let weak_qc_esc = weak_shell.clone();
        let weak_qc_up = weak_shell.clone();
        let weak_qc_down = weak_shell;
        let quick_connect_input = cx.new(|cx| {
            TextInput::new(
                "Search hosts, snippets, actions, or type user@host:port...",
                false,
                theme.clone(),
                cx,
            )
            .on_change(move |val, _window, cx| {
                let q = val.to_string();
                let _ = weak_qc_change.update(cx, |shell, cx| {
                    shell.quick_connect_query = q;
                    shell.quick_connect_selected_idx = 0;
                    cx.notify();
                });
            })
            .on_arrow_up(move |_window, cx| {
                let _ = weak_qc_up.update(cx, |shell, cx| {
                    let count = build_palette_items(
                        &shell.quick_connect_query,
                        &shell.hosts,
                        &shell.snippets,
                    )
                    .len()
                    .min(12);
                    if count > 0 {
                        if shell.quick_connect_selected_idx == 0 {
                            shell.quick_connect_selected_idx = count - 1;
                        } else {
                            shell.quick_connect_selected_idx -= 1;
                        }
                        cx.notify();
                    }
                });
            })
            .on_arrow_down(move |_window, cx| {
                let _ = weak_qc_down.update(cx, |shell, cx| {
                    let count = build_palette_items(
                        &shell.quick_connect_query,
                        &shell.hosts,
                        &shell.snippets,
                    )
                    .len()
                    .min(12);
                    if count > 0 {
                        shell.quick_connect_selected_idx =
                            (shell.quick_connect_selected_idx + 1) % count;
                        cx.notify();
                    }
                });
            })
            .on_submit(move |_, window, cx| {
                let _ = weak_qc_submit.update(cx, |shell, cx| {
                    shell.execute_selected_palette_item(window, cx);
                });
            })
            .on_escape(move |_window, cx| {
                let _ = weak_qc_esc.update(cx, |shell, cx| {
                    shell.quick_connect_open = false;
                    cx.notify();
                });
            })
        });

        let serial_ports = list_serial_ports().unwrap_or_default();

        Self {
            focus_handle: cx.focus_handle(),
            tokio_rt,
            vault,
            ssh_pool: SshConnectionPool::new(),
            forward_manager: Arc::new(PortForwardManager::new()),
            host_key_verifier,
            theme,
            theme_mode: ThemeMode::Dark,
            terminal_scheme: TerminalColorScheme::CatppuccinMocha,
            terminal_prefs,
            highlight_rules,
            local_editor,
            sidebar_open: true,
            active_section: SidebarSection::Hosts,
            tabs: vec![TabItem {
                id: 0,
                title: "Vault".into(),
                closable: false,
                content: TabContent::Vault,
            }],
            active_tab_id: 0,
            last_terminal_tab_id: None,
            next_tab_id: 1,
            vault_initialized,
            vault_status,
            hosts: Vec::new(),
            groups: Vec::new(),
            ssh_keys: Vec::new(),
            port_forwards: Vec::new(),
            snippets: Vec::new(),
            known_hosts: Vec::new(),
            serial_ports,
            selected_group_filter: None,
            tunnel_ssh_conns: HashMap::new(),
            toast: None,
            toast_seq: 0,
            active_drawer: ActiveDrawer::None,
            confirm_delete: None,
            host_search_input,
            host_search_query: String::new(),
            host_protocol_filter: None,
            host_view_mode,
            group_name_input,
            terminal_snippet_search_input,
            terminal_snippet_query: String::new(),
            vault_pw_input,
            vault_pw_confirm_input,
            vault_enable_keychain: false,
            vault_unlocking: false,
            vault_pw_autofocused: false,
            vault_error: None,
            host_protocol: Protocol::Ssh,
            host_auth_method: AuthMethod::Agent,
            host_environment: HostEnvironment::None,
            host_selected_key_id: None,
            host_selected_jump_id: None,
            host_selected_group_id: None,
            host_label_input,
            host_hostname_input,
            host_port_input,
            host_username_input,
            host_password_input,
            host_key_path_input,
            host_key_passphrase_input,
            host_tags_input,
            host_baud_input,
            host_login_scripts: Vec::new(),
            host_script_expect_input,
            host_script_send_input,
            host_script_is_regex: false,
            host_test_status: None,
            key_name_input,
            key_pem_input,
            key_passphrase_input,
            pf_type: ForwardType::Local,
            pf_host_id: None,
            pf_label_input,
            pf_bind_addr_input,
            pf_bind_port_input,
            pf_target_host_input,
            pf_target_port_input,
            snippet_name_input,
            snippet_category_input,
            snippet_script_input,
            running_snippet: None,
            snippet_var_inputs: Vec::new(),
            backup_path_input,
            backup_password_input,
            hl_name_input,
            hl_pattern_input,
            hl_selected_color: 0xf38ba8,
            hl_bold: false,
            quick_connect_open: false,
            quick_connect_input,
            quick_connect_query: String::new(),
            quick_connect_selected_idx: 0,
            pending_host_key: None,
            _tofu_task: tofu_task,
            _monitor_task: monitor_task,
            update_status: UpdateUiState::Idle,
            update_modal_open: false,
            _update_check_task: update_check_task,
            active_resize: None,
            reconnect_tasks: HashMap::new(),
            close_confirm: None,
        }
    }

    pub(crate) fn check_for_updates(&mut self, manual: bool, cx: &mut Context<Self>) {
        if matches!(
            self.update_status,
            UpdateUiState::Checking | UpdateUiState::Installing { .. }
        ) {
            return;
        }
        self.update_status = UpdateUiState::Checking;
        cx.notify();

        let (tx, rx) = flume::bounded(1);
        self.tokio_rt.spawn_blocking(move || {
            let _ = tx.send(updater::check_latest_release_blocking());
        });

        cx.spawn(async move |this: WeakEntity<Self>, cx| {
            let res = rx.recv_async().await;
            let _ = this.update(cx, |shell, cx| {
                match res {
                    Ok(Ok(UpdateCheckResult::UpdateAvailable(info))) => {
                        if !manual
                            && shell.terminal_prefs.skipped_update_version.as_deref()
                                == Some(info.version.as_str())
                        {
                            shell.update_status = UpdateUiState::Idle;
                        } else {
                            shell.update_status = UpdateUiState::Available(info);
                            if manual {
                                shell.update_modal_open = true;
                            }
                        }
                    }
                    Ok(Ok(UpdateCheckResult::UpToDate { current })) => {
                        shell.update_status = UpdateUiState::UpToDate;
                        if manual {
                            shell.show_toast(
                                format!("SunTerm v{current} is up to date."),
                                false,
                                cx,
                            );
                        }
                    }
                    Ok(Err(err)) => {
                        if manual {
                            shell.update_status = UpdateUiState::Error(err.clone());
                            shell.show_toast(format!("Update check failed: {err}"), true, cx);
                        } else {
                            shell.update_status = UpdateUiState::Idle;
                        }
                    }
                    Err(_) => {
                        shell.update_status = UpdateUiState::Idle;
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn start_install_update(&mut self, release: ReleaseInfo, cx: &mut Context<Self>) {
        if matches!(self.update_status, UpdateUiState::Installing { .. }) {
            return;
        }

        let writable_app = updater::detect_running_app_bundle().filter(|app_path| {
            app_path
                .parent()
                .is_some_and(updater::is_dir_writable)
        });

        let Some(target_app) = writable_app else {
            self.open_release_url(&release.html_url);
            self.show_toast(
                "Auto-install requires a writable SunTerm.app bundle. Opened release page in browser.",
                false,
                cx,
            );
            return;
        };

        self.update_status = UpdateUiState::Installing {
            release: release.clone(),
            stage: "Preparing download...".to_string(),
        };
        cx.notify();

        let (progress_tx, progress_rx) = flume::unbounded::<UpdateProgress>();
        let (done_tx, done_rx) = flume::bounded::<Result<std::path::PathBuf, String>>(1);

        let release_for_dl = release.clone();
        self.tokio_rt.spawn_blocking(move || {
            let res = updater::download_and_stage_update_blocking(&release_for_dl, |stage| {
                let _ = progress_tx.send(stage);
            });
            let _ = done_tx.send(res);
        });

        cx.spawn(async move |this: WeakEntity<Self>, cx| {
            while let Ok(progress) = progress_rx.recv_async().await {
                let stage_label = match progress {
                    UpdateProgress::Downloading => "Downloading SunTerm-arm64.zip...",
                    UpdateProgress::Verifying => "Verifying SHA-256 checksum...",
                    UpdateProgress::Extracting => "Extracting & verifying code signature...",
                    UpdateProgress::ReadyToRestart => "Restarting SunTerm...",
                };
                let ok = this.update(cx, |shell, cx| {
                    if let UpdateUiState::Installing { stage, .. } = &mut shell.update_status {
                        *stage = stage_label.to_string();
                        cx.notify();
                    }
                });
                if ok.is_err() {
                    return;
                }
            }

            let res = done_rx.recv_async().await;
            let _ = this.update(cx, |shell, cx| {
                match res {
                    Ok(Ok(staged_app)) => {
                        match updater::spawn_swap_and_relaunch(&staged_app, &target_app) {
                            Ok(()) => {
                                cx.quit();
                            }
                            Err(err) => {
                                shell.update_status = UpdateUiState::Error(err.clone());
                                shell.show_toast(format!("Update failed: {err}"), true, cx);
                            }
                        }
                    }
                    Ok(Err(err)) => {
                        shell.update_status = UpdateUiState::Error(err.clone());
                        shell.show_toast(format!("Update failed: {err}"), true, cx);
                    }
                    Err(_) => {
                        let err = "Update task was cancelled.".to_string();
                        shell.update_status = UpdateUiState::Error(err.clone());
                        shell.show_toast(format!("Update failed: {err}"), true, cx);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn skip_update_version(&mut self, version: String, cx: &mut Context<Self>) {
        let mut prefs = self.terminal_prefs.clone();
        prefs.skipped_update_version = Some(version.clone());
        self.terminal_prefs = prefs.clone();
        if let Err(err) = self.vault.save_terminal_prefs(&prefs) {
            self.show_toast(format!("Failed to save update preference: {err}"), true, cx);
            return;
        }
        self.update_modal_open = false;
        self.update_status = UpdateUiState::Idle;
        self.show_toast(format!("Skipped SunTerm v{version}."), false, cx);
    }

    pub(crate) fn open_release_url(&self, url: &str) {
        if !url.is_empty() {
            let _ = std::process::Command::new("/usr/bin/open").arg(url).spawn();
        }
    }

    pub(crate) fn show_toast(
        &mut self,
        msg: impl Into<String>,
        is_error: bool,
        cx: &mut Context<Self>,
    ) {
        self.toast_seq = self.toast_seq.wrapping_add(1);
        let id = self.toast_seq;
        self.toast = Some(ToastNotice {
            id,
            message: msg.into(),
            is_error,
        });
        cx.notify();

        cx.spawn(async move |this: WeakEntity<Self>, cx| {
            cx.background_executor()
                .timer(Duration::from_millis(3500))
                .await;
            let _ = this.update(cx, |shell, cx| {
                if shell.toast.as_ref().map(|t| t.id) == Some(id) {
                    shell.toast = None;
                    cx.notify();
                }
            });
        })
        .detach();
    }

    pub(crate) fn reload_vault_data(&mut self) {
        self.vault_initialized = self.vault.is_initialized().unwrap_or(false);
        self.vault_status = self.vault.status();
        if self.vault_status == VaultStatus::Unlocked {
            self.hosts = self.vault.list_hosts().unwrap_or_default();
            self.groups = self.vault.list_groups().unwrap_or_default();
            self.ssh_keys = self.vault.list_ssh_keys().unwrap_or_default();
            self.port_forwards = self.vault.list_port_forwards().unwrap_or_default();
            self.snippets = self.vault.list_snippets().unwrap_or_default();
            self.known_hosts = self.vault.list_known_hosts().unwrap_or_default();
        } else {
            self.hosts.clear();
            self.groups.clear();
            self.ssh_keys.clear();
            self.port_forwards.clear();
            self.snippets.clear();
            self.known_hosts.clear();
        }
    }

    pub(crate) fn toggle_sidebar(&mut self, cx: &mut Context<Self>) {
        self.sidebar_open = !self.sidebar_open;
        cx.notify();
    }

    pub(crate) fn toggle_theme(&mut self, cx: &mut Context<Self>) {
        self.theme_mode = self.theme_mode.toggle();
        self.theme.set_mode(self.theme_mode);
        cx.notify();
    }

    pub(crate) fn set_terminal_scheme(
        &mut self,
        scheme: TerminalColorScheme,
        cx: &mut Context<Self>,
    ) {
        self.terminal_scheme = scheme;
        for tab in &self.tabs {
            if let TabContent::Terminal(term_tab) = &tab.content {
                term_tab.set_color_scheme(scheme, cx);
            }
        }
        cx.notify();
    }

    pub(crate) fn apply_terminal_prefs(
        &mut self,
        prefs: TerminalPrefs,
        cx: &mut Context<Self>,
    ) {
        self.terminal_prefs = prefs.clone();
        *self.local_editor.lock().unwrap_or_else(|e| e.into_inner()) = prefs.local_editor.clone();
        if let Err(err) = self.vault.save_terminal_prefs(&prefs) {
            self.show_toast(format!("Failed to save terminal preferences: {err}"), true, cx);
        }
        for tab in &self.tabs {
            if let TabContent::Terminal(term_tab) = &tab.content {
                term_tab.set_prefs(prefs.clone(), cx);
            }
        }
        cx.notify();
    }

    pub(crate) fn apply_highlight_rules(
        &mut self,
        rules: Vec<HighlightRule>,
        cx: &mut Context<Self>,
    ) {
        self.highlight_rules = rules.clone();
        if let Err(err) = self.vault.save_highlight_rules(&rules) {
            self.show_toast(format!("Failed to save highlight rules: {err}"), true, cx);
        }
        for tab in &self.tabs {
            if let TabContent::Terminal(term_tab) = &tab.content {
                term_tab.set_highlight_rules(rules.clone(), cx);
            }
        }
        cx.notify();
    }

    pub(crate) fn select_section(&mut self, section: SidebarSection, cx: &mut Context<Self>) {
        self.active_section = section;
        self.active_tab_id = 0;
        if section == SidebarSection::Hosts {
            self.serial_ports = list_serial_ports().unwrap_or_default();
        }
        cx.notify();
    }

    pub(crate) fn lock_vault(&mut self, cx: &mut Context<Self>) {
        self.vault.lock();
        self.vault_unlocking = false;
        self.vault_pw_autofocused = false;
        self.reload_vault_data();
        self.active_tab_id = 0;
        self.show_toast("Vault locked (DEK zeroized from memory).", false, cx);
    }

    // -------------------------------------------------------------------------
    // Tab & Session Launching
    // -------------------------------------------------------------------------

    pub(crate) fn open_local_terminal(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        match LocalPtyBackend::spawn(LocalPtyConfig::default()) {
            Ok(backend) => {
                let backend: Arc<dyn SessionBackend> = Arc::new(backend);
                self.open_terminal_tab("Local zsh", backend, Some(window), cx);
            }
            Err(err) => {
                self.show_toast(format!("Failed to spawn Local PTY: {err}"), true, cx);
            }
        }
    }

    fn create_terminal_view(
        &self,
        title: SharedString,
        backend: Arc<dyn SessionBackend>,
        ssh_tab_id: Option<usize>,
        cx: &mut Context<Self>,
    ) -> Entity<TerminalView> {
        let tokio_handle = self.tokio_rt.handle().clone();
        let scheme = self.terminal_scheme;
        let prefs = self.terminal_prefs.clone();
        let rules = self.highlight_rules.clone();
        let shell_weak = cx.entity().downgrade();
        let shell_cwd = cx.entity().downgrade();
        let shell_reconnect = cx.entity().downgrade();
        let shell_disconnect = cx.entity().downgrade();
        cx.new(|cx| {
            let mut view = TerminalView::new(title, backend, tokio_handle, scheme, cx)
                .on_font_size_change(move |size, _, cx| {
                    let _ = shell_weak.update(cx, |shell, cx| {
                        let mut p = shell.terminal_prefs.clone();
                        p.set_font_size_px(size);
                        shell.apply_terminal_prefs(p, cx);
                    });
                });
            if let Some(tab_id) = ssh_tab_id {
                view = view
                    .on_cwd_change(move |path, _, cx| {
                        let _ = shell_cwd.update(cx, |shell, cx| {
                            if let Some(tab) = shell.tabs.iter().find(|t| t.id == tab_id) {
                                if let TabContent::Terminal(tt) = &tab.content {
                                    if let Some(sftp_view) = &tt.sftp_view {
                                        sftp_view.update(cx, |sftp, cx| {
                                            sftp.sync_remote_cwd(path, cx);
                                        });
                                    }
                                }
                            }
                        });
                    })
                    .on_reconnect_request(move |_, cx| {
                        let _ = shell_reconnect.update(cx, |shell, cx| {
                            shell.reconnect_tasks.remove(&tab_id);
                            shell.reconnect_ssh_tab(tab_id, cx);
                        });
                    })
                    .on_disconnect(move |cx| {
                        let _ = shell_disconnect.update(cx, |shell, cx| {
                            shell.schedule_auto_reconnect(tab_id, cx);
                        });
                    });
            }
            view.set_prefs(prefs, cx);
            view.set_highlight_rules(rules, cx);
            view
        })
    }

    pub(crate) fn open_terminal_tab(
        &mut self,
        title: impl Into<SharedString>,
        backend: Arc<dyn SessionBackend>,
        window: Option<&mut Window>,
        cx: &mut Context<Self>,
    ) {
        let title: SharedString = title.into();
        let term_view = self.create_terminal_view(title.clone(), backend, None, cx);

        if let Some(win) = window {
            let fh = term_view.read(cx).focus_handle(cx);
            win.focus(&fh, cx);
        }

        let id = self.next_tab_id;
        self.next_tab_id += 1;
        let term_tab = TerminalTab::new(title.clone(), term_view);
        self.tabs.push(TabItem {
            id,
            title,
            closable: true,
            content: TabContent::Terminal(term_tab),
        });
        self.active_tab_id = id;
        self.last_terminal_tab_id = Some(id);
        cx.notify();
    }

    pub(crate) fn open_ssh_terminal_tab(
        &mut self,
        title: impl Into<SharedString>,
        host: Host,
        conn: Arc<SshConnection>,
        backend: Arc<dyn SessionBackend>,
        cx: &mut Context<Self>,
    ) {
        let title: SharedString = title.into();
        let id = self.next_tab_id;
        self.next_tab_id += 1;
        let term_view = self.create_terminal_view(title.clone(), backend, Some(id), cx);

        let monitor = HostMonitor::start(conn, Duration::from_secs(3), self.tokio_rt.handle());
        let term_tab = TerminalTab::new(title.clone(), term_view).with_ssh(host, monitor);
        self.tabs.push(TabItem {
            id,
            title,
            closable: true,
            content: TabContent::Terminal(term_tab),
        });
        self.active_tab_id = id;
        self.last_terminal_tab_id = Some(id);
        cx.notify();
    }

    pub(crate) fn open_sftp_tab(&mut self, initial_host: Option<Host>, cx: &mut Context<Self>) {
        let title: SharedString = match &initial_host {
            Some(h) => format!("SFTP: {}", h.label).into(),
            None => "SFTP".into(),
        };
        let vault = self.vault.clone();
        let tokio_handle = self.tokio_rt.handle().clone();
        let verifier = self.host_key_verifier.clone();
        let ssh_pool = self.ssh_pool.clone();
        let theme = self.theme.clone();
        let local_editor = self.local_editor.clone();

        let sftp_view = cx.new(|cx| {
            SftpTabView::new(
                vault,
                tokio_handle,
                verifier,
                ssh_pool,
                theme,
                local_editor,
                initial_host,
                cx,
            )
        });

        let id = self.next_tab_id;
        self.next_tab_id += 1;
        self.tabs.push(TabItem {
            id,
            title,
            closable: true,
            content: TabContent::Sftp(sftp_view),
        });
        self.active_tab_id = id;
        cx.notify();
    }

    pub(crate) fn connect_host(&mut self, host: Host, cx: &mut Context<Self>) {
        let label = host.label.clone();
        let host_id_str = host.id.to_string();
        let login_scripts = host.extra_config.login_scripts.clone();

        match host.protocol {
            Protocol::Local => match LocalPtyBackend::spawn(LocalPtyConfig::default()) {
                Ok(backend) => {
                    let _ = self.vault.touch_host_connected(&host_id_str);
                    self.open_terminal_tab(label, Arc::new(backend), None, cx);
                }
                Err(err) => {
                    self.show_toast(format!("Local PTY error: {err}"), true, cx);
                }
            },
            Protocol::Ssh => {
                let cfg = match build_ssh_config_for_host(
                    &host,
                    &self.vault,
                    self.host_key_verifier.clone(),
                ) {
                    Ok(c) => c,
                    Err(err) => {
                        self.show_toast(err, true, cx);
                        return;
                    }
                };
                self.show_toast(format!("Connecting SSH to {label}..."), false, cx);

                let vault = self.vault.clone();
                let ssh_pool = self.ssh_pool.clone();
                let host_id = host.id;
                let host_clone = host.clone();
                let (tx, rx) = flume::bounded(1);
                self.tokio_rt.spawn(async move {
                    let res = async {
                        let conn = ssh_pool
                            .get_or_connect(host_id, cfg)
                            .await
                            .map_err(|e| format!("SSH connect failed: {e}"))?;
                        let shell = conn
                            .open_shell(80, 24)
                            .await
                            .map_err(|e| format!("SSH shell failed: {e}"))?;
                        let _ = vault.touch_host_connected(&host_id_str);
                        Ok::<(Arc<SshConnection>, Arc<dyn SessionBackend>), String>((
                            conn,
                            Arc::new(shell),
                        ))
                    }
                    .await;
                    let _ = tx.send(res);
                });

                cx.spawn(async move |this: WeakEntity<Self>, cx| {
                    if let Ok(result) = rx.recv_async().await {
                        let _ = this.update(cx, |shell, cx| match result {
                            Ok((conn, backend)) => {
                                shell.toast = None;
                                let backend = if !login_scripts.is_empty() {
                                    LoginScriptBackend::wrap(
                                        backend,
                                        login_scripts,
                                        shell.tokio_rt.handle(),
                                    )
                                } else {
                                    backend
                                };
                                shell.open_ssh_terminal_tab(label, host_clone, conn, backend, cx);
                            }
                            Err(err) => {
                                shell.show_toast(err, true, cx);
                            }
                        });
                    }
                })
                .detach();
            }
            Protocol::Mosh => {
                let hostname = host.hostname.clone().unwrap_or_default();
                let params = MoshCliParams {
                    host: hostname,
                    user: host.username.clone(),
                    ssh_port: host.port,
                    port_range: host.extra_config.mosh_port_range.clone(),
                    cols: 80,
                    rows: 24,
                };
                match MoshBackend::spawn_cli(params) {
                    Ok(backend) => {
                        let _ = self.vault.touch_host_connected(&host_id_str);
                        let backend: Arc<dyn SessionBackend> = Arc::new(backend);
                        let backend = if !login_scripts.is_empty() {
                            LoginScriptBackend::wrap(
                                backend,
                                login_scripts,
                                self.tokio_rt.handle(),
                            )
                        } else {
                            backend
                        };
                        self.open_terminal_tab(label, backend, None, cx);
                    }
                    Err(err) => {
                        self.show_toast(format!("Mosh failed: {err}"), true, cx);
                    }
                }
            }
            Protocol::Serial => {
                let device = host.hostname.clone().unwrap_or_default();
                let mut cfg = SerialConfig::new(device);
                if let Some(baud) = host.extra_config.serial_baud_rate {
                    cfg.baud_rate = baud;
                }
                self.show_toast(format!("Opening Serial port {label}..."), false, cx);

                let vault = self.vault.clone();
                let (tx, rx) = flume::bounded(1);
                self.tokio_rt.spawn(async move {
                    let res = SerialBackend::open(cfg)
                        .await
                        .map(|b| {
                            let _ = vault.touch_host_connected(&host_id_str);
                            Arc::new(b) as Arc<dyn SessionBackend>
                        })
                        .map_err(|e| format!("Serial open failed: {e}"));
                    let _ = tx.send(res);
                });

                cx.spawn(async move |this: WeakEntity<Self>, cx| {
                    if let Ok(result) = rx.recv_async().await {
                        let _ = this.update(cx, |shell, cx| match result {
                            Ok(backend) => {
                                shell.toast = None;
                                let backend = if !login_scripts.is_empty() {
                                    LoginScriptBackend::wrap(
                                        backend,
                                        login_scripts,
                                        shell.tokio_rt.handle(),
                                    )
                                } else {
                                    backend
                                };
                                shell.open_terminal_tab(label, backend, None, cx);
                            }
                            Err(err) => {
                                shell.show_toast(err, true, cx);
                            }
                        });
                    }
                })
                .detach();
            }
            Protocol::Telnet => {
                let hostname = host.hostname.clone().unwrap_or_default();
                let port = host.port.unwrap_or(23);
                let cfg = TelnetConfig::new(hostname, port);
                self.show_toast(format!("Connecting Telnet to {label}..."), false, cx);

                let vault = self.vault.clone();
                let (tx, rx) = flume::bounded(1);
                self.tokio_rt.spawn(async move {
                    let res = TelnetBackend::connect(cfg)
                        .await
                        .map(|b| {
                            let _ = vault.touch_host_connected(&host_id_str);
                            Arc::new(b) as Arc<dyn SessionBackend>
                        })
                        .map_err(|e| format!("Telnet connect failed: {e}"));
                    let _ = tx.send(res);
                });

                cx.spawn(async move |this: WeakEntity<Self>, cx| {
                    if let Ok(result) = rx.recv_async().await {
                        let _ = this.update(cx, |shell, cx| match result {
                            Ok(backend) => {
                                shell.toast = None;
                                let backend = if !login_scripts.is_empty() {
                                    LoginScriptBackend::wrap(
                                        backend,
                                        login_scripts,
                                        shell.tokio_rt.handle(),
                                    )
                                } else {
                                    backend
                                };
                                shell.open_terminal_tab(label, backend, None, cx);
                            }
                            Err(err) => {
                                shell.show_toast(err, true, cx);
                            }
                        });
                    }
                })
                .detach();
            }
        }
    }

    pub(crate) fn quick_connect_ssh(&mut self, target: QuickConnectTarget, cx: &mut Context<Self>) {
        let label = target.display_label();
        let cfg = SshConnectConfig::new(
            target.hostname,
            target.port,
            target.username,
            SshAuth::Agent,
        )
        .with_host_key_verifier(self.host_key_verifier.clone());

        self.show_toast(
            format!("Quick SSH connecting to {label} (via SSH Agent)..."),
            false,
            cx,
        );

        let (tx, rx) = flume::bounded(1);
        self.tokio_rt.spawn(async move {
            let res = async {
                let conn = SshConnection::connect(cfg)
                    .await
                    .map_err(|e| format!("Quick SSH failed: {e}"))?;
                let shell = conn
                    .open_shell(80, 24)
                    .await
                    .map_err(|e| format!("SSH shell failed: {e}"))?;
                Ok::<Arc<dyn SessionBackend>, String>(Arc::new(shell))
            }
            .await;
            let _ = tx.send(res);
        });

        cx.spawn(async move |this: WeakEntity<Self>, cx| {
            if let Ok(result) = rx.recv_async().await {
                let _ = this.update(cx, |shell, cx| match result {
                    Ok(backend) => {
                        shell.toast = None;
                        shell.open_terminal_tab(label, backend, None, cx);
                    }
                    Err(err) => {
                        shell.show_toast(err, true, cx);
                    }
                });
            }
        })
        .detach();
    }

    pub(crate) fn select_tab(&mut self, tab_id: usize, window: &mut Window, cx: &mut Context<Self>) {
        self.active_tab_id = tab_id;
        if let Some(tab) = self.tabs.iter().find(|t| t.id == tab_id) {
            if let TabContent::Terminal(term_tab) = &tab.content {
                self.last_terminal_tab_id = Some(tab_id);
                if let Some(view) = term_tab.active_view() {
                    let fh = view.read(cx).focus_handle(cx);
                    window.focus(&fh, cx);
                }
            }
        }
        cx.notify();
    }

    pub(crate) fn select_tab_by_index(
        &mut self,
        index: usize,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(tab) = self.tabs.get(index) {
            let tab_id = tab.id;
            self.select_tab(tab_id, window, cx);
        }
    }

    pub(crate) fn select_prev_tab(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let len = self.tabs.len();
        if len <= 1 {
            return;
        }
        let idx = self
            .tabs
            .iter()
            .position(|t| t.id == self.active_tab_id)
            .unwrap_or(0);
        let prev = (idx + len - 1) % len;
        let tab_id = self.tabs[prev].id;
        self.select_tab(tab_id, window, cx);
    }

    pub(crate) fn select_next_tab(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let len = self.tabs.len();
        if len <= 1 {
            return;
        }
        let idx = self
            .tabs
            .iter()
            .position(|t| t.id == self.active_tab_id)
            .unwrap_or(0);
        let next = (idx + 1) % len;
        let tab_id = self.tabs[next].id;
        self.select_tab(tab_id, window, cx);
    }

    pub(crate) fn reorder_tab(
        &mut self,
        dragged_id: usize,
        target_id: usize,
        cx: &mut Context<Self>,
    ) {
        let Some(from_idx) = self.tabs.iter().position(|t| t.id == dragged_id) else {
            return;
        };
        let Some(to_idx) = self.tabs.iter().position(|t| t.id == target_id) else {
            return;
        };
        // Keep Vault pinned at index 0.
        if from_idx == 0 || to_idx == 0 || from_idx == to_idx {
            return;
        }
        let item = self.tabs.remove(from_idx);
        self.tabs.insert(to_idx, item);
        cx.notify();
    }

    fn has_connected_ssh_in_tab(tab: &TabItem, cx: &App) -> bool {
        if let TabContent::Terminal(tt) = &tab.content {
            if tt.ssh_host.is_some() {
                return tt.panes.values().any(|v| {
                    !matches!(
                        v.read(cx).state(),
                        SessionState::Disconnected | SessionState::Failed(_)
                    )
                });
            }
        }
        false
    }

    fn connected_ssh_tab_count(&self, cx: &App) -> usize {
        self.tabs
            .iter()
            .filter(|t| Self::has_connected_ssh_in_tab(t, cx))
            .count()
    }

    pub(crate) fn request_close_tab(&mut self, tab_id: usize, cx: &mut Context<Self>) {
        let Some(tab) = self.tabs.iter().find(|t| t.id == tab_id && t.closable) else {
            return;
        };
        if self.terminal_prefs.confirm_close_active_ssh && Self::has_connected_ssh_in_tab(tab, cx) {
            self.close_confirm = Some(CloseConfirmTarget::CloseTab(tab_id, tab.title.to_string()));
            cx.notify();
            return;
        }
        self.close_tab(tab_id, cx);
    }

    pub(crate) fn request_quit(&mut self, cx: &mut Context<Self>) {
        if self.terminal_prefs.confirm_close_active_ssh {
            let count = self.connected_ssh_tab_count(cx);
            if count > 0 {
                self.close_confirm = Some(CloseConfirmTarget::QuitApp(count));
                cx.notify();
                return;
            }
        }
        cx.quit();
    }

    pub(crate) fn execute_close_confirm(&mut self, cx: &mut Context<Self>) {
        let Some(target) = self.close_confirm.take() else {
            return;
        };
        match target {
            CloseConfirmTarget::CloseTab(tab_id, _) => {
                self.close_tab(tab_id, cx);
            }
            CloseConfirmTarget::QuitApp(_) => {
                cx.quit();
            }
        }
    }

    pub(crate) fn close_tab(&mut self, tab_id: usize, cx: &mut Context<Self>) {
        self.reconnect_tasks.remove(&tab_id);
        let Some(pos) = self.tabs.iter().position(|t| t.id == tab_id && t.closable) else {
            return;
        };
        let removed = self.tabs.remove(pos);
        if let TabContent::Terminal(term_tab) = removed.content {
            term_tab.close_all(cx);
        }
        if self.last_terminal_tab_id == Some(tab_id) {
            self.last_terminal_tab_id = self
                .tabs
                .iter()
                .rev()
                .find(|t| matches!(t.content, TabContent::Terminal(_)))
                .map(|t| t.id);
        }
        if self.active_tab_id == tab_id {
            let next_pos = pos.saturating_sub(1);
            self.active_tab_id = self.tabs[next_pos].id;
        }
        cx.notify();
    }

    pub(crate) fn close_active_tab(&mut self, cx: &mut Context<Self>) {
        self.request_close_tab(self.active_tab_id, cx);
    }

    // -------------------------------------------------------------------------
    // Split Panes & Broadcast Input
    // -------------------------------------------------------------------------

    pub(crate) fn split_active_terminal(
        &mut self,
        axis: SplitAxis,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let active_id = self.active_tab_id;
        let active_ssh_host = self.tabs.iter().find_map(|t| {
            if t.id == active_id {
                if let TabContent::Terminal(tt) = &t.content {
                    return Some(tt.ssh_host.clone());
                }
            }
            None
        });

        let Some(ssh_host_opt) = active_ssh_host else {
            // If not on a terminal tab, open a new Local terminal tab first.
            self.open_local_terminal(window, cx);
            return;
        };

        if let Some(host) = ssh_host_opt {
            let label = host.label.clone();
            let host_id = host.id;
            let login_scripts = host.extra_config.login_scripts.clone();
            let cfg = match build_ssh_config_for_host(
                &host,
                &self.vault,
                self.host_key_verifier.clone(),
            ) {
                Ok(c) => c,
                Err(err) => {
                    self.show_toast(err, true, cx);
                    return;
                }
            };

            let ssh_pool = self.ssh_pool.clone();
            let (tx, rx) = flume::bounded(1);
            self.tokio_rt.spawn(async move {
                let res = async {
                    let conn = ssh_pool
                        .get_or_connect(host_id, cfg)
                        .await
                        .map_err(|e| format!("SSH split connect failed: {e}"))?;
                    let shell = conn
                        .open_shell(80, 24)
                        .await
                        .map_err(|e| format!("SSH split shell failed: {e}"))?;
                    Ok::<Arc<dyn SessionBackend>, String>(Arc::new(shell))
                }
                .await;
                let _ = tx.send(res);
            });

            cx.spawn(async move |this: WeakEntity<Self>, cx| {
                if let Ok(result) = rx.recv_async().await {
                    let _ = this.update(cx, |shell, cx| match result {
                        Ok(backend) => {
                            let backend = if !login_scripts.is_empty() {
                                LoginScriptBackend::wrap(
                                    backend,
                                    login_scripts,
                                    shell.tokio_rt.handle(),
                                )
                            } else {
                                backend
                            };
                            let title: SharedString = label.into();
                            let new_view =
                                shell.create_terminal_view(title.clone(), backend, Some(active_id), cx);
                            if let Some(tab) = shell.tabs.iter_mut().find(|t| t.id == active_id) {
                                if let TabContent::Terminal(term_tab) = &mut tab.content {
                                    term_tab.split_active(axis, title, new_view);
                                }
                            }
                            cx.notify();
                        }
                        Err(err) => {
                            shell.show_toast(err, true, cx);
                        }
                    });
                }
            })
            .detach();
            return;
        }

        let backend = match LocalPtyBackend::spawn(LocalPtyConfig::default()) {
            Ok(b) => Arc::new(b) as Arc<dyn SessionBackend>,
            Err(err) => {
                self.show_toast(format!("Failed to split pane: {err}"), true, cx);
                return;
            }
        };

        let title: SharedString = "Local zsh".into();
        let new_view = self.create_terminal_view(title.clone(), backend, None, cx);
        let fh = new_view.read(cx).focus_handle(cx);

        if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == active_id) {
            if let TabContent::Terminal(term_tab) = &mut tab.content {
                term_tab.split_active(axis, title, new_view);
            }
        }
        window.focus(&fh, cx);
        cx.notify();
    }

    pub(crate) fn toggle_tab_monitor(&mut self, tab_id: usize, cx: &mut Context<Self>) {
        if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) {
            if let TabContent::Terminal(term_tab) = &mut tab.content {
                term_tab.toggle_monitor();
                cx.notify();
            }
        }
    }

    pub(crate) fn toggle_tab_sftp(&mut self, tab_id: usize, cx: &mut Context<Self>) {
        let (needs_create, ssh_host) = match self.tabs.iter_mut().find(|t| t.id == tab_id) {
            Some(tab) => match &mut tab.content {
                TabContent::Terminal(tt) => {
                    if tt.show_sftp {
                        tt.show_sftp = false;
                        cx.notify();
                        return;
                    }
                    (tt.sftp_view.is_none(), tt.ssh_host.clone())
                }
                _ => return,
            },
            None => return,
        };

        let created_view = if needs_create {
            let vault = self.vault.clone();
            let handle = self.tokio_rt.handle().clone();
            let verifier = self.host_key_verifier.clone();
            let ssh_pool = self.ssh_pool.clone();
            let theme = self.theme.clone();
            let local_editor = self.local_editor.clone();
            Some(cx.new(move |cx| {
                SftpTabView::new(
                    vault,
                    handle,
                    verifier,
                    ssh_pool,
                    theme,
                    local_editor,
                    ssh_host,
                    cx,
                )
                .with_terminal_sync(true)
            }))
        } else {
            None
        };

        if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) {
            if let TabContent::Terminal(tt) = &mut tab.content {
                if let Some(view) = created_view {
                    tt.sftp_view = Some(view);
                }
                tt.show_sftp = true;
                cx.notify();
            }
        }
    }

    pub(crate) fn schedule_auto_reconnect(&mut self, tab_id: usize, cx: &mut Context<Self>) {
        let is_ssh_tab = self.tabs.iter().any(|t| {
            t.id == tab_id
                && matches!(&t.content, TabContent::Terminal(tt) if tt.ssh_host.is_some())
        });
        if !is_ssh_tab || self.reconnect_tasks.contains_key(&tab_id) {
            return;
        }

        let task = cx.spawn(async move |this: WeakEntity<Self>, cx| {
            for &delay_secs in &[3u64, 6, 12] {
                for remaining in (1..=delay_secs).rev() {
                    let keep_going = this
                        .update(cx, |shell, cx| {
                            let Some(tab) = shell.tabs.iter().find(|t| t.id == tab_id) else {
                                return false;
                            };
                            let TabContent::Terminal(tt) = &tab.content else {
                                return false;
                            };
                            let Some(view) = tt.active_view() else {
                                return false;
                            };
                            let disconnected = matches!(
                                view.read(cx).state(),
                                SessionState::Disconnected | SessionState::Failed(_)
                            );
                            if !disconnected {
                                view.update(cx, |v, cx| v.set_reconnect_status(None, cx));
                                return false;
                            }
                            view.update(cx, |v, cx| {
                                v.set_reconnect_status(
                                    Some(format!(
                                        "Disconnected — press any key to reconnect (auto in {remaining}s...)"
                                    )),
                                    cx,
                                );
                            });
                            true
                        })
                        .unwrap_or(false);
                    if !keep_going {
                        let _ = this.update(cx, |shell, _| {
                            shell.reconnect_tasks.remove(&tab_id);
                        });
                        return;
                    }
                    cx.background_executor().timer(Duration::from_secs(1)).await;
                }

                let should_reconnect = this
                    .update(cx, |shell, cx| {
                        let Some(tab) = shell.tabs.iter().find(|t| t.id == tab_id) else {
                            return false;
                        };
                        let TabContent::Terminal(tt) = &tab.content else {
                            return false;
                        };
                        let Some(view) = tt.active_view() else {
                            return false;
                        };
                        let disconnected = matches!(
                            view.read(cx).state(),
                            SessionState::Disconnected | SessionState::Failed(_)
                        );
                        if disconnected {
                            view.update(cx, |v, cx| {
                                v.set_reconnect_status(Some("Reconnecting...".to_string()), cx);
                            });
                            shell.reconnect_ssh_tab_inner(tab_id, false, cx);
                            true
                        } else {
                            view.update(cx, |v, cx| v.set_reconnect_status(None, cx));
                            false
                        }
                    })
                    .unwrap_or(false);
                if !should_reconnect {
                    let _ = this.update(cx, |shell, _| {
                        shell.reconnect_tasks.remove(&tab_id);
                    });
                    return;
                }

                // Wait for the reconnect attempt to settle before trying the next backoff interval.
                cx.background_executor().timer(Duration::from_secs(4)).await;
                let still_disconnected = this
                    .update(cx, |shell, cx| {
                        shell
                            .tabs
                            .iter()
                            .find(|t| t.id == tab_id)
                            .and_then(|t| match &t.content {
                                TabContent::Terminal(tt) => tt.active_view(),
                                _ => None,
                            })
                            .map(|v| {
                                matches!(
                                    v.read(cx).state(),
                                    SessionState::Disconnected | SessionState::Failed(_)
                                )
                            })
                            .unwrap_or(false)
                    })
                    .unwrap_or(false);
                if !still_disconnected {
                    let _ = this.update(cx, |shell, _| {
                        shell.reconnect_tasks.remove(&tab_id);
                    });
                    return;
                }
            }

            let _ = this.update(cx, |shell, cx| {
                shell.reconnect_tasks.remove(&tab_id);
                if let Some(tab) = shell.tabs.iter().find(|t| t.id == tab_id) {
                    if let TabContent::Terminal(tt) = &tab.content {
                        if let Some(view) = tt.active_view() {
                            let disconnected = matches!(
                                view.read(cx).state(),
                                SessionState::Disconnected | SessionState::Failed(_)
                            );
                            if disconnected {
                                view.update(cx, |v, cx| {
                                    v.set_reconnect_status(
                                        Some("Disconnected — press any key to reconnect".to_string()),
                                        cx,
                                    );
                                });
                            }
                        }
                    }
                }
            });
        });

        self.reconnect_tasks.insert(tab_id, task);
    }

    pub(crate) fn reconnect_ssh_tab(&mut self, tab_id: usize, cx: &mut Context<Self>) {
        self.reconnect_ssh_tab_inner(tab_id, true, cx);
    }

    fn reconnect_ssh_tab_inner(
        &mut self,
        tab_id: usize,
        cancel_auto_task: bool,
        cx: &mut Context<Self>,
    ) {
        if cancel_auto_task {
            self.reconnect_tasks.remove(&tab_id);
        }
        let host = self.tabs.iter().find_map(|t| {
            if t.id == tab_id {
                if let TabContent::Terminal(tt) = &t.content {
                    return tt.ssh_host.clone();
                }
            }
            None
        });
        let Some(host) = host else {
            return;
        };

        let label = host.label.clone();
        let host_id = host.id;
        let host_id_str = host.id.to_string();
        let login_scripts = host.extra_config.login_scripts.clone();

        self.ssh_pool.invalidate(host_id);

        let cfg = match build_ssh_config_for_host(
            &host,
            &self.vault,
            self.host_key_verifier.clone(),
        ) {
            Ok(c) => c,
            Err(err) => {
                self.show_toast(err, true, cx);
                return;
            }
        };

        self.show_toast(format!("Reconnecting SSH to {label}..."), false, cx);

        let vault = self.vault.clone();
        let ssh_pool = self.ssh_pool.clone();
        let host_clone = host.clone();
        let (tx, rx) = flume::bounded(1);
        self.tokio_rt.spawn(async move {
            let res = async {
                let conn = ssh_pool
                    .get_or_connect(host_id, cfg)
                    .await
                    .map_err(|e| format!("SSH reconnect failed: {e}"))?;
                let shell = conn
                    .open_shell(80, 24)
                    .await
                    .map_err(|e| format!("SSH shell failed: {e}"))?;
                let _ = vault.touch_host_connected(&host_id_str);
                Ok::<(Arc<SshConnection>, Arc<dyn SessionBackend>), String>((
                    conn,
                    Arc::new(shell),
                ))
            }
            .await;
            let _ = tx.send(res);
        });

        cx.spawn(async move |this: WeakEntity<Self>, cx| {
            if let Ok(result) = rx.recv_async().await {
                let _ = this.update(cx, |shell, cx| match result {
                    Ok((conn, backend)) => {
                        shell.reconnect_tasks.remove(&tab_id);
                        shell.toast = None;
                        let backend = if !login_scripts.is_empty() {
                            LoginScriptBackend::wrap(
                                backend,
                                login_scripts,
                                shell.tokio_rt.handle(),
                            )
                        } else {
                            backend
                        };
                        let title: SharedString = label.clone().into();
                        let tab_exists = shell.tabs.iter().any(|t| t.id == tab_id);
                        let target_tab_id = if tab_exists {
                            tab_id
                        } else {
                            let id = shell.next_tab_id;
                            shell.next_tab_id += 1;
                            id
                        };
                        let new_view = shell.create_terminal_view(
                            title.clone(),
                            backend,
                            Some(target_tab_id),
                            cx,
                        );
                        new_view.update(cx, |v, cx| v.set_reconnect_status(None, cx));

                        let monitor = HostMonitor::start(
                            conn,
                            Duration::from_secs(3),
                            shell.tokio_rt.handle(),
                        );

                        if let Some(tab) = shell.tabs.iter_mut().find(|t| t.id == tab_id) {
                            if let TabContent::Terminal(term_tab) = &mut tab.content {
                                term_tab.replace_active_pane(title, new_view, cx);
                                term_tab.host_monitor = Some(monitor);
                                cx.notify();
                                return;
                            }
                        }

                        // Fallback if the tab was closed while reconnecting.
                        let term_tab =
                            TerminalTab::new(title.clone(), new_view).with_ssh(host_clone, monitor);
                        shell.tabs.push(TabItem {
                            id: target_tab_id,
                            title,
                            closable: true,
                            content: TabContent::Terminal(term_tab),
                        });
                        shell.active_tab_id = target_tab_id;
                        shell.last_terminal_tab_id = Some(target_tab_id);
                        cx.notify();
                    }
                    Err(err) => {
                        shell.show_toast(err, true, cx);
                    }
                });
            }
        })
        .detach();
    }

    pub(crate) fn select_pane(
        &mut self,
        tab_id: usize,
        pane_id: PaneId,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) {
            if let TabContent::Terminal(term_tab) = &mut tab.content {
                term_tab.set_active_pane(pane_id);
                if let Some(view) = term_tab.active_view() {
                    let fh = view.read(cx).focus_handle(cx);
                    window.focus(&fh, cx);
                }
            }
        }
        cx.notify();
    }

    pub(crate) fn close_pane(&mut self, tab_id: usize, pane_id: PaneId, cx: &mut Context<Self>) {
        let mut should_close_tab = false;
        if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) {
            if let TabContent::Terminal(term_tab) = &mut tab.content {
                should_close_tab = term_tab.close_pane(pane_id, cx);
            }
        }
        if should_close_tab {
            self.close_tab(tab_id, cx);
        } else {
            cx.notify();
        }
    }

    pub(crate) fn toggle_broadcast(&mut self, cx: &mut Context<Self>) {
        let active_id = self.active_tab_id;
        if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == active_id) {
            if let TabContent::Terminal(term_tab) = &mut tab.content {
                term_tab.toggle_broadcast();
                cx.notify();
            }
        }
    }

    pub(crate) fn send_snippet_to_terminal(&mut self, rendered: String, cx: &mut Context<Self>) {
        let target_tab_id = self
            .tabs
            .iter()
            .find(|t| t.id == self.active_tab_id && matches!(t.content, TabContent::Terminal(_)))
            .map(|t| t.id)
            .or(self.last_terminal_tab_id);

        let Some(tab_id) = target_tab_id else {
            self.show_toast(
                "No open terminal tab. Open a terminal (Cmd+T) to run snippets.",
                true,
                cx,
            );
            return;
        };

        let mut payload = rendered;
        if !payload.ends_with('\n') {
            payload.push('\n');
        }

        if let Some(tab) = self.tabs.iter().find(|t| t.id == tab_id) {
            if let TabContent::Terminal(term_tab) = &tab.content {
                term_tab.send_to_targets(payload.into_bytes(), cx);
                self.active_tab_id = tab_id;
                cx.notify();
            }
        }
    }

    // -------------------------------------------------------------------------
    // Quick Connect Modal (Cmd+K)
    // -------------------------------------------------------------------------

    pub(crate) fn toggle_quick_connect(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.quick_connect_open = !self.quick_connect_open;
        if self.quick_connect_open {
            self.quick_connect_query.clear();
            self.quick_connect_selected_idx = 0;
            self.quick_connect_input.update(cx, |inp, cx| inp.clear(cx));
            let fh = self.quick_connect_input.read(cx).focus_handle(cx);
            window.focus(&fh, cx);
        }
        cx.notify();
    }

    pub(crate) fn execute_palette_item(
        &mut self,
        item: PaletteItem,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.quick_connect_open = false;
        match item {
            PaletteItem::QuickSsh(target) => self.quick_connect_ssh(target, cx),
            PaletteItem::Host(host) => self.connect_host(host, cx),
            PaletteItem::Snippet(snippet) => {
                let vars = snippet.extract_variables();
                if vars.is_empty() {
                    self.send_snippet_to_terminal(snippet.script, cx);
                } else {
                    self.start_snippet_var_prompt(snippet, cx);
                    self.active_section = SidebarSection::Snippets;
                    self.active_tab_id = 0;
                }
            }
            PaletteItem::NewLocalTerminal => self.open_local_terminal(window, cx),
            PaletteItem::NewSftpTab => self.open_sftp_tab(None, cx),
            PaletteItem::LockVault => self.lock_vault(cx),
        }
        cx.notify();
    }

    pub(crate) fn execute_selected_palette_item(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let items = build_palette_items(&self.quick_connect_query, &self.hosts, &self.snippets);
        let visible_len = items.len().min(12);
        if visible_len == 0 {
            return;
        }
        let idx = self.quick_connect_selected_idx.min(visible_len - 1);
        if let Some(item) = items.into_iter().nth(idx) {
            self.execute_palette_item(item, window, cx);
        }
    }

    // -------------------------------------------------------------------------
    // TOFU Host Key Verification Modal
    // -------------------------------------------------------------------------

    pub(crate) fn resolve_host_key(&mut self, decision: HostKeyDecision, cx: &mut Context<Self>) {
        if let Some(req) = self.pending_host_key.take() {
            let _ = req.respond.send(decision);
            if decision == HostKeyDecision::AcceptAndTrust {
                // Reload known hosts list after VaultHostKeyVerifier persists it.
                let vault = self.vault.clone();
                cx.spawn(async move |this: WeakEntity<Self>, cx| {
                    cx.background_executor()
                        .timer(std::time::Duration::from_millis(120))
                        .await;
                    let _ = this.update(cx, |shell, cx| {
                        if vault.status() == VaultStatus::Unlocked {
                            shell.known_hosts = vault.list_known_hosts().unwrap_or_default();
                            cx.notify();
                        }
                    });
                })
                .detach();
            }
            cx.notify();
        }
    }

    // -------------------------------------------------------------------------
    // Chrome Rendering (Titlebar, Sidebar, Statusbar, Modals)
    // -------------------------------------------------------------------------

    fn render_titlebar(&self, palette: ThemePalette, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .flex()
            .flex_row()
            .items_center()
            .h(px(38.0))
            .w_full()
            .pl(px(78.0)) // Clear native macOS traffic lights
            .pr(px(12.0))
            .gap(px(6.0))
            .bg(palette.titlebar)
            .border_b_1()
            .border_color(palette.border)
            .child(
                div()
                    .id("toggle-sidebar-btn")
                    .px(px(8.0))
                    .py(px(3.0))
                    .rounded(px(5.0))
                    .text_xs()
                    .text_color(palette.text_muted)
                    .hover(|style| style.bg(palette.hover).text_color(palette.text))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| this.toggle_sidebar(cx)))
                    .child(if self.sidebar_open { "◧" } else { "▢" }),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(4.0))
                    .flex_1()
                    .overflow_hidden()
                    .children(self.tabs.iter().map(|tab| {
                        let tab_id = tab.id;
                        let tab_title = tab.title.clone();
                        let is_active = self.active_tab_id == tab_id;
                        let closable = tab.closable;
                        let (is_terminal, is_alive, is_broadcast, ssh_host_dup, env_badge) =
                            match &tab.content {
                                TabContent::Terminal(t) => {
                                    let alive = t
                                        .active_view()
                                        .map(|v| {
                                            !matches!(
                                                v.read(cx).state(),
                                                SessionState::Disconnected
                                                    | SessionState::Failed(_)
                                            )
                                        })
                                        .unwrap_or(false);
                                    let env = t.ssh_host.as_ref().and_then(|h| {
                                        h.extra_config
                                            .environment
                                            .badge()
                                            .zip(h.extra_config.environment.color_hex())
                                    });
                                    (
                                        true,
                                        alive,
                                        t.broadcast_input,
                                        if is_active { t.ssh_host.clone() } else { None },
                                        env,
                                    )
                                }
                                _ => (false, false, false, None, None),
                            };

                        div()
                            .id(("tab", tab_id))
                            .relative()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap(px(6.0))
                            .px(px(10.0))
                            .py(px(4.0))
                            .rounded(px(6.0))
                            .text_xs()
                            .bg(if is_active {
                                palette.tab_active
                            } else {
                                palette.titlebar
                            })
                            .border_1()
                            .border_color(if is_broadcast {
                                palette.warning
                            } else if is_active {
                                palette.border
                            } else {
                                palette.titlebar
                            })
                            .text_color(if is_active {
                                palette.text
                            } else {
                                palette.text_muted
                            })
                            .hover(|style| style.bg(palette.hover).text_color(palette.text))
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, window, cx| {
                                this.select_tab(tab_id, window, cx);
                            }))
                            .when(closable, |el| {
                                let drag_title = tab_title.clone();
                                el.on_mouse_down(
                                    MouseButton::Middle,
                                    cx.listener(move |this, _, _, cx| {
                                        cx.stop_propagation();
                                        this.request_close_tab(tab_id, cx);
                                    }),
                                )
                                .on_drag(TabDrag { tab_id }, move |_, _, _, cx| {
                                    let title = drag_title.clone();
                                    cx.new(move |_| TabDragGhost { title, palette })
                                })
                                .drag_over::<TabDrag>(move |style, _, _, _| {
                                    style.border_color(palette.accent).bg(palette.accent_soft)
                                })
                                .on_drop(cx.listener(move |this, drag: &TabDrag, _, cx| {
                                    this.reorder_tab(drag.tab_id, tab_id, cx);
                                }))
                            })
                            .when_some(env_badge, |el, (_, hex)| {
                                el.child(
                                    div()
                                        .absolute()
                                        .top_0()
                                        .left(px(6.0))
                                        .right(px(6.0))
                                        .h(px(2.0))
                                        .rounded_full()
                                        .bg(gpui::rgb(hex)),
                                )
                            })
                            .when(is_terminal, |el| {
                                el.child(
                                    div()
                                        .w(px(7.0))
                                        .h(px(7.0))
                                        .flex_shrink_0()
                                        .rounded_full()
                                        .bg(if is_alive {
                                            palette.success
                                        } else {
                                            palette.danger
                                        }),
                                )
                            })
                            .child(tab_title)
                            .when_some(env_badge, |el, (badge, hex)| {
                                el.child(
                                    div()
                                        .px(px(4.0))
                                        .py(px(0.5))
                                        .rounded(px(3.0))
                                        .flex_shrink_0()
                                        .bg(gpui::rgba((hex << 8) | 0x2a))
                                        .text_size(px(9.0))
                                        .text_color(gpui::rgb(hex))
                                        .child(badge),
                                )
                            })
                            .when_some(ssh_host_dup, |el, host| {
                                el.child(
                                    div()
                                        .id(("dup-ssh-tab", tab_id))
                                        .px(px(3.0))
                                        .rounded(px(3.0))
                                        .text_xs()
                                        .text_color(palette.text_muted)
                                        .hover(|style| {
                                            style.bg(palette.border).text_color(palette.text)
                                        })
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            cx.stop_propagation();
                                            this.connect_host(host.clone(), cx);
                                        }))
                                        .child("⧉"),
                                )
                            })
                            .when(closable, |el| {
                                el.child(
                                    div()
                                        .id(("close-tab", tab_id))
                                        .px(px(3.0))
                                        .rounded(px(3.0))
                                        .text_xs()
                                        .text_color(palette.text_muted)
                                        .hover(|style| {
                                            style.bg(palette.border).text_color(palette.text)
                                        })
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            cx.stop_propagation();
                                            this.request_close_tab(tab_id, cx);
                                        }))
                                        .child("×"),
                                )
                            })
                    }))
                    .child(
                        div()
                            .id("new-tab-btn")
                            .px(px(8.0))
                            .py(px(3.0))
                            .rounded(px(5.0))
                            .text_sm()
                            .text_color(palette.text_muted)
                            .hover(|style| style.bg(palette.hover).text_color(palette.text))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.open_local_terminal(window, cx);
                            }))
                            .child("+"),
                    ),
            )
            .when_some(
                match &self.update_status {
                    UpdateUiState::Available(info) => Some((info.version.clone(), false)),
                    UpdateUiState::Installing { release, .. } => Some((release.version.clone(), true)),
                    _ => None,
                },
                |el, (version, installing)| {
                    el.child(
                        div()
                            .id("titlebar-update-pill")
                            .flex_shrink_0()
                            .px(px(8.0))
                            .py(px(3.0))
                            .rounded(px(5.0))
                            .border_1()
                            .border_color(palette.accent)
                            .bg(palette.accent_soft)
                            .text_xs()
                            .text_color(palette.accent)
                            .hover(|s| s.bg(palette.accent).text_color(palette.accent_fg))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.update_modal_open = true;
                                cx.notify();
                            }))
                            .child(if installing {
                                format!("⬆ Updating v{version}...")
                            } else {
                                format!("⬆ v{version}")
                            }),
                    )
                },
            )
            .child(
                div()
                    .id("quick-connect-btn")
                    .px(px(8.0))
                    .py(px(3.0))
                    .rounded(px(5.0))
                    .border_1()
                    .border_color(palette.border)
                    .bg(palette.surface)
                    .text_xs()
                    .text_color(palette.text_muted)
                    .hover(|s| s.bg(palette.hover).text_color(palette.text))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.toggle_quick_connect(window, cx);
                    }))
                    .child("Quick Connect  ⌘K"),
            )
    }

    fn render_sidebar(&self, palette: ThemePalette, cx: &mut Context<Self>) -> impl IntoElement {
        let is_locked = self.vault_status == VaultStatus::Locked;
        let active_tunnels = self
            .forward_manager
            .list()
            .into_iter()
            .filter(|t| t.status == TunnelStatus::Active)
            .count();
        let mut primary_items = Vec::with_capacity(SidebarSection::PRIMARY.len());
        for section in SidebarSection::PRIMARY {
            primary_items.push(self.render_sidebar_item(section, active_tunnels, palette, cx));
        }

        div()
            .flex()
            .flex_col()
            .w(px(205.0))
            .h_full()
            .bg(palette.sidebar)
            .border_r_1()
            .border_color(palette.border)
            .p(px(10.0))
            .gap(px(4.0))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(2.0))
                    .flex_1()
                    .children(primary_items),
            )
            .child(div().h(px(1.0)).w_full().bg(palette.border).my(px(4.0)))
            .child(self.render_sidebar_item(SidebarSection::Settings, active_tunnels, palette, cx))
            .child(
                div()
                    .id("sidebar-theme-toggle")
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .px(px(10.0))
                    .py(px(6.0))
                    .rounded(px(6.0))
                    .text_sm()
                    .text_color(palette.text_muted)
                    .hover(|style| style.bg(palette.hover).text_color(palette.text))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| this.toggle_theme(cx)))
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap(px(8.0))
                            .child(div().w(px(14.0)).text_xs().child("◐"))
                            .child("Theme"),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(palette.accent)
                            .child(self.theme_mode.label()),
                    ),
            )
            .child(
                div()
                    .id("sidebar-lock-vault")
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .px(px(10.0))
                    .py(px(6.0))
                    .rounded(px(6.0))
                    .text_sm()
                    .text_color(if is_locked {
                        palette.danger
                    } else {
                        palette.text_muted
                    })
                    .hover(|style| style.bg(palette.hover).text_color(palette.text))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        if this.vault_status == VaultStatus::Unlocked {
                            this.lock_vault(cx);
                        } else {
                            this.active_tab_id = 0;
                            cx.notify();
                        }
                    }))
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap(px(8.0))
                            .child(div().w(px(14.0)).text_xs().child("⊘"))
                            .child(if is_locked {
                                "Vault Locked"
                            } else {
                                "Lock Vault"
                            }),
                    ),
            )
    }

    fn render_sidebar_item(
        &self,
        section: SidebarSection,
        active_tunnels: usize,
        palette: ThemePalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement + use<> {
        let is_active = self.active_tab_id == 0 && self.active_section == section;
        let badge: Option<(String, gpui::Hsla, gpui::Hsla)> = match section {
            SidebarSection::Hosts
                if self.vault_status == VaultStatus::Unlocked && !self.hosts.is_empty() =>
            {
                Some((
                    self.hosts.len().to_string(),
                    palette.bg,
                    palette.text_muted,
                ))
            }
            SidebarSection::PortFwd if active_tunnels > 0 => Some((
                active_tunnels.to_string(),
                palette.success_soft,
                palette.success,
            )),
            _ => None,
        };

        div()
            .id(("sidebar", section as usize))
            .flex()
            .flex_row()
            .items_center()
            .justify_between()
            .px(px(10.0))
            .py(px(6.0))
            .rounded(px(6.0))
            .text_sm()
            .bg(if is_active {
                palette.accent_soft
            } else {
                palette.sidebar
            })
            .text_color(if is_active {
                palette.accent
            } else {
                palette.text_muted
            })
            .hover(|style| style.bg(palette.hover).text_color(palette.text))
            .cursor_pointer()
            .on_click(cx.listener(move |this, _, _, cx| {
                this.select_section(section, cx);
            }))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(8.0))
                    .child(div().w(px(14.0)).text_xs().child(section.icon()))
                    .child(section.label()),
            )
            .when_some(badge, |el, (count, bg, fg)| {
                el.child(
                    div()
                        .px(px(6.0))
                        .py(px(1.0))
                        .rounded(px(8.0))
                        .bg(bg)
                        .text_xs()
                        .text_color(fg)
                        .child(count),
                )
            })
    }

    fn render_content(&self, palette: ThemePalette, cx: &mut Context<Self>) -> impl IntoElement {
        let active_tab = self
            .tabs
            .iter()
            .find(|t| t.id == self.active_tab_id)
            .unwrap_or(&self.tabs[0]);

        let container = div()
            .flex()
            .flex_col()
            .flex_1()
            .h_full()
            .overflow_hidden()
            .bg(palette.bg);

        match &active_tab.content {
            TabContent::Vault => {
                if self.vault_status == VaultStatus::Locked {
                    container.child(self.render_vault_lock_screen(palette, cx))
                } else {
                    container.child(self.render_vault_section(palette, cx))
                }
            }
            TabContent::Terminal(term_tab) => {
                let tab_id = active_tab.id;
                let broadcast = term_tab.broadcast_input;
                let weak_sel = cx.entity().downgrade();
                let weak_close = cx.entity().downgrade();
                let weak_resize = cx.entity().downgrade();

                let on_select = move |pane_id: PaneId, window: &mut Window, cx: &mut App| {
                    let _ = weak_sel.update(cx, |shell, cx| {
                        shell.select_pane(tab_id, pane_id, window, cx);
                    });
                };
                let on_close = move |pane_id: PaneId, _window: &mut Window, cx: &mut App| {
                    let _ = weak_close.update(cx, |shell, cx| {
                        shell.close_pane(tab_id, pane_id, cx);
                    });
                };
                let on_split_drag = move |path: Vec<bool>,
                                          axis: SplitAxis,
                                          start_pos: f32,
                                          start_ratio: f32,
                                          is_double_click: bool,
                                          _window: &mut Window,
                                          cx: &mut App| {
                    let _ = weak_resize.update(cx, |shell, cx| {
                        if is_double_click {
                            if let Some(tab) = shell.tabs.iter_mut().find(|t| t.id == tab_id) {
                                if let TabContent::Terminal(tt) = &mut tab.content {
                                    tt.root.set_ratio_at_path(&path, 0.5);
                                }
                            }
                            shell.active_resize = None;
                        } else {
                            shell.active_resize = Some(ShellResizeDrag::TerminalSplit {
                                tab_id,
                                path,
                                axis,
                                start_pos,
                                start_ratio,
                            });
                        }
                        cx.notify();
                    });
                };

                let tree_el = term_tab.render_node(
                    &term_tab.root,
                    tab_id,
                    palette,
                    &on_select,
                    &on_close,
                    &on_split_drag,
                );

                let snippets_drawer_open = self.active_drawer == ActiveDrawer::TerminalSnippets;
                let snippets_btn = div()
                    .id(("term-snippets-btn", tab_id))
                    .px(px(8.0))
                    .py(px(2.0))
                    .rounded(px(4.0))
                    .bg(if snippets_drawer_open {
                        palette.accent_soft
                    } else {
                        palette.bg
                    })
                    .border_1()
                    .border_color(if snippets_drawer_open {
                        palette.accent
                    } else {
                        palette.border
                    })
                    .text_color(if snippets_drawer_open {
                        palette.accent
                    } else {
                        palette.text
                    })
                    .hover(|s| s.bg(palette.hover))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.toggle_terminal_snippets_drawer(window, cx);
                    }))
                    .child("✦ Snippets");

                let terminal_toolbar = if let Some(host) = term_tab.ssh_host.as_ref() {
                    let show_monitor = term_tab.show_monitor;
                    let show_sftp = term_tab.show_sftp;
                    let summary = if show_monitor {
                        term_tab
                            .host_monitor
                            .as_ref()
                            .and_then(|m| m.latest())
                            .map(|m| m.format_summary())
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| "Collecting host metrics...".to_string())
                    } else {
                        "Host monitor paused".to_string()
                    };
                    let host_badge = format!(
                        "{} ({})",
                        host.label,
                        host.hostname.as_deref().unwrap_or("")
                    );
                    let env_badge = host
                        .extra_config
                        .environment
                        .badge()
                        .zip(host.extra_config.environment.color_hex());

                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .h(px(28.0))
                        .w_full()
                        .px(px(10.0))
                        .bg(palette.surface)
                        .border_b_1()
                        .border_color(palette.border)
                        .text_xs()
                        .gap(px(10.0))
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap(px(8.0))
                                .overflow_hidden()
                                .child(
                                    div()
                                        .px(px(6.0))
                                        .py(px(1.0))
                                        .rounded(px(4.0))
                                        .bg(palette.accent_soft)
                                        .text_color(palette.accent)
                                        .child(host_badge),
                                )
                                .when_some(env_badge, |el, (badge, hex)| {
                                    el.child(
                                        div()
                                            .px(px(5.0))
                                            .py(px(1.0))
                                            .rounded(px(4.0))
                                            .flex_shrink_0()
                                            .bg(gpui::rgba((hex << 8) | 0x2a))
                                            .border_1()
                                            .border_color(gpui::rgba((hex << 8) | 0x66))
                                            .text_color(gpui::rgb(hex))
                                            .child(badge),
                                    )
                                })
                                .child(
                                    div()
                                        .font_family(SharedString::from("Menlo"))
                                        .text_color(if show_monitor {
                                            palette.text
                                        } else {
                                            palette.text_muted
                                        })
                                        .child(summary),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .flex_shrink_0()
                                .gap(px(6.0))
                                .child(snippets_btn)
                                .child(
                                    div()
                                        .id(("ssh-sftp-toggle", tab_id))
                                        .px(px(7.0))
                                        .py(px(2.0))
                                        .rounded(px(4.0))
                                        .bg(if show_sftp {
                                            palette.accent_soft
                                        } else {
                                            palette.bg
                                        })
                                        .border_1()
                                        .border_color(if show_sftp {
                                            palette.accent
                                        } else {
                                            palette.border
                                        })
                                        .text_color(if show_sftp {
                                            palette.accent
                                        } else {
                                            palette.text
                                        })
                                        .hover(|s| s.bg(palette.hover).text_color(palette.text))
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.toggle_tab_sftp(tab_id, cx);
                                        }))
                                        .child("SFTP"),
                                )
                                .child(
                                    div()
                                        .id(("ssh-monitor-toggle", tab_id))
                                        .px(px(7.0))
                                        .py(px(2.0))
                                        .rounded(px(4.0))
                                        .bg(if show_monitor {
                                            palette.accent_soft
                                        } else {
                                            palette.bg
                                        })
                                        .border_1()
                                        .border_color(if show_monitor {
                                            palette.accent
                                        } else {
                                            palette.border
                                        })
                                        .text_color(if show_monitor {
                                            palette.accent
                                        } else {
                                            palette.text_muted
                                        })
                                        .hover(|s| s.bg(palette.hover).text_color(palette.text))
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.toggle_tab_monitor(tab_id, cx);
                                        }))
                                        .child(if show_monitor {
                                            "Monitor On"
                                        } else {
                                            "Monitor Off"
                                        }),
                                )
                                .child(
                                    div()
                                        .id(("ssh-reconnect-btn", tab_id))
                                        .px(px(8.0))
                                        .py(px(2.0))
                                        .rounded(px(4.0))
                                        .bg(palette.bg)
                                        .border_1()
                                        .border_color(palette.border)
                                        .text_color(palette.text)
                                        .hover(|s| s.bg(palette.hover))
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.reconnect_ssh_tab(tab_id, cx);
                                        }))
                                        .child("Reconnect"),
                                ),
                        )
                } else {
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .h(px(28.0))
                        .w_full()
                        .px(px(10.0))
                        .bg(palette.surface)
                        .border_b_1()
                        .border_color(palette.border)
                        .text_xs()
                        .gap(px(10.0))
                        .child(
                            div()
                                .text_color(palette.text_muted)
                                .child(active_tab.title.clone()),
                        )
                        .child(snippets_btn)
                };

                let sftp_panel = if term_tab.show_sftp {
                    term_tab.sftp_view.clone()
                } else {
                    None
                };
                let sftp_height = term_tab.sftp_height_px;
                let dragging_sftp_divider = matches!(
                    self.active_resize,
                    Some(ShellResizeDrag::SshSftp { tab_id: tid, .. }) if tid == tab_id
                );

                container.child(
                    div()
                        .flex()
                        .flex_col()
                        .flex_1()
                        .size_full()
                        .overflow_hidden()
                        .child(terminal_toolbar)
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .flex_1()
                                .min_h(px(120.0))
                                .w_full()
                                .overflow_hidden()
                                .when(broadcast, |el| {
                                    el.capture_key_down(cx.listener(
                                        move |this, event: &KeyDownEvent, _window, cx| {
                                            if let Some(bytes) =
                                                keystroke_to_bytes(&event.keystroke, false)
                                            {
                                                if let Some(tab) =
                                                    this.tabs.iter().find(|t| t.id == tab_id)
                                                {
                                                    if let TabContent::Terminal(tt) = &tab.content {
                                                        if tt.broadcast_input {
                                                            tt.send_to_targets(bytes, cx);
                                                            cx.stop_propagation();
                                                        }
                                                    }
                                                }
                                            }
                                        },
                                    ))
                                })
                                .child(tree_el),
                        )
                        .when_some(sftp_panel, |el, sftp_view| {
                            let sftp_div_group =
                                SharedString::from(format!("ssh-sftp-divider-group-{tab_id}"));
                            el.child(
                                div()
                                    .id(("ssh-sftp-divider", tab_id))
                                    .group(sftp_div_group.clone())
                                    .h(px(8.0))
                                    .w_full()
                                    .flex_shrink_0()
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .bg(palette.bg)
                                    .cursor(CursorStyle::ResizeUpDown)
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(
                                            move |this, event: &MouseDownEvent, _window, cx| {
                                                cx.stop_propagation();
                                                if event.click_count == 2 {
                                                    if let Some(tab) = this
                                                        .tabs
                                                        .iter_mut()
                                                        .find(|t| t.id == tab_id)
                                                    {
                                                        if let TabContent::Terminal(tt) =
                                                            &mut tab.content
                                                        {
                                                            tt.sftp_height_px = 320.0;
                                                        }
                                                    }
                                                    this.active_resize = None;
                                                } else {
                                                    this.active_resize =
                                                        Some(ShellResizeDrag::SshSftp {
                                                            tab_id,
                                                            start_y: f32::from(event.position.y),
                                                            start_height: sftp_height,
                                                        });
                                                }
                                                cx.notify();
                                            },
                                        ),
                                    )
                                    .child(
                                        div()
                                            .h(px(2.0))
                                            .w_full()
                                            .bg(if dragging_sftp_divider {
                                                palette.accent
                                            } else {
                                                palette.border
                                            })
                                            .group_hover(sftp_div_group, |s| {
                                                s.bg(palette.accent)
                                            }),
                                    ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .h(px(sftp_height))
                                    .flex_shrink_0()
                                    .w_full()
                                    .overflow_hidden()
                                    .child(sftp_view),
                            )
                        }),
                )
            }
            TabContent::Sftp(sftp_view) => container.child(sftp_view.clone()),
        }
    }

    fn render_statusbar(&self, palette: ThemePalette, cx: &mut Context<Self>) -> impl IntoElement {
        let active_tunnels = self
            .forward_manager
            .list()
            .into_iter()
            .filter(|t| t.status == TunnelStatus::Active)
            .count();

        let active_tab = self
            .tabs
            .iter()
            .find(|t| t.id == self.active_tab_id)
            .unwrap_or(&self.tabs[0]);

        let (pane_info, is_terminal, broadcast_on) = match &active_tab.content {
            TabContent::Terminal(tt) => (
                format!("Panes: {}", tt.pane_count()),
                true,
                tt.broadcast_input,
            ),
            TabContent::Sftp(_) => ("Dual-Pane SFTP".to_string(), false, false),
            TabContent::Vault => (
                format!("Section: {}", self.active_section.label()),
                false,
                false,
            ),
        };

        div()
            .flex()
            .flex_row()
            .items_center()
            .justify_between()
            .h(px(24.0))
            .w_full()
            .px(px(12.0))
            .bg(palette.titlebar)
            .border_t_1()
            .border_color(palette.border)
            .text_xs()
            .text_color(palette.text_muted)
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(12.0))
                    .child(format!("Vault: {:?}", self.vault_status))
                    .child(pane_info)
                    .when(is_terminal, |el| {
                        el.child(
                            div()
                                .id("status-broadcast-toggle")
                                .px(px(6.0))
                                .py(px(1.0))
                                .rounded(px(3.0))
                                .bg(if broadcast_on {
                                    palette.warning
                                } else {
                                    palette.surface
                                })
                                .text_color(if broadcast_on {
                                    gpui::rgb(0x111318).into()
                                } else {
                                    palette.text_muted
                                })
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.toggle_broadcast(cx);
                                }))
                                .child(if broadcast_on {
                                    "Broadcast: ON"
                                } else {
                                    "Broadcast: OFF"
                                }),
                        )
                    })
                    .child(format!("SSH Pool: {}", self.ssh_pool.active_count()))
                    .child(format!("Tunnels: {active_tunnels}")),
            )
            .child(format!(
                "Theme: {}  •  Terminal: {}  •  UTF-8",
                self.theme_mode.label(),
                self.terminal_scheme.label()
            ))
    }

    fn render_quick_connect_modal(
        &self,
        palette: ThemePalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let items = build_palette_items(&self.quick_connect_query, &self.hosts, &self.snippets);

        div()
            .id("quick-connect-backdrop")
            .absolute()
            .inset_0()
            .flex()
            .flex_col()
            .items_center()
            .pt(px(72.0))
            .bg(gpui::rgba(0x00000088))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    this.quick_connect_open = false;
                    cx.notify();
                }),
            )
            .child(
                div()
                    .id("quick-connect-card")
                    .flex()
                    .flex_col()
                    .w(px(560.0))
                    .max_h(px(420.0))
                    .rounded(px(10.0))
                    .bg(palette.surface)
                    .border_1()
                    .border_color(palette.border)
                    .p(px(12.0))
                    .gap(px(8.0))
                    .on_mouse_down(MouseButton::Left, |_, _, cx| {
                        cx.stop_propagation();
                    })
                    .child(self.quick_connect_input.clone())
                    .child(
                        div()
                            .id("quick-connect-results")
                            .flex()
                            .flex_col()
                            .flex_1()
                            .overflow_y_scroll()
                            .gap(px(3.0))
                            .children(items.into_iter().take(12).enumerate().map(|(idx, item)| {
                                let title = item.title();
                                let subtitle = item.subtitle();
                                let badge = item.badge();
                                let selected = idx == self.quick_connect_selected_idx;
                                div()
                                    .id(("qc-item", idx))
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .justify_between()
                                    .px(px(10.0))
                                    .py(px(7.0))
                                    .rounded(px(6.0))
                                    .bg(if selected {
                                        palette.accent_soft
                                    } else {
                                        palette.bg
                                    })
                                    .hover(|s| s.bg(palette.hover))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        this.execute_palette_item(item.clone(), window, cx);
                                    }))
                                    .child(
                                        div()
                                            .flex()
                                            .flex_col()
                                            .gap(px(2.0))
                                            .overflow_hidden()
                                            .child(
                                                div()
                                                    .text_sm()
                                                    .text_color(palette.text)
                                                    .child(title),
                                            )
                                            .child(
                                                div()
                                                    .text_xs()
                                                    .text_color(palette.text_muted)
                                                    .child(subtitle),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .px(px(6.0))
                                            .py(px(2.0))
                                            .rounded(px(4.0))
                                            .bg(palette.surface)
                                            .border_1()
                                            .border_color(palette.border)
                                            .text_xs()
                                            .text_color(palette.accent)
                                            .child(badge),
                                    )
                            })),
                    ),
            )
    }

    fn render_tofu_modal(
        &self,
        palette: ThemePalette,
        cx: &mut Context<Self>,
    ) -> Option<impl IntoElement> {
        let req = self.pending_host_key.as_ref()?;
        let ch = &req.challenge;
        let is_changed = ch.previous_fingerprint.is_some();

        Some(
            div()
                .id("tofu-backdrop")
                .absolute()
                .inset_0()
                .flex()
                .items_center()
                .justify_center()
                .bg(gpui::rgba(0x00000099))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .w(px(500.0))
                        .p(px(20.0))
                        .gap(px(12.0))
                        .rounded(px(10.0))
                        .bg(palette.surface)
                        .border_1()
                        .border_color(if is_changed {
                            palette.danger
                        } else {
                            palette.border
                        })
                        .child(
                            div()
                                .text_lg()
                                .text_color(if is_changed {
                                    palette.danger
                                } else {
                                    palette.text
                                })
                                .child(if is_changed {
                                    "⚠ WARNING: REMOTE HOST KEY CHANGED!"
                                } else {
                                    "Verify Unknown SSH Host Key"
                                }),
                        )
                        .when(is_changed, |el| {
                            el.child(
                                div()
                                    .p(px(10.0))
                                    .rounded(px(6.0))
                                    .bg(palette.danger_soft)
                                    .text_xs()
                                    .text_color(palette.danger)
                                    .child(format!(
                                        "Possible Man-in-the-Middle attack! Previously trusted fingerprint: {}",
                                        ch.previous_fingerprint.as_deref().unwrap_or("")
                                    )),
                            )
                        })
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .gap(px(4.0))
                                .p(px(10.0))
                                .rounded(px(6.0))
                                .bg(palette.bg)
                                .border_1()
                                .border_color(palette.border)
                                .text_xs()
                                .child(format!("Host: {}:{}", ch.hostname, ch.port))
                                .child(format!("Key Type: {}", ch.key_type))
                                .child(format!("Fingerprint: {}", ch.fingerprint)),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .justify_end()
                                .gap(px(8.0))
                                .child(
                                    div()
                                        .id("tofu-reject")
                                        .px(px(12.0))
                                        .py(px(6.0))
                                        .rounded(px(6.0))
                                        .bg(palette.danger_soft)
                                        .text_xs()
                                        .text_color(palette.danger)
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.resolve_host_key(HostKeyDecision::Reject, cx);
                                        }))
                                        .child("Reject"),
                                )
                                .child(
                                    div()
                                        .id("tofu-accept-once")
                                        .px(px(12.0))
                                        .py(px(6.0))
                                        .rounded(px(6.0))
                                        .bg(palette.bg)
                                        .border_1()
                                        .border_color(palette.border)
                                        .text_xs()
                                        .text_color(palette.text)
                                        .hover(|s| s.bg(palette.hover))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.resolve_host_key(HostKeyDecision::AcceptOnce, cx);
                                        }))
                                        .child("Accept Once"),
                                )
                                .child(
                                    div()
                                        .id("tofu-trust-save")
                                        .px(px(12.0))
                                        .py(px(6.0))
                                        .rounded(px(6.0))
                                        .bg(palette.accent)
                                        .text_xs()
                                        .text_color(palette.accent_fg)
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.resolve_host_key(
                                                HostKeyDecision::AcceptAndTrust,
                                                cx,
                                            );
                                        }))
                                        .child("Trust & Save"),
                                ),
                        ),
                ),
        )
    }

    fn render_close_confirm_modal(
        &self,
        palette: ThemePalette,
        cx: &mut Context<Self>,
    ) -> Option<impl IntoElement> {
        let target = self.close_confirm.as_ref()?;
        let (title, msg, confirm_label) = match target {
            CloseConfirmTarget::CloseTab(_, tab_title) => (
                "Close Active SSH Session?",
                format!(
                    "Tab '{}' still has an active SSH connection. Closing it will terminate the session.",
                    tab_title
                ),
                "Close Tab (Enter)",
            ),
            CloseConfirmTarget::QuitApp(count) => (
                "Quit SunTerm?",
                if *count == 1 {
                    "You have 1 active SSH session. Quitting will disconnect it.".to_string()
                } else {
                    format!(
                        "You have {} active SSH sessions. Quitting will disconnect all of them.",
                        count
                    )
                },
                "Quit SunTerm (Enter)",
            ),
        };

        Some(
            div()
                .id("close-confirm-backdrop")
                .absolute()
                .inset_0()
                .flex()
                .items_center()
                .justify_center()
                .bg(gpui::rgba(0x00000088))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|this, _, _, cx| {
                        this.close_confirm = None;
                        cx.notify();
                    }),
                )
                .child(
                    div()
                        .id("close-confirm-card")
                        .flex()
                        .flex_col()
                        .w(px(400.0))
                        .p(px(20.0))
                        .gap(px(14.0))
                        .rounded(px(10.0))
                        .bg(palette.surface)
                        .border_1()
                        .border_color(palette.danger)
                        .on_mouse_down(MouseButton::Left, |_, _, cx| {
                            cx.stop_propagation();
                        })
                        .child(div().text_base().text_color(palette.text).child(title))
                        .child(div().text_xs().text_color(palette.text_muted).child(msg))
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .justify_end()
                                .gap(px(8.0))
                                .child(
                                    div()
                                        .id("close-confirm-cancel")
                                        .px(px(12.0))
                                        .py(px(6.0))
                                        .rounded(px(6.0))
                                        .bg(palette.bg)
                                        .border_1()
                                        .border_color(palette.border)
                                        .text_xs()
                                        .text_color(palette.text)
                                        .hover(|s| s.bg(palette.hover))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.close_confirm = None;
                                            cx.notify();
                                        }))
                                        .child("Cancel (Esc)"),
                                )
                                .child(
                                    div()
                                        .id("close-confirm-accept")
                                        .px(px(12.0))
                                        .py(px(6.0))
                                        .rounded(px(6.0))
                                        .bg(palette.danger)
                                        .text_xs()
                                        .text_color(gpui::rgb(0xffffff))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.execute_close_confirm(cx);
                                        }))
                                        .child(confirm_label),
                                ),
                        ),
                ),
        )
    }
}

impl Focusable for AppShell {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl Render for AppShell {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if !self.vault_pw_autofocused && self.vault_status == VaultStatus::Locked {
            self.vault_pw_autofocused = true;
            let pw_input = self.vault_pw_input.clone();
            window.defer(cx, move |window, cx| {
                let handle = pw_input.read(cx).focus_handle(cx);
                window.focus(&handle, cx);
            });
        }

        let palette = self.theme.palette();
        let has_confirm_delete = self.confirm_delete.is_some();
        let has_close_confirm = self.close_confirm.is_some();

        div()
            .relative()
            .track_focus(&self.focus_handle)
            .on_mouse_move(cx.listener(|this, event: &MouseMoveEvent, window, cx| {
                let Some(drag) = this.active_resize.clone() else {
                    return;
                };
                let vp = window.viewport_size();
                match drag {
                    ShellResizeDrag::SshSftp {
                        tab_id,
                        start_y,
                        start_height,
                    } => {
                        let delta_y = start_y - f32::from(event.position.y);
                        let max_h = (f32::from(vp.height) - 200.0).max(200.0);
                        if let Some(tab) = this.tabs.iter_mut().find(|t| t.id == tab_id) {
                            if let TabContent::Terminal(tt) = &mut tab.content {
                                tt.sftp_height_px = (start_height + delta_y).clamp(160.0, max_h);
                                cx.notify();
                            }
                        }
                    }
                    ShellResizeDrag::TerminalSplit {
                        tab_id,
                        path,
                        axis,
                        start_pos,
                        start_ratio,
                    } => {
                        let sidebar_open = this.sidebar_open;
                        if let Some(tab) = this.tabs.iter_mut().find(|t| t.id == tab_id) {
                            if let TabContent::Terminal(tt) = &mut tab.content {
                                let extent = match axis {
                                    SplitAxis::Horizontal => {
                                        let w = f32::from(vp.width)
                                            - if sidebar_open { 220.0 } else { 0.0 };
                                        w.max(240.0)
                                    }
                                    SplitAxis::Vertical => {
                                        let sftp_extra = if tt.show_sftp {
                                            tt.sftp_height_px + 8.0
                                        } else {
                                            0.0
                                        };
                                        (f32::from(vp.height) - 100.0 - sftp_extra).max(240.0)
                                    }
                                };
                                let delta = match axis {
                                    SplitAxis::Horizontal => {
                                        f32::from(event.position.x) - start_pos
                                    }
                                    SplitAxis::Vertical => f32::from(event.position.y) - start_pos,
                                };
                                tt.root
                                    .set_ratio_at_path(&path, start_ratio + delta / extent);
                                cx.notify();
                            }
                        }
                    }
                }
            }))
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(|this, _: &MouseUpEvent, _window, cx| {
                    if this.active_resize.take().is_some() {
                        cx.notify();
                    }
                }),
            )
            .on_mouse_up_out(
                MouseButton::Left,
                cx.listener(|this, _: &MouseUpEvent, _window, cx| {
                    if this.active_resize.take().is_some() {
                        cx.notify();
                    }
                }),
            )
            .capture_key_down(cx.listener(move |this, event: &KeyDownEvent, _window, cx| {
                let key = event.keystroke.key.as_str();
                if key == "escape" {
                    if this.close_confirm.is_some() {
                        this.close_confirm = None;
                        cx.notify();
                        cx.stop_propagation();
                        return;
                    }
                    if this.update_modal_open {
                        if !matches!(this.update_status, UpdateUiState::Installing { .. }) {
                            this.update_modal_open = false;
                            cx.notify();
                        }
                        cx.stop_propagation();
                        return;
                    }
                    if this.confirm_delete.is_some() {
                        this.confirm_delete = None;
                        cx.notify();
                        cx.stop_propagation();
                        return;
                    }
                    if this.quick_connect_open {
                        this.quick_connect_open = false;
                        cx.notify();
                        cx.stop_propagation();
                        return;
                    }
                    if this.active_drawer != ActiveDrawer::None {
                        this.close_drawer(cx);
                        cx.stop_propagation();
                        return;
                    }
                } else if has_close_confirm && key == "enter" {
                    this.execute_close_confirm(cx);
                    cx.stop_propagation();
                } else if has_confirm_delete && key == "enter" {
                    this.execute_confirm_delete(cx);
                    cx.stop_propagation();
                }
            }))
            .on_action(cx.listener(|this, _: &Quit, _, cx| {
                this.request_quit(cx);
            }))
            .on_action(cx.listener(|this, _: &CheckForUpdates, _, cx| {
                this.check_for_updates(true, cx);
            }))
            .on_action(cx.listener(|this, _: &ToggleSidebar, _, cx| {
                this.toggle_sidebar(cx);
            }))
            .on_action(cx.listener(|this, _: &NewTab, window, cx| {
                this.open_local_terminal(window, cx);
            }))
            .on_action(cx.listener(|this, _: &CloseTab, _, cx| {
                this.close_active_tab(cx);
            }))
            .on_action(cx.listener(|this, _: &SelectTab1, window, cx| {
                this.select_tab_by_index(0, window, cx);
            }))
            .on_action(cx.listener(|this, _: &SelectTab2, window, cx| {
                this.select_tab_by_index(1, window, cx);
            }))
            .on_action(cx.listener(|this, _: &SelectTab3, window, cx| {
                this.select_tab_by_index(2, window, cx);
            }))
            .on_action(cx.listener(|this, _: &SelectTab4, window, cx| {
                this.select_tab_by_index(3, window, cx);
            }))
            .on_action(cx.listener(|this, _: &SelectTab5, window, cx| {
                this.select_tab_by_index(4, window, cx);
            }))
            .on_action(cx.listener(|this, _: &SelectTab6, window, cx| {
                this.select_tab_by_index(5, window, cx);
            }))
            .on_action(cx.listener(|this, _: &SelectTab7, window, cx| {
                this.select_tab_by_index(6, window, cx);
            }))
            .on_action(cx.listener(|this, _: &SelectTab8, window, cx| {
                this.select_tab_by_index(7, window, cx);
            }))
            .on_action(cx.listener(|this, _: &SelectTab9, window, cx| {
                this.select_tab_by_index(8, window, cx);
            }))
            .on_action(cx.listener(|this, _: &PrevTab, window, cx| {
                this.select_prev_tab(window, cx);
            }))
            .on_action(cx.listener(|this, _: &NextTab, window, cx| {
                this.select_next_tab(window, cx);
            }))
            .on_action(cx.listener(|this, _: &ToggleTheme, _, cx| {
                this.toggle_theme(cx);
            }))
            .on_action(cx.listener(|this, _: &SplitHorizontal, window, cx| {
                this.split_active_terminal(SplitAxis::Horizontal, window, cx);
            }))
            .on_action(cx.listener(|this, _: &SplitVertical, window, cx| {
                this.split_active_terminal(SplitAxis::Vertical, window, cx);
            }))
            .on_action(cx.listener(|this, _: &ToggleQuickConnect, window, cx| {
                this.toggle_quick_connect(window, cx);
            }))
            .on_action(cx.listener(|this, _: &ToggleBroadcast, _, cx| {
                this.toggle_broadcast(cx);
            }))
            .on_action(cx.listener(|this, _: &LockVault, _, cx| {
                this.lock_vault(cx);
            }))
            .on_action(cx.listener(|this, _: &NewSftpTab, _, cx| {
                this.open_sftp_tab(None, cx);
            }))
            .flex()
            .flex_col()
            .size_full()
            .bg(palette.bg)
            .text_color(palette.text)
            // 1. Main shell
            .child(self.render_titlebar(palette, cx))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .flex_1()
                    .w_full()
                    .overflow_hidden()
                    .when(self.sidebar_open, |el| {
                        el.child(self.render_sidebar(palette, cx))
                    })
                    .child(self.render_content(palette, cx)),
            )
            .child(self.render_statusbar(palette, cx))
            // 2. ActiveDrawer
            .when_some(self.render_active_drawer(palette, cx), |el, drawer| {
                el.child(drawer)
            })
            // 3. QuickConnect modal
            .when(self.quick_connect_open, |el| {
                el.child(self.render_quick_connect_modal(palette, cx))
            })
            // 4. ConfirmDelete modal
            .when_some(self.render_confirm_delete_modal(palette, cx), |el, modal| {
                el.child(modal)
            })
            // 4b. CloseConfirm modal (active SSH tab / quit)
            .when_some(self.render_close_confirm_modal(palette, cx), |el, modal| {
                el.child(modal)
            })
            // 5. Software Update modal
            .when(self.update_modal_open, |el| {
                el.child(self.render_update_modal(palette, cx))
            })
            // 6. TOFU modal
            .when_some(self.render_tofu_modal(palette, cx), |el, modal| {
                el.child(modal)
            })
            // 7. Toast overlay (bottom-right)
            .when_some(self.render_toast_overlay(palette, cx), |el, toast| {
                el.child(toast)
            })
    }
}
