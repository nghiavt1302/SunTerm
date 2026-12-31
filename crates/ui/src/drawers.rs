use chrono::Utc;
use gpui::{
    AnyElement, Context, Focusable, InteractiveElement, IntoElement, MouseButton, ParentElement,
    SharedString, StatefulInteractiveElement, Styled, WeakEntity, Window, div,
    prelude::FluentBuilder, px,
};
use tc_core::{
    AuthMethod, ForwardType, Group, Host, HostEnvironment, PortForwardRule, Protocol, Snippet,
};
use uuid::Uuid;

use crate::quick_connect::fuzzy_match;
use crate::shell::{AppShell, HostTestStatus, UpdateUiState};
use crate::ssh_helper::default_username;
use crate::theme::ThemePalette;
use crate::updater;

/// Which Right Slide-over Drawer (if any) is currently open.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ActiveDrawer {
    #[default]
    None,
    HostForm {
        editing_id: Option<Uuid>,
        has_saved_secret: bool,
        clear_saved_secret: bool,
        show_advanced: bool,
    },
    GroupForm {
        editing_id: Option<Uuid>,
    },
    ImportKey,
    PortForwardForm {
        editing_id: Option<Uuid>,
    },
    SnippetForm {
        editing_id: Option<Uuid>,
    },
    TerminalSnippets,
}

/// Destructive action awaiting confirmation in the centered Confirm Delete Modal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfirmDeleteTarget {
    Host { id: Uuid, label: String },
    Group { id: Uuid, name: String },
    SshKey { id: Uuid, name: String },
    PortForward { id: Uuid, label: String },
    Snippet { id: Uuid, name: String },
    KnownHost { id: Uuid, label: String },
}

impl ConfirmDeleteTarget {
    pub fn item_kind(&self) -> &'static str {
        match self {
            Self::Host { .. } => "host",
            Self::Group { .. } => "group",
            Self::SshKey { .. } => "SSH key",
            Self::PortForward { .. } => "port forward rule",
            Self::Snippet { .. } => "snippet",
            Self::KnownHost { .. } => "known host key",
        }
    }

    pub fn display_name(&self) -> &str {
        match self {
            Self::Host { label, .. }
            | Self::PortForward { label, .. }
            | Self::KnownHost { label, .. } => label,
            Self::Group { name, .. } | Self::SshKey { name, .. } | Self::Snippet { name, .. } => {
                name
            }
        }
    }
}

/// Floating bottom-right toast notification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToastNotice {
    pub id: u64,
    pub message: String,
    pub is_error: bool,
}

/// Reusable labeled form field wrapper so every `TextInput` inside drawers has a clear label.
pub(crate) fn form_field(
    label: impl Into<SharedString>,
    hint: Option<SharedString>,
    input: impl IntoElement,
    palette: ThemePalette,
) -> impl IntoElement {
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
                .gap(px(6.0))
                .child(div().text_xs().text_color(palette.text).child(label.into()))
                .when_some(hint, |el, h| {
                    el.child(div().text_xs().text_color(palette.text_muted).child(h))
                }),
        )
        .child(input)
}

impl AppShell {
    // -------------------------------------------------------------------------
    // Drawer Lifecycle Helpers
    // -------------------------------------------------------------------------

    pub(crate) fn close_drawer(&mut self, cx: &mut Context<Self>) {
        self.active_drawer = ActiveDrawer::None;
        self.host_test_status = None;
        self.running_snippet = None;
        self.snippet_var_inputs.clear();
        cx.notify();
    }

    pub(crate) fn submit_active_drawer(&mut self, cx: &mut Context<Self>) {
        match &self.active_drawer {
            ActiveDrawer::None | ActiveDrawer::TerminalSnippets => {}
            ActiveDrawer::HostForm { .. } => self.save_host_form(cx),
            ActiveDrawer::GroupForm { .. } => self.save_group_form(cx),
            ActiveDrawer::ImportKey => self.import_pem_key(cx),
            ActiveDrawer::PortForwardForm { .. } => self.save_port_forward(cx),
            ActiveDrawer::SnippetForm { .. } => self.save_snippet(cx),
        }
    }

    pub(crate) fn open_add_host_drawer(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.host_protocol = Protocol::Ssh;
        self.host_auth_method = AuthMethod::Agent;
        self.host_environment = HostEnvironment::None;
        self.host_selected_key_id = None;
        self.host_selected_jump_id = None;
        self.host_selected_group_id = self.selected_group_filter;
        self.host_label_input.update(cx, |i, cx| i.clear(cx));
        self.host_hostname_input.update(cx, |i, cx| i.clear(cx));
        self.host_port_input.update(cx, |i, cx| i.set_value("22", cx));
        self.host_username_input
            .update(cx, |i, cx| i.set_value(default_username(), cx));
        self.host_password_input.update(cx, |i, cx| i.clear(cx));
        self.host_key_path_input.update(cx, |i, cx| i.clear(cx));
        self.host_key_passphrase_input
            .update(cx, |i, cx| i.clear(cx));
        self.host_tags_input.update(cx, |i, cx| i.clear(cx));
        self.host_baud_input
            .update(cx, |i, cx| i.set_value("115200", cx));
        self.clear_login_script_draft(cx);
        self.host_test_status = None;
        self.active_drawer = ActiveDrawer::HostForm {
            editing_id: None,
            has_saved_secret: false,
            clear_saved_secret: false,
            show_advanced: false,
        };
        let fh = self.host_label_input.read(cx).focus_handle(cx);
        window.focus(&fh, cx);
        cx.notify();
    }

    fn populate_host_form_from(&mut self, host: &Host, label_override: Option<String>, cx: &mut Context<Self>) {
        self.host_protocol = host.protocol;
        self.host_auth_method = host.auth_method.unwrap_or(AuthMethod::Agent);
        self.host_environment = host.extra_config.environment;
        self.host_selected_key_id = host.ssh_key_id;
        self.host_selected_jump_id = host.jump_host_id;
        self.host_selected_group_id = host.group_id;

        let label = label_override.unwrap_or_else(|| host.label.clone());
        self.host_label_input
            .update(cx, |i, cx| i.set_value(label, cx));
        self.host_hostname_input.update(cx, |i, cx| {
            i.set_value(host.hostname.clone().unwrap_or_default(), cx)
        });
        let port_str = host
            .port
            .or_else(|| host.protocol.default_port())
            .map(|p| p.to_string())
            .unwrap_or_default();
        self.host_port_input
            .update(cx, |i, cx| i.set_value(port_str, cx));
        self.host_username_input.update(cx, |i, cx| {
            i.set_value(host.username.clone().unwrap_or_default(), cx)
        });
        self.host_password_input.update(cx, |i, cx| i.clear(cx));
        self.host_key_path_input.update(cx, |i, cx| {
            i.set_value(
                host.extra_config.identity_file.clone().unwrap_or_default(),
                cx,
            )
        });
        self.host_key_passphrase_input
            .update(cx, |i, cx| i.clear(cx));
        self.host_tags_input
            .update(cx, |i, cx| i.set_value(host.tags.join(", "), cx));
        self.host_baud_input.update(cx, |i, cx| {
            i.set_value(
                host.extra_config
                    .serial_baud_rate
                    .unwrap_or(115_200)
                    .to_string(),
                cx,
            )
        });
        self.host_login_scripts = host.extra_config.login_scripts.clone();
        self.host_script_expect_input
            .update(cx, |i, cx| i.clear(cx));
        self.host_script_send_input.update(cx, |i, cx| i.clear(cx));
        self.host_script_is_regex = false;
        self.host_test_status = None;
    }

    pub(crate) fn open_edit_host_drawer(
        &mut self,
        host: &Host,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.populate_host_form_from(host, None, cx);
        let has_saved_secret = self
            .vault
            .has_host_password(&host.id.to_string())
            .unwrap_or(false);
        let show_advanced = host.group_id.is_some()
            || !host.tags.is_empty()
            || host.jump_host_id.is_some()
            || !host.extra_config.login_scripts.is_empty();
        self.active_drawer = ActiveDrawer::HostForm {
            editing_id: Some(host.id),
            has_saved_secret,
            clear_saved_secret: false,
            show_advanced,
        };
        let fh = self.host_label_input.read(cx).focus_handle(cx);
        window.focus(&fh, cx);
        cx.notify();
    }

    pub(crate) fn open_duplicate_host_drawer(
        &mut self,
        host: &Host,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.populate_host_form_from(host, Some(format!("{} (Copy)", host.label)), cx);
        let show_advanced = host.group_id.is_some()
            || !host.tags.is_empty()
            || host.jump_host_id.is_some()
            || !host.extra_config.login_scripts.is_empty();
        self.active_drawer = ActiveDrawer::HostForm {
            editing_id: None,
            has_saved_secret: false,
            clear_saved_secret: false,
            show_advanced,
        };
        let fh = self.host_label_input.read(cx).focus_handle(cx);
        window.focus(&fh, cx);
        cx.notify();
    }

    pub(crate) fn open_add_group_drawer(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.group_name_input.update(cx, |i, cx| i.clear(cx));
        self.active_drawer = ActiveDrawer::GroupForm { editing_id: None };
        let fh = self.group_name_input.read(cx).focus_handle(cx);
        window.focus(&fh, cx);
        cx.notify();
    }

    pub(crate) fn open_edit_group_drawer(
        &mut self,
        group: &Group,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.group_name_input
            .update(cx, |i, cx| i.set_value(group.name.clone(), cx));
        self.active_drawer = ActiveDrawer::GroupForm {
            editing_id: Some(group.id),
        };
        let fh = self.group_name_input.read(cx).focus_handle(cx);
        window.focus(&fh, cx);
        cx.notify();
    }

    pub(crate) fn save_group_form(&mut self, cx: &mut Context<Self>) {
        let editing_id = match self.active_drawer {
            ActiveDrawer::GroupForm { editing_id } => editing_id,
            _ => None,
        };
        let name = self.group_name_input.read(cx).value().trim().to_string();
        if name.is_empty() {
            self.show_toast("Group name is required.", true, cx);
            return;
        }
        let now = Utc::now().timestamp();
        let existing = editing_id.and_then(|id| self.groups.iter().find(|g| g.id == id).cloned());
        let group = Group {
            id: editing_id.unwrap_or_else(Uuid::now_v7),
            parent_id: existing.as_ref().and_then(|g| g.parent_id),
            name: name.clone(),
            icon: existing.as_ref().and_then(|g| g.icon.clone()),
            sort_order: existing
                .as_ref()
                .map(|g| g.sort_order)
                .unwrap_or(self.groups.len() as i32),
            created_at: existing.as_ref().map(|g| g.created_at).unwrap_or(now),
            updated_at: now,
        };
        match self.vault.upsert_group(&group) {
            Ok(()) => {
                self.group_name_input.update(cx, |i, cx| i.clear(cx));
                self.active_drawer = ActiveDrawer::None;
                self.reload_vault_data();
                let verb = if editing_id.is_some() {
                    "Updated"
                } else {
                    "Created"
                };
                self.show_toast(format!("{verb} group '{name}'."), false, cx);
            }
            Err(err) => {
                self.show_toast(format!("Failed to save group: {err}"), true, cx);
            }
        }
    }

    pub(crate) fn open_import_key_drawer(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.key_name_input.update(cx, |i, cx| i.clear(cx));
        self.key_pem_input.update(cx, |i, cx| i.clear(cx));
        self.key_passphrase_input.update(cx, |i, cx| i.clear(cx));
        self.active_drawer = ActiveDrawer::ImportKey;
        let fh = self.key_name_input.read(cx).focus_handle(cx);
        window.focus(&fh, cx);
        cx.notify();
    }

    pub(crate) fn open_add_pf_drawer(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.pf_type = ForwardType::Local;
        self.pf_host_id = self
            .hosts
            .iter()
            .find(|h| h.protocol == Protocol::Ssh)
            .map(|h| h.id);
        self.pf_label_input.update(cx, |i, cx| i.clear(cx));
        self.pf_bind_addr_input
            .update(cx, |i, cx| i.set_value("127.0.0.1", cx));
        self.pf_bind_port_input.update(cx, |i, cx| i.clear(cx));
        self.pf_target_host_input
            .update(cx, |i, cx| i.set_value("127.0.0.1", cx));
        self.pf_target_port_input.update(cx, |i, cx| i.clear(cx));
        self.active_drawer = ActiveDrawer::PortForwardForm { editing_id: None };
        let fh = self.pf_label_input.read(cx).focus_handle(cx);
        window.focus(&fh, cx);
        cx.notify();
    }

    pub(crate) fn open_edit_pf_drawer(
        &mut self,
        rule: &PortForwardRule,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.pf_type = rule.forward_type;
        self.pf_host_id = Some(rule.host_id);
        self.pf_label_input
            .update(cx, |i, cx| i.set_value(rule.label.clone(), cx));
        self.pf_bind_addr_input
            .update(cx, |i, cx| i.set_value(rule.bind_address.clone(), cx));
        self.pf_bind_port_input
            .update(cx, |i, cx| i.set_value(rule.bind_port.to_string(), cx));
        self.pf_target_host_input.update(cx, |i, cx| {
            i.set_value(
                rule.target_host
                    .clone()
                    .unwrap_or_else(|| "127.0.0.1".to_string()),
                cx,
            )
        });
        self.pf_target_port_input.update(cx, |i, cx| {
            i.set_value(
                rule.target_port.map(|p| p.to_string()).unwrap_or_default(),
                cx,
            )
        });
        self.active_drawer = ActiveDrawer::PortForwardForm {
            editing_id: Some(rule.id),
        };
        let fh = self.pf_label_input.read(cx).focus_handle(cx);
        window.focus(&fh, cx);
        cx.notify();
    }

    pub(crate) fn open_add_snippet_drawer(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.snippet_name_input.update(cx, |i, cx| i.clear(cx));
        self.snippet_category_input.update(cx, |i, cx| i.clear(cx));
        self.snippet_script_input.update(cx, |i, cx| i.clear(cx));
        self.active_drawer = ActiveDrawer::SnippetForm { editing_id: None };
        let fh = self.snippet_name_input.read(cx).focus_handle(cx);
        window.focus(&fh, cx);
        cx.notify();
    }

    pub(crate) fn open_edit_snippet_drawer(
        &mut self,
        snippet: &Snippet,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.snippet_name_input
            .update(cx, |i, cx| i.set_value(snippet.name.clone(), cx));
        self.snippet_category_input.update(cx, |i, cx| {
            i.set_value(snippet.category.clone().unwrap_or_default(), cx)
        });
        self.snippet_script_input
            .update(cx, |i, cx| i.set_value(snippet.script.clone(), cx));
        self.active_drawer = ActiveDrawer::SnippetForm {
            editing_id: Some(snippet.id),
        };
        let fh = self.snippet_name_input.read(cx).focus_handle(cx);
        window.focus(&fh, cx);
        cx.notify();
    }

    pub(crate) fn toggle_terminal_snippets_drawer(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.active_drawer == ActiveDrawer::TerminalSnippets {
            self.close_drawer(cx);
        } else {
            self.terminal_snippet_query.clear();
            self.terminal_snippet_search_input
                .update(cx, |i, cx| i.clear(cx));
            self.running_snippet = None;
            self.snippet_var_inputs.clear();
            self.active_drawer = ActiveDrawer::TerminalSnippets;
            let fh = self.terminal_snippet_search_input.read(cx).focus_handle(cx);
            window.focus(&fh, cx);
            cx.notify();
        }
    }

    // -------------------------------------------------------------------------
    // Confirm Delete Modal Helpers
    // -------------------------------------------------------------------------

    pub(crate) fn request_confirm_delete(
        &mut self,
        target: ConfirmDeleteTarget,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.confirm_delete = Some(target);
        window.focus(&self.focus_handle, cx);
        cx.notify();
    }

    pub(crate) fn execute_confirm_delete(&mut self, cx: &mut Context<Self>) {
        let Some(target) = self.confirm_delete.take() else {
            return;
        };
        let result = match &target {
            ConfirmDeleteTarget::Host { id, .. } => self.vault.delete_host(&id.to_string()),
            ConfirmDeleteTarget::Group { id, .. } => {
                if self.selected_group_filter == Some(*id) {
                    self.selected_group_filter = None;
                }
                self.vault.delete_group(&id.to_string())
            }
            ConfirmDeleteTarget::SshKey { id, .. } => self.vault.delete_ssh_key(&id.to_string()),
            ConfirmDeleteTarget::PortForward { id, .. } => {
                self.stop_port_forward(*id, cx);
                self.vault.delete_port_forward(&id.to_string())
            }
            ConfirmDeleteTarget::Snippet { id, .. } => self.vault.delete_snippet(&id.to_string()),
            ConfirmDeleteTarget::KnownHost { id, .. } => {
                self.vault.delete_known_host(&id.to_string())
            }
        };

        match result {
            Ok(()) => {
                self.reload_vault_data();
                self.show_toast(
                    format!("Deleted {} '{}'.", target.item_kind(), target.display_name()),
                    false,
                    cx,
                );
            }
            Err(err) => {
                self.show_toast(
                    format!("Failed to delete {}: {err}", target.item_kind()),
                    true,
                    cx,
                );
            }
        }
    }

    // -------------------------------------------------------------------------
    // Drawer Shell & Dispatch
    // -------------------------------------------------------------------------

    fn render_drawer_frame(
        &self,
        title: impl Into<SharedString>,
        width: f32,
        body: AnyElement,
        footer: Option<AnyElement>,
        palette: ThemePalette,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        div()
            .id("drawer-backdrop")
            .absolute()
            .inset_0()
            .flex()
            .flex_row()
            .justify_end()
            .bg(gpui::rgba(0x00000073))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    this.close_drawer(cx);
                }),
            )
            .child(
                div()
                    .id("drawer-panel")
                    .flex()
                    .flex_col()
                    .w(px(width))
                    .h_full()
                    .bg(palette.surface)
                    .border_l_1()
                    .border_color(palette.border)
                    .on_mouse_down(MouseButton::Left, |_, _, cx| {
                        cx.stop_propagation();
                    })
                    // Fixed Header
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .px(px(18.0))
                            .py(px(14.0))
                            .border_b_1()
                            .border_color(palette.border)
                            .child(div().text_base().text_color(palette.text).child(title.into()))
                            .child(
                                div()
                                    .id("drawer-close-btn")
                                    .px(px(7.0))
                                    .py(px(3.0))
                                    .rounded(px(5.0))
                                    .text_xs()
                                    .text_color(palette.text_muted)
                                    .hover(|s| s.bg(palette.hover).text_color(palette.text))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.close_drawer(cx);
                                    }))
                                    .child("✕"),
                            ),
                    )
                    // Scrollable Body
                    .child(
                        div()
                            .id("drawer-body-scroll")
                            .flex()
                            .flex_col()
                            .flex_1()
                            .overflow_y_scroll()
                            .p(px(18.0))
                            .gap(px(12.0))
                            .child(body),
                    )
                    // Optional Fixed Footer
                    .when_some(footer, |el, f| {
                        el.child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .justify_end()
                                .gap(px(8.0))
                                .px(px(18.0))
                                .py(px(12.0))
                                .border_t_1()
                                .border_color(palette.border)
                                .bg(palette.surface)
                                .child(f),
                        )
                    }),
            )
            .into_any_element()
    }

    pub(crate) fn render_active_drawer(
        &self,
        palette: ThemePalette,
        cx: &mut Context<Self>,
    ) -> Option<AnyElement> {
        match &self.active_drawer {
            ActiveDrawer::None => None,
            ActiveDrawer::HostForm {
                editing_id,
                has_saved_secret,
                clear_saved_secret,
                show_advanced,
            } => Some(self.render_host_form_drawer(
                *editing_id,
                *has_saved_secret,
                *clear_saved_secret,
                *show_advanced,
                palette,
                cx,
            )),
            ActiveDrawer::GroupForm { editing_id } => {
                Some(self.render_group_form_drawer(*editing_id, palette, cx))
            }
            ActiveDrawer::ImportKey => Some(self.render_import_key_drawer(palette, cx)),
            ActiveDrawer::PortForwardForm { editing_id } => {
                Some(self.render_port_forward_form_drawer(*editing_id, palette, cx))
            }
            ActiveDrawer::SnippetForm { editing_id } => {
                Some(self.render_snippet_form_drawer(*editing_id, palette, cx))
            }
            ActiveDrawer::TerminalSnippets => {
                Some(self.render_terminal_snippets_drawer(palette, cx))
            }
        }
    }

    // -------------------------------------------------------------------------
    // 1. Host Form Drawer
    // -------------------------------------------------------------------------

    fn render_host_form_drawer(
        &self,
        editing_id: Option<Uuid>,
        has_saved_secret: bool,
        clear_saved_secret: bool,
        show_advanced: bool,
        palette: ThemePalette,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let protocols = [
            Protocol::Ssh,
            Protocol::Mosh,
            Protocol::Serial,
            Protocol::Telnet,
        ];
        let auths = [AuthMethod::Agent, AuthMethod::Password, AuthMethod::Key];

        // Exclude editing_id from Jump Host choices to prevent self-loop.
        let ssh_hosts_for_jump: Vec<(Uuid, String)> = self
            .hosts
            .iter()
            .filter(|h| h.protocol == Protocol::Ssh && Some(h.id) != editing_id)
            .map(|h| (h.id, h.label.clone()))
            .collect();

        let title = if editing_id.is_some() {
            "Edit Host"
        } else {
            "New Host"
        };

        let secret_badge_row = |label: &'static str, cx: &mut Context<Self>| {
            div()
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .gap(px(6.0))
                .child(div().text_xs().text_color(palette.text).child(label))
                .when(editing_id.is_some() && has_saved_secret, |el| {
                    el.child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap(px(6.0))
                            .when(!clear_saved_secret, |el| {
                                el.child(
                                    div()
                                        .px(px(6.0))
                                        .py(px(1.0))
                                        .rounded(px(4.0))
                                        .bg(palette.success_soft)
                                        .text_xs()
                                        .text_color(palette.success)
                                        .child("Saved in Vault"),
                                )
                            })
                            .when(clear_saved_secret, |el| {
                                el.child(
                                    div()
                                        .px(px(6.0))
                                        .py(px(1.0))
                                        .rounded(px(4.0))
                                        .bg(palette.danger_soft)
                                        .text_xs()
                                        .text_color(palette.danger)
                                        .child("Will be cleared"),
                                )
                            })
                            .child(
                                div()
                                    .id("toggle-clear-saved-secret")
                                    .px(px(6.0))
                                    .py(px(1.0))
                                    .rounded(px(4.0))
                                    .bg(palette.bg)
                                    .border_1()
                                    .border_color(palette.border)
                                    .text_xs()
                                    .text_color(palette.text_muted)
                                    .hover(|s| s.bg(palette.hover).text_color(palette.text))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        if let ActiveDrawer::HostForm {
                                            clear_saved_secret, ..
                                        } = &mut this.active_drawer
                                        {
                                            *clear_saved_secret = !*clear_saved_secret;
                                            cx.notify();
                                        }
                                    }))
                                    .child(if clear_saved_secret {
                                        "Undo clear"
                                    } else {
                                        "Clear saved secret"
                                    }),
                            ),
                    )
                })
        };

        let body = div()
            .flex()
            .flex_col()
            .gap(px(12.0))
            // Protocol selector
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(4.0))
                    .child(div().text_xs().text_color(palette.text).child("Protocol"))
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .gap(px(6.0))
                            .children(protocols.into_iter().enumerate().map(|(i, proto)| {
                                let active = self.host_protocol == proto;
                                div()
                                    .id(("drawer-host-proto", i))
                                    .px(px(10.0))
                                    .py(px(5.0))
                                    .rounded(px(5.0))
                                    .text_xs()
                                    .bg(if active {
                                        palette.accent
                                    } else {
                                        palette.bg
                                    })
                                    .text_color(if active {
                                        palette.accent_fg
                                    } else {
                                        palette.text_muted
                                    })
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.host_protocol = proto;
                                        this.host_test_status = None;
                                        let default_port = proto
                                            .default_port()
                                            .map(|p| p.to_string())
                                            .unwrap_or_default();
                                        this.host_port_input
                                            .update(cx, |inp, cx| inp.set_value(default_port, cx));
                                        cx.notify();
                                    }))
                                    .child(proto.label())
                            })),
                    ),
            )
            // Label
            .child(form_field(
                "Label",
                Some("Required".into()),
                self.host_label_input.clone(),
                palette,
            ))
            // Hostname / Serial device
            .child(form_field(
                if self.host_protocol == Protocol::Serial {
                    "Serial Device Path"
                } else {
                    "Hostname / IP"
                },
                Some("Required".into()),
                self.host_hostname_input.clone(),
                palette,
            ))
            // Serial quick picker & baud
            .when(self.host_protocol == Protocol::Serial, |el| {
                el.child(form_field(
                    "Baud Rate",
                    None,
                    self.host_baud_input.clone(),
                    palette,
                ))
                .when(!self.serial_ports.is_empty(), |el| {
                    el.child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(4.0))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(palette.text_muted)
                                    .child("Detected Serial Ports"),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .flex_wrap()
                                    .gap(px(6.0))
                                    .children(self.serial_ports.iter().enumerate().map(
                                        |(idx, sp)| {
                                            let name = sp.port_name.clone();
                                            div()
                                                .id(("drawer-serial-pick", idx))
                                                .px(px(8.0))
                                                .py(px(3.0))
                                                .rounded(px(4.0))
                                                .bg(palette.bg)
                                                .border_1()
                                                .border_color(palette.border)
                                                .text_xs()
                                                .text_color(palette.accent)
                                                .cursor_pointer()
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.host_hostname_input.update(
                                                        cx,
                                                        |inp, cx| inp.set_value(name.clone(), cx),
                                                    );
                                                    cx.notify();
                                                }))
                                                .child(format!(
                                                    "{} ({})",
                                                    sp.port_name, sp.port_type
                                                ))
                                        },
                                    )),
                            ),
                    )
                })
            })
            // Port + Username (non-Serial)
            .when(self.host_protocol != Protocol::Serial, |el| {
                el.child(
                    div()
                        .flex()
                        .flex_row()
                        .gap(px(8.0))
                        .child(div().w(px(120.0)).child(form_field(
                            "Port",
                            None,
                            self.host_port_input.clone(),
                            palette,
                        )))
                        .child(div().flex_1().child(form_field(
                            "Username",
                            None,
                            self.host_username_input.clone(),
                            palette,
                        ))),
                )
            })
            // SSH Auth method & secret inputs
            .when(self.host_protocol == Protocol::Ssh, |el| {
                el.child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(4.0))
                        .child(
                            div()
                                .text_xs()
                                .text_color(palette.text)
                                .child("Authentication"),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .gap(px(6.0))
                                .children(auths.into_iter().enumerate().map(|(i, am)| {
                                    let active = self.host_auth_method == am;
                                    div()
                                        .id(("drawer-host-auth", i))
                                        .px(px(10.0))
                                        .py(px(4.0))
                                        .rounded(px(5.0))
                                        .text_xs()
                                        .bg(if active {
                                            palette.accent_soft
                                        } else {
                                            palette.bg
                                        })
                                        .text_color(if active {
                                            palette.accent
                                        } else {
                                            palette.text_muted
                                        })
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.host_auth_method = am;
                                            cx.notify();
                                        }))
                                        .child(am.label())
                                })),
                        ),
                )
                .when(self.host_auth_method == AuthMethod::Password, |el| {
                    el.child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(4.0))
                            .child(secret_badge_row("Password", cx))
                            .child(self.host_password_input.clone()),
                    )
                })
                .when(self.host_auth_method == AuthMethod::Key, |el| {
                    el.child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(8.0))
                            .child(form_field(
                                "Private Key File",
                                Some("Or select a Vault key below".into()),
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap(px(8.0))
                                    .child(div().flex_1().child(self.host_key_path_input.clone()))
                                    .child(
                                        div()
                                            .id("drawer-browse-ssh-key")
                                            .px(px(10.0))
                                            .py(px(6.0))
                                            .rounded(px(6.0))
                                            .bg(palette.bg)
                                            .border_1()
                                            .border_color(palette.border)
                                            .text_xs()
                                            .text_color(palette.text)
                                            .hover(|s| s.bg(palette.hover))
                                            .cursor_pointer()
                                            .on_click(cx.listener(|_this, _, _, cx| {
                                                let rx = cx.prompt_for_paths(
                                                    gpui::PathPromptOptions {
                                                        files: true,
                                                        directories: false,
                                                        multiple: false,
                                                        prompt: Some(
                                                            "Select SSH Private Key".into(),
                                                        ),
                                                    },
                                                );
                                                cx.spawn(async move |this: WeakEntity<Self>, cx| {
                                                    if let Ok(Ok(Some(paths))) = rx.await {
                                                        if let Some(path) = paths.into_iter().next()
                                                        {
                                                            let path_str =
                                                                path.to_string_lossy().into_owned();
                                                            let _ = this.update(cx, |shell, cx| {
                                                                shell.host_key_path_input.update(
                                                                    cx,
                                                                    |inp, cx| {
                                                                        inp.set_value(path_str, cx)
                                                                    },
                                                                );
                                                                shell.host_selected_key_id = None;
                                                                cx.notify();
                                                            });
                                                        }
                                                    }
                                                })
                                                .detach();
                                            }))
                                            .child("Browse..."),
                                    ),
                                palette,
                            ))
                            .when(self.host_selected_key_id.is_none(), |el| {
                                el.child(
                                    div()
                                        .flex()
                                        .flex_col()
                                        .gap(px(4.0))
                                        .child(secret_badge_row("Key Passphrase", cx))
                                        .child(self.host_key_passphrase_input.clone()),
                                )
                            })
                            .when(!self.ssh_keys.is_empty(), |el| {
                                el.child(
                                    div()
                                        .flex()
                                        .flex_col()
                                        .gap(px(4.0))
                                        .child(
                                            div()
                                                .text_xs()
                                                .text_color(palette.text_muted)
                                                .child("Vault Keychain"),
                                        )
                                        .child(
                                            div()
                                                .flex()
                                                .flex_row()
                                                .flex_wrap()
                                                .gap(px(6.0))
                                                .children(self.ssh_keys.iter().enumerate().map(
                                                    |(idx, k)| {
                                                        let kid = k.id;
                                                        let active =
                                                            self.host_selected_key_id == Some(kid);
                                                        div()
                                                            .id(("drawer-pick-ssh-key", idx))
                                                            .px(px(8.0))
                                                            .py(px(3.0))
                                                            .rounded(px(4.0))
                                                            .text_xs()
                                                            .bg(if active {
                                                                palette.accent_soft
                                                            } else {
                                                                palette.bg
                                                            })
                                                            .text_color(if active {
                                                                palette.accent
                                                            } else {
                                                                palette.text
                                                            })
                                                            .cursor_pointer()
                                                            .on_click(cx.listener(
                                                                move |this, _, _, cx| {
                                                                    if this.host_selected_key_id
                                                                        == Some(kid)
                                                                    {
                                                                        this.host_selected_key_id =
                                                                            None;
                                                                    } else {
                                                                        this.host_selected_key_id =
                                                                            Some(kid);
                                                                        this.host_key_path_input
                                                                            .update(
                                                                                cx,
                                                                                |inp, cx| {
                                                                                    inp.clear(cx)
                                                                                },
                                                                            );
                                                                    }
                                                                    cx.notify();
                                                                },
                                                            ))
                                                            .child(k.name.clone())
                                                    },
                                                )),
                                        ),
                                )
                            }),
                    )
                })
            })
            // Environment Selector
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(4.0))
                    .child(div().text_xs().text_color(palette.text).child("Environment"))
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .flex_wrap()
                            .gap(px(6.0))
                            .children(HostEnvironment::ALL.into_iter().enumerate().map(
                                |(idx, env)| {
                                    let active = self.host_environment == env;
                                    let (bg_col, border_col, text_col) = if active {
                                        if let Some(hex) = env.color_hex() {
                                            (
                                                gpui::rgba((hex << 8) | 0x33).into(),
                                                gpui::rgb(hex).into(),
                                                gpui::rgb(hex).into(),
                                            )
                                        } else {
                                            (
                                                palette.accent_soft,
                                                palette.accent,
                                                palette.accent,
                                            )
                                        }
                                    } else {
                                        (palette.bg, palette.border, palette.text_muted)
                                    };
                                    div()
                                        .id(("drawer-host-env", idx))
                                        .flex()
                                        .flex_row()
                                        .items_center()
                                        .gap(px(5.0))
                                        .px(px(8.0))
                                        .py(px(3.0))
                                        .rounded(px(4.0))
                                        .border_1()
                                        .border_color(border_col)
                                        .bg(bg_col)
                                        .text_xs()
                                        .text_color(text_col)
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.host_environment = env;
                                            cx.notify();
                                        }))
                                        .when_some(env.color_hex(), |el, hex| {
                                            el.child(
                                                div()
                                                    .w(px(6.0))
                                                    .h(px(6.0))
                                                    .rounded_full()
                                                    .bg(gpui::rgb(hex)),
                                            )
                                        })
                                        .child(env.label())
                                },
                            )),
                    ),
            )
            // Collapsible Advanced Section
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(10.0))
                    .pt(px(6.0))
                    .border_t_1()
                    .border_color(palette.border)
                    .child(
                        div()
                            .id("drawer-toggle-advanced")
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .py(px(4.0))
                            .text_xs()
                            .text_color(palette.text)
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                if let ActiveDrawer::HostForm { show_advanced, .. } =
                                    &mut this.active_drawer
                                {
                                    *show_advanced = !*show_advanced;
                                    cx.notify();
                                }
                            }))
                            .child(if show_advanced {
                                "▾ Advanced (Group, Tags, Jump Host, Login Scripts)"
                            } else {
                                "▸ Advanced (Group, Tags, Jump Host, Login Scripts)"
                            }),
                    )
                    .when(show_advanced, |el| {
                        el.child(
                            // Group Selector
                            div()
                                .flex()
                                .flex_col()
                                .gap(px(4.0))
                                .child(div().text_xs().text_color(palette.text).child("Group"))
                                .child(
                                    div()
                                        .flex()
                                        .flex_row()
                                        .flex_wrap()
                                        .gap(px(6.0))
                                        .child(
                                            div()
                                                .id("drawer-host-group-none")
                                                .px(px(8.0))
                                                .py(px(3.0))
                                                .rounded(px(4.0))
                                                .text_xs()
                                                .bg(if self.host_selected_group_id.is_none() {
                                                    palette.accent_soft
                                                } else {
                                                    palette.bg
                                                })
                                                .text_color(
                                                    if self.host_selected_group_id.is_none() {
                                                        palette.accent
                                                    } else {
                                                        palette.text_muted
                                                    },
                                                )
                                                .cursor_pointer()
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    this.host_selected_group_id = None;
                                                    cx.notify();
                                                }))
                                                .child("None"),
                                        )
                                        .children(self.groups.iter().enumerate().map(
                                            |(idx, grp)| {
                                                let gid = grp.id;
                                                let active =
                                                    self.host_selected_group_id == Some(gid);
                                                div()
                                                    .id(("drawer-host-group", idx))
                                                    .px(px(8.0))
                                                    .py(px(3.0))
                                                    .rounded(px(4.0))
                                                    .text_xs()
                                                    .bg(if active {
                                                        palette.accent_soft
                                                    } else {
                                                        palette.bg
                                                    })
                                                    .text_color(if active {
                                                        palette.accent
                                                    } else {
                                                        palette.text
                                                    })
                                                    .cursor_pointer()
                                                    .on_click(cx.listener(
                                                        move |this, _, _, cx| {
                                                            this.host_selected_group_id =
                                                                Some(gid);
                                                            cx.notify();
                                                        },
                                                    ))
                                                    .child(grp.name.clone())
                                            },
                                        )),
                                ),
                        )
                        .child(form_field(
                            "Tags",
                            Some("Comma separated".into()),
                            self.host_tags_input.clone(),
                            palette,
                        ))
                        .when(
                            self.host_protocol == Protocol::Ssh && !ssh_hosts_for_jump.is_empty(),
                            |el| {
                                el.child(
                                    div()
                                        .flex()
                                        .flex_col()
                                        .gap(px(4.0))
                                        .child(
                                            div()
                                                .text_xs()
                                                .text_color(palette.text)
                                                .child("Jump Host (ProxyJump)"),
                                        )
                                        .child(
                                            div()
                                                .flex()
                                                .flex_row()
                                                .flex_wrap()
                                                .gap(px(6.0))
                                                .child(
                                                    div()
                                                        .id("drawer-jump-none")
                                                        .px(px(8.0))
                                                        .py(px(3.0))
                                                        .rounded(px(4.0))
                                                        .text_xs()
                                                        .bg(if self.host_selected_jump_id.is_none()
                                                        {
                                                            palette.accent_soft
                                                        } else {
                                                            palette.bg
                                                        })
                                                        .text_color(
                                                            if self.host_selected_jump_id.is_none()
                                                            {
                                                                palette.accent
                                                            } else {
                                                                palette.text_muted
                                                            },
                                                        )
                                                        .cursor_pointer()
                                                        .on_click(cx.listener(|this, _, _, cx| {
                                                            this.host_selected_jump_id = None;
                                                            cx.notify();
                                                        }))
                                                        .child("None"),
                                                )
                                                .children(
                                                    ssh_hosts_for_jump.into_iter().enumerate().map(
                                                        |(idx, (hid, hlabel))| {
                                                            let active =
                                                                self.host_selected_jump_id
                                                                    == Some(hid);
                                                            div()
                                                                .id(("drawer-jump-pick", idx))
                                                                .px(px(8.0))
                                                                .py(px(3.0))
                                                                .rounded(px(4.0))
                                                                .text_xs()
                                                                .bg(if active {
                                                                    palette.accent_soft
                                                                } else {
                                                                    palette.bg
                                                                })
                                                                .text_color(if active {
                                                                    palette.accent
                                                                } else {
                                                                    palette.text
                                                                })
                                                                .cursor_pointer()
                                                                .on_click(cx.listener(
                                                                    move |this, _, _, cx| {
                                                                        this.host_selected_jump_id =
                                                                            Some(hid);
                                                                        cx.notify();
                                                                    },
                                                                ))
                                                                .child(hlabel)
                                                        },
                                                    ),
                                                ),
                                        ),
                                )
                            },
                        )
                        // Login Scripts builder
                        .when(
                            matches!(
                                self.host_protocol,
                                Protocol::Ssh | Protocol::Telnet | Protocol::Serial
                            ),
                            |el| {
                                el.child(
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
                                                .text_xs()
                                                .text_color(palette.text)
                                                .child("Login Scripts (Expect → Send)"),
                                        )
                                        .when(!self.host_login_scripts.is_empty(), |el| {
                                            el.child(
                                                div()
                                                    .flex()
                                                    .flex_col()
                                                    .gap(px(4.0))
                                                    .children(
                                                        self.host_login_scripts
                                                            .iter()
                                                            .enumerate()
                                                            .map(|(idx, step)| {
                                                                div()
                                                                    .flex()
                                                                    .flex_row()
                                                                    .items_center()
                                                                    .justify_between()
                                                                    .px(px(8.0))
                                                                    .py(px(4.0))
                                                                    .rounded(px(4.0))
                                                                    .bg(palette.surface)
                                                                    .border_1()
                                                                    .border_color(palette.border)
                                                                    .gap(px(6.0))
                                                                    .text_xs()
                                                                    .child(
                                                                        div()
                                                                            .flex()
                                                                            .flex_row()
                                                                            .items_center()
                                                                            .gap(px(6.0))
                                                                            .flex_1()
                                                                            .overflow_hidden()
                                                                            .text_color(
                                                                                palette.text,
                                                                            )
                                                                            .child(format!(
                                                                                "{}. Expect \"{}\" → Send \"{}\"",
                                                                                idx + 1,
                                                                                step.expect,
                                                                                step.send
                                                                            ))
                                                                            .when(
                                                                                step.is_regex,
                                                                                |el| {
                                                                                    el.child(
                                                                                        div()
                                                                                            .px(px(5.0))
                                                                                            .py(px(1.0))
                                                                                            .rounded(px(3.0))
                                                                                            .bg(palette.accent_soft)
                                                                                            .text_color(palette.accent)
                                                                                            .child("Regex"),
                                                                                    )
                                                                                },
                                                                            ),
                                                                    )
                                                                    .child(
                                                                        div()
                                                                            .id((
                                                                                "drawer-rm-login-step",
                                                                                idx,
                                                                            ))
                                                                            .px(px(6.0))
                                                                            .py(px(1.0))
                                                                            .rounded(px(3.0))
                                                                            .bg(palette.danger_soft)
                                                                            .text_color(
                                                                                palette.danger,
                                                                            )
                                                                            .cursor_pointer()
                                                                            .on_click(cx.listener(
                                                                                move |this, _, _, cx| {
                                                                                    if idx < this.host_login_scripts.len() {
                                                                                        this.host_login_scripts.remove(idx);
                                                                                        cx.notify();
                                                                                    }
                                                                                },
                                                                            ))
                                                                            .child("×"),
                                                                    )
                                                            }),
                                                    ),
                                            )
                                        })
                                        .child(
                                            div()
                                                .flex()
                                                .flex_col()
                                                .gap(px(6.0))
                                                .child(self.host_script_expect_input.clone())
                                                .child(self.host_script_send_input.clone())
                                                .child(
                                                    div()
                                                        .flex()
                                                        .flex_row()
                                                        .items_center()
                                                        .justify_between()
                                                        .child(
                                                            div()
                                                                .id("drawer-script-regex-toggle")
                                                                .px(px(8.0))
                                                                .py(px(4.0))
                                                                .rounded(px(5.0))
                                                                .border_1()
                                                                .border_color(
                                                                    if self.host_script_is_regex {
                                                                        palette.accent
                                                                    } else {
                                                                        palette.border
                                                                    },
                                                                )
                                                                .bg(if self.host_script_is_regex {
                                                                    palette.accent_soft
                                                                } else {
                                                                    palette.surface
                                                                })
                                                                .text_xs()
                                                                .text_color(
                                                                    if self.host_script_is_regex {
                                                                        palette.accent
                                                                    } else {
                                                                        palette.text_muted
                                                                    },
                                                                )
                                                                .cursor_pointer()
                                                                .on_click(cx.listener(
                                                                    |this, _, _, cx| {
                                                                        this.host_script_is_regex =
                                                                            !this
                                                                                .host_script_is_regex;
                                                                        cx.notify();
                                                                    },
                                                                ))
                                                                .child("Regex"),
                                                        )
                                                        .child(
                                                            div()
                                                                .id("drawer-add-login-step")
                                                                .px(px(10.0))
                                                                .py(px(4.0))
                                                                .rounded(px(5.0))
                                                                .bg(palette.surface)
                                                                .border_1()
                                                                .border_color(palette.border)
                                                                .text_xs()
                                                                .text_color(palette.text)
                                                                .hover(|s| s.bg(palette.hover))
                                                                .cursor_pointer()
                                                                .on_click(cx.listener(
                                                                    |this, _, _, cx| {
                                                                        this.add_login_script_step(
                                                                            cx,
                                                                        );
                                                                    },
                                                                ))
                                                                .child("+ Add Step"),
                                                        ),
                                                ),
                                        ),
                                )
                            },
                        )
                    }),
            )
            // Inline Test Connection status
            .when_some(self.host_test_status.clone(), |el, status| {
                let (bg, fg, msg) = match status {
                    HostTestStatus::Testing => (
                        palette.accent_soft,
                        palette.accent,
                        "Testing connection...".to_string(),
                    ),
                    HostTestStatus::Success(m) => {
                        (palette.success_soft, palette.success, format!("✓ {m}"))
                    }
                    HostTestStatus::Failed(m) => {
                        (palette.danger_soft, palette.danger, format!("✕ {m}"))
                    }
                };
                el.child(
                    div()
                        .px(px(10.0))
                        .py(px(7.0))
                        .rounded(px(6.0))
                        .bg(bg)
                        .text_xs()
                        .text_color(fg)
                        .child(msg),
                )
            })
            .into_any_element();

        let is_testing = matches!(self.host_test_status, Some(HostTestStatus::Testing));
        let footer = div()
            .flex()
            .flex_row()
            .items_center()
            .justify_between()
            .w_full()
            .gap(px(8.0))
            .child(
                div()
                    .id("drawer-test-host")
                    .px(px(12.0))
                    .py(px(6.0))
                    .rounded(px(6.0))
                    .bg(palette.bg)
                    .border_1()
                    .border_color(palette.border)
                    .text_xs()
                    .text_color(if is_testing {
                        palette.text_muted
                    } else {
                        palette.text
                    })
                    .when(!is_testing, |btn| {
                        btn.hover(|s| s.bg(palette.hover))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.test_new_host_connection(cx);
                            }))
                    })
                    .child(if is_testing {
                        "Testing..."
                    } else {
                        "Test Connection"
                    }),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .gap(px(8.0))
                    .child(
                        div()
                            .id("drawer-cancel-host")
                            .px(px(12.0))
                            .py(px(6.0))
                            .rounded(px(6.0))
                            .bg(palette.bg)
                            .border_1()
                            .border_color(palette.border)
                            .text_xs()
                            .text_color(palette.text_muted)
                            .hover(|s| s.bg(palette.hover).text_color(palette.text))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.close_drawer(cx);
                            }))
                            .child("Cancel"),
                    )
                    .child(
                        div()
                            .id("drawer-save-host")
                            .px(px(14.0))
                            .py(px(6.0))
                            .rounded(px(6.0))
                            .bg(palette.accent)
                            .text_xs()
                            .text_color(palette.accent_fg)
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.save_host_form(cx);
                            }))
                            .child(if editing_id.is_some() {
                                "Save Changes"
                            } else {
                                "Create Host"
                            }),
                    ),
            )
            .into_any_element();

        self.render_drawer_frame(title, 520.0, body, Some(footer), palette, cx)
    }

    // -------------------------------------------------------------------------
    // 2. Group Form Drawer
    // -------------------------------------------------------------------------

    fn render_group_form_drawer(
        &self,
        editing_id: Option<Uuid>,
        palette: ThemePalette,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let title = if editing_id.is_some() {
            "Edit Group"
        } else {
            "New Group"
        };
        let body = div()
            .flex()
            .flex_col()
            .gap(px(12.0))
            .child(form_field(
                "Group Name",
                Some("e.g. Production, Staging".into()),
                self.group_name_input.clone(),
                palette,
            ))
            .into_any_element();

        let footer = div()
            .flex()
            .flex_row()
            .gap(px(8.0))
            .child(
                div()
                    .id("drawer-cancel-group")
                    .px(px(12.0))
                    .py(px(6.0))
                    .rounded(px(6.0))
                    .bg(palette.bg)
                    .border_1()
                    .border_color(palette.border)
                    .text_xs()
                    .text_color(palette.text_muted)
                    .hover(|s| s.bg(palette.hover).text_color(palette.text))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| this.close_drawer(cx)))
                    .child("Cancel"),
            )
            .child(
                div()
                    .id("drawer-save-group")
                    .px(px(14.0))
                    .py(px(6.0))
                    .rounded(px(6.0))
                    .bg(palette.accent)
                    .text_xs()
                    .text_color(palette.accent_fg)
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| this.save_group_form(cx)))
                    .child(if editing_id.is_some() {
                        "Save Group"
                    } else {
                        "Create Group"
                    }),
            )
            .into_any_element();

        self.render_drawer_frame(title, 480.0, body, Some(footer), palette, cx)
    }

    // -------------------------------------------------------------------------
    // 3. Import SSH Key Drawer
    // -------------------------------------------------------------------------

    fn render_import_key_drawer(
        &self,
        palette: ThemePalette,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let body = div()
            .flex()
            .flex_col()
            .gap(px(12.0))
            .child(form_field(
                "Key Name",
                Some("Required".into()),
                self.key_name_input.clone(),
                palette,
            ))
            .child(form_field(
                "Private Key (OpenSSH / PEM)",
                Some("Encrypted in Vault".into()),
                self.key_pem_input.clone(),
                palette,
            ))
            .child(form_field(
                "Passphrase",
                Some("Optional".into()),
                self.key_passphrase_input.clone(),
                palette,
            ))
            .into_any_element();

        let footer = div()
            .flex()
            .flex_row()
            .gap(px(8.0))
            .child(
                div()
                    .id("drawer-cancel-key")
                    .px(px(12.0))
                    .py(px(6.0))
                    .rounded(px(6.0))
                    .bg(palette.bg)
                    .border_1()
                    .border_color(palette.border)
                    .text_xs()
                    .text_color(palette.text_muted)
                    .hover(|s| s.bg(palette.hover).text_color(palette.text))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| this.close_drawer(cx)))
                    .child("Cancel"),
            )
            .child(
                div()
                    .id("drawer-save-key")
                    .px(px(14.0))
                    .py(px(6.0))
                    .rounded(px(6.0))
                    .bg(palette.accent)
                    .text_xs()
                    .text_color(palette.accent_fg)
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| this.import_pem_key(cx)))
                    .child("Import Key"),
            )
            .into_any_element();

        self.render_drawer_frame("Import SSH Key", 480.0, body, Some(footer), palette, cx)
    }

    // -------------------------------------------------------------------------
    // 4. Port Forward Form Drawer
    // -------------------------------------------------------------------------

    fn render_port_forward_form_drawer(
        &self,
        editing_id: Option<Uuid>,
        palette: ThemePalette,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let types = [ForwardType::Local, ForwardType::Remote, ForwardType::Dynamic];
        let ssh_hosts: Vec<Host> = self
            .hosts
            .iter()
            .filter(|h| h.protocol == Protocol::Ssh)
            .cloned()
            .collect();
        let title = if editing_id.is_some() {
            "Edit Port Forward"
        } else {
            "New Port Forward"
        };

        let body = div()
            .flex()
            .flex_col()
            .gap(px(12.0))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(4.0))
                    .child(div().text_xs().text_color(palette.text).child("Tunnel Type"))
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .gap(px(6.0))
                            .children(types.into_iter().enumerate().map(|(i, ft)| {
                                let active = self.pf_type == ft;
                                div()
                                    .id(("drawer-pf-type", i))
                                    .px(px(10.0))
                                    .py(px(5.0))
                                    .rounded(px(5.0))
                                    .text_xs()
                                    .bg(if active {
                                        palette.accent
                                    } else {
                                        palette.bg
                                    })
                                    .text_color(if active {
                                        palette.accent_fg
                                    } else {
                                        palette.text_muted
                                    })
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.pf_type = ft;
                                        cx.notify();
                                    }))
                                    .child(ft.label())
                            })),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(4.0))
                    .child(div().text_xs().text_color(palette.text).child("SSH Host"))
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .flex_wrap()
                            .gap(px(6.0))
                            .when(ssh_hosts.is_empty(), |el| {
                                el.child(
                                    div()
                                        .text_xs()
                                        .text_color(palette.text_muted)
                                        .child("No SSH hosts available in Vault."),
                                )
                            })
                            .children(ssh_hosts.iter().enumerate().map(|(idx, h)| {
                                let hid = h.id;
                                let active = self.pf_host_id == Some(hid);
                                div()
                                    .id(("drawer-pf-host", idx))
                                    .px(px(8.0))
                                    .py(px(4.0))
                                    .rounded(px(4.0))
                                    .text_xs()
                                    .bg(if active {
                                        palette.accent_soft
                                    } else {
                                        palette.bg
                                    })
                                    .text_color(if active {
                                        palette.accent
                                    } else {
                                        palette.text
                                    })
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.pf_host_id = Some(hid);
                                        cx.notify();
                                    }))
                                    .child(h.label.clone())
                            })),
                    ),
            )
            .child(form_field(
                "Label",
                Some("Optional".into()),
                self.pf_label_input.clone(),
                palette,
            ))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .gap(px(8.0))
                    .child(div().flex_1().child(form_field(
                        "Bind Address",
                        None,
                        self.pf_bind_addr_input.clone(),
                        palette,
                    )))
                    .child(div().w(px(140.0)).child(form_field(
                        "Bind Port",
                        Some("Required".into()),
                        self.pf_bind_port_input.clone(),
                        palette,
                    ))),
            )
            .when(self.pf_type != ForwardType::Dynamic, |el| {
                el.child(
                    div()
                        .flex()
                        .flex_row()
                        .gap(px(8.0))
                        .child(div().flex_1().child(form_field(
                            "Target Host",
                            None,
                            self.pf_target_host_input.clone(),
                            palette,
                        )))
                        .child(div().w(px(140.0)).child(form_field(
                            "Target Port",
                            Some("Required".into()),
                            self.pf_target_port_input.clone(),
                            palette,
                        ))),
                )
            })
            .into_any_element();

        let footer = div()
            .flex()
            .flex_row()
            .gap(px(8.0))
            .child(
                div()
                    .id("drawer-cancel-pf")
                    .px(px(12.0))
                    .py(px(6.0))
                    .rounded(px(6.0))
                    .bg(palette.bg)
                    .border_1()
                    .border_color(palette.border)
                    .text_xs()
                    .text_color(palette.text_muted)
                    .hover(|s| s.bg(palette.hover).text_color(palette.text))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| this.close_drawer(cx)))
                    .child("Cancel"),
            )
            .child(
                div()
                    .id("drawer-save-pf")
                    .px(px(14.0))
                    .py(px(6.0))
                    .rounded(px(6.0))
                    .bg(palette.accent)
                    .text_xs()
                    .text_color(palette.accent_fg)
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| this.save_port_forward(cx)))
                    .child(if editing_id.is_some() {
                        "Save Changes"
                    } else {
                        "Create Rule"
                    }),
            )
            .into_any_element();

        self.render_drawer_frame(title, 480.0, body, Some(footer), palette, cx)
    }

    // -------------------------------------------------------------------------
    // 5. Snippet Form Drawer
    // -------------------------------------------------------------------------

    fn render_snippet_form_drawer(
        &self,
        editing_id: Option<Uuid>,
        palette: ThemePalette,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let title = if editing_id.is_some() {
            "Edit Snippet"
        } else {
            "New Snippet"
        };

        let body = div()
            .flex()
            .flex_col()
            .gap(px(12.0))
            .child(form_field(
                "Name",
                Some("Required".into()),
                self.snippet_name_input.clone(),
                palette,
            ))
            .child(form_field(
                "Category",
                Some("Optional".into()),
                self.snippet_category_input.clone(),
                palette,
            ))
            .child(form_field(
                "Command / Script",
                Some("Use {{var}} for prompts".into()),
                self.snippet_script_input.clone(),
                palette,
            ))
            .into_any_element();

        let footer = div()
            .flex()
            .flex_row()
            .gap(px(8.0))
            .child(
                div()
                    .id("drawer-cancel-snippet")
                    .px(px(12.0))
                    .py(px(6.0))
                    .rounded(px(6.0))
                    .bg(palette.bg)
                    .border_1()
                    .border_color(palette.border)
                    .text_xs()
                    .text_color(palette.text_muted)
                    .hover(|s| s.bg(palette.hover).text_color(palette.text))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| this.close_drawer(cx)))
                    .child("Cancel"),
            )
            .child(
                div()
                    .id("drawer-save-snippet")
                    .px(px(14.0))
                    .py(px(6.0))
                    .rounded(px(6.0))
                    .bg(palette.accent)
                    .text_xs()
                    .text_color(palette.accent_fg)
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| this.save_snippet(cx)))
                    .child(if editing_id.is_some() {
                        "Save Changes"
                    } else {
                        "Create Snippet"
                    }),
            )
            .into_any_element();

        self.render_drawer_frame(title, 480.0, body, Some(footer), palette, cx)
    }

    // -------------------------------------------------------------------------
    // 6. Terminal Snippets Drawer (380px)
    // -------------------------------------------------------------------------

    fn render_terminal_snippets_drawer(
        &self,
        palette: ThemePalette,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let query = self.terminal_snippet_query.trim();
        let filtered: Vec<Snippet> = self
            .snippets
            .iter()
            .filter(|s| {
                let hay = format!(
                    "{} {} {}",
                    s.name,
                    s.category.as_deref().unwrap_or(""),
                    s.script
                );
                fuzzy_match(&hay, query)
            })
            .cloned()
            .collect();

        let body = div()
            .flex()
            .flex_col()
            .gap(px(10.0))
            .child(self.terminal_snippet_search_input.clone())
            // Inline variable prompt inside the drawer when running a {{var}} snippet
            .when_some(self.running_snippet.clone(), |el, snip| {
                el.child(
                    div()
                        .flex()
                        .flex_col()
                        .p(px(12.0))
                        .gap(px(8.0))
                        .rounded(px(8.0))
                        .bg(palette.accent_soft)
                        .border_1()
                        .border_color(palette.accent)
                        .child(
                            div()
                                .text_xs()
                                .text_color(palette.text)
                                .child(format!("Variables for '{}'", snip.name)),
                        )
                        .children(self.snippet_var_inputs.iter().map(|(var_name, inp)| {
                            form_field(
                                format!("{{{{{var_name}}}}}"),
                                None,
                                inp.clone(),
                                palette,
                            )
                        }))
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .justify_end()
                                .gap(px(6.0))
                                .child(
                                    div()
                                        .id("term-snip-cancel-vars")
                                        .px(px(10.0))
                                        .py(px(5.0))
                                        .rounded(px(5.0))
                                        .bg(palette.surface)
                                        .border_1()
                                        .border_color(palette.border)
                                        .text_xs()
                                        .text_color(palette.text_muted)
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.running_snippet = None;
                                            this.snippet_var_inputs.clear();
                                            cx.notify();
                                        }))
                                        .child("Cancel"),
                                )
                                .child(
                                    div()
                                        .id("term-snip-exec-vars")
                                        .px(px(12.0))
                                        .py(px(5.0))
                                        .rounded(px(5.0))
                                        .bg(palette.accent)
                                        .text_xs()
                                        .text_color(palette.accent_fg)
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.execute_running_snippet(cx);
                                            this.close_drawer(cx);
                                        }))
                                        .child("Execute"),
                                ),
                        ),
                )
            })
            .when(filtered.is_empty(), |el| {
                el.child(
                    div()
                        .p(px(14.0))
                        .rounded(px(8.0))
                        .bg(palette.bg)
                        .border_1()
                        .border_color(palette.border)
                        .text_xs()
                        .text_color(palette.text_muted)
                        .child("No matching snippets."),
                )
            })
            .children(filtered.into_iter().enumerate().map(|(idx, snip)| {
                let snip_run = snip.clone();
                div()
                    .flex()
                    .flex_col()
                    .p(px(10.0))
                    .gap(px(6.0))
                    .rounded(px(8.0))
                    .bg(palette.bg)
                    .border_1()
                    .border_color(palette.border)
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap(px(6.0))
                                    .overflow_hidden()
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(palette.text)
                                            .child(snip.name.clone()),
                                    )
                                    .when_some(snip.category.clone(), |el, cat| {
                                        el.child(
                                            div()
                                                .px(px(5.0))
                                                .py(px(1.0))
                                                .rounded(px(4.0))
                                                .bg(palette.accent_soft)
                                                .text_xs()
                                                .text_color(palette.accent)
                                                .child(cat),
                                        )
                                    }),
                            )
                            .child(
                                div()
                                    .id(("term-drawer-run-snip", idx))
                                    .px(px(9.0))
                                    .py(px(3.0))
                                    .rounded(px(5.0))
                                    .bg(palette.accent)
                                    .text_xs()
                                    .text_color(palette.accent_fg)
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let vars = snip_run.extract_variables();
                                        if vars.is_empty() {
                                            this.send_snippet_to_terminal(
                                                snip_run.script.clone(),
                                                cx,
                                            );
                                            this.close_drawer(cx);
                                        } else {
                                            this.start_snippet_var_prompt(snip_run.clone(), cx);
                                        }
                                    }))
                                    .child("Run"),
                            ),
                    )
                    .child(
                        div()
                            .font_family(SharedString::from("Menlo"))
                            .text_xs()
                            .text_color(palette.text_muted)
                            .overflow_hidden()
                            .child(snip.script.clone()),
                    )
            }))
            .into_any_element();

        self.render_drawer_frame("Terminal Snippets", 380.0, body, None, palette, cx)
    }

    // -------------------------------------------------------------------------
    // Confirm Delete Modal
    // -------------------------------------------------------------------------

    pub(crate) fn render_confirm_delete_modal(
        &self,
        palette: ThemePalette,
        cx: &mut Context<Self>,
    ) -> Option<impl IntoElement> {
        let target = self.confirm_delete.as_ref()?;
        let msg = format!(
            "Are you sure you want to delete {} '{}'?\nThis action cannot be undone.",
            target.item_kind(),
            target.display_name()
        );

        Some(
            div()
                .id("confirm-delete-backdrop")
                .absolute()
                .inset_0()
                .flex()
                .items_center()
                .justify_center()
                .bg(gpui::rgba(0x00000088))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|this, _, _, cx| {
                        this.confirm_delete = None;
                        cx.notify();
                    }),
                )
                .child(
                    div()
                        .id("confirm-delete-card")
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
                        .child(
                            div()
                                .text_base()
                                .text_color(palette.text)
                                .child("Confirm Delete"),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(palette.text_muted)
                                .child(msg),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .justify_end()
                                .gap(px(8.0))
                                .child(
                                    div()
                                        .id("confirm-delete-cancel")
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
                                            this.confirm_delete = None;
                                            cx.notify();
                                        }))
                                        .child("Cancel"),
                                )
                                .child(
                                    div()
                                        .id("confirm-delete-confirm")
                                        .px(px(14.0))
                                        .py(px(6.0))
                                        .rounded(px(6.0))
                                        .bg(palette.danger)
                                        .text_xs()
                                        .text_color(gpui::rgb(0xffffff))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.execute_confirm_delete(cx);
                                        }))
                                        .child("Delete"),
                                ),
                        ),
                ),
        )
    }

    // -------------------------------------------------------------------------
    // Software Update Modal
    // -------------------------------------------------------------------------

    pub(crate) fn render_update_modal(
        &self,
        palette: ThemePalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let is_installing = matches!(self.update_status, UpdateUiState::Installing { .. });
        let current_ver = updater::current_version();

        let (release_opt, stage_opt, error_opt) = match &self.update_status {
            UpdateUiState::Available(info) => (Some(info.clone()), None, None),
            UpdateUiState::Installing { release, stage } => {
                (Some(release.clone()), Some(stage.clone()), None)
            }
            UpdateUiState::Error(err) => (None, None, Some(err.clone())),
            _ => (None, None, None),
        };

        let version_pill = release_opt
            .as_ref()
            .map(|r| format!("v{current_ver} → v{}", r.version))
            .unwrap_or_else(|| format!("v{current_ver}"));

        let published_date = release_opt.as_ref().and_then(|r| {
            r.published_at
                .as_deref()
                .map(|raw| raw.split('T').next().unwrap_or(raw).to_string())
        });

        let release_notes = release_opt
            .as_ref()
            .map(|r| {
                let trimmed = r.body.trim();
                if trimmed.is_empty() {
                    "No release notes provided.".to_string()
                } else {
                    trimmed.to_string()
                }
            })
            .unwrap_or_else(|| match &self.update_status {
                UpdateUiState::Checking => "Checking for updates...".to_string(),
                UpdateUiState::UpToDate => format!("SunTerm v{current_ver} is up to date."),
                UpdateUiState::Error(_) => {
                    "Unable to complete the update. You can try again or download manually from GitHub."
                        .to_string()
                }
                _ => "No update information available.".to_string(),
            });

        let skip_version = release_opt.as_ref().map(|r| r.version.clone());
        let github_url = release_opt
            .as_ref()
            .map(|r| r.html_url.clone())
            .filter(|u| !u.is_empty())
            .unwrap_or_else(|| format!("https://github.com/{}/releases", updater::GITHUB_REPO));
        let install_release = release_opt.clone();

        div()
            .id("update-modal-backdrop")
            .absolute()
            .inset_0()
            .flex()
            .items_center()
            .justify_center()
            .bg(gpui::rgba(0x00000088))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, _, cx| {
                    if !matches!(this.update_status, UpdateUiState::Installing { .. }) {
                        this.update_modal_open = false;
                        cx.notify();
                    }
                }),
            )
            .child(
                div()
                    .id("update-modal-card")
                    .flex()
                    .flex_col()
                    .w(px(500.0))
                    .p(px(20.0))
                    .gap(px(14.0))
                    .rounded(px(10.0))
                    .bg(palette.surface)
                    .border_1()
                    .border_color(palette.border)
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
                            .gap(px(8.0))
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap(px(8.0))
                                    .child(
                                        div()
                                            .text_base()
                                            .text_color(palette.text)
                                            .child("Software Update"),
                                    )
                                    .child(
                                        div()
                                            .px(px(8.0))
                                            .py(px(2.0))
                                            .rounded(px(5.0))
                                            .bg(palette.accent_soft)
                                            .border_1()
                                            .border_color(palette.accent)
                                            .text_xs()
                                            .text_color(palette.accent)
                                            .child(version_pill),
                                    ),
                            )
                            .when_some(published_date, |el, date| {
                                el.child(
                                    div()
                                        .text_xs()
                                        .text_color(palette.text_muted)
                                        .child(date),
                                )
                            }),
                    )
                    // Error banner (if any)
                    .when_some(error_opt, |el, err| {
                        el.child(
                            div()
                                .p(px(10.0))
                                .rounded(px(6.0))
                                .bg(palette.danger_soft)
                                .border_1()
                                .border_color(palette.danger)
                                .text_xs()
                                .text_color(palette.danger)
                                .child(err),
                        )
                    })
                    // Scrollable release notes box
                    .child(
                        div()
                            .id("update-release-notes")
                            .max_h(px(260.0))
                            .overflow_y_scroll()
                            .p(px(12.0))
                            .rounded(px(6.0))
                            .bg(palette.bg)
                            .border_1()
                            .border_color(palette.border)
                            .text_xs()
                            .text_color(palette.text)
                            .child(release_notes),
                    )
                    // Installing progress pill/bar
                    .when_some(stage_opt, |el, stage| {
                        el.child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap(px(8.0))
                                .px(px(12.0))
                                .py(px(8.0))
                                .rounded(px(6.0))
                                .bg(palette.accent_soft)
                                .border_1()
                                .border_color(palette.accent)
                                .text_xs()
                                .text_color(palette.accent)
                                .child("⟳")
                                .child(stage),
                        )
                    })
                    // Footer buttons
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap(px(6.0))
                                    .when_some(skip_version, |el, ver| {
                                        el.child(
                                            div()
                                                .id("update-skip-btn")
                                                .px(px(10.0))
                                                .py(px(6.0))
                                                .rounded(px(6.0))
                                                .bg(palette.bg)
                                                .border_1()
                                                .border_color(palette.border)
                                                .text_xs()
                                                .text_color(palette.text_muted)
                                                .when(!is_installing, |d| {
                                                    d.hover(|s| {
                                                        s.bg(palette.hover)
                                                            .text_color(palette.text)
                                                    })
                                                    .cursor_pointer()
                                                    .on_click(cx.listener(move |this, _, _, cx| {
                                                        this.skip_update_version(ver.clone(), cx);
                                                    }))
                                                })
                                                .child("Skip This Version"),
                                        )
                                    })
                                    .child(
                                        div()
                                            .id("update-github-btn")
                                            .px(px(10.0))
                                            .py(px(6.0))
                                            .rounded(px(6.0))
                                            .bg(palette.bg)
                                            .border_1()
                                            .border_color(palette.border)
                                            .text_xs()
                                            .text_color(palette.text)
                                            .when(!is_installing, |d| {
                                                d.hover(|s| s.bg(palette.hover))
                                                    .cursor_pointer()
                                                    .on_click(cx.listener(move |this, _, _, _| {
                                                        this.open_release_url(&github_url);
                                                    }))
                                            })
                                            .child("Open on GitHub"),
                                    ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .id("update-later-btn")
                                            .px(px(10.0))
                                            .py(px(6.0))
                                            .rounded(px(6.0))
                                            .bg(palette.bg)
                                            .border_1()
                                            .border_color(palette.border)
                                            .text_xs()
                                            .text_color(palette.text)
                                            .when(!is_installing, |d| {
                                                d.hover(|s| s.bg(palette.hover))
                                                    .cursor_pointer()
                                                    .on_click(cx.listener(|this, _, _, cx| {
                                                        this.update_modal_open = false;
                                                        cx.notify();
                                                    }))
                                            })
                                            .child("Later"),
                                    )
                                    .when_some(install_release, |el, rel| {
                                        el.child(
                                            div()
                                                .id("update-install-btn")
                                                .px(px(12.0))
                                                .py(px(6.0))
                                                .rounded(px(6.0))
                                                .bg(if is_installing {
                                                    palette.accent_soft
                                                } else {
                                                    palette.accent
                                                })
                                                .text_xs()
                                                .text_color(if is_installing {
                                                    palette.accent
                                                } else {
                                                    palette.accent_fg
                                                })
                                                .when(!is_installing, |d| {
                                                    d.cursor_pointer().on_click(cx.listener(
                                                        move |this, _, _, cx| {
                                                            this.start_install_update(
                                                                rel.clone(),
                                                                cx,
                                                            );
                                                        },
                                                    ))
                                                })
                                                .child(if is_installing {
                                                    "Installing..."
                                                } else {
                                                    "Install & Restart"
                                                }),
                                        )
                                    }),
                            ),
                    ),
            )
    }

    // -------------------------------------------------------------------------
    // Floating Toast Overlay (bottom-right)
    // -------------------------------------------------------------------------

    pub(crate) fn render_toast_overlay(
        &self,
        palette: ThemePalette,
        cx: &mut Context<Self>,
    ) -> Option<impl IntoElement> {
        let toast = self.toast.as_ref()?;
        let border_col = if toast.is_error {
            palette.danger
        } else {
            palette.success
        };
        let fg_col = if toast.is_error {
            palette.danger
        } else {
            palette.success
        };
        let icon = if toast.is_error { "✕" } else { "✓" };

        Some(
            div()
                .id("toast-overlay")
                .absolute()
                .bottom(px(36.0))
                .right(px(20.0))
                .max_w(px(420.0))
                .flex()
                .flex_row()
                .items_center()
                .gap(px(10.0))
                .px(px(14.0))
                .py(px(10.0))
                .rounded(px(8.0))
                .bg(palette.surface)
                .border_1()
                .border_color(border_col)
                .child(div().text_xs().text_color(fg_col).child(icon))
                .child(
                    div()
                        .flex_1()
                        .text_xs()
                        .text_color(palette.text)
                        .child(toast.message.clone()),
                )
                .child(
                    div()
                        .id("toast-dismiss")
                        .px(px(4.0))
                        .rounded(px(4.0))
                        .text_xs()
                        .text_color(palette.text_muted)
                        .hover(|s| s.bg(palette.hover).text_color(palette.text))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.toast = None;
                            cx.notify();
                        }))
                        .child("×"),
                ),
        )
    }
}
