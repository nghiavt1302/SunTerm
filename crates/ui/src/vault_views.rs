use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use gpui::{
    AnyElement, AppContext, Context, InteractiveElement, IntoElement, ParentElement, SharedString,
    StatefulInteractiveElement, Styled, WeakEntity, div, prelude::FluentBuilder, px,
};
use tc_core::{
    AuthMethod, ForwardType, HighlightRule, Host, HostExtraConfig, LocalEditor, LoginScriptStep,
    PortForwardRule, Protocol, Snippet, SshKeyMeta, default_highlight_rules,
};
use tc_ssh::{
    SshAuth, SshConnectConfig, SshConnection, TunnelStatus, compute_private_key_fingerprint,
    generate_ed25519_keypair,
};
use tc_terminal::{CompiledHighlightRule, TerminalColorScheme};
use tc_vault::{SecretString, load_default_ssh_config};
use uuid::Uuid;

use crate::shell::{AppShell, HostTestStatus, SidebarSection};
use crate::ssh_helper::{build_ssh_config_for_host, default_username, expand_tilde};
use crate::text_input::TextInput;
use crate::theme::ThemePalette;

impl AppShell {
    // -------------------------------------------------------------------------
    // Vault Unlock / Setup Actions
    // -------------------------------------------------------------------------

    pub(crate) fn submit_vault_create(&mut self, cx: &mut Context<Self>) {
        if self.vault_unlocking {
            return;
        }
        let pw = self.vault_pw_input.read(cx).value().to_string();
        let confirm = self.vault_pw_confirm_input.read(cx).value().to_string();

        if pw.len() < 4 {
            self.vault_error = Some("Master password must be at least 4 characters.".to_string());
            cx.notify();
            return;
        }
        if pw != confirm {
            self.vault_error = Some("Passwords do not match.".to_string());
            cx.notify();
            return;
        }

        let enable_kc = self.vault_enable_keychain;
        let vault = self.vault.clone();
        self.vault_unlocking = true;
        self.vault_error = None;
        cx.notify();

        // Run Argon2id KDF on a background thread so GPUI stays responsive.
        let (tx, rx) = flume::bounded(1);
        self.tokio_rt.spawn_blocking(move || {
            let res = vault.initialize(&pw).map(|()| {
                if enable_kc {
                    let _ = vault.enable_keychain_unlock();
                }
            });
            let _ = tx.send(res);
        });

        cx.spawn(async move |this: WeakEntity<Self>, cx| {
            let res = rx.recv_async().await;
            let _ = this.update(cx, |shell, cx| {
                shell.vault_unlocking = false;
                shell.vault_pw_input.update(cx, |i, cx| i.clear(cx));
                shell.vault_pw_confirm_input.update(cx, |i, cx| i.clear(cx));
                match res {
                    Ok(Ok(())) => {
                        shell.vault_error = None;
                        shell.reload_vault_data();
                        shell.set_banner("Vault initialized and unlocked.", false);
                    }
                    Ok(Err(err)) => {
                        shell.vault_error = Some(err.to_string());
                    }
                    Err(_) => {
                        shell.vault_error =
                            Some("Vault initialization was cancelled.".to_string());
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn submit_vault_unlock(&mut self, cx: &mut Context<Self>) {
        if self.vault_unlocking {
            return;
        }
        let pw = self.vault_pw_input.read(cx).value().to_string();
        if pw.is_empty() {
            self.vault_error = Some("Please enter your master password.".to_string());
            cx.notify();
            return;
        }

        let vault = self.vault.clone();
        self.vault_unlocking = true;
        self.vault_error = None;
        cx.notify();

        let (tx, rx) = flume::bounded(1);
        self.tokio_rt.spawn_blocking(move || {
            let res = vault.unlock_with_password(&pw);
            let _ = tx.send(res);
        });

        cx.spawn(async move |this: WeakEntity<Self>, cx| {
            let res = rx.recv_async().await;
            let _ = this.update(cx, |shell, cx| {
                shell.vault_unlocking = false;
                shell.vault_pw_input.update(cx, |i, cx| i.clear(cx));
                match res {
                    Ok(Ok(())) => {
                        shell.vault_error = None;
                        shell.reload_vault_data();
                        shell.set_banner("Vault unlocked.", false);
                    }
                    Ok(Err(err)) => {
                        shell.vault_error = Some(err.to_string());
                    }
                    Err(_) => {
                        shell.vault_error = Some("Vault unlock was cancelled.".to_string());
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn submit_vault_unlock_keychain(&mut self, cx: &mut Context<Self>) {
        if self.vault_unlocking {
            return;
        }
        match self.vault.unlock_with_keychain() {
            Ok(()) => {
                self.vault_error = None;
                self.reload_vault_data();
                self.set_banner("Vault unlocked via macOS Keychain.", false);
            }
            Err(err) => {
                self.vault_error = Some(format!("Keychain unlock failed: {err}"));
            }
        }
        cx.notify();
    }

    // -------------------------------------------------------------------------
    // Vault Lock Screen Renderer
    // -------------------------------------------------------------------------

    pub(crate) fn render_vault_lock_screen(
        &self,
        palette: ThemePalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let initialized = self.vault_initialized;
        let unlocking = self.vault_unlocking;

        div()
            .flex()
            .flex_col()
            .flex_1()
            .size_full()
            .items_center()
            .justify_center()
            .p(px(28.0))
            .bg(palette.bg)
            .child(
                div()
                    .flex()
                    .flex_col()
                    .w(px(420.0))
                    .p(px(24.0))
                    .gap(px(14.0))
                    .rounded(px(10.0))
                    .bg(palette.surface)
                    .border_1()
                    .border_color(palette.border)
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(4.0))
                            .child(div().text_xl().text_color(palette.text).child(
                                if initialized {
                                    "Unlock Encrypted Vault"
                                } else {
                                    "Create Encrypted Vault"
                                },
                            ))
                            .child(div().text_xs().text_color(palette.text_muted).child(
                                if initialized {
                                    "Enter your Master Password (Argon2id + XChaCha20-Poly1305) or use macOS Keychain."
                                } else {
                                    "Choose a Master Password to encrypt your hosts, SSH keys, and secrets locally."
                                },
                            )),
                    )
                    .child(self.vault_pw_input.clone())
                    .when(!initialized, |el| {
                        el.child(self.vault_pw_confirm_input.clone()).child(
                            div()
                                .id("vault-enable-kc-toggle")
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap(px(8.0))
                                .text_xs()
                                .text_color(palette.text_muted)
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.vault_enable_keychain = !this.vault_enable_keychain;
                                    cx.notify();
                                }))
                                .child(if self.vault_enable_keychain {
                                    "☑"
                                } else {
                                    "☐"
                                })
                                .child("Enable Touch ID / macOS Keychain quick unlock"),
                        )
                    })
                    .when_some(self.vault_error.clone(), |el, err| {
                        el.child(
                            div()
                                .p(px(8.0))
                                .rounded(px(6.0))
                                .bg(palette.danger_soft)
                                .text_xs()
                                .text_color(palette.danger)
                                .child(err),
                        )
                    })
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .id("vault-submit-btn")
                                    .flex_1()
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .py(px(8.0))
                                    .rounded(px(6.0))
                                    .bg(palette.accent)
                                    .text_sm()
                                    .text_color(gpui::rgb(0xffffff))
                                    .when(!unlocking, |el| el.cursor_pointer())
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        if this.vault_unlocking {
                                            return;
                                        }
                                        if initialized {
                                            this.submit_vault_unlock(cx);
                                        } else {
                                            this.submit_vault_create(cx);
                                        }
                                    }))
                                    .child(match (initialized, unlocking) {
                                        (true, true) => "Unlocking...",
                                        (true, false) => "Unlock Vault",
                                        (false, true) => "Creating...",
                                        (false, false) => "Create Vault",
                                    }),
                            )
                            .when(initialized, |el| {
                                el.child(
                                    div()
                                        .id("vault-keychain-btn")
                                        .px(px(12.0))
                                        .py(px(8.0))
                                        .rounded(px(6.0))
                                        .bg(palette.bg)
                                        .border_1()
                                        .border_color(palette.border)
                                        .text_xs()
                                        .text_color(palette.text)
                                        .hover(|s| s.bg(palette.hover))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.submit_vault_unlock_keychain(cx);
                                        }))
                                        .child("Touch ID / Keychain"),
                                )
                            }),
                    )
                    .child(div().h(px(1.0)).w_full().bg(palette.border))
                    .child(
                        div()
                            .id("lock-open-local-term")
                            .flex()
                            .items_center()
                            .justify_center()
                            .py(px(6.0))
                            .rounded(px(6.0))
                            .bg(palette.bg)
                            .border_1()
                            .border_color(palette.border)
                            .text_xs()
                            .text_color(palette.text_muted)
                            .hover(|s| s.bg(palette.hover).text_color(palette.text))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.open_local_terminal(window, cx);
                            }))
                            .child("Open Local PTY Terminal without unlocking (⌘T)"),
                    ),
            )
    }

    // -------------------------------------------------------------------------
    // Vault Section Dispatcher
    // -------------------------------------------------------------------------

    pub(crate) fn render_vault_section(
        &self,
        palette: ThemePalette,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        match self.active_section {
            SidebarSection::Hosts => self.render_hosts_section(palette, cx).into_any_element(),
            SidebarSection::Sftp => self.render_sftp_section(palette, cx).into_any_element(),
            SidebarSection::Keychain => self.render_keychain_section(palette, cx).into_any_element(),
            SidebarSection::PortFwd => self.render_port_fwd_section(palette, cx).into_any_element(),
            SidebarSection::Snippets => self.render_snippets_section(palette, cx).into_any_element(),
            SidebarSection::KnownHosts => {
                self.render_known_hosts_section(palette, cx).into_any_element()
            }
            SidebarSection::Settings => self.render_settings_section(palette, cx).into_any_element(),
        }
    }

    // -------------------------------------------------------------------------
    // 1. Hosts Section
    // -------------------------------------------------------------------------

    fn save_new_host(&mut self, cx: &mut Context<Self>) {
        let label = self.host_label_input.read(cx).value().trim().to_string();
        let hostname = self.host_hostname_input.read(cx).value().trim().to_string();
        if label.is_empty() || hostname.is_empty() {
            self.set_banner("Host label and hostname/device are required.", true);
            cx.notify();
            return;
        }

        let port_str = self.host_port_input.read(cx).value().trim().to_string();
        let port = port_str
            .parse::<u16>()
            .ok()
            .or_else(|| self.host_protocol.default_port());

        let username = self.host_username_input.read(cx).value().trim().to_string();
        let password = self.host_password_input.read(cx).value().to_string();
        let key_path = self.host_key_path_input.read(cx).value().trim().to_string();
        let key_passphrase = self
            .host_key_passphrase_input
            .read(cx)
            .value()
            .trim()
            .to_string();

        let is_ssh_key_auth =
            self.host_protocol == Protocol::Ssh && self.host_auth_method == AuthMethod::Key;
        let selected_key_id = if is_ssh_key_auth {
            self.host_selected_key_id
        } else {
            None
        };
        let identity_file = if is_ssh_key_auth && selected_key_id.is_none() {
            if key_path.is_empty() {
                self.set_banner(
                    "Please enter/browse an SSH key file path or select a Vault key.",
                    true,
                );
                cx.notify();
                return;
            }
            Some(key_path)
        } else {
            None
        };

        let tags: Vec<String> = self
            .host_tags_input
            .read(cx)
            .value()
            .split(',')
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .collect();

        let baud = self
            .host_baud_input
            .read(cx)
            .value()
            .trim()
            .parse::<u32>()
            .ok();

        let now = Utc::now().timestamp();
        let host = Host {
            id: Uuid::now_v7(),
            group_id: self.selected_group_filter,
            label: label.clone(),
            protocol: self.host_protocol,
            hostname: Some(hostname),
            port,
            username: if username.is_empty() {
                None
            } else {
                Some(username)
            },
            auth_method: if self.host_protocol == Protocol::Ssh {
                Some(self.host_auth_method)
            } else {
                None
            },
            ssh_key_id: selected_key_id,
            jump_host_id: if self.host_protocol == Protocol::Ssh {
                self.host_selected_jump_id
            } else {
                None
            },
            tags,
            extra_config: HostExtraConfig {
                serial_baud_rate: if self.host_protocol == Protocol::Serial {
                    baud.or(Some(115_200))
                } else {
                    None
                },
                keepalive_secs: Some(30),
                identity_file,
                login_scripts: self.host_login_scripts.clone(),
                ..Default::default()
            },
            last_connected: None,
            created_at: now,
            updated_at: now,
        };

        let secret_opt = if is_ssh_key_auth && selected_key_id.is_none() {
            if key_passphrase.is_empty() {
                None
            } else {
                Some(key_passphrase.as_str())
            }
        } else if password.is_empty() {
            None
        } else {
            Some(password.as_str())
        };

        match self.vault.upsert_host(&host, secret_opt) {
            Ok(()) => {
                self.host_label_input.update(cx, |i, cx| i.clear(cx));
                self.host_hostname_input.update(cx, |i, cx| i.clear(cx));
                self.host_password_input.update(cx, |i, cx| i.clear(cx));
                self.host_key_path_input.update(cx, |i, cx| i.clear(cx));
                self.host_key_passphrase_input.update(cx, |i, cx| i.clear(cx));
                self.host_selected_key_id = None;
                self.host_tags_input.update(cx, |i, cx| i.clear(cx));
                self.clear_login_script_draft(cx);
                self.host_test_status = None;
                self.show_add_host = false;
                self.reload_vault_data();
                self.set_banner(format!("Saved host '{label}'."), false);
            }
            Err(err) => {
                self.set_banner(format!("Failed to save host: {err}"), true);
            }
        }
        cx.notify();
    }

    fn add_login_script_step(&mut self, cx: &mut Context<Self>) {
        let expect = self
            .host_script_expect_input
            .read(cx)
            .value()
            .trim()
            .to_string();
        let send = self.host_script_send_input.read(cx).value().to_string();
        if send.is_empty() {
            self.set_banner("Login script 'Send' command is required.", true);
            cx.notify();
            return;
        }
        self.host_login_scripts.push(LoginScriptStep {
            expect,
            send,
            is_regex: self.host_script_is_regex,
            append_newline: true,
            timeout_secs: 15,
        });
        self.host_script_expect_input
            .update(cx, |i, cx| i.clear(cx));
        self.host_script_send_input.update(cx, |i, cx| i.clear(cx));
        self.host_script_is_regex = false;
        cx.notify();
    }

    fn clear_login_script_draft(&mut self, cx: &mut Context<Self>) {
        self.host_login_scripts.clear();
        self.host_script_expect_input
            .update(cx, |i, cx| i.clear(cx));
        self.host_script_send_input.update(cx, |i, cx| i.clear(cx));
        self.host_script_is_regex = false;
    }

    fn test_new_host_connection(&mut self, cx: &mut Context<Self>) {
        if matches!(self.host_test_status, Some(HostTestStatus::Testing)) {
            return;
        }

        let protocol = self.host_protocol;
        let hostname = self.host_hostname_input.read(cx).value().trim().to_string();
        let port_str = self.host_port_input.read(cx).value().trim().to_string();
        let port = port_str
            .parse::<u16>()
            .ok()
            .or_else(|| protocol.default_port());
        let username = self.host_username_input.read(cx).value().trim().to_string();
        let password = self.host_password_input.read(cx).value().to_string();
        let key_path = self.host_key_path_input.read(cx).value().trim().to_string();
        let key_passphrase = self.host_key_passphrase_input.read(cx).value().to_string();

        match protocol {
            Protocol::Local => {
                self.host_test_status = Some(HostTestStatus::Success(
                    "Local PTY shell is available.".to_string(),
                ));
                cx.notify();
                return;
            }
            Protocol::Serial => {
                if hostname.is_empty() {
                    self.host_test_status = Some(HostTestStatus::Failed(
                        "Serial device path (e.g. /dev/cu.*) is required.".to_string(),
                    ));
                    cx.notify();
                    return;
                }
                match tc_protocols::list_serial_ports() {
                    Ok(ports) => {
                        if let Some(found) = ports.iter().find(|p| p.port_name == hostname) {
                            self.host_test_status = Some(HostTestStatus::Success(format!(
                                "Serial device '{}' is available ({})",
                                found.port_name, found.port_type
                            )));
                        } else {
                            self.host_test_status = Some(HostTestStatus::Failed(format!(
                                "Serial device '{hostname}' not found."
                            )));
                        }
                    }
                    Err(err) => {
                        self.host_test_status = Some(HostTestStatus::Failed(format!(
                            "Failed to enumerate serial ports: {err}"
                        )));
                    }
                }
                cx.notify();
                return;
            }
            Protocol::Telnet => {
                if hostname.is_empty() {
                    self.host_test_status = Some(HostTestStatus::Failed(
                        "Hostname or IP address is required.".to_string(),
                    ));
                    cx.notify();
                    return;
                }
                let port = port.unwrap_or(23);
                self.host_test_status = Some(HostTestStatus::Testing);
                cx.notify();

                let (tx, rx) = flume::bounded::<HostTestStatus>(1);
                self.tokio_rt.spawn(async move {
                    let start = Instant::now();
                    let res = tokio::time::timeout(
                        Duration::from_secs(5),
                        tokio::net::TcpStream::connect((hostname.as_str(), port)),
                    )
                    .await;
                    let status = match res {
                        Ok(Ok(_stream)) => HostTestStatus::Success(format!(
                            "Telnet port {hostname}:{port} reachable ({} ms)",
                            start.elapsed().as_millis()
                        )),
                        Ok(Err(err)) => {
                            HostTestStatus::Failed(format!("Telnet connection failed: {err}"))
                        }
                        Err(_) => HostTestStatus::Failed(format!(
                            "Telnet connection to {hostname}:{port} timed out after 5s."
                        )),
                    };
                    let _ = tx.send(status);
                });

                cx.spawn(async move |this: WeakEntity<Self>, cx| {
                    if let Ok(status) = rx.recv_async().await {
                        let _ = this.update(cx, |shell, cx| {
                            shell.host_test_status = Some(status);
                            cx.notify();
                        });
                    }
                })
                .detach();
                return;
            }
            Protocol::Mosh => {
                if hostname.is_empty() {
                    self.host_test_status = Some(HostTestStatus::Failed(
                        "Hostname or IP address is required.".to_string(),
                    ));
                    cx.notify();
                    return;
                }
                let Some(mosh_bin) =
                    tc_protocols::find_mosh_client().or_else(tc_protocols::find_mosh_cli)
                else {
                    self.host_test_status = Some(HostTestStatus::Failed(
                        "mosh-client not found. Install via Homebrew: brew install mosh"
                            .to_string(),
                    ));
                    cx.notify();
                    return;
                };

                let port = port.unwrap_or(22);
                self.host_test_status = Some(HostTestStatus::Testing);
                cx.notify();

                let (tx, rx) = flume::bounded::<HostTestStatus>(1);
                self.tokio_rt.spawn(async move {
                    let start = Instant::now();
                    let res = tokio::time::timeout(
                        Duration::from_secs(5),
                        tokio::net::TcpStream::connect((hostname.as_str(), port)),
                    )
                    .await;
                    let status = match res {
                        Ok(Ok(_stream)) => HostTestStatus::Success(format!(
                            "Found {} & {hostname}:{port} reachable ({} ms)",
                            mosh_bin.display(),
                            start.elapsed().as_millis()
                        )),
                        Ok(Err(err)) => HostTestStatus::Failed(format!(
                            "Found {} but TCP {hostname}:{port} failed: {err}",
                            mosh_bin.display()
                        )),
                        Err(_) => HostTestStatus::Failed(format!(
                            "TCP check to {hostname}:{port} timed out after 5s."
                        )),
                    };
                    let _ = tx.send(status);
                });

                cx.spawn(async move |this: WeakEntity<Self>, cx| {
                    if let Ok(status) = rx.recv_async().await {
                        let _ = this.update(cx, |shell, cx| {
                            shell.host_test_status = Some(status);
                            cx.notify();
                        });
                    }
                })
                .detach();
                return;
            }
            Protocol::Ssh => {}
        }

        // SSH connection test
        if hostname.is_empty() {
            self.host_test_status = Some(HostTestStatus::Failed(
                "Hostname or IP address is required.".to_string(),
            ));
            cx.notify();
            return;
        }

        let port = port.unwrap_or(22);
        let effective_user = if username.is_empty() {
            default_username()
        } else {
            username
        };

        let auth = match self.host_auth_method {
            AuthMethod::Agent => SshAuth::Agent,
            AuthMethod::Password => {
                if password.is_empty() {
                    self.host_test_status = Some(HostTestStatus::Failed(
                        "Password is required for Password authentication.".to_string(),
                    ));
                    cx.notify();
                    return;
                }
                SshAuth::Password(SecretString::new(password))
            }
            AuthMethod::Key => {
                if let Some(key_id) = self.host_selected_key_id {
                    match self.vault.get_ssh_key_secret(&key_id.to_string()) {
                        Ok((pem, passphrase)) => SshAuth::PrivateKey { pem, passphrase },
                        Err(err) => {
                            self.host_test_status = Some(HostTestStatus::Failed(format!(
                                "Failed to read Vault SSH key: {err}"
                            )));
                            cx.notify();
                            return;
                        }
                    }
                } else if !key_path.is_empty() {
                    let expanded = expand_tilde(&key_path);
                    let raw_pem = match std::fs::read_to_string(&expanded) {
                        Ok(pem) => pem,
                        Err(err) => {
                            self.host_test_status = Some(HostTestStatus::Failed(format!(
                                "Failed to read SSH key '{}': {err}",
                                expanded.display()
                            )));
                            cx.notify();
                            return;
                        }
                    };
                    let passphrase = if key_passphrase.is_empty() {
                        None
                    } else {
                        Some(SecretString::new(key_passphrase))
                    };
                    SshAuth::PrivateKey {
                        pem: SecretString::new(raw_pem),
                        passphrase,
                    }
                } else {
                    self.host_test_status = Some(HostTestStatus::Failed(
                        "Please enter/browse an SSH key file path or select a Vault key."
                            .to_string(),
                    ));
                    cx.notify();
                    return;
                }
            }
            AuthMethod::Interactive => {
                let saved = if password.is_empty() {
                    None
                } else {
                    Some(password)
                };
                SshAuth::KeyboardInteractive {
                    callback: Arc::new(move |req| {
                        let saved = saved.clone();
                        Box::pin(async move {
                            let answers = req
                                .prompts
                                .iter()
                                .map(|_| saved.clone().unwrap_or_default())
                                .collect();
                            Some(answers)
                        })
                    }),
                }
            }
        };

        let mut cfg = SshConnectConfig::new(hostname, port, effective_user, auth)
            .with_keepalive(Some(10))
            .with_host_key_verifier(self.host_key_verifier.clone());

        if let Some(jump_id) = self.host_selected_jump_id {
            match self.vault.get_host(&jump_id.to_string()) {
                Ok(Some(jump_host)) => {
                    match build_ssh_config_for_host(
                        &jump_host,
                        &self.vault,
                        self.host_key_verifier.clone(),
                    ) {
                        Ok(jump_cfg) => {
                            cfg = cfg.with_jump_host(jump_cfg);
                        }
                        Err(err) => {
                            self.host_test_status = Some(HostTestStatus::Failed(format!(
                                "Jump host configuration error: {err}"
                            )));
                            cx.notify();
                            return;
                        }
                    }
                }
                Ok(None) => {
                    self.host_test_status = Some(HostTestStatus::Failed(
                        "Selected jump host not found in vault.".to_string(),
                    ));
                    cx.notify();
                    return;
                }
                Err(err) => {
                    self.host_test_status = Some(HostTestStatus::Failed(format!(
                        "Failed to load jump host: {err}"
                    )));
                    cx.notify();
                    return;
                }
            }
        }

        self.host_test_status = Some(HostTestStatus::Testing);
        cx.notify();

        let (tx, rx) = flume::bounded::<HostTestStatus>(1);
        self.tokio_rt.spawn(async move {
            let start = Instant::now();
            let res = tokio::time::timeout(
                Duration::from_secs(10),
                SshConnection::connect(cfg),
            )
            .await;
            let status = match res {
                Ok(Ok(conn)) => {
                    let ms = start.elapsed().as_millis();
                    let _ = conn.disconnect().await;
                    HostTestStatus::Success(format!("SSH connected successfully ({ms} ms)"))
                }
                Ok(Err(err)) => HostTestStatus::Failed(format!("SSH connection failed: {err}")),
                Err(_) => HostTestStatus::Failed("SSH connection timed out after 10s.".to_string()),
            };
            let _ = tx.send(status);
        });

        cx.spawn(async move |this: WeakEntity<Self>, cx| {
            if let Ok(status) = rx.recv_async().await {
                let _ = this.update(cx, |shell, cx| {
                    shell.host_test_status = Some(status);
                    cx.notify();
                });
            }
        })
        .detach();
    }

    fn import_ssh_config(&mut self, cx: &mut Context<Self>) {
        let imported = match load_default_ssh_config() {
            Ok(list) => list,
            Err(err) => {
                self.set_banner(format!("Could not read ~/.ssh/config: {err}"), true);
                cx.notify();
                return;
            }
        };
        if imported.is_empty() {
            self.set_banner("No hosts found in ~/.ssh/config.", false);
            cx.notify();
            return;
        }

        let now = Utc::now().timestamp();
        let mut count = 0usize;
        for item in imported {
            let identity_file = item.identity_file.filter(|s| !s.trim().is_empty());
            let auth_method = if identity_file.is_some() {
                AuthMethod::Key
            } else {
                AuthMethod::Agent
            };
            let host = Host {
                id: Uuid::now_v7(),
                group_id: None,
                label: item.alias.clone(),
                protocol: Protocol::Ssh,
                hostname: item.hostname.or(Some(item.alias)),
                port: item.port.or(Some(22)),
                username: item.user,
                auth_method: Some(auth_method),
                ssh_key_id: None,
                jump_host_id: None,
                tags: vec!["ssh-config".to_string()],
                extra_config: HostExtraConfig {
                    keepalive_secs: Some(30),
                    identity_file,
                    ..Default::default()
                },
                last_connected: None,
                created_at: now,
                updated_at: now,
            };
            if self.vault.upsert_host(&host, None).is_ok() {
                count += 1;
            }
        }
        self.reload_vault_data();
        self.set_banner(format!("Imported {count} host(s) from ~/.ssh/config."), false);
        cx.notify();
    }

    fn render_hosts_section(
        &self,
        palette: ThemePalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let filtered_hosts: Vec<Host> = self
            .hosts
            .iter()
            .filter(|h| {
                self.selected_group_filter
                    .map(|gid| h.group_id == Some(gid))
                    .unwrap_or(true)
            })
            .cloned()
            .collect();

        let ssh_hosts_for_jump: Vec<(Uuid, String)> = self
            .hosts
            .iter()
            .filter(|h| h.protocol == Protocol::Ssh)
            .map(|h| (h.id, h.label.clone()))
            .collect();

        div()
            .id("hosts-scroll")
            .flex()
            .flex_col()
            .flex_1()
            .h_full()
            .overflow_y_scroll()
            .p(px(24.0))
            .gap(px(16.0))
            // Header + toolbar
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .child(div().text_xl().text_color(palette.text).child("Hosts"))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(palette.text_muted)
                                    .child(format!("{} saved host(s)", filtered_hosts.len())),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .id("btn-add-host")
                                    .px(px(12.0))
                                    .py(px(6.0))
                                    .rounded(px(6.0))
                                    .bg(palette.accent)
                                    .text_xs()
                                    .text_color(gpui::rgb(0xffffff))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.show_add_host = !this.show_add_host;
                                        this.host_test_status = None;
                                        cx.notify();
                                    }))
                                    .child("+ Add Host"),
                            )
                            .child(
                                div()
                                    .id("btn-import-ssh-config")
                                    .px(px(12.0))
                                    .py(px(6.0))
                                    .rounded(px(6.0))
                                    .bg(palette.surface)
                                    .border_1()
                                    .border_color(palette.border)
                                    .text_xs()
                                    .text_color(palette.text)
                                    .hover(|s| s.bg(palette.hover))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.import_ssh_config(cx);
                                    }))
                                    .child("Import ~/.ssh/config"),
                            )
                            .child(
                                div()
                                    .id("btn-local-terminal")
                                    .px(px(12.0))
                                    .py(px(6.0))
                                    .rounded(px(6.0))
                                    .bg(palette.surface)
                                    .border_1()
                                    .border_color(palette.border)
                                    .text_xs()
                                    .text_color(palette.text)
                                    .hover(|s| s.bg(palette.hover))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.open_local_terminal(window, cx);
                                    }))
                                    .child("Local Terminal"),
                            ),
                    ),
            )
            // Group filter pills
            .when(!self.groups.is_empty(), |el| {
                el.child(
                    div()
                        .flex()
                        .flex_row()
                        .flex_wrap()
                        .gap(px(6.0))
                        .child(
                            div()
                                .id("group-filter-all")
                                .px(px(10.0))
                                .py(px(4.0))
                                .rounded(px(12.0))
                                .text_xs()
                                .bg(if self.selected_group_filter.is_none() {
                                    palette.accent_soft
                                } else {
                                    palette.surface
                                })
                                .text_color(if self.selected_group_filter.is_none() {
                                    palette.accent
                                } else {
                                    palette.text_muted
                                })
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.selected_group_filter = None;
                                    cx.notify();
                                }))
                                .child("All"),
                        )
                        .children(self.groups.iter().enumerate().map(|(idx, grp)| {
                            let gid = grp.id;
                            let active = self.selected_group_filter == Some(gid);
                            div()
                                .id(("group-filter", idx))
                                .px(px(10.0))
                                .py(px(4.0))
                                .rounded(px(12.0))
                                .text_xs()
                                .bg(if active {
                                    palette.accent_soft
                                } else {
                                    palette.surface
                                })
                                .text_color(if active {
                                    palette.accent
                                } else {
                                    palette.text_muted
                                })
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.selected_group_filter = Some(gid);
                                    cx.notify();
                                }))
                                .child(grp.name.clone())
                        })),
                )
            })
            // Inline Add Host form
            .when(self.show_add_host, |el| {
                let protocols = [
                    Protocol::Ssh,
                    Protocol::Mosh,
                    Protocol::Serial,
                    Protocol::Telnet,
                ];
                let auths = [AuthMethod::Agent, AuthMethod::Password, AuthMethod::Key];

                el.child(
                    div()
                        .flex()
                        .flex_col()
                        .p(px(16.0))
                        .gap(px(10.0))
                        .rounded(px(8.0))
                        .bg(palette.surface)
                        .border_1()
                        .border_color(palette.border)
                        .child(div().text_sm().text_color(palette.text).child("New Host"))
                        // Protocol selector
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .gap(px(6.0))
                                .children(protocols.into_iter().enumerate().map(|(i, proto)| {
                                    let active = self.host_protocol == proto;
                                    div()
                                        .id(("add-host-proto", i))
                                        .px(px(10.0))
                                        .py(px(4.0))
                                        .rounded(px(5.0))
                                        .text_xs()
                                        .bg(if active {
                                            palette.accent
                                        } else {
                                            palette.bg
                                        })
                                        .text_color(if active {
                                            gpui::rgb(0xffffff).into()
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
                        )
                        // Label + Hostname
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .gap(px(8.0))
                                .child(div().flex_1().child(self.host_label_input.clone()))
                                .child(div().flex_1().child(self.host_hostname_input.clone())),
                        )
                        // Serial ports quick picker
                        .when(self.host_protocol == Protocol::Serial, |el| {
                            el.child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(px(6.0))
                                    .child(div().w(px(220.0)).child(self.host_baud_input.clone()))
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
                                                        .id(("serial-port-pick", idx))
                                                        .px(px(8.0))
                                                        .py(px(3.0))
                                                        .rounded(px(4.0))
                                                        .bg(palette.bg)
                                                        .border_1()
                                                        .border_color(palette.border)
                                                        .text_xs()
                                                        .text_color(palette.accent)
                                                        .cursor_pointer()
                                                        .on_click(cx.listener(
                                                            move |this, _, _, cx| {
                                                                this.host_hostname_input.update(
                                                                    cx,
                                                                    |inp, cx| {
                                                                        inp.set_value(
                                                                            name.clone(),
                                                                            cx,
                                                                        )
                                                                    },
                                                                );
                                                                cx.notify();
                                                            },
                                                        ))
                                                        .child(format!(
                                                            "{} ({})",
                                                            sp.port_name, sp.port_type
                                                        ))
                                                },
                                            )),
                                    ),
                            )
                        })
                        // Port + Username (non-Serial)
                        .when(self.host_protocol != Protocol::Serial, |el| {
                            el.child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .gap(px(8.0))
                                    .child(div().w(px(140.0)).child(self.host_port_input.clone()))
                                    .child(div().flex_1().child(self.host_username_input.clone())),
                            )
                        })
                        // SSH Auth options & Jump Host
                        .when(self.host_protocol == Protocol::Ssh, |el| {
                            el.child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(palette.text_muted)
                                            .child("Auth:"),
                                    )
                                    .children(auths.into_iter().enumerate().map(|(i, am)| {
                                        let active = self.host_auth_method == am;
                                        div()
                                            .id(("add-host-auth", i))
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
                                                palette.text_muted
                                            })
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.host_auth_method = am;
                                                cx.notify();
                                            }))
                                            .child(am.label())
                                    })),
                            )
                            .when(self.host_auth_method == AuthMethod::Password, |el| {
                                el.child(self.host_password_input.clone())
                            })
                            .when(self.host_auth_method == AuthMethod::Key, |el| {
                                el.child(
                                    div()
                                        .flex()
                                        .flex_col()
                                        .gap(px(8.0))
                                        .child(
                                            div()
                                                .flex()
                                                .flex_row()
                                                .items_center()
                                                .gap(px(8.0))
                                                .child(
                                                    div()
                                                        .flex_1()
                                                        .child(self.host_key_path_input.clone()),
                                                )
                                                .child(
                                                    div()
                                                        .id("browse-ssh-key-btn")
                                                        .px(px(12.0))
                                                        .py(px(7.0))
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
                                                                        "Select SSH Private Key"
                                                                            .into(),
                                                                    ),
                                                                },
                                                            );
                                                            cx.spawn(async move |this: WeakEntity<Self>, cx| {
                                                                if let Ok(Ok(Some(paths))) = rx.await {
                                                                    if let Some(path) = paths.into_iter().next() {
                                                                        let path_str = path.to_string_lossy().into_owned();
                                                                        let _ = this.update(cx, |shell, cx| {
                                                                            shell.host_key_path_input.update(cx, |inp, cx| {
                                                                                inp.set_value(path_str, cx);
                                                                            });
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
                                        )
                                        .when(self.host_selected_key_id.is_none(), |el| {
                                            el.child(self.host_key_passphrase_input.clone())
                                        })
                                        .when(!self.ssh_keys.is_empty(), |el| {
                                            el.child(
                                                div()
                                                    .flex()
                                                    .flex_row()
                                                    .flex_wrap()
                                                    .items_center()
                                                    .gap(px(6.0))
                                                    .child(
                                                        div()
                                                            .text_xs()
                                                            .text_color(palette.text_muted)
                                                            .child("Or Vault Keychain:"),
                                                    )
                                                    .children(self.ssh_keys.iter().enumerate().map(
                                                        |(idx, k)| {
                                                            let kid = k.id;
                                                            let active =
                                                                self.host_selected_key_id
                                                                    == Some(kid);
                                                            div()
                                                                .id(("pick-ssh-key", idx))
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
                                                                        this.host_selected_key_id =
                                                                            Some(kid);
                                                                        this.host_key_path_input
                                                                            .update(cx, |inp, cx| {
                                                                                inp.clear(cx);
                                                                            });
                                                                        cx.notify();
                                                                    },
                                                                ))
                                                                .child(k.name.clone())
                                                        },
                                                    )),
                                            )
                                        }),
                                )
                            })
                            .when(!ssh_hosts_for_jump.is_empty(), |el| {
                                el.child(
                                    div()
                                        .flex()
                                        .flex_row()
                                        .flex_wrap()
                                        .items_center()
                                        .gap(px(6.0))
                                        .child(
                                            div()
                                                .text_xs()
                                                .text_color(palette.text_muted)
                                                .child("Jump Host:"),
                                        )
                                        .child(
                                            div()
                                                .id("jump-host-none")
                                                .px(px(8.0))
                                                .py(px(3.0))
                                                .rounded(px(4.0))
                                                .text_xs()
                                                .bg(if self.host_selected_jump_id.is_none() {
                                                    palette.accent_soft
                                                } else {
                                                    palette.bg
                                                })
                                                .text_color(palette.text)
                                                .cursor_pointer()
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    this.host_selected_jump_id = None;
                                                    cx.notify();
                                                }))
                                                .child("None"),
                                        )
                                        .children(ssh_hosts_for_jump.into_iter().enumerate().map(
                                            |(idx, (hid, hlabel))| {
                                                let active =
                                                    self.host_selected_jump_id == Some(hid);
                                                div()
                                                    .id(("jump-host-pick", idx))
                                                    .px(px(8.0))
                                                    .py(px(3.0))
                                                    .rounded(px(4.0))
                                                    .text_xs()
                                                    .bg(if active {
                                                        palette.accent_soft
                                                    } else {
                                                        palette.bg
                                                    })
                                                    .text_color(palette.text)
                                                    .cursor_pointer()
                                                    .on_click(cx.listener(move |this, _, _, cx| {
                                                        this.host_selected_jump_id = Some(hid);
                                                        cx.notify();
                                                    }))
                                                    .child(hlabel)
                                            },
                                        )),
                                )
                            })
                        })
                        .child(self.host_tags_input.clone())
                        // Login Scripts (Expect -> Send) for SSH, Telnet, Serial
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
                                                .text_color(palette.text_muted)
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
                                                                    .gap(px(8.0))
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
                                                                                "remove-login-step",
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
                                                .flex_row()
                                                .items_center()
                                                .gap(px(6.0))
                                                .child(
                                                    div()
                                                        .flex_1()
                                                        .child(self.host_script_expect_input.clone()),
                                                )
                                                .child(
                                                    div()
                                                        .flex_1()
                                                        .child(self.host_script_send_input.clone()),
                                                )
                                                .child(
                                                    div()
                                                        .id("host-script-regex-toggle")
                                                        .px(px(8.0))
                                                        .py(px(6.0))
                                                        .rounded(px(5.0))
                                                        .border_1()
                                                        .border_color(if self.host_script_is_regex {
                                                            palette.accent
                                                        } else {
                                                            palette.border
                                                        })
                                                        .bg(if self.host_script_is_regex {
                                                            palette.accent_soft
                                                        } else {
                                                            palette.surface
                                                        })
                                                        .text_xs()
                                                        .text_color(if self.host_script_is_regex {
                                                            palette.accent
                                                        } else {
                                                            palette.text_muted
                                                        })
                                                        .cursor_pointer()
                                                        .on_click(cx.listener(|this, _, _, cx| {
                                                            this.host_script_is_regex =
                                                                !this.host_script_is_regex;
                                                            cx.notify();
                                                        }))
                                                        .child("Regex"),
                                                )
                                                .child(
                                                    div()
                                                        .id("host-script-add-step")
                                                        .px(px(10.0))
                                                        .py(px(6.0))
                                                        .rounded(px(5.0))
                                                        .bg(palette.accent)
                                                        .text_xs()
                                                        .text_color(gpui::rgb(0xffffff))
                                                        .cursor_pointer()
                                                        .on_click(cx.listener(|this, _, _, cx| {
                                                            this.add_login_script_step(cx);
                                                        }))
                                                        .child("+ Add Step"),
                                                ),
                                        ),
                                )
                            },
                        )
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
                        .child({
                            let is_testing = matches!(
                                self.host_test_status,
                                Some(HostTestStatus::Testing)
                            );
                            div()
                                .flex()
                                .flex_row()
                                .justify_end()
                                .gap(px(8.0))
                                .child(
                                    div()
                                        .id("test-add-host")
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
                                        .id("cancel-add-host")
                                        .px(px(12.0))
                                        .py(px(6.0))
                                        .rounded(px(6.0))
                                        .bg(palette.bg)
                                        .border_1()
                                        .border_color(palette.border)
                                        .text_xs()
                                        .text_color(palette.text_muted)
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.host_key_path_input
                                                .update(cx, |i, cx| i.clear(cx));
                                            this.host_key_passphrase_input
                                                .update(cx, |i, cx| i.clear(cx));
                                            this.host_selected_key_id = None;
                                            this.clear_login_script_draft(cx);
                                            this.host_test_status = None;
                                            this.show_add_host = false;
                                            cx.notify();
                                        }))
                                        .child("Cancel"),
                                )
                                .child(
                                    div()
                                        .id("save-add-host")
                                        .px(px(14.0))
                                        .py(px(6.0))
                                        .rounded(px(6.0))
                                        .bg(palette.accent)
                                        .text_xs()
                                        .text_color(gpui::rgb(0xffffff))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.save_new_host(cx);
                                        }))
                                        .child("Save Host"),
                                )
                        }),
                )
            })
            // Host cards list
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(8.0))
                    .when(filtered_hosts.is_empty(), |el| {
                        el.child(
                            div()
                                .p(px(20.0))
                                .rounded(px(8.0))
                                .bg(palette.surface)
                                .border_1()
                                .border_color(palette.border)
                                .text_sm()
                                .text_color(palette.text_muted)
                                .child("No hosts yet. Click '+ Add Host' or 'Import ~/.ssh/config' to get started."),
                        )
                    })
                    .children(filtered_hosts.into_iter().enumerate().map(|(idx, host)| {
                        let host_for_conn = host.clone();
                        let host_for_sftp = host.clone();
                        let host_id = host.id.to_string();
                        let is_ssh = host.protocol == Protocol::Ssh;
                        let addr = match host.protocol {
                            Protocol::Serial => format!(
                                "{} @ {} baud",
                                host.hostname.as_deref().unwrap_or("—"),
                                host.extra_config.serial_baud_rate.unwrap_or(115_200)
                            ),
                            _ => format!(
                                "{}@{}:{}",
                                host.username.as_deref().unwrap_or("—"),
                                host.hostname.as_deref().unwrap_or("—"),
                                host.port
                                    .map(|p| p.to_string())
                                    .unwrap_or_else(|| "—".to_string())
                            ),
                        };

                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .p(px(14.0))
                            .rounded(px(8.0))
                            .bg(palette.surface)
                            .border_1()
                            .border_color(palette.border)
                            .gap(px(12.0))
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
                                            .gap(px(8.0))
                                            .child(
                                                div()
                                                    .text_sm()
                                                    .text_color(palette.text)
                                                    .child(host.label.clone()),
                                            )
                                            .child(
                                                div()
                                                    .px(px(6.0))
                                                    .py(px(1.0))
                                                    .rounded(px(4.0))
                                                    .bg(palette.accent_soft)
                                                    .text_xs()
                                                    .text_color(palette.accent)
                                                    .child(host.protocol.label()),
                                            )
                                            .when_some(
                                                host.extra_config
                                                    .identity_file
                                                    .as_deref()
                                                    .map(str::trim)
                                                    .filter(|s| !s.is_empty())
                                                    .map(|raw| {
                                                        std::path::Path::new(raw)
                                                            .file_name()
                                                            .and_then(|n| n.to_str())
                                                            .unwrap_or(raw)
                                                            .to_string()
                                                    }),
                                                |el, key_name| {
                                                    el.child(
                                                        div()
                                                            .px(px(6.0))
                                                            .py(px(1.0))
                                                            .rounded(px(4.0))
                                                            .bg(palette.bg)
                                                            .border_1()
                                                            .border_color(palette.border)
                                                            .text_xs()
                                                            .text_color(palette.text_muted)
                                                            .child(format!("key: {key_name}")),
                                                    )
                                                },
                                            )
                                            .when(!host.extra_config.login_scripts.is_empty(), |el| {
                                                el.child(
                                                    div()
                                                        .px(px(6.0))
                                                        .py(px(1.0))
                                                        .rounded(px(4.0))
                                                        .bg(palette.bg)
                                                        .border_1()
                                                        .border_color(palette.border)
                                                        .text_xs()
                                                        .text_color(palette.text_muted)
                                                        .child(format!(
                                                            "scripts: {}",
                                                            host.extra_config.login_scripts.len()
                                                        )),
                                                )
                                            })
                                            .children(host.tags.iter().map(|t| {
                                                div()
                                                    .px(px(6.0))
                                                    .py(px(1.0))
                                                    .rounded(px(4.0))
                                                    .bg(palette.bg)
                                                    .border_1()
                                                    .border_color(palette.border)
                                                    .text_xs()
                                                    .text_color(palette.text_muted)
                                                    .child(t.clone())
                                            })),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(palette.text_muted)
                                            .child(addr),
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
                                            .id(("host-connect", idx))
                                            .px(px(10.0))
                                            .py(px(5.0))
                                            .rounded(px(5.0))
                                            .bg(palette.accent)
                                            .text_xs()
                                            .text_color(gpui::rgb(0xffffff))
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.connect_host(host_for_conn.clone(), cx);
                                            }))
                                            .child("Connect"),
                                    )
                                    .when(is_ssh, |el| {
                                        el.child(
                                            div()
                                                .id(("host-sftp", idx))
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
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.open_sftp_tab(
                                                        Some(host_for_sftp.clone()),
                                                        cx,
                                                    );
                                                }))
                                                .child("SFTP"),
                                        )
                                    })
                                    .child(
                                        div()
                                            .id(("host-delete", idx))
                                            .px(px(8.0))
                                            .py(px(5.0))
                                            .rounded(px(5.0))
                                            .bg(palette.danger_soft)
                                            .text_xs()
                                            .text_color(palette.danger)
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                let _ = this.vault.delete_host(&host_id);
                                                this.reload_vault_data();
                                                cx.notify();
                                            }))
                                            .child("Delete"),
                                    ),
                            )
                    })),
            )
    }

    // -------------------------------------------------------------------------
    // 2. SFTP Section
    // -------------------------------------------------------------------------

    fn render_sftp_section(
        &self,
        palette: ThemePalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let ssh_hosts: Vec<Host> = self
            .hosts
            .iter()
            .filter(|h| h.protocol == Protocol::Ssh)
            .cloned()
            .collect();

        div()
            .id("sftp-section-scroll")
            .flex()
            .flex_col()
            .flex_1()
            .h_full()
            .overflow_y_scroll()
            .p(px(24.0))
            .gap(px(16.0))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(4.0))
                            .child(
                                div()
                                    .text_xl()
                                    .text_color(palette.text)
                                    .child("Dual-Pane SFTP"),
                            )
                            .child(
                                div().text_xs().text_color(palette.text_muted).child(
                                    "Transfer files Local ↔ Remote or Remote ↔ Remote with a live transfer queue.",
                                ),
                            ),
                    )
                    .child(
                        div()
                            .id("launch-sftp-tab")
                            .px(px(14.0))
                            .py(px(7.0))
                            .rounded(px(6.0))
                            .bg(palette.accent)
                            .text_xs()
                            .text_color(gpui::rgb(0xffffff))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.open_sftp_tab(None, cx);
                            }))
                            .child("+ New Dual-Pane SFTP Tab"),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(8.0))
                    .child(
                        div()
                            .text_sm()
                            .text_color(palette.text_muted)
                            .child("Quick-Launch SFTP for SSH Hosts"),
                    )
                    .when(ssh_hosts.is_empty(), |el| {
                        el.child(
                            div()
                                .p(px(16.0))
                                .rounded(px(8.0))
                                .bg(palette.surface)
                                .border_1()
                                .border_color(palette.border)
                                .text_xs()
                                .text_color(palette.text_muted)
                                .child("Add an SSH host in the Hosts section to quick-launch SFTP."),
                        )
                    })
                    .children(ssh_hosts.into_iter().enumerate().map(|(idx, host)| {
                        let label = host.label.clone();
                        let sub = format!(
                            "{}@{}:{}",
                            host.username.as_deref().unwrap_or("user"),
                            host.hostname.as_deref().unwrap_or(""),
                            host.port.unwrap_or(22)
                        );
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .p(px(12.0))
                            .rounded(px(8.0))
                            .bg(palette.surface)
                            .border_1()
                            .border_color(palette.border)
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(px(2.0))
                                    .child(div().text_sm().text_color(palette.text).child(label))
                                    .child(
                                        div().text_xs().text_color(palette.text_muted).child(sub),
                                    ),
                            )
                            .child(
                                div()
                                    .id(("quick-sftp-host", idx))
                                    .px(px(10.0))
                                    .py(px(5.0))
                                    .rounded(px(5.0))
                                    .bg(palette.accent)
                                    .text_xs()
                                    .text_color(gpui::rgb(0xffffff))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.open_sftp_tab(Some(host.clone()), cx);
                                    }))
                                    .child("Open SFTP"),
                            )
                    })),
            )
    }

    // -------------------------------------------------------------------------
    // 3. Keychain Section
    // -------------------------------------------------------------------------

    fn generate_ed25519_key(&mut self, cx: &mut Context<Self>) {
        let idx = self.ssh_keys.len() + 1;
        let name = format!("ed25519-key-{idx}");
        let comment = format!("{name}@sunterm");
        match generate_ed25519_keypair(&comment) {
            Ok((pub_openssh, priv_pem, fingerprint)) => {
                let now = Utc::now().timestamp();
                let meta = SshKeyMeta {
                    id: Uuid::now_v7(),
                    name: name.clone(),
                    key_type: "ed25519".to_string(),
                    public_key: pub_openssh,
                    fingerprint,
                    has_passphrase: false,
                    created_at: now,
                    updated_at: now,
                };
                match self.vault.save_ssh_key(&meta, &priv_pem, None) {
                    Ok(()) => {
                        self.reload_vault_data();
                        self.set_banner(format!("Generated and saved Ed25519 key '{name}'."), false);
                    }
                    Err(err) => {
                        self.set_banner(format!("Failed to save key: {err}"), true);
                    }
                }
            }
            Err(err) => {
                self.set_banner(format!("Key generation failed: {err}"), true);
            }
        }
        cx.notify();
    }

    fn import_pem_key(&mut self, cx: &mut Context<Self>) {
        let name = self.key_name_input.read(cx).value().trim().to_string();
        let pem = self.key_pem_input.read(cx).value().trim().to_string();
        let pass = self.key_passphrase_input.read(cx).value().to_string();
        if name.is_empty() || pem.is_empty() {
            self.set_banner("Key name and PEM private key are required.", true);
            cx.notify();
            return;
        }
        let pass_opt = if pass.is_empty() {
            None
        } else {
            Some(pass.as_str())
        };
        let fingerprint = match compute_private_key_fingerprint(&pem, pass_opt) {
            Ok(fp) => fp,
            Err(err) => {
                self.set_banner(format!("Invalid private key: {err}"), true);
                cx.notify();
                return;
            }
        };
        let now = Utc::now().timestamp();
        let meta = SshKeyMeta {
            id: Uuid::now_v7(),
            name: name.clone(),
            key_type: "pem".to_string(),
            public_key: String::new(),
            fingerprint,
            has_passphrase: pass_opt.is_some(),
            created_at: now,
            updated_at: now,
        };
        match self.vault.save_ssh_key(&meta, &pem, pass_opt) {
            Ok(()) => {
                self.key_name_input.update(cx, |i, cx| i.clear(cx));
                self.key_pem_input.update(cx, |i, cx| i.clear(cx));
                self.key_passphrase_input.update(cx, |i, cx| i.clear(cx));
                self.show_import_key = false;
                self.reload_vault_data();
                self.set_banner(format!("Imported SSH key '{name}'."), false);
            }
            Err(err) => {
                self.set_banner(format!("Failed to save key: {err}"), true);
            }
        }
        cx.notify();
    }

    fn render_keychain_section(
        &self,
        palette: ThemePalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        div()
            .id("keychain-scroll")
            .flex()
            .flex_col()
            .flex_1()
            .h_full()
            .overflow_y_scroll()
            .p(px(24.0))
            .gap(px(16.0))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .child(div().text_xl().text_color(palette.text).child("SSH Keychain"))
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .id("btn-gen-ed25519")
                                    .px(px(12.0))
                                    .py(px(6.0))
                                    .rounded(px(6.0))
                                    .bg(palette.accent)
                                    .text_xs()
                                    .text_color(gpui::rgb(0xffffff))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.generate_ed25519_key(cx);
                                    }))
                                    .child("Generate Ed25519 Key"),
                            )
                            .child(
                                div()
                                    .id("btn-import-pem")
                                    .px(px(12.0))
                                    .py(px(6.0))
                                    .rounded(px(6.0))
                                    .bg(palette.surface)
                                    .border_1()
                                    .border_color(palette.border)
                                    .text_xs()
                                    .text_color(palette.text)
                                    .hover(|s| s.bg(palette.hover))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.show_import_key = !this.show_import_key;
                                        cx.notify();
                                    }))
                                    .child("+ Import PEM Key"),
                            ),
                    ),
            )
            .when(self.show_import_key, |el| {
                el.child(
                    div()
                        .flex()
                        .flex_col()
                        .p(px(14.0))
                        .gap(px(8.0))
                        .rounded(px(8.0))
                        .bg(palette.surface)
                        .border_1()
                        .border_color(palette.border)
                        .child(self.key_name_input.clone())
                        .child(self.key_pem_input.clone())
                        .child(self.key_passphrase_input.clone())
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .justify_end()
                                .gap(px(8.0))
                                .child(
                                    div()
                                        .id("save-import-key")
                                        .px(px(12.0))
                                        .py(px(6.0))
                                        .rounded(px(5.0))
                                        .bg(palette.accent)
                                        .text_xs()
                                        .text_color(gpui::rgb(0xffffff))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.import_pem_key(cx);
                                        }))
                                        .child("Save Key"),
                                ),
                        ),
                )
            })
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(8.0))
                    .when(self.ssh_keys.is_empty(), |el| {
                        el.child(
                            div()
                                .p(px(18.0))
                                .rounded(px(8.0))
                                .bg(palette.surface)
                                .border_1()
                                .border_color(palette.border)
                                .text_xs()
                                .text_color(palette.text_muted)
                                .child("No SSH keys stored in Vault. Generate an Ed25519 key or import a PEM key."),
                        )
                    })
                    .children(self.ssh_keys.iter().enumerate().map(|(idx, key)| {
                        let key_id = key.id.to_string();
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .p(px(12.0))
                            .rounded(px(8.0))
                            .bg(palette.surface)
                            .border_1()
                            .border_color(palette.border)
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(px(3.0))
                                    .child(
                                        div()
                                            .flex()
                                            .flex_row()
                                            .items_center()
                                            .gap(px(8.0))
                                            .child(
                                                div()
                                                    .text_sm()
                                                    .text_color(palette.text)
                                                    .child(key.name.clone()),
                                            )
                                            .child(
                                                div()
                                                    .px(px(6.0))
                                                    .py(px(1.0))
                                                    .rounded(px(4.0))
                                                    .bg(palette.accent_soft)
                                                    .text_xs()
                                                    .text_color(palette.accent)
                                                    .child(key.key_type.clone()),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(palette.text_muted)
                                            .child(key.fingerprint.clone()),
                                    ),
                            )
                            .child(
                                div()
                                    .id(("delete-ssh-key", idx))
                                    .px(px(8.0))
                                    .py(px(5.0))
                                    .rounded(px(5.0))
                                    .bg(palette.danger_soft)
                                    .text_xs()
                                    .text_color(palette.danger)
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let _ = this.vault.delete_ssh_key(&key_id);
                                        this.reload_vault_data();
                                        cx.notify();
                                    }))
                                    .child("Delete"),
                            )
                    })),
            )
    }

    // -------------------------------------------------------------------------
    // 4. Port Forwarding Section
    // -------------------------------------------------------------------------

    fn save_port_forward(&mut self, cx: &mut Context<Self>) {
        let label = self.pf_label_input.read(cx).value().trim().to_string();
        let bind_address = self.pf_bind_addr_input.read(cx).value().trim().to_string();
        let bind_port = self
            .pf_bind_port_input
            .read(cx)
            .value()
            .trim()
            .parse::<u16>()
            .ok();
        let Some(host_id) = self.pf_host_id else {
            self.set_banner("Please select an SSH host for the port forward.", true);
            cx.notify();
            return;
        };
        let Some(bind_port) = bind_port else {
            self.set_banner("Bind port must be a valid port number (1-65535).", true);
            cx.notify();
            return;
        };
        let (target_host, target_port) = if self.pf_type == ForwardType::Dynamic {
            (None, None)
        } else {
            let th = self.pf_target_host_input.read(cx).value().trim().to_string();
            let tp = self
                .pf_target_port_input
                .read(cx)
                .value()
                .trim()
                .parse::<u16>()
                .ok();
            if th.is_empty() || tp.is_none() {
                self.set_banner("Target host and target port are required for -L/-R.", true);
                cx.notify();
                return;
            }
            (Some(th), tp)
        };

        let now = Utc::now().timestamp();
        let rule = PortForwardRule {
            id: Uuid::now_v7(),
            label: if label.is_empty() {
                format!("{} :{}", self.pf_type.label(), bind_port)
            } else {
                label
            },
            host_id,
            forward_type: self.pf_type,
            bind_address: if bind_address.is_empty() {
                "127.0.0.1".to_string()
            } else {
                bind_address
            },
            bind_port,
            target_host,
            target_port,
            auto_start: false,
            created_at: now,
            updated_at: now,
        };

        match self.vault.upsert_port_forward(&rule) {
            Ok(()) => {
                self.pf_label_input.update(cx, |i, cx| i.clear(cx));
                self.pf_bind_port_input.update(cx, |i, cx| i.clear(cx));
                self.pf_target_port_input.update(cx, |i, cx| i.clear(cx));
                self.show_add_pf = false;
                self.reload_vault_data();
                self.set_banner("Saved port forwarding rule.", false);
            }
            Err(err) => self.set_banner(format!("Failed to save rule: {err}"), true),
        }
        cx.notify();
    }

    fn start_port_forward(&mut self, rule: PortForwardRule, cx: &mut Context<Self>) {
        let Some(host) = self.hosts.iter().find(|h| h.id == rule.host_id).cloned() else {
            self.set_banner("Target SSH host for tunnel not found.", true);
            cx.notify();
            return;
        };
        let cfg = match build_ssh_config_for_host(&host, &self.vault, self.host_key_verifier.clone())
        {
            Ok(c) => c,
            Err(err) => {
                self.set_banner(err, true);
                cx.notify();
                return;
            }
        };

        let mgr = self.forward_manager.clone();
        let ssh_pool = self.ssh_pool.clone();
        let host_id = host.id;
        let rule_id = rule.id;
        let label = rule.label.clone();
        self.set_banner(format!("Starting tunnel '{label}'..."), false);
        cx.notify();

        let (tx, rx) = flume::bounded(1);
        self.tokio_rt.spawn(async move {
            let res = async {
                let conn = ssh_pool
                    .get_or_connect(host_id, cfg)
                    .await
                    .map_err(|e| format!("SSH connect failed: {e}"))?;
                mgr.start_rule(&rule, conn.clone())
                    .await
                    .map_err(|e| format!("Tunnel start failed: {e}"))?;
                Ok::<Arc<SshConnection>, String>(conn)
            }
            .await;
            let _ = tx.send(res);
        });

        cx.spawn(async move |this: WeakEntity<Self>, cx| {
            if let Ok(res) = rx.recv_async().await {
                let _ = this.update(cx, |shell, cx| {
                    match res {
                        Ok(conn) => {
                            shell.tunnel_ssh_conns.insert(rule_id, conn);
                            shell.set_banner(format!("Tunnel '{label}' is active."), false);
                        }
                        Err(err) => shell.set_banner(err, true),
                    }
                    cx.notify();
                });
            }
        })
        .detach();
    }

    fn stop_port_forward(&mut self, rule_id: Uuid, cx: &mut Context<Self>) {
        let _ = self.forward_manager.stop(rule_id);
        self.tunnel_ssh_conns.remove(&rule_id);
        cx.notify();
    }

    fn render_port_fwd_section(
        &self,
        palette: ThemePalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let ssh_hosts: Vec<Host> = self
            .hosts
            .iter()
            .filter(|h| h.protocol == Protocol::Ssh)
            .cloned()
            .collect();

        div()
            .id("port-fwd-scroll")
            .flex()
            .flex_col()
            .flex_1()
            .h_full()
            .overflow_y_scroll()
            .p(px(24.0))
            .gap(px(16.0))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_xl()
                            .text_color(palette.text)
                            .child("Port Forwarding"),
                    )
                    .child(
                        div()
                            .id("btn-add-pf")
                            .px(px(12.0))
                            .py(px(6.0))
                            .rounded(px(6.0))
                            .bg(palette.accent)
                            .text_xs()
                            .text_color(gpui::rgb(0xffffff))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.show_add_pf = !this.show_add_pf;
                                if this.pf_host_id.is_none() {
                                    this.pf_host_id = this
                                        .hosts
                                        .iter()
                                        .find(|h| h.protocol == Protocol::Ssh)
                                        .map(|h| h.id);
                                }
                                cx.notify();
                            }))
                            .child("+ Add Rule"),
                    ),
            )
            .when(self.show_add_pf, |el| {
                let types = [ForwardType::Local, ForwardType::Remote, ForwardType::Dynamic];
                el.child(
                    div()
                        .flex()
                        .flex_col()
                        .p(px(14.0))
                        .gap(px(8.0))
                        .rounded(px(8.0))
                        .bg(palette.surface)
                        .border_1()
                        .border_color(palette.border)
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .gap(px(6.0))
                                .children(types.into_iter().enumerate().map(|(i, ft)| {
                                    let active = self.pf_type == ft;
                                    div()
                                        .id(("pf-type", i))
                                        .px(px(10.0))
                                        .py(px(4.0))
                                        .rounded(px(5.0))
                                        .text_xs()
                                        .bg(if active {
                                            palette.accent
                                        } else {
                                            palette.bg
                                        })
                                        .text_color(if active {
                                            gpui::rgb(0xffffff).into()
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
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .flex_wrap()
                                .items_center()
                                .gap(px(6.0))
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(palette.text_muted)
                                        .child("SSH Host:"),
                                )
                                .children(ssh_hosts.iter().enumerate().map(|(idx, h)| {
                                    let hid = h.id;
                                    let active = self.pf_host_id == Some(hid);
                                    div()
                                        .id(("pf-host-pick", idx))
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
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.pf_host_id = Some(hid);
                                            cx.notify();
                                        }))
                                        .child(h.label.clone())
                                })),
                        )
                        .child(self.pf_label_input.clone())
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .gap(px(8.0))
                                .child(div().flex_1().child(self.pf_bind_addr_input.clone()))
                                .child(div().w(px(150.0)).child(self.pf_bind_port_input.clone())),
                        )
                        .when(self.pf_type != ForwardType::Dynamic, |el| {
                            el.child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .gap(px(8.0))
                                    .child(div().flex_1().child(self.pf_target_host_input.clone()))
                                    .child(
                                        div()
                                            .w(px(150.0))
                                            .child(self.pf_target_port_input.clone()),
                                    ),
                            )
                        })
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .justify_end()
                                .child(
                                    div()
                                        .id("save-pf-rule")
                                        .px(px(12.0))
                                        .py(px(6.0))
                                        .rounded(px(5.0))
                                        .bg(palette.accent)
                                        .text_xs()
                                        .text_color(gpui::rgb(0xffffff))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.save_port_forward(cx);
                                        }))
                                        .child("Save Rule"),
                                ),
                        ),
                )
            })
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(8.0))
                    .when(self.port_forwards.is_empty(), |el| {
                        el.child(
                            div()
                                .p(px(18.0))
                                .rounded(px(8.0))
                                .bg(palette.surface)
                                .border_1()
                                .border_color(palette.border)
                                .text_xs()
                                .text_color(palette.text_muted)
                                .child("No port forwarding rules configured yet."),
                        )
                    })
                    .children(self.port_forwards.iter().enumerate().map(|(idx, rule)| {
                        let live = self.forward_manager.get(rule.id);
                        let is_active = matches!(
                            live.as_ref().map(|i| &i.status),
                            Some(TunnelStatus::Active)
                        );
                        let (status_label, status_color) = match live.as_ref().map(|i| &i.status) {
                            Some(TunnelStatus::Active) => (
                                format!(
                                    "Active ({} conn)",
                                    live.as_ref().map(|i| i.active_connections).unwrap_or(0)
                                ),
                                palette.success,
                            ),
                            Some(TunnelStatus::Error(e)) => (format!("Error: {e}"), palette.danger),
                            _ => ("Stopped".to_string(), palette.text_muted),
                        };
                        let rule_clone = rule.clone();
                        let rule_id = rule.id;
                        let rule_id_str = rule.id.to_string();
                        let spec = match rule.forward_type {
                            ForwardType::Dynamic => {
                                format!("SOCKS5 {}:{}", rule.bind_address, rule.bind_port)
                            }
                            _ => format!(
                                "{}:{} → {}:{}",
                                rule.bind_address,
                                rule.bind_port,
                                rule.target_host.as_deref().unwrap_or("127.0.0.1"),
                                rule.target_port.unwrap_or(0)
                            ),
                        };

                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .p(px(12.0))
                            .rounded(px(8.0))
                            .bg(palette.surface)
                            .border_1()
                            .border_color(palette.border)
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(px(3.0))
                                    .child(
                                        div()
                                            .flex()
                                            .flex_row()
                                            .items_center()
                                            .gap(px(8.0))
                                            .child(
                                                div()
                                                    .text_sm()
                                                    .text_color(palette.text)
                                                    .child(rule.label.clone()),
                                            )
                                            .child(
                                                div()
                                                    .px(px(6.0))
                                                    .py(px(1.0))
                                                    .rounded(px(4.0))
                                                    .bg(palette.accent_soft)
                                                    .text_xs()
                                                    .text_color(palette.accent)
                                                    .child(rule.forward_type.label()),
                                            )
                                            .child(
                                                div()
                                                    .text_xs()
                                                    .text_color(status_color)
                                                    .child(status_label),
                                            ),
                                    )
                                    .child(
                                        div().text_xs().text_color(palette.text_muted).child(spec),
                                    ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .id(("pf-toggle", idx))
                                            .px(px(10.0))
                                            .py(px(5.0))
                                            .rounded(px(5.0))
                                            .bg(if is_active {
                                                palette.warning_soft
                                            } else {
                                                palette.success_soft
                                            })
                                            .text_xs()
                                            .text_color(if is_active {
                                                palette.warning
                                            } else {
                                                palette.success
                                            })
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                if is_active {
                                                    this.stop_port_forward(rule_id, cx);
                                                } else {
                                                    this.start_port_forward(
                                                        rule_clone.clone(),
                                                        cx,
                                                    );
                                                }
                                            }))
                                            .child(if is_active { "Stop" } else { "Start" }),
                                    )
                                    .child(
                                        div()
                                            .id(("pf-delete", idx))
                                            .px(px(8.0))
                                            .py(px(5.0))
                                            .rounded(px(5.0))
                                            .bg(palette.danger_soft)
                                            .text_xs()
                                            .text_color(palette.danger)
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.stop_port_forward(rule_id, cx);
                                                let _ = this.vault.delete_port_forward(&rule_id_str);
                                                this.reload_vault_data();
                                                cx.notify();
                                            }))
                                            .child("Delete"),
                                    ),
                            )
                    })),
            )
    }

    // -------------------------------------------------------------------------
    // 5. Snippets Section
    // -------------------------------------------------------------------------

    fn save_snippet(&mut self, cx: &mut Context<Self>) {
        let name = self.snippet_name_input.read(cx).value().trim().to_string();
        let category = self
            .snippet_category_input
            .read(cx)
            .value()
            .trim()
            .to_string();
        let script = self.snippet_script_input.read(cx).value().to_string();

        if name.is_empty() || script.trim().is_empty() {
            self.set_banner("Snippet name and script are required.", true);
            cx.notify();
            return;
        }
        let now = Utc::now().timestamp();
        let snippet = Snippet {
            id: Uuid::now_v7(),
            name: name.clone(),
            category: if category.is_empty() {
                None
            } else {
                Some(category)
            },
            script,
            description: None,
            created_at: now,
            updated_at: now,
        };
        match self.vault.upsert_snippet(&snippet) {
            Ok(()) => {
                self.snippet_name_input.update(cx, |i, cx| i.clear(cx));
                self.snippet_category_input.update(cx, |i, cx| i.clear(cx));
                self.snippet_script_input.update(cx, |i, cx| i.clear(cx));
                self.show_add_snippet = false;
                self.reload_vault_data();
                self.set_banner(format!("Saved snippet '{name}'."), false);
            }
            Err(err) => self.set_banner(format!("Failed to save snippet: {err}"), true),
        }
        cx.notify();
    }

    pub(crate) fn start_snippet_var_prompt(&mut self, snippet: Snippet, cx: &mut Context<Self>) {
        let vars = snippet.extract_variables();
        let theme = self.theme.clone();
        let inputs = vars
            .into_iter()
            .map(|v| {
                let placeholder = format!("Value for {{{{{v}}}}}");
                let inp = cx.new(|cx| TextInput::new(placeholder, false, theme.clone(), cx));
                (v, inp)
            })
            .collect();
        self.running_snippet = Some(snippet);
        self.snippet_var_inputs = inputs;
        cx.notify();
    }

    fn execute_running_snippet(&mut self, cx: &mut Context<Self>) {
        let Some(snippet) = self.running_snippet.take() else {
            return;
        };
        let mut vars = HashMap::new();
        for (name, inp) in self.snippet_var_inputs.drain(..) {
            vars.insert(name, inp.read(cx).value().to_string());
        }
        let rendered = snippet.render(&vars);
        self.send_snippet_to_terminal(rendered, cx);
    }

    fn render_snippets_section(
        &self,
        palette: ThemePalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        div()
            .id("snippets-scroll")
            .flex()
            .flex_col()
            .flex_1()
            .h_full()
            .overflow_y_scroll()
            .p(px(24.0))
            .gap(px(16.0))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .child(div().text_xl().text_color(palette.text).child("Snippets"))
                    .child(
                        div()
                            .id("btn-add-snippet")
                            .px(px(12.0))
                            .py(px(6.0))
                            .rounded(px(6.0))
                            .bg(palette.accent)
                            .text_xs()
                            .text_color(gpui::rgb(0xffffff))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.show_add_snippet = !this.show_add_snippet;
                                cx.notify();
                            }))
                            .child("+ Add Snippet"),
                    ),
            )
            .when(self.show_add_snippet, |el| {
                el.child(
                    div()
                        .flex()
                        .flex_col()
                        .p(px(14.0))
                        .gap(px(8.0))
                        .rounded(px(8.0))
                        .bg(palette.surface)
                        .border_1()
                        .border_color(palette.border)
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .gap(px(8.0))
                                .child(div().flex_1().child(self.snippet_name_input.clone()))
                                .child(
                                    div()
                                        .w(px(180.0))
                                        .child(self.snippet_category_input.clone()),
                                ),
                        )
                        .child(self.snippet_script_input.clone())
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .justify_end()
                                .child(
                                    div()
                                        .id("save-snippet")
                                        .px(px(12.0))
                                        .py(px(6.0))
                                        .rounded(px(5.0))
                                        .bg(palette.accent)
                                        .text_xs()
                                        .text_color(gpui::rgb(0xffffff))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.save_snippet(cx);
                                        }))
                                        .child("Save Snippet"),
                                ),
                        ),
                )
            })
            // Inline variable input panel when running a parameterized snippet
            .when_some(self.running_snippet.clone(), |el, snip| {
                el.child(
                    div()
                        .flex()
                        .flex_col()
                        .p(px(14.0))
                        .gap(px(8.0))
                        .rounded(px(8.0))
                        .bg(palette.accent_soft)
                        .border_1()
                        .border_color(palette.accent)
                        .child(
                            div()
                                .text_sm()
                                .text_color(palette.text)
                                .child(format!("Fill variables for '{}'", snip.name)),
                        )
                        .children(self.snippet_var_inputs.iter().map(|(var_name, inp)| {
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap(px(8.0))
                                .child(
                                    div()
                                        .w(px(120.0))
                                        .text_xs()
                                        .text_color(palette.text)
                                        .child(format!("{{{{{var_name}}}}}")),
                                )
                                .child(div().flex_1().child(inp.clone()))
                        }))
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .justify_end()
                                .gap(px(8.0))
                                .child(
                                    div()
                                        .id("cancel-run-snippet")
                                        .px(px(10.0))
                                        .py(px(5.0))
                                        .rounded(px(5.0))
                                        .bg(palette.surface)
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
                                        .id("exec-run-snippet")
                                        .px(px(12.0))
                                        .py(px(5.0))
                                        .rounded(px(5.0))
                                        .bg(palette.accent)
                                        .text_xs()
                                        .text_color(gpui::rgb(0xffffff))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.execute_running_snippet(cx);
                                        }))
                                        .child("Run in Terminal"),
                                ),
                        ),
                )
            })
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(8.0))
                    .when(self.snippets.is_empty(), |el| {
                        el.child(
                            div()
                                .p(px(18.0))
                                .rounded(px(8.0))
                                .bg(palette.surface)
                                .border_1()
                                .border_color(palette.border)
                                .text_xs()
                                .text_color(palette.text_muted)
                                .child("No snippets yet. Create reusable commands with {{variable}} placeholders."),
                        )
                    })
                    .children(self.snippets.iter().enumerate().map(|(idx, snip)| {
                        let snip_run = snip.clone();
                        let snip_id = snip.id.to_string();
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .p(px(12.0))
                            .rounded(px(8.0))
                            .bg(palette.surface)
                            .border_1()
                            .border_color(palette.border)
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(px(3.0))
                                    .child(
                                        div()
                                            .flex()
                                            .flex_row()
                                            .items_center()
                                            .gap(px(8.0))
                                            .child(
                                                div()
                                                    .text_sm()
                                                    .text_color(palette.text)
                                                    .child(snip.name.clone()),
                                            )
                                            .when_some(snip.category.clone(), |el, cat| {
                                                el.child(
                                                    div()
                                                        .px(px(6.0))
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
                                            .text_xs()
                                            .text_color(palette.text_muted)
                                            .child(snip.script.clone()),
                                    ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .id(("run-snippet", idx))
                                            .px(px(10.0))
                                            .py(px(5.0))
                                            .rounded(px(5.0))
                                            .bg(palette.accent)
                                            .text_xs()
                                            .text_color(gpui::rgb(0xffffff))
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                let vars = snip_run.extract_variables();
                                                if vars.is_empty() {
                                                    this.send_snippet_to_terminal(
                                                        snip_run.script.clone(),
                                                        cx,
                                                    );
                                                } else {
                                                    this.start_snippet_var_prompt(
                                                        snip_run.clone(),
                                                        cx,
                                                    );
                                                }
                                            }))
                                            .child("Run"),
                                    )
                                    .child(
                                        div()
                                            .id(("delete-snippet", idx))
                                            .px(px(8.0))
                                            .py(px(5.0))
                                            .rounded(px(5.0))
                                            .bg(palette.danger_soft)
                                            .text_xs()
                                            .text_color(palette.danger)
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                let _ = this.vault.delete_snippet(&snip_id);
                                                this.reload_vault_data();
                                                cx.notify();
                                            }))
                                            .child("Delete"),
                                    ),
                            )
                    })),
            )
    }

    // -------------------------------------------------------------------------
    // 6. Known Hosts Section
    // -------------------------------------------------------------------------

    fn render_known_hosts_section(
        &self,
        palette: ThemePalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        div()
            .id("known-hosts-scroll")
            .flex()
            .flex_col()
            .flex_1()
            .h_full()
            .overflow_y_scroll()
            .p(px(24.0))
            .gap(px(16.0))
            .child(
                div()
                    .text_xl()
                    .text_color(palette.text)
                    .child("Known Hosts (TOFU)"),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(8.0))
                    .when(self.known_hosts.is_empty(), |el| {
                        el.child(
                            div()
                                .p(px(18.0))
                                .rounded(px(8.0))
                                .bg(palette.surface)
                                .border_1()
                                .border_color(palette.border)
                                .text_xs()
                                .text_color(palette.text_muted)
                                .child("No trusted SSH host keys recorded yet."),
                        )
                    })
                    .children(self.known_hosts.iter().enumerate().map(|(idx, kh)| {
                        let kh_id = kh.id.to_string();
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .p(px(12.0))
                            .rounded(px(8.0))
                            .bg(palette.surface)
                            .border_1()
                            .border_color(palette.border)
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(px(3.0))
                                    .child(
                                        div()
                                            .flex()
                                            .flex_row()
                                            .items_center()
                                            .gap(px(8.0))
                                            .child(
                                                div()
                                                    .text_sm()
                                                    .text_color(palette.text)
                                                    .child(format!("{}:{}", kh.hostname, kh.port)),
                                            )
                                            .child(
                                                div()
                                                    .px(px(6.0))
                                                    .py(px(1.0))
                                                    .rounded(px(4.0))
                                                    .bg(palette.accent_soft)
                                                    .text_xs()
                                                    .text_color(palette.accent)
                                                    .child(kh.key_type.clone()),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(palette.text_muted)
                                            .child(kh.fingerprint.clone()),
                                    ),
                            )
                            .child(
                                div()
                                    .id(("revoke-known-host", idx))
                                    .px(px(10.0))
                                    .py(px(5.0))
                                    .rounded(px(5.0))
                                    .bg(palette.danger_soft)
                                    .text_xs()
                                    .text_color(palette.danger)
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let _ = this.vault.delete_known_host(&kh_id);
                                        this.reload_vault_data();
                                        cx.notify();
                                    }))
                                    .child("Revoke"),
                            )
                    })),
            )
    }

    // -------------------------------------------------------------------------
    // 7. Settings Section
    // -------------------------------------------------------------------------

    fn export_vault_backup(&mut self, cx: &mut Context<Self>) {
        let path_str = self.backup_path_input.read(cx).value().trim().to_string();
        let pw = self.backup_password_input.read(cx).value().to_string();
        if path_str.is_empty() || pw.is_empty() {
            self.set_banner("Backup file path and encryption password are required.", true);
            cx.notify();
            return;
        }
        let path = PathBuf::from(&path_str);
        match self.vault.export_backup(&path, &pw) {
            Ok(()) => {
                self.backup_password_input.update(cx, |i, cx| i.clear(cx));
                self.set_banner(format!("Exported encrypted backup to {path_str}."), false);
            }
            Err(err) => self.set_banner(format!("Export failed: {err}"), true),
        }
        cx.notify();
    }

    fn import_vault_backup(&mut self, cx: &mut Context<Self>) {
        let path_str = self.backup_path_input.read(cx).value().trim().to_string();
        let pw = self.backup_password_input.read(cx).value().to_string();
        if path_str.is_empty() || pw.is_empty() {
            self.set_banner("Backup file path and encryption password are required.", true);
            cx.notify();
            return;
        }
        let path = PathBuf::from(&path_str);
        match self.vault.import_backup(&path, &pw) {
            Ok(()) => {
                self.backup_password_input.update(cx, |i, cx| i.clear(cx));
                self.reload_vault_data();
                self.set_banner(format!("Imported encrypted backup from {path_str}."), false);
            }
            Err(err) => self.set_banner(format!("Import failed: {err}"), true),
        }
        cx.notify();
    }

    fn add_highlight_rule(&mut self, cx: &mut Context<Self>) {
        let name = self.hl_name_input.read(cx).value().trim().to_string();
        let pattern = self.hl_pattern_input.read(cx).value().trim().to_string();
        if name.is_empty() || pattern.is_empty() {
            self.set_banner("Highlight rule name and regex pattern are required.", true);
            cx.notify();
            return;
        }
        let rule = HighlightRule {
            id: Uuid::now_v7(),
            name,
            pattern,
            fg_color: Some(self.hl_selected_color),
            bg_color: None,
            bold: self.hl_bold,
            enabled: true,
        };
        if CompiledHighlightRule::compile_all(vec![rule.clone()]).is_empty() {
            self.set_banner("Invalid regex pattern in highlight rule.", true);
            cx.notify();
            return;
        }
        let mut rules = self.highlight_rules.clone();
        rules.push(rule);
        self.hl_name_input.update(cx, |i, cx| i.clear(cx));
        self.hl_pattern_input.update(cx, |i, cx| i.clear(cx));
        self.hl_bold = false;
        self.apply_highlight_rules(rules, cx);
    }

    fn render_settings_section(
        &self,
        palette: ThemePalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let prefs = &self.terminal_prefs;
        let editor_choices: [(&str, LocalEditor); 5] = [
            ("System Default", LocalEditor::SystemDefault),
            ("Zed", LocalEditor::Zed),
            ("VS Code", LocalEditor::VsCode),
            ("Cursor", LocalEditor::Cursor),
            ("TextEdit", LocalEditor::TextEdit),
        ];
        let color_presets: [(&str, u32); 6] = [
            ("Red", 0xf38ba8),
            ("Yellow", 0xf9e2af),
            ("Green", 0xa6e3a1),
            ("Cyan", 0x89dceb),
            ("Purple", 0xcba6f7),
            ("Orange", 0xfab387),
        ];

        div()
            .id("settings-scroll")
            .flex()
            .flex_col()
            .flex_1()
            .h_full()
            .overflow_y_scroll()
            .p(px(24.0))
            .gap(px(16.0))
            .child(div().text_xl().text_color(palette.text).child("Settings"))
            // Appearance card
            .child(
                div()
                    .flex()
                    .flex_col()
                    .p(px(16.0))
                    .gap(px(12.0))
                    .rounded(px(8.0))
                    .bg(palette.surface)
                    .border_1()
                    .border_color(palette.border)
                    .child(div().text_sm().text_color(palette.text).child("Appearance"))
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(palette.text_muted)
                                    .child("Application Theme"),
                            )
                            .child(
                                div()
                                    .id("settings-toggle-theme")
                                    .px(px(12.0))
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
                                        this.toggle_theme(cx);
                                    }))
                                    .child(format!(
                                        "Current: {} (Switch)",
                                        self.theme_mode.label()
                                    )),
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
                                    .child("Terminal Color Scheme (updates open terminals live)"),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .flex_wrap()
                                    .gap(px(6.0))
                                    .children(TerminalColorScheme::ALL.into_iter().enumerate().map(
                                        |(idx, scheme)| {
                                            let active = self.terminal_scheme == scheme;
                                            div()
                                                .id(("term-scheme", idx))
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
                                                    gpui::rgb(0xffffff).into()
                                                } else {
                                                    palette.text
                                                })
                                                .cursor_pointer()
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.set_terminal_scheme(scheme, cx);
                                                }))
                                                .child(scheme.label())
                                        },
                                    )),
                            ),
                    ),
            )
            // Terminal Interaction & SFTP Local Editor card
            .child(
                div()
                    .flex()
                    .flex_col()
                    .p(px(16.0))
                    .gap(px(12.0))
                    .rounded(px(8.0))
                    .bg(palette.surface)
                    .border_1()
                    .border_color(palette.border)
                    .child(
                        div()
                            .text_sm()
                            .text_color(palette.text)
                            .child("Terminal Interaction"),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .flex_wrap()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .id("pref-copy-on-select")
                                    .px(px(10.0))
                                    .py(px(5.0))
                                    .rounded(px(5.0))
                                    .border_1()
                                    .border_color(if prefs.copy_on_select {
                                        palette.accent
                                    } else {
                                        palette.border
                                    })
                                    .bg(if prefs.copy_on_select {
                                        palette.accent_soft
                                    } else {
                                        palette.bg
                                    })
                                    .text_xs()
                                    .text_color(if prefs.copy_on_select {
                                        palette.accent
                                    } else {
                                        palette.text_muted
                                    })
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let mut p = this.terminal_prefs.clone();
                                        p.copy_on_select = !p.copy_on_select;
                                        this.apply_terminal_prefs(p, cx);
                                    }))
                                    .child(format!(
                                        "Copy on Select: {}",
                                        if prefs.copy_on_select { "ON" } else { "OFF" }
                                    )),
                            )
                            .child(
                                div()
                                    .id("pref-right-click-paste")
                                    .px(px(10.0))
                                    .py(px(5.0))
                                    .rounded(px(5.0))
                                    .border_1()
                                    .border_color(if prefs.right_click_paste {
                                        palette.accent
                                    } else {
                                        palette.border
                                    })
                                    .bg(if prefs.right_click_paste {
                                        palette.accent_soft
                                    } else {
                                        palette.bg
                                    })
                                    .text_xs()
                                    .text_color(if prefs.right_click_paste {
                                        palette.accent
                                    } else {
                                        palette.text_muted
                                    })
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let mut p = this.terminal_prefs.clone();
                                        p.right_click_paste = !p.right_click_paste;
                                        this.apply_terminal_prefs(p, cx);
                                    }))
                                    .child(format!(
                                        "Right-Click Paste: {}",
                                        if prefs.right_click_paste { "ON" } else { "OFF" }
                                    )),
                            )
                            .child(
                                div()
                                    .id("pref-cmd-click-url")
                                    .px(px(10.0))
                                    .py(px(5.0))
                                    .rounded(px(5.0))
                                    .border_1()
                                    .border_color(if prefs.cmd_click_url {
                                        palette.accent
                                    } else {
                                        palette.border
                                    })
                                    .bg(if prefs.cmd_click_url {
                                        palette.accent_soft
                                    } else {
                                        palette.bg
                                    })
                                    .text_xs()
                                    .text_color(if prefs.cmd_click_url {
                                        palette.accent
                                    } else {
                                        palette.text_muted
                                    })
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let mut p = this.terminal_prefs.clone();
                                        p.cmd_click_url = !p.cmd_click_url;
                                        this.apply_terminal_prefs(p, cx);
                                    }))
                                    .child(format!(
                                        "Cmd+Click Open URLs: {}",
                                        if prefs.cmd_click_url { "ON" } else { "OFF" }
                                    )),
                            )
                            .child(
                                div()
                                    .id("pref-highlight-enabled")
                                    .px(px(10.0))
                                    .py(px(5.0))
                                    .rounded(px(5.0))
                                    .border_1()
                                    .border_color(if prefs.highlight_enabled {
                                        palette.accent
                                    } else {
                                        palette.border
                                    })
                                    .bg(if prefs.highlight_enabled {
                                        palette.accent_soft
                                    } else {
                                        palette.bg
                                    })
                                    .text_xs()
                                    .text_color(if prefs.highlight_enabled {
                                        palette.accent
                                    } else {
                                        palette.text_muted
                                    })
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let mut p = this.terminal_prefs.clone();
                                        p.highlight_enabled = !p.highlight_enabled;
                                        this.apply_terminal_prefs(p, cx);
                                    }))
                                    .child(format!(
                                        "Keyword Highlighting: {}",
                                        if prefs.highlight_enabled { "ON" } else { "OFF" }
                                    )),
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
                                    .child("SFTP Local Editor"),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .flex_wrap()
                                    .gap(px(6.0))
                                    .children(editor_choices.into_iter().enumerate().map(
                                        |(idx, (label, editor))| {
                                            let active = prefs.local_editor == editor;
                                            div()
                                                .id(("pref-local-editor", idx))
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
                                                    gpui::rgb(0xffffff).into()
                                                } else {
                                                    palette.text
                                                })
                                                .cursor_pointer()
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    let mut p = this.terminal_prefs.clone();
                                                    p.local_editor = editor.clone();
                                                    this.apply_terminal_prefs(p, cx);
                                                }))
                                                .child(label)
                                        },
                                    )),
                            ),
                    ),
            )
            // Keyword Highlight Rules card
            .child(
                div()
                    .flex()
                    .flex_col()
                    .p(px(16.0))
                    .gap(px(10.0))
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
                                    .child("Keyword Highlight Rules"),
                            )
                            .child(
                                div()
                                    .id("hl-reset-defaults")
                                    .px(px(10.0))
                                    .py(px(4.0))
                                    .rounded(px(5.0))
                                    .bg(palette.bg)
                                    .border_1()
                                    .border_color(palette.border)
                                    .text_xs()
                                    .text_color(palette.text_muted)
                                    .hover(|s| s.bg(palette.hover).text_color(palette.text))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.apply_highlight_rules(default_highlight_rules(), cx);
                                    }))
                                    .child("Reset Defaults"),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(6.0))
                            .children(self.highlight_rules.iter().enumerate().map(|(idx, rule)| {
                                let swatch_color = rule.fg_color.unwrap_or(0xcdd6f4);
                                let enabled = rule.enabled;
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .justify_between()
                                    .px(px(10.0))
                                    .py(px(6.0))
                                    .rounded(px(5.0))
                                    .bg(palette.bg)
                                    .border_1()
                                    .border_color(palette.border)
                                    .gap(px(8.0))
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
                                                    .w(px(12.0))
                                                    .h(px(12.0))
                                                    .flex_shrink_0()
                                                    .rounded(px(3.0))
                                                    .bg(gpui::rgb(swatch_color)),
                                            )
                                            .child(
                                                div()
                                                    .text_color(palette.text)
                                                    .child(rule.name.clone()),
                                            )
                                            .child(
                                                div()
                                                    .font_family(SharedString::from("Menlo"))
                                                    .text_color(palette.text_muted)
                                                    .overflow_hidden()
                                                    .child(rule.pattern.clone()),
                                            )
                                            .when(rule.bold, |el| {
                                                el.child(
                                                    div()
                                                        .px(px(5.0))
                                                        .py(px(1.0))
                                                        .rounded(px(3.0))
                                                        .bg(palette.accent_soft)
                                                        .text_color(palette.accent)
                                                        .child("Bold"),
                                                )
                                            }),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .flex_row()
                                            .items_center()
                                            .gap(px(6.0))
                                            .child(
                                                div()
                                                    .id(("hl-toggle", idx))
                                                    .px(px(8.0))
                                                    .py(px(2.0))
                                                    .rounded(px(4.0))
                                                    .bg(if enabled {
                                                        palette.success_soft
                                                    } else {
                                                        palette.surface
                                                    })
                                                    .text_color(if enabled {
                                                        palette.success
                                                    } else {
                                                        palette.text_muted
                                                    })
                                                    .cursor_pointer()
                                                    .on_click(cx.listener(move |this, _, _, cx| {
                                                        let mut rules = this.highlight_rules.clone();
                                                        if let Some(r) = rules.get_mut(idx) {
                                                            r.enabled = !r.enabled;
                                                            this.apply_highlight_rules(rules, cx);
                                                        }
                                                    }))
                                                    .child(if enabled { "On" } else { "Off" }),
                                            )
                                            .child(
                                                div()
                                                    .id(("hl-delete", idx))
                                                    .px(px(6.0))
                                                    .py(px(2.0))
                                                    .rounded(px(4.0))
                                                    .bg(palette.danger_soft)
                                                    .text_color(palette.danger)
                                                    .cursor_pointer()
                                                    .on_click(cx.listener(move |this, _, _, cx| {
                                                        let mut rules = this.highlight_rules.clone();
                                                        if idx < rules.len() {
                                                            rules.remove(idx);
                                                            this.apply_highlight_rules(rules, cx);
                                                        }
                                                    }))
                                                    .child("×"),
                                            ),
                                    )
                            })),
                    )
                    // Inline add-rule row
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(8.0))
                            .pt(px(6.0))
                            .border_t_1()
                            .border_color(palette.border)
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .gap(px(8.0))
                                    .child(div().flex_1().child(self.hl_name_input.clone()))
                                    .child(div().flex_1().child(self.hl_pattern_input.clone())),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .justify_between()
                                    .flex_wrap()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .flex()
                                            .flex_row()
                                            .items_center()
                                            .flex_wrap()
                                            .gap(px(6.0))
                                            .children(color_presets.into_iter().enumerate().map(
                                                |(idx, (label, hex))| {
                                                    let active = self.hl_selected_color == hex;
                                                    div()
                                                        .id(("hl-color-preset", idx))
                                                        .flex()
                                                        .flex_row()
                                                        .items_center()
                                                        .gap(px(4.0))
                                                        .px(px(8.0))
                                                        .py(px(4.0))
                                                        .rounded(px(4.0))
                                                        .border_1()
                                                        .border_color(if active {
                                                            palette.accent
                                                        } else {
                                                            palette.border
                                                        })
                                                        .bg(if active {
                                                            palette.accent_soft
                                                        } else {
                                                            palette.bg
                                                        })
                                                        .text_xs()
                                                        .text_color(palette.text)
                                                        .cursor_pointer()
                                                        .on_click(cx.listener(
                                                            move |this, _, _, cx| {
                                                                this.hl_selected_color = hex;
                                                                cx.notify();
                                                            },
                                                        ))
                                                        .child(
                                                            div()
                                                                .w(px(10.0))
                                                                .h(px(10.0))
                                                                .rounded(px(2.0))
                                                                .bg(gpui::rgb(hex)),
                                                        )
                                                        .child(label)
                                                },
                                            ))
                                            .child(
                                                div()
                                                    .id("hl-bold-toggle")
                                                    .px(px(8.0))
                                                    .py(px(4.0))
                                                    .rounded(px(4.0))
                                                    .border_1()
                                                    .border_color(if self.hl_bold {
                                                        palette.accent
                                                    } else {
                                                        palette.border
                                                    })
                                                    .bg(if self.hl_bold {
                                                        palette.accent_soft
                                                    } else {
                                                        palette.bg
                                                    })
                                                    .text_xs()
                                                    .text_color(if self.hl_bold {
                                                        palette.accent
                                                    } else {
                                                        palette.text_muted
                                                    })
                                                    .cursor_pointer()
                                                    .on_click(cx.listener(|this, _, _, cx| {
                                                        this.hl_bold = !this.hl_bold;
                                                        cx.notify();
                                                    }))
                                                    .child("Bold"),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .id("hl-add-rule")
                                            .px(px(12.0))
                                            .py(px(5.0))
                                            .rounded(px(5.0))
                                            .bg(palette.accent)
                                            .text_xs()
                                            .text_color(gpui::rgb(0xffffff))
                                            .cursor_pointer()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.add_highlight_rule(cx);
                                            }))
                                            .child("+ Add Rule"),
                                    ),
                            ),
                    ),
            )
            // Security & Keychain card
            .child(
                div()
                    .flex()
                    .flex_col()
                    .p(px(16.0))
                    .gap(px(10.0))
                    .rounded(px(8.0))
                    .bg(palette.surface)
                    .border_1()
                    .border_color(palette.border)
                    .child(
                        div()
                            .text_sm()
                            .text_color(palette.text)
                            .child("macOS Keychain / Touch ID Unlock"),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .id("settings-enable-kc")
                                    .px(px(12.0))
                                    .py(px(6.0))
                                    .rounded(px(5.0))
                                    .bg(palette.accent)
                                    .text_xs()
                                    .text_color(gpui::rgb(0xffffff))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        match this.vault.enable_keychain_unlock() {
                                            Ok(()) => this.set_banner(
                                                "Enabled macOS Keychain unlock.",
                                                false,
                                            ),
                                            Err(e) => this.set_banner(
                                                format!("Failed to enable Keychain unlock: {e}"),
                                                true,
                                            ),
                                        }
                                        cx.notify();
                                    }))
                                    .child("Enable Keychain Unlock"),
                            )
                            .child(
                                div()
                                    .id("settings-disable-kc")
                                    .px(px(12.0))
                                    .py(px(6.0))
                                    .rounded(px(5.0))
                                    .bg(palette.danger_soft)
                                    .text_xs()
                                    .text_color(palette.danger)
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        match this.vault.disable_keychain_unlock() {
                                            Ok(()) => this.set_banner(
                                                "Removed DEK from macOS Keychain.",
                                                false,
                                            ),
                                            Err(e) => this.set_banner(
                                                format!("Failed to disable Keychain unlock: {e}"),
                                                true,
                                            ),
                                        }
                                        cx.notify();
                                    }))
                                    .child("Disable Keychain Unlock"),
                            ),
                    ),
            )
            // Encrypted Backup (.tvault) card
            .child(
                div()
                    .flex()
                    .flex_col()
                    .p(px(16.0))
                    .gap(px(10.0))
                    .rounded(px(8.0))
                    .bg(palette.surface)
                    .border_1()
                    .border_color(palette.border)
                    .child(
                        div()
                            .text_sm()
                            .text_color(palette.text)
                            .child("Encrypted Vault Backup (.tvault)"),
                    )
                    .child(self.backup_path_input.clone())
                    .child(self.backup_password_input.clone())
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .id("settings-export-backup")
                                    .px(px(12.0))
                                    .py(px(6.0))
                                    .rounded(px(5.0))
                                    .bg(palette.accent)
                                    .text_xs()
                                    .text_color(gpui::rgb(0xffffff))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.export_vault_backup(cx);
                                    }))
                                    .child("Export .tvault"),
                            )
                            .child(
                                div()
                                    .id("settings-import-backup")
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
                                        this.import_vault_backup(cx);
                                    }))
                                    .child("Import .tvault"),
                            ),
                    ),
            )
    }
}
