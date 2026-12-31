pub mod models;
pub mod session;

pub use models::{
    default_highlight_rules, AccentColor, AuthMethod, ForwardType, Group, HighlightRule, Host,
    HostEnvironment, HostExtraConfig, HostViewMode, KnownHost, LocalEditor, LoginScriptStep,
    PortForwardRule, Protocol, Snippet, SshKeyMeta, Tag, TerminalPrefs,
};
pub use session::{
    CoreError, CoreResult, SessionBackend, SessionEvent, SessionId, SessionState, SessionTarget,
};

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use uuid::Uuid;

    use super::*;

    #[test]
    fn session_id_uniqueness_and_display() {
        let a = SessionId::new();
        let b = SessionId::new();
        assert_ne!(a, b);
        assert_eq!(a.to_string(), a.as_uuid().to_string());
    }

    #[test]
    fn protocol_defaults_and_labels() {
        assert_eq!(Protocol::Ssh.default_port(), Some(22));
        assert_eq!(Protocol::Telnet.default_port(), Some(23));
        assert_eq!(Protocol::Local.default_port(), None);
        assert_eq!(Protocol::Mosh.default_port(), None);
        assert_eq!(Protocol::Serial.default_port(), None);
        assert_eq!(Protocol::Ssh.label(), "SSH");
        assert_eq!(Protocol::Local.to_string(), "Local");
    }

    #[test]
    fn session_target_fields() {
        let target = SessionTarget {
            label: "prod-api".into(),
            protocol: Protocol::Ssh,
            hostname: Some("10.0.0.1".into()),
            port: Protocol::Ssh.default_port(),
            username: Some("deploy".into()),
        };
        assert_eq!(target.port, Some(22));
        assert_eq!(target.protocol, Protocol::Ssh);
    }

    #[test]
    fn snippet_extract_and_render_variables() {
        let snippet = Snippet {
            id: Uuid::now_v7(),
            name: "Restart service".into(),
            category: Some("ops".into()),
            script: "sudo systemctl restart {{service}} && journalctl -u {{ service }} -n {{lines}} {{}} {{unclosed".into(),
            description: Some("Restart and tail logs".into()),
            created_at: 1_700_000_000,
            updated_at: 1_700_000_000,
        };

        assert_eq!(snippet.extract_variables(), vec!["service", "lines"]);

        let mut vars = HashMap::new();
        vars.insert("service".into(), "nginx".into());
        let rendered = snippet.render(&vars);
        assert_eq!(
            rendered,
            "sudo systemctl restart nginx && journalctl -u nginx -n {{lines}} {{}} {{unclosed"
        );
    }

    #[test]
    fn host_json_roundtrip() {
        let host = Host {
            id: Uuid::now_v7(),
            group_id: Some(Uuid::now_v7()),
            label: "prod-api-1".into(),
            protocol: Protocol::Ssh,
            hostname: Some("10.0.0.1".into()),
            port: Some(22),
            username: Some("deploy".into()),
            auth_method: Some(AuthMethod::Key),
            ssh_key_id: Some(Uuid::now_v7()),
            jump_host_id: None,
            tags: vec!["prod".into(), "api".into()],
            extra_config: HostExtraConfig {
                startup_cmd: Some("cd /srv/app".into()),
                keepalive_secs: Some(30),
                ..Default::default()
            },
            last_connected: Some(1_700_000_123),
            created_at: 1_700_000_000,
            updated_at: 1_700_000_000,
        };

        let json = serde_json::to_string(&host).expect("serialize host");
        let decoded: Host = serde_json::from_str(&json).expect("deserialize host");
        assert_eq!(decoded, host);
    }

    #[test]
    fn default_highlight_rules_are_populated() {
        let rules = default_highlight_rules();
        assert_eq!(rules.len(), 5);
        assert!(rules.iter().all(|r| r.enabled && !r.pattern.is_empty()));
        assert_eq!(rules[0].name, "Error / Fatal");
        assert_eq!(rules[0].fg_color, Some(0xf38ba8));
        assert!(rules[0].bold);
        assert_eq!(rules[4].name, "UUID");
        assert_eq!(rules[4].fg_color, Some(0xcba6f7));
    }

    #[test]
    fn terminal_prefs_serde_and_defaults() {
        let default_prefs = TerminalPrefs::default();
        assert!(default_prefs.copy_on_select);
        assert!(default_prefs.right_click_paste);
        assert!(default_prefs.cmd_click_url);
        assert!(default_prefs.highlight_enabled);
        assert!(default_prefs.auto_check_updates);
        assert_eq!(default_prefs.skipped_update_version, None);
        assert_eq!(default_prefs.local_editor, LocalEditor::SystemDefault);
        assert_eq!(default_prefs.local_editor.macos_app_name(), None);
        assert_eq!(LocalEditor::VsCode.macos_app_name(), Some("Visual Studio Code"));
        assert_eq!(LocalEditor::Custom("Nova".into()).label(), "Nova");

        let empty: TerminalPrefs = serde_json::from_str("{}").expect("deserialize empty prefs");
        assert_eq!(empty, default_prefs);

        let custom = TerminalPrefs {
            copy_on_select: false,
            local_editor: LocalEditor::Zed,
            ..Default::default()
        };
        let json = serde_json::to_string(&custom).expect("serialize prefs");
        let decoded: TerminalPrefs = serde_json::from_str(&json).expect("deserialize prefs");
        assert_eq!(decoded, custom);
    }

    #[test]
    fn host_extra_config_backward_compat_without_login_scripts() {
        let legacy_json = r#"{"startup_cmd":"ls -la","keepalive_secs":60}"#;
        let decoded: HostExtraConfig =
            serde_json::from_str(legacy_json).expect("deserialize legacy HostExtraConfig");
        assert_eq!(decoded.startup_cmd.as_deref(), Some("ls -la"));
        assert_eq!(decoded.keepalive_secs, Some(60));
        assert!(decoded.login_scripts.is_empty());

        let step_json = r#"{"expect":"password:","send":"hunter2"}"#;
        let step: LoginScriptStep = serde_json::from_str(step_json).expect("deserialize step");
        assert!(!step.is_regex);
        assert!(step.append_newline);
        assert_eq!(step.timeout_secs, 15);
    }

    #[test]
    fn legacy_host_extra_config_and_terminal_prefs_defaults() {
        let legacy_extra: HostExtraConfig =
            serde_json::from_str(r#"{"startup_cmd":"uname -a"}"#)
                .expect("deserialize legacy HostExtraConfig");
        assert!(!legacy_extra.pinned);

        let legacy_prefs: TerminalPrefs =
            serde_json::from_str(r#"{"copy_on_select":false}"#)
                .expect("deserialize legacy TerminalPrefs");
        assert!(!legacy_prefs.copy_on_select);
        assert_eq!(legacy_prefs.accent_color, AccentColor::SolarAmber);
        assert_eq!(legacy_prefs.host_view_mode, HostViewMode::Grid);
        assert!(legacy_prefs.auto_check_updates);
        assert_eq!(legacy_prefs.skipped_update_version, None);

        assert_eq!(AccentColor::ALL.len(), 4);
        assert_eq!(AccentColor::SolarAmber.label(), "Solar Amber");
        assert_eq!(AccentColor::OceanBlue.label(), "Ocean Blue");
        assert_eq!(AccentColor::Emerald.label(), "Emerald");
        assert_eq!(AccentColor::Violet.label(), "Violet");
    }

    #[test]
    fn terminal_prefs_font_size_and_multiline_paste_defaults() {
        let mut prefs: TerminalPrefs = serde_json::from_str("{}").unwrap();
        assert!(prefs.confirm_multiline_paste);
        assert_eq!(prefs.font_size_x10, 135);
        assert!((prefs.font_size_px() - 13.5).abs() < f32::EPSILON);

        prefs.set_font_size_px(40.0);
        assert_eq!(prefs.font_size_x10, 280);
        prefs.set_font_size_px(4.0);
        assert_eq!(prefs.font_size_x10, 90);
        prefs.set_font_size_px(15.5);
        assert_eq!(prefs.font_size_x10, 155);
        assert!(prefs.confirm_close_active_ssh);

        let extra: HostExtraConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(extra.environment, HostEnvironment::None);
        assert_eq!(HostEnvironment::Production.badge(), Some("PROD"));
        assert!(HostEnvironment::Production.color_hex().is_some());
    }
}
