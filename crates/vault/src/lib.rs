//! Encrypted local vault (SQLite, Argon2id, XChaCha20-Poly1305, macOS Keychain & Touch ID).

pub mod backup;
pub mod crypto;
pub mod error;
pub mod keychain;
pub mod schema;
pub mod ssh_config;
pub mod store;

pub use backup::{
    decode_backup, encode_backup, BackupHostEntry, BackupSshKeyEntry, VaultSnapshot,
};
pub use crypto::{
    decrypt, decrypt_field, derive_key, encrypt, encrypt_field, field_aad, generate_salt,
    unwrap_dek, wrap_dek, DataKey, MasterKey, SecretString,
};
pub use error::{VaultError, VaultResult};
pub use keychain::{delete_dek_from_keychain, load_dek_from_keychain, store_dek_in_keychain};
pub use ssh_config::{load_default_ssh_config, parse_ssh_config, ImportedHost};
pub use store::{Vault, VaultStatus};
pub use tc_core::{CoreError, CoreResult};

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use tc_core::{
        AuthMethod, ForwardType, Group, HighlightRule, Host, HostExtraConfig, KnownHost,
        LocalEditor, PortForwardRule, Protocol, Snippet, SshKeyMeta, Tag, TerminalPrefs,
    };
    use uuid::Uuid;

    use super::*;

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_path(name: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir()
            .join(format!("tc_vault_test_{}_{}", std::process::id(), n))
            .join(name)
    }

    fn cleanup(path: &PathBuf) {
        if let Some(parent) = path.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
    }

    #[test]
    fn crypto_roundtrip_and_aad_rejection() {
        let dek = DataKey::generate();
        let ct = encrypt_field(&dek, "hosts", "id-1", "password_enc", "s3cr3t!").unwrap();
        let pt = decrypt_field(&dek, "hosts", "id-1", "password_enc", &ct).unwrap();
        assert_eq!(pt.expose_secret(), "s3cr3t!");

        // Wrong AAD (different row id) must fail.
        assert!(decrypt_field(&dek, "hosts", "id-2", "password_enc", &ct).is_err());
        // Wrong AAD (different column) must fail.
        assert!(decrypt_field(&dek, "hosts", "id-1", "private_key_enc", &ct).is_err());
        // Wrong key must fail.
        let other = DataKey::generate();
        assert!(decrypt_field(&other, "hosts", "id-1", "password_enc", &ct).is_err());
    }

    #[test]
    fn kdf_wrap_unwrap_and_wrong_password() {
        let salt = generate_salt();
        let kek = derive_key("correct-horse-battery-staple", &salt).unwrap();
        let dek = DataKey::generate();
        let wrapped = wrap_dek(&kek, &dek).unwrap();

        let unwrapped = unwrap_dek(&kek, &wrapped).unwrap();
        assert_eq!(unwrapped.as_bytes(), dek.as_bytes());

        let wrong_kek = derive_key("wrong-password", &salt).unwrap();
        assert!(matches!(
            unwrap_dek(&wrong_kek, &wrapped),
            Err(VaultError::InvalidPassword)
        ));
    }

    #[test]
    fn vault_lifecycle_and_full_crud() {
        let db = temp_path("vault.db");
        let vault = Vault::open(&db).unwrap();
        assert!(!vault.is_initialized().unwrap());
        assert_eq!(vault.status(), VaultStatus::Locked);

        // Operations while locked must fail.
        assert!(matches!(vault.list_hosts(), Err(VaultError::Locked)));

        // Initialize -> unlocks automatically.
        vault.initialize("master-pass-123").unwrap();
        assert!(vault.is_initialized().unwrap());
        assert_eq!(vault.status(), VaultStatus::Unlocked);
        assert!(matches!(
            vault.initialize("again"),
            Err(VaultError::AlreadyInitialized)
        ));

        // Lock -> wrong password fails -> right password succeeds.
        vault.lock();
        assert_eq!(vault.status(), VaultStatus::Locked);
        assert!(matches!(
            vault.unlock_with_password("nope"),
            Err(VaultError::InvalidPassword)
        ));
        vault.unlock_with_password("master-pass-123").unwrap();
        assert_eq!(vault.status(), VaultStatus::Unlocked);

        let now = 1_700_000_000;

        // Groups
        let group = Group {
            id: Uuid::now_v7(),
            parent_id: None,
            name: "Production".into(),
            icon: Some("server".into()),
            sort_order: 1,
            created_at: now,
            updated_at: now,
        };
        vault.upsert_group(&group).unwrap();
        assert_eq!(vault.list_groups().unwrap(), vec![group.clone()]);

        // Tags
        let tag = Tag {
            id: Uuid::now_v7(),
            name: "critical".into(),
            color: Some("#ff5555".into()),
        };
        vault.upsert_tag(&tag).unwrap();
        assert_eq!(vault.list_tags().unwrap(), vec![tag.clone()]);

        // SSH Keys
        let key_meta = SshKeyMeta {
            id: Uuid::now_v7(),
            name: "deploy-ed25519".into(),
            key_type: "ed25519".into(),
            public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA...".into(),
            fingerprint: "SHA256:abcdef123456".into(),
            has_passphrase: true,
            created_at: now,
            updated_at: now,
        };
        vault
            .save_ssh_key(&key_meta, "PRIVATE KEY PEM", Some("key-pass"))
            .unwrap();
        assert_eq!(vault.list_ssh_keys().unwrap(), vec![key_meta.clone()]);
        let (priv_key, pass) = vault.get_ssh_key_secret(&key_meta.id.to_string()).unwrap();
        assert_eq!(priv_key.expose_secret(), "PRIVATE KEY PEM");
        assert_eq!(pass.unwrap().expose_secret(), "key-pass");

        // Hosts (with encrypted password + tags)
        let host = Host {
            id: Uuid::now_v7(),
            group_id: Some(group.id),
            label: "prod-api-1".into(),
            protocol: Protocol::Ssh,
            hostname: Some("10.0.0.1".into()),
            port: Some(22),
            username: Some("deploy".into()),
            auth_method: Some(AuthMethod::Password),
            ssh_key_id: Some(key_meta.id),
            jump_host_id: None,
            tags: vec!["critical".into(), "api".into()],
            extra_config: HostExtraConfig {
                keepalive_secs: Some(30),
                ..Default::default()
            },
            last_connected: None,
            created_at: now,
            updated_at: now,
        };
        vault.upsert_host(&host, Some("super-secret-pw")).unwrap();
        let loaded = vault.get_host(&host.id.to_string()).unwrap().unwrap();
        assert_eq!(loaded.label, "prod-api-1");
        assert_eq!(loaded.tags, vec!["api", "critical"]);
        assert_eq!(
            vault
                .get_host_password(&host.id.to_string())
                .unwrap()
                .unwrap()
                .expose_secret(),
            "super-secret-pw"
        );

        // Updating host with password = None preserves existing password.
        let mut updated = loaded.clone();
        updated.label = "prod-api-1-renamed".into();
        vault.upsert_host(&updated, None).unwrap();
        assert_eq!(
            vault
                .get_host_password(&host.id.to_string())
                .unwrap()
                .unwrap()
                .expose_secret(),
            "super-secret-pw"
        );

        vault.touch_host_connected(&host.id.to_string()).unwrap();
        assert!(vault
            .get_host(&host.id.to_string())
            .unwrap()
            .unwrap()
            .last_connected
            .is_some());

        // Port Forwards
        let pf = PortForwardRule {
            id: Uuid::now_v7(),
            label: "pg-tunnel".into(),
            host_id: host.id,
            forward_type: ForwardType::Local,
            bind_address: "127.0.0.1".into(),
            bind_port: 5432,
            target_host: Some("127.0.0.1".into()),
            target_port: Some(5432),
            auto_start: true,
            created_at: now,
            updated_at: now,
        };
        vault.upsert_port_forward(&pf).unwrap();
        assert_eq!(vault.list_port_forwards().unwrap(), vec![pf.clone()]);

        // Snippets
        let snippet = Snippet {
            id: Uuid::now_v7(),
            name: "Restart nginx".into(),
            category: Some("ops".into()),
            script: "sudo systemctl restart {{service}}".into(),
            description: Some("Reload web server".into()),
            created_at: now,
            updated_at: now,
        };
        vault.upsert_snippet(&snippet).unwrap();
        assert_eq!(vault.list_snippets().unwrap(), vec![snippet.clone()]);

        // Known Hosts
        let kh = KnownHost {
            id: Uuid::now_v7(),
            hostname: "10.0.0.1".into(),
            port: 22,
            key_type: "ssh-ed25519".into(),
            fingerprint: "SHA256:xyz789".into(),
            public_key: "ssh-ed25519 AAA...".into(),
            trusted_at: now,
        };
        vault.trust_known_host(&kh).unwrap();
        assert_eq!(
            vault.find_known_host("10.0.0.1", 22, "ssh-ed25519").unwrap(),
            Some(kh.clone())
        );
        assert_eq!(vault.list_known_hosts().unwrap(), vec![kh.clone()]);

        // Backup export & import into a fresh vault
        let backup_path = temp_path("backup.tvault");
        vault.export_backup(&backup_path, "backup-pw-999").unwrap();

        let db2 = temp_path("vault2.db");
        let vault2 = Vault::open(&db2).unwrap();
        vault2.initialize("other-master-pw").unwrap();

        // Wrong backup password rejected.
        assert!(matches!(
            vault2.import_backup(&backup_path, "wrong"),
            Err(VaultError::InvalidPassword)
        ));

        vault2
            .import_backup(&backup_path, "backup-pw-999")
            .unwrap();
        assert_eq!(vault2.list_groups().unwrap().len(), 1);
        assert_eq!(vault2.list_hosts().unwrap().len(), 1);
        assert_eq!(
            vault2
                .get_host_password(&host.id.to_string())
                .unwrap()
                .unwrap()
                .expose_secret(),
            "super-secret-pw"
        );
        assert_eq!(vault2.list_ssh_keys().unwrap().len(), 1);
        let (priv2, pass2) = vault2.get_ssh_key_secret(&key_meta.id.to_string()).unwrap();
        assert_eq!(priv2.expose_secret(), "PRIVATE KEY PEM");
        assert_eq!(pass2.unwrap().expose_secret(), "key-pass");
        assert_eq!(vault2.list_port_forwards().unwrap(), vec![pf.clone()]);
        assert_eq!(vault2.list_snippets().unwrap(), vec![snippet.clone()]);
        assert_eq!(vault2.list_known_hosts().unwrap(), vec![kh.clone()]);

        // Deletes
        vault.delete_known_host(&kh.id.to_string()).unwrap();
        vault.delete_snippet(&snippet.id.to_string()).unwrap();
        vault.delete_port_forward(&pf.id.to_string()).unwrap();
        vault.delete_host(&host.id.to_string()).unwrap();
        vault.delete_ssh_key(&key_meta.id.to_string()).unwrap();
        vault.delete_tag(&tag.id.to_string()).unwrap();
        vault.delete_group(&group.id.to_string()).unwrap();

        assert!(vault.list_hosts().unwrap().is_empty());
        assert!(vault.list_groups().unwrap().is_empty());
        assert!(vault.list_ssh_keys().unwrap().is_empty());
        assert!(vault.list_port_forwards().unwrap().is_empty());
        assert!(vault.list_snippets().unwrap().is_empty());
        assert!(vault.list_known_hosts().unwrap().is_empty());

        cleanup(&db);
        cleanup(&db2);
        cleanup(&backup_path);
    }

    #[test]
    fn parse_ssh_config_entries() {
        let config = r#"
# Global defaults
Host *
    ServerAliveInterval 60

Host prod-api prod-api-alias
    HostName 10.0.1.10
    User deploy
    Port 2222
    IdentityFile ~/.ssh/id_ed25519
    ProxyJump bastion
    ForwardAgent yes

Host bastion
    HostName=bastion.example.com
    User=ec2-user
    ForwardAgent no

Host *.internal
    User ignored
"#;
        let parsed = parse_ssh_config(config);
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].alias, "prod-api");
        assert_eq!(parsed[0].hostname.as_deref(), Some("10.0.1.10"));
        assert_eq!(parsed[0].user.as_deref(), Some("deploy"));
        assert_eq!(parsed[0].port, Some(2222));
        assert!(parsed[0]
            .identity_file
            .as_deref()
            .unwrap()
            .ends_with(".ssh/id_ed25519"));
        assert_eq!(parsed[0].proxy_jump.as_deref(), Some("bastion"));
        assert_eq!(parsed[0].forward_agent, Some(true));

        assert_eq!(parsed[1].alias, "prod-api-alias");
        assert_eq!(parsed[2].alias, "bastion");
        assert_eq!(parsed[2].hostname.as_deref(), Some("bastion.example.com"));
        assert_eq!(parsed[2].user.as_deref(), Some("ec2-user"));
        assert_eq!(parsed[2].forward_agent, Some(false));
    }

    #[test]
    fn terminal_prefs_and_highlight_rules_roundtrip_while_locked() {
        let db = temp_path("prefs.db");
        let vault = Vault::open(&db).unwrap();
        assert_eq!(vault.status(), VaultStatus::Locked);

        // Defaults before anything is saved.
        assert_eq!(vault.load_terminal_prefs().unwrap(), TerminalPrefs::default());
        let defaults = vault.load_highlight_rules().unwrap();
        assert_eq!(defaults.len(), 5);

        // Save and reload prefs while still locked.
        let prefs = TerminalPrefs {
            copy_on_select: false,
            right_click_paste: true,
            cmd_click_url: false,
            highlight_enabled: true,
            local_editor: LocalEditor::Cursor,
            ..Default::default()
        };
        vault.save_terminal_prefs(&prefs).unwrap();
        assert_eq!(vault.load_terminal_prefs().unwrap(), prefs);

        // Save and reload custom highlight rules while locked.
        let rules = vec![HighlightRule {
            id: Uuid::now_v7(),
            name: "Custom".into(),
            pattern: r"\bTODO\b".into(),
            fg_color: Some(0xff00ff),
            bg_color: Some(0x111111),
            bold: true,
            enabled: false,
        }];
        vault.save_highlight_rules(&rules).unwrap();
        assert_eq!(vault.load_highlight_rules().unwrap(), rules);

        cleanup(&db);
    }
}
