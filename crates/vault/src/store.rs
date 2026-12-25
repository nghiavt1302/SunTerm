use std::path::{Path, PathBuf};
use std::sync::Mutex;

use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
use tc_core::{
    default_highlight_rules, AuthMethod, ForwardType, Group, HighlightRule, Host, HostExtraConfig,
    KnownHost, PortForwardRule, Protocol, Snippet, SshKeyMeta, Tag, TerminalPrefs,
};
use uuid::Uuid;

use crate::backup::{
    decode_backup, encode_backup, BackupHostEntry, BackupSshKeyEntry, VaultSnapshot,
};
use crate::crypto::{
    decrypt_field, derive_key, encrypt_field, generate_salt, unwrap_dek, wrap_dek, DataKey,
    SecretString,
};
use crate::error::{VaultError, VaultResult};
use crate::keychain::{delete_dek_from_keychain, load_dek_from_keychain, store_dek_in_keychain};
use crate::schema::configure_and_migrate;

const META_SALT: &str = "kdf_salt";
const META_WRAPPED_DEK: &str = "wrapped_dek";
const META_TERMINAL_PREFS: &str = "terminal_prefs";
const META_HIGHLIGHT_RULES: &str = "highlight_rules";

/// Lock state of the vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VaultStatus {
    #[default]
    Locked,
    Unlocked,
}

struct VaultInner {
    conn: Connection,
    dek: Option<DataKey>,
}

/// Encrypted local SQLite vault.
///
/// Internally protected by a `Mutex`, so `Vault` is `Send + Sync` and safe to
/// share across GPUI and Tokio tasks.
pub struct Vault {
    inner: Mutex<VaultInner>,
}

impl Vault {
    /// Open (or create) a vault SQLite database at `path`.
    /// Creates parent directories if they do not exist.
    pub fn open(path: impl AsRef<Path>) -> VaultResult<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(path)?;
        configure_and_migrate(&conn)?;
        Ok(Self {
            inner: Mutex::new(VaultInner { conn, dek: None }),
        })
    }

    /// Default vault database path: `~/Library/Application Support/SunTerm/vault.db`.
    ///
    /// If `SunTerm/vault.db` does not exist yet and a legacy
    /// `TerminalClient/vault.db` exists, copies the legacy database into
    /// `SunTerm/vault.db` (falling back to the legacy path if copying fails).
    pub fn default_path() -> PathBuf {
        let base = dirs::data_dir().unwrap_or_else(|| PathBuf::from("."));
        Self::resolve_vault_path(&base)
    }

    pub(crate) fn resolve_vault_path(base: &Path) -> PathBuf {
        let target = base.join("SunTerm").join("vault.db");
        if target.exists() {
            return target;
        }
        let legacy = base.join("TerminalClient").join("vault.db");
        if legacy.exists() {
            if let Some(parent) = target.parent() {
                if std::fs::create_dir_all(parent).is_ok()
                    && std::fs::copy(&legacy, &target).is_ok()
                {
                    return target;
                }
            }
            return legacy;
        }
        target
    }

    fn lock_inner(&self) -> std::sync::MutexGuard<'_, VaultInner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Returns `true` if a master password and wrapped DEK have already been configured.
    pub fn is_initialized(&self) -> VaultResult<bool> {
        let inner = self.lock_inner();
        let exists: Option<i64> = inner
            .conn
            .query_row(
                "SELECT 1 FROM vault_meta WHERE key = ?1",
                [META_WRAPPED_DEK],
                |row| row.get(0),
            )
            .optional()?;
        Ok(exists.is_some())
    }

    /// Returns whether the vault currently holds a live DEK in memory.
    pub fn status(&self) -> VaultStatus {
        let inner = self.lock_inner();
        if inner.dek.is_some() {
            VaultStatus::Unlocked
        } else {
            VaultStatus::Locked
        }
    }

    /// Initialize a brand-new vault with `master_password`, generating a fresh salt and DEK,
    /// and leaving the vault unlocked.
    pub fn initialize(&self, master_password: &str) -> VaultResult<()> {
        let mut inner = self.lock_inner();
        let exists: Option<i64> = inner
            .conn
            .query_row(
                "SELECT 1 FROM vault_meta WHERE key = ?1",
                [META_WRAPPED_DEK],
                |row| row.get(0),
            )
            .optional()?;
        if exists.is_some() {
            return Err(VaultError::AlreadyInitialized);
        }

        let salt = generate_salt();
        let kek = derive_key(master_password, &salt)?;
        let dek = DataKey::generate();
        let wrapped = wrap_dek(&kek, &dek)?;

        let tx = inner.conn.transaction()?;
        tx.execute(
            "INSERT INTO vault_meta (key, value) VALUES (?1, ?2)",
            params![META_SALT, salt.as_slice()],
        )?;
        tx.execute(
            "INSERT INTO vault_meta (key, value) VALUES (?1, ?2)",
            params![META_WRAPPED_DEK, wrapped],
        )?;
        tx.commit()?;

        inner.dek = Some(dek);
        Ok(())
    }

    /// Unlock the vault using the master password.
    pub fn unlock_with_password(&self, master_password: &str) -> VaultResult<()> {
        let mut inner = self.lock_inner();
        let salt: Vec<u8> = inner
            .conn
            .query_row(
                "SELECT value FROM vault_meta WHERE key = ?1",
                [META_SALT],
                |row| row.get(0),
            )
            .optional()?
            .ok_or(VaultError::NotInitialized)?;
        let wrapped: Vec<u8> = inner
            .conn
            .query_row(
                "SELECT value FROM vault_meta WHERE key = ?1",
                [META_WRAPPED_DEK],
                |row| row.get(0),
            )
            .optional()?
            .ok_or(VaultError::NotInitialized)?;

        let kek = derive_key(master_password, &salt)?;
        let dek = unwrap_dek(&kek, &wrapped)?;
        inner.dek = Some(dek);
        Ok(())
    }

    /// Store the currently unlocked DEK in macOS Keychain for quick / Touch ID unlock.
    pub fn enable_keychain_unlock(&self) -> VaultResult<()> {
        let inner = self.lock_inner();
        let dek = inner.dek.as_ref().ok_or(VaultError::Locked)?;
        store_dek_in_keychain(dek)
    }

    /// Remove the stored DEK from macOS Keychain.
    pub fn disable_keychain_unlock(&self) -> VaultResult<()> {
        delete_dek_from_keychain()
    }

    /// Unlock the vault by loading the DEK from macOS Keychain.
    pub fn unlock_with_keychain(&self) -> VaultResult<()> {
        let mut inner = self.lock_inner();
        let exists: Option<i64> = inner
            .conn
            .query_row(
                "SELECT 1 FROM vault_meta WHERE key = ?1",
                [META_WRAPPED_DEK],
                |row| row.get(0),
            )
            .optional()?;
        if exists.is_none() {
            return Err(VaultError::NotInitialized);
        }
        let dek = load_dek_from_keychain()?;
        inner.dek = Some(dek);
        Ok(())
    }

    /// Lock the vault and zeroize the DEK in memory.
    pub fn lock(&self) {
        let mut inner = self.lock_inner();
        inner.dek = None;
    }

    // -------------------------------------------------------------------------
    // Terminal Preferences & Highlight Rules (non-secret vault_meta JSON)
    // -------------------------------------------------------------------------

    /// Load terminal preferences from `vault_meta`.
    /// Works whether the vault is locked or unlocked.
    pub fn load_terminal_prefs(&self) -> VaultResult<TerminalPrefs> {
        let inner = self.lock_inner();
        let raw: Option<Vec<u8>> = inner
            .conn
            .query_row(
                "SELECT value FROM vault_meta WHERE key = ?1",
                [META_TERMINAL_PREFS],
                |row| row.get(0),
            )
            .optional()?;
        match raw {
            Some(bytes) => Ok(serde_json::from_slice(&bytes)?),
            None => Ok(TerminalPrefs::default()),
        }
    }

    /// Persist terminal preferences in `vault_meta`.
    /// Works whether the vault is locked or unlocked.
    pub fn save_terminal_prefs(&self, prefs: &TerminalPrefs) -> VaultResult<()> {
        let json = serde_json::to_vec(prefs)?;
        let inner = self.lock_inner();
        inner.conn.execute(
            "INSERT INTO vault_meta (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![META_TERMINAL_PREFS, json],
        )?;
        Ok(())
    }

    /// Load terminal highlight rules from `vault_meta`, returning
    /// `default_highlight_rules()` when none have been saved yet.
    /// Works whether the vault is locked or unlocked.
    pub fn load_highlight_rules(&self) -> VaultResult<Vec<HighlightRule>> {
        let inner = self.lock_inner();
        let raw: Option<Vec<u8>> = inner
            .conn
            .query_row(
                "SELECT value FROM vault_meta WHERE key = ?1",
                [META_HIGHLIGHT_RULES],
                |row| row.get(0),
            )
            .optional()?;
        match raw {
            Some(bytes) => Ok(serde_json::from_slice(&bytes)?),
            None => Ok(default_highlight_rules()),
        }
    }

    /// Persist terminal highlight rules in `vault_meta`.
    /// Works whether the vault is locked or unlocked.
    pub fn save_highlight_rules(&self, rules: &[HighlightRule]) -> VaultResult<()> {
        let json = serde_json::to_vec(rules)?;
        let inner = self.lock_inner();
        inner.conn.execute(
            "INSERT INTO vault_meta (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![META_HIGHLIGHT_RULES, json],
        )?;
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Groups
    // -------------------------------------------------------------------------

    pub fn list_groups(&self) -> VaultResult<Vec<Group>> {
        let inner = self.lock_inner();
        require_unlocked(&inner)?;
        let mut stmt = inner.conn.prepare(
            "SELECT id, parent_id, name, icon, sort_order, created_at, updated_at
             FROM groups ORDER BY sort_order ASC, name ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Option<String>>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Option<String>>(3)?,
                row.get::<_, i32>(4)?,
                row.get::<_, i64>(5)?,
                row.get::<_, i64>(6)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, parent_id, name, icon, sort_order, created_at, updated_at) = row?;
            out.push(Group {
                id: parse_uuid(&id)?,
                parent_id: parse_opt_uuid(parent_id)?,
                name,
                icon,
                sort_order,
                created_at,
                updated_at,
            });
        }
        Ok(out)
    }

    pub fn upsert_group(&self, group: &Group) -> VaultResult<()> {
        let inner = self.lock_inner();
        require_unlocked(&inner)?;
        inner.conn.execute(
            "INSERT INTO groups (id, parent_id, name, icon, sort_order, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(id) DO UPDATE SET
                 parent_id = excluded.parent_id,
                 name = excluded.name,
                 icon = excluded.icon,
                 sort_order = excluded.sort_order,
                 updated_at = excluded.updated_at",
            params![
                group.id.to_string(),
                group.parent_id.map(|u| u.to_string()),
                group.name,
                group.icon,
                group.sort_order,
                group.created_at,
                group.updated_at,
            ],
        )?;
        Ok(())
    }

    pub fn delete_group(&self, id: &str) -> VaultResult<()> {
        let inner = self.lock_inner();
        require_unlocked(&inner)?;
        inner
            .conn
            .execute("DELETE FROM groups WHERE id = ?1", [id])?;
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Tags
    // -------------------------------------------------------------------------

    pub fn list_tags(&self) -> VaultResult<Vec<Tag>> {
        let inner = self.lock_inner();
        require_unlocked(&inner)?;
        let mut stmt = inner
            .conn
            .prepare("SELECT id, name, color FROM tags ORDER BY name ASC")?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<String>>(2)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, name, color) = row?;
            out.push(Tag {
                id: parse_uuid(&id)?,
                name,
                color,
            });
        }
        Ok(out)
    }

    pub fn upsert_tag(&self, tag: &Tag) -> VaultResult<()> {
        let inner = self.lock_inner();
        require_unlocked(&inner)?;
        inner.conn.execute(
            "INSERT INTO tags (id, name, color)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(id) DO UPDATE SET
                 name = excluded.name,
                 color = excluded.color",
            params![tag.id.to_string(), tag.name, tag.color],
        )?;
        Ok(())
    }

    pub fn delete_tag(&self, id: &str) -> VaultResult<()> {
        let inner = self.lock_inner();
        require_unlocked(&inner)?;
        inner.conn.execute("DELETE FROM tags WHERE id = ?1", [id])?;
        Ok(())
    }

    // -------------------------------------------------------------------------
    // SSH Keys
    // -------------------------------------------------------------------------

    pub fn list_ssh_keys(&self) -> VaultResult<Vec<SshKeyMeta>> {
        let inner = self.lock_inner();
        require_unlocked(&inner)?;
        let mut stmt = inner.conn.prepare(
            "SELECT id, name, key_type, public_key, fingerprint, passphrase_enc IS NOT NULL, created_at, updated_at
             FROM ssh_keys ORDER BY name ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, bool>(5)?,
                row.get::<_, i64>(6)?,
                row.get::<_, i64>(7)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, name, key_type, public_key, fingerprint, has_passphrase, created_at, updated_at) =
                row?;
            out.push(SshKeyMeta {
                id: parse_uuid(&id)?,
                name,
                key_type,
                public_key,
                fingerprint,
                has_passphrase,
                created_at,
                updated_at,
            });
        }
        Ok(out)
    }

    pub fn save_ssh_key(
        &self,
        meta: &SshKeyMeta,
        private_key_pem: &str,
        passphrase: Option<&str>,
    ) -> VaultResult<()> {
        let inner = self.lock_inner();
        let dek = require_unlocked(&inner)?;
        let id = meta.id.to_string();
        let priv_enc = encrypt_field(dek, "ssh_keys", &id, "private_key_enc", private_key_pem)?;
        let pass_enc = match passphrase {
            Some(p) => Some(encrypt_field(dek, "ssh_keys", &id, "passphrase_enc", p)?),
            None => None,
        };
        inner.conn.execute(
            "INSERT INTO ssh_keys (id, name, key_type, public_key, private_key_enc, passphrase_enc, fingerprint, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(id) DO UPDATE SET
                 name = excluded.name,
                 key_type = excluded.key_type,
                 public_key = excluded.public_key,
                 private_key_enc = excluded.private_key_enc,
                 passphrase_enc = excluded.passphrase_enc,
                 fingerprint = excluded.fingerprint,
                 updated_at = excluded.updated_at",
            params![
                id,
                meta.name,
                meta.key_type,
                meta.public_key,
                priv_enc,
                pass_enc,
                meta.fingerprint,
                meta.created_at,
                meta.updated_at,
            ],
        )?;
        Ok(())
    }

    pub fn get_ssh_key_secret(&self, id: &str) -> VaultResult<(SecretString, Option<SecretString>)> {
        let inner = self.lock_inner();
        let dek = require_unlocked(&inner)?;
        let (priv_enc, pass_enc): (Vec<u8>, Option<Vec<u8>>) = inner
            .conn
            .query_row(
                "SELECT private_key_enc, passphrase_enc FROM ssh_keys WHERE id = ?1",
                [id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?
            .ok_or_else(|| VaultError::NotFound(format!("ssh_key {id}")))?;
        let priv_key = decrypt_field(dek, "ssh_keys", id, "private_key_enc", &priv_enc)?;
        let passphrase = match pass_enc {
            Some(blob) => Some(decrypt_field(dek, "ssh_keys", id, "passphrase_enc", &blob)?),
            None => None,
        };
        Ok((priv_key, passphrase))
    }

    pub fn delete_ssh_key(&self, id: &str) -> VaultResult<()> {
        let inner = self.lock_inner();
        require_unlocked(&inner)?;
        inner
            .conn
            .execute("DELETE FROM ssh_keys WHERE id = ?1", [id])?;
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Hosts
    // -------------------------------------------------------------------------

    pub fn list_hosts(&self) -> VaultResult<Vec<Host>> {
        let inner = self.lock_inner();
        require_unlocked(&inner)?;
        list_hosts_inner(&inner.conn)
    }

    pub fn get_host(&self, host_id: &str) -> VaultResult<Option<Host>> {
        let inner = self.lock_inner();
        require_unlocked(&inner)?;
        get_host_inner(&inner.conn, host_id)
    }

    /// Insert or update a host record.
    ///
    /// If `password` is `Some(pw)`, the password is encrypted and stored.
    /// If `password` is `None`, any existing encrypted password on update is preserved.
    pub fn upsert_host(&self, host: &Host, password: Option<&str>) -> VaultResult<()> {
        let mut inner = self.lock_inner();
        let id = host.id.to_string();
        let password_enc = {
            let dek = require_unlocked(&inner)?;
            match password {
                Some(pw) => Some(encrypt_field(dek, "hosts", &id, "password_enc", pw)?),
                None => None,
            }
        };
        let extra_json = serde_json::to_string(&host.extra_config)?;
        let protocol = protocol_to_str(host.protocol);
        let auth_method = host.auth_method.map(auth_method_to_str);

        let tx = inner.conn.transaction()?;
        if let Some(pw_enc) = password_enc {
            tx.execute(
                "INSERT INTO hosts (
                    id, group_id, label, protocol, hostname, port, username,
                    auth_method, password_enc, ssh_key_id, jump_host_id,
                    extra_config, last_connected, created_at, updated_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
                ON CONFLICT(id) DO UPDATE SET
                    group_id = excluded.group_id,
                    label = excluded.label,
                    protocol = excluded.protocol,
                    hostname = excluded.hostname,
                    port = excluded.port,
                    username = excluded.username,
                    auth_method = excluded.auth_method,
                    password_enc = excluded.password_enc,
                    ssh_key_id = excluded.ssh_key_id,
                    jump_host_id = excluded.jump_host_id,
                    extra_config = excluded.extra_config,
                    last_connected = excluded.last_connected,
                    updated_at = excluded.updated_at",
                params![
                    id,
                    host.group_id.map(|u| u.to_string()),
                    host.label,
                    protocol,
                    host.hostname,
                    host.port.map(|p| p as i64),
                    host.username,
                    auth_method,
                    pw_enc,
                    host.ssh_key_id.map(|u| u.to_string()),
                    host.jump_host_id.map(|u| u.to_string()),
                    extra_json,
                    host.last_connected,
                    host.created_at,
                    host.updated_at,
                ],
            )?;
        } else {
            tx.execute(
                "INSERT INTO hosts (
                    id, group_id, label, protocol, hostname, port, username,
                    auth_method, password_enc, ssh_key_id, jump_host_id,
                    extra_config, last_connected, created_at, updated_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, ?9, ?10, ?11, ?12, ?13, ?14)
                ON CONFLICT(id) DO UPDATE SET
                    group_id = excluded.group_id,
                    label = excluded.label,
                    protocol = excluded.protocol,
                    hostname = excluded.hostname,
                    port = excluded.port,
                    username = excluded.username,
                    auth_method = excluded.auth_method,
                    ssh_key_id = excluded.ssh_key_id,
                    jump_host_id = excluded.jump_host_id,
                    extra_config = excluded.extra_config,
                    last_connected = excluded.last_connected,
                    updated_at = excluded.updated_at",
                params![
                    id,
                    host.group_id.map(|u| u.to_string()),
                    host.label,
                    protocol,
                    host.hostname,
                    host.port.map(|p| p as i64),
                    host.username,
                    auth_method,
                    host.ssh_key_id.map(|u| u.to_string()),
                    host.jump_host_id.map(|u| u.to_string()),
                    extra_json,
                    host.last_connected,
                    host.created_at,
                    host.updated_at,
                ],
            )?;
        }

        // Sync host_tags by tag name (creating missing tag rows automatically).
        tx.execute("DELETE FROM host_tags WHERE host_id = ?1", [&id])?;
        for tag_name in &host.tags {
            let trimmed = tag_name.trim();
            if trimmed.is_empty() {
                continue;
            }
            let existing: Option<String> = tx
                .query_row(
                    "SELECT id FROM tags WHERE name = ?1",
                    [trimmed],
                    |row| row.get(0),
                )
                .optional()?;
            let tag_id = match existing {
                Some(tid) => tid,
                None => {
                    let tid = Uuid::now_v7().to_string();
                    tx.execute(
                        "INSERT INTO tags (id, name, color) VALUES (?1, ?2, NULL)",
                        params![tid, trimmed],
                    )?;
                    tid
                }
            };
            tx.execute(
                "INSERT OR IGNORE INTO host_tags (host_id, tag_id) VALUES (?1, ?2)",
                params![id, tag_id],
            )?;
        }

        tx.commit()?;
        Ok(())
    }

    pub fn get_host_password(&self, host_id: &str) -> VaultResult<Option<SecretString>> {
        let inner = self.lock_inner();
        let dek = require_unlocked(&inner)?;
        get_host_password_inner(&inner.conn, dek, host_id)
    }

    pub fn has_host_password(&self, host_id: &str) -> VaultResult<bool> {
        let inner = self.lock_inner();
        require_unlocked(&inner)?;
        let has_pw: Option<bool> = inner
            .conn
            .query_row(
                "SELECT password_enc IS NOT NULL FROM hosts WHERE id = ?1",
                [host_id],
                |row| row.get(0),
            )
            .optional()?;
        Ok(has_pw.unwrap_or(false))
    }

    pub fn clear_host_password(&self, host_id: &str) -> VaultResult<()> {
        let inner = self.lock_inner();
        require_unlocked(&inner)?;
        inner.conn.execute(
            "UPDATE hosts SET password_enc = NULL WHERE id = ?1",
            [host_id],
        )?;
        Ok(())
    }

    pub fn delete_host(&self, host_id: &str) -> VaultResult<()> {
        let inner = self.lock_inner();
        require_unlocked(&inner)?;
        inner
            .conn
            .execute("DELETE FROM hosts WHERE id = ?1", [host_id])?;
        Ok(())
    }

    pub fn touch_host_connected(&self, host_id: &str) -> VaultResult<()> {
        let inner = self.lock_inner();
        require_unlocked(&inner)?;
        let now = Utc::now().timestamp();
        inner.conn.execute(
            "UPDATE hosts SET last_connected = ?1, updated_at = ?1 WHERE id = ?2",
            params![now, host_id],
        )?;
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Port Forwards
    // -------------------------------------------------------------------------

    pub fn list_port_forwards(&self) -> VaultResult<Vec<PortForwardRule>> {
        let inner = self.lock_inner();
        require_unlocked(&inner)?;
        let mut stmt = inner.conn.prepare(
            "SELECT id, label, host_id, forward_type, bind_address, bind_port,
                    target_host, target_port, auto_start, created_at, updated_at
             FROM port_forwards ORDER BY label ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, i64>(5)?,
                row.get::<_, Option<String>>(6)?,
                row.get::<_, Option<i64>>(7)?,
                row.get::<_, i64>(8)?,
                row.get::<_, i64>(9)?,
                row.get::<_, i64>(10)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (
                id,
                label,
                host_id,
                forward_type,
                bind_address,
                bind_port,
                target_host,
                target_port,
                auto_start,
                created_at,
                updated_at,
            ) = row?;
            out.push(PortForwardRule {
                id: parse_uuid(&id)?,
                label,
                host_id: parse_uuid(&host_id)?,
                forward_type: str_to_forward_type(&forward_type)?,
                bind_address,
                bind_port: bind_port as u16,
                target_host,
                target_port: target_port.map(|p| p as u16),
                auto_start: auto_start != 0,
                created_at,
                updated_at,
            });
        }
        Ok(out)
    }

    pub fn upsert_port_forward(&self, rule: &PortForwardRule) -> VaultResult<()> {
        let inner = self.lock_inner();
        require_unlocked(&inner)?;
        inner.conn.execute(
            "INSERT INTO port_forwards (
                id, label, host_id, forward_type, bind_address, bind_port,
                target_host, target_port, auto_start, created_at, updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
            ON CONFLICT(id) DO UPDATE SET
                label = excluded.label,
                host_id = excluded.host_id,
                forward_type = excluded.forward_type,
                bind_address = excluded.bind_address,
                bind_port = excluded.bind_port,
                target_host = excluded.target_host,
                target_port = excluded.target_port,
                auto_start = excluded.auto_start,
                updated_at = excluded.updated_at",
            params![
                rule.id.to_string(),
                rule.label,
                rule.host_id.to_string(),
                forward_type_to_str(rule.forward_type),
                rule.bind_address,
                rule.bind_port as i64,
                rule.target_host,
                rule.target_port.map(|p| p as i64),
                i64::from(rule.auto_start),
                rule.created_at,
                rule.updated_at,
            ],
        )?;
        Ok(())
    }

    pub fn delete_port_forward(&self, id: &str) -> VaultResult<()> {
        let inner = self.lock_inner();
        require_unlocked(&inner)?;
        inner
            .conn
            .execute("DELETE FROM port_forwards WHERE id = ?1", [id])?;
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Snippets
    // -------------------------------------------------------------------------

    pub fn list_snippets(&self) -> VaultResult<Vec<Snippet>> {
        let inner = self.lock_inner();
        require_unlocked(&inner)?;
        let mut stmt = inner.conn.prepare(
            "SELECT id, name, category, script, description, created_at, updated_at
             FROM snippets ORDER BY name ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<String>>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, Option<String>>(4)?,
                row.get::<_, i64>(5)?,
                row.get::<_, i64>(6)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, name, category, script, description, created_at, updated_at) = row?;
            out.push(Snippet {
                id: parse_uuid(&id)?,
                name,
                category,
                script,
                description,
                created_at,
                updated_at,
            });
        }
        Ok(out)
    }

    pub fn upsert_snippet(&self, snippet: &Snippet) -> VaultResult<()> {
        let inner = self.lock_inner();
        require_unlocked(&inner)?;
        inner.conn.execute(
            "INSERT INTO snippets (id, name, category, script, description, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(id) DO UPDATE SET
                 name = excluded.name,
                 category = excluded.category,
                 script = excluded.script,
                 description = excluded.description,
                 updated_at = excluded.updated_at",
            params![
                snippet.id.to_string(),
                snippet.name,
                snippet.category,
                snippet.script,
                snippet.description,
                snippet.created_at,
                snippet.updated_at,
            ],
        )?;
        Ok(())
    }

    pub fn delete_snippet(&self, id: &str) -> VaultResult<()> {
        let inner = self.lock_inner();
        require_unlocked(&inner)?;
        inner
            .conn
            .execute("DELETE FROM snippets WHERE id = ?1", [id])?;
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Known Hosts
    // -------------------------------------------------------------------------

    pub fn list_known_hosts(&self) -> VaultResult<Vec<KnownHost>> {
        let inner = self.lock_inner();
        require_unlocked(&inner)?;
        let mut stmt = inner.conn.prepare(
            "SELECT id, hostname, port, key_type, fingerprint, public_key, trusted_at
             FROM known_hosts ORDER BY hostname ASC, port ASC, key_type ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, i64>(6)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, hostname, port, key_type, fingerprint, public_key, trusted_at) = row?;
            out.push(KnownHost {
                id: parse_uuid(&id)?,
                hostname,
                port: port as u16,
                key_type,
                fingerprint,
                public_key,
                trusted_at,
            });
        }
        Ok(out)
    }

    pub fn find_known_host(
        &self,
        hostname: &str,
        port: u16,
        key_type: &str,
    ) -> VaultResult<Option<KnownHost>> {
        let inner = self.lock_inner();
        require_unlocked(&inner)?;
        let row = inner
            .conn
            .query_row(
                "SELECT id, hostname, port, key_type, fingerprint, public_key, trusted_at
                 FROM known_hosts WHERE hostname = ?1 AND port = ?2 AND key_type = ?3",
                params![hostname, port as i64, key_type],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, String>(5)?,
                        row.get::<_, i64>(6)?,
                    ))
                },
            )
            .optional()?;
        match row {
            Some((id, hostname, port, key_type, fingerprint, public_key, trusted_at)) => {
                Ok(Some(KnownHost {
                    id: parse_uuid(&id)?,
                    hostname,
                    port: port as u16,
                    key_type,
                    fingerprint,
                    public_key,
                    trusted_at,
                }))
            }
            None => Ok(None),
        }
    }

    pub fn trust_known_host(&self, entry: &KnownHost) -> VaultResult<()> {
        let inner = self.lock_inner();
        require_unlocked(&inner)?;
        inner.conn.execute(
            "INSERT INTO known_hosts (id, hostname, port, key_type, fingerprint, public_key, trusted_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(hostname, port, key_type) DO UPDATE SET
                 fingerprint = excluded.fingerprint,
                 public_key = excluded.public_key,
                 trusted_at = excluded.trusted_at",
            params![
                entry.id.to_string(),
                entry.hostname,
                entry.port as i64,
                entry.key_type,
                entry.fingerprint,
                entry.public_key,
                entry.trusted_at,
            ],
        )?;
        Ok(())
    }

    pub fn delete_known_host(&self, id: &str) -> VaultResult<()> {
        let inner = self.lock_inner();
        require_unlocked(&inner)?;
        inner
            .conn
            .execute("DELETE FROM known_hosts WHERE id = ?1", [id])?;
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Backup (.tvault)
    // -------------------------------------------------------------------------

    /// Export a decrypted snapshot of the unlocked vault to an encrypted `.tvault` file.
    pub fn export_backup(&self, path: impl AsRef<Path>, backup_password: &str) -> VaultResult<()> {
        let groups = self.list_groups()?;
        let tags = self.list_tags()?;
        let key_metas = self.list_ssh_keys()?;
        let mut ssh_keys = Vec::with_capacity(key_metas.len());
        for meta in key_metas {
            let (priv_key, passphrase) = self.get_ssh_key_secret(&meta.id.to_string())?;
            ssh_keys.push(BackupSshKeyEntry {
                meta,
                private_key_pem: priv_key.expose_secret().to_string(),
                passphrase: passphrase.map(|p| p.expose_secret().to_string()),
            });
        }
        let host_list = self.list_hosts()?;
        let mut hosts = Vec::with_capacity(host_list.len());
        for host in host_list {
            let pw = self.get_host_password(&host.id.to_string())?;
            hosts.push(BackupHostEntry {
                host,
                password: pw.map(|p| p.expose_secret().to_string()),
            });
        }
        let port_forwards = self.list_port_forwards()?;
        let snippets = self.list_snippets()?;
        let known_hosts = self.list_known_hosts()?;

        let snapshot = VaultSnapshot {
            version: 1,
            exported_at: Utc::now().timestamp(),
            groups,
            tags,
            ssh_keys,
            hosts,
            port_forwards,
            snippets,
            known_hosts,
        };
        let encoded = encode_backup(&snapshot, backup_password)?;
        if let Some(parent) = path.as_ref().parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        std::fs::write(path, encoded)?;
        Ok(())
    }

    /// Import an encrypted `.tvault` backup into this (unlocked) vault.
    pub fn import_backup(&self, path: impl AsRef<Path>, backup_password: &str) -> VaultResult<()> {
        {
            let inner = self.lock_inner();
            require_unlocked(&inner)?;
        }
        let data = std::fs::read(path)?;
        let snapshot = decode_backup(&data, backup_password)?;

        for group in &snapshot.groups {
            self.upsert_group(group)?;
        }
        for tag in &snapshot.tags {
            self.upsert_tag(tag)?;
        }
        for key in &snapshot.ssh_keys {
            self.save_ssh_key(&key.meta, &key.private_key_pem, key.passphrase.as_deref())?;
        }
        for entry in &snapshot.hosts {
            self.upsert_host(&entry.host, entry.password.as_deref())?;
        }
        for pf in &snapshot.port_forwards {
            self.upsert_port_forward(pf)?;
        }
        for snippet in &snapshot.snippets {
            self.upsert_snippet(snippet)?;
        }
        for kh in &snapshot.known_hosts {
            self.trust_known_host(kh)?;
        }
        Ok(())
    }
}

// -----------------------------------------------------------------------------
// Internal helpers
// -----------------------------------------------------------------------------

fn require_unlocked(inner: &VaultInner) -> VaultResult<&DataKey> {
    inner.dek.as_ref().ok_or(VaultError::Locked)
}

fn parse_uuid(s: &str) -> VaultResult<Uuid> {
    Uuid::parse_str(s).map_err(|e| VaultError::InvalidId(format!("{s}: {e}")))
}

fn parse_opt_uuid(s: Option<String>) -> VaultResult<Option<Uuid>> {
    match s {
        Some(v) => Ok(Some(parse_uuid(&v)?)),
        None => Ok(None),
    }
}

fn protocol_to_str(p: Protocol) -> &'static str {
    match p {
        Protocol::Local => "local",
        Protocol::Ssh => "ssh",
        Protocol::Mosh => "mosh",
        Protocol::Serial => "serial",
        Protocol::Telnet => "telnet",
    }
}

fn str_to_protocol(s: &str) -> VaultResult<Protocol> {
    match s {
        "local" => Ok(Protocol::Local),
        "ssh" => Ok(Protocol::Ssh),
        "mosh" => Ok(Protocol::Mosh),
        "serial" => Ok(Protocol::Serial),
        "telnet" => Ok(Protocol::Telnet),
        other => Err(VaultError::InvalidId(format!("unknown protocol: {other}"))),
    }
}

fn auth_method_to_str(m: AuthMethod) -> &'static str {
    match m {
        AuthMethod::Password => "password",
        AuthMethod::Key => "key",
        AuthMethod::Agent => "agent",
        AuthMethod::Interactive => "interactive",
    }
}

fn str_to_auth_method(s: &str) -> VaultResult<AuthMethod> {
    match s {
        "password" => Ok(AuthMethod::Password),
        "key" => Ok(AuthMethod::Key),
        "agent" => Ok(AuthMethod::Agent),
        "interactive" => Ok(AuthMethod::Interactive),
        other => Err(VaultError::InvalidId(format!(
            "unknown auth method: {other}"
        ))),
    }
}

fn forward_type_to_str(f: ForwardType) -> &'static str {
    match f {
        ForwardType::Local => "local",
        ForwardType::Remote => "remote",
        ForwardType::Dynamic => "dynamic",
    }
}

fn str_to_forward_type(s: &str) -> VaultResult<ForwardType> {
    match s {
        "local" => Ok(ForwardType::Local),
        "remote" => Ok(ForwardType::Remote),
        "dynamic" => Ok(ForwardType::Dynamic),
        other => Err(VaultError::InvalidId(format!(
            "unknown forward type: {other}"
        ))),
    }
}

fn load_host_tags(conn: &Connection, host_id: &str) -> VaultResult<Vec<String>> {
    let mut stmt = conn.prepare(
        "SELECT t.name FROM tags t
         JOIN host_tags ht ON ht.tag_id = t.id
         WHERE ht.host_id = ?1
         ORDER BY t.name ASC",
    )?;
    let rows = stmt.query_map([host_id], |row| row.get::<_, String>(0))?;
    let mut tags = Vec::new();
    for r in rows {
        tags.push(r?);
    }
    Ok(tags)
}

#[allow(clippy::type_complexity)]
fn row_to_host(
    conn: &Connection,
    row: (
        String,
        Option<String>,
        String,
        String,
        Option<String>,
        Option<i64>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<i64>,
        i64,
        i64,
    ),
) -> VaultResult<Host> {
    let (
        id,
        group_id,
        label,
        protocol,
        hostname,
        port,
        username,
        auth_method,
        ssh_key_id,
        jump_host_id,
        extra_config,
        last_connected,
        created_at,
        updated_at,
    ) = row;
    let tags = load_host_tags(conn, &id)?;
    let extra_config: HostExtraConfig = match extra_config {
        Some(ref json) if !json.is_empty() => serde_json::from_str(json)?,
        _ => HostExtraConfig::default(),
    };
    Ok(Host {
        id: parse_uuid(&id)?,
        group_id: parse_opt_uuid(group_id)?,
        label,
        protocol: str_to_protocol(&protocol)?,
        hostname,
        port: port.map(|p| p as u16),
        username,
        auth_method: match auth_method {
            Some(ref m) => Some(str_to_auth_method(m)?),
            None => None,
        },
        ssh_key_id: parse_opt_uuid(ssh_key_id)?,
        jump_host_id: parse_opt_uuid(jump_host_id)?,
        tags,
        extra_config,
        last_connected,
        created_at,
        updated_at,
    })
}

fn list_hosts_inner(conn: &Connection) -> VaultResult<Vec<Host>> {
    let mut stmt = conn.prepare(
        "SELECT id, group_id, label, protocol, hostname, port, username,
                auth_method, ssh_key_id, jump_host_id, extra_config,
                last_connected, created_at, updated_at
         FROM hosts ORDER BY label ASC",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok((
            row.get(0)?,
            row.get(1)?,
            row.get(2)?,
            row.get(3)?,
            row.get(4)?,
            row.get(5)?,
            row.get(6)?,
            row.get(7)?,
            row.get(8)?,
            row.get(9)?,
            row.get(10)?,
            row.get(11)?,
            row.get(12)?,
            row.get(13)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row_to_host(conn, row?)?);
    }
    Ok(out)
}

fn get_host_inner(conn: &Connection, host_id: &str) -> VaultResult<Option<Host>> {
    let row = conn
        .query_row(
            "SELECT id, group_id, label, protocol, hostname, port, username,
                    auth_method, ssh_key_id, jump_host_id, extra_config,
                    last_connected, created_at, updated_at
             FROM hosts WHERE id = ?1",
            [host_id],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                    row.get(7)?,
                    row.get(8)?,
                    row.get(9)?,
                    row.get(10)?,
                    row.get(11)?,
                    row.get(12)?,
                    row.get(13)?,
                ))
            },
        )
        .optional()?;
    match row {
        Some(r) => Ok(Some(row_to_host(conn, r)?)),
        None => Ok(None),
    }
}

fn get_host_password_inner(
    conn: &Connection,
    dek: &DataKey,
    host_id: &str,
) -> VaultResult<Option<SecretString>> {
    let blob: Option<Vec<u8>> = conn
        .query_row(
            "SELECT password_enc FROM hosts WHERE id = ?1",
            [host_id],
            |row| row.get(0),
        )
        .optional()?
        .flatten();
    match blob {
        Some(b) => Ok(Some(decrypt_field(dek, "hosts", host_id, "password_enc", &b)?)),
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_vault_path_migrates_legacy_db() {
        let base = std::env::temp_dir().join(format!(
            "sunterm_vault_migrate_{}",
            Uuid::now_v7()
        ));
        let legacy_dir = base.join("TerminalClient");
        std::fs::create_dir_all(&legacy_dir).unwrap();
        let legacy_db = legacy_dir.join("vault.db");
        std::fs::write(&legacy_db, b"legacy-vault-bytes").unwrap();

        let resolved = Vault::resolve_vault_path(&base);
        let expected = base.join("SunTerm").join("vault.db");
        assert_eq!(resolved, expected);
        assert!(expected.exists());
        assert_eq!(std::fs::read(&expected).unwrap(), b"legacy-vault-bytes");
        // Legacy file remains untouched as a safe backup.
        assert!(legacy_db.exists());

        // Subsequent call returns SunTerm/vault.db without overwriting it.
        std::fs::write(&expected, b"new-vault-bytes").unwrap();
        let resolved_again = Vault::resolve_vault_path(&base);
        assert_eq!(resolved_again, expected);
        assert_eq!(std::fs::read(&expected).unwrap(), b"new-vault-bytes");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn host_password_has_preserve_and_clear() {
        let path = std::env::temp_dir().join(format!("sunterm_vault_pw_{}.db", Uuid::now_v7()));
        let vault = Vault::open(&path).unwrap();
        vault.initialize("test-master-pw").unwrap();

        let now = Utc::now().timestamp();
        let mut host = Host {
            id: Uuid::now_v7(),
            group_id: None,
            label: "db-1".into(),
            protocol: Protocol::Ssh,
            hostname: Some("10.0.0.5".into()),
            port: Some(22),
            username: Some("admin".into()),
            auth_method: Some(AuthMethod::Password),
            ssh_key_id: None,
            jump_host_id: None,
            tags: Vec::new(),
            extra_config: HostExtraConfig::default(),
            last_connected: None,
            created_at: now,
            updated_at: now,
        };
        let host_id = host.id.to_string();

        // Missing row -> false
        assert!(!vault.has_host_password(&host_id).unwrap());

        // Inserted without password -> false
        vault.upsert_host(&host, None).unwrap();
        assert!(!vault.has_host_password(&host_id).unwrap());

        // Save password -> true
        vault.upsert_host(&host, Some("s3cr3t!")).unwrap();
        assert!(vault.has_host_password(&host_id).unwrap());
        assert_eq!(
            vault
                .get_host_password(&host_id)
                .unwrap()
                .map(|s| s.expose_secret().to_string())
                .as_deref(),
            Some("s3cr3t!")
        );

        // Update host metadata with None password -> preserves existing password
        host.label = "db-1-updated".into();
        vault.upsert_host(&host, None).unwrap();
        assert!(vault.has_host_password(&host_id).unwrap());
        assert_eq!(
            vault
                .get_host_password(&host_id)
                .unwrap()
                .map(|s| s.expose_secret().to_string())
                .as_deref(),
            Some("s3cr3t!")
        );

        // Clear password -> false
        vault.clear_host_password(&host_id).unwrap();
        assert!(!vault.has_host_password(&host_id).unwrap());
        assert!(vault.get_host_password(&host_id).unwrap().is_none());

        let _ = std::fs::remove_file(&path);
    }
}
