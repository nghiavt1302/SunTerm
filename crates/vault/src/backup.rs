use serde::{Deserialize, Serialize};
use tc_core::{Group, Host, KnownHost, PortForwardRule, Snippet, SshKeyMeta, Tag};
use zeroize::Zeroize;

use crate::crypto::{decrypt, derive_key, encrypt, generate_salt, SALT_LEN};
use crate::error::{VaultError, VaultResult};

/// Magic header for `.tvault` backup files.
pub const BACKUP_MAGIC: &[u8; 8] = b"TVAULT01";
pub const BACKUP_VERSION: u8 = 1;
pub const BACKUP_AAD: &[u8] = b"tvault:backup:v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupHostEntry {
    pub host: Host,
    pub password: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupSshKeyEntry {
    pub meta: SshKeyMeta,
    pub private_key_pem: String,
    pub passphrase: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VaultSnapshot {
    pub version: u32,
    pub exported_at: i64,
    pub groups: Vec<Group>,
    pub tags: Vec<Tag>,
    pub ssh_keys: Vec<BackupSshKeyEntry>,
    pub hosts: Vec<BackupHostEntry>,
    pub port_forwards: Vec<PortForwardRule>,
    pub snippets: Vec<Snippet>,
    pub known_hosts: Vec<KnownHost>,
}

/// Serialize, zstd-compress, and encrypt a `VaultSnapshot` into `.tvault` binary format.
///
/// Layout: `MAGIC (8 bytes) || VERSION (1 byte) || SALT (16 bytes) || AEAD(nonce || ciphertext || tag)`
pub fn encode_backup(snapshot: &VaultSnapshot, backup_password: &str) -> VaultResult<Vec<u8>> {
    let mut json = serde_json::to_vec(snapshot)?;
    let mut compressed = zstd::bulk::compress(&json, 3)
        .map_err(|e| VaultError::Crypto(format!("compression failed: {e}")))?;
    json.zeroize();

    let salt = generate_salt();
    let kek = derive_key(backup_password, &salt)?;
    let ciphertext = encrypt(kek.as_bytes(), &compressed, BACKUP_AAD)?;
    compressed.zeroize();

    let mut out = Vec::with_capacity(BACKUP_MAGIC.len() + 1 + SALT_LEN + ciphertext.len());
    out.extend_from_slice(BACKUP_MAGIC);
    out.push(BACKUP_VERSION);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypt, zstd-decompress, and deserialize a `.tvault` binary backup.
pub fn decode_backup(data: &[u8], backup_password: &str) -> VaultResult<VaultSnapshot> {
    let header_len = BACKUP_MAGIC.len() + 1 + SALT_LEN;
    if data.len() < header_len {
        return Err(VaultError::InvalidBackup("file is too short".into()));
    }
    if &data[..BACKUP_MAGIC.len()] != BACKUP_MAGIC {
        return Err(VaultError::InvalidBackup("invalid magic header".into()));
    }
    let version = data[BACKUP_MAGIC.len()];
    if version != BACKUP_VERSION {
        return Err(VaultError::InvalidBackup(format!(
            "unsupported backup version: {version}"
        )));
    }
    let salt_start = BACKUP_MAGIC.len() + 1;
    let salt = &data[salt_start..salt_start + SALT_LEN];
    let ciphertext = &data[header_len..];

    let kek = derive_key(backup_password, salt)?;
    let mut compressed = decrypt(kek.as_bytes(), ciphertext, BACKUP_AAD)
        .map_err(|_| VaultError::InvalidPassword)?;

    // Cap decompressed size to 128 MiB to guard against decompression bombs.
    let mut json = zstd::bulk::decompress(&compressed, 128 * 1024 * 1024)
        .map_err(|e| {
            compressed.zeroize();
            VaultError::InvalidBackup(format!("decompression failed: {e}"))
        })?;
    compressed.zeroize();

    let snapshot: VaultSnapshot = serde_json::from_slice(&json).map_err(|e| {
        json.zeroize();
        VaultError::Serialization(e)
    })?;
    json.zeroize();
    Ok(snapshot)
}
