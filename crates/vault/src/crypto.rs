use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand::Rng;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{VaultError, VaultResult};

/// Argon2id parameters from ARCHITECTURE.md (m=64MiB, t=3, p=4).
pub const ARGON2_MEMORY_KIB: u32 = 64 * 1024;
pub const ARGON2_ITERATIONS: u32 = 3;
pub const ARGON2_PARALLELISM: u32 = 4;

/// Size of the random Argon2id salt in bytes.
pub const SALT_LEN: usize = 16;

/// Size of XChaCha20-Poly1305 nonce in bytes.
pub const NONCE_LEN: usize = 24;

/// Size of symmetric keys (KEK and DEK) in bytes.
pub const KEY_LEN: usize = 32;

/// AAD used when wrapping/unwrapping the DEK with the KEK.
pub const DEK_WRAP_AAD: &[u8] = b"vault_meta:dek:wrapped";

/// Secret UTF-8 string that zeroizes its backing buffer on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn expose_secret(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for SecretString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretString([REDACTED])")
    }
}

impl PartialEq for SecretString {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl Eq for SecretString {}

/// 32-byte Key Encryption Key derived from a password via Argon2id.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterKey([u8; KEY_LEN]);

impl MasterKey {
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl std::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MasterKey([REDACTED])")
    }
}

/// 32-byte Data Encryption Key used to encrypt individual vault secrets.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DataKey([u8; KEY_LEN]);

impl DataKey {
    pub fn generate() -> Self {
        let mut bytes = [0u8; KEY_LEN];
        rand::rng().fill_bytes(&mut bytes);
        Self(bytes)
    }

    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl std::fmt::Debug for DataKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DataKey([REDACTED])")
    }
}

/// Generate a random 16-byte salt for Argon2id.
pub fn generate_salt() -> [u8; SALT_LEN] {
    let mut salt = [0u8; SALT_LEN];
    rand::rng().fill_bytes(&mut salt);
    salt
}

/// Derive a 32-byte KEK from `password` and `salt` using Argon2id (`m=64MiB, t=3, p=4`).
pub fn derive_key(password: &str, salt: &[u8]) -> VaultResult<MasterKey> {
    if salt.len() < 8 {
        return Err(VaultError::Kdf("salt must be at least 8 bytes".into()));
    }
    let params = Params::new(
        ARGON2_MEMORY_KIB,
        ARGON2_ITERATIONS,
        ARGON2_PARALLELISM,
        Some(KEY_LEN),
    )
    .map_err(|e| VaultError::Kdf(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut out = [0u8; KEY_LEN];
    argon2
        .hash_password_into(password.as_bytes(), salt, &mut out)
        .map_err(|e| VaultError::Kdf(e.to_string()))?;
    Ok(MasterKey(out))
}

/// Encrypt `plaintext` with `key` and `aad` using XChaCha20-Poly1305.
/// Returns `nonce (24 bytes) || ciphertext || tag (16 bytes)`.
pub fn encrypt(key: &[u8; KEY_LEN], plaintext: &[u8], aad: &[u8]) -> VaultResult<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rand::rng().fill_bytes(&mut nonce_bytes);
    let nonce = XNonce::from(nonce_bytes);

    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|e| VaultError::Crypto(e.to_string()))?;

    let mut out = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypt `blob` (`nonce (24 bytes) || ciphertext || tag`) using `key` and `aad`.
pub fn decrypt(key: &[u8; KEY_LEN], blob: &[u8], aad: &[u8]) -> VaultResult<Vec<u8>> {
    if blob.len() < NONCE_LEN + 16 {
        return Err(VaultError::Crypto("ciphertext too short".into()));
    }
    let (nonce_bytes, ciphertext) = blob.split_at(NONCE_LEN);
    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce = XNonce::try_from(nonce_bytes)
        .map_err(|_| VaultError::Crypto("invalid nonce length".into()))?;

    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| VaultError::Crypto("authentication failed".into()))
}

/// Build canonical field AAD: `"{table}:{row_id}:{column}"`.
pub fn field_aad(table: &str, row_id: &str, column: &str) -> Vec<u8> {
    format!("{table}:{row_id}:{column}").into_bytes()
}

/// Encrypt a UTF-8 secret field for a specific table/row/column.
pub fn encrypt_field(
    dek: &DataKey,
    table: &str,
    row_id: &str,
    column: &str,
    plaintext: &str,
) -> VaultResult<Vec<u8>> {
    let aad = field_aad(table, row_id, column);
    encrypt(dek.as_bytes(), plaintext.as_bytes(), &aad)
}

/// Decrypt a UTF-8 secret field for a specific table/row/column.
pub fn decrypt_field(
    dek: &DataKey,
    table: &str,
    row_id: &str,
    column: &str,
    blob: &[u8],
) -> VaultResult<SecretString> {
    let aad = field_aad(table, row_id, column);
    let mut bytes = decrypt(dek.as_bytes(), blob, &aad)?;
    let s = String::from_utf8(bytes.clone()).map_err(|e| {
        bytes.zeroize();
        VaultError::Crypto(format!("invalid UTF-8 in decrypted field: {e}"))
    })?;
    bytes.zeroize();
    Ok(SecretString::new(s))
}

/// Wrap the DEK using the KEK.
pub fn wrap_dek(kek: &MasterKey, dek: &DataKey) -> VaultResult<Vec<u8>> {
    encrypt(kek.as_bytes(), dek.as_bytes(), DEK_WRAP_AAD)
}

/// Unwrap the DEK using the KEK. Returns `VaultError::InvalidPassword` on authentication failure.
pub fn unwrap_dek(kek: &MasterKey, wrapped: &[u8]) -> VaultResult<DataKey> {
    let mut raw = decrypt(kek.as_bytes(), wrapped, DEK_WRAP_AAD)
        .map_err(|_| VaultError::InvalidPassword)?;
    if raw.len() != KEY_LEN {
        raw.zeroize();
        return Err(VaultError::InvalidPassword);
    }
    let mut bytes = [0u8; KEY_LEN];
    bytes.copy_from_slice(&raw);
    raw.zeroize();
    Ok(DataKey::from_bytes(bytes))
}
