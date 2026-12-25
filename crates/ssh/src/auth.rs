use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use base64::Engine as _;
use russh::keys::ssh_key::{self, Algorithm, LineEnding};
use russh::keys::{PublicKey, PublicKeyBase64};
use sha2::{Digest, Sha256};
use tc_vault::SecretString;

use crate::error::{SshError, SshResult};

/// A single prompt received during SSH keyboard-interactive authentication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyboardInteractivePrompt {
    pub prompt: String,
    pub echo: bool,
}

/// Server challenge sent during SSH keyboard-interactive authentication (e.g. 2FA/OTP).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyboardInteractiveRequest {
    pub name: String,
    pub instructions: String,
    pub prompts: Vec<KeyboardInteractivePrompt>,
}

/// Async callback that responds to keyboard-interactive prompts.
/// Returning `None` cancels authentication.
pub type KeyboardInteractiveCallback = Arc<
    dyn Fn(KeyboardInteractiveRequest) -> Pin<Box<dyn Future<Output = Option<Vec<String>>> + Send>>
        + Send
        + Sync,
>;

/// Authentication strategy for an SSH connection.
#[derive(Clone)]
pub enum SshAuth {
    /// Authenticate with a password.
    Password(SecretString),
    /// Authenticate with an OpenSSH / PKCS#8 / PEM private key and optional passphrase.
    PrivateKey {
        pem: SecretString,
        passphrase: Option<SecretString>,
    },
    /// Authenticate via the local SSH agent (`SSH_AUTH_SOCK`).
    Agent,
    /// Authenticate via keyboard-interactive (PAM, 2FA/OTP, etc.).
    KeyboardInteractive {
        callback: KeyboardInteractiveCallback,
    },
}

impl fmt::Debug for SshAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Password(_) => f.write_str("SshAuth::Password([REDACTED])"),
            Self::PrivateKey { passphrase, .. } => f
                .debug_struct("SshAuth::PrivateKey")
                .field("pem", &"[REDACTED]")
                .field("has_passphrase", &passphrase.is_some())
                .finish(),
            Self::Agent => f.write_str("SshAuth::Agent"),
            Self::KeyboardInteractive { .. } => f.write_str("SshAuth::KeyboardInteractive(<fn>)"),
        }
    }
}

/// Compute the OpenSSH-style `SHA256:<base64-no-pad>` fingerprint of a public key.
pub fn compute_public_key_fingerprint(key: &PublicKey) -> String {
    let blob = key.public_key_bytes();
    let digest = Sha256::digest(&blob);
    let encoded = base64::engine::general_purpose::STANDARD_NO_PAD.encode(digest);
    format!("SHA256:{encoded}")
}

/// Compute the `SHA256:...` fingerprint from an OpenSSH public key string
/// (e.g. `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA... comment`).
pub fn compute_openssh_pubkey_fingerprint(openssh_pubkey: &str) -> SshResult<String> {
    let parsed = PublicKey::from_openssh(openssh_pubkey.trim())?;
    Ok(compute_public_key_fingerprint(&parsed))
}

/// Decode a private key PEM (with optional passphrase) and compute its public key SHA256 fingerprint.
pub fn compute_private_key_fingerprint(pem: &str, passphrase: Option<&str>) -> SshResult<String> {
    let key = russh::keys::decode_secret_key(pem, passphrase)?;
    Ok(compute_public_key_fingerprint(key.public_key()))
}

/// Generate a new Ed25519 SSH keypair.
///
/// Returns `(public_key_openssh, private_key_pem, sha256_fingerprint)`.
pub fn generate_ed25519_keypair(comment: &str) -> SshResult<(String, String, String)> {
    let mut rng = rand::rng();
    let mut private_key = ssh_key::PrivateKey::random(&mut rng, Algorithm::Ed25519)?;
    private_key.set_comment(comment);

    let public_key = private_key.public_key().clone();
    let public_key_openssh = public_key.to_openssh()?;
    let private_key_pem = private_key
        .to_openssh(LineEnding::LF)
        .map_err(SshError::SshKey)?
        .to_string();
    let fingerprint = compute_public_key_fingerprint(&public_key);

    Ok((public_key_openssh, private_key_pem, fingerprint))
}
