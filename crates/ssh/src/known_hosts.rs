use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::Utc;
use tc_core::KnownHost;
use tc_vault::Vault;
use uuid::Uuid;

use crate::error::SshResult;

/// User or policy decision when verifying a remote SSH server's host key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostKeyDecision {
    /// Trust the key for this connection only (do not persist).
    AcceptOnce,
    /// Trust the key and persist it in the known hosts store.
    AcceptAndTrust,
    /// Reject the key and abort the connection.
    Reject,
}

/// Information about a remote host key presented during SSH handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostKeyChallenge {
    pub hostname: String,
    pub port: u16,
    pub key_type: String,
    pub fingerprint: String,
    pub public_key: String,
    /// Populated when a different fingerprint was previously trusted for `(hostname, port, key_type)`.
    pub previous_fingerprint: Option<String>,
}

/// Async host key verifier invoked during SSH KEX (`check_server_key`).
#[async_trait]
pub trait HostKeyVerifier: Send + Sync {
    async fn verify(&self, challenge: HostKeyChallenge) -> SshResult<HostKeyDecision>;
}

/// Callback invoked by [`VaultHostKeyVerifier`] when a host key is unknown or has changed.
pub type HostKeyPromptFn = Arc<
    dyn Fn(HostKeyChallenge) -> Pin<Box<dyn Future<Output = HostKeyDecision> + Send>> + Send + Sync,
>;

/// Trust-On-First-Use (TOFU) host key verifier backed by [`Vault`].
///
/// - If `(hostname, port, key_type)` is already in the vault with a matching fingerprint,
///   the key is accepted automatically without prompting.
/// - If unknown or if the fingerprint changed (possible MITM), `prompt` is invoked.
/// - If `prompt` returns [`HostKeyDecision::AcceptAndTrust`], the new key is saved to the vault.
pub struct VaultHostKeyVerifier {
    vault: Arc<Vault>,
    prompt: HostKeyPromptFn,
}

impl VaultHostKeyVerifier {
    pub fn new(vault: Arc<Vault>, prompt: HostKeyPromptFn) -> Self {
        Self { vault, prompt }
    }
}

#[async_trait]
impl HostKeyVerifier for VaultHostKeyVerifier {
    async fn verify(&self, mut challenge: HostKeyChallenge) -> SshResult<HostKeyDecision> {
        let existing =
            self.vault
                .find_known_host(&challenge.hostname, challenge.port, &challenge.key_type)?;

        if let Some(known) = existing {
            if known.fingerprint == challenge.fingerprint {
                return Ok(HostKeyDecision::AcceptOnce);
            }
            challenge.previous_fingerprint = Some(known.fingerprint);
        }

        let decision = (self.prompt)(challenge.clone()).await;
        if decision == HostKeyDecision::AcceptAndTrust {
            let entry = KnownHost {
                id: Uuid::now_v7(),
                hostname: challenge.hostname,
                port: challenge.port,
                key_type: challenge.key_type,
                fingerprint: challenge.fingerprint,
                public_key: challenge.public_key,
                trusted_at: Utc::now().timestamp(),
            };
            self.vault.trust_known_host(&entry)?;
        }

        Ok(decision)
    }
}

/// Host key verifier that unconditionally accepts all host keys (useful for tests or explicit opt-in).
#[derive(Debug, Default, Clone, Copy)]
pub struct AcceptAllHostKeyVerifier;

#[async_trait]
impl HostKeyVerifier for AcceptAllHostKeyVerifier {
    async fn verify(&self, _challenge: HostKeyChallenge) -> SshResult<HostKeyDecision> {
        Ok(HostKeyDecision::AcceptOnce)
    }
}

/// Host key verifier that rejects all host keys.
#[derive(Debug, Default, Clone, Copy)]
pub struct RejectAllHostKeyVerifier;

#[async_trait]
impl HostKeyVerifier for RejectAllHostKeyVerifier {
    async fn verify(&self, _challenge: HostKeyChallenge) -> SshResult<HostKeyDecision> {
        Ok(HostKeyDecision::Reject)
    }
}
