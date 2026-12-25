use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;

use tc_core::{AuthMethod, Host};
use tc_ssh::{
    HostKeyChallenge, HostKeyDecision, HostKeyVerifier, SshAuth, SshConnectConfig,
    VaultHostKeyVerifier,
};
use tc_vault::{SecretString, Vault};
use tokio::sync::oneshot;
use uuid::Uuid;

/// Request sent from a background SSH handshake to the GPUI thread so the user
/// can review and decide on an unknown or changed host key (TOFU).
pub struct HostKeyPromptRequest {
    pub challenge: HostKeyChallenge,
    pub respond: oneshot::Sender<HostKeyDecision>,
}

/// Build a [`VaultHostKeyVerifier`] that bridges unknown/changed host key challenges
/// to the GPUI UI thread via `prompt_tx`.
pub fn create_vault_host_key_verifier(
    vault: Arc<Vault>,
    prompt_tx: flume::Sender<HostKeyPromptRequest>,
) -> Arc<dyn HostKeyVerifier> {
    Arc::new(VaultHostKeyVerifier::new(
        vault,
        Arc::new(move |challenge| {
            let prompt_tx = prompt_tx.clone();
            Box::pin(async move {
                let (tx, rx) = oneshot::channel();
                let req = HostKeyPromptRequest {
                    challenge,
                    respond: tx,
                };
                if prompt_tx.send(req).is_err() {
                    return HostKeyDecision::Reject;
                }
                rx.await.unwrap_or(HostKeyDecision::Reject)
            })
        }),
    ))
}

/// Build an [`SshConnectConfig`] from a saved [`Host`] in the [`Vault`],
/// recursively resolving any configured `jump_host_id` (`ProxyJump`) with cycle protection.
pub fn build_ssh_config_for_host(
    host: &Host,
    vault: &Vault,
    verifier: Arc<dyn HostKeyVerifier>,
) -> Result<SshConnectConfig, String> {
    let mut visited = HashSet::new();
    build_ssh_config_inner(host, vault, verifier, &mut visited)
}

fn build_ssh_config_inner(
    host: &Host,
    vault: &Vault,
    verifier: Arc<dyn HostKeyVerifier>,
    visited: &mut HashSet<Uuid>,
) -> Result<SshConnectConfig, String> {
    if !visited.insert(host.id) {
        return Err(format!("Circular ProxyJump chain detected at '{}'", host.label));
    }

    let hostname = host
        .hostname
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("Host '{}' is missing a hostname", host.label))?
        .to_string();

    let port = host.port.unwrap_or(22);
    let username = host
        .username
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(default_username);

    let auth = resolve_host_auth(host, vault)?;

    let mut cfg = SshConnectConfig::new(hostname, port, username, auth)
        .with_keepalive(host.extra_config.keepalive_secs.or(Some(30)))
        .with_host_key_verifier(verifier.clone());

    if let Some(jump_id) = host.jump_host_id {
        let jump_host = vault
            .get_host(&jump_id.to_string())
            .map_err(|e| format!("Failed to load jump host: {e}"))?
            .ok_or_else(|| "Configured jump host not found in vault".to_string())?;
        let jump_cfg = build_ssh_config_inner(&jump_host, vault, verifier, visited)?;
        cfg = cfg.with_jump_host(jump_cfg);
    }

    Ok(cfg)
}

fn resolve_host_auth(host: &Host, vault: &Vault) -> Result<SshAuth, String> {
    match host.auth_method.unwrap_or(AuthMethod::Agent) {
        AuthMethod::Password => {
            let pw = vault
                .get_host_password(&host.id.to_string())
                .map_err(|e| format!("Failed to read host password: {e}"))?
                .ok_or_else(|| {
                    format!(
                        "Host '{}' uses Password auth but has no saved password",
                        host.label
                    )
                })?;
            Ok(SshAuth::Password(pw))
        }
        AuthMethod::Key => {
            if let Some(key_id) = host.ssh_key_id {
                let (pem, passphrase) = vault
                    .get_ssh_key_secret(&key_id.to_string())
                    .map_err(|e| format!("Failed to read SSH key from vault: {e}"))?;
                return Ok(SshAuth::PrivateKey { pem, passphrase });
            }

            if let Some(raw_path) = host
                .extra_config
                .identity_file
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let path = expand_tilde(raw_path);
                let raw_pem = std::fs::read_to_string(&path).map_err(|e| {
                    format!(
                        "Failed to read SSH private key file '{}': {e}",
                        path.display()
                    )
                })?;
                let passphrase = vault
                    .get_host_password(&host.id.to_string())
                    .map_err(|e| format!("Failed to read key passphrase from vault: {e}"))?;
                return Ok(SshAuth::PrivateKey {
                    pem: SecretString::new(raw_pem),
                    passphrase,
                });
            }

            Err(format!(
                "Host '{}' uses SSH Key auth but neither a Vault key nor a key file path is configured",
                host.label
            ))
        }
        AuthMethod::Agent => Ok(SshAuth::Agent),
        AuthMethod::Interactive => {
            // Fall back to saved password if present, otherwise empty interactive response.
            let saved_pw = vault
                .get_host_password(&host.id.to_string())
                .ok()
                .flatten()
                .map(|s: SecretString| s.expose_secret().to_string());
            Ok(SshAuth::KeyboardInteractive {
                callback: Arc::new(move |req| {
                    let saved = saved_pw.clone();
                    Box::pin(async move {
                        let answers = req
                            .prompts
                            .iter()
                            .map(|_| saved.clone().unwrap_or_default())
                            .collect();
                        Some(answers)
                    })
                }),
            })
        }
    }
}

/// Parsed quick-connect SSH target (`user@host:port`, `user@host`, `host:port`, or `host`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuickConnectTarget {
    pub username: String,
    pub hostname: String,
    pub port: u16,
}

impl QuickConnectTarget {
    pub fn display_label(&self) -> String {
        if self.port == 22 {
            format!("{}@{}", self.username, self.hostname)
        } else {
            format!("{}@{}:{}", self.username, self.hostname, self.port)
        }
    }
}

/// Expand a leading `~` or `~/` path prefix using the user's home directory.
pub fn expand_tilde(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    if trimmed == "~" {
        return dirs::home_dir().unwrap_or_else(|| PathBuf::from(trimmed));
    }
    if let Some(rest) = trimmed.strip_prefix("~/") {
        if let Some(home) = dirs::home_dir() {
            return home.join(rest);
        }
    }
    PathBuf::from(trimmed)
}

pub fn default_username() -> String {
    std::env::var("USER")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "root".to_string())
}

/// Parse a user-entered quick-connect string like `deploy@10.0.0.1:2222`, `root@server`, or `example.com`.
pub fn parse_quick_connect_target(raw: &str) -> Option<QuickConnectTarget> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains(char::is_whitespace) {
        return None;
    }

    let (username, host_port) = match trimmed.split_once('@') {
        Some((user, rest)) if !user.is_empty() && !rest.is_empty() => (user.to_string(), rest),
        Some(_) => return None,
        None => (default_username(), trimmed),
    };

    let (hostname, port) = match host_port.rsplit_once(':') {
        Some((h, p)) if !h.is_empty() => {
            let parsed_port = p.parse::<u16>().ok()?;
            (h.to_string(), parsed_port)
        }
        _ => (host_port.to_string(), 22),
    };

    if hostname.is_empty() {
        return None;
    }

    Some(QuickConnectTarget {
        username,
        hostname,
        port,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_quick_connect_targets() {
        assert_eq!(
            parse_quick_connect_target("deploy@10.0.0.1:2222"),
            Some(QuickConnectTarget {
                username: "deploy".into(),
                hostname: "10.0.0.1".into(),
                port: 2222,
            })
        );
        assert_eq!(
            parse_quick_connect_target("root@prod.example.com"),
            Some(QuickConnectTarget {
                username: "root".into(),
                hostname: "prod.example.com".into(),
                port: 22,
            })
        );
        let host_only = parse_quick_connect_target("192.168.1.50:2200").unwrap();
        assert_eq!(host_only.hostname, "192.168.1.50");
        assert_eq!(host_only.port, 2200);

        assert!(parse_quick_connect_target("").is_none());
        assert!(parse_quick_connect_target("has space").is_none());
        assert!(parse_quick_connect_target("user@host:notaport").is_none());
    }

    #[test]
    fn expands_tilde_paths() {
        let home = dirs::home_dir().expect("home directory should exist");
        assert_eq!(expand_tilde("~"), home);
        assert_eq!(expand_tilde("~/.ssh/id_ed25519"), home.join(".ssh/id_ed25519"));
        assert_eq!(expand_tilde("  ~/.ssh/config  "), home.join(".ssh/config"));
        assert_eq!(expand_tilde("/etc/ssh/key"), PathBuf::from("/etc/ssh/key"));
        assert_eq!(expand_tilde("relative/key"), PathBuf::from("relative/key"));
    }
}
