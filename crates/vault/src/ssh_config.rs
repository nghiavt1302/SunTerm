use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::error::VaultResult;

/// A host entry parsed from an OpenSSH config file (`~/.ssh/config`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportedHost {
    pub alias: String,
    pub hostname: Option<String>,
    pub user: Option<String>,
    pub port: Option<u16>,
    pub identity_file: Option<String>,
    pub proxy_jump: Option<String>,
    pub forward_agent: Option<bool>,
}

/// Parse OpenSSH config text into a list of concrete `ImportedHost` entries.
/// Wildcard patterns (containing `*` or `?`) and negated patterns (`!`) are ignored.
pub fn parse_ssh_config(content: &str) -> Vec<ImportedHost> {
    let mut hosts = Vec::new();
    let mut current: Vec<ImportedHost> = Vec::new();

    let flush = |current: &mut Vec<ImportedHost>, hosts: &mut Vec<ImportedHost>| {
        hosts.append(current);
    };

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        // OpenSSH config allows either whitespace or `=` between keyword and argument.
        let (key, value) = match split_directive(line) {
            Some(pair) => pair,
            None => continue,
        };
        let key_lower = key.to_ascii_lowercase();
        let value = value.trim();

        if key_lower == "host" {
            flush(&mut current, &mut hosts);
            for pattern in value.split_whitespace() {
                if pattern.contains('*') || pattern.contains('?') || pattern.starts_with('!') {
                    continue;
                }
                current.push(ImportedHost {
                    alias: pattern.to_string(),
                    ..Default::default()
                });
            }
            continue;
        }

        if key_lower == "match" {
            flush(&mut current, &mut hosts);
            continue;
        }

        if current.is_empty() {
            continue;
        }

        let unquoted = strip_quotes(value);
        for host in &mut current {
            match key_lower.as_str() {
                "hostname" => {
                    if host.hostname.is_none() {
                        host.hostname = Some(unquoted.to_string());
                    }
                }
                "user" => {
                    if host.user.is_none() {
                        host.user = Some(unquoted.to_string());
                    }
                }
                "port" => {
                    if host.port.is_none() {
                        host.port = unquoted.parse::<u16>().ok();
                    }
                }
                "identityfile" => {
                    if host.identity_file.is_none() {
                        host.identity_file = Some(expand_tilde(unquoted));
                    }
                }
                "proxyjump" => {
                    if host.proxy_jump.is_none() {
                        host.proxy_jump = Some(unquoted.to_string());
                    }
                }
                "forwardagent" => {
                    if host.forward_agent.is_none() {
                        host.forward_agent = parse_yes_no(unquoted);
                    }
                }
                _ => {}
            }
        }
    }

    flush(&mut current, &mut hosts);
    hosts
}

/// Read and parse `~/.ssh/config` from the current user's home directory.
/// Returns an empty list if the file does not exist.
pub fn load_default_ssh_config() -> VaultResult<Vec<ImportedHost>> {
    let Some(home) = dirs::home_dir() else {
        return Ok(Vec::new());
    };
    let path: PathBuf = home.join(".ssh").join("config");
    if !path.exists() {
        return Ok(Vec::new());
    }
    let content = std::fs::read_to_string(path)?;
    Ok(parse_ssh_config(&content))
}

fn split_directive(line: &str) -> Option<(&str, &str)> {
    let eq_idx = line.find('=');
    let ws_idx = line.find(|c: char| c.is_whitespace());
    let split_idx = match (eq_idx, ws_idx) {
        (Some(e), Some(w)) => e.min(w),
        (Some(e), None) => e,
        (None, Some(w)) => w,
        (None, None) => return None,
    };
    let key = line[..split_idx].trim();
    let rest = line[split_idx..].trim_start();
    let value = rest.strip_prefix('=').unwrap_or(rest).trim();
    if key.is_empty() || value.is_empty() {
        None
    } else {
        Some((key, value))
    }
}

fn strip_quotes(value: &str) -> &str {
    if value.len() >= 2 && value.starts_with('"') && value.ends_with('"') {
        &value[1..value.len() - 1]
    } else {
        value
    }
}

fn parse_yes_no(value: &str) -> Option<bool> {
    match value.to_ascii_lowercase().as_str() {
        "yes" | "true" | "1" => Some(true),
        "no" | "false" | "0" => Some(false),
        _ => None,
    }
}

fn expand_tilde(path: &str) -> String {
    if let Some(rest) = path.strip_prefix("~/") {
        if let Some(home) = dirs::home_dir() {
            return home.join(rest).to_string_lossy().into_owned();
        }
    }
    path.to_string()
}
