use tc_core::{Host, Snippet};

use crate::ssh_helper::{QuickConnectTarget, parse_quick_connect_target};

/// Actionable entry displayed in the `Cmd+K` Quick Connect / Command Palette.
#[derive(Debug, Clone)]
pub enum PaletteItem {
    QuickSsh(QuickConnectTarget),
    Host(Host),
    Snippet(Snippet),
    NewLocalTerminal,
    NewSftpTab,
    LockVault,
}

impl PaletteItem {
    pub fn title(&self) -> String {
        match self {
            Self::QuickSsh(t) => format!("Quick SSH Connect → {} (SSH Agent)", t.display_label()),
            Self::Host(h) => h.label.clone(),
            Self::Snippet(s) => format!("Run Snippet: {}", s.name),
            Self::NewLocalTerminal => "New Local Terminal (zsh)".to_string(),
            Self::NewSftpTab => "New Dual-Pane SFTP Tab".to_string(),
            Self::LockVault => "Lock Vault".to_string(),
        }
    }

    pub fn subtitle(&self) -> String {
        match self {
            Self::QuickSsh(t) => format!("ssh -p {} {}@{}", t.port, t.username, t.hostname),
            Self::Host(h) => format!(
                "{} • {}@{}:{}",
                h.protocol.label(),
                h.username.as_deref().unwrap_or("—"),
                h.hostname.as_deref().unwrap_or("—"),
                h.port
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| "—".to_string())
            ),
            Self::Snippet(s) => s.script.clone(),
            Self::NewLocalTerminal => "Cmd+T • Spawn local PTY shell".to_string(),
            Self::NewSftpTab => "Open Local ↔ Remote or Remote ↔ Remote SFTP".to_string(),
            Self::LockVault => "Cmd+Shift+L • Zeroize DEK from memory".to_string(),
        }
    }

    pub fn badge(&self) -> &'static str {
        match self {
            Self::QuickSsh(_) => "QUICK SSH",
            Self::Host(h) => h.protocol.label(),
            Self::Snippet(_) => "SNIPPET",
            Self::NewLocalTerminal | Self::NewSftpTab | Self::LockVault => "ACTION",
        }
    }
}

/// Fuzzy-match `needle` characters in order inside `haystack` (case-insensitive).
pub fn fuzzy_match(haystack: &str, needle: &str) -> bool {
    let needle = needle.trim().to_lowercase();
    if needle.is_empty() {
        return true;
    }
    let hay_lower = haystack.to_lowercase();
    let mut hay_chars = hay_lower.chars();
    for nc in needle.chars() {
        if !hay_chars.any(|hc| hc == nc) {
            return false;
        }
    }
    true
}

/// Build the filtered list of [`PaletteItem`]s for the `Cmd+K` Command Palette.
pub fn build_palette_items(
    query: &str,
    hosts: &[Host],
    snippets: &[Snippet],
) -> Vec<PaletteItem> {
    let mut items = Vec::new();
    let trimmed = query.trim();

    // If user typed something that looks like `user@host`, `host:port`, or an IP/hostname,
    // offer an immediate Quick SSH Connect option at the top.
    if !trimmed.is_empty()
        && (trimmed.contains('@') || trimmed.contains('.') || trimmed.contains(':'))
    {
        if let Some(target) = parse_quick_connect_target(trimmed) {
            items.push(PaletteItem::QuickSsh(target));
        }
    }

    let mut matching_hosts: Vec<&Host> = hosts
        .iter()
        .filter(|host| {
            let searchable = format!(
                "{} {} {} {}",
                host.label,
                host.hostname.as_deref().unwrap_or(""),
                host.username.as_deref().unwrap_or(""),
                host.tags.join(" ")
            );
            fuzzy_match(&searchable, trimmed)
        })
        .collect();

    matching_hosts.sort_by(|a, b| {
        b.extra_config
            .pinned
            .cmp(&a.extra_config.pinned)
            .then_with(|| b.last_connected.cmp(&a.last_connected))
            .then_with(|| a.label.to_lowercase().cmp(&b.label.to_lowercase()))
    });

    for host in matching_hosts {
        items.push(PaletteItem::Host(host.clone()));
    }

    for snippet in snippets {
        let searchable = format!(
            "{} {} {}",
            snippet.name,
            snippet.category.as_deref().unwrap_or(""),
            snippet.script
        );
        if fuzzy_match(&searchable, trimmed) {
            items.push(PaletteItem::Snippet(snippet.clone()));
        }
    }

    let actions = [
        PaletteItem::NewLocalTerminal,
        PaletteItem::NewSftpTab,
        PaletteItem::LockVault,
    ];
    for action in actions {
        if fuzzy_match(&action.title(), trimmed) {
            items.push(action);
        }
    }

    // Fallback: if no items matched but query is a valid single-word host alias, offer Quick SSH.
    if items.is_empty() && !trimmed.is_empty() {
        if let Some(target) = parse_quick_connect_target(trimmed) {
            items.push(PaletteItem::QuickSsh(target));
        }
    }

    items
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fuzzy_match_and_quick_ssh_palette() {
        assert!(fuzzy_match("prod-api-1", "pa1"));
        assert!(fuzzy_match("New Local Terminal", "nlt"));
        assert!(!fuzzy_match("prod-api", "xyz"));

        let items = build_palette_items("deploy@10.0.0.1:2222", &[], &[]);
        assert!(matches!(items.first(), Some(PaletteItem::QuickSsh(_))));
    }

    #[test]
    fn palette_hosts_sorted_by_pinned_then_recent_then_label() {
        use tc_core::{HostExtraConfig, Protocol};
        use uuid::Uuid;

        let make_host = |label: &str, pinned: bool, last_connected: Option<i64>| Host {
            id: Uuid::now_v7(),
            group_id: None,
            label: label.into(),
            protocol: Protocol::Ssh,
            hostname: Some("10.0.0.1".into()),
            port: Some(22),
            username: Some("root".into()),
            auth_method: None,
            ssh_key_id: None,
            jump_host_id: None,
            tags: Vec::new(),
            extra_config: HostExtraConfig {
                pinned,
                ..Default::default()
            },
            last_connected,
            created_at: 1,
            updated_at: 1,
        };

        let hosts = vec![
            make_host("zeta", false, None),
            make_host("alpha", false, None),
            make_host("recent-old", false, Some(100)),
            make_host("recent-new", false, Some(500)),
            make_host("pin-none", true, None),
            make_host("pin-recent", true, Some(200)),
            make_host("Pin-Alpha", true, None),
        ];

        let items = build_palette_items("", &hosts, &[]);
        let host_labels: Vec<String> = items
            .into_iter()
            .filter_map(|item| match item {
                PaletteItem::Host(h) => Some(h.label),
                _ => None,
            })
            .collect();

        assert_eq!(
            host_labels,
            vec![
                "pin-recent",
                "Pin-Alpha",
                "pin-none",
                "recent-new",
                "recent-old",
                "alpha",
                "zeta",
            ]
        );
    }
}
