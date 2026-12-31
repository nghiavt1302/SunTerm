use std::collections::HashMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Supported connection protocols across the workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Local,
    Ssh,
    Mosh,
    Serial,
    Telnet,
}

impl Protocol {
    pub fn label(self) -> &'static str {
        match self {
            Self::Local => "Local",
            Self::Ssh => "SSH",
            Self::Mosh => "Mosh",
            Self::Serial => "Serial",
            Self::Telnet => "Telnet",
        }
    }

    pub fn default_port(self) -> Option<u16> {
        match self {
            Self::Ssh => Some(22),
            Self::Telnet => Some(23),
            Self::Local | Self::Mosh | Self::Serial => None,
        }
    }
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Authentication method for remote hosts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthMethod {
    Password,
    Key,
    Agent,
    Interactive,
}

impl AuthMethod {
    pub fn label(self) -> &'static str {
        match self {
            Self::Password => "Password",
            Self::Key => "SSH Key",
            Self::Agent => "SSH Agent",
            Self::Interactive => "Keyboard-Interactive",
        }
    }
}

impl fmt::Display for AuthMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Hierarchical folder/group for organizing hosts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Group {
    pub id: Uuid,
    pub parent_id: Option<Uuid>,
    pub name: String,
    pub icon: Option<String>,
    pub sort_order: i32,
    pub created_at: i64,
    pub updated_at: i64,
}

/// Tag label attached to hosts (many-to-many).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tag {
    pub id: Uuid,
    pub name: String,
    pub color: Option<String>,
}

/// Non-secret metadata for an SSH key stored in the vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshKeyMeta {
    pub id: Uuid,
    pub name: String,
    pub key_type: String,
    pub public_key: String,
    pub fingerprint: String,
    pub has_passphrase: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

/// Optional environment tag/color for distinguishing hosts (e.g. PROD vs DEV).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum HostEnvironment {
    #[default]
    None,
    Production,
    Staging,
    Development,
    Testing,
}

impl HostEnvironment {
    pub const ALL: [Self; 5] = [
        Self::None,
        Self::Production,
        Self::Staging,
        Self::Development,
        Self::Testing,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::None => "None",
            Self::Production => "Production",
            Self::Staging => "Staging",
            Self::Development => "Development",
            Self::Testing => "Testing",
        }
    }

    pub fn badge(self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::Production => Some("PROD"),
            Self::Staging => Some("STAGING"),
            Self::Development => Some("DEV"),
            Self::Testing => Some("TEST"),
        }
    }

    pub fn color_hex(self) -> Option<u32> {
        match self {
            Self::None => None,
            Self::Production => Some(0xe06c75),
            Self::Staging => Some(0xf59e0b),
            Self::Development => Some(0x10b981),
            Self::Testing => Some(0x5b8cff),
        }
    }
}

/// Protocol-specific extra configuration stored as JSON in the vault.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostExtraConfig {
    // Serial / UART settings
    pub serial_baud_rate: Option<u32>,
    pub serial_data_bits: Option<u8>,
    pub serial_parity: Option<String>,
    pub serial_stop_bits: Option<u8>,
    pub serial_flow_control: Option<String>,

    // Mosh settings
    pub mosh_port_range: Option<String>,

    // General terminal / SSH settings
    pub startup_cmd: Option<String>,
    pub theme_override: Option<String>,
    pub keepalive_secs: Option<u32>,
    #[serde(default)]
    pub identity_file: Option<String>,
    #[serde(default)]
    pub login_scripts: Vec<LoginScriptStep>,
    #[serde(default)]
    pub pinned: bool,
    #[serde(default)]
    pub environment: HostEnvironment,
}

/// Saved host entry in the vault (metadata only; secrets live encrypted in vault storage).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Host {
    pub id: Uuid,
    pub group_id: Option<Uuid>,
    pub label: String,
    pub protocol: Protocol,
    pub hostname: Option<String>,
    pub port: Option<u16>,
    pub username: Option<String>,
    pub auth_method: Option<AuthMethod>,
    pub ssh_key_id: Option<Uuid>,
    pub jump_host_id: Option<Uuid>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub extra_config: HostExtraConfig,
    pub last_connected: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

/// SSH port forwarding mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ForwardType {
    Local,
    Remote,
    Dynamic,
}

impl ForwardType {
    pub fn label(self) -> &'static str {
        match self {
            Self::Local => "Local (-L)",
            Self::Remote => "Remote (-R)",
            Self::Dynamic => "Dynamic (-D)",
        }
    }
}

impl fmt::Display for ForwardType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Saved SSH port forwarding rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortForwardRule {
    pub id: Uuid,
    pub label: String,
    pub host_id: Uuid,
    pub forward_type: ForwardType,
    pub bind_address: String,
    pub bind_port: u16,
    pub target_host: Option<String>,
    pub target_port: Option<u16>,
    pub auto_start: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

/// Reusable command snippet supporting `{{variable}}` placeholders.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snippet {
    pub id: Uuid,
    pub name: String,
    pub category: Option<String>,
    pub script: String,
    pub description: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl Snippet {
    /// Extract unique `{{var}}` placeholder names in order of first appearance.
    /// Leading/trailing whitespace inside braces is trimmed; empty braces are ignored.
    pub fn extract_variables(&self) -> Vec<String> {
        let mut vars = Vec::new();
        let mut rest = self.script.as_str();

        while let Some(start) = rest.find("{{") {
            let after_open = &rest[start + 2..];
            let Some(end) = after_open.find("}}") else {
                break;
            };
            let name = after_open[..end].trim();
            if !name.is_empty() && !vars.iter().any(|existing: &String| existing == name) {
                vars.push(name.to_string());
            }
            rest = &after_open[end + 2..];
        }

        vars
    }

    /// Render the snippet by substituting `{{var}}` placeholders from `vars`.
    /// Unknown placeholders are left verbatim.
    pub fn render(&self, vars: &HashMap<String, String>) -> String {
        let mut out = String::with_capacity(self.script.len());
        let mut rest = self.script.as_str();

        while let Some(start) = rest.find("{{") {
            out.push_str(&rest[..start]);
            let after_open = &rest[start + 2..];
            let Some(end) = after_open.find("}}") else {
                out.push_str(&rest[start..]);
                return out;
            };
            let raw_name = &after_open[..end];
            let name = raw_name.trim();
            if let Some(value) = vars.get(name) {
                out.push_str(value);
            } else {
                out.push_str("{{");
                out.push_str(raw_name);
                out.push_str("}}");
            }
            rest = &after_open[end + 2..];
        }

        out.push_str(rest);
        out
    }
}

/// Trusted SSH host key entry (TOFU verification).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownHost {
    pub id: Uuid,
    pub hostname: String,
    pub port: u16,
    pub key_type: String,
    pub fingerprint: String,
    pub public_key: String,
    pub trusted_at: i64,
}

fn default_true() -> bool {
    true
}

fn default_step_timeout() -> u64 {
    15
}

/// Regex-based syntax/keyword highlight rule for terminal output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HighlightRule {
    pub id: Uuid,
    pub name: String,
    pub pattern: String,
    pub fg_color: Option<u32>, // 0xRRGGBB
    pub bg_color: Option<u32>, // 0xRRGGBB
    #[serde(default)]
    pub bold: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

/// Built-in default terminal highlight rules.
pub fn default_highlight_rules() -> Vec<HighlightRule> {
    vec![
        HighlightRule {
            id: Uuid::now_v7(),
            name: "Error / Fatal".into(),
            pattern: r"(?i)\b(error|fatal|panic|failed|exception)\b".into(),
            fg_color: Some(0xf38ba8),
            bg_color: None,
            bold: true,
            enabled: true,
        },
        HighlightRule {
            id: Uuid::now_v7(),
            name: "Warning".into(),
            pattern: r"(?i)\b(warn|warning|deprecated)\b".into(),
            fg_color: Some(0xf9e2af),
            bg_color: None,
            bold: true,
            enabled: true,
        },
        HighlightRule {
            id: Uuid::now_v7(),
            name: "Success / OK".into(),
            pattern: r"(?i)\b(ok|success|succeeded|passed|ready)\b".into(),
            fg_color: Some(0xa6e3a1),
            bg_color: None,
            bold: false,
            enabled: true,
        },
        HighlightRule {
            id: Uuid::now_v7(),
            name: "IPv4 Address".into(),
            pattern: r"\b(?:\d{1,3}\.){3}\d{1,3}\b".into(),
            fg_color: Some(0x89dceb),
            bg_color: None,
            bold: false,
            enabled: true,
        },
        HighlightRule {
            id: Uuid::now_v7(),
            name: "UUID".into(),
            pattern: r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b".into(),
            fg_color: Some(0xcba6f7),
            bg_color: None,
            bold: false,
            enabled: true,
        },
    ]
}

/// Automated expect/send login script step run after connecting to a host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginScriptStep {
    pub expect: String,
    pub send: String,
    #[serde(default)]
    pub is_regex: bool,
    #[serde(default = "default_true")]
    pub append_newline: bool,
    #[serde(default = "default_step_timeout")]
    pub timeout_secs: u64,
}

/// Preferred local macOS editor for opening remote files.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum LocalEditor {
    #[default]
    SystemDefault,
    Zed,
    VsCode,
    Cursor,
    TextEdit,
    Custom(String),
}

impl LocalEditor {
    pub fn label(&self) -> String {
        match self {
            Self::SystemDefault => "System Default".into(),
            Self::Zed => "Zed".into(),
            Self::VsCode => "Visual Studio Code".into(),
            Self::Cursor => "Cursor".into(),
            Self::TextEdit => "TextEdit".into(),
            Self::Custom(name) => name.clone(),
        }
    }

    pub fn macos_app_name(&self) -> Option<&str> {
        match self {
            Self::SystemDefault => None,
            Self::Zed => Some("Zed"),
            Self::VsCode => Some("Visual Studio Code"),
            Self::Cursor => Some("Cursor"),
            Self::TextEdit => Some("TextEdit"),
            Self::Custom(s) => Some(s.as_str()),
        }
    }
}

/// Selectable UI accent color presets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum AccentColor {
    #[default]
    SolarAmber,
    OceanBlue,
    Emerald,
    Violet,
}

impl AccentColor {
    pub const ALL: [Self; 4] = [
        Self::SolarAmber,
        Self::OceanBlue,
        Self::Emerald,
        Self::Violet,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::SolarAmber => "Solar Amber",
            Self::OceanBlue => "Ocean Blue",
            Self::Emerald => "Emerald",
            Self::Violet => "Violet",
        }
    }
}

/// Layout mode for displaying saved hosts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum HostViewMode {
    #[default]
    Grid,
    List,
}

fn default_font_size_x10() -> u16 {
    135
}

/// Non-secret user preferences for terminal behavior.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalPrefs {
    #[serde(default = "default_true")]
    pub copy_on_select: bool,
    #[serde(default = "default_true")]
    pub right_click_paste: bool,
    #[serde(default = "default_true")]
    pub cmd_click_url: bool,
    #[serde(default = "default_true")]
    pub highlight_enabled: bool,
    #[serde(default = "default_true")]
    pub confirm_multiline_paste: bool,
    #[serde(default = "default_true")]
    pub confirm_close_active_ssh: bool,
    #[serde(default = "default_font_size_x10")]
    pub font_size_x10: u16,
    #[serde(default)]
    pub local_editor: LocalEditor,
    #[serde(default)]
    pub accent_color: AccentColor,
    #[serde(default)]
    pub host_view_mode: HostViewMode,
    #[serde(default = "default_true")]
    pub auto_check_updates: bool,
    #[serde(default)]
    pub skipped_update_version: Option<String>,
}

impl TerminalPrefs {
    pub fn font_size_px(&self) -> f32 {
        (self.font_size_x10 as f32 / 10.0).clamp(9.0, 28.0)
    }

    pub fn set_font_size_px(&mut self, px: f32) {
        self.font_size_x10 = (px.clamp(9.0, 28.0) * 10.0).round() as u16;
    }
}

impl Default for TerminalPrefs {
    fn default() -> Self {
        Self {
            copy_on_select: true,
            right_click_paste: true,
            cmd_click_url: true,
            highlight_enabled: true,
            confirm_multiline_paste: true,
            confirm_close_active_ssh: true,
            font_size_x10: default_font_size_x10(),
            local_editor: LocalEditor::SystemDefault,
            accent_color: AccentColor::default(),
            host_view_mode: HostViewMode::default(),
            auto_check_updates: true,
            skipped_update_version: None,
        }
    }
}
