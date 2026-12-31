//! GPUI user interface shell, navigation, tabs, split panes, SFTP browser, and dialogs.

pub mod actions;
pub mod drawers;
pub mod file_editor;
pub mod quick_connect;
pub mod sftp_view;
pub mod shell;
pub mod split_pane;
pub mod ssh_helper;
pub mod text_input;
pub mod theme;
pub mod updater;
pub mod vault_views;

pub use actions::{
    CheckForUpdates, CloseTab, Copy, Cut, LockVault, NewSftpTab, NewTab, NextTab, Paste, PrevTab,
    Quit, Redo, SelectAll, SelectTab1, SelectTab2, SelectTab3, SelectTab4, SelectTab5, SelectTab6,
    SelectTab7, SelectTab8, SelectTab9, SplitHorizontal, SplitVertical, ToggleBroadcast,
    ToggleQuickConnect, ToggleSidebar, ToggleTheme, Undo,
};
pub use drawers::{ActiveDrawer, ConfirmDeleteTarget, ToastNotice};
pub use file_editor::CodeEditor;
pub use quick_connect::{PaletteItem, build_palette_items, fuzzy_match};
pub use sftp_view::SftpTabView;
pub use shell::{AppShell, SidebarSection, TabContent, TabItem};
pub use split_pane::{PaneId, SplitAxis, SplitNode, TerminalTab};
pub use ssh_helper::{
    HostKeyPromptRequest, QuickConnectTarget, build_ssh_config_for_host,
    create_vault_host_key_verifier, parse_quick_connect_target,
};
pub use text_input::TextInput;
pub use theme::{SharedTheme, ThemeMode, ThemePalette};
