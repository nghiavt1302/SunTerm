use gpui::actions;

actions!(
    terminal_client,
    [
        Quit,
        NewTab,
        CloseTab,
        ToggleSidebar,
        ToggleTheme,
        SplitHorizontal,
        SplitVertical,
        ToggleQuickConnect,
        ToggleBroadcast,
        LockVault,
        NewSftpTab,
        CheckForUpdates,
        Undo,
        Redo,
        Cut,
        Copy,
        Paste,
        SelectAll
    ]
);
