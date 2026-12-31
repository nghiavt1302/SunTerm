use gpui::{
    App, AppContext, Bounds, Focusable, KeyBinding, Menu, MenuItem, OsAction, TitlebarOptions,
    WindowBounds, WindowOptions, point, px, size,
};
use tc_ui::{
    AppShell, CheckForUpdates, CloseTab, Copy, Cut, LockVault, NewSftpTab, NewTab, NextTab, Paste,
    PrevTab, Quit, Redo, SelectAll, SelectTab1, SelectTab2, SelectTab3, SelectTab4, SelectTab5,
    SelectTab6, SelectTab7, SelectTab8, SelectTab9, SplitHorizontal, SplitVertical,
    ToggleBroadcast, ToggleQuickConnect, ToggleSidebar, ToggleTheme, Undo,
};
use tracing_subscriber::EnvFilter;

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    gpui_platform::application().run(|cx: &mut App| {
        cx.on_action(|_: &Quit, cx: &mut App| {
            if cx.windows().is_empty() {
                cx.quit();
            }
        });

        cx.bind_keys([
            KeyBinding::new("cmd-b", ToggleSidebar, None),
            KeyBinding::new("cmd-t", NewTab, None),
            KeyBinding::new("cmd-w", CloseTab, None),
            KeyBinding::new("cmd-d", SplitHorizontal, None),
            KeyBinding::new("cmd-shift-d", SplitVertical, None),
            KeyBinding::new("cmd-k", ToggleQuickConnect, None),
            KeyBinding::new("cmd-shift-l", LockVault, None),
            KeyBinding::new("cmd-1", SelectTab1, None),
            KeyBinding::new("cmd-2", SelectTab2, None),
            KeyBinding::new("cmd-3", SelectTab3, None),
            KeyBinding::new("cmd-4", SelectTab4, None),
            KeyBinding::new("cmd-5", SelectTab5, None),
            KeyBinding::new("cmd-6", SelectTab6, None),
            KeyBinding::new("cmd-7", SelectTab7, None),
            KeyBinding::new("cmd-8", SelectTab8, None),
            KeyBinding::new("cmd-9", SelectTab9, None),
            KeyBinding::new("cmd-shift-[", PrevTab, None),
            KeyBinding::new("cmd-shift-]", NextTab, None),
            KeyBinding::new("cmd-q", Quit, None),
        ]);

        cx.set_menus(vec![
            Menu {
                name: "SunTerm".into(),
                items: vec![
                    MenuItem::action("Check for Updates...", CheckForUpdates),
                    MenuItem::action("Toggle Theme", ToggleTheme),
                    MenuItem::action("Lock Vault", LockVault),
                    MenuItem::separator(),
                    MenuItem::action("Quit SunTerm", Quit),
                ],
                disabled: false,
            },
            Menu {
                name: "File".into(),
                items: vec![
                    MenuItem::action("New Local Terminal", NewTab),
                    MenuItem::action("New Dual-Pane SFTP Tab", NewSftpTab),
                    MenuItem::separator(),
                    MenuItem::action("Split Pane Horizontally", SplitHorizontal),
                    MenuItem::action("Split Pane Vertically", SplitVertical),
                    MenuItem::action("Toggle Broadcast Input", ToggleBroadcast),
                    MenuItem::separator(),
                    MenuItem::action("Close Active Tab", CloseTab),
                ],
                disabled: false,
            },
            Menu {
                name: "Edit".into(),
                items: vec![
                    MenuItem::os_action("Undo", Undo, OsAction::Undo),
                    MenuItem::os_action("Redo", Redo, OsAction::Redo),
                    MenuItem::separator(),
                    MenuItem::os_action("Cut", Cut, OsAction::Cut),
                    MenuItem::os_action("Copy", Copy, OsAction::Copy),
                    MenuItem::os_action("Paste", Paste, OsAction::Paste),
                    MenuItem::os_action("Select All", SelectAll, OsAction::SelectAll),
                ],
                disabled: false,
            },
            Menu {
                name: "View".into(),
                items: vec![
                    MenuItem::action("Quick Connect", ToggleQuickConnect),
                    MenuItem::action("Toggle Sidebar", ToggleSidebar),
                    MenuItem::action("Toggle Theme", ToggleTheme),
                ],
                disabled: false,
            },
            Menu {
                name: "Window".into(),
                items: vec![MenuItem::action("Close Tab", CloseTab)],
                disabled: false,
            },
        ]);

        let bounds = Bounds::centered(None, size(px(1280.0), px(800.0)), cx);
        let options = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            window_min_size: Some(size(px(900.0), px(600.0))),
            titlebar: Some(TitlebarOptions {
                title: Some("SunTerm".into()),
                appears_transparent: true,
                traffic_light_position: Some(point(px(12.0), px(12.0))),
            }),
            ..Default::default()
        };

        cx.open_window(options, |window, cx| {
            let view = cx.new(AppShell::new);
            let handle = view.read(cx).focus_handle(cx);
            window.focus(&handle, cx);
            view
        })
        .detach();

        cx.activate(true);
    });
}
