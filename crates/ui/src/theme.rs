use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use gpui::{Hsla, rgb};

/// Supported UI appearance modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ThemeMode {
    #[default]
    Dark,
    Light,
}

impl ThemeMode {
    pub fn toggle(self) -> Self {
        match self {
            Self::Dark => Self::Light,
            Self::Light => Self::Dark,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Dark => "Dark",
            Self::Light => "Light",
        }
    }

    pub fn is_dark(self) -> bool {
        matches!(self, Self::Dark)
    }
}

/// Shared atomic theme flag so child entities (`TextInput`, `SftpTabView`, etc.)
/// immediately reflect Light/Dark theme toggles without manual propagation.
#[derive(Clone, Debug)]
pub struct SharedTheme {
    is_dark: Arc<AtomicBool>,
}

impl Default for SharedTheme {
    fn default() -> Self {
        Self::new(ThemeMode::Dark)
    }
}

impl SharedTheme {
    pub fn new(mode: ThemeMode) -> Self {
        Self {
            is_dark: Arc::new(AtomicBool::new(mode.is_dark())),
        }
    }

    pub fn mode(&self) -> ThemeMode {
        if self.is_dark.load(Ordering::Relaxed) {
            ThemeMode::Dark
        } else {
            ThemeMode::Light
        }
    }

    pub fn set_mode(&self, mode: ThemeMode) {
        self.is_dark.store(mode.is_dark(), Ordering::Relaxed);
    }

    pub fn palette(&self) -> ThemePalette {
        ThemePalette::for_mode(self.mode())
    }
}

/// Semantic color palette for the GPUI application shell.
#[derive(Debug, Clone, Copy)]
pub struct ThemePalette {
    pub bg: Hsla,
    pub titlebar: Hsla,
    pub sidebar: Hsla,
    pub surface: Hsla,
    pub input_bg: Hsla,
    pub border: Hsla,
    pub text: Hsla,
    pub text_muted: Hsla,
    pub accent: Hsla,
    pub accent_soft: Hsla,
    pub tab_active: Hsla,
    pub hover: Hsla,
    pub danger: Hsla,
    pub danger_soft: Hsla,
    pub warning: Hsla,
    pub warning_soft: Hsla,
    pub success: Hsla,
    pub success_soft: Hsla,
}

impl ThemePalette {
    pub fn for_mode(mode: ThemeMode) -> Self {
        match mode {
            ThemeMode::Dark => Self {
                bg: rgb(0x111318).into(),
                titlebar: rgb(0x171a21).into(),
                sidebar: rgb(0x14171d).into(),
                surface: rgb(0x1b1f27).into(),
                input_bg: rgb(0x0f1218).into(),
                border: rgb(0x272c36).into(),
                text: rgb(0xe6e9ef).into(),
                text_muted: rgb(0x8b94a5).into(),
                accent: rgb(0x5b8cff).into(),
                accent_soft: rgb(0x1e2940).into(),
                tab_active: rgb(0x232834).into(),
                hover: rgb(0x20242e).into(),
                danger: rgb(0xe06c75).into(),
                danger_soft: rgb(0x3a1c22).into(),
                warning: rgb(0xe5c07b).into(),
                warning_soft: rgb(0x382d18).into(),
                success: rgb(0x50fa7b).into(),
                success_soft: rgb(0x163322).into(),
            },
            ThemeMode::Light => Self {
                bg: rgb(0xf6f7f9).into(),
                titlebar: rgb(0xeceef2).into(),
                sidebar: rgb(0xf0f2f5).into(),
                surface: rgb(0xffffff).into(),
                input_bg: rgb(0xf9fafb).into(),
                border: rgb(0xd7dce4).into(),
                text: rgb(0x1b2029).into(),
                text_muted: rgb(0x5e6776).into(),
                accent: rgb(0x2563eb).into(),
                accent_soft: rgb(0xe3ecff).into(),
                tab_active: rgb(0xffffff).into(),
                hover: rgb(0xe4e8ef).into(),
                danger: rgb(0xc93b47).into(),
                danger_soft: rgb(0xfde8ea).into(),
                warning: rgb(0xb45309).into(),
                warning_soft: rgb(0xfef3c7).into(),
                success: rgb(0x15803d).into(),
                success_soft: rgb(0xdcfce7).into(),
            },
        }
    }
}
