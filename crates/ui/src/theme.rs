use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use gpui::{Hsla, rgb};
use tc_core::AccentColor;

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

fn accent_to_u8(accent: AccentColor) -> u8 {
    match accent {
        AccentColor::SolarAmber => 0,
        AccentColor::OceanBlue => 1,
        AccentColor::Emerald => 2,
        AccentColor::Violet => 3,
    }
}

fn accent_from_u8(value: u8) -> AccentColor {
    match value {
        1 => AccentColor::OceanBlue,
        2 => AccentColor::Emerald,
        3 => AccentColor::Violet,
        _ => AccentColor::SolarAmber,
    }
}

/// Shared atomic theme flag so child entities (`TextInput`, `SftpTabView`, etc.)
/// immediately reflect Light/Dark theme and accent toggles without manual propagation.
#[derive(Clone, Debug)]
pub struct SharedTheme {
    is_dark: Arc<AtomicBool>,
    accent: Arc<AtomicU8>,
}

impl Default for SharedTheme {
    fn default() -> Self {
        Self::new(ThemeMode::Dark)
    }
}

impl SharedTheme {
    pub fn new(mode: ThemeMode) -> Self {
        Self::with_accent(mode, AccentColor::SolarAmber)
    }

    pub fn with_accent(mode: ThemeMode, accent: AccentColor) -> Self {
        Self {
            is_dark: Arc::new(AtomicBool::new(mode.is_dark())),
            accent: Arc::new(AtomicU8::new(accent_to_u8(accent))),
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

    pub fn accent(&self) -> AccentColor {
        accent_from_u8(self.accent.load(Ordering::Relaxed))
    }

    pub fn set_accent(&self, accent: AccentColor) {
        self.accent.store(accent_to_u8(accent), Ordering::Relaxed);
    }

    pub fn palette(&self) -> ThemePalette {
        ThemePalette::for_mode_and_accent(self.mode(), self.accent())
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
    pub accent_fg: Hsla,
    pub tab_active: Hsla,
    pub hover: Hsla,
    pub danger: Hsla,
    pub danger_soft: Hsla,
    pub warning: Hsla,
    pub warning_soft: Hsla,
    pub success: Hsla,
    pub success_soft: Hsla,
    pub proto_ssh: Hsla,
    pub proto_ssh_soft: Hsla,
    pub proto_mosh: Hsla,
    pub proto_mosh_soft: Hsla,
    pub proto_serial: Hsla,
    pub proto_serial_soft: Hsla,
    pub proto_telnet: Hsla,
    pub proto_telnet_soft: Hsla,
}

impl ThemePalette {
    pub fn for_mode(mode: ThemeMode) -> Self {
        Self::for_mode_and_accent(mode, AccentColor::SolarAmber)
    }

    pub fn for_mode_and_accent(mode: ThemeMode, accent: AccentColor) -> Self {
        let (accent_hex, accent_soft_hex, accent_fg_hex) = match (mode, accent) {
            (ThemeMode::Dark, AccentColor::SolarAmber) => (0xf59e0b, 0x382812, 0x111318),
            (ThemeMode::Light, AccentColor::SolarAmber) => (0xd97706, 0xfef3c7, 0xffffff),
            (ThemeMode::Dark, AccentColor::OceanBlue) => (0x5b8cff, 0x1e2940, 0xffffff),
            (ThemeMode::Light, AccentColor::OceanBlue) => (0x2563eb, 0xe3ecff, 0xffffff),
            (ThemeMode::Dark, AccentColor::Emerald) => (0x10b981, 0x123328, 0xffffff),
            (ThemeMode::Light, AccentColor::Emerald) => (0x059669, 0xd1fae5, 0xffffff),
            (ThemeMode::Dark, AccentColor::Violet) => (0x8b5cf6, 0x261c42, 0xffffff),
            (ThemeMode::Light, AccentColor::Violet) => (0x7c3aed, 0xede9fe, 0xffffff),
        };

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
                accent: rgb(accent_hex).into(),
                accent_soft: rgb(accent_soft_hex).into(),
                accent_fg: rgb(accent_fg_hex).into(),
                tab_active: rgb(0x232834).into(),
                hover: rgb(0x20242e).into(),
                danger: rgb(0xe06c75).into(),
                danger_soft: rgb(0x3a1c22).into(),
                warning: rgb(0xe5c07b).into(),
                warning_soft: rgb(0x382d18).into(),
                success: rgb(0x50fa7b).into(),
                success_soft: rgb(0x163322).into(),
                proto_ssh: rgb(0x60a5fa).into(),
                proto_ssh_soft: rgb(0x17253d).into(),
                proto_mosh: rgb(0x34d399).into(),
                proto_mosh_soft: rgb(0x102e26).into(),
                proto_serial: rgb(0xfbbf24).into(),
                proto_serial_soft: rgb(0x332610).into(),
                proto_telnet: rgb(0xc084fc).into(),
                proto_telnet_soft: rgb(0x281b3b).into(),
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
                accent: rgb(accent_hex).into(),
                accent_soft: rgb(accent_soft_hex).into(),
                accent_fg: rgb(accent_fg_hex).into(),
                tab_active: rgb(0xffffff).into(),
                hover: rgb(0xe4e8ef).into(),
                danger: rgb(0xc93b47).into(),
                danger_soft: rgb(0xfde8ea).into(),
                warning: rgb(0xb45309).into(),
                warning_soft: rgb(0xfef3c7).into(),
                success: rgb(0x15803d).into(),
                success_soft: rgb(0xdcfce7).into(),
                proto_ssh: rgb(0x1d4ed8).into(),
                proto_ssh_soft: rgb(0xdbeafe).into(),
                proto_mosh: rgb(0x047857).into(),
                proto_mosh_soft: rgb(0xd1fae5).into(),
                proto_serial: rgb(0xb45309).into(),
                proto_serial_soft: rgb(0xfef3c7).into(),
                proto_telnet: rgb(0x7e22ce).into(),
                proto_telnet_soft: rgb(0xf3e8ff).into(),
            },
        }
    }
}
