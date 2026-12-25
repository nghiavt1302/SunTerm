use alacritty_terminal::vte::ansi::{Color, NamedColor};
use gpui::{Rgba, rgb};
use serde::{Deserialize, Serialize};

/// Built-in terminal color schemes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum TerminalColorScheme {
    #[default]
    CatppuccinMocha,
    Dracula,
    TokyoNight,
    OneDark,
    Light,
}

/// Resolved RGBA palette for a terminal color scheme.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TerminalPalette {
    pub bg: Rgba,
    pub fg: Rgba,
    pub cursor: Rgba,
    pub selection_bg: Rgba,
    /// Standard 16 ANSI colors: 0..8 normal, 8..16 bright.
    pub ansi: [Rgba; 16],
}

impl TerminalColorScheme {
    pub const ALL: [Self; 5] = [
        Self::CatppuccinMocha,
        Self::Dracula,
        Self::TokyoNight,
        Self::OneDark,
        Self::Light,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::CatppuccinMocha => "Catppuccin Mocha",
            Self::Dracula => "Dracula",
            Self::TokyoNight => "Tokyo Night",
            Self::OneDark => "One Dark",
            Self::Light => "Light",
        }
    }

    pub fn palette(self) -> TerminalPalette {
        match self {
            Self::CatppuccinMocha => TerminalPalette {
                bg: rgb(0x1e1e2e),
                fg: rgb(0xcdd6f4),
                cursor: rgb(0xf5e0dc),
                selection_bg: rgb(0x45475a),
                ansi: [
                    rgb(0x45475a), // Black
                    rgb(0xf38ba8), // Red
                    rgb(0xa6e3a1), // Green
                    rgb(0xf9e2af), // Yellow
                    rgb(0x89b4fa), // Blue
                    rgb(0xf5c2e7), // Magenta
                    rgb(0x94e2d5), // Cyan
                    rgb(0xbac2de), // White
                    rgb(0x585b70), // Bright Black
                    rgb(0xf38ba8), // Bright Red
                    rgb(0xa6e3a1), // Bright Green
                    rgb(0xf9e2af), // Bright Yellow
                    rgb(0x89b4fa), // Bright Blue
                    rgb(0xf5c2e7), // Bright Magenta
                    rgb(0x94e2d5), // Bright Cyan
                    rgb(0xa6adc8), // Bright White
                ],
            },
            Self::Dracula => TerminalPalette {
                bg: rgb(0x282a36),
                fg: rgb(0xf8f8f2),
                cursor: rgb(0xf8f8f2),
                selection_bg: rgb(0x44475a),
                ansi: [
                    rgb(0x21222c),
                    rgb(0xff5555),
                    rgb(0x50fa7b),
                    rgb(0xf1fa8c),
                    rgb(0xbd93f9),
                    rgb(0xff79c6),
                    rgb(0x8be9fd),
                    rgb(0xf8f8f2),
                    rgb(0x6272a4),
                    rgb(0xff6e6e),
                    rgb(0x69ff94),
                    rgb(0xffffa5),
                    rgb(0xd6acff),
                    rgb(0xff92df),
                    rgb(0xa4ffff),
                    rgb(0xffffff),
                ],
            },
            Self::TokyoNight => TerminalPalette {
                bg: rgb(0x1a1b26),
                fg: rgb(0xc0caf5),
                cursor: rgb(0xc0caf5),
                selection_bg: rgb(0x33467c),
                ansi: [
                    rgb(0x15161e),
                    rgb(0xf7768e),
                    rgb(0x9ece6a),
                    rgb(0xe0af68),
                    rgb(0x7aa2f7),
                    rgb(0xbb9af7),
                    rgb(0x7dcfff),
                    rgb(0xa9b1d6),
                    rgb(0x414868),
                    rgb(0xf7768e),
                    rgb(0x9ece6a),
                    rgb(0xe0af68),
                    rgb(0x7aa2f7),
                    rgb(0xbb9af7),
                    rgb(0x7dcfff),
                    rgb(0xc0caf5),
                ],
            },
            Self::OneDark => TerminalPalette {
                bg: rgb(0x282c34),
                fg: rgb(0xabb2bf),
                cursor: rgb(0x528bff),
                selection_bg: rgb(0x3e4451),
                ansi: [
                    rgb(0x282c34),
                    rgb(0xe06c75),
                    rgb(0x98c379),
                    rgb(0xe5c07b),
                    rgb(0x61afef),
                    rgb(0xc678dd),
                    rgb(0x56b6c2),
                    rgb(0xabb2bf),
                    rgb(0x5c6370),
                    rgb(0xe06c75),
                    rgb(0x98c379),
                    rgb(0xe5c07b),
                    rgb(0x61afef),
                    rgb(0xc678dd),
                    rgb(0x56b6c2),
                    rgb(0xffffff),
                ],
            },
            Self::Light => TerminalPalette {
                bg: rgb(0xfafafa),
                fg: rgb(0x383a42),
                cursor: rgb(0x526fff),
                selection_bg: rgb(0xd0d4dc),
                ansi: [
                    rgb(0x383a42),
                    rgb(0xe45649),
                    rgb(0x50a14f),
                    rgb(0xc18401),
                    rgb(0x4078f2),
                    rgb(0xa626a4),
                    rgb(0x0184bc),
                    rgb(0xa0a1a7),
                    rgb(0x4f525e),
                    rgb(0xe45649),
                    rgb(0x50a14f),
                    rgb(0xc18401),
                    rgb(0x4078f2),
                    rgb(0xa626a4),
                    rgb(0x0184bc),
                    rgb(0x383a42),
                ],
            },
        }
    }

    pub fn bg(self) -> Rgba {
        self.palette().bg
    }

    pub fn fg(self) -> Rgba {
        self.palette().fg
    }

    pub fn cursor(self) -> Rgba {
        self.palette().cursor
    }

    pub fn selection_bg(self) -> Rgba {
        self.palette().selection_bg
    }

    /// Resolve an `alacritty_terminal` color (Named, 256-Indexed, or TrueColor RGB)
    /// into a GPUI `Rgba`.
    pub fn resolve_color(self, color: Color) -> Rgba {
        let palette = self.palette();
        match color {
            Color::Spec(spec) => rgb_from_bytes(spec.r, spec.g, spec.b),
            Color::Indexed(idx) => resolve_indexed(idx, &palette),
            Color::Named(named) => resolve_named(named, &palette),
        }
    }
}

fn rgb_from_bytes(r: u8, g: u8, b: u8) -> Rgba {
    rgb(((r as u32) << 16) | ((g as u32) << 8) | (b as u32))
}

fn dim_rgba(c: Rgba) -> Rgba {
    Rgba {
        r: c.r * 0.66,
        g: c.g * 0.66,
        b: c.b * 0.66,
        a: c.a,
    }
}

fn resolve_indexed(idx: u8, palette: &TerminalPalette) -> Rgba {
    match idx {
        0..=15 => palette.ansi[idx as usize],
        16..=231 => {
            const CUBE: [u8; 6] = [0, 95, 135, 175, 215, 255];
            let offset = idx - 16;
            let r = CUBE[(offset / 36) as usize];
            let g = CUBE[((offset % 36) / 6) as usize];
            let b = CUBE[(offset % 6) as usize];
            rgb_from_bytes(r, g, b)
        }
        232..=255 => {
            let v = 8 + (idx - 232) * 10;
            rgb_from_bytes(v, v, v)
        }
    }
}

fn resolve_named(named: NamedColor, palette: &TerminalPalette) -> Rgba {
    match named {
        NamedColor::Black => palette.ansi[0],
        NamedColor::Red => palette.ansi[1],
        NamedColor::Green => palette.ansi[2],
        NamedColor::Yellow => palette.ansi[3],
        NamedColor::Blue => palette.ansi[4],
        NamedColor::Magenta => palette.ansi[5],
        NamedColor::Cyan => palette.ansi[6],
        NamedColor::White => palette.ansi[7],
        NamedColor::BrightBlack => palette.ansi[8],
        NamedColor::BrightRed => palette.ansi[9],
        NamedColor::BrightGreen => palette.ansi[10],
        NamedColor::BrightYellow => palette.ansi[11],
        NamedColor::BrightBlue => palette.ansi[12],
        NamedColor::BrightMagenta => palette.ansi[13],
        NamedColor::BrightCyan => palette.ansi[14],
        NamedColor::BrightWhite => palette.ansi[15],
        NamedColor::Foreground | NamedColor::BrightForeground => palette.fg,
        NamedColor::DimForeground => dim_rgba(palette.fg),
        NamedColor::Background => palette.bg,
        NamedColor::Cursor => palette.cursor,
        NamedColor::DimBlack => dim_rgba(palette.ansi[0]),
        NamedColor::DimRed => dim_rgba(palette.ansi[1]),
        NamedColor::DimGreen => dim_rgba(palette.ansi[2]),
        NamedColor::DimYellow => dim_rgba(palette.ansi[3]),
        NamedColor::DimBlue => dim_rgba(palette.ansi[4]),
        NamedColor::DimMagenta => dim_rgba(palette.ansi[5]),
        NamedColor::DimCyan => dim_rgba(palette.ansi[6]),
        NamedColor::DimWhite => dim_rgba(palette.ansi[7]),
    }
}
