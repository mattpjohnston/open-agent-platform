//! Semantic dark and light color themes for `oap-tui`.

use std::fmt;
use std::str::FromStr;

use ratatui::style::Color;
use thiserror::Error;

/// Error returned when parsing a [`TuiTheme`] from a string.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("invalid theme name; expected `dark` or `light`")]
pub struct ParseThemeError;

/// Supported built-in terminal color themes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TuiTheme {
    /// High-contrast dark theme (default).
    #[default]
    Dark,
    /// Clean daylight light theme.
    Light,
}

impl TuiTheme {
    /// Returns the semantic [`Palette`] for this theme.
    pub const fn palette(self) -> Palette {
        match self {
            Self::Dark => Palette::dark(),
            Self::Light => Palette::light(),
        }
    }

    /// Returns the canonical lowercase theme name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dark => "dark",
            Self::Light => "light",
        }
    }

    /// Returns the opposite theme (`Dark` <-> `Light`).
    #[must_use]
    pub const fn toggle(self) -> Self {
        match self {
            Self::Dark => Self::Light,
            Self::Light => Self::Dark,
        }
    }
}

impl fmt::Display for TuiTheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for TuiTheme {
    type Err = ParseThemeError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "dark" => Ok(Self::Dark),
            "light" => Ok(Self::Light),
            _ => Err(ParseThemeError),
        }
    }
}

/// Semantic color tokens used across all `oap-tui` views and overlays.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Palette {
    /// Primary viewport background.
    pub surface: Color,
    /// Secondary panel, rail, and footer background.
    pub panel: Color,
    /// Primary foreground text color.
    pub ink: Color,
    /// Secondary metadata and subtle chrome text color.
    pub muted: Color,
    /// Interactive highlight, active focus, and prompt accent color.
    pub accent: Color,
    /// Attention, pending approval, and caution color.
    pub warn: Color,
    /// Error, blocked security event, and failure color.
    pub danger: Color,
    /// Diff insertion and success color.
    pub added: Color,
    /// Diff deletion color.
    pub removed: Color,
    /// Unfocused pane border color.
    pub border: Color,
    /// Focused pane border color.
    pub border_focused: Color,
    /// Selected list row highlight background.
    pub selection_bg: Color,
}

impl Palette {
    /// Returns the palette matching `theme`.
    pub const fn for_theme(theme: TuiTheme) -> Self {
        theme.palette()
    }

    /// Built-in dark semantic palette.
    pub const fn dark() -> Self {
        Self {
            surface: Color::Rgb(18, 20, 24),
            panel: Color::Rgb(26, 29, 36),
            ink: Color::Rgb(230, 234, 242),
            muted: Color::Rgb(132, 142, 160),
            accent: Color::Rgb(96, 165, 250),
            warn: Color::Rgb(245, 158, 11),
            danger: Color::Rgb(248, 113, 113),
            added: Color::Rgb(74, 222, 128),
            removed: Color::Rgb(248, 113, 113),
            border: Color::Rgb(56, 62, 74),
            border_focused: Color::Rgb(96, 165, 250),
            selection_bg: Color::Rgb(40, 50, 68),
        }
    }

    /// Built-in light semantic palette.
    pub const fn light() -> Self {
        Self {
            surface: Color::Rgb(248, 249, 251),
            panel: Color::Rgb(236, 240, 246),
            ink: Color::Rgb(24, 28, 36),
            muted: Color::Rgb(100, 110, 126),
            accent: Color::Rgb(37, 99, 235),
            warn: Color::Rgb(180, 83, 9),
            danger: Color::Rgb(220, 38, 38),
            added: Color::Rgb(22, 163, 74),
            removed: Color::Rgb(220, 38, 38),
            border: Color::Rgb(203, 210, 222),
            border_focused: Color::Rgb(37, 99, 235),
            selection_bg: Color::Rgb(219, 234, 254),
        }
    }

    /// Monochrome terminal palette honoring `NO_COLOR`.
    pub const fn no_color() -> Self {
        Self {
            surface: Color::Reset,
            panel: Color::Reset,
            ink: Color::Reset,
            muted: Color::Reset,
            accent: Color::Reset,
            warn: Color::Reset,
            danger: Color::Reset,
            added: Color::Reset,
            removed: Color::Reset,
            border: Color::Reset,
            border_focused: Color::Reset,
            selection_bg: Color::Reset,
        }
    }
}

impl Default for Palette {
    fn default() -> Self {
        Self::dark()
    }
}
