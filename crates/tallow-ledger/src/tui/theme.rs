//! Color palettes and style helpers for the `tallow-ledger` TUI.

use ratatui::style::{Color, Modifier, Style};

/// User-selectable color theme (`t` cycles through all three).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ThemeKind {
    /// High-contrast slate dark theme (default).
    #[default]
    Dark,
    /// Crisp paper light theme.
    Light,
    /// Classic Solarized Dark palette.
    Solarized,
}

impl ThemeKind {
    /// Cycles to the next theme (`Dark` -> `Light` -> `Solarized` -> `Dark`).
    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::Dark => Self::Light,
            Self::Light => Self::Solarized,
            Self::Solarized => Self::Dark,
        }
    }

    /// Returns the canonical lowercase label for display in the header bar.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dark => "dark",
            Self::Light => "light",
            Self::Solarized => "solarized",
        }
    }

    /// Parses a theme name from `ledger.toml` (falling back to [`ThemeKind::Dark`]).
    #[must_use]
    pub fn from_config(name: &str) -> Self {
        match name.trim().to_ascii_lowercase().as_str() {
            "light" => Self::Light,
            "solarized" | "solarized-dark" | "solarized_dark" => Self::Solarized,
            _ => Self::Dark,
        }
    }
}

/// Resolved palette for a [`ThemeKind`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Theme {
    /// Active theme variant.
    pub kind: ThemeKind,
    /// Primary background color.
    pub bg: Color,
    /// Secondary panel / header / modal surface background.
    pub surface: Color,
    /// Primary foreground text color.
    pub fg: Color,
    /// Muted / secondary text color.
    pub muted: Color,
    /// Unfocused border color.
    pub border: Color,
    /// Focused border / accent highlight color.
    pub accent: Color,
    /// Active tab pill background.
    pub tab_active_bg: Color,
    /// Active tab pill foreground.
    pub tab_active_fg: Color,
    /// Selected table row background.
    pub selected_bg: Color,
    /// Selected table row foreground.
    pub selected_fg: Color,
    /// Positive / healthy / approved color.
    pub ok: Color,
    /// Warning / quarantined / probable match color.
    pub warn: Color,
    /// Error / over-budget / liability debt color.
    pub err: Color,
    /// Informational / neutral highlight color.
    pub info: Color,
    /// Modal overlay background.
    pub modal_bg: Color,
    /// Progress bar empty track color.
    pub bar_bg: Color,
    /// Progress bar filled segment color.
    pub bar_fg: Color,
}

impl Theme {
    /// Builds the resolved color palette for `kind`.
    #[must_use]
    pub const fn for_kind(kind: ThemeKind) -> Self {
        match kind {
            ThemeKind::Dark => Self {
                kind,
                bg: Color::Rgb(17, 21, 28),
                surface: Color::Rgb(27, 34, 48),
                fg: Color::Rgb(230, 237, 243),
                muted: Color::Rgb(125, 133, 144),
                border: Color::Rgb(48, 54, 61),
                accent: Color::Rgb(88, 166, 255),
                tab_active_bg: Color::Rgb(88, 166, 255),
                tab_active_fg: Color::Rgb(13, 17, 23),
                selected_bg: Color::Rgb(33, 55, 86),
                selected_fg: Color::Rgb(240, 246, 252),
                ok: Color::Rgb(63, 185, 80),
                warn: Color::Rgb(210, 153, 34),
                err: Color::Rgb(248, 81, 73),
                info: Color::Rgb(163, 113, 247),
                modal_bg: Color::Rgb(22, 27, 38),
                bar_bg: Color::Rgb(48, 54, 61),
                bar_fg: Color::Rgb(88, 166, 255),
            },
            ThemeKind::Light => Self {
                kind,
                bg: Color::Rgb(255, 255, 255),
                surface: Color::Rgb(241, 245, 249),
                fg: Color::Rgb(31, 35, 40),
                muted: Color::Rgb(89, 99, 110),
                border: Color::Rgb(200, 208, 216),
                accent: Color::Rgb(9, 105, 218),
                tab_active_bg: Color::Rgb(9, 105, 218),
                tab_active_fg: Color::Rgb(255, 255, 255),
                selected_bg: Color::Rgb(218, 235, 255),
                selected_fg: Color::Rgb(15, 23, 42),
                ok: Color::Rgb(26, 127, 55),
                warn: Color::Rgb(154, 103, 0),
                err: Color::Rgb(207, 34, 46),
                info: Color::Rgb(130, 80, 223),
                modal_bg: Color::Rgb(248, 250, 252),
                bar_bg: Color::Rgb(208, 215, 222),
                bar_fg: Color::Rgb(9, 105, 218),
            },
            ThemeKind::Solarized => Self {
                kind,
                bg: Color::Rgb(0, 43, 54),
                surface: Color::Rgb(7, 54, 66),
                fg: Color::Rgb(238, 232, 213),
                muted: Color::Rgb(101, 123, 131),
                border: Color::Rgb(88, 110, 117),
                accent: Color::Rgb(38, 139, 210),
                tab_active_bg: Color::Rgb(38, 139, 210),
                tab_active_fg: Color::Rgb(0, 43, 54),
                selected_bg: Color::Rgb(12, 74, 92),
                selected_fg: Color::Rgb(253, 246, 227),
                ok: Color::Rgb(133, 153, 0),
                warn: Color::Rgb(181, 137, 0),
                err: Color::Rgb(220, 50, 47),
                info: Color::Rgb(42, 161, 152),
                modal_bg: Color::Rgb(7, 54, 66),
                bar_bg: Color::Rgb(88, 110, 117),
                bar_fg: Color::Rgb(42, 161, 152),
            },
        }
    }

    /// Default canvas text style.
    #[must_use]
    pub const fn base(self) -> Style {
        Style::new().fg(self.fg).bg(self.bg)
    }

    /// Header/footer/panel surface style.
    #[must_use]
    pub const fn surface(self) -> Style {
        Style::new().fg(self.fg).bg(self.surface)
    }

    /// Modal background style.
    #[must_use]
    pub const fn modal(self) -> Style {
        Style::new().fg(self.fg).bg(self.modal_bg)
    }

    /// Secondary muted text style.
    #[must_use]
    pub const fn muted(self) -> Style {
        Style::new().fg(self.muted)
    }

    /// Accent text style (bold).
    #[must_use]
    pub const fn accent(self) -> Style {
        Style::new().fg(self.accent).add_modifier(Modifier::BOLD)
    }

    /// Unfocused pane border style.
    #[must_use]
    pub const fn border(self) -> Style {
        Style::new().fg(self.border)
    }

    /// Focused pane / modal border style.
    #[must_use]
    pub const fn border_focus(self) -> Style {
        Style::new().fg(self.accent)
    }

    /// Selected table/list row style.
    #[must_use]
    pub const fn selected(self) -> Style {
        Style::new()
            .fg(self.selected_fg)
            .bg(self.selected_bg)
            .add_modifier(Modifier::BOLD)
    }

    /// Active tab pill style.
    #[must_use]
    pub const fn tab_active(self) -> Style {
        Style::new()
            .fg(self.tab_active_fg)
            .bg(self.tab_active_bg)
            .add_modifier(Modifier::BOLD)
    }

    /// Inactive tab pill style.
    #[must_use]
    pub const fn tab_inactive(self) -> Style {
        Style::new().fg(self.muted).bg(self.surface)
    }

    /// Healthy / approved / positive amount style.
    #[must_use]
    pub const fn ok(self) -> Style {
        Style::new().fg(self.ok)
    }

    /// Warning / quarantined / pending style.
    #[must_use]
    pub const fn warn(self) -> Style {
        Style::new().fg(self.warn)
    }

    /// Error / over-budget / negative style.
    #[must_use]
    pub const fn err(self) -> Style {
        Style::new().fg(self.err)
    }

    /// Informational / neutral highlight style.
    #[must_use]
    pub const fn info(self) -> Style {
        Style::new().fg(self.info)
    }
}
