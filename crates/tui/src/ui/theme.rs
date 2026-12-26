//! Semantic style tokens. Default mode reuses the terminal's own ANSI palette
//! (and its default fg/bg for body text) rather than imposing RGB colors, so
//! the look follows the user's terminal theme; richer theming comes later.
//! `NO_COLOR` drops the colors and leans on bold/dim/reverse plus the text and
//! symbols that always accompany each cue.

use ratatui::style::{Color, Modifier, Style};

pub struct Theme {
    pub color: bool,
    pub title: Style,
    pub accent: Style,
    pub dim: Style,
    pub ok: Style,
    pub warn: Style,
    pub error: Style,
    pub sel: Style,
}

impl Theme {
    pub fn new() -> Self {
        let color = std::env::var_os("NO_COLOR").is_none();
        let bold = Style::new().add_modifier(Modifier::BOLD);
        let dim = Style::new().add_modifier(Modifier::DIM);
        let sel = Style::new().add_modifier(Modifier::REVERSED);
        if color {
            Theme {
                color,
                title: bold.fg(Color::Cyan),
                accent: Style::new().fg(Color::Cyan),
                dim,
                ok: Style::new().fg(Color::Green),
                warn: Style::new().fg(Color::Yellow),
                error: Style::new().fg(Color::Red),
                sel,
            }
        } else {
            Theme {
                color,
                title: bold,
                accent: bold,
                dim,
                ok: Style::new(),
                warn: bold,
                error: bold,
                sel,
            }
        }
    }
}
