//! Reception meter: an oldschool bracketed ASCII bar from signal power (dBm),
//! e.g. `[####----]`. A single ANSI color marks the strength tier (green/
//! yellow/red, so it follows the terminal palette); with `color=false` it is
//! plain text. The caller always prints the dBm number alongside, so meaning
//! never depends on color.

use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};

/// Map a dBm reading to 0..1 strength: ~-90 dBm -> 0, ~-30 dBm -> 1.
pub fn strength(dbm: i32) -> f32 {
    ((dbm + 90) as f32 / 60.0).clamp(0.0, 1.0)
}

/// Render the meter for `dbm`: `width` fill cells between brackets.
pub fn bar(dbm: Option<i32>, width: usize, color: bool) -> Line<'static> {
    let width = width.max(1);
    let Some(dbm) = dbm else {
        return Line::from(format!("[{}]", "?".repeat(width)));
    };
    let s = strength(dbm);
    let filled = (s * width as f32).round() as usize;
    let mut meter = String::with_capacity(width + 2);
    meter.push('[');
    for i in 0..width {
        meter.push(if i < filled { '#' } else { '-' });
    }
    meter.push(']');
    if color {
        Line::from(Span::styled(meter, Style::new().fg(tier(s))))
    } else {
        Line::from(meter)
    }
}

/// Strength tier color, from the terminal's ANSI palette.
fn tier(s: f32) -> Color {
    if s >= 0.6 {
        Color::Green
    } else if s >= 0.35 {
        Color::Yellow
    } else {
        Color::Red
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strength_maps_and_clamps() {
        assert_eq!(strength(-30), 1.0);
        assert_eq!(strength(-90), 0.0);
        assert!((strength(-60) - 0.5).abs() < 0.01);
        assert_eq!(strength(-10), 1.0);
        assert_eq!(strength(-120), 0.0);
    }

    #[test]
    fn plain_bar_is_bracketed_ascii() {
        let line = bar(Some(-30), 8, false);
        let text: String = line.spans.iter().map(|s| s.content.as_ref()).collect();
        assert_eq!(text, "[########]");
        let none = bar(None, 4, false);
        let text: String = none.spans.iter().map(|s| s.content.as_ref()).collect();
        assert_eq!(text, "[????]");
    }
}
