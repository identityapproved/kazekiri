//! kazekiri-tui: the full-screen terminal UI, kazekiri's primary mode.
//!
//! Lifecycle and the event loop live here; state and update logic in [`app`]
//! (terminal-free, unit-tested), blocking core calls in [`worker`], rendering in
//! [`ui`]. `color_eyre` is installed before `ratatui::init` so ratatui's panic
//! hook wraps the pretty report and the terminal is always restored.

mod app;
mod demo;
mod ui;
mod worker;

use std::time::Duration;

use ratatui::crossterm::event::{self, Event, KeyEventKind};
use ratatui::DefaultTerminal;

use app::App;

/// How to launch the TUI.
pub struct Opts {
    /// Use built-in demo data instead of touching the radio (no root needed).
    pub demo: bool,
    /// Seconds each scan runs (airodump + wash).
    pub scan_secs: u32,
}

impl Default for Opts {
    fn default() -> Self {
        Self {
            demo: false,
            scan_secs: 30,
        }
    }
}

/// Launch the TUI and run until the user quits.
pub fn run(opts: Opts) -> color_eyre::Result<()> {
    color_eyre::install()?;
    let mut terminal = ratatui::init();
    let result = event_loop(&mut terminal, opts);
    ratatui::restore();
    result
}

fn event_loop(terminal: &mut DefaultTerminal, opts: Opts) -> color_eyre::Result<()> {
    let mut app = App::new(opts);
    app.start();
    let mut needs_redraw = true;

    while !app.should_quit {
        if needs_redraw {
            terminal.draw(|f| ui::render(f, &app))?;
            needs_redraw = false;
        }

        // Poll briefly so worker messages and the scan spinner stay responsive
        // without an unconditional redraw loop.
        if event::poll(Duration::from_millis(120))? {
            match event::read()? {
                Event::Key(k) if k.kind == KeyEventKind::Press => {
                    needs_redraw |= app.handle_key(k);
                }
                Event::Resize(_, _) => needs_redraw = true,
                _ => {}
            }
        } else {
            needs_redraw |= app.on_tick();
        }

        needs_redraw |= app.drain_worker();
    }
    Ok(())
}
