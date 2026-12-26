//! Rendering only: pure functions of `&App`. No state mutation, no I/O.

pub mod signal;
pub mod theme;

use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Cell, Clear, Paragraph, Row, Table, Wrap};
use ratatui::Frame;

use kazekiri_core::recommend::{recommend, AttackVector};
use kazekiri_core::recon::Network;
use kazekiri_core::{generate_tiered, Interface};

use crate::app::{App, ScanState, View};
use theme::Theme;

const MIN_W: u16 = 60;
const MIN_H: u16 = 16;

pub fn render(f: &mut Frame, app: &App) {
    let area = f.area();
    let th = Theme::new();

    if area.width < MIN_W || area.height < MIN_H {
        too_small(f, area, &th);
        return;
    }

    let rows = Layout::vertical([
        Constraint::Length(4),
        Constraint::Min(3),
        Constraint::Length(1),
    ])
    .split(area);
    header(f, rows[0], app, &th);
    match app.view {
        View::Radio => radio(f, rows[1], app, &th),
        View::Scanner => scanner(f, rows[1], app, &th),
    }
    footer(f, rows[2], app, &th);

    if app.show_detail && app.view == View::Scanner {
        detail_popup(f, area, app, &th);
    }
    if app.show_help {
        help_popup(f, area, &th);
    }
}

fn header(f: &mut Frame, area: Rect, app: &App, th: &Theme) {
    let mut spans = vec![Span::styled("kazekiri", th.title), Span::raw("   ")];
    match &app.monitor_vif {
        Some(v) => {
            spans.push(Span::styled(format!("mon:{v}"), th.ok));
            if let Some(base) = &app.monitor_base {
                spans.push(Span::styled(format!(" ({base})"), th.dim));
            }
        }
        None => spans.push(Span::styled("no monitor", th.dim)),
    }
    spans.push(Span::raw("  |  "));
    spans.push(Span::styled(
        format!("randomize MAC: {}", on_off(app.randomize_mac)),
        if app.randomize_mac { th.dim } else { th.warn },
    ));
    spans.push(Span::raw("  |  "));
    let scan = match app.scan {
        ScanState::Idle => "idle".to_string(),
        ScanState::Scanning => format!("scanning {}", app.spin()),
        ScanState::Done => format!("{} APs", app.networks.len()),
        ScanState::Error => "scan error".to_string(),
    };
    spans.push(Span::styled(scan, th.accent));

    let mut lines = vec![Line::from(spans)];
    if let Some(e) = &app.error {
        lines.push(Line::from(Span::styled(format!("error: {e}"), th.error)));
    } else if !app.status.is_empty() {
        lines.push(Line::from(Span::styled(app.status.clone(), th.dim)));
    }
    f.render_widget(Paragraph::new(lines).block(Block::bordered()), area);
}

fn radio(f: &mut Frame, area: Rect, app: &App, th: &Theme) {
    if app.interfaces.is_empty() {
        let msg = if app.demo {
            "no interfaces"
        } else {
            "listing... (radio control needs root; run: sudo kazekiri)"
        };
        state_msg(f, area, th, " interfaces ", msg, th.dim);
        return;
    }
    let header = Row::new([" ", "IFACE", "MODE", "DRIVER", "MAC", "OPSEC"]).style(th.accent);
    let rows = app.interfaces.iter().enumerate().map(|(i, it)| {
        let (opsec, ostyle) = opsec_cell(it, th);
        let mut row = Row::new(vec![
            Cell::from(marker(i == app.iface_sel)),
            Cell::from(it.name.clone()),
            Cell::from(it.mode.clone().unwrap_or_else(|| "?".into())),
            Cell::from(it.driver.clone().unwrap_or_else(|| "?".into())),
            Cell::from(it.mac.clone().unwrap_or_else(|| "--".into())),
            Cell::from(Span::styled(opsec, ostyle)),
        ]);
        if i == app.iface_sel {
            row = row.style(th.sel);
        }
        row
    });
    let widths = [
        Constraint::Length(1),
        Constraint::Length(10),
        Constraint::Length(9),
        Constraint::Length(14),
        Constraint::Length(18),
        Constraint::Length(10),
    ];
    let table = Table::new(rows, widths)
        .header(header)
        .column_spacing(1)
        .block(Block::bordered().title(Span::styled(" interfaces ", th.title)));
    f.render_widget(table, area);
}

fn opsec_cell(it: &Interface, th: &Theme) -> (&'static str, Style) {
    match it.mac.as_deref().and_then(App::mac_is_local) {
        Some(true) => ("local", th.ok),
        Some(false) => ("BURNED-IN", th.warn),
        None => ("?", th.dim),
    }
}

fn scanner(f: &mut Frame, area: Rect, app: &App, th: &Theme) {
    let (table_area, detail_area) = if area.width >= 92 {
        let cols = Layout::horizontal([Constraint::Min(50), Constraint::Length(40)]).split(area);
        (cols[0], Some(cols[1]))
    } else {
        (area, None)
    };

    match app.scan {
        ScanState::Scanning if app.networks.is_empty() => state_msg(
            f,
            table_area,
            th,
            " targets ",
            &format!(
                "{} scanning {}...",
                app.spin(),
                app.monitor_vif.as_deref().unwrap_or("?")
            ),
            th.dim,
        ),
        ScanState::Error if app.networks.is_empty() => state_msg(
            f,
            table_area,
            th,
            " targets ",
            "scan failed - press s to retry",
            th.error,
        ),
        _ if app.networks.is_empty() => state_msg(
            f,
            table_area,
            th,
            " targets ",
            "no networks - press s to rescan",
            th.dim,
        ),
        _ => net_table(f, table_area, app, th),
    }

    if let Some(da) = detail_area {
        detail(f, da, app, th);
    }
}

fn net_table(f: &mut Frame, area: Rect, app: &App, th: &Theme) {
    let header = Row::new([
        " ", "BSSID", "ESSID", "CH", "ENC", "PWR", "SIGNAL", "WPS", "CLI",
    ])
    .style(th.accent);
    let rows = app.networks.iter().enumerate().map(|(i, n)| {
        let mut row = Row::new(vec![
            Cell::from(marker(i == app.net_sel)),
            Cell::from(n.bssid.clone()),
            Cell::from(n.essid.clone()),
            Cell::from(n.channel.map_or_else(|| "?".into(), |c| c.to_string())),
            Cell::from(n.encryption.clone()),
            Cell::from(n.power.map_or_else(|| "?".into(), |p| p.to_string())),
            Cell::from(signal::bar(n.power, 8, th.color)),
            Cell::from(if n.wps { "yes" } else { "no" }),
            Cell::from(n.clients.to_string()),
        ]);
        row = if i == app.net_sel {
            row.style(th.sel)
        } else if app.stale {
            row.style(th.dim)
        } else {
            row
        };
        row
    });
    let widths = [
        Constraint::Length(1),
        Constraint::Length(17),
        Constraint::Min(8),
        Constraint::Length(3),
        Constraint::Length(6),
        Constraint::Length(4),
        Constraint::Length(10),
        Constraint::Length(4),
        Constraint::Length(4),
    ];
    let title = if app.stale {
        format!(
            " targets ({}) | {} rescanning ",
            app.networks.len(),
            app.spin()
        )
    } else {
        format!(" targets ({}) ", app.networks.len())
    };
    let table = Table::new(rows, widths)
        .header(header)
        .column_spacing(1)
        .block(Block::bordered().title(Span::styled(title, th.title)));
    f.render_widget(table, area);
}

fn detail(f: &mut Frame, area: Rect, app: &App, th: &Theme) {
    let lines = match app.selected_network() {
        Some(n) => detail_lines(n, th),
        None => vec![Line::from(Span::styled("no target selected", th.dim))],
    };
    let p = Paragraph::new(lines)
        .block(Block::bordered().title(Span::styled(" recon ", th.title)))
        .wrap(Wrap { trim: true });
    f.render_widget(p, area);
}

fn detail_lines(n: &Network, th: &Theme) -> Vec<Line<'static>> {
    let mut lines = vec![
        Line::from(Span::styled(format!("{}  {}", n.bssid, n.essid), th.title)),
        Line::from(Span::styled(
            format!(
                "ch {} | {} | {} client(s)",
                n.channel.map_or_else(|| "?".into(), |c| c.to_string()),
                n.encryption,
                n.clients
            ),
            th.dim,
        )),
        Line::from(""),
        Line::from(Span::styled("vectors (cheapest first)", th.accent)),
    ];
    let recs = recommend(n);
    if recs.is_empty() {
        lines.push(Line::from(Span::styled("  none", th.dim)));
    }
    for r in &recs {
        lines.push(Line::from(format!(
            "  {:<13} {}",
            vector_label(r.vector),
            r.note
        )));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled("candidate PINs", th.accent)));
    let essid = (!n.essid.is_empty()).then_some(n.essid.as_str());
    let pins = generate_tiered(&n.bssid, essid, None, None);
    if pins.is_empty() {
        lines.push(Line::from(Span::styled("  none", th.dim)));
    }
    for p in pins.iter().take(8) {
        let pin = if p.pin.is_empty() {
            "(empty)"
        } else {
            p.pin.as_str()
        };
        lines.push(Line::from(format!("  {pin:<10} {}", p.source)));
    }
    lines
}

fn vector_label(v: AttackVector) -> &'static str {
    match v {
        AttackVector::WpsPixie => "wps_pixie",
        AttackVector::WpsPin => "wps_pin",
        AttackVector::Pmkid => "pmkid",
        AttackVector::WpaHandshake => "wpa_handshake",
        AttackVector::WepArpReplay => "wep_arp",
    }
}

fn footer(f: &mut Frame, area: Rect, app: &App, th: &Theme) {
    let hints = match app.view {
        View::Radio => format!(
            "j/k move | r randomize:{} | m mon-up | x mon-down | ? help | q quit",
            on_off(app.randomize_mac)
        ),
        View::Scanner => {
            "j/k move | s rescan | Enter details | Tab back | ? help | q quit".to_string()
        }
    };
    f.render_widget(
        Paragraph::new(Line::from(Span::styled(hints, th.dim))),
        area,
    );
}

fn help_popup(f: &mut Frame, area: Rect, th: &Theme) {
    let r = centered_rect(62, 70, area);
    f.render_widget(Clear, r);
    let lines = vec![
        Line::from(Span::styled("keys", th.title)),
        Line::from(""),
        Line::from("  j / k or arrows    move selection"),
        Line::from(Span::styled("radio view", th.accent)),
        Line::from("  r               toggle MAC randomization"),
        Line::from("  m               prepare monitor on selected iface"),
        Line::from("  x               tear down monitor, restore iface"),
        Line::from(Span::styled("scanner view", th.accent)),
        Line::from("  s               rescan"),
        Line::from("  Enter           toggle target details"),
        Line::from("  Tab / Esc       back to radio"),
        Line::from(""),
        Line::from("  ?  help      q / Ctrl+C  quit"),
    ];
    let p = Paragraph::new(lines).block(Block::bordered().title(Span::styled(" help ", th.title)));
    f.render_widget(p, r);
}

fn detail_popup(f: &mut Frame, area: Rect, app: &App, th: &Theme) {
    let r = centered_rect(72, 72, area);
    f.render_widget(Clear, r);
    let lines = match app.selected_network() {
        Some(n) => detail_lines(n, th),
        None => vec![Line::from(Span::styled("no target", th.dim))],
    };
    let p = Paragraph::new(lines)
        .block(Block::bordered().title(Span::styled(" target details ", th.title)))
        .wrap(Wrap { trim: true });
    f.render_widget(p, r);
}

fn too_small(f: &mut Frame, area: Rect, th: &Theme) {
    let lines = vec![
        Line::from(Span::styled("terminal too small", th.warn)),
        Line::from(format!("need at least {MIN_W} x {MIN_H}")),
    ];
    f.render_widget(Paragraph::new(lines).alignment(Alignment::Center), area);
}

fn state_msg(f: &mut Frame, area: Rect, th: &Theme, title: &str, msg: &str, style: Style) {
    let p = Paragraph::new(Line::from(Span::styled(msg.to_string(), style)))
        .alignment(Alignment::Center)
        .block(Block::bordered().title(Span::styled(title.to_string(), th.title)));
    f.render_widget(p, area);
}

fn marker(selected: bool) -> &'static str {
    if selected {
        ">"
    } else {
        " "
    }
}

fn on_off(b: bool) -> &'static str {
    if b {
        "on"
    } else {
        "off"
    }
}

fn centered_rect(px: u16, py: u16, area: Rect) -> Rect {
    let v = Layout::vertical([
        Constraint::Percentage((100 - py) / 2),
        Constraint::Percentage(py),
        Constraint::Percentage((100 - py) / 2),
    ])
    .split(area);
    Layout::horizontal([
        Constraint::Percentage((100 - px) / 2),
        Constraint::Percentage(px),
        Constraint::Percentage((100 - px) / 2),
    ])
    .split(v[1])[1]
}
