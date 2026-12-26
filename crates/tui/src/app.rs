//! Application state and the update logic, kept free of any terminal I/O so it
//! can be unit-tested. Rendering lives in `ui`; blocking core calls in `worker`.

use std::sync::mpsc::{self, Receiver, Sender};

use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use kazekiri_core::iface::Interface;
use kazekiri_core::recon::Network;

use crate::worker::{self, Msg};
use crate::{demo, Opts};

/// Which panel is in focus.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum View {
    Radio,
    Scanner,
}

/// Lifecycle of the current scan.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ScanState {
    Idle,
    Scanning,
    Done,
    Error,
}

const SPIN: [&str; 4] = ["|", "/", "-", "\\"];

pub struct App {
    pub demo: bool,
    pub scan_secs: u32,
    pub view: View,
    pub interfaces: Vec<Interface>,
    pub iface_sel: usize,
    /// Randomize the base MAC on monitor bring-up (opsec default on).
    pub randomize_mac: bool,
    /// Base interface the active monitor vif was created on.
    pub monitor_base: Option<String>,
    /// The monitor vif itself (e.g. "mon0") once ready.
    pub monitor_vif: Option<String>,
    /// A radio op (mon up/down) is running; ignore further radio keys until done.
    pub radio_busy: bool,
    pub networks: Vec<Network>,
    pub net_sel: usize,
    pub scan: ScanState,
    /// Shown rows are from a previous scan while a new one runs.
    pub stale: bool,
    pub status: String,
    pub error: Option<String>,
    pub show_help: bool,
    pub show_detail: bool,
    pub spinner: usize,
    pub should_quit: bool,
    tx: Sender<Msg>,
    rx: Receiver<Msg>,
}

impl App {
    pub fn new(opts: Opts) -> Self {
        let (tx, rx) = mpsc::channel();
        App {
            demo: opts.demo,
            scan_secs: opts.scan_secs,
            view: View::Radio,
            interfaces: Vec::new(),
            iface_sel: 0,
            randomize_mac: true,
            monitor_base: None,
            monitor_vif: None,
            radio_busy: false,
            networks: Vec::new(),
            net_sel: 0,
            scan: ScanState::Idle,
            stale: false,
            status: String::new(),
            error: None,
            show_help: false,
            show_detail: false,
            spinner: 0,
            should_quit: false,
            tx,
            rx,
        }
    }

    /// Kick off the first data load (interfaces).
    pub fn start(&mut self) {
        if self.demo {
            self.interfaces = demo::interfaces();
            self.status = format!("{} interface(s) (demo)", self.interfaces.len());
        } else {
            self.status = "listing interfaces...".into();
            worker::load_interfaces(&self.tx);
        }
    }

    /// Drain all pending worker messages. Returns true if anything changed.
    pub fn drain_worker(&mut self) -> bool {
        let mut changed = false;
        while let Ok(msg) = self.rx.try_recv() {
            self.apply(msg);
            changed = true;
        }
        changed
    }

    /// Advance the spinner while scanning. Returns true if the view changed.
    pub fn on_tick(&mut self) -> bool {
        if matches!(self.scan, ScanState::Scanning) {
            self.spinner = self.spinner.wrapping_add(1);
            true
        } else {
            false
        }
    }

    pub fn spin(&self) -> &'static str {
        SPIN[self.spinner % SPIN.len()]
    }

    pub fn selected_iface(&self) -> Option<&Interface> {
        self.interfaces.get(self.iface_sel)
    }

    pub fn selected_network(&self) -> Option<&Network> {
        self.networks.get(self.net_sel)
    }

    /// Locally-administered bit of a MAC: Some(true) randomized/local,
    /// Some(false) burned-in (injection leaks it), None if unparseable.
    pub fn mac_is_local(mac: &str) -> Option<bool> {
        let first = mac.split(':').next()?;
        let octet = u8::from_str_radix(first, 16).ok()?;
        Some(octet & 0x02 != 0)
    }

    /// Handle a key press. Returns true if it was consumed (needs redraw).
    pub fn handle_key(&mut self, key: KeyEvent) -> bool {
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.should_quit = true;
            return true;
        }
        if self.show_help {
            match key.code {
                KeyCode::Char('?') | KeyCode::Char('q') | KeyCode::Esc => self.show_help = false,
                _ => return false,
            }
            return true;
        }
        match key.code {
            KeyCode::Char('q') => self.should_quit = true,
            KeyCode::Char('?') => self.show_help = true,
            KeyCode::Up | KeyCode::Char('k') => self.move_sel(-1),
            KeyCode::Down | KeyCode::Char('j') => self.move_sel(1),
            _ => return self.handle_view_key(key),
        }
        true
    }

    fn handle_view_key(&mut self, key: KeyEvent) -> bool {
        match self.view {
            View::Radio => match key.code {
                KeyCode::Char('r') => self.randomize_mac = !self.randomize_mac,
                KeyCode::Char('m') => {
                    if !self.radio_busy {
                        self.prepare_monitor();
                    }
                }
                KeyCode::Char('x') => {
                    if !self.radio_busy {
                        self.tear_down_monitor();
                    }
                }
                _ => return false,
            },
            View::Scanner => match key.code {
                KeyCode::Char('s') => self.start_scan(),
                KeyCode::Enter => self.show_detail = !self.show_detail,
                KeyCode::Tab | KeyCode::Esc => {
                    self.view = View::Radio;
                    self.show_detail = false;
                }
                _ => return false,
            },
        }
        true
    }

    fn move_sel(&mut self, delta: isize) {
        let (sel, len) = match self.view {
            View::Radio => (&mut self.iface_sel, self.interfaces.len()),
            View::Scanner => (&mut self.net_sel, self.networks.len()),
        };
        if len == 0 {
            *sel = 0;
            return;
        }
        let max = (len - 1) as isize;
        *sel = (*sel as isize + delta).clamp(0, max) as usize;
    }

    fn prepare_monitor(&mut self) {
        let Some(base) = self.selected_iface().map(|i| i.name.clone()) else {
            return;
        };
        self.error = None;
        if self.demo {
            self.monitor_base = Some(base);
            self.monitor_vif = Some("mon0".into());
            self.view = View::Scanner;
            self.start_scan();
        } else {
            self.radio_busy = true;
            self.status = format!("preparing monitor on {base}...");
            self.monitor_base = Some(base.clone());
            worker::enable_monitor(&self.tx, base, !self.randomize_mac);
        }
    }

    fn tear_down_monitor(&mut self) {
        let Some(base) = self.monitor_base.clone() else {
            return;
        };
        self.error = None;
        if self.demo {
            self.reset_radio();
            self.status = "monitor down".into();
        } else {
            self.radio_busy = true;
            self.status = format!("restoring {base}...");
            worker::disable_monitor(&self.tx, base, !self.randomize_mac);
        }
    }

    fn start_scan(&mut self) {
        let Some(mon) = self.monitor_vif.clone() else {
            return;
        };
        if matches!(self.scan, ScanState::Scanning) {
            return;
        }
        self.error = None;
        self.stale = !self.networks.is_empty();
        self.scan = ScanState::Scanning;
        self.spinner = 0;
        self.status = format!("scanning {mon}...");
        if self.demo {
            worker::demo_scan(&self.tx);
        } else {
            worker::scan(&self.tx, mon, self.scan_secs);
        }
    }

    fn reset_radio(&mut self) {
        self.monitor_vif = None;
        self.monitor_base = None;
        self.networks.clear();
        self.net_sel = 0;
        self.scan = ScanState::Idle;
        self.view = View::Radio;
    }

    fn apply(&mut self, msg: Msg) {
        match msg {
            Msg::Interfaces(v) => {
                self.interfaces = v;
                if self.iface_sel >= self.interfaces.len() {
                    self.iface_sel = self.interfaces.len().saturating_sub(1);
                }
                self.status = format!("{} interface(s)", self.interfaces.len());
            }
            Msg::MonitorReady(mon) => {
                self.radio_busy = false;
                self.status = format!("monitor {mon} ready");
                self.monitor_vif = Some(mon);
                self.view = View::Scanner;
                self.start_scan();
            }
            Msg::MonitorDown => {
                self.radio_busy = false;
                self.reset_radio();
                self.status = "monitor down".into();
            }
            Msg::ScanDone(mut v) => {
                v.sort_by(|a, b| {
                    b.power
                        .unwrap_or(i32::MIN)
                        .cmp(&a.power.unwrap_or(i32::MIN))
                });
                self.networks = v;
                if self.net_sel >= self.networks.len() {
                    self.net_sel = self.networks.len().saturating_sub(1);
                }
                self.scan = ScanState::Done;
                self.stale = false;
                self.status = format!("{} network(s)", self.networks.len());
            }
            Msg::Error(e) => {
                self.radio_busy = false;
                if matches!(self.scan, ScanState::Scanning) {
                    self.scan = ScanState::Error;
                    self.stale = false;
                }
                self.error = Some(e);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(bssid: &str, power: Option<i32>) -> Network {
        Network {
            bssid: bssid.to_string(),
            power,
            ..Default::default()
        }
    }

    #[test]
    fn mac_local_bit() {
        // sanitizer:allow (fake MACs)
        assert_eq!(App::mac_is_local("12:34:56:78:9a:bc"), Some(true)); // 0x12 & 0x02
        assert_eq!(App::mac_is_local("00:c0:ca:11:22:33"), Some(false)); // burned-in
        assert_eq!(App::mac_is_local("zz:00"), None);
    }

    #[test]
    fn selection_clamps_at_ends() {
        let mut app = App::new(Opts {
            demo: true,
            scan_secs: 1,
        });
        app.view = View::Scanner;
        app.networks = vec![net("A", None), net("B", None)];
        app.move_sel(-1);
        assert_eq!(app.net_sel, 0);
        app.move_sel(1);
        app.move_sel(1);
        app.move_sel(1);
        assert_eq!(app.net_sel, 1);
    }

    #[test]
    fn scan_done_sorts_by_power_desc() {
        let mut app = App::new(Opts {
            demo: true,
            scan_secs: 1,
        });
        app.apply(Msg::ScanDone(vec![
            net("weak", Some(-80)),
            net("strong", Some(-30)),
            net("unknown", None),
            net("mid", Some(-55)),
        ]));
        let order: Vec<&str> = app.networks.iter().map(|n| n.bssid.as_str()).collect();
        assert_eq!(order, ["strong", "mid", "weak", "unknown"]);
        assert_eq!(app.scan, ScanState::Done);
    }
}
