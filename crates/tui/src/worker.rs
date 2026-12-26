//! Blocking kazekiri-core calls run on their own threads; results come back over
//! an `mpsc` channel so the event/render loop never blocks on the radio or a
//! subprocess.

use std::sync::mpsc::Sender;
use std::thread;
use std::time::Duration;

use kazekiri_core::iface::{self, Interface};
use kazekiri_core::recon::{self, Network};

pub enum Msg {
    Interfaces(Vec<Interface>),
    MonitorReady(String),
    MonitorDown,
    ScanDone(Vec<Network>),
    Error(String),
}

pub fn load_interfaces(tx: &Sender<Msg>) {
    let tx = tx.clone();
    thread::spawn(move || {
        let msg = match iface::list() {
            Ok(v) => Msg::Interfaces(v),
            Err(e) => Msg::Error(format!("list interfaces: {e}")),
        };
        let _ = tx.send(msg);
    });
}

pub fn enable_monitor(tx: &Sender<Msg>, base: String, keep_mac: bool) {
    let tx = tx.clone();
    thread::spawn(move || {
        let msg = match iface::enable_monitor(&base, keep_mac) {
            Ok(mon) => Msg::MonitorReady(mon),
            Err(e) => Msg::Error(format!("enable monitor on {base}: {e}")),
        };
        let _ = tx.send(msg);
    });
}

pub fn disable_monitor(tx: &Sender<Msg>, base: String, keep_mac: bool) {
    let tx = tx.clone();
    thread::spawn(move || {
        let msg = match iface::disable_monitor(&base, keep_mac) {
            Ok(()) => Msg::MonitorDown,
            Err(e) => Msg::Error(format!("disable monitor on {base}: {e}")),
        };
        let _ = tx.send(msg);
    });
}

pub fn scan(tx: &Sender<Msg>, mon: String, secs: u32) {
    let tx = tx.clone();
    thread::spawn(move || {
        let msg = match recon::scan(&mon, secs) {
            Ok(v) => Msg::ScanDone(v),
            Err(e) => Msg::Error(format!("scan on {mon}: {e}")),
        };
        let _ = tx.send(msg);
    });
}

/// Demo scan: pause so the scanning spinner is visible, then return sample data.
pub fn demo_scan(tx: &Sender<Msg>) {
    let tx = tx.clone();
    thread::spawn(move || {
        thread::sleep(Duration::from_millis(1200));
        let _ = tx.send(Msg::ScanDone(crate::demo::networks()));
    });
}
