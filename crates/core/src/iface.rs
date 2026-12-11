//! Wireless interface control: list interfaces and ready/restore the radio.
//!
//! Monitor setup mirrors wifnix's wifi-mon-up/down: a dedicated monitor vif
//! (mon0) created with `iw` (not airmon-ng, whose primary-interface flip kills
//! mt76 monitor RX and trips a reaver bug), the base MAC randomized with
//! `macchanger -A` so injection never leaks the burned-in address, and the base
//! left down to avoid contention. The argv builders and the `iw dev` parser are
//! pure and unit-tested; the spawning is not. A native nl80211 path could later
//! replace the iw/macchanger innards without changing this surface.

use anyhow::{bail, Result};
use serde::Serialize;
use std::fs;

use crate::process;

/// Name of the dedicated monitor vif, as in wifnix.
const MON: &str = "mon0";

/// A wireless interface as reported by `iw dev`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Interface {
    pub name: String,
    pub mac: Option<String>,
    pub mode: Option<String>,
    pub driver: Option<String>,
}

/// List wireless interfaces. Enriches each with its kernel driver from sysfs.
pub fn list() -> Result<Vec<Interface>> {
    let text = process::run_streaming("iw", &["dev".to_string()])?;
    let mut ifaces = parse_iw_dev(&text);
    for i in &mut ifaces {
        i.driver = driver_of(&i.name);
    }
    Ok(ifaces)
}

/// Ready the radio for attack: create a dedicated monitor vif `mon0` on `base`
/// and return its name. Mirrors wifnix's wifi-mon-up:
///
/// 1. drop any stale `mon0` from a previous run (best effort),
/// 2. bring `base` down,
/// 3. randomize `base`'s MAC with `macchanger -A` (skipped when `keep_mac`), so
///    the vif inherits a fresh real-vendor address and injection never leaks
///    the burned-in one,
/// 4. add the `mon0` monitor vif on `base` with `iw`,
/// 5. bring `mon0` up (the base stays down to avoid contention).
pub fn enable_monitor(base: &str, keep_mac: bool) -> Result<String> {
    if base.trim().is_empty() {
        bail!("no interface named");
    }
    let _ = process::run_streaming("iw", &iw_del_argv(MON));
    process::run_checked("ip", &link_argv(base, "down"))?;
    if !keep_mac {
        process::run_checked("macchanger", &macchanger_argv("-A", base))?;
    }
    process::run_checked("iw", &iw_add_mon_argv(base, MON))?;
    process::run_checked("ip", &link_argv(MON, "up"))?;
    Ok(MON.to_string())
}

/// Restore the radio after an attack: remove the `mon0` vif, restore `base`'s
/// burned-in MAC (skipped when `keep_mac`) and bring `base` back up. Mirrors
/// wifnix's wifi-mon-down.
pub fn disable_monitor(base: &str, keep_mac: bool) -> Result<()> {
    if base.trim().is_empty() {
        bail!("no interface named");
    }
    let _ = process::run_streaming("iw", &iw_del_argv(MON));
    if !keep_mac {
        let _ = process::run_streaming("macchanger", &macchanger_argv("-p", base));
    }
    process::run_checked("ip", &link_argv(base, "up"))?;
    Ok(())
}

// -- argv builders (pure) ---------------------------------------------------

fn link_argv(iface: &str, state: &str) -> Vec<String> {
    vec![
        "link".to_string(),
        "set".to_string(),
        iface.to_string(),
        state.to_string(),
    ]
}

fn iw_del_argv(mon: &str) -> Vec<String> {
    vec!["dev".to_string(), mon.to_string(), "del".to_string()]
}

fn iw_add_mon_argv(base: &str, mon: &str) -> Vec<String> {
    vec![
        "dev".to_string(),
        base.to_string(),
        "interface".to_string(),
        "add".to_string(),
        mon.to_string(),
        "type".to_string(),
        "monitor".to_string(),
    ]
}

fn macchanger_argv(flag: &str, iface: &str) -> Vec<String> {
    vec![flag.to_string(), iface.to_string()]
}

/// Best-effort kernel driver name for `iface` from sysfs.
fn driver_of(iface: &str) -> Option<String> {
    let link = fs::read_link(format!("/sys/class/net/{iface}/device/driver")).ok()?;
    link.file_name().map(|n| n.to_string_lossy().into_owned())
}

/// Parse `iw dev` output into interfaces. Pure, so unit-tested.
pub fn parse_iw_dev(output: &str) -> Vec<Interface> {
    let mut ifaces: Vec<Interface> = Vec::new();
    for line in output.lines() {
        let line = line.trim();
        if let Some(name) = line.strip_prefix("Interface ") {
            ifaces.push(Interface {
                name: name.trim().to_string(),
                mac: None,
                mode: None,
                driver: None,
            });
        } else if let Some(addr) = line.strip_prefix("addr ") {
            if let Some(cur) = ifaces.last_mut() {
                cur.mac = Some(addr.trim().to_string());
            }
        } else if let Some(mode) = line.strip_prefix("type ") {
            if let Some(cur) = ifaces.last_mut() {
                cur.mode = Some(mode.trim().to_string());
            }
        }
    }
    ifaces
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_iw_dev() {
        let out = "\
phy#0
	Interface wlan0
		ifindex 3
		addr 12:34:56:78:9a:bc
		type managed
	Interface mon0
		addr 12:34:56:78:9a:bd
		type monitor
";
        let ifaces = parse_iw_dev(out);
        assert_eq!(ifaces.len(), 2);
        assert_eq!(ifaces[0].name, "wlan0");
        assert_eq!(ifaces[0].mode.as_deref(), Some("managed"));
        assert_eq!(ifaces[1].name, "mon0");
        assert_eq!(ifaces[1].mode.as_deref(), Some("monitor"));
        assert_eq!(ifaces[1].mac.as_deref(), Some("12:34:56:78:9a:bd"));
    }

    #[test]
    fn monitor_argv_builders() {
        assert_eq!(link_argv("wlan0", "down"), ["link", "set", "wlan0", "down"]);
        assert_eq!(link_argv("mon0", "up"), ["link", "set", "mon0", "up"]);
        assert_eq!(iw_del_argv("mon0"), ["dev", "mon0", "del"]);
        assert_eq!(
            iw_add_mon_argv("wlan0", "mon0"),
            [
                "dev",
                "wlan0",
                "interface",
                "add",
                "mon0",
                "type",
                "monitor"
            ]
        );
        assert_eq!(macchanger_argv("-A", "wlan0"), ["-A", "wlan0"]);
        assert_eq!(macchanger_argv("-p", "wlan0"), ["-p", "wlan0"]);
    }
}
