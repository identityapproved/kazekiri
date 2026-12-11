//! Wireless interface control: list interfaces and ready/restore the radio.
//!
//! Hybrid wrapper over `iw` and `airmon-ng`; the argv builders and output
//! parsers are pure and unit-tested, the spawning is not. A native Rust
//! monitor-mode path (nl80211) would later replace the airmon-ng innards
//! without changing this module's surface.

use anyhow::{bail, Context, Result};
use serde::Serialize;
use std::fs;

use crate::process;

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

/// Enable monitor mode on `iface` via `airmon-ng`, returning the created
/// monitor interface name (e.g. "wlan0mon").
pub fn enable_monitor(iface: &str) -> Result<String> {
    let text = process::run_streaming("airmon-ng", &start_argv(iface))?;
    parse_airmon_start(&text)
        .context("could not determine the monitor interface from airmon-ng output")
}

/// Disable monitor mode on `mon_iface` via `airmon-ng`.
pub fn disable_monitor(mon_iface: &str) -> Result<()> {
    if mon_iface.trim().is_empty() {
        bail!("no monitor interface named");
    }
    process::run_streaming("airmon-ng", &stop_argv(mon_iface))?;
    Ok(())
}

fn start_argv(iface: &str) -> Vec<String> {
    vec!["start".to_string(), iface.to_string()]
}

fn stop_argv(mon_iface: &str) -> Vec<String> {
    vec!["stop".to_string(), mon_iface.to_string()]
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

/// Pull the created monitor interface name out of `airmon-ng start` output.
/// Handles both the "vif enabled for ... on [phyN]NAME)" form and the older
/// "monitor mode ... enabled on NAME" form. Pure, so unit-tested.
pub fn parse_airmon_start(output: &str) -> Option<String> {
    for line in output.lines() {
        let line = line.trim();
        if let Some(idx) = line.find(" on ") {
            if line.contains("monitor mode") || line.contains("vif enabled") {
                let tail = line[idx + 4..].trim().trim_end_matches([')', '.']);
                let token = tail.split_whitespace().next().unwrap_or(tail);
                let name = strip_phy(token);
                if !name.is_empty() {
                    return Some(name.to_string());
                }
            }
        }
    }
    None
}

/// Drop a leading `[phyN]` tag from an airmon-ng interface token.
fn strip_phy(token: &str) -> &str {
    match (token.find('['), token.find(']')) {
        (Some(_), Some(close)) => &token[close + 1..],
        _ => token,
    }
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
    fn parses_airmon_vif_form() {
        let out = "\t\t(monitor mode vif enabled for [phy0]wlan0 on [phy0]wlan0mon)";
        assert_eq!(parse_airmon_start(out).as_deref(), Some("wlan0mon"));
    }

    #[test]
    fn parses_airmon_legacy_form() {
        let out = "monitor mode enabled on mon0";
        assert_eq!(parse_airmon_start(out).as_deref(), Some("mon0"));
    }

    #[test]
    fn airmon_no_match_is_none() {
        assert!(parse_airmon_start("some unrelated line").is_none());
    }

    #[test]
    fn argv_builders() {
        assert_eq!(start_argv("wlan0"), ["start", "wlan0"]);
        assert_eq!(stop_argv("wlan0mon"), ["stop", "wlan0mon"]);
    }
}
