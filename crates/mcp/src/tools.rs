//! Tool logic for the kazekiri MCP surface, independent of the transport.
//!
//! Each `pub fn` here is one MCP tool's body: validate input (validators
//! borrowed from aircrack-mcp), call `kazekiri-core`, return a JSON value or an
//! operator-readable error string. The rmcp server (phase 2, `main.rs`) is a
//! thin wrapper that routes tool calls to these and serializes the result.

#![allow(dead_code)]

use regex::Regex;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{json, Value};

use kazekiri_core::recon::{self, Network};
use kazekiri_core::wps::{self, WpsConfig};
use kazekiri_core::{deauth, iface, pins, recommend, tools as core_tools, vendor};

/// A tool result: `Ok(payload)` or `Err(operator-readable message)`.
pub type ToolResult = Result<Value, String>;

pub fn validate_bssid(bssid: &str) -> Result<(), String> {
    let re = Regex::new(r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$").unwrap();
    if re.is_match(bssid) {
        Ok(())
    } else {
        Err(format!(
            "invalid BSSID '{bssid}', expected AA:BB:CC:DD:EE:FF"
        ))
    }
}

pub fn validate_iface(name: &str) -> Result<(), String> {
    let ok = (1..=32).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-');
    if ok {
        Ok(())
    } else {
        Err(format!(
            "invalid interface name '{name}' (alphanumeric/._- , 1-32 chars)"
        ))
    }
}

pub fn clamp(v: i64, lo: i64, hi: i64) -> i64 {
    v.max(lo).min(hi)
}

/// Arguments for `wps_attack` / `explain_plan`, mirroring the CLI flags.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct WpsAttackParams {
    pub iface: String,
    pub bssid: String,
    #[serde(default)]
    pub channel: Option<u32>,
    #[serde(default)]
    pub pin: Option<String>,
    #[serde(default = "default_true")]
    pub pixie: bool,
    #[serde(default)]
    pub pin_only: bool,
    #[serde(default)]
    pub bully: bool,
}

fn default_true() -> bool {
    true
}

impl WpsAttackParams {
    pub fn validate(&self) -> Result<(), String> {
        validate_iface(&self.iface)?;
        validate_bssid(&self.bssid)?;
        Ok(())
    }

    pub fn to_config(&self) -> WpsConfig {
        WpsConfig {
            iface: self.iface.clone(),
            bssid: self.bssid.clone(),
            channel: self.channel,
            pin: self.pin.clone(),
            pixie: self.pixie,
            pin_only: self.pin_only,
            force_bully: self.bully,
            no_pin_prediction: false,
            pin_limit: None,
            essid: None,
            vendor: None,
            model: None,
        }
    }
}

/// Probe which engines are present (reaver/reaver_pixie/bully). Pure read.
pub fn check_engines() -> Value {
    serde_json::to_value(core_tools::capabilities()).unwrap_or_else(|_| json!({}))
}

/// Dry-run: the engine and cheapest-first method order that would run, without
/// spawning anything or touching the radio.
pub fn explain_plan(p: &WpsAttackParams) -> ToolResult {
    p.validate()?;
    let cfg = p.to_config();
    let caps = core_tools::capabilities();
    let engine = wps::choose_engine(&cfg, &caps).map_err(|e| e.to_string())?;
    let methods = wps::plan(&cfg, engine, &caps);
    Ok(json!({ "engine": engine, "methods": methods }))
}

/// Run the WPS attack against the named BSSID, returning the `Outcome`.
pub fn wps_attack(p: &WpsAttackParams) -> ToolResult {
    p.validate()?;
    let outcome = wps::run(&p.to_config()).map_err(|e| e.to_string())?;
    serde_json::to_value(outcome).map_err(|e| e.to_string())
}

pub fn list_interfaces() -> ToolResult {
    let ifaces = iface::list().map_err(|e| e.to_string())?;
    serde_json::to_value(ifaces).map_err(|e| e.to_string())
}

pub fn enable_monitor(iface_name: &str) -> ToolResult {
    validate_iface(iface_name)?;
    let mon = iface::enable_monitor(iface_name, false).map_err(|e| e.to_string())?;
    Ok(json!({ "monitor_interface": mon }))
}

pub fn disable_monitor(iface_name: &str) -> ToolResult {
    validate_iface(iface_name)?;
    iface::disable_monitor(iface_name, false).map_err(|e| e.to_string())?;
    Ok(json!({ "disabled": iface_name }))
}

pub fn scan_networks(iface_name: &str, duration: u32) -> ToolResult {
    validate_iface(iface_name)?;
    let dur = clamp(duration as i64, 5, 300) as u32;
    let nets = recon::scan(iface_name, dur).map_err(|e| e.to_string())?;
    serde_json::to_value(nets).map_err(|e| e.to_string())
}

/// Recommended attack vectors for a network. The server resolves the network
/// from the last scan (by BSSID) before calling this.
pub fn recommend_network(net: &Network) -> Value {
    serde_json::to_value(recommend::recommend(net)).unwrap_or_else(|_| json!([]))
}

/// Find a scanned network by BSSID (case-insensitive).
pub fn find_by_bssid<'a>(nets: &'a [Network], bssid: &str) -> Option<&'a Network> {
    nets.iter().find(|n| n.bssid.eq_ignore_ascii_case(bssid))
}

/// Generate candidate WPS PINs for a BSSID. Pure offline, no radio.
/// When `ssid`/`vendor`/`model` are provided, uses the full 6-tier ordering;
/// otherwise falls back to the WPSPin suggest table.
pub fn generate_pins(
    bssid: &str,
    all: bool,
    ssid: Option<&str>,
    vendor: Option<&str>,
    model: Option<&str>,
) -> ToolResult {
    validate_bssid(bssid)?;
    let candidates = if ssid.is_some() || vendor.is_some() || model.is_some() || !all {
        let tiered = pins::generate_tiered(bssid, ssid, vendor, model);
        if tiered.is_empty() && all {
            pins::generate_all(bssid)
        } else if tiered.is_empty() {
            let mut c = pins::generate_suggested(bssid);
            if let Some((_, bytes)) = pins::parse_bssid(bssid) {
                let oui = [bytes[0], bytes[1], bytes[2]];
                let vend = vendor::lookup(&oui);
                vendor::reorder_by_vendor(&mut c, vend);
            }
            c
        } else {
            tiered
        }
    } else {
        pins::generate_all(bssid)
    };
    serde_json::to_value(candidates).map_err(|e| e.to_string())
}

pub fn deauth(iface_name: &str, bssid: &str, client: Option<&str>, count: u32) -> ToolResult {
    validate_iface(iface_name)?;
    validate_bssid(bssid)?;
    if let Some(c) = client {
        validate_bssid(c)?;
    }
    let n = clamp(count as i64, 0, 100_000) as u32;
    deauth::run(iface_name, bssid, client, n).map_err(|e| e.to_string())?;
    Ok(json!({ "sent": true, "bssid": bssid, "count": n }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const BSSID: &str = "AA:BB:CC:DD:EE:01"; // sanitizer:allow (fake)

    #[test]
    fn bssid_validation() {
        assert!(validate_bssid(BSSID).is_ok());
        assert!(validate_bssid("12:34:56:78:9A:BC").is_ok()); // sanitizer:allow (fake)
        assert!(validate_bssid("zz:zz:zz:zz:zz:zz").is_err());
        assert!(validate_bssid("AA:BB:CC:DD:EE").is_err());
        assert!(validate_bssid("not-a-bssid").is_err());
    }

    #[test]
    fn iface_validation() {
        assert!(validate_iface("wlan0").is_ok());
        assert!(validate_iface("mon0").is_ok());
        assert!(validate_iface("wlp3s0.mon").is_ok());
        assert!(validate_iface("").is_err());
        assert!(validate_iface("bad iface").is_err());
        assert!(validate_iface(&"x".repeat(33)).is_err());
    }

    #[test]
    fn clamp_bounds() {
        assert_eq!(clamp(500, 5, 300), 300);
        assert_eq!(clamp(0, 5, 300), 5);
        assert_eq!(clamp(42, 5, 300), 42);
    }

    #[test]
    fn params_map_to_config() {
        let p = WpsAttackParams {
            iface: "mon0".into(),
            bssid: BSSID.into(),
            channel: Some(6),
            pin: Some("12345670".into()),
            pixie: true,
            pin_only: false,
            bully: false,
        };
        assert!(p.validate().is_ok());
        let cfg = p.to_config();
        assert_eq!(cfg.iface, "mon0");
        assert_eq!(cfg.bssid, BSSID);
        assert_eq!(cfg.channel, Some(6));
        assert_eq!(cfg.pin.as_deref(), Some("12345670"));
        assert!(cfg.pixie);
        assert!(!cfg.force_bully);
    }

    #[test]
    fn params_defaults_from_json() {
        let p: WpsAttackParams =
            serde_json::from_value(json!({ "iface": "mon0", "bssid": BSSID })).unwrap();
        assert_eq!(p.channel, None);
        assert!(p.pixie); // Pixie Dust defaults on.
        assert!(!p.pin_only);
        assert!(!p.bully);
    }

    #[test]
    fn recommend_and_lookup() {
        let net = Network {
            bssid: BSSID.into(),
            encryption: "WPA2".into(),
            wps: true,
            ..Default::default()
        };
        let v = recommend_network(&net);
        assert!(v.is_array() && !v.as_array().unwrap().is_empty());
        let nets = vec![net];
        assert!(find_by_bssid(&nets, "aa:bb:cc:dd:ee:01").is_some());
        assert!(find_by_bssid(&nets, "00:00:00:00:00:00").is_none());
    }
}
