//! Recon: scan for networks in range on a monitor interface.
//!
//! Hybrid wrapper over `airodump-ng` (networks + clients) cross-referenced with
//! `wash` (WPS flag, reusing [`crate::tools::wash`]). The CSV parser and the
//! WPS merge are pure and unit-tested; the timed capture is not. A native
//! nl80211 scanner would later replace the capture without changing this
//! surface.

use anyhow::{Context, Result};
use serde::Serialize;
use std::fs;
use std::path::PathBuf;

use crate::process;
use crate::tools::wash;

/// A network discovered in range.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Network {
    pub bssid: String,
    pub essid: String,
    pub channel: Option<u32>,
    pub encryption: String,
    pub cipher: String,
    pub auth: String,
    pub power: Option<i32>,
    pub wps: bool,
    pub clients: u32,
}

/// Scan for `duration` seconds each with airodump-ng and wash, merge, return the
/// networks in range. Requires `iface` already in monitor mode.
pub fn scan(iface: &str, duration: u32) -> Result<Vec<Network>> {
    let prefix = scan_prefix();
    let prefix_str = prefix.to_string_lossy().into_owned();

    let _ = process::run_streaming("timeout", &airodump_argv(iface, &prefix_str, duration));
    let csv_path = format!("{prefix_str}-01.csv");
    let csv = fs::read_to_string(&csv_path)
        .with_context(|| format!("airodump-ng wrote no scan file at {csv_path}"))?;
    let mut networks = parse_airodump_csv(&csv);

    let wash_text =
        process::run_streaming("timeout", &wash_argv(iface, duration)).unwrap_or_default();
    merge_wps(&mut networks, &wash::parse(&wash_text));

    cleanup(&prefix_str);
    Ok(networks)
}

fn scan_prefix() -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    std::env::temp_dir().join(format!("kazekiri-scan-{}-{}", std::process::id(), nanos))
}

fn airodump_argv(iface: &str, prefix: &str, duration: u32) -> Vec<String> {
    vec![
        duration.to_string(),
        "airodump-ng".to_string(),
        "-w".to_string(),
        prefix.to_string(),
        "--output-format".to_string(),
        "csv".to_string(),
        "--write-interval".to_string(),
        "1".to_string(),
        iface.to_string(),
    ]
}

fn wash_argv(iface: &str, duration: u32) -> Vec<String> {
    vec![
        duration.to_string(),
        "wash".to_string(),
        "-i".to_string(),
        iface.to_string(),
    ]
}

fn cleanup(prefix: &str) {
    for suffix in [
        "-01.csv",
        "-01.cap",
        "-01.kismet.csv",
        "-01.kismet.netxml",
        "-01.log.csv",
    ] {
        let _ = fs::remove_file(format!("{prefix}{suffix}"));
    }
}

/// Flag networks whose BSSID appears in the wash WPS table. Pure, unit-tested.
pub fn merge_wps(networks: &mut [Network], wash_aps: &[wash::WashAp]) {
    for net in networks.iter_mut() {
        if wash_aps
            .iter()
            .any(|w| w.bssid.eq_ignore_ascii_case(&net.bssid))
        {
            net.wps = true;
        }
    }
}

/// Parse an airodump-ng `--output-format csv` file into networks, counting the
/// associated clients per BSSID. Pure, so unit-tested.
pub fn parse_airodump_csv(csv: &str) -> Vec<Network> {
    #[derive(PartialEq)]
    enum Section {
        None,
        Ap,
        Station,
    }
    let mut section = Section::None;
    let mut networks: Vec<Network> = Vec::new();

    for line in csv.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            section = Section::None;
            continue;
        }
        if trimmed.starts_with("BSSID,") {
            section = Section::Ap;
            continue;
        }
        if trimmed.starts_with("Station MAC,") {
            section = Section::Station;
            continue;
        }

        let cols: Vec<&str> = line.split(',').map(str::trim).collect();
        match section {
            Section::Ap => {
                if cols.len() < 14 || !is_bssid(cols[0]) {
                    continue;
                }
                networks.push(Network {
                    bssid: cols[0].to_string(),
                    essid: cols[13].to_string(),
                    channel: cols[3].parse().ok(),
                    encryption: cols[5].to_string(),
                    cipher: cols[6].to_string(),
                    auth: cols[7].to_string(),
                    power: cols[8].parse().ok(),
                    wps: false,
                    clients: 0,
                });
            }
            Section::Station => {
                if cols.len() < 6 || !is_bssid(cols[5]) {
                    continue;
                }
                let ap_bssid = cols[5];
                if let Some(net) = networks
                    .iter_mut()
                    .find(|n| n.bssid.eq_ignore_ascii_case(ap_bssid))
                {
                    net.clients += 1;
                }
            }
            Section::None => {}
        }
    }
    networks
}

fn is_bssid(s: &str) -> bool {
    let parts: Vec<&str> = s.split(':').collect();
    parts.len() == 6
        && parts
            .iter()
            .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

#[cfg(test)]
mod tests {
    use super::*;

    // sanitizer:allow (fake test BSSIDs below)
    const SAMPLE: &str = "\
BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key
AA:BB:CC:DD:EE:01, 2026-12-11 10:00:00, 2026-12-11 10:05:00, 6, 130, WPA2, CCMP, PSK, -42, 120, 0, 0.0.0.0, 7, LabNet,
AA:BB:CC:DD:EE:02, 2026-12-11 10:00:00, 2026-12-11 10:05:00, 11, 54, OPN, , , -70, 50, 0, 0.0.0.0, 4, Open,

Station MAC, First time seen, Last time seen, Power, # packets, BSSID, Probed ESSIDs
11:22:33:44:55:66, 2026-12-11 10:01:00, 2026-12-11 10:05:00, -50, 40, AA:BB:CC:DD:EE:01,
77:88:99:AA:BB:CC, 2026-12-11 10:01:00, 2026-12-11 10:05:00, -55, 12, AA:BB:CC:DD:EE:01,
DE:AD:BE:EF:00:00, 2026-12-11 10:02:00, 2026-12-11 10:05:00, -60, 3, (not associated), SomeSSID
";

    #[test]
    fn parses_aps_and_counts_clients() {
        let nets = parse_airodump_csv(SAMPLE);
        assert_eq!(nets.len(), 2);
        let lab = &nets[0];
        assert_eq!(lab.bssid, "AA:BB:CC:DD:EE:01");
        assert_eq!(lab.essid, "LabNet");
        assert_eq!(lab.channel, Some(6));
        assert_eq!(lab.encryption, "WPA2");
        assert_eq!(lab.cipher, "CCMP");
        assert_eq!(lab.auth, "PSK");
        assert_eq!(lab.power, Some(-42));
        assert_eq!(lab.clients, 2);
        assert_eq!(nets[1].encryption, "OPN");
        assert_eq!(nets[1].clients, 0);
    }

    #[test]
    fn merges_wps_flag() {
        let mut nets = parse_airodump_csv(SAMPLE);
        let aps = vec![wash::WashAp {
            bssid: "aa:bb:cc:dd:ee:01".to_string(), // sanitizer:allow (fake)
            channel: 6,
            rssi: -42,
            locked: false,
            essid: "LabNet".to_string(),
        }];
        merge_wps(&mut nets, &aps);
        assert!(nets[0].wps);
        assert!(!nets[1].wps);
    }

    #[test]
    fn argv_builders() {
        let a = airodump_argv("mon0", "/tmp/x", 30);
        assert_eq!(a[0], "30");
        assert_eq!(a[1], "airodump-ng");
        assert!(a.contains(&"mon0".to_string()));
        assert_eq!(wash_argv("mon0", 20), ["20", "wash", "-i", "mon0"]);
    }
}
