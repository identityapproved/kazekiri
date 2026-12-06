//! wash wrapper: parse the WPS-AP discovery table.

use serde::Serialize;

/// A WPS-enabled AP as reported by `wash`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WashAp {
    pub bssid: String,
    pub channel: u32,
    pub rssi: i32,
    pub locked: bool,
    pub essid: String,
}

/// Parse `wash -i <mon>` table output. Columns are
/// `BSSID  Ch  dBm  WPS  Lck  ESSID`; header, separator and malformed rows are
/// skipped.
pub fn parse(output: &str) -> Vec<WashAp> {
    let mut aps = Vec::new();
    for line in output.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with("BSSID") || line.starts_with("---") {
            continue;
        }
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 6 || !is_bssid(cols[0]) {
            continue;
        }
        aps.push(WashAp {
            bssid: cols[0].to_string(),
            channel: cols[1].parse().unwrap_or(0),
            rssi: cols[2].parse().unwrap_or(0),
            locked: cols[4].eq_ignore_ascii_case("yes"),
            essid: cols[5..].join(" "),
        });
    }
    aps
}

fn is_bssid(s: &str) -> bool {
    let parts: Vec<&str> = s.split(':').collect();
    parts.len() == 6
        && parts
            .iter()
            .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()))
}
