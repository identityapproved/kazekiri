//! Built-in sample data for `--demo`: exercises every UI state (opsec MAC flags,
//! WPS/non-WPS, signal spread, recommendations) with no radio or root. All
//! addresses are fake.

use kazekiri_core::iface::Interface;
use kazekiri_core::recon::Network;

// sanitizer:allow (fake demo addresses below)
pub fn interfaces() -> Vec<Interface> {
    vec![
        Interface {
            name: "wlan0".into(),
            mac: Some("12:34:56:78:9a:bc".into()), // locally-administered
            mode: Some("managed".into()),
            driver: Some("iwlwifi".into()),
        },
        Interface {
            name: "wlan1".into(),
            mac: Some("00:c0:ca:11:22:33".into()), // burned-in (opsec flag)
            mode: Some("managed".into()),
            driver: Some("mt76x2u".into()),
        },
    ]
}

// sanitizer:allow (fake demo addresses below)
pub fn networks() -> Vec<Network> {
    let n = |bssid: &str, essid: &str, ch, enc: &str, pwr, wps, clients| Network {
        bssid: bssid.into(),
        essid: essid.into(),
        channel: Some(ch),
        encryption: enc.into(),
        cipher: if enc == "OPN" {
            String::new()
        } else {
            "CCMP".into()
        },
        auth: if enc == "OPN" {
            String::new()
        } else {
            "PSK".into()
        },
        power: Some(pwr),
        wps,
        clients,
    };
    vec![
        n("AA:BB:CC:DD:EE:01", "LabNet", 6, "WPA2", -42, true, 2),
        n("AA:BB:CC:DD:EE:03", "HomeWPS", 1, "WPA2", -55, true, 1),
        n("AA:BB:CC:DD:EE:02", "Open", 11, "OPN", -70, false, 0),
        n("AA:BB:CC:DD:EE:04", "OldRouter", 3, "WEP", -83, false, 0),
    ]
}
