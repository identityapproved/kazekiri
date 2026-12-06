//! Scraper tests pinned to captured tool output. The reaver fixtures are from a
//! real run (BSSID anonymized); the wash sample and bully patterns are
//! synthetic until a live capture replaces them.

use kazekiri_core::tools::{reaver, reaver_supports_pixie, wash};

const REAVER_SUCCESS: &str = include_str!("fixtures/reaver_success.txt");
const REAVER_LOCKED: &str = include_str!("fixtures/reaver_locked.txt");
const REAVER_TIMEOUT: &str = include_str!("fixtures/reaver_timeout.txt");

#[test]
fn reaver_success_yields_pin_psk_ssid() {
    let o = reaver::parse(REAVER_SUCCESS);
    assert!(o.success);
    assert_eq!(o.pin.as_deref(), Some("12345670"));
    assert_eq!(o.psk.as_deref(), Some("wpstest12345"));
    assert_eq!(o.essid.as_deref(), Some("wps"));
    assert!(!o.locked);
}

#[test]
fn reaver_locked_is_detected() {
    let o = reaver::parse(REAVER_LOCKED);
    assert!(o.locked);
    assert!(!o.success);
    assert!(o.pin.is_none());
}

#[test]
fn reaver_timeout_is_not_success() {
    let o = reaver::parse(REAVER_TIMEOUT);
    assert!(!o.success);
    assert!(o.pin.is_none());
    assert!(o.psk.is_none());
}

#[test]
fn pixie_support_detected_from_help() {
    assert!(reaver_supports_pixie("  -K, --pixie-dust   Run pixiewps"));
    assert!(!reaver_supports_pixie(
        "  -p, --pin <pin>   Use the given PIN"
    ));
}

#[test]
fn wash_parses_rows_and_lock_state() {
    let sample = "\
BSSID               Ch  dBm  WPS  Lck  ESSID
--------------------------------------------
00:11:22:33:44:55    1  -40  2.0  No   HomeNet
AA:BB:CC:DD:EE:FF    6  -70  1.0  Yes  Guest WiFi
";
    let aps = wash::parse(sample);
    assert_eq!(aps.len(), 2);
    assert_eq!(aps[0].bssid, "00:11:22:33:44:55");
    assert_eq!(aps[0].channel, 1);
    assert!(!aps[0].locked);
    assert_eq!(aps[1].essid, "Guest WiFi");
    assert!(aps[1].locked);
}
