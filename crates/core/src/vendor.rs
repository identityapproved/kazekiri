//! OUI-to-manufacturer lookup and vendor-aware PIN reordering.
//!
//! Tries the system IEEE database first (`/var/lib/ieee-data/oui.txt`), then
//! falls back to a bundled map covering the OUI prefixes that appear in the
//! WPS PIN suggest table — the ones that actually matter for reordering.

use std::collections::HashMap;
use std::fs;
use std::sync::OnceLock;

use crate::pins::PinCandidate;

/// Try the system IEEE OUI database, lazily loaded on first call.
fn system_db() -> Option<&'static HashMap<[u8; 3], String>> {
    static DB: OnceLock<Option<HashMap<[u8; 3], String>>> = OnceLock::new();
    DB.get_or_init(|| {
        let paths = ["/var/lib/ieee-data/oui.txt", "/usr/share/ieee-data/oui.txt"];
        for path in &paths {
            if let Ok(text) = fs::read_to_string(path) {
                return Some(parse_ieee_oui(&text));
            }
        }
        None
    })
    .as_ref()
}

/// Parse the IEEE `oui.txt` format: `XX-XX-XX   (hex)\t\tVendor Name`.
fn parse_ieee_oui(text: &str) -> HashMap<[u8; 3], String> {
    let mut map = HashMap::new();
    for line in text.lines() {
        if !line.contains("(hex)") {
            continue;
        }
        let hex_part: String = line.chars().take(8).collect();
        let octets: Vec<&str> = hex_part.split('-').collect();
        if octets.len() != 3 {
            continue;
        }
        let bytes: Option<[u8; 3]> = (|| {
            Some([
                u8::from_str_radix(octets[0].trim(), 16).ok()?,
                u8::from_str_radix(octets[1].trim(), 16).ok()?,
                u8::from_str_radix(octets[2].trim(), 16).ok()?,
            ])
        })();
        let Some(oui) = bytes else { continue };
        if let Some(name) = line.split('\t').next_back() {
            let name = name.trim();
            if !name.is_empty() {
                map.insert(oui, name.to_string());
            }
        }
    }
    map
}

/// Bundled vendor map for OUI prefixes that appear in the suggest table.
/// Covers the manufacturers whose identity drives PIN reordering.
#[rustfmt::skip]
const KNOWN_VENDORS: &[([u8; 3], &str)] = &[
    ([0x00, 0x14, 0xD1], "D-Link"),
    ([0x14, 0xD6, 0x4D], "D-Link"),
    ([0x1C, 0x7E, 0xE5], "D-Link"),
    ([0x28, 0x10, 0x7B], "D-Link"),
    ([0x84, 0xC9, 0xB2], "D-Link"),
    ([0xA0, 0xAB, 0x1B], "D-Link"),
    ([0xB8, 0xA3, 0x86], "D-Link"),
    ([0xC0, 0xA0, 0xBB], "D-Link"),
    ([0xCC, 0xB2, 0x55], "D-Link"),
    ([0xFC, 0x75, 0x16], "D-Link"),
    ([0xD8, 0xEB, 0x97], "D-Link"),
    ([0x00, 0x18, 0xE7], "D-Link"),
    ([0x00, 0x19, 0x5B], "D-Link"),
    ([0x00, 0x1C, 0xF0], "D-Link"),
    ([0x00, 0x1E, 0x58], "D-Link"),
    ([0x00, 0x21, 0x91], "D-Link"),
    ([0x00, 0x22, 0xB0], "D-Link"),
    ([0x00, 0x24, 0x01], "D-Link"),
    ([0x00, 0x26, 0x5A], "D-Link"),
    ([0x34, 0x08, 0x04], "D-Link"),
    ([0x5C, 0xD9, 0x98], "D-Link"),
    ([0xC8, 0xBE, 0x19], "D-Link"),
    ([0xC8, 0xD3, 0xA3], "D-Link"),
    // ASUS
    ([0x04, 0x92, 0x26], "ASUSTeK"),
    ([0x04, 0xD9, 0xF5], "ASUSTeK"),
    ([0x08, 0x60, 0x6E], "ASUSTeK"),
    ([0x10, 0x7B, 0x44], "ASUSTeK"),
    ([0x10, 0xBF, 0x48], "ASUSTeK"),
    ([0x10, 0xC3, 0x7B], "ASUSTeK"),
    ([0x14, 0xDD, 0xA9], "ASUSTeK"),
    ([0x1C, 0x87, 0x2C], "ASUSTeK"),
    ([0x2C, 0x56, 0xDC], "ASUSTeK"),
    ([0x2C, 0xFD, 0xA1], "ASUSTeK"),
    ([0x30, 0x5A, 0x3A], "ASUSTeK"),
    ([0x38, 0x2C, 0x4A], "ASUSTeK"),
    ([0x38, 0xD5, 0x47], "ASUSTeK"),
    ([0x40, 0x16, 0x7E], "ASUSTeK"),
    ([0x50, 0x46, 0x5D], "ASUSTeK"),
    ([0x54, 0xA0, 0x50], "ASUSTeK"),
    ([0x60, 0x45, 0xCB], "ASUSTeK"),
    ([0x60, 0xA4, 0x4C], "ASUSTeK"),
    ([0x70, 0x4D, 0x7B], "ASUSTeK"),
    ([0x74, 0xD0, 0x2B], "ASUSTeK"),
    ([0x88, 0xD7, 0xF6], "ASUSTeK"),
    ([0x9C, 0x5C, 0x8E], "ASUSTeK"),
    ([0xAC, 0x22, 0x0B], "ASUSTeK"),
    ([0xAC, 0x9E, 0x17], "ASUSTeK"),
    ([0xB0, 0x6E, 0xBF], "ASUSTeK"),
    ([0xBC, 0xEE, 0x7B], "ASUSTeK"),
    ([0xD0, 0x17, 0xC2], "ASUSTeK"),
    ([0xD8, 0x50, 0xE6], "ASUSTeK"),
    ([0xE0, 0x3F, 0x49], "ASUSTeK"),
    ([0xF8, 0x32, 0xE4], "ASUSTeK"),
    // Broadcom
    ([0xAC, 0xF1, 0xDF], "Broadcom"),
    ([0xBC, 0xF6, 0x85], "Broadcom"),
    ([0x98, 0x8B, 0x5D], "Broadcom"),
    ([0x00, 0x1A, 0xA9], "Broadcom"),
    ([0x14, 0x14, 0x4B], "Broadcom"),
    ([0xEC, 0x62, 0x64], "Broadcom"),
    ([0x20, 0x4E, 0x7F], "Broadcom"),
    ([0x4C, 0x17, 0xEB], "Broadcom"),
    ([0x18, 0x62, 0x2C], "Broadcom"),
    ([0x7C, 0x03, 0xD8], "Broadcom"),
    ([0x7C, 0x03, 0x4C], "Broadcom"),
    // Realtek
    ([0x00, 0x0C, 0x42], "Realtek"),
    ([0x00, 0x0E, 0xE8], "Realtek"),
    ([0x00, 0x72, 0x63], "Realtek"),
    ([0xE4, 0xBE, 0xED], "Realtek"),
    ([0x08, 0xC6, 0xB3], "Realtek"),
    ([0x00, 0xE0, 0x4C], "Realtek"),
    // Cisco
    ([0x00, 0x1A, 0x2B], "Cisco"),
    ([0x00, 0x24, 0x8C], "Cisco"),
    ([0x00, 0x26, 0x18], "Cisco"),
    ([0x34, 0x4D, 0xEB], "Cisco"),
    ([0x70, 0x71, 0xBC], "Cisco"),
    ([0xE0, 0x69, 0x95], "Cisco"),
    ([0xE0, 0xCB, 0x4E], "Cisco"),
    ([0x70, 0x54, 0xF5], "Cisco"),
    // Upvel / UR
    ([0x78, 0x44, 0x76], "Upvel"),
    ([0xD4, 0xBF, 0x7F], "Upvel"),
    ([0xF8, 0xC0, 0x91], "Upvel"),
    // Edimax
    ([0x80, 0x1F, 0x02], "Edimax"),
    // Thomson / Technicolor
    ([0x00, 0x26, 0x24], "Thomson"),
    ([0x44, 0x32, 0xC8], "Thomson"),
    ([0x88, 0xF7, 0xC7], "Thomson"),
    ([0xCC, 0x03, 0xFA], "Thomson"),
    // Huawei
    ([0x00, 0x66, 0x4B], "Huawei"),
    ([0x08, 0x63, 0x61], "Huawei"),
    ([0x08, 0x7A, 0x4C], "Huawei"),
    ([0x0C, 0x96, 0xBF], "Huawei"),
    ([0x14, 0xB9, 0x68], "Huawei"),
    ([0x20, 0x08, 0xED], "Huawei"),
    ([0x34, 0x6B, 0xD3], "Huawei"),
    ([0x78, 0x6A, 0x89], "Huawei"),
    ([0x88, 0xE3, 0xAB], "Huawei"),
    ([0xE8, 0xCD, 0x2D], "Huawei"),
    // ZTE
    ([0x4C, 0x09, 0xB4], "ZTE"),
    ([0x4C, 0xAC, 0x0A], "ZTE"),
    ([0x9C, 0xD2, 0x4B], "ZTE"),
    ([0xB0, 0x75, 0xD5], "ZTE"),
    ([0xC8, 0x64, 0xC7], "ZTE"),
    ([0xDC, 0x02, 0x8E], "ZTE"),
    ([0xFC, 0xC8, 0x97], "ZTE"),
    // CBN
    ([0x5C, 0x35, 0x3B], "CBN"),
    ([0xDC, 0x53, 0x7C], "CBN"),
];

/// Look up the manufacturer for a 3-byte OUI prefix.
pub fn lookup(oui: &[u8; 3]) -> Option<&'static str> {
    // System database first
    if let Some(db) = system_db() {
        if let Some(name) = db.get(oui) {
            // Leak-free: return a reference into a static by matching keywords
            return vendor_keyword(name);
        }
    }
    // Bundled fallback
    KNOWN_VENDORS
        .iter()
        .find(|(k, _)| k == oui)
        .map(|(_, v)| *v)
}

/// Canonical vendor keyword -> lowercase substrings that identify it in a
/// system-db name. First match wins, preserving the original check order.
#[rustfmt::skip]
const VENDOR_NAME_KEYWORDS: &[(&str, &[&str])] = &[
    ("D-Link",   &["d-link", "dlink"]),
    ("ASUSTeK",  &["asus"]),
    ("Broadcom", &["broadcom"]),
    ("Realtek",  &["realtek"]),
    ("Cisco",    &["cisco"]),
    ("Upvel",    &["upvel"]),
    ("Edimax",   &["edimax"]),
    ("Thomson",  &["thomson", "technicolor"]),
    ("Huawei",   &["huawei"]),
    ("ZTE",      &["zte"]),
    ("CBN",      &["cbn"]),
];

/// Normalize a system-db vendor name to our canonical keyword set. Returns
/// `None` for a vendor outside that set.
fn vendor_keyword(name: &str) -> Option<&'static str> {
    let lower = name.to_ascii_lowercase();
    VENDOR_NAME_KEYWORDS
        .iter()
        .find(|(_, subs)| subs.iter().any(|&s| lower.contains(s)))
        .map(|(canon, _)| *canon)
}

/// Vendor keywords that map to PIN source names for reordering.
const VENDOR_PIN_KEYWORDS: &[(&str, &[&str])] = &[
    ("D-Link", &["D-Link PIN", "D-Link PIN +1", "DSL-2740R"]),
    (
        "ASUSTeK",
        &["ASUS PIN", "Airocon Realtek", "Airocon 1", "Airocon 2"],
    ),
    (
        "Broadcom",
        &[
            "Broadcom 1",
            "Broadcom 2",
            "Broadcom 3",
            "Broadcom 4",
            "Broadcom 5",
            "Broadcom 6",
        ],
    ),
    (
        "Realtek",
        &["Realtek 1", "Realtek 2", "Realtek 3", "Airocon Realtek"],
    ),
    ("Cisco", &["Cisco"]),
    ("Upvel", &["Upvel", "UR-814AC", "UR-825AC", "Onlime"]),
    ("Edimax", &["Edimax"]),
    ("Thomson", &["Thomson"]),
    ("Huawei", &["HG532x"]),
    ("ZTE", &["H108L"]),
    ("CBN", &["CBN ONO"]),
];

/// Stable-sort vendor-matched PINs to the front of the candidate list.
pub fn reorder_by_vendor(candidates: &mut [PinCandidate], vendor: Option<&str>) {
    let Some(vendor) = vendor else { return };
    let matching_sources: Vec<&str> = VENDOR_PIN_KEYWORDS
        .iter()
        .filter(|(kw, _)| vendor.contains(kw))
        .flat_map(|(_, sources)| sources.iter().copied())
        .collect();
    if matching_sources.is_empty() {
        return;
    }
    candidates.sort_by_key(|c| {
        if matching_sources.contains(&c.source) {
            0
        } else {
            1
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_lookup_dlink() {
        let oui = [0x14, 0xD6, 0x4D];
        assert_eq!(lookup(&oui), Some("D-Link"));
    }

    #[test]
    fn bundled_lookup_asus() {
        let oui = [0x50, 0x46, 0x5D];
        assert_eq!(lookup(&oui), Some("ASUSTeK"));
    }

    #[test]
    fn bundled_lookup_unknown() {
        let oui = [0xAA, 0xBB, 0xCC]; // sanitizer:allow
        assert_eq!(lookup(&oui), None);
    }

    #[test]
    fn reorder_dlink_first() {
        let mut cands = vec![
            PinCandidate {
                pin: "11111111".into(),
                source: "24-bit PIN",
            },
            PinCandidate {
                pin: "22222222".into(),
                source: "D-Link PIN",
            },
            PinCandidate {
                pin: "33333333".into(),
                source: "Broadcom 1",
            },
        ];
        reorder_by_vendor(&mut cands, Some("D-Link"));
        assert_eq!(cands[0].source, "D-Link PIN");
    }

    #[test]
    fn reorder_no_vendor_noop() {
        let mut cands = vec![
            PinCandidate {
                pin: "11111111".into(),
                source: "24-bit PIN",
            },
            PinCandidate {
                pin: "22222222".into(),
                source: "D-Link PIN",
            },
        ];
        let orig_order: Vec<&str> = cands.iter().map(|c| c.source).collect();
        reorder_by_vendor(&mut cands, None);
        let new_order: Vec<&str> = cands.iter().map(|c| c.source).collect();
        assert_eq!(orig_order, new_order);
    }

    #[test]
    fn parse_ieee_format() {
        let sample = "14-D6-4D   (hex)\t\tD-Link International\n";
        let map = parse_ieee_oui(sample);
        assert_eq!(
            map.get(&[0x14, 0xD6, 0x4D]).map(|s| s.as_str()),
            Some("D-Link International")
        );
    }
}
