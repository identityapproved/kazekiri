//! Native WPS PIN prediction from a target BSSID.
//!
//! Pure offline arithmetic — no radio, no external tools. Every generator is
//! ported verbatim from epicdev420/WPSPin (`wpspin.py`) and cross-verified
//! against OneShot-Extended (`generator.py`). The suggest table maps OUI
//! prefixes to the generators most likely to produce the factory PIN.
//!
//! TODO: reverse bits/nibble/byte variants at 24/32/48-bit — not present in
//! either reference; add when a verified source surfaces.

use serde::Serialize;
use std::collections::HashSet;

/// One candidate PIN with the algorithm that produced it.
#[derive(Debug, Clone, Serialize)]
pub struct PinCandidate {
    pub pin: String,
    pub source: &'static str,
}

/// Colon-stripped, uppercased BSSID hex (no length validation).
fn bssid_hex(bssid: &str) -> String {
    bssid.split(':').map(str::to_ascii_uppercase).collect()
}

/// Push `(pin, source)` if the pin has not been seen (first occurrence wins).
fn push_unique(
    out: &mut Vec<PinCandidate>,
    seen: &mut HashSet<String>,
    pin: String,
    source: &'static str,
) {
    if seen.insert(pin.clone()) {
        out.push(PinCandidate { pin, source });
    }
}

/// Push a pre-built candidate if its pin has not been seen.
fn push_candidate(out: &mut Vec<PinCandidate>, seen: &mut HashSet<String>, c: PinCandidate) {
    if seen.insert(c.pin.clone()) {
        out.push(c);
    }
}

// -- checksum ---------------------------------------------------------------

/// Standard WPS checksum: the 8th digit that makes the full PIN valid.
pub fn wps_checksum(mut pin: u32) -> u8 {
    let mut accum: u32 = 0;
    while pin > 0 {
        accum += 3 * (pin % 10);
        pin /= 10;
        accum += pin % 10;
        pin /= 10;
    }
    ((10 - accum % 10) % 10) as u8
}

/// Append the checksum to a raw generator value, returning an 8-char
/// zero-padded PIN string. The value is reduced mod 10_000_000 first (the
/// standard WPS 7+1 digit scheme).
pub fn pin_with_checksum(raw: u64) -> String {
    let reduced = (raw % 10_000_000) as u32;
    format!("{:07}{}", reduced, wps_checksum(reduced))
}

// -- BSSID parsing ----------------------------------------------------------

/// Parse `XX:XX:XX:XX:XX:XX` into a 48-bit integer and a 6-byte array.
pub fn parse_bssid(bssid: &str) -> Option<(u64, [u8; 6])> {
    let hex = bssid_hex(bssid);
    if hex.len() != 12 {
        return None;
    }
    let val = u64::from_str_radix(&hex, 16).ok()?;
    let mut bytes = [0u8; 6];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = ((val >> (40 - i * 8)) & 0xFF) as u8;
    }
    Some((val, bytes))
}

// -- MAC-derived generators -------------------------------------------------
// Each returns the raw first-7 value BEFORE `% 10_000_000` and checksum.
// The caller applies `pin_with_checksum()`.

pub fn pin24(mac: u64) -> u64 {
    mac & 0xFF_FFFF
}

pub fn pin28(mac: u64) -> u64 {
    mac & 0xFFF_FFFF
}

pub fn pin32(mac: u64) -> u64 {
    mac % 0x1_0000_0000
}

pub fn pin36(mac: u64) -> u64 {
    mac % 0x10_0000_0000
}

pub fn pin40(mac: u64) -> u64 {
    mac % 0x100_0000_0000
}

pub fn pin44(mac: u64) -> u64 {
    mac % 0x1000_0000_0000
}

pub fn pin48(mac: u64) -> u64 {
    mac
}

/// D-Link PIN: NIC XOR + nibble spread, 7-digit form.
pub fn pin_dlink(mac: u64) -> u64 {
    let nic = mac & 0xFF_FFFF;
    let mut pin = nic ^ 0x55_AA55;
    pin ^= ((pin & 0xF) << 4)
        + ((pin & 0xF) << 8)
        + ((pin & 0xF) << 12)
        + ((pin & 0xF) << 16)
        + ((pin & 0xF) << 20);
    pin %= 10_000_000;
    if pin < 1_000_000 {
        pin += ((pin % 9) * 1_000_000) + 1_000_000;
    }
    pin
}

/// D-Link PIN +1: same algorithm on (MAC + 1).
pub fn pin_dlink_plus1(mac: u64) -> u64 {
    pin_dlink(mac + 1)
}

/// ASUS PIN: byte-chain modular arithmetic.
pub fn pin_asus(b: &[u8; 6]) -> u64 {
    let mut pin_str = String::with_capacity(7);
    let sum_1_5: u32 = b[1] as u32 + b[2] as u32 + b[3] as u32 + b[4] as u32 + b[5] as u32;
    for i in 0u32..7 {
        let divisor = 10u32.saturating_sub((i + sum_1_5) % 7);
        let digit = (b[(i as usize) % 6] as u32 + b[5] as u32) % divisor;
        pin_str.push(char::from_digit(digit, 10).unwrap_or('0'));
    }
    pin_str.parse::<u64>().unwrap_or(0)
}

/// Airocon Realtek: pairwise byte sums.
pub fn pin_airocon(b: &[u8; 6]) -> u64 {
    ((b[0] as u64 + b[1] as u64) % 10)
        + (((b[5] as u64 + b[0] as u64) % 10) * 10)
        + (((b[4] as u64 + b[5] as u64) % 10) * 100)
        + (((b[3] as u64 + b[4] as u64) % 10) * 1_000)
        + (((b[2] as u64 + b[3] as u64) % 10) * 10_000)
        + (((b[1] as u64 + b[2] as u64) % 10) * 100_000)
        + (((b[0] as u64 + b[1] as u64) % 10) * 1_000_000)
}

/// TrendNet TEW series: decimal spread of NIC bytes.
pub fn pin_trendnet(b: &[u8; 6]) -> u64 {
    b[3] as u64 * 10_000 + b[4] as u64 * 100 + b[5] as u64
}

/// Inverse NIC to PIN: bitwise NOT of the low 24 bits.
pub fn pin_inv_nic(mac: u64) -> u64 {
    (!mac) & 0xFF_FFFF
}

pub fn pin_nic2(mac: u64) -> u64 {
    (mac & 0xFF_FFFF) * 2
}

pub fn pin_nic3(mac: u64) -> u64 {
    (mac & 0xFF_FFFF) * 3
}

pub fn pin_oui_add_nic(mac: u64) -> u64 {
    let oui = (mac >> 24) & 0xFF_FFFF;
    let nic = mac & 0xFF_FFFF;
    (oui + nic) % 10_000_000
}

pub fn pin_oui_sub_nic(mac: u64) -> u64 {
    let oui = (mac >> 24) & 0xFF_FFFF;
    let nic = mac & 0xFF_FFFF;
    if nic < oui {
        oui - nic
    } else {
        (oui + 0x100_0000 - nic) & 0xFF_FFFF
    }
}

pub fn pin_oui_xor_nic(mac: u64) -> u64 {
    let oui = (mac >> 24) & 0xFF_FFFF;
    let nic = mac & 0xFF_FFFF;
    oui ^ nic
}

// -- static per-model PINs (algo id, display name, first-7 digits) ----------

/// Single source for the static PINs: `(algo id, display name, first-7
/// digits)`. The checksum is appended by `pin_with_checksum` at use. Resolved
/// by id in `run_algo`, and iterated in order by `generate_all`.
const STATIC_PINS: &[(&str, &str, u32)] = &[
    ("pinCisco", "Cisco", 1_234_567),
    ("pinBrcm1", "Broadcom 1", 2_017_252),
    ("pinBrcm2", "Broadcom 2", 4_626_484),
    ("pinBrcm3", "Broadcom 3", 7_622_990),
    ("pinBrcm4", "Broadcom 4", 6_232_714),
    ("pinBrcm5", "Broadcom 5", 1_086_411),
    ("pinBrcm6", "Broadcom 6", 3_195_719),
    ("pinAirc1", "Airocon 1", 3_043_203),
    ("pinAirc2", "Airocon 2", 7_141_225),
    ("pinDSL2740R", "DSL-2740R", 6_817_554),
    ("pinRealtek1", "Realtek 1", 9_566_146),
    ("pinRealtek2", "Realtek 2", 9_571_911),
    ("pinRealtek3", "Realtek 3", 4_856_371),
    ("pinUpvel", "Upvel", 2_085_483),
    ("pinUR814AC", "UR-814AC", 4_397_768),
    ("pinUR825AC", "UR-825AC", 529_417),
    ("pinOnlime", "Onlime", 9_995_604),
    ("pinEdimax", "Edimax", 3_561_153),
    ("pinThomson", "Thomson", 6_795_814),
    ("pinHG532x", "HG532x", 3_425_928),
    ("pinH108L", "H108L", 9_422_988),
    ("pinONO", "CBN ONO", 9_575_521),
];

// -- OUI-to-algo suggest table ----------------------------------------------
// Ported verbatim from WPSPin `_suggest()`. Each entry is (algo_id, &[OUI
// prefix strings]). A BSSID's hex (no colons, uppercased) is checked with
// `starts_with` against each mask — some are 6 chars (3-byte OUI), others are
// longer for sub-vendor discrimination.

struct SuggestEntry {
    algo: &'static str,
    masks: &'static [&'static str],
}

#[rustfmt::skip]
static SUGGEST: &[SuggestEntry] = &[
    SuggestEntry { algo: "pin24", masks: &[
        "04BF6D","0E5D4E","107BEF","14A9E3","28285D","2A285D","32B2DC","381766",
        "404A03","4E5D4E","5067F0","5CF4AB","6A285D","8E5D4E","AA285D","B0B2DC",
        "C86C87","CC5D4E","CE5D4E","EA285D","E243F6","EC43F6","EE43F6","F2B2DC",
        "FCF528","FEF528","4C9EFF","0014D1","D8EB97","1C7EE5","84C9B2","FC7516",
        "14D64D","9094E4","BCF685","C4A81D","00664B","087A4C","14B968","2008ED",
        "346BD3","4CEDDE","786A89","88E3AB","D46E5C","E8CD2D","EC233D","ECCB30",
        "F49FF3","20CF30","90E6BA","E0CB4E","D4BF7F4","F8C091","001CDF","002275",
        "08863B","00B00C","081075","C83A35","0022F7","001F1F","00265B","68B6CF",
        "788DF7","BC1401","202BC1","308730","5C4CA9","62233D","623CE4","623DFF",
        "6253D4","62559C","626BD3","627D5E","6296BF","62A8E4","62B686","62C06F",
        "62C61F","62C714","62CBA8","62CDBE","62E87B","6416F0","6A1D67","6A233D",
        "6A3DFF","6A53D4","6A559C","6A6BD3","6A96BF","6A7D5E","6AA8E4","6AC06F",
        "6AC61F","6AC714","6ACBA8","6ACDBE","6AD15E","6AD167","721D67","72233D",
        "723CE4","723DFF","7253D4","72559C","726BD3","727D5E","7296BF","72A8E4",
        "72C06F","72C61F","72C714","72CBA8","72CDBE","72D15E","72E87B","0026CE",
        "9897D1","E04136","B246FC","E24136","00E020","5CA39D","D86CE9","DC7144",
        "801F02","E47CF9","000CF6","00A026","A0F3C1","647002","B0487A","F81A67",
        "F8D111","34BA9A","B4944E",
    ]},
    SuggestEntry { algo: "pin28", masks: &[
        "200BC7","4846FB","D46AA8","F84ABF",
    ]},
    SuggestEntry { algo: "pin32", masks: &[
        "000726","D8FEE3","FC8B97","1062EB","1C5F2B","48EE0C","802689","908D78",
        "E8CC18","2CAB25","10BF48","14DAE9","3085A9","50465D","5404A6","C86000",
        "F46D04","3085A9","801F02",
    ]},
    SuggestEntry { algo: "pinDLink", masks: &[
        "14D64D","1C7EE5","28107B","84C9B2","A0AB1B","B8A386","C0A0BB","CCB255",
        "FC7516","0014D1","D8EB97",
    ]},
    SuggestEntry { algo: "pinDLink1", masks: &[
        "0018E7","00195B","001CF0","001E58","002191","0022B0","002401","00265A",
        "14D64D","1C7EE5","340804","5CD998","84C9B2","B8A386","C8BE19","C8D3A3",
        "CCB255","0014D1",
    ]},
    SuggestEntry { algo: "pinASUS", masks: &[
        "049226","04D9F5","08606E","0862669","107B44","10BF48","10C37B","14DDA9",
        "1C872C","1CB72C","2C56DC","2CFDA1","305A3A","382C4A","38D547","40167E",
        "50465D","54A050","6045CB","60A44C","704D7B","74D02B","7824AF","88D7F6",
        "9C5C8E","AC220B","AC9E17","B06EBF","BCEE7B","C860007","D017C2","D850E6",
        "E03F49","F0795978","F832E4","00072624","0008A1D3","00177C","001EA6",
        "00304FB","00E04C0","048D38","081077","081078","081079","083E5D",
        "10FEED3C","181E78","1C4419","2420C7","247F20","2CAB25","3085A98C",
        "3C1E04","40F201","44E9DD","48EE0C","5464D9","54B80A","587BE906",
        "60D1AA21","64517E","64D954","6C198F","6C7220","6CFDB9","78D99FD",
        "7C2664","803F5DF6","84A423","88A6C6","8C10D4","8C882B00","904D4A",
        "907282","90F65290","94FBB2","A01B29","A0F3C1E","A8F7E00","ACA213",
        "B85510","B8EE0E","BC3400","BC9680","C891F9","D00ED90","D084B0","D8FEE3",
        "E4BEED","E894F6F6","EC1A5971","EC4C4D","F42853","F43E61","F46BEF",
        "F8AB05","FC8B97","7062B8","78542E","C0A0BB8C","C412F5","C4A81D",
        "E8CC18","EC2280","F8E903F4",
    ]},
    SuggestEntry { algo: "pinAirocon", masks: &[
        "0007262F","000B2B4A","000EF4E7","001333B","00177C","001AEF","00E04BB3",
        "02101801","0810734","08107710","1013EE0","2CAB25C7","788C54","803F5DF6",
        "94FBB2","BC9680","F43E61","FC8B97",
    ]},
    SuggestEntry { algo: "pinEmpty", masks: &[
        "E46F13","EC2280","58D56E","1062EB","10BEF5","1C5F2B","802689","A0AB1B",
        "74DADA","9CD643","68A0F6","0C96BF","20F3A3","ACE215","C8D15E","000E8F",
        "D42122","3C9872","788102","7894B4","D460E3","E06066","004A77","2C957F",
        "64136C","74A78E","88D274","702E22","74B57E","789682","7C3953","8C68C8",
        "D476EA","344DEA","38D82F","54BE53","709F2D","94A7B7","981333","CAA366",
        "D0608C",
    ]},
    SuggestEntry { algo: "pinCisco", masks: &[
        "001A2B","00248C","002618","344DEB","7071BC","E06995","E0CB4E","7054F5",
    ]},
    SuggestEntry { algo: "pinBrcm1", masks: &[
        "ACF1DF","BCF685","C8D3A3","988B5D","001AA9","14144B","EC6264",
    ]},
    SuggestEntry { algo: "pinBrcm2", masks: &[
        "14D64D","1C7EE5","28107B","84C9B2","B8A386","BCF685","C8BE19",
    ]},
    SuggestEntry { algo: "pinBrcm3", masks: &[
        "14D64D","1C7EE5","28107B","B8A386","BCF685","C8BE19","7C034C",
    ]},
    SuggestEntry { algo: "pinBrcm4", masks: &[
        "14D64D","1C7EE5","28107B","84C9B2","B8A386","BCF685","C8BE19","C8D3A3",
        "CCB255","FC7516","204E7F","4C17EB","18622C","7C03D8","D86CE9",
    ]},
    SuggestEntry { algo: "pinBrcm5", masks: &[
        "14D64D","1C7EE5","28107B","84C9B2","B8A386","BCF685","C8BE19","C8D3A3",
        "CCB255","FC7516","204E7F","4C17EB","18622C","7C03D8","D86CE9",
    ]},
    SuggestEntry { algo: "pinBrcm6", masks: &[
        "14D64D","1C7EE5","28107B","84C9B2","B8A386","BCF685","C8BE19","C8D3A3",
        "CCB255","FC7516","204E7F","4C17EB","18622C","7C03D8","D86CE9",
    ]},
    SuggestEntry { algo: "pinAirc1", masks: &[
        "181E78","40F201","44E9DD","D084B0",
    ]},
    SuggestEntry { algo: "pinAirc2", masks: &[
        "84A423","8C10D4","88A6C6",
    ]},
    SuggestEntry { algo: "pinDSL2740R", masks: &[
        "00265A","1CBDB9","340804","5CD998","84C9B2","FC7516",
    ]},
    SuggestEntry { algo: "pinRealtek1", masks: &[
        "0014D1","000C42","000EE8",
    ]},
    SuggestEntry { algo: "pinRealtek2", masks: &[
        "007263","E4BEED",
    ]},
    SuggestEntry { algo: "pinRealtek3", masks: &[
        "08C6B3",
    ]},
    SuggestEntry { algo: "pinUpvel", masks: &[
        "784476","D4BF7F0","F8C091",
    ]},
    SuggestEntry { algo: "pinUR814AC", masks: &[
        "D4BF7F60",
    ]},
    SuggestEntry { algo: "pinUR825AC", masks: &[
        "D4BF7F5",
    ]},
    SuggestEntry { algo: "pinOnlime", masks: &[
        "D4BF7F","F8C091","144D67","784476","0014D1",
    ]},
    SuggestEntry { algo: "pinEdimax", masks: &[
        "801F02","00E04C",
    ]},
    SuggestEntry { algo: "pinThomson", masks: &[
        "002624","4432C8","88F7C7","CC03FA",
    ]},
    SuggestEntry { algo: "pinHG532x", masks: &[
        "00664B","086361","087A4C","0C96BF","14B968","2008ED","2469A5","346BD3",
        "786A89","88E3AB","9CC172","ACE215","D07AB5","CCA223","E8CD2D","F80113",
        "F83DFF",
    ]},
    SuggestEntry { algo: "pinH108L", masks: &[
        "4C09B4","4CAC0A","84742A4","9CD24B","B075D5","C864C7","DC028E","FCC897",
    ]},
    SuggestEntry { algo: "pinONO", masks: &[
        "5C353B","DC537C",
    ]},
];

// -- generation engine ------------------------------------------------------

/// Return the algo IDs whose OUI mask matches this BSSID.
pub fn suggest(bssid: &str) -> Vec<&'static str> {
    let hex = bssid_hex(bssid);
    SUGGEST
        .iter()
        .filter(|e| e.masks.iter().any(|m| hex.starts_with(m)))
        .map(|e| e.algo)
        .collect()
}

/// Run one named algorithm on a parsed BSSID.
fn run_algo(algo: &str, mac: u64, bytes: &[u8; 6]) -> Option<PinCandidate> {
    // Static PINs — resolved by id from the single STATIC_PINS table.
    if let Some(&(_, name, first7)) = STATIC_PINS.iter().find(|&&(id, _, _)| id == algo) {
        return Some(PinCandidate {
            pin: pin_with_checksum(first7 as u64),
            source: name,
        });
    }

    // Empty PIN
    if algo == "pinEmpty" {
        return Some(PinCandidate {
            pin: String::new(),
            source: "Empty PIN",
        });
    }

    // MAC-derived (WPSPin IDs + wifit3 OUI_ALGOS aliases)
    let (source, raw): (&str, u64) = match algo {
        "pin24" | "zhao" => ("24-bit PIN", pin24(mac)),
        "pin28" | "computepin_28" => ("28-bit PIN", pin28(mac)),
        "pin32" | "computepin_32" => ("32-bit PIN", pin32(mac)),
        "pin36" => ("36-bit PIN", pin36(mac)),
        "pin40" => ("40-bit PIN", pin40(mac)),
        "pin44" => ("44-bit PIN", pin44(mac)),
        "pin48" => ("48-bit PIN", pin48(mac)),
        "pinDLink" | "dlink" => ("D-Link PIN", pin_dlink(mac)),
        "pinDLink1" | "dlink1" => ("D-Link PIN +1", pin_dlink_plus1(mac)),
        "pinASUS" | "asus" => ("ASUS PIN", pin_asus(bytes)),
        "pinAirocon" | "airocon" => ("Airocon Realtek", pin_airocon(bytes)),
        "pinTrendnet" | "trendnet" => ("TrendNet", pin_trendnet(bytes)),
        "pinInvNIC" | "invnic" => ("Inv NIC to PIN", pin_inv_nic(mac)),
        "pinNIC2" => ("NIC * 2", pin_nic2(mac)),
        "pinNIC3" => ("NIC * 3", pin_nic3(mac)),
        "pinOUIaddNIC" => ("OUI + NIC", pin_oui_add_nic(mac)),
        "pinOUIsubNIC" => ("OUI - NIC", pin_oui_sub_nic(mac)),
        "pinOUIxorNIC" => ("OUI ^ NIC", pin_oui_xor_nic(mac)),
        _ => return None,
    };
    Some(PinCandidate {
        pin: pin_with_checksum(raw),
        source,
    })
}

/// All MAC-derived algo IDs, in generation order.
const MAC_ALGOS: &[&str] = &[
    "pin24",
    "pin28",
    "pin32",
    "pin36",
    "pin40",
    "pin44",
    "pin48",
    "pinDLink",
    "pinDLink1",
    "pinASUS",
    "pinAirocon",
    "pinTrendnet",
    "pinInvNIC",
    "pinNIC2",
    "pinNIC3",
    "pinOUIaddNIC",
    "pinOUIsubNIC",
    "pinOUIxorNIC",
];

/// Generate all candidate PINs for a BSSID. Order: empty, MAC-derived,
/// statics. Deduped by pin value (first occurrence wins).
pub fn generate_all(bssid: &str) -> Vec<PinCandidate> {
    let Some((mac, bytes)) = parse_bssid(bssid) else {
        return Vec::new();
    };

    let mut seen = HashSet::new();
    let mut out = Vec::new();

    // Empty first
    push_unique(&mut out, &mut seen, String::new(), "Empty PIN");

    // MAC-derived
    for algo in MAC_ALGOS {
        if let Some(c) = run_algo(algo, mac, &bytes) {
            push_candidate(&mut out, &mut seen, c);
        }
    }

    // Statics (ids from the single STATIC_PINS table, in order)
    for &(id, _, _) in STATIC_PINS {
        if let Some(c) = run_algo(id, mac, &bytes) {
            push_candidate(&mut out, &mut seen, c);
        }
    }

    out
}

/// Generate only the OUI-suggested candidate PINs for a BSSID. Same dedup
/// and order rules as `generate_all`, but restricted to suggest-matched algos.
pub fn generate_suggested(bssid: &str) -> Vec<PinCandidate> {
    let Some((mac, bytes)) = parse_bssid(bssid) else {
        return Vec::new();
    };

    let algos = suggest(bssid);
    if algos.is_empty() {
        return Vec::new();
    }

    let mut seen = HashSet::new();
    let mut out = Vec::new();

    for algo in &algos {
        if let Some(c) = run_algo(algo, mac, &bytes) {
            push_candidate(&mut out, &mut seen, c);
        }
    }

    out
}

// -- wifit3 vendor fallback PINs (keyword, PINs) -----------------------------
// Matched case-insensitively against the resolved vendor string.

struct VendorFallback {
    keywords: &'static [&'static str],
    pins: &'static [&'static str],
}

#[rustfmt::skip]
static VENDOR_FALLBACKS: &[VendorFallback] = &[
    VendorFallback { keywords: &["comtrend"], pins: &["18811728","20172527","18836486","49385052","12715657"] },
    VendorFallback { keywords: &["adb"], pins: &["16538061","88202907","13409708","47148826","77828491"] },
    VendorFallback { keywords: &["netgear"], pins: &["12345670","37380342","42375852","30022645","49945386"] },
    VendorFallback { keywords: &["dlink","d-link"], pins: &["46264848","20172527","21464065","68175542","76229909"] },
    VendorFallback { keywords: &["belkin","arcadyan"], pins: &["12885381","25751118","14989346","53704825","40770765"] },
    VendorFallback { keywords: &["tp-link","tplink"], pins: &["12345678","61116597","11997870","41236079","54080812"] },
    VendorFallback { keywords: &["huawei"], pins: &["12345670","25905892","12345678","85275560","24684323"] },
    VendorFallback { keywords: &["askey"], pins: &["12345670","20859978","51327330","23659391"] },
    VendorFallback { keywords: &["zyxel"], pins: &["11866428","38163289","15843128","66202240"] },
    VendorFallback { keywords: &["linksys","cisco"], pins: &["70066647","66026402","04387411","13317249"] },
    VendorFallback { keywords: &["thomson","technicolor"], pins: &["67958146","59762454","74673841","83712630"] },
    VendorFallback { keywords: &["edimax"], pins: &["35611530","58227046","85521162"] },
    VendorFallback { keywords: &["upvel"], pins: &["20854836","43977680","05294176"] },
    VendorFallback { keywords: &["tenda"], pins: &["40881768","28818885","01756401"] },
];

// -- wifit3 SSID pattern PINs ------------------------------------------------

struct SsidPattern {
    prefix: &'static str,
    suffix_len: (usize, usize), // (min, max) hex suffix length
    case_insensitive: bool,
    pins: &'static [&'static str],
}

#[rustfmt::skip]
static SSID_PATTERNS: &[SsidPattern] = &[
    SsidPattern { prefix: "WLAN_", suffix_len: (4, 4), case_insensitive: false, pins: &["12345670","11866428","18836486","88478760"] },
    SsidPattern { prefix: "JAZZTEL_", suffix_len: (2, 4), case_insensitive: true, pins: &["20329761","12345670"] },
    SsidPattern { prefix: "MOVISTAR_", suffix_len: (4, 4), case_insensitive: true, pins: &["12345670","71537573"] },
    SsidPattern { prefix: "Dlink_", suffix_len: (4, 4), case_insensitive: true, pins: &["20172527","21464065"] },
    SsidPattern { prefix: "Vodafone", suffix_len: (4, 4), case_insensitive: true, pins: &["71537573","12345670"] },
    SsidPattern { prefix: "Orange-", suffix_len: (4, 4), case_insensitive: true, pins: &["12345670"] },
];

fn is_hex_suffix(s: &str) -> bool {
    s.chars().all(|c| c.is_ascii_hexdigit())
}

fn ssid_matches(ssid: &str, pat: &SsidPattern) -> bool {
    let matches_prefix = if pat.case_insensitive {
        ssid.len() >= pat.prefix.len() && ssid[..pat.prefix.len()].eq_ignore_ascii_case(pat.prefix)
    } else {
        ssid.starts_with(pat.prefix)
    };
    if !matches_prefix {
        return false;
    }
    let suffix = &ssid[pat.prefix.len()..];
    let slen = suffix.len();
    slen >= pat.suffix_len.0 && slen <= pat.suffix_len.1 && is_hex_suffix(suffix)
}

// -- tiered generation (wifit3 pins_for) --------------------------------------

use crate::pins_db;

/// Generate candidates using wifit3's 6-tier priority ordering.
///
/// Tier 1: Model exact match (MODEL_PINS)
/// Tier 2: OUI exact PINs (OUI_PINS from airgeddon/Default-WPS-PINs)
/// Tier 3: OUI-specific algorithm (OUI_ALGOS)
/// Tier 4: SSID pattern match (SSID_PATTERN_PINS)
/// Tier 5: Vendor-specific algo + VENDOR_FALLBACK_PINS
/// Tier 6: Broad chipset (pin24 + airocon)
///
/// Deduplicates preserving insertion order (first occurrence wins).
pub fn generate_tiered(
    bssid: &str,
    ssid: Option<&str>,
    vendor: Option<&str>,
    model: Option<&str>,
) -> Vec<PinCandidate> {
    let Some((mac, bytes)) = parse_bssid(bssid) else {
        return Vec::new();
    };

    let oui_hex: String = bssid_hex(bssid).chars().take(6).collect();

    let mut seen = HashSet::new();
    let mut out = Vec::new();

    // Tier 1: Model exact match
    if let Some(model) = model {
        if let Some(pins) = pins_db::lookup_table(pins_db::MODEL_PINS, model) {
            for pin in pins {
                push_unique(&mut out, &mut seen, pin.to_string(), "Model PIN");
            }
        }
    }

    // Tier 2: OUI exact PINs
    if let Some(pins) = pins_db::lookup_table(pins_db::OUI_PINS, &oui_hex) {
        for pin in pins {
            push_unique(&mut out, &mut seen, pin.to_string(), "OUI PIN");
        }
    }

    // Tier 3: OUI-specific algorithm
    if let Some(algos) = pins_db::lookup_table(pins_db::OUI_ALGOS, &oui_hex) {
        for algo_name in algos {
            if let Some(c) = run_algo(algo_name, mac, &bytes) {
                push_candidate(&mut out, &mut seen, c);
            }
        }
    }

    // Tier 4: SSID pattern match
    if let Some(ssid) = ssid {
        for pat in SSID_PATTERNS {
            if ssid_matches(ssid, pat) {
                for pin in pat.pins {
                    push_unique(&mut out, &mut seen, pin.to_string(), "SSID Pattern");
                }
            }
        }
    }

    // Tier 5: Vendor-specific algo + fallback PINs
    let resolved_vendor = vendor
        .map(|v| v.to_string())
        .or_else(|| {
            let oui = [bytes[0], bytes[1], bytes[2]];
            crate::vendor::lookup(&oui).map(|s| s.to_string())
        })
        .unwrap_or_default();
    let low_vendor = resolved_vendor.to_ascii_lowercase();

    if low_vendor.contains("dlink") || low_vendor.contains("d-link") {
        for algo in &["dlink", "dlink1"] {
            if let Some(c) = run_algo(algo, mac, &bytes) {
                push_candidate(&mut out, &mut seen, c);
            }
        }
    } else if low_vendor.contains("asus") {
        if let Some(c) = run_algo("asus", mac, &bytes) {
            push_candidate(&mut out, &mut seen, c);
        }
    }

    for fb in VENDOR_FALLBACKS {
        if fb.keywords.iter().any(|kw| low_vendor.contains(kw)) {
            for pin in fb.pins {
                push_unique(&mut out, &mut seen, pin.to_string(), "Vendor Fallback");
            }
        }
    }

    // Tier 6: Broad chipset (pin24 + airocon)
    push_unique(
        &mut out,
        &mut seen,
        pin_with_checksum(pin24(mac)),
        "24-bit PIN",
    );
    push_unique(
        &mut out,
        &mut seen,
        pin_with_checksum(pin_airocon(&bytes)),
        "Airocon Realtek",
    );

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // sanitizer:allow — all BSSIDs below are fake test values.

    #[test]
    fn checksum_known_vectors() {
        assert_eq!(wps_checksum(1_234_567), 0);
        assert_eq!(wps_checksum(0), 0);
        assert_eq!(wps_checksum(9_999_999), 5);
        assert_eq!(wps_checksum(4_544_639), 9);
        assert_eq!(wps_checksum(5_871_231), 3);
    }

    #[test]
    fn pin_with_checksum_pads() {
        assert_eq!(pin_with_checksum(1_234_567), "12345670");
        assert_eq!(pin_with_checksum(529_417), "05294176");
    }

    #[test]
    fn parse_bssid_valid() {
        let (mac, bytes) = parse_bssid("AA:BB:CC:DD:EE:FF").unwrap(); // sanitizer:allow
        assert_eq!(mac, 0xAABBCCDDEEFF);
        assert_eq!(bytes, [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
    }

    #[test]
    fn parse_bssid_lowercase() {
        let (mac, _) = parse_bssid("aa:bb:cc:dd:ee:ff").unwrap(); // sanitizer:allow
        assert_eq!(mac, 0xAABBCCDDEEFF);
    }

    #[test]
    fn parse_bssid_bad() {
        assert!(parse_bssid("not-a-mac").is_none());
        assert!(parse_bssid("AA:BB:CC:DD:EE").is_none());
    }

    // Reference outputs for AA:BB:CC:DD:EE:FF from WPSPin Python.
    const TEST_BSSID: &str = "AA:BB:CC:DD:EE:FF"; // sanitizer:allow

    #[test]
    fn gen_pin24() {
        let (mac, _) = parse_bssid(TEST_BSSID).unwrap();
        assert_eq!(pin_with_checksum(pin24(mac)), "45446399");
    }

    #[test]
    fn gen_pin28() {
        let (mac, _) = parse_bssid(TEST_BSSID).unwrap();
        assert_eq!(pin_with_checksum(pin28(mac)), "58712313");
    }

    #[test]
    fn gen_pin32() {
        let (mac, _) = parse_bssid(TEST_BSSID).unwrap();
        assert_eq!(pin_with_checksum(pin32(mac)), "70967036");
    }

    #[test]
    fn gen_pin36() {
        let (mac, _) = parse_bssid(TEST_BSSID).unwrap();
        assert_eq!(pin_with_checksum(pin36(mac)), "17369596");
    }

    #[test]
    fn gen_pin40() {
        let (mac, _) = parse_bssid(TEST_BSSID).unwrap();
        assert_eq!(pin_with_checksum(pin40(mac)), "59810551");
    }

    #[test]
    fn gen_pin44() {
        let (mac, _) = parse_bssid(TEST_BSSID).unwrap();
        assert_eq!(pin_with_checksum(pin44(mac)), "22588159");
    }

    #[test]
    fn gen_pin48() {
        let (mac, _) = parse_bssid(TEST_BSSID).unwrap();
        assert_eq!(pin_with_checksum(pin48(mac)), "27029756");
    }

    #[test]
    fn gen_dlink() {
        let (mac, _) = parse_bssid(TEST_BSSID).unwrap();
        assert_eq!(pin_with_checksum(pin_dlink(mac)), "22891624");
    }

    #[test]
    fn gen_dlink_plus1() {
        let (mac, _) = parse_bssid(TEST_BSSID).unwrap();
        assert_eq!(pin_with_checksum(pin_dlink_plus1(mac)), "44875572");
    }

    #[test]
    fn gen_asus() {
        let (_, bytes) = parse_bssid(TEST_BSSID).unwrap();
        assert_eq!(pin_with_checksum(pin_asus(&bytes)), "12043002");
    }

    #[test]
    fn gen_airocon() {
        let (_, bytes) = parse_bssid(TEST_BSSID).unwrap();
        assert_eq!(pin_with_checksum(pin_airocon(&bytes)), "71593579");
    }

    #[test]
    fn gen_inv_nic() {
        let (mac, _) = parse_bssid(TEST_BSSID).unwrap();
        assert_eq!(pin_with_checksum(pin_inv_nic(mac)), "22325761");
    }

    #[test]
    fn gen_nic2() {
        let (mac, _) = parse_bssid(TEST_BSSID).unwrap();
        assert_eq!(pin_with_checksum(pin_nic2(mac)), "90892783");
    }

    #[test]
    fn gen_nic3() {
        let (mac, _) = parse_bssid(TEST_BSSID).unwrap();
        assert_eq!(pin_with_checksum(pin_nic3(mac)), "36339174");
    }

    #[test]
    fn gen_oui_add_nic() {
        let (mac, _) = parse_bssid(TEST_BSSID).unwrap();
        assert_eq!(pin_with_checksum(pin_oui_add_nic(mac)), "57338354");
    }

    #[test]
    fn gen_oui_sub_nic() {
        let (mac, _) = parse_bssid(TEST_BSSID).unwrap();
        assert_eq!(pin_with_checksum(pin_oui_sub_nic(mac)), "34217733");
    }

    #[test]
    fn gen_oui_xor_nic() {
        let (mac, _) = parse_bssid(TEST_BSSID).unwrap();
        assert_eq!(pin_with_checksum(pin_oui_xor_nic(mac)), "78205956");
    }

    #[test]
    fn statics_cisco() {
        assert_eq!(pin_with_checksum(1_234_567), "12345670");
    }

    #[test]
    fn statics_ur825ac() {
        assert_eq!(pin_with_checksum(529_417), "05294176");
    }

    // Suggest table tests
    const DLINK_BSSID: &str = "14:D6:4D:11:22:33"; // sanitizer:allow

    #[test]
    fn suggest_dlink_oui() {
        let algos = suggest(DLINK_BSSID);
        assert!(algos.contains(&"pin24"));
        assert!(algos.contains(&"pinDLink"));
        assert!(algos.contains(&"pinDLink1"));
        assert!(algos.contains(&"pinBrcm2"));
        assert!(algos.contains(&"pinBrcm3"));
        assert!(algos.contains(&"pinBrcm4"));
        assert!(algos.contains(&"pinBrcm5"));
        assert!(algos.contains(&"pinBrcm6"));
    }

    #[test]
    fn suggest_unknown_oui_empty() {
        // sanitizer:allow — fake BSSID not in suggest table
        let algos = suggest("AA:BB:CC:DD:EE:FF");
        assert!(algos.is_empty());
    }

    #[test]
    fn suggested_dlink_values() {
        let pins = generate_suggested(DLINK_BSSID);
        assert!(!pins.is_empty());
        // pin24 for 14:D6:4D:11:22:33
        let p24 = pins.iter().find(|p| p.source == "24-bit PIN");
        assert_eq!(p24.unwrap().pin, "11228677");
        // pinDLink for 14:D6:4D:11:22:33
        let pdl = pins.iter().find(|p| p.source == "D-Link PIN");
        assert_eq!(pdl.unwrap().pin, "22891587");
    }

    #[test]
    fn generate_all_has_empty() {
        let all = generate_all(TEST_BSSID);
        assert!(!all.is_empty());
        assert_eq!(all[0].source, "Empty PIN");
        assert_eq!(all[0].pin, "");
    }

    #[test]
    fn generate_all_dedupes() {
        let all = generate_all(TEST_BSSID);
        let pins: Vec<&str> = all.iter().map(|c| c.pin.as_str()).collect();
        let unique: HashSet<&str> = pins.iter().copied().collect();
        assert_eq!(pins.len(), unique.len());
    }

    // -- wifit3 test vectors for 00:11:22:33:44:55 ----------------------------
    // sanitizer:allow — fake test BSSID from wifit3 test suite.
    const WIFIT3_BSSID: &str = "00:11:22:33:44:55";

    #[test]
    fn wifit3_pin24() {
        let (mac, _) = parse_bssid(WIFIT3_BSSID).unwrap();
        assert_eq!(pin_with_checksum(pin24(mac)), "33598291");
    }

    #[test]
    fn wifit3_airocon() {
        let (_, bytes) = parse_bssid(WIFIT3_BSSID).unwrap();
        assert_eq!(pin_with_checksum(pin_airocon(&bytes)), "71593579");
    }

    #[test]
    fn wifit3_dlink() {
        let (mac, _) = parse_bssid(WIFIT3_BSSID).unwrap();
        assert_eq!(pin_with_checksum(pin_dlink(mac)), "67456000");
    }

    #[test]
    fn wifit3_dlink1() {
        let (mac, _) = parse_bssid(WIFIT3_BSSID).unwrap();
        assert_eq!(pin_with_checksum(pin_dlink_plus1(mac)), "56271874");
    }

    #[test]
    fn wifit3_asus() {
        let (_, bytes) = parse_bssid(WIFIT3_BSSID).unwrap();
        assert_eq!(pin_with_checksum(pin_asus(&bytes)), "10403853");
    }

    #[test]
    fn wifit3_computepin_28_eq_pin28() {
        // wifit3's computepin_28 is mathematically identical to pin28:
        // int.from_bytes(bssid[2:], "big") & 0x0FFFFFFF == mac & 0x0FFFFFFF
        let (mac, _) = parse_bssid(WIFIT3_BSSID).unwrap();
        assert_eq!(pin_with_checksum(pin28(mac)), "69142611");
    }

    #[test]
    fn wifit3_computepin_32_eq_pin32() {
        // wifit3's computepin_32 is mathematically identical to pin32:
        // int.from_bytes(bssid[2:], "big") == mac & 0xFFFFFFFF
        let (mac, _) = parse_bssid(WIFIT3_BSSID).unwrap();
        assert_eq!(pin_with_checksum(pin32(mac)), "37851736");
    }

    #[test]
    fn wifit3_invnic() {
        let (mac, _) = parse_bssid(WIFIT3_BSSID).unwrap();
        assert_eq!(pin_with_checksum(pin_inv_nic(mac)), "34173862");
    }

    #[test]
    fn wifit3_trendnet() {
        let (_, bytes) = parse_bssid(WIFIT3_BSSID).unwrap();
        assert_eq!(pin_with_checksum(pin_trendnet(&bytes)), "05168859");
    }

    // -- wifit3 tiered generation tests ----------------------------------------

    #[test]
    fn tiered_model_pins_first() {
        // sanitizer:allow — fake BSSID
        let pins = generate_tiered(WIFIT3_BSSID, None, None, Some("DIR-615"));
        assert!(!pins.is_empty());
        assert_eq!(pins[0].pin, "12345670");
        assert_eq!(pins[0].source, "Model PIN");
        assert_eq!(pins[1].pin, "68175542");
    }

    #[test]
    fn tiered_oui_pins_before_algos() {
        // OUI 001122 has factory PIN 12345678 in OUI_PINS
        let pins = generate_tiered(WIFIT3_BSSID, None, None, None);
        let oui_idx = pins.iter().position(|p| p.pin == "12345678");
        let algo_idx = pins.iter().position(|p| p.source == "24-bit PIN");
        assert!(oui_idx.is_some(), "OUI PIN 12345678 should be present");
        if let (Some(oi), Some(ai)) = (oui_idx, algo_idx) {
            assert!(oi < ai, "OUI PINs should come before broad algos");
        }
    }

    #[test]
    fn tiered_ssid_pattern_wlan() {
        let pins = generate_tiered(WIFIT3_BSSID, Some("WLAN_1234"), None, None);
        assert!(pins
            .iter()
            .any(|p| p.pin == "12345670" && p.source == "SSID Pattern"));
        assert!(pins.iter().any(|p| p.pin == "11866428"));
    }

    #[test]
    fn tiered_vendor_dlink_gates() {
        let pins = generate_tiered(WIFIT3_BSSID, None, Some("D-Link"), None);
        let dlink_pin = pins.iter().find(|p| p.source == "D-Link PIN");
        assert!(
            dlink_pin.is_some(),
            "D-Link vendor should trigger dlink generator"
        );
        assert!(
            pins.iter().any(|p| p.pin == "68175542"),
            "D-Link vendor fallback PINs"
        );
    }

    #[test]
    fn tiered_vendor_asus_gates() {
        let pins = generate_tiered(WIFIT3_BSSID, None, Some("ASUSTek"), None);
        let asus_pin = pins.iter().find(|p| p.source == "ASUS PIN");
        assert!(
            asus_pin.is_some(),
            "ASUS vendor should trigger asus generator"
        );
    }

    #[test]
    fn tiered_unknown_oui_gets_broad() {
        // sanitizer:allow — fake BSSID not in any table
        let pins = generate_tiered("FE:DC:BA:98:76:54", None, None, None);
        assert!(!pins.is_empty(), "unknown OUI should still get tier 6 PINs");
        assert!(pins.iter().any(|p| p.source == "24-bit PIN"));
        assert!(pins.iter().any(|p| p.source == "Airocon Realtek"));
    }

    #[test]
    fn tiered_dedupes() {
        let pins = generate_tiered(
            WIFIT3_BSSID,
            Some("WLAN_1234"),
            Some("D-Link"),
            Some("DIR-615"),
        );
        let pin_vals: Vec<&str> = pins.iter().map(|c| c.pin.as_str()).collect();
        let unique: HashSet<&str> = pin_vals.iter().copied().collect();
        assert_eq!(pin_vals.len(), unique.len());
    }

    #[test]
    fn tiered_oui_algos_dispatch() {
        // OUI 0014D1 maps to ["trendnet", "dlink1", "dlink"] in OUI_ALGOS
        // sanitizer:allow — fake BSSID
        let pins = generate_tiered("00:14:D1:AA:BB:CC", None, None, None);
        assert!(
            pins.iter().any(|p| p.source == "TrendNet"),
            "OUI_ALGOS trendnet"
        );
        assert!(
            pins.iter().any(|p| p.source == "D-Link PIN +1"),
            "OUI_ALGOS dlink1"
        );
        assert!(
            pins.iter().any(|p| p.source == "D-Link PIN"),
            "OUI_ALGOS dlink"
        );
    }

    #[test]
    fn ssid_pattern_matching() {
        assert!(ssid_matches("WLAN_AB12", &SSID_PATTERNS[0]));
        assert!(!ssid_matches("WLAN_AB123", &SSID_PATTERNS[0]));
        assert!(!ssid_matches("WLAN_GHIJ", &SSID_PATTERNS[0]));
        assert!(ssid_matches("JAZZTEL_AB", &SSID_PATTERNS[1]));
        assert!(ssid_matches("jazztel_ABCD", &SSID_PATTERNS[1]));
        assert!(!ssid_matches("JAZZTEL_ABCDE", &SSID_PATTERNS[1]));
    }
}
