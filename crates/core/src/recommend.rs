//! Recommend attack vectors for a scanned network, cheapest first.
//!
//! Pure policy over a [`Network`]'s encryption and WPS flag; advisory only.
//! Only the WPS vectors are actionable in kazekiri today - the rest point at
//! CWPE modules still to land. Fully unit-tested.

use serde::Serialize;

use crate::recon::Network;

/// A recommended attack vector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AttackVector {
    WpsPixie,
    WpsPin,
    Pmkid,
    WpaHandshake,
    WepArpReplay,
}

/// One recommendation: the vector plus a short human note.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AttackRec {
    pub vector: AttackVector,
    pub note: String,
}

/// Recommend vectors for `net`, cheapest first. WPS before the WPA capture
/// path (WPS is the cheapest route when the AP exposes it).
pub fn recommend(net: &Network) -> Vec<AttackRec> {
    let mut recs = Vec::new();
    let enc = net.encryption.to_ascii_uppercase();

    if net.wps {
        recs.push(rec(AttackVector::WpsPixie, "offline Pixie Dust, try first"));
        recs.push(rec(AttackVector::WpsPin, "online PIN brute / prove"));
    }

    if enc.contains("WPA") {
        recs.push(rec(
            AttackVector::Pmkid,
            "clientless PMKID capture, no deauth",
        ));
        let note = if net.clients > 0 {
            "4-way handshake via deauth (clients present)"
        } else {
            "4-way handshake, wait for a client to associate"
        };
        recs.push(rec(AttackVector::WpaHandshake, note));
    } else if enc.contains("WEP") {
        recs.push(rec(AttackVector::WepArpReplay, "ARP replay to collect IVs"));
    }

    recs
}

fn rec(vector: AttackVector, note: &str) -> AttackRec {
    AttackRec {
        vector,
        note: note.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(enc: &str, wps: bool, clients: u32) -> Network {
        Network {
            bssid: "AA:BB:CC:DD:EE:01".to_string(), // sanitizer:allow (fake)
            essid: "LabNet".to_string(),
            channel: Some(6),
            encryption: enc.to_string(),
            cipher: String::new(),
            auth: String::new(),
            power: Some(-40),
            wps,
            clients,
        }
    }

    #[test]
    fn wps_comes_before_wpa_capture() {
        let recs = recommend(&net("WPA2", true, 1));
        let vectors: Vec<_> = recs.iter().map(|r| r.vector).collect();
        assert_eq!(
            vectors,
            [
                AttackVector::WpsPixie,
                AttackVector::WpsPin,
                AttackVector::Pmkid,
                AttackVector::WpaHandshake,
            ]
        );
    }

    #[test]
    fn wpa_without_wps_is_capture_only() {
        let recs = recommend(&net("WPA2", false, 0));
        let vectors: Vec<_> = recs.iter().map(|r| r.vector).collect();
        assert_eq!(vectors, [AttackVector::Pmkid, AttackVector::WpaHandshake]);
    }

    #[test]
    fn wep_gets_arp_replay() {
        let recs = recommend(&net("WEP", false, 0));
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].vector, AttackVector::WepArpReplay);
    }

    #[test]
    fn open_network_has_no_vectors() {
        assert!(recommend(&net("OPN", false, 0)).is_empty());
    }
}
