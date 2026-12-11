//! bully wrapper: build argv and scrape the result.
//!
//! Patterns follow bully's result lines; the fixture is synthetic, as no live
//! bully run has been captured yet - revisit against real output.

use crate::tools::cap;
use crate::wps::{Method, Outcome, WpsConfig};

/// Build bully argv for one method. bully takes the interface as a positional.
pub fn argv(cfg: &WpsConfig, method: Method) -> Vec<String> {
    let mut a = vec!["-b".into(), cfg.bssid.clone()];
    if let Some(ch) = cfg.channel {
        a.push("-c".into());
        a.push(ch.to_string());
    }
    match method {
        Method::EmptyPin => {
            a.push("-p".into());
            a.push(String::new());
        }
        Method::Pixie => a.push("-d".into()),
        Method::CandidatePin => {} // handled by argv_candidate
        Method::OnlinePin => {
            if let Some(pin) = &cfg.pin {
                a.push("-p".into());
                a.push(pin.clone());
            }
        }
    }
    a.push(cfg.iface.clone());
    a
}

/// Build bully argv for a single-attempt candidate PIN test.
pub fn argv_candidate(cfg: &WpsConfig, pin: &str) -> Vec<String> {
    let mut a = vec!["-b".into(), cfg.bssid.clone()];
    if let Some(ch) = cfg.channel {
        a.push("-c".into());
        a.push(ch.to_string());
    }
    a.push("-p".into());
    a.push(pin.to_string());
    // bully doesn't have a -g equivalent; single-pin with -p is one attempt.
    a.push(cfg.iface.clone());
    a
}

/// Scrape bully's output.
pub fn parse(output: &str) -> Outcome {
    let pin = cap(output, r"(?i)pin\s*(?::|is)?\s*'?([0-9]{8})'?");
    let psk = cap(output, r"(?i)(?:key|psk)\s*(?::|is)?\s*'([^']*)'");
    let locked =
        output.contains("lockout") || output.contains("rate-limit") || output.contains("locked");
    let success = pin.is_some();
    Outcome {
        pin,
        psk,
        locked,
        success,
        ..Default::default()
    }
}
