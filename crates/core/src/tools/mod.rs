//! Thin wrappers over the external tools, plus runtime capability probing.
//!
//! Each tool is one module: build argv, scrape output. This boundary is where a
//! native Rust backend would later slot in without changing the orchestrator.

pub mod bully;
pub mod reaver;
pub mod wash;

use crate::wps::Capabilities;
use regex::Regex;
use std::process::Command;

/// First capture group of `pat` in `hay`, if any. Shared by the scrapers.
pub(crate) fn cap(hay: &str, pat: &str) -> Option<String> {
    Regex::new(pat)
        .ok()?
        .captures(hay)?
        .get(1)
        .map(|m| m.as_str().to_string())
}

/// Run `bin --help` and return its combined stdout+stderr, or `None` if the
/// binary is not runnable (not installed).
fn help_text(bin: &str) -> Option<String> {
    let out = Command::new(bin).arg("--help").output().ok()?;
    let mut s = String::from_utf8_lossy(&out.stdout).into_owned();
    s.push_str(&String::from_utf8_lossy(&out.stderr));
    Some(s)
}

/// Does this reaver build offer Pixie Dust? (Pure, so it is unit-tested.)
pub fn reaver_supports_pixie(help: &str) -> bool {
    help.contains("--pixie-dust") || help.contains("-K")
}

/// Probe which engines are present and what reaver can do.
pub fn capabilities() -> Capabilities {
    let reaver_help = help_text("reaver");
    Capabilities {
        reaver: reaver_help.is_some(),
        reaver_pixie: reaver_help
            .as_deref()
            .map(reaver_supports_pixie)
            .unwrap_or(false),
        bully: help_text("bully").is_some(),
    }
}
