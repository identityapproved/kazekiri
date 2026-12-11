//! kazekiri-core: AP-agnostic WPS attack orchestration.
//!
//! Pure, testable building blocks - argv builders, output scrapers, and the
//! attack plan - layered over the external tools (reaver/bully/wash). The
//! `kazekiri` CLI drives these. Nothing here knows about any specific host,
//! interface or AP: the target always arrives as arguments.

pub mod deauth;
pub mod iface;
pub mod pins;
pub(crate) mod pins_db;
pub mod process;
pub mod recommend;
pub mod recon;
pub mod tools;
pub mod vendor;
pub mod wps;

pub use iface::Interface;
pub use pins::{generate_all, generate_suggested, generate_tiered, wps_checksum, PinCandidate};
pub use recommend::{recommend, AttackRec, AttackVector};
pub use recon::Network;
pub use wps::{Capabilities, Engine, Method, Outcome, WpsConfig};
