//! kazekiri-core: AP-agnostic WPS attack orchestration.
//!
//! Pure, testable building blocks - argv builders, output scrapers, and the
//! attack plan - layered over the external tools (reaver/bully/wash). The
//! `kazekiri` CLI drives these. Nothing here knows about any specific host,
//! interface or AP: the target always arrives as arguments.

pub mod process;
pub mod tools;
pub mod wps;

pub use wps::{Capabilities, Engine, Method, Outcome, WpsConfig};
