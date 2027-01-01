//! Read-only Windows inspection layer for DARK AC.
//!
//! All functions in this crate only read system state. Nothing here modifies
//! files, the registry, services, processes or security settings, installs
//! drivers, or injects code.

pub mod drivers;
pub mod events;
pub mod extended;
pub mod files;
pub mod helpers;
pub mod memory;
pub mod network;
pub mod pe;
pub mod processes;
pub mod registry_artifacts;
pub mod security;
pub mod selfguard;
pub mod signature;
pub mod system;
pub mod tasks;
pub mod usb;
pub mod usn;

pub use helpers::{is_elevated, now_rfc3339};
