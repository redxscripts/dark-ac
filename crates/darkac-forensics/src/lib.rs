//! Offline forensic artifact parsers used by DARK AC.
//!
//! The parsers in this crate are pure functions over bytes, so they can be
//! tested with synthetic fixtures without touching the live system.

pub mod amcache;
pub mod fileutil;
pub mod prefetch;
pub mod smbios;

pub use fileutil::{hash_file_sha256, HashError};
