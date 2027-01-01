//! DARK AC core domain model.
//!
//! Every fact DARK AC reports is a [`Finding`] with an explicit severity,
//! confidence, evidence list and an explanation of the severity assignment.
//! Detection logic lives in Rust; the frontend only presents these types.

pub mod live;
pub mod models;
pub mod scan;

pub use live::*;
pub use models::*;
pub use scan::*;

/// Version of the exported/scan JSON schema.
pub const SCHEMA_VERSION: &str = "1.0.0";
/// Tool version (kept in sync with the workspace package version).
pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");
