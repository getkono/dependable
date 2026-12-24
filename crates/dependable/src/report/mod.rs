//! The report layer: a self-contained HTML report, SARIF for code-scanning
//! tooling, and the `[policy]` engine.
//!
//! It performs no network or filesystem IO. Renderers take the finished
//! [`Report`] model and return owned `String`s, so the caller owns writing them
//! and rendering tests stay hermetic.

pub mod error;
pub mod html;
#[cfg(test)]
mod html_golden;
pub mod model;
pub mod policy;
pub mod sarif;
pub(crate) mod spdx;
pub mod summary;

pub use error::ReportError;
pub use model::{ManifestResults, Report};

/// The version of this binary, for report provenance
/// (HTML footer, SARIF `tool.driver.version`).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
