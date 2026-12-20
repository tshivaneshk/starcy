//! Structured machine-readable report renderers for Starcy (`report.json`, SARIF 2.1.0,
//! CycloneDX 1.5 SBOM/VEX, and `dynamic_hints.json`).

pub mod cyclonedx;
pub mod error;
pub mod hints;
pub mod json_out;
pub mod sarif;

pub use cyclonedx::render_cyclonedx;
pub use error::ReportError;
pub use hints::{build_dynamic_hints, render_dynamic_hints};
pub use json_out::render_json;
pub use sarif::render_sarif;
