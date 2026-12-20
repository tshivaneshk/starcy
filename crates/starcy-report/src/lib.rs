//! Structured and offline HTML report renderers for Starcy (`report.json`, SARIF 2.1.0,
//! CycloneDX 1.5 SBOM/VEX, `dynamic_hints.json`, self-contained HTML, and optional PDF export).

pub mod cyclonedx;
pub mod error;
pub mod hints;
pub mod html;
pub mod json_out;
pub mod pdf;
pub mod sarif;

pub use cyclonedx::render_cyclonedx;
pub use error::ReportError;
pub use hints::{build_dynamic_hints, render_dynamic_hints};
pub use html::{render_html, render_html_with_diff};
pub use json_out::render_json;
pub use pdf::export_pdf_via_browser;
pub use sarif::render_sarif;
