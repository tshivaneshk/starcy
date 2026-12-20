//! Error types emitted by `starcy-report`.

use thiserror::Error;

/// Errors returned while rendering structured Starcy reports.
#[derive(Debug, Error)]
pub enum ReportError {
    /// JSON serialization failed for the target output format.
    #[error("failed to serialize {format} report: {source}")]
    Serialization {
        /// Output format name (e.g., `report.json`, `sarif`, `cyclonedx`).
        format: &'static str,
        /// Underlying `serde_json` error.
        #[source]
        source: serde_json::Error,
    },
    /// No headless Chromium-based browser (Edge or Chrome) was found on the host.
    #[error("PDF export unavailable: no headless browser (Edge or Chrome) found")]
    BrowserNotFound,
    /// Headless browser PDF export failed.
    #[error("failed to export PDF via browser: {message}")]
    PdfExport {
        /// Human-readable error detail.
        message: String,
    },
}
