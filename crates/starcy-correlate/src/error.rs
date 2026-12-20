//! Error types for the `starcy-correlate` crate.

use thiserror::Error;

/// Errors that may occur during correlation or reachability analysis.
#[derive(Debug, Error)]
pub enum CorrelateError {
    /// Serialization error when producing deterministic output.
    #[error("correlation serialization failed: {0}")]
    Serialization(#[from] serde_json::Error),
}
