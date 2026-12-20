//! Error types for `starcy-model`.

use thiserror::Error;

/// Errors produced by `starcy-model` helpers.
#[derive(Debug, Error)]
pub enum ModelError {
    /// Failed to serialize or deserialize a domain object as JSON.
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    /// A required identifier field was empty when computing a deterministic ID.
    #[error("invalid finding identity: {field} must not be empty")]
    EmptyIdentityField { field: &'static str },
}
