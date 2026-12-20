//! Error types for `starcy-intel`.

use thiserror::Error;

/// Errors produced by intelligence caching, HTTP fetching, or response parsing.
#[derive(Debug, Error)]
pub enum IntelError {
    /// Failed to resolve the default cache directory.
    #[error("unable to determine home directory for intel cache")]
    NoHomeDir,

    /// I/O error creating cache directories or files.
    #[error("intel I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// SQLite cache error.
    #[error("intel cache database error: {0}")]
    Database(#[from] rusqlite::Error),

    /// HTTP client or network transport error.
    #[error("intel HTTP error: {0}")]
    Http(#[from] reqwest::Error),

    /// JSON serialization or deserialization error.
    #[error("intel JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// Upstream feed returned an unexpected HTTP status.
    #[error("upstream {source_name} returned HTTP {status}: {message}")]
    UpstreamStatus {
        source_name: String,
        status: u16,
        message: String,
    },

    /// Upstream payload had an unexpected format.
    #[error("malformed response from {source_name}: {message}")]
    Parse {
        source_name: String,
        message: String,
    },

    /// Timestamp parsing error.
    #[error("invalid cached timestamp '{value}': {message}")]
    InvalidTimestamp { value: String, message: String },
}
