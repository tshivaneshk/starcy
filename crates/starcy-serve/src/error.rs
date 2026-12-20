//! Error types for `starcy-serve`.

use std::path::PathBuf;
use thiserror::Error;

/// Errors produced by `starcy-serve` URI parsing, JADX launching, protocol
/// registration, and local HTTP serving.
#[derive(Debug, Error)]
pub enum ServeError {
    /// Invalid `starcy://` URI syntax or unsupported scheme/host.
    #[error("invalid starcy URI: {0}")]
    InvalidUri(String),

    /// Rejected class name, scan identifier, or line number.
    #[error("invalid {field}: {reason}")]
    InvalidField {
        /// Name of the rejected field.
        field: &'static str,
        /// Reason the value was rejected.
        reason: String,
    },

    /// Attempted path traversal or escape outside the jailed source directory.
    #[error("path escape rejected: {0}")]
    PathEscape(String),

    /// File system I/O failure.
    #[error("I/O error at {path}: {source}")]
    Io {
        /// Path involved in the failed operation.
        path: PathBuf,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },

    /// Server failed to bind or serve on loopback.
    #[error("server error: {0}")]
    Server(String),

    /// Failed to spawn or execute an external tool (`jadx-gui`, `reg.exe`, etc.).
    #[error("process error for {program}: {message}")]
    Process {
        /// Program name or path.
        program: String,
        /// Error detail.
        message: String,
    },

    /// Operation is not supported on the current operating system.
    #[error("unsupported platform: {0}")]
    UnsupportedPlatform(String),
}
