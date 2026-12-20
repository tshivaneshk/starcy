//! Error types for the `starcy-core` pipeline orchestrator.

use std::path::PathBuf;

use starcy_native::NativeError;
use starcy_toolmgr::ToolError;
use thiserror::Error;

/// Errors returned by configuration loading or Stage 0–1 pipeline execution.
#[derive(Debug, Error)]
pub enum CoreError {
    /// Failed to read or parse `starcy.toml`.
    #[error("failed to load config from {path}: {message}")]
    Config { path: PathBuf, message: String },

    /// Underlying filesystem I/O error.
    #[error("I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    /// Input artifact does not exist or is not a regular file.
    #[error("input artifact not found: {0}")]
    InputNotFound(PathBuf),

    /// Stage 0 intake failure (zip-slip, zip bomb, unsupported format, etc.).
    #[error("stage 0 intake failed: {0}")]
    Intake(#[from] NativeError),

    /// Tool manager initialization failure.
    #[error("tool manager error: {0}")]
    ToolManager(#[from] ToolError),

    /// JSON serialization error when writing reports.
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    /// Structured report rendering error.
    #[error("report rendering error: {0}")]
    Report(#[from] starcy_report::ReportError),

    /// Invalid CLI/config option value.
    #[error("invalid option: {0}")]
    InvalidOption(String),
}
