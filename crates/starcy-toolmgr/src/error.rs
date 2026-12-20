//! Error types for `starcy-toolmgr`.

use std::path::PathBuf;
use thiserror::Error;

/// Errors produced by tool discovery, lockfile parsing, verification, and management.
#[derive(Debug, Error)]
pub enum ToolError {
    /// An I/O operation failed for a specific path.
    #[error("I/O error at '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    /// Failed to parse `tools.lock.toml`.
    #[error("failed to parse lockfile '{path}': {source}")]
    LockfileParse {
        path: PathBuf,
        #[source]
        source: Box<toml::de::Error>,
    },

    /// Failed to parse embedded or in-memory lockfile TOML.
    #[error("failed to parse lockfile TOML: {0}")]
    LockfileToml(#[from] Box<toml::de::Error>),

    /// Lockfile schema or field validation failed.
    #[error("invalid lockfile: {0}")]
    LockfileInvalid(String),

    /// Supplied SHA-256 digest is not 64 hex characters.
    #[error("invalid SHA-256 format '{0}': expected 64 hex characters")]
    InvalidSha256Format(String),

    /// Computed SHA-256 did not match expected pinned digest.
    #[error("SHA-256 mismatch for '{path}': expected {expected}, got {actual}")]
    ChecksumMismatch {
        path: PathBuf,
        expected: String,
        actual: String,
    },

    /// Refused to download or execute an unpinned/unverified tool artifact.
    #[error("tool '{tool}' has no pinned URL and SHA-256 digest in tools.lock.toml")]
    UnverifiedDownload { tool: String },

    /// Requested tool could not be located on PATH, tools/, or Android SDK directories.
    #[error("tool '{tool}' not found; fix: {install_hint}")]
    ToolNotFound { tool: String, install_hint: String },

    /// Unknown tool ID requested against the lockfile.
    #[error("unknown tool '{0}' (not declared in tools.lock.toml)")]
    UnknownTool(String),
}
