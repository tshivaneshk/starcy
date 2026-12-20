//! Shared `ToolAdapter` trait and error types for external tool integrations.

use std::time::Duration;

use async_trait::async_trait;
use starcy_model::{AppContext, Finding, RawOutput, Requirement, Workdir};
use thiserror::Error;

/// Errors produced while discovering, caching, executing, or parsing a tool adapter.
#[derive(Debug, Error)]
pub enum AdapterError {
    /// Required tool executable or runtime was not found.
    #[error("tool '{tool}' not found")]
    ToolNotFound {
        tool: String,
        fix_command: Option<String>,
    },

    /// Spawning the external subprocess failed.
    #[error("failed to spawn '{tool}': {source}")]
    SpawnFailed {
        tool: String,
        #[source]
        source: std::io::Error,
    },

    /// Subprocess exceeded its configured hard timeout and was terminated.
    #[error("tool '{tool}' timed out after {timeout_ms}ms")]
    Timeout { tool: String, timeout_ms: u64 },

    /// Subprocess exited with a non-zero status code.
    #[error("tool '{tool}' exited with status {exit_code:?}: {stderr}")]
    NonZeroExit {
        tool: String,
        exit_code: Option<i32>,
        stderr: String,
    },

    /// Tool output could not be parsed into the expected structured form.
    #[error("failed to parse output from '{tool}': {message}")]
    ParseError { tool: String, message: String },

    /// Disk cache read/write failure.
    #[error("adapter cache error: {message}")]
    CacheError { message: String },

    /// Underlying I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON serialization/deserialization error.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// Concurrency semaphore was closed while waiting for a permit.
    #[error("concurrency semaphore closed")]
    SemaphoreClosed,
}

/// Uniform contract implemented by every external security tool adapter.
#[async_trait]
pub trait ToolAdapter: Send + Sync {
    /// Stable unique tool identifier (e.g., `"aapt2"`, `"apksigner"`, `"apkid"`).
    fn id(&self) -> &'static str;

    /// Runtime prerequisites needed before running this tool.
    fn requires(&self) -> Vec<Requirement>;

    /// Returns `true` when this tool should run for the given application context.
    fn applies(&self, ctx: &AppContext) -> bool;

    /// Executes the tool against `ctx` using `out` as its isolated working directory.
    async fn run(&self, ctx: &AppContext, out: &Workdir) -> Result<RawOutput, AdapterError>;

    /// Normalizes raw tool output into canonical [`Finding`] records.
    fn normalize(&self, raw: RawOutput) -> Vec<Finding>;

    /// Hard execution timeout for a single invocation of this tool.
    fn timeout(&self) -> Duration;
}
