//! Pipeline orchestrator, configuration loader, and Stage 0–1 runner for Starcy.

pub mod config;
pub mod error;
pub mod pipeline;

pub use config::{IntakeConfig, StarcyConfig, DEFAULT_TOOL_TIMEOUT_SECS};
pub use error::CoreError;
pub use pipeline::{
    run_stage0_stage1, write_outputs, write_report_json, ScanOptions, ScanProfile, Stage01Output,
};
