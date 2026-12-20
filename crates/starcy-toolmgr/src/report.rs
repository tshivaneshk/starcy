//! Structured reports for `starcy tools list|doctor|install|update`.

use crate::discover::DiscoverySource;
use crate::env::RuntimeCheck;
use crate::lockfile::ToolKind;
use crate::verify::VerificationStatus;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Discovery / verification status of a single tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolStatus {
    Found,
    Missing,
    VerificationFailed,
}

/// Structured report entry for a single external tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolReport {
    pub id: String,
    pub display_name: String,
    pub kind: ToolKind,
    pub category: Option<String>,
    pub expected_version: String,
    pub detected_version: Option<String>,
    pub status: ToolStatus,
    pub path: Option<PathBuf>,
    pub source: Option<DiscoverySource>,
    pub verification: VerificationStatus,
    pub pinned: bool,
    pub requires: Vec<String>,
    pub fix_command: Option<String>,
}

/// Aggregate counts for a `DoctorReport`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorSummary {
    pub total_tools: usize,
    pub found: usize,
    pub missing: usize,
    pub verification_failed: usize,
    pub runtimes_ok: usize,
    pub runtimes_failed: usize,
}

/// Complete output of `starcy tools doctor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    pub lockfile_path: Option<PathBuf>,
    pub tools_dir: PathBuf,
    pub runtimes: Vec<RuntimeCheck>,
    pub tools: Vec<ToolReport>,
    pub summary: DoctorSummary,
}

impl DoctorReport {
    /// Returns `true` if all required runtimes are satisfied and no tool failed SHA-256 verification.
    pub fn is_healthy(&self) -> bool {
        self.summary.runtimes_failed == 0 && self.summary.verification_failed == 0
    }
}

/// Outcome of an install or update operation for a single tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallAction {
    Installed,
    AlreadyPresent,
    SkippedUnpinned,
    Failed,
}

/// Per-tool result from `install` or `update`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallItemReport {
    pub tool: String,
    pub action: InstallAction,
    pub path: Option<PathBuf>,
    pub message: String,
    pub fix_command: Option<String>,
}

/// Combined report for `starcy tools install|update`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallReport {
    pub items: Vec<InstallItemReport>,
}
