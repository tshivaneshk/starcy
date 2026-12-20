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
    pub aliases_checked: Vec<String>,
    pub resolution_tier: Option<DiscoverySource>,
    pub usable: bool,
    pub probe_output: Option<String>,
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
    pub usable: usize,
    pub missing: usize,
    pub verification_failed: usize,
    pub runtimes_ok: usize,
    pub runtimes_failed: usize,
}

/// Complete output of `starcy tools doctor` / `starcy doctor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    pub lockfile_path: Option<PathBuf>,
    pub tools_dir: PathBuf,
    pub profile: Option<String>,
    pub runtimes: Vec<RuntimeCheck>,
    pub tools: Vec<ToolReport>,
    pub summary: DoctorSummary,
}

impl DoctorReport {
    /// Returns `true` if all required runtimes are satisfied and no tool failed SHA-256 verification.
    pub fn is_healthy(&self) -> bool {
        self.summary.runtimes_failed == 0 && self.summary.verification_failed == 0
    }

    /// Returns the list of tool IDs required for a given scan profile.
    pub fn profile_required_tools(profile: &str) -> &'static [&'static str] {
        match profile.to_ascii_lowercase().as_str() {
            "quick" => &["aapt2", "apksigner"],
            "standard" => &[
                "jadx",
                "apktool",
                "aapt2",
                "apksigner",
                "gitleaks",
                "apkleaks",
                "syft",
                "osv-scanner",
                "quark",
            ],
            "deep" => &[
                "jadx",
                "apktool",
                "aapt2",
                "apksigner",
                "gitleaks",
                "apkleaks",
                "syft",
                "osv-scanner",
                "quark",
                "flowdroid",
                "ghidra",
                "rizin",
                "blutter",
            ],
            _ => &[],
        }
    }

    /// Returns `true` if the report is healthy and every tool required for `self.profile`
    /// (when a profile is specified) is confirmed usable.
    pub fn is_healthy_for_profile(&self) -> bool {
        if !self.is_healthy() {
            return false;
        }
        let Some(profile) = self.profile.as_deref() else {
            return true;
        };
        let required = Self::profile_required_tools(profile);
        required.iter().all(|req_id| {
            self.tools
                .iter()
                .find(|t| t.id == *req_id)
                .is_some_and(|t| t.usable)
        })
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
