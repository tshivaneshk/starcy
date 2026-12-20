//! Reporting, scoring, MASVS compliance matrix, and scan diff types.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::analysis::{
    BehaviorChain, CallEdge, NativeLibInfo, NetworkEndpoint, SbomComponent, SecretFinding,
    StageHealth, TaintPath,
};
use crate::component::{AppMetadata, PackerDetection, SigningInfo};
use crate::context::Hashes;
use crate::finding::Finding;
use crate::hints::DynamicHints;

/// Top-level Starcy scan report serialized to `report.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Report {
    /// Report schema version.
    #[serde(default = "default_report_schema")]
    pub schema_version: String,
    /// Starcy engine version that produced this report.
    pub tool_version: String,
    /// UTC timestamp when the scan started.
    pub scan_started_at: DateTime<Utc>,
    /// UTC timestamp when the scan finished.
    pub scan_finished_at: DateTime<Utc>,
    /// Original input artifact filename.
    pub input_file: String,
    /// Streaming cryptographic hashes of the input artifact.
    pub hashes: Hashes,
    /// Extracted application metadata and manifest model.
    pub metadata: AppMetadata,
    /// APK signing verification details.
    #[serde(default)]
    pub signing: SigningInfo,
    /// Packer/protector/obfuscator detections.
    #[serde(default)]
    pub packers: Vec<PackerDetection>,
    /// Correlated, deduplicated, deterministically sorted findings.
    #[serde(default)]
    pub findings: Vec<Finding>,
    /// Health record for every pipeline stage and adapter.
    #[serde(default)]
    pub stage_health: Vec<StageHealth>,
    /// Discovered native shared libraries and checksec results.
    #[serde(default)]
    pub native_libs: Vec<NativeLibInfo>,
    /// CycloneDX-aligned SBOM components.
    #[serde(default)]
    pub sbom: Vec<SbomComponent>,
    /// Extracted network endpoints.
    #[serde(default)]
    pub endpoints: Vec<NetworkEndpoint>,
    /// Redacted secret findings.
    #[serde(default)]
    pub secrets: Vec<SecretFinding>,
    /// Suspicious behavior chains (e.g., Quark Engine).
    #[serde(default)]
    pub behavior_chains: Vec<BehaviorChain>,
    /// Deep-mode taint paths (e.g., FlowDroid).
    #[serde(default)]
    pub taint_paths: Vec<TaintPath>,
    /// Extracted call graph edges (optional / summarized).
    #[serde(default)]
    pub call_graph: Vec<CallEdge>,
    /// Risk score breakdown (0..=100).
    #[serde(default)]
    pub score: ScoreBreakdown,
    /// OWASP MASVS v2 compliance matrix.
    #[serde(default)]
    pub masvs: Vec<MasvsControlResult>,
    /// Dynamic analysis hints for sibling Frida project.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dynamic_hints: Option<DynamicHints>,
}

fn default_report_schema() -> String {
    "1.0".to_string()
}

/// Compliance status for a single OWASP MASVS control.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MasvsStatus {
    Pass,
    Fail,
    Warning,
    NotApplicable,
    NotTested,
}

/// Evaluation result for an OWASP MASVS v2 control.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MasvsControlResult {
    /// Control ID (e.g., `MASVS-CRYPTO-1`).
    pub control_id: String,
    /// Control domain/category (e.g., `CRYPTO`).
    pub category: String,
    /// Short control title.
    pub title: String,
    /// Computed compliance status.
    pub status: MasvsStatus,
    /// IDs of findings impacting this control.
    #[serde(default)]
    pub finding_ids: Vec<String>,
    /// Optional notes explaining status determination.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Posture score (0..=100) with transparent per-category/finding deductions.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScoreBreakdown {
    /// Final posture score clamped to `0.0..=100.0` (100 = cleanest).
    pub score: f32,
    /// Letter grade derived from `score` (e.g., `A`, `B`, `C`, `D`, `F`).
    pub grade: String,
    /// Individual deductions applied to the starting score of 100.
    #[serde(default)]
    pub deductions: Vec<ScoreDeduction>,
}

impl Default for ScoreBreakdown {
    fn default() -> Self {
        Self {
            score: 100.0,
            grade: "A".to_string(),
            deductions: Vec::new(),
        }
    }
}

/// Single deduction contributing to `ScoreBreakdown`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScoreDeduction {
    /// Finding ID or category key responsible for this deduction.
    pub source: String,
    /// Human-readable reason for the deduction.
    pub reason: String,
    /// Points subtracted from the score.
    pub points: f32,
}

/// Comparison report between a baseline scan and a current scan.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiffReport {
    /// SHA-256 hash of the baseline artifact.
    pub baseline_sha256: String,
    /// SHA-256 hash of the current artifact.
    pub current_sha256: String,
    /// Baseline posture score.
    pub baseline_score: f32,
    /// Current posture score.
    pub current_score: f32,
    /// Findings present only in the current scan.
    #[serde(default)]
    pub new_findings: Vec<Finding>,
    /// Findings present only in the baseline scan.
    #[serde(default)]
    pub fixed_findings: Vec<Finding>,
    /// Findings present in both scans.
    #[serde(default)]
    pub unchanged_findings: Vec<Finding>,
}
