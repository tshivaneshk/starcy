//! Reporting, scoring, MASVS compliance matrix, and scan diff types.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::analysis::{
    BehaviorChain, CallEdge, CallGraphIndex, CallGraphMeta, NativeLibInfo, NetworkEndpoint,
    SbomComponent, SecretFinding, StageHealth, TaintPath,
};
use crate::component::{AppMetadata, PackerDetection, SigningInfo};
use crate::context::{Hashes, SplitArtifact};
use crate::finding::{Finding, Severity};
use crate::hints::DynamicHints;
use std::collections::BTreeMap;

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
    /// Split APK artifacts included in this scan (when multi-APK bundle).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub splits: Vec<SplitArtifact>,
    /// Per-stage wall-clock timing in milliseconds.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub stage_timings_ms: BTreeMap<String, u64>,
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
    /// Findings/signals suppressed by data-driven policy (never silently deleted).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suppressed: Vec<SuppressedFinding>,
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
    /// Metadata describing call graph size and truncation, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_graph_meta: Option<CallGraphMeta>,
    /// Security-categorized call graph index, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_graph_index: Option<CallGraphIndex>,
    /// Cache lifecycle mode used during this scan.
    #[serde(default)]
    pub cache_mode: CacheMode,
    /// Path to the retained work directory (`jadx/`, `apktool/`, `extracted/`) when `--keep-cache` is used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub work_dir: Option<String>,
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

/// Cache lifecycle mode used for the scan run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CacheMode {
    #[default]
    AutoClean,
    CleanCache,
    KeepCache,
}

/// Summary of pipeline stage and OWASP MASVS assessment coverage.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct CoverageSummary {
    /// Number of stages that completed cleanly (`StageStatus::Ok`).
    #[serde(default)]
    pub stages_ok: usize,
    /// Number of stages that ran in degraded mode (`StageStatus::Degraded`).
    #[serde(default)]
    pub stages_degraded: usize,
    /// Number of stages that were skipped (`StageStatus::Skipped`).
    #[serde(default)]
    pub stages_skipped: usize,
    /// Number of stages that failed (`StageStatus::Failed`).
    #[serde(default)]
    pub stages_failed: usize,
    /// Percentage of stages that ran successfully or degraded (0.0..=100.0).
    #[serde(default)]
    pub stage_coverage_pct: f32,
    /// Number of MASVS controls actively assessed (Pass/Fail/Warning).
    #[serde(default)]
    pub masvs_assessed: usize,
    /// Total number of MASVS controls in the matrix.
    #[serde(default)]
    pub masvs_total: usize,
    /// Percentage of MASVS controls assessed (0.0..=100.0).
    #[serde(default)]
    pub masvs_coverage_pct: f32,
    /// True when coverage is too low to trust the posture score.
    #[serde(default)]
    pub low_confidence: bool,
    /// Optional explanation for why the scan is marked low confidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub low_confidence_reason: Option<String>,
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
    /// Optional stage and MASVS coverage summary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage: Option<CoverageSummary>,
    /// True when scan coverage is too low to treat the score as high confidence.
    #[serde(default)]
    pub low_confidence: bool,
}

impl Default for ScoreBreakdown {
    fn default() -> Self {
        Self {
            score: 100.0,
            grade: "A".to_string(),
            deductions: Vec::new(),
            coverage: None,
            low_confidence: false,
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

/// Record of a finding or signal suppressed by data-driven policy.
/// Suppressed items are never silently discarded; they remain auditable in reports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuppressedFinding {
    /// Original rule identifier.
    pub rule_id: String,
    /// Human-readable title or description of the suppressed item.
    pub title: String,
    /// Original severity prior to suppression.
    pub original_severity: Severity,
    /// Data-driven reason why this item was suppressed.
    pub reason: String,
    /// Rule family or scope this suppression rule applies to.
    pub applies_to: String,
    /// Optional artifact location (relative file path / dex / manifest).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    /// Optional tool or adapter that produced the item.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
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
