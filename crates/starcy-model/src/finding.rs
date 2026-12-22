//! Core finding, evidence, remediation, standards, CVE, and reachability types.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Canonical security finding emitted by Starcy stages and adapters.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    /// Stable deterministic hash of `(rule_id, file, line_range, normalized_key)`.
    pub id: String,
    /// Rule identifier that produced this finding.
    #[serde(default)]
    pub rule_id: String,
    /// Specific, concrete title (real class, URL, or version — never generic).
    pub title: String,
    /// Security category.
    pub category: Category,
    /// Severity level.
    pub severity: Severity,
    /// Detection confidence.
    pub confidence: Confidence,
    /// Concise summary of what was found.
    pub summary: String,
    /// Concrete attacker capability or risk impact.
    pub impact: String,
    /// Supporting evidence items (at least one for evidence-first findings).
    #[serde(default)]
    pub evidence: Vec<Evidence>,
    /// Concrete remediation guidance with optional before/after code fix.
    pub remediation: Remediation,
    /// Mapped security standards (MASVS, MASTG, CWE, CVSS).
    #[serde(default)]
    pub standards: Standards,
    /// Live-fetched CVE/advisory references (never hardcoded).
    #[serde(default)]
    pub cves: Vec<CveRef>,
    /// Call-graph reachability from exported entry points.
    #[serde(default)]
    pub reachability: Reachability,
    /// Tools/rules that contributed to this finding.
    #[serde(default)]
    pub sources: Vec<String>,
    /// Free-form classification tags.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Collapsed duplicate occurrences when correlation merges repeated hits.
    #[serde(default)]
    pub occurrences: Vec<Evidence>,
    /// Origin attribution (first-party vs library vs engine vs unknown) (WP3).
    #[serde(default, skip_serializing_if = "Origin::is_unknown")]
    pub origin: Origin,
    /// Human-readable reason explaining how `origin` was determined.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub origin_reason: String,
}

/// Code/component origin attribution used to prioritize first-party risk (WP3).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Origin {
    /// First-party application code, manifest, or resource.
    FirstParty,
    /// Third-party SDK or library.
    Library {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        version: Option<String>,
    },
    /// Cross-platform framework engine runtime (Flutter, React Native, Unity).
    Engine { framework: String },
    /// Unattributable or obfuscated code (NEVER treated as first-party).
    #[default]
    Unknown,
}

impl Origin {
    /// Returns true when the origin is [`Origin::Unknown`].
    pub fn is_unknown(&self) -> bool {
        matches!(self, Self::Unknown)
    }

    /// Short display label for UI badges and filtering.
    pub fn kind_slug(&self) -> &'static str {
        match self {
            Self::FirstParty => "first_party",
            Self::Library { .. } => "library",
            Self::Engine { .. } => "engine",
            Self::Unknown => "unknown",
        }
    }

    /// Human-readable badge label.
    pub fn display_label(&self) -> String {
        match self {
            Self::FirstParty => "First-party".to_string(),
            Self::Library {
                name,
                version: Some(v),
            } => format!("Library: {name} {v}"),
            Self::Library {
                name,
                version: None,
            } => format!("Library: {name}"),
            Self::Engine { framework } => format!("Engine: {framework}"),
            Self::Unknown => "Unknown".to_string(),
        }
    }
}

/// Top-level finding category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Manifest,
    Crypto,
    Network,
    Storage,
    Secrets,
    Components,
    Native,
    Malware,
    Resilience,
    Privacy,
    SupplyChain,
    CodeQuality,
}

/// Finding severity ordered from lowest (`Info`) to highest (`Critical`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    /// Numeric rank for sorting descending (Critical = 4, Info = 0).
    pub fn rank(self) -> u8 {
        match self {
            Self::Info => 0,
            Self::Low => 1,
            Self::Medium => 2,
            Self::High => 3,
            Self::Critical => 4,
        }
    }
}

/// Detection confidence ordered from lowest (`Low`) to highest (`Confirmed`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Low,
    Medium,
    High,
    Confirmed,
}

impl Confidence {
    /// Numeric rank for sorting descending (Confirmed = 3, Low = 0).
    pub fn rank(self) -> u8 {
        match self {
            Self::Low => 0,
            Self::Medium => 1,
            Self::High => 2,
            Self::Confirmed => 3,
        }
    }
}

/// Evidence tying a finding to a concrete artifact location.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    /// Relative path inside the decompiled/extracted workspace.
    pub file: String,
    /// Optional line range within `file`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_range: Option<LineRange>,
    /// Source or config snippet demonstrating the issue.
    #[serde(default)]
    pub snippet: String,
    /// Adapter or tool identifier that produced this evidence.
    pub tool: String,
    /// Optional deep link to open this location in JADX (`jadx://...`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jadx_link: Option<String>,
    /// Optional normalized symbol/key used for deduplication and ID stability.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
}

/// 1-based inclusive line range within a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct LineRange {
    pub start: u32,
    pub end: u32,
}

impl LineRange {
    /// Creates a normalized line range ensuring `start <= end`.
    pub fn new(start: u32, end: u32) -> Self {
        if start <= end {
            Self { start, end }
        } else {
            Self {
                start: end,
                end: start,
            }
        }
    }

    /// Creates a single-line range.
    pub fn single(line: u32) -> Self {
        Self {
            start: line,
            end: line,
        }
    }
}

/// Concrete remediation guidance attached to a finding.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Remediation {
    /// Actionable fix instructions.
    pub summary: String,
    /// One-line justification for the assigned severity.
    #[serde(default)]
    pub severity_justification: String,
    /// Optional before/after code fix snippet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_fix: Option<CodeSnippetFix>,
    /// Relative remediation effort (`low`, `medium`, `high`).
    #[serde(default)]
    pub effort: String,
    /// Reference documentation URLs.
    #[serde(default)]
    pub references: Vec<String>,
}

/// Before/after code snippet illustrating a concrete fix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeSnippetFix {
    /// Language hint (e.g., `java`, `kotlin`, `xml`).
    pub language: String,
    /// Vulnerable code before the fix.
    pub before: String,
    /// Remediated code after the fix.
    pub after: String,
}

/// Security standard mappings for a finding.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct Standards {
    /// OWASP MASVS v2 control IDs (e.g., `MASVS-CRYPTO-1`).
    #[serde(default)]
    pub masvs: Vec<String>,
    /// OWASP MASTG test IDs (e.g., `MASTG-TEST-0014`).
    #[serde(default)]
    pub mastg: Vec<String>,
    /// CWE identifiers (e.g., `CWE-327`).
    #[serde(default)]
    pub cwe: Vec<String>,
    /// Optional CVSS base score (0.0..=10.0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cvss_score: Option<f32>,
    /// Optional CVSS vector string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cvss_vector: Option<String>,
}

/// Live vulnerability advisory reference enriched in Stage 5.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CveRef {
    /// Advisory/CVE identifier (e.g., from OSV.dev, NVD, GHSA).
    pub id: String,
    /// CVSS score if reported by the upstream feed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cvss: Option<f32>,
    /// FIRST EPSS probability (0.0..=1.0) if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epss: Option<f32>,
    /// Whether this CVE appears in CISA KEV.
    #[serde(default)]
    pub kev: bool,
    /// First patched version reported by the advisory source.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed_in: Option<String>,
    /// Advisory/reference URLs.
    #[serde(default)]
    pub urls: Vec<String>,
    /// UTC timestamp when the intel was fetched.
    pub fetched_at: DateTime<Utc>,
    /// Upstream intel source name (e.g., `osv`, `nvd`, `ghsa`).
    pub source: String,
    /// Affected package or ecosystem identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
}

/// Reachability assessment from exported app entry points.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Reachability {
    /// Reachability classification.
    #[serde(default)]
    pub level: ReachabilityLevel,
    /// Example call path from an entry point to the finding location.
    #[serde(default)]
    pub example_path: Vec<String>,
    /// Guarding permission on the entry point, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_permission: Option<String>,
}

/// Reachability level ordered from least (`Unknown`) to most (`Reachable`) exposed.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ReachabilityLevel {
    #[default]
    Unknown,
    Unreachable,
    PotentiallyReachable,
    Reachable,
}
