//! Pipeline stage health, SBOM, native binary, network, secret, behavior, and graph types.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Health status of a pipeline stage or tool adapter run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StageStatus {
    Ok,
    Degraded,
    Skipped,
    Failed,
}

/// Visible health record emitted for every stage/adapter (never omit silently).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageHealth {
    /// Pipeline stage or tool identifier (e.g., `stage0.intake`, `aapt2`).
    pub stage: String,
    /// Execution outcome.
    pub status: StageStatus,
    /// Human-readable message describing outcome or degradation reason.
    #[serde(default)]
    pub message: String,
    /// Optional fix command to install or repair a missing/broken tool.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fix_command: Option<String>,
    /// Execution duration in milliseconds.
    #[serde(default)]
    pub duration_ms: u64,
    /// Whether the result was served from cache.
    #[serde(default)]
    pub cache_hit: bool,
    /// Optional stderr tail captured from a degraded or failed tool invocation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stderr: Option<String>,
}

/// Tri-state CVE check status so reports never show `0` CVEs when intel is offline (WP7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum CveCheckStatus {
    Checked { count: usize },
    NotChecked { reason: String },
    Error { message: String },
}

/// Software Bill of Materials component entry (CycloneDX / Syft).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SbomComponent {
    /// Component name.
    pub name: String,
    /// Component version if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Package URL (purl), if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purl: Option<String>,
    /// Ecosystem (e.g., `maven`, `npm`, `nuget`, `pub`, `native`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ecosystem: Option<String>,
    /// Source file or manifest where the component was discovered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    /// Declared license expression(s).
    #[serde(default)]
    pub licenses: Vec<String>,
    /// Tri-state CVE check status (WP7).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cve_status: Option<CveCheckStatus>,
}

/// Role of a native shared library used for framework-aware hardening analysis (WP2).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NativeLibRole {
    /// Flutter Dart AOT snapshot wrapped in an ELF container (`libapp.so`).
    FlutterAotSnapshot,
    /// Flutter engine runtime (`libflutter.so`).
    FlutterEngine,
    /// Unity IL2CPP runtime or generated binary (`libil2cpp.so`, `libunity.so`).
    UnityIl2Cpp,
    /// React Native / Hermes runtime (`libhermes.so`, `libreactnativejni.so`).
    HermesBytecodeHost,
    /// Known third-party native SDK library.
    ThirdPartySdk {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        version: Option<String>,
    },
    /// First-party app JNI native library.
    FirstPartyJni,
    /// Role could not be determined.
    Unknown,
}

/// ELF/native shared library metadata from `goblin` or LIEF.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeLibInfo {
    /// Relative path inside the archive (e.g., `lib/arm64-v8a/libfoo.so`).
    pub path: String,
    /// ABI directory name (e.g., `arm64-v8a`).
    pub abi: String,
    /// Library filename (e.g., `libfoo.so`).
    pub name: String,
    /// ELF machine architecture (e.g., `AArch64`, `ARM`, `x86_64`).
    #[serde(default)]
    pub arch: String,
    /// File size in bytes.
    #[serde(default)]
    pub size_bytes: u64,
    /// Shared library dependencies (`DT_NEEDED`).
    #[serde(default)]
    pub needed: Vec<String>,
    /// SONAME if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub soname: Option<String>,
    /// Optional binary hardening assessment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checksec: Option<ChecksecResult>,
    /// Framework-aware role resolved for this native library (WP2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<NativeLibRole>,
    /// Whether all `PT_LOAD` segments have `p_align >= 0x4000` (64-bit ABIs only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_size_16k_aligned: Option<bool>,
    /// Whether the uncompressed `.so` entry inside the APK zip is 16 KB aligned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zip_aligned_16k: Option<bool>,
}

/// Binary hardening flags produced by pure-Rust `checksec` (`goblin`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ChecksecResult {
    /// RELRO level (`none`, `partial`, `full`).
    #[serde(default)]
    pub relro: String,
    /// Non-executable stack (`GNU_STACK` without `PF_X`).
    #[serde(default)]
    pub nx: bool,
    /// Position-Independent Executable / shared object.
    #[serde(default)]
    pub pie: bool,
    /// Stack canary symbol detected (`__stack_chk_fail`).
    #[serde(default)]
    pub stack_canary: bool,
    /// `FORTIFY_SOURCE` symbols detected (`*_chk`).
    #[serde(default)]
    pub fortify: bool,
    /// Debug symbols stripped.
    #[serde(default)]
    pub stripped: bool,
    /// Whether `RPATH` or `RUNPATH` is present.
    #[serde(default)]
    pub rpath: bool,
    /// Whether `DT_TEXTREL` is present (text relocations).
    #[serde(default)]
    pub textrel: bool,
}

/// Classification of where a network endpoint string originated (WP4).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum EndpointKind {
    /// Endpoint found in DEX, sources, assets, resources, or Dart snapshot strings.
    #[default]
    RuntimeCandidate,
    /// Endpoint string embedded inside a native `.so` binary (often toolchain/license text).
    EmbeddedText,
}

/// Network endpoint URL or host discovered in source/resources/DEX.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkEndpoint {
    /// Full URL or host string.
    pub url: String,
    /// Extracted scheme (e.g., `https`, `http`, `ws`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheme: Option<String>,
    /// Extracted host if parseable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// Relative file where the endpoint was observed.
    pub file: String,
    /// Optional 1-based line number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    /// Tool that extracted this endpoint.
    pub source: String,
    /// True if using cleartext scheme (`http`, `ws`, `ftp`).
    #[serde(default)]
    pub cleartext: bool,
    /// Classification distinguishing runtime candidates from embedded binary strings (WP4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<EndpointKind>,
    /// Deduplicated ABIs where this native endpoint appeared (WP4).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub abis: Vec<String>,
}

/// Parsed summary of `res/xml/network_security_config.xml` (WP4).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct NetworkSecurityConfigSummary {
    /// Source path relative to extraction root.
    #[serde(default)]
    pub file: String,
    /// `base-config/@cleartextTrafficPermitted`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_cleartext_permitted: Option<bool>,
    /// Whether `base-config` trusts user-installed CA certificates (`src="user"`).
    #[serde(default)]
    pub base_trusts_user_ca: bool,
    /// Whether `debug-overrides` is present.
    #[serde(default)]
    pub has_debug_overrides: bool,
    /// Whether `debug-overrides` trusts user CA certificates.
    #[serde(default)]
    pub debug_trusts_user_ca: bool,
    /// Per-domain NSC rules.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domain_rules: Vec<NscDomainRule>,
}

/// Parsed `<domain-config>` rule from `network_security_config.xml` (WP4).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct NscDomainRule {
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cleartext_permitted: Option<bool>,
    #[serde(default)]
    pub trusts_user_ca: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin_set: Option<NscPinSet>,
}

/// Parsed `<pin-set>` metadata from `network_security_config.xml` (WP4).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct NscPinSet {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expiration: Option<String>,
    #[serde(default)]
    pub pin_count: usize,
    #[serde(default)]
    pub expired: bool,
}

/// Secret/credential candidate extracted by Gitleaks, APKLeaks, or rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretFinding {
    /// Rule or detector identifier (e.g., `aws-access-key`).
    pub rule_id: String,
    /// Human-readable description of the secret type.
    pub description: String,
    /// Redacted preview (never store raw secret values in reports).
    pub redacted_match: String,
    /// Relative file path.
    pub file: String,
    /// Optional 1-based line number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    /// Source tool identifier.
    pub source: String,
    /// Optional Shannon entropy score scaled by 100 (e.g., 450 = 4.50).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entropy_x100: Option<u32>,
}

/// Malicious/suspicious behavior chain from Quark Engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BehaviorChain {
    /// Behavior crime description.
    pub crime: String,
    /// Quark confidence score/label (e.g., `100%`, `80%`).
    pub confidence: String,
    /// Weight/severity label if supplied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score: Option<u32>,
    /// Associated Android permissions.
    #[serde(default)]
    pub permissions: Vec<String>,
    /// API calls participating in the chain.
    #[serde(default)]
    pub api_calls: Vec<String>,
    /// Relative method/class locations where the behavior occurs.
    #[serde(default)]
    pub locations: Vec<String>,
    /// Number of Quark detection stages passed (`0..=5`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stages_passed: Option<u8>,
    /// Caller method (`Lpkg/Class;->method()Desc`) when resolved via call graph.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller: Option<String>,
    /// Canonical capability bucket used to collapse behavior chains.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capability: Option<String>,
}

/// Dataflow taint path from deep analysis (e.g., FlowDroid).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaintPath {
    /// Source API signature.
    pub source: String,
    /// Sink API signature.
    pub sink: String,
    /// Source class/method location.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_location: Option<String>,
    /// Sink class/method location.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sink_location: Option<String>,
    /// Intermediate propagation steps.
    #[serde(default)]
    pub steps: Vec<String>,
}

/// Directed edge in the DEX/application call graph (e.g., from Androguard).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CallEdge {
    /// Caller method descriptor.
    pub caller: String,
    /// Callee method descriptor.
    pub callee: String,
}

/// Metadata describing call graph extraction and any truncation applied.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CallGraphMeta {
    /// Total number of call edges discovered before truncation.
    #[serde(default)]
    pub total_edges: usize,
    /// Number of call edges emitted in the report.
    #[serde(default)]
    pub emitted_edges: usize,
    /// Whether the call graph was truncated.
    #[serde(default)]
    pub truncated: bool,
    /// Strategy used to truncate the call graph (e.g., `security_priority`).
    #[serde(default)]
    pub truncation_strategy: String,
}

/// Security-categorized index of call graph edges.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CallGraphIndex {
    /// Map from security category name to relevant call edges.
    #[serde(default)]
    pub categories: BTreeMap<String, Vec<CallEdge>>,
}
