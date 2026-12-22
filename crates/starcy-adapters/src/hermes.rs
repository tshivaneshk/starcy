//! React Native Hermes bytecode conditional adapter, pure-Rust header inspector,
//! parser, and normalizer.
//!
//! Strictly gated to APKs containing `FrameworkKind::ReactNativeHermes`, `.hbc`
//! files in inventory, or a bundle starting with the Hermes bytecode magic bytes
//! (`c6 1f bc 03`).

use std::collections::BTreeSet;
use std::io::Read;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use regex::Regex;
use starcy_model::{
    compute_finding_id, AppContext, Category, Confidence, Evidence, Finding, FrameworkKind,
    LineRange, NetworkEndpoint, RawOutput, Reachability, Remediation, Requirement, SecretFinding,
    Severity, Standards, Workdir,
};
use tokio::sync::Semaphore;

use crate::adapter::{AdapterError, ToolAdapter};
use crate::runner::{run_command, DiskCache, RunRequest};
use crate::secrets_native::{cleartext_endpoint_to_finding, scan_text, secret_to_finding};

/// 4-byte Hermes bytecode magic prefix (`c6 1f bc 03`).
pub const HERMES_MAGIC_PREFIX: [u8; 4] = [0xc6, 0x1f, 0xbc, 0x03];

/// Full 8-byte Hermes bytecode magic signature.
pub const HERMES_BYTECODE_MAGIC: [u8; 8] = [0xc6, 0x1f, 0xbc, 0x03, 0xc1, 0x03, 0x19, 0x1f];

/// Maximum number of bytes scanned for printable ASCII strings in pure-Rust fallback.
const MAX_STRING_SCAN_BYTES: usize = 8 * 1024 * 1024;

/// Maximum number of printable strings retained from a single bundle scan.
const MAX_EXTRACTED_STRINGS: usize = 20_000;

/// Result of the pure-Rust Hermes bytecode header & string inspector.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HermesBundleInfo {
    /// True when the input starts with the Hermes magic bytes (`c6 1f bc 03`).
    pub is_hermes: bool,
    /// Hermes bytecode format version (`u32` LE at offset 8).
    pub bytecode_version: Option<u32>,
    /// Declared bundle file length (`u32` LE at offset 32).
    pub file_length: Option<u32>,
    /// Declared function count (`u32` LE at offset 40).
    pub function_count: Option<u32>,
    /// Declared string table entry count (`u32` LE at offset 52).
    pub string_count: Option<u32>,
    /// Extracted printable string count.
    pub extracted_strings_count: usize,
    /// Network endpoints discovered inside extracted bundle strings.
    pub endpoints: Vec<NetworkEndpoint>,
    /// Masked secret candidates discovered inside extracted bundle strings.
    pub secrets: Vec<SecretFinding>,
}

/// Parsed summary from either `hermes-dec`/`hbc-decompiler` output or pure-Rust inspection.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HermesSummary {
    /// Hermes bytecode format version, if known.
    pub bytecode_version: Option<u32>,
    /// Number of declared functions, if known.
    pub function_count: Option<u32>,
    /// Function names extracted from disassembly/decompilation output.
    pub function_hints: Vec<String>,
    /// Network endpoints discovered in the bundle.
    pub endpoints: Vec<NetworkEndpoint>,
    /// Masked secret candidates discovered in the bundle.
    pub secrets: Vec<SecretFinding>,
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset + 4)?;
    let arr: [u8; 4] = slice.try_into().ok()?;
    Some(u32::from_le_bytes(arr))
}

fn function_hint_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"Function<([A-Za-z0-9_$]{2,80})>").ok())
        .as_ref()
}

/// Returns `true` when `bytes` begins with the 4-byte Hermes bytecode magic prefix.
pub fn has_hermes_magic(bytes: &[u8]) -> bool {
    bytes
        .get(..HERMES_MAGIC_PREFIX.len())
        .is_some_and(|prefix| prefix == HERMES_MAGIC_PREFIX)
}

/// Pure-Rust Hermes bytecode header & printable string inspector.
///
/// Extracts bytecode version, declared table counts, network endpoints, and
/// masked secrets without requiring any external binary.
pub fn inspect_hermes_bundle(bytes: &[u8]) -> HermesBundleInfo {
    if !has_hermes_magic(bytes) {
        return HermesBundleInfo::default();
    }

    let bytecode_version = read_u32_le(bytes, 8);
    let file_length = read_u32_le(bytes, 32);
    let function_count = read_u32_le(bytes, 40);
    let string_count = read_u32_le(bytes, 52);

    let scan_slice = bytes.get(..MAX_STRING_SCAN_BYTES).unwrap_or(bytes);

    let mut extracted = Vec::new();
    let mut current = Vec::new();
    for &b in scan_slice {
        if (0x20..=0x7e).contains(&b) {
            current.push(b);
        } else {
            if current.len() >= 6 {
                if let Ok(s) = std::str::from_utf8(&current) {
                    extracted.push(s.to_string());
                    if extracted.len() >= MAX_EXTRACTED_STRINGS {
                        break;
                    }
                }
            }
            current.clear();
        }
    }
    if current.len() >= 6 && extracted.len() < MAX_EXTRACTED_STRINGS {
        if let Ok(s) = std::str::from_utf8(&current) {
            extracted.push(s.to_string());
        }
    }

    let joined = extracted.join("\n");
    let scan = scan_text(&joined, "assets/index.android.bundle", "hermes");

    HermesBundleInfo {
        is_hermes: true,
        bytecode_version,
        file_length,
        function_count,
        string_count,
        extracted_strings_count: extracted.len(),
        endpoints: scan.endpoints,
        secrets: scan.secrets,
    }
}

/// Parses textual output from `hermes-dec` / `hbc-decompiler` into a [`HermesSummary`].
pub fn parse_hermes_output(text: &str) -> HermesSummary {
    let mut function_hints = BTreeSet::new();
    if let Some(re) = function_hint_re() {
        for caps in re.captures_iter(text) {
            if let Some(name) = caps.get(1) {
                function_hints.insert(name.as_str().to_string());
            }
        }
    }
    let scan = scan_text(text, "assets/index.android.bundle", "hermes");

    HermesSummary {
        bytecode_version: None,
        function_count: None,
        function_hints: function_hints.into_iter().collect(),
        endpoints: scan.endpoints,
        secrets: scan.secrets,
    }
}

/// Normalizes a [`HermesSummary`] into canonical [`Finding`] records.
pub fn normalize_hermes(summary: &HermesSummary) -> Vec<Finding> {
    let mut findings = Vec::new();

    for ep in &summary.endpoints {
        if ep.cleartext {
            let mut finding = cleartext_endpoint_to_finding(ep, "hermes");
            if !finding.sources.iter().any(|s| s == "hermes") {
                finding.sources.push("hermes".into());
            }
            if !finding.tags.iter().any(|t| t == "react-native") {
                finding.tags.push("react-native".into());
            }
            findings.push(finding);
        }
    }

    for secret in &summary.secrets {
        let mut finding = secret_to_finding(secret, "hermes");
        if !finding.sources.iter().any(|s| s == "hermes") {
            finding.sources.push("hermes".into());
        }
        if !finding.tags.iter().any(|t| t == "react-native") {
            finding.tags.push("react-native".into());
        }
        findings.push(finding);
    }

    if summary.bytecode_version.is_some()
        || !summary.endpoints.is_empty()
        || !summary.function_hints.is_empty()
    {
        let rule_id = "hermes.bytecode_detected";
        let file = "assets/index.android.bundle";
        let ver_str = summary
            .bytecode_version
            .map(|v| v.to_string())
            .unwrap_or_else(|| "unknown".into());
        let snippet = format!(
            "hermes_version={ver_str}; functions={}; urls={}",
            summary
                .function_count
                .map(|c| c.to_string())
                .unwrap_or_else(|| summary.function_hints.len().to_string()),
            summary.endpoints.len()
        );
        let id = compute_finding_id(rule_id, file, None, &snippet);
        findings.push(Finding {
            id,
            rule_id: rule_id.into(),
            title: format!("React Native Hermes bytecode bundle (version {ver_str})"),
            category: Category::Native,
            severity: Severity::Info,
            confidence: Confidence::High,
            summary: format!(
                "Hermes bytecode bundle inspected (version {ver_str}): {} endpoint(s) and {} masked secret candidate(s) extracted.",
                summary.endpoints.len(),
                summary.secrets.len()
            ),
            impact: "Informational: Hermes bytecode can be disassembled and string-extracted without the original JavaScript source.".into(),
            evidence: vec![Evidence {
                file: file.into(),
                line_range: Some(LineRange::single(1)),
                snippet,
                tool: "hermes".into(),
                jadx_link: None,
                symbol: summary.function_hints.first().cloned(),
            }],
            remediation: Remediation {
                summary: "Do not embed API secrets, private keys, or sensitive internal endpoints in client-side React Native bundles.".into(),
                severity_justification: "Informational finding noting Hermes bytecode inspection results.".into(),
                code_fix: None,
                effort: "low".into(),
                references: Vec::new(),
            },
            standards: Standards {
                masvs: vec!["MASVS-RESILIENCE-3".into()],
                mastg: Vec::new(),
                cwe: Vec::new(),
                cvss_score: None,
                cvss_vector: None,
            },
            cves: Vec::new(),
            reachability: Reachability::default(),
            sources: vec!["hermes".into()],
            tags: vec!["react-native".into(), "hermes".into()],
            occurrences: Vec::new(),
            origin: Default::default(),
            origin_reason: String::new(),
        });
    }

    findings
}

fn is_hbc_path(path: &str) -> bool {
    path.replace('\\', "/")
        .to_ascii_lowercase()
        .ends_with(".hbc")
}

fn is_bundle_path(path: &str) -> bool {
    let lower = path.replace('\\', "/").to_ascii_lowercase();
    lower.ends_with("index.android.bundle")
        || (lower.starts_with("assets/") && lower.ends_with(".bundle"))
}

fn file_has_hermes_magic(path: &std::path::Path) -> bool {
    let Ok(mut file) = std::fs::File::open(path) else {
        return false;
    };
    let mut header = [0u8; 4];
    let Ok(n) = file.read(&mut header) else {
        return false;
    };
    n == 4 && header == HERMES_MAGIC_PREFIX
}

/// Conditional React Native Hermes bytecode adapter.
pub struct HermesAdapter {
    binary: PathBuf,
    timeout: Duration,
    semaphore: Arc<Semaphore>,
    cache: Option<DiskCache>,
}

impl HermesAdapter {
    /// Creates a new `HermesAdapter` defaulting to `hbc-decompiler` with pure-Rust fallback.
    pub fn new(semaphore: Arc<Semaphore>, cache: Option<DiskCache>) -> Self {
        Self {
            binary: PathBuf::from("hbc-decompiler"),
            timeout: Duration::from_secs(180),
            semaphore,
            cache,
        }
    }

    /// Overrides the external decompiler binary path.
    pub fn with_binary(mut self, binary: PathBuf) -> Self {
        self.binary = binary;
        self
    }

    /// Overrides the hard execution timeout.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    fn find_bundle_file(ctx: &AppContext) -> Option<PathBuf> {
        let extracted = ctx.extracted_dir.as_ref()?;
        for entry in &ctx.inventory {
            if is_hbc_path(&entry.path) || is_bundle_path(&entry.path) {
                let candidate = extracted.join(&entry.path);
                if candidate.is_file() && file_has_hermes_magic(&candidate) {
                    return Some(candidate);
                }
            }
        }
        None
    }
}

#[async_trait]
impl ToolAdapter for HermesAdapter {
    fn id(&self) -> &'static str {
        "hermes"
    }

    fn requires(&self) -> Vec<Requirement> {
        vec![Requirement::Binary {
            name: "hbc-decompiler".into(),
        }]
    }

    fn applies(&self, ctx: &AppContext) -> bool {
        if ctx
            .metadata
            .frameworks
            .contains(&FrameworkKind::ReactNativeHermes)
        {
            return true;
        }
        if ctx.inventory.iter().any(|entry| is_hbc_path(&entry.path)) {
            return true;
        }
        Self::find_bundle_file(ctx).is_some()
    }

    async fn run(&self, ctx: &AppContext, out: &Workdir) -> Result<RawOutput, AdapterError> {
        let Some(bundle_path) = Self::find_bundle_file(ctx) else {
            return Ok(RawOutput {
                tool_id: self.id().into(),
                exit_code: Some(0),
                stdout: String::new(),
                stderr: "no Hermes bytecode bundle found in extracted directory".into(),
                output_files: Vec::new(),
                duration_ms: 0,
                cache_hit: false,
            });
        };

        let out_file = out.child("hermes_disasm.js");
        let req = RunRequest {
            tool_id: self.id().into(),
            executable: self.binary.clone(),
            args: vec![
                bundle_path.clone().into_os_string(),
                out_file.clone().into_os_string(),
            ],
            cwd: Some(out.root.clone()),
            timeout: self.timeout,
            tool_version: "unknown".into(),
            input_sha256: ctx.hashes.sha256.clone(),
            permits: 1,
        };

        match run_command(&req, Some(&self.semaphore), self.cache.as_ref()).await {
            Ok(mut raw) => {
                if out_file.is_file() {
                    raw.output_files.push(out_file);
                }
                Ok(raw)
            }
            Err(_) => {
                let bytes = std::fs::read(&bundle_path)?;
                let info = inspect_hermes_bundle(&bytes);
                let json = serde_json::json!({
                    "is_hermes": info.is_hermes,
                    "bytecode_version": info.bytecode_version,
                    "file_length": info.file_length,
                    "function_count": info.function_count,
                    "string_count": info.string_count,
                    "extracted_strings_count": info.extracted_strings_count,
                    "endpoints": info.endpoints,
                    "secrets": info.secrets,
                });
                Ok(RawOutput {
                    tool_id: self.id().into(),
                    exit_code: Some(0),
                    stdout: serde_json::to_string(&json)?,
                    stderr: "fallback: pure-Rust Hermes bytecode inspector".into(),
                    output_files: Vec::new(),
                    duration_ms: 0,
                    cache_hit: false,
                })
            }
        }
    }

    fn normalize(&self, raw: RawOutput) -> Vec<Finding> {
        // Check if stdout is JSON produced by the pure-Rust fallback inspector.
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(raw.stdout.trim()) {
            if val.get("is_hermes").and_then(|v| v.as_bool()).is_some() {
                let bytecode_version = val
                    .get("bytecode_version")
                    .and_then(|v| v.as_u64())
                    .and_then(|v| u32::try_from(v).ok());
                let function_count = val
                    .get("function_count")
                    .and_then(|v| v.as_u64())
                    .and_then(|v| u32::try_from(v).ok());
                let endpoints: Vec<NetworkEndpoint> = val
                    .get("endpoints")
                    .cloned()
                    .and_then(|v| serde_json::from_value(v).ok())
                    .unwrap_or_default();
                let secrets: Vec<SecretFinding> = val
                    .get("secrets")
                    .cloned()
                    .and_then(|v| serde_json::from_value(v).ok())
                    .unwrap_or_default();
                return normalize_hermes(&HermesSummary {
                    bytecode_version,
                    function_count,
                    function_hints: Vec::new(),
                    endpoints,
                    secrets,
                });
            }
        }

        let mut text = String::new();
        for path in &raw.output_files {
            if let Ok(content) = std::fs::read_to_string(path) {
                text.push_str(&content);
                text.push('\n');
            }
        }
        if text.is_empty() {
            text = raw.stdout;
        }
        let summary = parse_hermes_output(&text);
        normalize_hermes(&summary)
    }

    fn timeout(&self) -> Duration {
        self.timeout
    }
}
