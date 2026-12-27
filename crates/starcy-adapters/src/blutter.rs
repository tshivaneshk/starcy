//! Flutter / Dart AOT (`blutter`) conditional adapter, parser, and normalizer.
//!
//! Strictly gated to Flutter APKs containing `FrameworkKind::Flutter` or a
//! `libapp.so` binary in the archive inventory.

use std::collections::BTreeSet;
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

/// Parsed summary extracted from Blutter Dart AOT outputs (`pp.txt` / `objs.txt`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlutterSummary {
    /// Detected Dart SDK/runtime version hint, if present in output.
    pub dart_version: Option<String>,
    /// Unique printable strings extracted from the object pool.
    pub strings: Vec<String>,
    /// Network endpoints discovered inside Dart AOT strings.
    pub urls: Vec<NetworkEndpoint>,
    /// Masked secret candidates discovered inside Dart AOT strings.
    pub secrets: Vec<SecretFinding>,
    /// Package, library, or class hints (`package:...`, class names).
    pub class_hints: Vec<String>,
}

fn dart_version_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)dart(?:\s+version)?[\s:=]+([0-9]+\.[0-9]+\.[0-9]+)").ok())
        .as_ref()
}

fn package_hint_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bpackage:([A-Za-z0-9_]+/[A-Za-z0-9_./\-]+\.dart)\b").ok())
        .as_ref()
}

fn class_hint_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?:^|[\s\[])(?:class|Obj|Type)\]?\s*:?\s*([A-Z][A-Za-z0-9_]{2,64})\b").ok()
    })
    .as_ref()
}

fn quoted_string_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#""([^"\r\n]{4,512})""#).ok())
        .as_ref()
}

/// Extracts a `Dart version: X.Y.Z` string from arbitrary Blutter text or stdout.
pub fn extract_dart_version(text: &str) -> Option<String> {
    let re = dart_version_re()?;
    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r').trim();
        if let Some(caps) = re.captures(line) {
            if let Some(ver) = caps.get(1) {
                return Some(ver.as_str().to_string());
            }
        }
    }
    None
}

/// Returns `true` when `path` refers to a Flutter AOT `libapp.so` binary.
pub fn is_flutter_libapp(path: &str) -> bool {
    let normalized = path.replace('\\', "/").to_ascii_lowercase();
    normalized == "libapp.so" || normalized.ends_with("/libapp.so")
}

/// Parses Blutter `pp.txt` and `objs.txt` text outputs into a [`BlutterSummary`].
pub fn parse_blutter_output(pp_text: &str, objs_text: &str) -> BlutterSummary {
    let mut dart_version = None;
    let mut string_set = BTreeSet::new();
    let mut hint_set = BTreeSet::new();

    for source_text in [pp_text, objs_text] {
        for raw_line in source_text.lines() {
            let line = raw_line.trim_end_matches('\r').trim();
            if line.is_empty() {
                continue;
            }
            if dart_version.is_none() {
                if let Some(re) = dart_version_re() {
                    if let Some(caps) = re.captures(line) {
                        if let Some(ver) = caps.get(1) {
                            dart_version = Some(ver.as_str().to_string());
                        }
                    }
                }
            }
            if let Some(re) = quoted_string_re() {
                for caps in re.captures_iter(line) {
                    if let Some(val) = caps.get(1) {
                        string_set.insert(val.as_str().to_string());
                    }
                }
            }
            if let Some(re) = package_hint_re() {
                for caps in re.captures_iter(line) {
                    if let Some(val) = caps.get(1) {
                        hint_set.insert(format!("package:{}", val.as_str()));
                    }
                }
            }
            if let Some(re) = class_hint_re() {
                for caps in re.captures_iter(line) {
                    if let Some(val) = caps.get(1) {
                        hint_set.insert(val.as_str().to_string());
                    }
                }
            }
        }
    }

    let pp_scan = scan_text(pp_text, "blutter/pp.txt", "blutter");
    let objs_scan = scan_text(objs_text, "blutter/objs.txt", "blutter");

    let mut seen_urls = BTreeSet::new();
    let mut urls = Vec::new();
    for ep in pp_scan.endpoints.into_iter().chain(objs_scan.endpoints) {
        if seen_urls.insert((ep.url.clone(), ep.file.clone(), ep.line)) {
            urls.push(ep);
        }
    }

    let mut seen_secrets = BTreeSet::new();
    let mut secrets = Vec::new();
    for sec in pp_scan.secrets.into_iter().chain(objs_scan.secrets) {
        if seen_secrets.insert((
            sec.rule_id.clone(),
            sec.redacted_match.clone(),
            sec.file.clone(),
        )) {
            secrets.push(sec);
        }
    }

    BlutterSummary {
        dart_version,
        strings: string_set.into_iter().collect(),
        urls,
        secrets,
        class_hints: hint_set.into_iter().collect(),
    }
}

/// Normalizes a [`BlutterSummary`] into canonical [`Finding`] records.
pub fn normalize_blutter(summary: &BlutterSummary) -> Vec<Finding> {
    let mut findings = Vec::new();

    for ep in &summary.urls {
        if ep.cleartext {
            let mut finding = cleartext_endpoint_to_finding(ep, "blutter");
            if !finding.sources.iter().any(|s| s == "blutter") {
                finding.sources.push("blutter".into());
            }
            if !finding.tags.iter().any(|t| t == "flutter") {
                finding.tags.push("flutter".into());
            }
            findings.push(finding);
        }
    }

    for secret in &summary.secrets {
        let mut finding = secret_to_finding(secret, "blutter");
        if !finding.sources.iter().any(|s| s == "blutter") {
            finding.sources.push("blutter".into());
        }
        if !finding.tags.iter().any(|t| t == "flutter") {
            finding.tags.push("flutter".into());
        }
        findings.push(finding);
    }

    if !summary.urls.is_empty() || !summary.class_hints.is_empty() || summary.dart_version.is_some()
    {
        let rule_id = "blutter.dart_aot_inventory";
        let file = "lib/arm64-v8a/libapp.so";
        let ver_label = summary.dart_version.as_deref().unwrap_or("unknown");
        let snippet = format!(
            "dart_version={ver_label}; urls={}; class_hints={}; strings={}",
            summary.urls.len(),
            summary.class_hints.len(),
            summary.strings.len()
        );
        let title = match summary.dart_version.as_deref() {
            Some(ver) => format!("Flutter Dart AOT snapshot analyzed (Dart {ver})"),
            None => "Flutter Dart AOT snapshot analyzed (libapp.so)".into(),
        };
        let id = compute_finding_id(rule_id, file, None, &snippet);
        findings.push(Finding {
            id,
            rule_id: rule_id.into(),
            title,
            category: Category::Native,
            severity: Severity::Info,
            confidence: Confidence::High,
            summary: format!(
                "Blutter extracted {} string(s), {} URL(s), and {} Dart class/package hint(s) from libapp.so.",
                summary.strings.len(),
                summary.urls.len(),
                summary.class_hints.len()
            ),
            impact: "Informational: Dart AOT symbols, endpoints, and strings expand the visible attack surface for review.".into(),
            evidence: vec![Evidence {
                file: file.into(),
                line_range: Some(LineRange::single(1)),
                snippet,
                tool: "blutter".into(),
                jadx_link: None,
                symbol: summary.class_hints.first().cloned(),
            }],
            remediation: Remediation {
                summary: "Ensure no sensitive endpoints, credentials, or internal debug helpers are embedded in Dart AOT snapshots.".into(),
                severity_justification: "Informational inventory finding produced for Flutter Dart AOT binaries.".into(),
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
            sources: vec!["blutter".into()],
            tags: vec!["flutter".into(), "dart-aot".into()],
            occurrences: Vec::new(),
            origin: Default::default(),
            origin_reason: String::new(),
        });
    }

    findings
}

/// Conditional Flutter/Dart AOT adapter invoking `blutter`.
pub struct BlutterAdapter {
    binary: PathBuf,
    timeout: Duration,
    semaphore: Arc<Semaphore>,
    #[allow(dead_code)]
    cache: Option<DiskCache>,
}

impl BlutterAdapter {
    /// Creates a new `BlutterAdapter` using default binary name `"blutter"`.
    pub fn new(semaphore: Arc<Semaphore>, cache: Option<DiskCache>) -> Self {
        Self {
            binary: PathBuf::from("blutter"),
            timeout: Duration::from_secs(300),
            semaphore,
            cache,
        }
    }

    /// Overrides the executable path.
    pub fn with_binary(mut self, binary: PathBuf) -> Self {
        self.binary = binary;
        self
    }

    /// Overrides the hard execution timeout.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

#[async_trait]
impl ToolAdapter for BlutterAdapter {
    fn id(&self) -> &'static str {
        "blutter"
    }

    fn requires(&self) -> Vec<Requirement> {
        vec![Requirement::Binary {
            name: "blutter".into(),
        }]
    }

    fn applies(&self, ctx: &AppContext) -> bool {
        if ctx.metadata.frameworks.contains(&FrameworkKind::Flutter) {
            return true;
        }
        ctx.inventory
            .iter()
            .any(|entry| is_flutter_libapp(&entry.path))
    }

    async fn run(&self, ctx: &AppContext, out: &Workdir) -> Result<RawOutput, AdapterError> {
        let base_dir = ctx.extracted_dir.as_deref().unwrap_or(&ctx.workdir);
        let lib_dir = ctx
            .inventory
            .iter()
            .filter(|e| is_flutter_libapp(&e.path))
            .filter_map(|e| {
                let norm = e.path.replace('\\', "/");
                norm.rsplit_once('/').map(|(d, _)| d.to_string())
            })
            .min_by_key(|d| if d.ends_with("arm64-v8a") { 0 } else { 1 })
            .map(|rel| base_dir.join(rel))
            .unwrap_or_else(|| base_dir.join("lib").join("arm64-v8a"));
        let out_dir = out.child("blutter_out");
        // Upstream Blutter is a Python script that builds itself for each Dart version.
        let mut args = vec![lib_dir.into_os_string(), out_dir.clone().into_os_string()];
        let is_script = self
            .binary
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("py"));
        let executable = if is_script {
            // The run changes folder, so a relative tools/ path would not resolve.
            args.insert(0, std::path::absolute(&self.binary)?.into_os_string());
            PathBuf::from(if cfg!(windows) { "python" } else { "python3" })
        } else {
            self.binary.clone()
        };
        let req = RunRequest {
            tool_id: self.id().into(),
            executable,
            args,
            cwd: Some(out.root.clone()),
            timeout: self.timeout,
            tool_version: "unknown".into(),
            input_sha256: ctx.hashes.sha256.clone(),
            permits: 1,
        };
        // Blutter writes its output tree to a positional directory; do not cache without saving files.
        let mut raw = run_command(&req, Some(&self.semaphore), None).await?;
        for name in ["pp.txt", "objs.txt"] {
            let candidate = out_dir.join(name);
            if candidate.is_file() {
                raw.output_files.push(candidate);
            }
        }
        Ok(raw)
    }

    fn normalize(&self, raw: RawOutput) -> Vec<Finding> {
        let mut pp_text = String::new();
        let mut objs_text = String::new();

        for path in &raw.output_files {
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                if name.eq_ignore_ascii_case("pp.txt") {
                    if let Ok(content) = std::fs::read_to_string(path) {
                        pp_text = content;
                    }
                } else if name.eq_ignore_ascii_case("objs.txt") {
                    if let Ok(content) = std::fs::read_to_string(path) {
                        objs_text = content;
                    }
                }
            }
        }

        let mut dart_from_stdout = None;
        if pp_text.is_empty() && objs_text.is_empty() {
            pp_text = raw.stdout;
        } else {
            dart_from_stdout = extract_dart_version(&raw.stdout);
        }

        let mut summary = parse_blutter_output(&pp_text, &objs_text);
        if summary.dart_version.is_none() {
            summary.dart_version = dart_from_stdout;
        }
        normalize_blutter(&summary)
    }

    fn timeout(&self) -> Duration {
        self.timeout
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_dart_version_from_stdout() {
        assert_eq!(
            extract_dart_version("Initializing...\nDart version: 3.14.0 (stable)\nDone.\n")
                .as_deref(),
            Some("3.14.0")
        );
        assert_eq!(extract_dart_version("No version here"), None);
    }
}
