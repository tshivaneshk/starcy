//! `semgrep` JSON report parser, normalizer, and [`ToolAdapter`] implementation.

use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use regex::Regex;
use serde::Deserialize;
use starcy_model::{
    compute_finding_id, AppContext, Category, CodeSnippetFix, Confidence, Evidence, Finding,
    LineRange, RawOutput, Reachability, Remediation, Requirement, Severity, Standards, Workdir,
};
use tokio::sync::Semaphore;
use tracing::warn;

use crate::adapter::{AdapterError, ToolAdapter};
use crate::runner::{run_command, DiskCache, RunRequest};

/// Normalized intermediate record parsed from a single `semgrep --json` hit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemgrepResult {
    /// Semgrep rule identifier (`check_id`).
    pub rule_id: String,
    /// Forward-slash relative file path.
    pub file: String,
    /// 1-based start line.
    pub start_line: u32,
    /// 1-based end line (inclusive).
    pub end_line: u32,
    /// Rule message / summary.
    pub message: String,
    /// Raw severity string from Semgrep (`ERROR`, `WARNING`, `INFO`, ...).
    pub severity: String,
    /// Extracted code snippet (`extra.lines`).
    pub snippet: String,
    /// Optional suggested replacement code (`extra.fix`).
    pub fix: Option<String>,
    /// Category string from rule metadata, if present.
    pub category: Option<String>,
    /// CWE identifiers extracted from rule metadata.
    pub cwe: Vec<String>,
    /// OWASP MASVS identifiers extracted from rule metadata.
    pub masvs: Vec<String>,
    /// OWASP MASTG identifiers extracted from rule metadata.
    pub mastg: Vec<String>,
    /// Reference URLs extracted from rule metadata.
    pub references: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct SemgrepReport {
    #[serde(default)]
    results: Vec<SemgrepRawResult>,
}

#[derive(Debug, Deserialize)]
struct SemgrepRawResult {
    #[serde(default)]
    check_id: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    start: SemgrepPosition,
    #[serde(default)]
    end: SemgrepPosition,
    #[serde(default)]
    extra: SemgrepExtra,
}

#[derive(Debug, Default, Deserialize)]
struct SemgrepPosition {
    #[serde(default)]
    line: u32,
}

#[derive(Debug, Default, Deserialize)]
struct SemgrepExtra {
    #[serde(default)]
    message: String,
    #[serde(default)]
    severity: String,
    #[serde(default)]
    lines: String,
    #[serde(default)]
    fix: Option<String>,
    #[serde(default)]
    metadata: serde_json::Value,
}

fn string_or_array(value: Option<&serde_json::Value>) -> Vec<String> {
    let Some(val) = value else {
        return Vec::new();
    };
    match val {
        serde_json::Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Vec::new()
            } else {
                vec![trimmed.to_string()]
            }
        }
        serde_json::Value::Array(items) => items
            .iter()
            .filter_map(|item| item.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect(),
        _ => Vec::new(),
    }
}

fn map_severity(raw: &str) -> Severity {
    match raw.trim().to_ascii_uppercase().as_str() {
        "CRITICAL" => Severity::Critical,
        "ERROR" | "HIGH" => Severity::High,
        "WARNING" | "MEDIUM" => Severity::Medium,
        "LOW" => Severity::Low,
        _ => Severity::Info,
    }
}

fn map_category(explicit: Option<&str>, rule_id: &str) -> Category {
    let probe = explicit
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(rule_id)
        .to_ascii_lowercase();
    if probe.contains("manifest") || probe.contains("debuggable") || probe.contains("backup") {
        Category::Manifest
    } else if probe.contains("crypto")
        || probe.contains("cipher")
        || probe.contains("ecb")
        || probe.contains("random")
        || probe.contains("iv")
        || probe.contains("hash")
    {
        Category::Crypto
    } else if probe.contains("network")
        || probe.contains("tls")
        || probe.contains("ssl")
        || probe.contains("trust")
        || probe.contains("hostname")
        || probe.contains("cleartext")
        || probe.contains("http")
    {
        Category::Network
    } else if probe.contains("storage")
        || probe.contains("sqlite")
        || probe.contains("world")
        || probe.contains("file")
        || probe.contains("shared_pref")
        || probe.contains("path_traversal")
    {
        Category::Storage
    } else if probe.contains("secret")
        || probe.contains("key")
        || probe.contains("token")
        || probe.contains("password")
    {
        Category::Secrets
    } else if probe.contains("webview")
        || probe.contains("intent")
        || probe.contains("pending")
        || probe.contains("provider")
        || probe.contains("component")
        || probe.contains("exported")
    {
        Category::Components
    } else if probe.contains("native") || probe.contains("jni") {
        Category::Native
    } else if probe.contains("malware") || probe.contains("exec") {
        Category::Malware
    } else if probe.contains("privacy") || probe.contains("log") || probe.contains("pii") {
        Category::Privacy
    } else if probe.contains("supply") || probe.contains("dependency") {
        Category::SupplyChain
    } else {
        Category::CodeQuality
    }
}

fn infer_language(file: &str) -> String {
    let lower = file.to_ascii_lowercase();
    if lower.ends_with(".kt") || lower.ends_with(".kts") {
        "kotlin".into()
    } else if lower.ends_with(".xml") {
        "xml".into()
    } else if lower.ends_with(".smali") {
        "smali".into()
    } else {
        "java".into()
    }
}

/// Parses `semgrep --json` output into sorted [`SemgrepResult`] records.
///
/// Empty stdout or `"null"` is treated as zero findings.
pub fn parse_semgrep(json_output: &str) -> Result<Vec<SemgrepResult>, AdapterError> {
    let trimmed = json_output.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(Vec::new());
    }

    let report: SemgrepReport =
        serde_json::from_str(trimmed).map_err(|e| AdapterError::ParseError {
            tool: "semgrep".into(),
            message: e.to_string(),
        })?;

    let mut results: Vec<SemgrepResult> = report
        .results
        .into_iter()
        .map(|raw| {
            let meta = raw.extra.metadata.as_object();
            let category = meta
                .and_then(|m| m.get("category"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned);
            let cwe = string_or_array(meta.and_then(|m| m.get("cwe")));
            let mut masvs = string_or_array(meta.and_then(|m| m.get("masvs")));
            if masvs.is_empty() {
                masvs = string_or_array(meta.and_then(|m| m.get("owasp-masvs")));
            }
            let mastg = string_or_array(meta.and_then(|m| m.get("mastg")));
            let references = string_or_array(meta.and_then(|m| m.get("references")));
            let file = raw.path.replace('\\', "/");
            let start_line = raw.start.line.max(1);
            let end_line = raw.end.line.max(start_line);
            let fix = raw.extra.fix.filter(|f| !f.trim().is_empty());

            let raw_lines = raw.extra.lines.trim();
            let snippet =
                if raw_lines.eq_ignore_ascii_case("requires login") || raw_lines.is_empty() {
                    read_source_lines(&raw.path, start_line, end_line)
                        .unwrap_or_else(|| raw_lines.to_string())
                } else {
                    raw_lines.to_string()
                };

            SemgrepResult {
                rule_id: raw.check_id.trim().to_string(),
                file,
                start_line,
                end_line,
                message: raw.extra.message.trim().to_string(),
                severity: raw.extra.severity.trim().to_string(),
                snippet,
                fix,
                category,
                cwe,
                masvs,
                mastg,
                references,
            }
        })
        .collect();

    results.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.start_line.cmp(&b.start_line))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });
    Ok(results)
}

fn read_source_lines(path: &str, start_line: u32, end_line: u32) -> Option<String> {
    let content = std::fs::read_to_string(path).ok()?;
    let start = start_line.max(1) as usize;
    let end = end_line.max(start_line).min(start_line.saturating_add(20)) as usize;
    let extracted: Vec<&str> = content
        .lines()
        .enumerate()
        .filter_map(|(idx, line)| {
            let lineno = idx + 1;
            if lineno >= start && lineno <= end {
                Some(line)
            } else {
                None
            }
        })
        .collect();
    if extracted.is_empty() {
        None
    } else {
        Some(extracted.join("\n").trim().to_string())
    }
}

/// Normalizes [`SemgrepResult`] records into canonical evidence-backed [`Finding`] values.
pub fn normalize_semgrep(results: &[SemgrepResult], tool_id: &str) -> Vec<Finding> {
    results
        .iter()
        .map(|res| {
            let line_range = LineRange::new(res.start_line, res.end_line);
            let rule_id = if res.rule_id.is_empty() {
                "semgrep.unknown".to_string()
            } else {
                res.rule_id
                    .rsplit('.')
                    .next()
                    .unwrap_or(&res.rule_id)
                    .to_string()
            };
            let severity = map_severity(&res.severity);
            let category = map_category(res.category.as_deref(), &res.rule_id);
            let id = compute_finding_id(&rule_id, &res.file, Some(line_range), &res.snippet);
            let short_rule = rule_id.as_str();
            let title = format!("{short_rule} in {} ({})", res.file, line_range.start);
            let summary = if res.message.is_empty() {
                format!("Semgrep rule {rule_id} matched {}", res.file)
            } else {
                res.message.clone()
            };
            let raw_snippet = res.snippet.clone();
            let should_mask = category == Category::Secrets || {
                let lr = rule_id.to_ascii_lowercase();
                lr.contains("hardcoded-key")
                    || lr.contains("static-iv")
                    || lr.contains("secret")
                    || lr.contains("password")
                    || lr.contains("token")
                    || lr.contains("api-key")
            };
            let snippet = if should_mask {
                mask_semgrep_snippet(&raw_snippet)
            } else {
                raw_snippet
            };
            let code_fix = res.fix.as_ref().map(|after| CodeSnippetFix {
                language: infer_language(&res.file),
                before: snippet.clone(),
                after: after.clone(),
            });

            Finding {
                id,
                rule_id: rule_id.clone(),
                title,
                category,
                severity,
                confidence: Confidence::High,
                summary: summary.clone(),
                impact: format!("Static analysis rule {rule_id} flagged insecure code pattern."),
                evidence: vec![Evidence {
                    file: res.file.clone(),
                    line_range: Some(line_range),
                    snippet,
                    tool: tool_id.to_string(),
                    jadx_link: None,
                    symbol: Some(rule_id),
                }],
                remediation: Remediation {
                    summary,
                    severity_justification: format!(
                        "Semgrep reported severity '{}'.",
                        if res.severity.is_empty() {
                            "INFO"
                        } else {
                            &res.severity
                        }
                    ),
                    code_fix,
                    effort: "medium".into(),
                    references: res.references.clone(),
                },
                standards: Standards {
                    masvs: res.masvs.clone(),
                    mastg: res.mastg.clone(),
                    cwe: res.cwe.clone(),
                    cvss_score: None,
                    cvss_vector: None,
                },
                cves: Vec::new(),
                reachability: Reachability::default(),
                sources: vec![tool_id.to_string()],
                tags: vec!["sast".into(), "semgrep".into()],
                occurrences: Vec::new(),
                origin: Default::default(),
                origin_reason: String::new(),
            }
        })
        .collect()
}

fn mask_semgrep_snippet(snippet: &str) -> String {
    static QUOTED_RE: OnceLock<Option<Regex>> = OnceLock::new();
    if let Some(re) = QUOTED_RE
        .get_or_init(|| Regex::new(r#""([^"\\]{6,})""#).ok())
        .as_ref()
    {
        re.replace_all(snippet, |caps: &regex::Captures<'_>| {
            let val = &caps[1];
            let chars: Vec<char> = val.chars().collect();
            let prefix: String = chars.iter().take(2).collect();
            format!("\"{prefix}**** (len={})\"", chars.len())
        })
        .into_owned()
    } else {
        snippet.to_string()
    }
}

/// Stage 3 adapter wrapping `semgrep --json` over decompiled Java/Kotlin sources.
#[derive(Debug, Clone)]
pub struct SemgrepAdapter {
    executable: PathBuf,
    configs: Vec<PathBuf>,
    excludes: Vec<String>,
    jobs: Option<usize>,
    fast_mode: bool,
    tool_version: String,
    timeout: Duration,
    cache: Option<DiskCache>,
    semaphore: Option<Arc<Semaphore>>,
}

impl SemgrepAdapter {
    /// Creates an adapter pointing to `executable`.
    pub fn new(executable: PathBuf) -> Self {
        Self {
            executable,
            configs: Vec::new(),
            excludes: Vec::new(),
            jobs: None,
            fast_mode: false,
            tool_version: "unknown".into(),
            timeout: Duration::from_secs(300),
            cache: None,
            semaphore: None,
        }
    }

    /// Adds path globs/prefixes to exclude from Semgrep traversal (e.g. bundled SDKs).
    pub fn with_excludes(mut self, excludes: Vec<String>) -> Self {
        self.excludes = excludes;
        self
    }

    /// Sets parallel worker job count passed via `--jobs`.
    pub fn with_jobs(mut self, jobs: usize) -> Self {
        self.jobs = Some(jobs.max(1));
        self
    }

    /// Enables fast-profile limits (`--max-target-bytes`, `--timeout`, no registry checks).
    pub fn with_fast_mode(mut self, fast: bool) -> Self {
        self.fast_mode = fast;
        self
    }

    /// Adds a Semgrep rule config path or directory.
    pub fn with_config(mut self, config: PathBuf) -> Self {
        self.configs.push(config);
        self
    }

    /// Replaces the configured Semgrep rule paths.
    pub fn with_configs(mut self, configs: Vec<PathBuf>) -> Self {
        self.configs = configs;
        self
    }

    /// Configures tool version for cache keying.
    pub fn with_version(mut self, version: impl Into<String>) -> Self {
        self.tool_version = version.into();
        self
    }

    /// Configures the hard execution timeout.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Configures an optional content-addressed disk cache.
    pub fn with_cache(mut self, cache: DiskCache) -> Self {
        self.cache = Some(cache);
        self
    }

    /// Configures an optional shared concurrency semaphore.
    pub fn with_semaphore(mut self, semaphore: Arc<Semaphore>) -> Self {
        self.semaphore = Some(semaphore);
        self
    }

    fn scan_target(ctx: &AppContext) -> Option<PathBuf> {
        ctx.jadx_dir.clone().or_else(|| ctx.apktool_dir.clone())
    }
}

#[async_trait]
impl ToolAdapter for SemgrepAdapter {
    fn id(&self) -> &'static str {
        "semgrep"
    }

    fn requires(&self) -> Vec<Requirement> {
        vec![Requirement::Binary {
            name: "semgrep".into(),
        }]
    }

    fn applies(&self, ctx: &AppContext) -> bool {
        Self::scan_target(ctx).is_some()
    }

    async fn run(&self, ctx: &AppContext, out: &Workdir) -> Result<RawOutput, AdapterError> {
        let target = Self::scan_target(ctx).ok_or_else(|| AdapterError::ParseError {
            tool: self.id().into(),
            message: "no decompiled directory available for semgrep".into(),
        })?;
        std::fs::create_dir_all(&out.root)?;

        let mut args = vec![
            OsString::from("--json"),
            OsString::from("--quiet"),
            OsString::from("--no-git-ignore"),
            OsString::from("--metrics=off"),
            OsString::from("--disable-version-check"),
        ];
        if let Some(jobs) = self.jobs {
            args.push(OsString::from("--jobs"));
            args.push(OsString::from(jobs.to_string()));
        }
        if self.fast_mode {
            args.push(OsString::from("--max-target-bytes"));
            args.push(OsString::from("1000000"));
            args.push(OsString::from("--timeout"));
            args.push(OsString::from("15"));
        }
        for ex in &self.excludes {
            args.push(OsString::from("--exclude"));
            args.push(OsString::from(ex));
        }
        for cfg in &self.configs {
            args.push(OsString::from("--config"));
            args.push(cfg.as_os_str().to_os_string());
        }
        args.push(target.as_os_str().to_os_string());

        let req = RunRequest {
            tool_id: self.id().into(),
            executable: self.executable.clone(),
            args,
            cwd: Some(out.root.clone()),
            timeout: self.timeout,
            tool_version: self.tool_version.clone(),
            input_sha256: ctx.hashes.sha256.clone(),
            permits: 1,
        };

        run_command(&req, self.semaphore.as_deref(), self.cache.as_ref()).await
    }

    fn normalize(&self, raw: RawOutput) -> Vec<Finding> {
        match parse_semgrep(&raw.stdout) {
            Ok(results) => normalize_semgrep(&results, self.id()),
            Err(err) => {
                warn!(tool = self.id(), error = %err, "failed to parse semgrep output");
                Vec::new()
            }
        }
    }

    fn timeout(&self) -> Duration {
        self.timeout
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_SEMGREP: &str = r#"{
  "version": "1.90.0",
  "results": [
    {
      "check_id": "starcy.android.crypto.ecb-mode",
      "path": "sources\\com\\example\\CryptoHelper.java",
      "start": { "line": 24, "col": 9 },
      "end": { "line": 24, "col": 48 },
      "extra": {
        "message": "AES cipher uses insecure ECB mode in CryptoHelper.",
        "severity": "ERROR",
        "lines": "Cipher.getInstance(\"AES/ECB/PKCS5Padding\");",
        "fix": "Cipher.getInstance(\"AES/GCM/NoPadding\");",
        "metadata": {
          "category": "crypto",
          "cwe": ["CWE-327"],
          "masvs": ["MASVS-CRYPTO-1"],
          "mastg": ["MASTG-TEST-0014"],
          "references": ["https://mas.owasp.org/MASVS/"]
        }
      }
    },
    {
      "check_id": "starcy.android.network.cleartext-http",
      "path": "sources/com/example/ApiClient.kt",
      "start": { "line": 12, "col": 5 },
      "end": { "line": 13, "col": 20 },
      "extra": {
        "message": "Cleartext HTTP endpoint detected.",
        "severity": "WARNING",
        "lines": "val url = \"http://example.invalid/api\"",
        "metadata": {
          "cwe": "CWE-319",
          "owasp-masvs": "MASVS-NETWORK-1"
        }
      }
    }
  ]
}"#;

    #[test]
    fn parses_and_normalizes_semgrep_results() -> Result<(), AdapterError> {
        let parsed = parse_semgrep(SAMPLE_SEMGREP)?;
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].file, "sources/com/example/ApiClient.kt");
        assert_eq!(parsed[0].start_line, 12);
        assert_eq!(parsed[0].end_line, 13);
        assert_eq!(parsed[0].cwe, vec!["CWE-319"]);
        assert_eq!(parsed[0].masvs, vec!["MASVS-NETWORK-1"]);

        assert_eq!(parsed[1].file, "sources/com/example/CryptoHelper.java");
        assert_eq!(parsed[1].start_line, 24);
        assert_eq!(parsed[1].cwe, vec!["CWE-327"]);
        assert_eq!(parsed[1].masvs, vec!["MASVS-CRYPTO-1"]);
        assert_eq!(parsed[1].mastg, vec!["MASTG-TEST-0014"]);
        assert!(parsed[1].fix.is_some());

        let findings = normalize_semgrep(&parsed, "semgrep");
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].category, Category::Network);
        assert_eq!(findings[0].severity, Severity::Medium);
        assert_eq!(findings[1].category, Category::Crypto);
        assert_eq!(findings[1].severity, Severity::High);
        assert_eq!(
            findings[1]
                .remediation
                .code_fix
                .as_ref()
                .map(|c| c.language.as_str()),
            Some("java")
        );
        Ok(())
    }

    #[test]
    fn replaces_requires_login_with_actual_file_lines() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::TempDir::new()?;
        let src = dir.path().join("Sample.java");
        std::fs::write(
            &src,
            "class Sample {\n    String x = \"ok\";\n    MessageDigest.getInstance(\"MD5\");\n}\n",
        )?;
        let json = serde_json::json!({
            "results": [{
                "check_id": "rules.semgrep.android-md5",
                "path": src.to_string_lossy(),
                "start": { "line": 3, "col": 5 },
                "end": { "line": 3, "col": 38 },
                "extra": {
                    "message": "MD5 used",
                    "severity": "WARNING",
                    "lines": "requires login"
                }
            }]
        })
        .to_string();
        let parsed = parse_semgrep(&json)?;
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].snippet, "MessageDigest.getInstance(\"MD5\");");
        Ok(())
    }

    #[test]
    fn handles_empty_and_null_semgrep_output() -> Result<(), AdapterError> {
        assert!(parse_semgrep("")?.is_empty());
        assert!(parse_semgrep("null")?.is_empty());
        assert!(parse_semgrep(r#"{"results":[]}"#)?.is_empty());
        Ok(())
    }
}
