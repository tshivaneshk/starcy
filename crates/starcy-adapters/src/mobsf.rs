//! Optional MobSF REST API client and normalizer.
//!
//! **License boundary:** MobSF is GPL-3.0. Starcy never embeds or copies MobSF
//! source code or rules. It interacts exclusively with a separate MobSF server
//! over HTTP via its documented REST API (`/api/v1/upload`, `/api/v1/scan`,
//! `/api/v1/report_json`).
//!
//! **Security invariants:**
//! - The API key is read strictly from `MOBSF_API_KEY` (never logged, never
//!   included in `Debug`, and never written to reports).
//! - Non-loopback URLs require explicit opt-in (`allow_remote = true`).
//! - Results are cached on disk by APK SHA-256 to avoid redundant uploads.
//! - Heuristic hits (secrets, behavior rules) remain low-confidence candidates
//!   until corroborated by another tool or dynamic verification.
//! - Framework context (e.g., Flutter Dart AOT) adjusts severity with an
//!   explicit written reason rather than blindly copying MobSF severities.

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use reqwest::{header, Client, Url};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use starcy_model::{
    compute_finding_id, Category, Confidence, Evidence, Finding, FrameworkKind, Origin,
    Reachability, Remediation, Severity, Standards,
};

use crate::adapter::AdapterError;

/// Default local Docker MobSF endpoint.
pub const DEFAULT_MOBSF_URL: &str = "http://127.0.0.1:8000";

/// Pinned MobSF container image tag verified with this client.
pub const PINNED_MOBSF_IMAGE: &str = "opensecurity/mobile-security-framework-mobsf:v4.4.0";

/// Configuration for connecting to a standalone MobSF REST API instance.
#[derive(Clone)]
pub struct MobsfConfig {
    /// Base URL of the MobSF instance (defaults to loopback Docker instance).
    pub base_url: String,
    /// API key read from `MOBSF_API_KEY`. Redacted in `Debug` output.
    api_key: String,
    /// Explicit opt-in required to send an APK to a non-loopback host.
    pub allow_remote: bool,
    /// HTTP request timeout.
    pub timeout: Duration,
    /// Maximum retry attempts on transient errors.
    pub max_retries: u32,
    /// Optional disk cache directory keyed by APK SHA-256.
    pub cache_dir: Option<PathBuf>,
}

impl fmt::Debug for MobsfConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MobsfConfig")
            .field("base_url", &self.base_url)
            .field("api_key", &"<redacted>")
            .field("allow_remote", &self.allow_remote)
            .field("timeout", &self.timeout)
            .field("max_retries", &self.max_retries)
            .field("cache_dir", &self.cache_dir)
            .finish()
    }
}

impl MobsfConfig {
    /// Builds a configuration using `MOBSF_API_KEY` from the environment.
    pub fn from_env(base_url: Option<String>, allow_remote: bool) -> Result<Self, AdapterError> {
        let api_key = std::env::var("MOBSF_API_KEY")
            .map(|k| k.trim().to_string())
            .unwrap_or_default();
        if api_key.is_empty() {
            return Err(AdapterError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "MOBSF_API_KEY environment variable is not set",
            )));
        }
        let url = base_url.unwrap_or_else(|| DEFAULT_MOBSF_URL.to_string());
        validate_mobsf_url(&url, allow_remote)?;
        Ok(Self {
            base_url: url.trim_end_matches('/').to_string(),
            api_key,
            allow_remote,
            timeout: Duration::from_secs(300),
            max_retries: 2,
            cache_dir: None,
        })
    }

    /// Creates a config with an explicit API key (for unit tests only).
    pub fn with_api_key(
        base_url: &str,
        api_key: &str,
        allow_remote: bool,
    ) -> Result<Self, AdapterError> {
        validate_mobsf_url(base_url, allow_remote)?;
        Ok(Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            api_key: api_key.to_string(),
            allow_remote,
            timeout: Duration::from_secs(300),
            max_retries: 2,
            cache_dir: None,
        })
    }

    /// Enables SHA-256 disk caching for fetched MobSF JSON reports.
    pub fn with_cache_dir(mut self, dir: PathBuf) -> Self {
        self.cache_dir = Some(dir);
        self
    }
}

/// Validates that `url` is well-formed and loopback-only unless `allow_remote` is true.
pub fn validate_mobsf_url(raw: &str, allow_remote: bool) -> Result<Url, AdapterError> {
    let parsed = Url::parse(raw.trim()).map_err(|e| AdapterError::ParseError {
        tool: "mobsf".to_string(),
        message: format!("invalid --mobsf-url: {e}"),
    })?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(AdapterError::ParseError {
            tool: "mobsf".to_string(),
            message: "MobSF URL must use http:// or https://".to_string(),
        });
    }
    let host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
    let is_loopback =
        host == "localhost" || host == "127.0.0.1" || host == "::1" || host == "[::1]";
    if !is_loopback && !allow_remote {
        return Err(AdapterError::ParseError {
            tool: "mobsf".to_string(),
            message: format!(
                "refusing to upload APK to non-loopback MobSF host '{host}' without explicit --allow-remote-mobsf opt-in"
            ),
        });
    }
    Ok(parsed)
}

/// Result returned from a MobSF scan or cache hit.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MobsfScanOutput {
    pub report_json: Value,
    pub cache_hit: bool,
    pub md5: Option<String>,
}

/// HTTP REST client for a separate MobSF instance.
pub struct MobsfClient {
    config: MobsfConfig,
    http: Client,
}

impl MobsfClient {
    /// Builds a new client after validating endpoint safety.
    pub fn new(config: MobsfConfig) -> Result<Self, AdapterError> {
        validate_mobsf_url(&config.base_url, config.allow_remote)?;
        let http = Client::builder()
            .timeout(config.timeout)
            .build()
            .map_err(|e| AdapterError::ParseError {
                tool: "mobsf".to_string(),
                message: format!("failed to build HTTP client: {e}"),
            })?;
        Ok(Self { config, http })
    }

    fn cache_path(&self, sha256: &str) -> Option<PathBuf> {
        let dir = self.config.cache_dir.as_ref()?;
        let safe_hash: String = sha256.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        if safe_hash.len() < 16 {
            return None;
        }
        Some(dir.join(format!("mobsf_{safe_hash}.json")))
    }

    /// Uploads, scans, and fetches the MobSF JSON report for `apk_path`, using
    /// the SHA-256 disk cache when available.
    pub async fn scan_apk(
        &self,
        apk_path: &Path,
        apk_sha256: &str,
    ) -> Result<MobsfScanOutput, AdapterError> {
        if let Some(cp) = self.cache_path(apk_sha256) {
            if cp.is_file() {
                let bytes = std::fs::read(&cp)?;
                if let Ok(json) = serde_json::from_slice::<Value>(&bytes) {
                    let md5 = json
                        .get("md5")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned);
                    return Ok(MobsfScanOutput {
                        report_json: json,
                        cache_hit: true,
                        md5,
                    });
                }
            }
        }

        let apk_bytes = std::fs::read(apk_path)?;
        let filename = apk_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("app.apk");
        let upload_json = self.upload_with_retry(filename, &apk_bytes).await?;
        let hash = upload_json
            .get("hash")
            .and_then(Value::as_str)
            .ok_or_else(|| AdapterError::ParseError {
                tool: "mobsf".to_string(),
                message: "MobSF /api/v1/upload response missing 'hash' field".to_string(),
            })?
            .to_string();

        self.post_form_with_retry("/api/v1/scan", &[("hash", hash.as_str())])
            .await?;
        let report_json = self
            .post_form_with_retry("/api/v1/report_json", &[("hash", hash.as_str())])
            .await?;

        if let Some(cp) = self.cache_path(apk_sha256) {
            if let Some(parent) = cp.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            if let Ok(serialized) = serde_json::to_vec(&report_json) {
                let _ = std::fs::write(&cp, serialized);
            }
        }

        Ok(MobsfScanOutput {
            report_json,
            cache_hit: false,
            md5: Some(hash),
        })
    }

    async fn upload_with_retry(&self, filename: &str, bytes: &[u8]) -> Result<Value, AdapterError> {
        let boundary = "----StarcyMobsfBoundary7MA4YWxkTrZu0gW";
        let mut body = Vec::with_capacity(bytes.len() + 256);
        let header_part = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{}\"\r\nContent-Type: application/octet-stream\r\n\r\n",
            filename.replace(['"', '\r', '\n'], "_")
        );
        body.extend_from_slice(header_part.as_bytes());
        body.extend_from_slice(bytes);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

        let url = format!("{}/api/v1/upload", self.config.base_url);
        let content_type = format!("multipart/form-data; boundary={boundary}");

        let mut last_err = String::new();
        for attempt in 0..=self.config.max_retries {
            let res = self
                .http
                .post(&url)
                .header(header::AUTHORIZATION, &self.config.api_key)
                .header(header::CONTENT_TYPE, &content_type)
                .body(body.clone())
                .send()
                .await;
            match res {
                Ok(resp) if resp.status().is_success() => {
                    return resp
                        .json::<Value>()
                        .await
                        .map_err(|e| AdapterError::ParseError {
                            tool: "mobsf".to_string(),
                            message: format!("invalid JSON from /api/v1/upload: {e}"),
                        });
                }
                Ok(resp) => {
                    last_err = format!("HTTP {} from /api/v1/upload", resp.status());
                }
                Err(e) => {
                    last_err = format!("request error on /api/v1/upload: {e}");
                }
            }
            if attempt < self.config.max_retries {
                tokio::time::sleep(Duration::from_millis(500 * (attempt as u64 + 1))).await;
            }
        }
        Err(AdapterError::ParseError {
            tool: "mobsf".to_string(),
            message: last_err,
        })
    }

    async fn post_form_with_retry(
        &self,
        path: &str,
        params: &[(&str, &str)],
    ) -> Result<Value, AdapterError> {
        let url = format!("{}{path}", self.config.base_url);
        let encoded = params
            .iter()
            .map(|(k, v)| format!("{}={}", url_encode(k), url_encode(v)))
            .collect::<Vec<_>>()
            .join("&");

        let mut last_err = String::new();
        for attempt in 0..=self.config.max_retries {
            let res = self
                .http
                .post(&url)
                .header(header::AUTHORIZATION, &self.config.api_key)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(encoded.clone())
                .send()
                .await;
            match res {
                Ok(resp) if resp.status().is_success() => {
                    return resp
                        .json::<Value>()
                        .await
                        .map_err(|e| AdapterError::ParseError {
                            tool: "mobsf".to_string(),
                            message: format!("invalid JSON from {path}: {e}"),
                        });
                }
                Ok(resp) => {
                    last_err = format!("HTTP {} from {path}", resp.status());
                }
                Err(e) => {
                    last_err = format!("request error on {path}: {e}");
                }
            }
            if attempt < self.config.max_retries {
                tokio::time::sleep(Duration::from_millis(500 * (attempt as u64 + 1))).await;
            }
        }
        Err(AdapterError::ParseError {
            tool: "mobsf".to_string(),
            message: last_err,
        })
    }
}

fn url_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Maps a MobSF severity string into Starcy's [`Severity`].
pub fn map_mobsf_severity(raw: &str) -> Severity {
    match raw.trim().to_ascii_lowercase().as_str() {
        "critical" => Severity::Critical,
        "high" => Severity::High,
        "warning" | "medium" => Severity::Medium,
        "low" => Severity::Low,
        "info" | "secure" | "good" | "hotspot" => Severity::Info,
        _ => Severity::Info,
    }
}

/// Normalizes a MobSF JSON report into Starcy [`Finding`] records with
/// provenance, framework-aware severity adjustment, and candidate marking
/// for heuristic hits.
pub fn normalize_mobsf_report(report: &Value, frameworks: &[FrameworkKind]) -> Vec<Finding> {
    let is_flutter = frameworks.contains(&FrameworkKind::Flutter);
    let mut findings = Vec::new();

    // 1. Manifest analysis findings.
    if let Some(items) = report
        .get("manifest_analysis")
        .and_then(|m| m.get("manifest_findings"))
        .and_then(Value::as_array)
    {
        for item in items {
            let orig_sev = item
                .get("severity")
                .and_then(Value::as_str)
                .unwrap_or("info");
            if orig_sev.eq_ignore_ascii_case("info") {
                continue;
            }
            let title = item
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or("MobSF manifest finding")
                .to_string();
            let desc = item
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let rule_id = format!(
                "mobsf.manifest.{}",
                item.get("rule")
                    .and_then(Value::as_str)
                    .unwrap_or("generic")
            );
            let sev = map_mobsf_severity(orig_sev);
            findings.push(make_mobsf_finding(
                &rule_id,
                title,
                Category::Manifest,
                sev,
                Confidence::Medium,
                desc,
                "AndroidManifest.xml",
                orig_sev,
                "Normalized directly from MobSF manifest_analysis.",
                false,
            ));
        }
    }

    // 2. Code analysis findings (keep heuristic hits as candidates).
    if let Some(code_map) = report
        .get("code_analysis")
        .and_then(|c| c.get("findings"))
        .and_then(Value::as_object)
    {
        for (rule_key, entry) in code_map {
            let meta = entry.get("metadata");
            let orig_sev = meta
                .and_then(|m| m.get("severity"))
                .and_then(Value::as_str)
                .unwrap_or("info");
            let desc = meta
                .and_then(|m| m.get("description"))
                .and_then(Value::as_str)
                .unwrap_or(rule_key)
                .to_string();
            let files: Vec<String> = entry
                .get("files")
                .and_then(Value::as_object)
                .map(|m| m.keys().cloned().collect())
                .unwrap_or_default();
            let first_file = files
                .first()
                .cloned()
                .unwrap_or_else(|| "classes.dex".to_string());
            let is_heuristic = rule_key.contains("hardcoded")
                || rule_key.contains("secret")
                || rule_key.contains("root")
                || rule_key.contains("log");
            let mut sev = map_mobsf_severity(orig_sev);
            let mut reason = format!("MobSF original severity: {orig_sev}.");
            if is_heuristic && sev > Severity::Low {
                sev = Severity::Low;
                reason.push_str(
                    " Heuristic pattern match kept as low-confidence candidate until corroborated.",
                );
            }
            let conf = if is_heuristic {
                Confidence::Low
            } else {
                Confidence::Medium
            };
            findings.push(make_mobsf_finding(
                &format!("mobsf.code.{rule_key}"),
                desc.clone(),
                Category::CodeQuality,
                sev,
                conf,
                desc,
                &first_file,
                orig_sev,
                &reason,
                is_heuristic,
            ));
        }
    }

    // 3. Binary analysis (framework-aware: adjust Dart AOT libapp.so stack canary / RELRO / FORTIFY).
    if let Some(bins) = report.get("binary_analysis").and_then(Value::as_array) {
        for bin in bins {
            let name = bin
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("native.so");
            let is_flutter_aot = is_flutter && name.to_ascii_lowercase().ends_with("libapp.so");
            for (flag, label) in [
                ("relro", "RELRO"),
                ("stack", "Stack canary"),
                ("fortify", "FORTIFY"),
            ] {
                let sev_raw = bin
                    .get(flag)
                    .and_then(|v| v.get("severity"))
                    .and_then(Value::as_str)
                    .unwrap_or("info");
                if sev_raw.eq_ignore_ascii_case("info")
                    || sev_raw.eq_ignore_ascii_case("secure")
                    || sev_raw.eq_ignore_ascii_case("good")
                {
                    continue;
                }
                let mut sev = map_mobsf_severity(sev_raw);
                let mut reason = format!("MobSF original severity: {sev_raw}.");
                if is_flutter_aot {
                    sev = Severity::Info;
                    reason.push_str(
                        " Downgraded for Flutter Dart AOT snapshot (libapp.so does not use standard C/C++ stack canaries, RELRO, or glibc FORTIFY).",
                    );
                }
                findings.push(make_mobsf_finding(
                    &format!("mobsf.binary.{flag}"),
                    format!("MobSF {label} notice in {name}"),
                    Category::Native,
                    sev,
                    Confidence::Medium,
                    format!("MobSF reported {label} severity '{sev_raw}' for {name}."),
                    name,
                    sev_raw,
                    &reason,
                    false,
                ));
            }
        }
    }

    findings
}

#[allow(clippy::too_many_arguments)]
fn make_mobsf_finding(
    rule_id: &str,
    title: String,
    category: Category,
    severity: Severity,
    confidence: Confidence,
    summary: String,
    file: &str,
    original_severity: &str,
    justification: &str,
    is_candidate: bool,
) -> Finding {
    let mut tags = vec![
        "mobsf".to_string(),
        format!("mobsf_severity:{}", original_severity.to_ascii_lowercase()),
    ];
    if is_candidate {
        tags.push("candidate".to_string());
    }
    Finding {
        id: compute_finding_id(rule_id, file, None, &title),
        rule_id: rule_id.to_string(),
        title,
        category,
        severity,
        confidence,
        summary,
        impact: String::new(),
        evidence: vec![Evidence {
            file: file.to_string(),
            line_range: None,
            snippet: String::new(),
            tool: "mobsf".to_string(),
            jadx_link: None,
            symbol: None,
        }],
        remediation: Remediation {
            summary: String::new(),
            severity_justification: justification.to_string(),
            code_fix: None,
            effort: "medium".to_string(),
            references: Vec::new(),
        },
        standards: Standards::default(),
        cves: Vec::new(),
        reachability: Reachability::default(),
        sources: vec!["mobsf".to_string()],
        tags,
        occurrences: Vec::new(),
        origin: Origin::Unknown,
        origin_reason: "External MobSF REST API finding (provenance preserved).".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn rejects_remote_url_without_opt_in() {
        assert!(validate_mobsf_url("http://127.0.0.1:8000", false).is_ok());
        assert!(validate_mobsf_url("http://localhost:8000", false).is_ok());
        assert!(validate_mobsf_url("https://mobsf.example.org", false).is_err());
        assert!(validate_mobsf_url("https://mobsf.example.org", true).is_ok());
    }

    #[test]
    fn api_key_is_redacted_in_debug() {
        let Ok(cfg) = MobsfConfig::with_api_key("http://127.0.0.1:8000", "super-secret-key", false)
        else {
            panic!("config should build");
        };
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("super-secret-key"));
        assert!(dbg.contains("<redacted>"));
    }

    #[test]
    fn normalizer_adjusts_flutter_libapp_and_marks_heuristics_as_candidates() {
        let raw = json!({
            "code_analysis": {
                "findings": {
                    "android_hardcoded": {
                        "metadata": { "severity": "warning", "description": "Possible hardcoded secret" },
                        "files": { "a/b.java": "1" }
                    }
                }
            },
            "binary_analysis": [
                {
                    "name": "lib/arm64-v8a/libapp.so",
                    "stack": { "severity": "high" },
                    "relro": { "severity": "high" },
                    "fortify": { "severity": "warning" }
                }
            ]
        });
        let findings = normalize_mobsf_report(&raw, &[FrameworkKind::Flutter]);
        assert_eq!(findings.len(), 4);

        let Some(hc) = findings
            .iter()
            .find(|f| f.rule_id == "mobsf.code.android_hardcoded")
        else {
            panic!("hardcoded finding missing");
        };
        assert_eq!(hc.severity, Severity::Low);
        assert_eq!(hc.confidence, Confidence::Low);
        assert!(hc.tags.iter().any(|t| t == "candidate"));
        assert!(hc.tags.iter().any(|t| t == "mobsf_severity:warning"));

        for f in findings
            .iter()
            .filter(|f| f.rule_id.starts_with("mobsf.binary."))
        {
            assert_eq!(f.severity, Severity::Info);
            assert!(f
                .remediation
                .severity_justification
                .contains("Flutter Dart AOT"));
        }
    }
}
