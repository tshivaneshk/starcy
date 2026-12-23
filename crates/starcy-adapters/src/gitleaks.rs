//! `gitleaks` JSON report parser, normalizer, and [`ToolAdapter`] implementation.
//!
//! Raw secret values are masked immediately via [`mask_secret`] and are never
//! emitted in findings, titles, summaries, evidence snippets, or logs.

use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde::Deserialize;
use starcy_model::{AppContext, Finding, RawOutput, Requirement, SecretFinding, Workdir};
use tokio::sync::Semaphore;
use tracing::warn;

use crate::adapter::{AdapterError, ToolAdapter};
use crate::runner::{run_command, DiskCache, RunRequest};
use crate::secrets_native::{mask_secret, secret_to_finding, shannon_entropy_x100};

#[derive(Debug, Deserialize)]
struct GitleaksEntry {
    #[serde(rename = "RuleID", default)]
    rule_id: String,
    #[serde(rename = "Description", default)]
    description: String,
    #[serde(rename = "File", default)]
    file: String,
    #[serde(rename = "StartLine", default)]
    start_line: Option<u32>,
    #[serde(rename = "Match", default)]
    raw_match: String,
    #[serde(rename = "Secret", default)]
    secret: String,
    #[serde(rename = "Entropy", default)]
    entropy: Option<f64>,
}

/// Parses a `gitleaks` JSON report into masked [`SecretFinding`] records.
///
/// Empty stdout or `"null"` is treated as zero findings.
pub fn parse_gitleaks(json_output: &str) -> Result<Vec<SecretFinding>, AdapterError> {
    let trimmed = json_output.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(Vec::new());
    }

    let entries: Vec<GitleaksEntry> =
        serde_json::from_str(trimmed).map_err(|e| AdapterError::ParseError {
            tool: "gitleaks".into(),
            message: e.to_string(),
        })?;

    let mut secrets: Vec<SecretFinding> = entries
        .into_iter()
        .filter_map(|entry| {
            let candidate = if !entry.secret.is_empty() {
                &entry.secret
            } else {
                &entry.raw_match
            };
            if candidate.eq_ignore_ascii_case("REDACTED")
                || crate::secrets_native::is_placeholder_credential(candidate)
            {
                return None;
            }
            let masked = mask_secret(candidate);
            let entropy_x100 = entry
                .entropy
                .map(|e| (e.max(0.0) * 100.0).round() as u32)
                .or_else(|| {
                    if candidate.is_empty() {
                        None
                    } else {
                        Some(shannon_entropy_x100(candidate))
                    }
                });
            let rule_id = if entry.rule_id.trim().is_empty() {
                "generic-secret".to_string()
            } else {
                entry.rule_id.trim().to_string()
            };
            let description = if entry.description.trim().is_empty() {
                rule_id.clone()
            } else {
                entry.description.trim().to_string()
            };
            let file = entry.file.replace('\\', "/");

            Some(SecretFinding {
                rule_id,
                description,
                redacted_match: masked,
                file,
                line: entry.start_line.filter(|&l| l > 0),
                source: "gitleaks".into(),
                entropy_x100,
            })
        })
        .collect();

    secrets.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.redacted_match.cmp(&b.redacted_match))
    });
    Ok(secrets)
}

/// Normalizes masked [`SecretFinding`] records from Gitleaks into canonical
/// evidence-backed [`Finding`] values.
pub fn normalize_gitleaks(secrets: &[SecretFinding], tool_id: &str) -> Vec<Finding> {
    secrets
        .iter()
        .map(|s| secret_to_finding(s, tool_id))
        .collect()
}

/// Stage 3a adapter wrapping `gitleaks detect --no-git`.
#[derive(Debug, Clone)]
pub struct GitleaksAdapter {
    executable: PathBuf,
    tool_version: String,
    timeout: Duration,
    cache: Option<DiskCache>,
    semaphore: Option<Arc<Semaphore>>,
}

impl GitleaksAdapter {
    /// Creates an adapter pointing to `executable`.
    pub fn new(executable: PathBuf) -> Self {
        Self {
            executable,
            tool_version: "unknown".into(),
            timeout: Duration::from_secs(180),
            cache: None,
            semaphore: None,
        }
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
        ctx.jadx_dir
            .clone()
            .or_else(|| ctx.apktool_dir.clone())
            .or_else(|| ctx.extracted_dir.clone())
    }
}

#[async_trait]
impl ToolAdapter for GitleaksAdapter {
    fn id(&self) -> &'static str {
        "gitleaks"
    }

    fn requires(&self) -> Vec<Requirement> {
        vec![Requirement::Binary {
            name: "gitleaks".into(),
        }]
    }

    fn applies(&self, ctx: &AppContext) -> bool {
        Self::scan_target(ctx).is_some()
    }

    async fn run(&self, ctx: &AppContext, out: &Workdir) -> Result<RawOutput, AdapterError> {
        let target = Self::scan_target(ctx).ok_or_else(|| AdapterError::ParseError {
            tool: self.id().into(),
            message: "no extracted or decompiled directory available for gitleaks".into(),
        })?;
        std::fs::create_dir_all(&out.root)?;
        let report_path = out.child("gitleaks.json");

        let req = RunRequest {
            tool_id: self.id().into(),
            executable: self.executable.clone(),
            args: vec![
                OsString::from("detect"),
                OsString::from("--no-git"),
                OsString::from("--source"),
                target.as_os_str().to_os_string(),
                OsString::from("--report-format"),
                OsString::from("json"),
                OsString::from("--report-path"),
                report_path.as_os_str().to_os_string(),
                OsString::from("--exit-code"),
                OsString::from("0"),
            ],
            cwd: Some(out.root.clone()),
            timeout: self.timeout,
            tool_version: self.tool_version.clone(),
            input_sha256: ctx.hashes.sha256.clone(),
            permits: 1,
        };

        let mut raw = run_command(&req, self.semaphore.as_deref(), self.cache.as_ref()).await?;
        if report_path.is_file() {
            if let Ok(json_text) = std::fs::read_to_string(&report_path) {
                raw.stdout = json_text;
            }
            // Delete gitleaks.json immediately after parsing so raw values never stay on disk.
            let _ = std::fs::remove_file(&report_path);
        }
        Ok(raw)
    }

    fn normalize(&self, raw: RawOutput) -> Vec<Finding> {
        match parse_gitleaks(&raw.stdout) {
            Ok(secrets) => normalize_gitleaks(&secrets, self.id()),
            Err(err) => {
                warn!(tool = self.id(), error = %err, "failed to parse gitleaks output");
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

    const SAMPLE_GITLEAKS: &str = r#"[
  {
    "RuleID": "aws-access-token",
    "Description": "AWS Access Key",
    "StartLine": 42,
    "Match": "AKIAIOSFODNN7EXAMPLE",
    "Secret": "AKIAIOSFODNN7EXAMPLE",
    "File": "sources\\com\\example\\Config.java",
    "Entropy": 3.87
  },
  {
    "RuleID": "generic-api-key",
    "Description": "Generic API Key",
    "StartLine": 10,
    "Match": "api_key=sk_test_fake_1234567890",
    "Secret": "sk_test_fake_1234567890",
    "File": "res/values/strings.xml",
    "Entropy": 4.12
  }
]"#;

    #[test]
    fn parses_gitleaks_and_masks_raw_secrets() -> Result<(), AdapterError> {
        let secrets = parse_gitleaks(SAMPLE_GITLEAKS)?;
        assert_eq!(secrets.len(), 2);
        assert_eq!(secrets[0].file, "res/values/strings.xml");
        assert_eq!(secrets[0].line, Some(10));
        assert!(!secrets[0]
            .redacted_match
            .contains("sk_test_fake_1234567890"));
        assert_eq!(secrets[0].entropy_x100, Some(412));

        assert_eq!(secrets[1].file, "sources/com/example/Config.java");
        assert_eq!(secrets[1].line, Some(42));
        assert!(!secrets[1].redacted_match.contains("AKIAIOSFODNN7EXAMPLE"));
        assert_eq!(secrets[1].entropy_x100, Some(387));
        Ok(())
    }

    #[test]
    fn normalizes_gitleaks_without_leaking_raw_values() -> Result<(), AdapterError> {
        let secrets = parse_gitleaks(SAMPLE_GITLEAKS)?;
        let findings = normalize_gitleaks(&secrets, "gitleaks");
        assert_eq!(findings.len(), 2);
        for f in &findings {
            assert!(!f.title.contains("AKIAIOSFODNN7EXAMPLE"));
            assert!(!f.summary.contains("AKIAIOSFODNN7EXAMPLE"));
            assert!(!f.evidence[0].snippet.contains("AKIAIOSFODNN7EXAMPLE"));
            assert!(!f.title.contains("sk_test_fake_1234567890"));
            assert!(!f.summary.contains("sk_test_fake_1234567890"));
        }
        Ok(())
    }

    #[test]
    fn handles_empty_and_null_gitleaks_output() -> Result<(), AdapterError> {
        assert!(parse_gitleaks("")?.is_empty());
        assert!(parse_gitleaks("null")?.is_empty());
        assert!(parse_gitleaks("[]")?.is_empty());
        Ok(())
    }
}
