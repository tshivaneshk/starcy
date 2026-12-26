//! `apkleaks` JSON report parser, normalizer, and [`ToolAdapter`] implementation.
//!
//! Secret matches are always masked via [`mask_secret`] and never exposed raw.
//! URL/link entries are normalized into [`NetworkEndpoint`] records.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde::Deserialize;
use starcy_model::{
    AppContext, Finding, InputFormat, NetworkEndpoint, RawOutput, Requirement, SecretFinding,
    Workdir,
};
use tokio::sync::Semaphore;
use tracing::warn;

use crate::adapter::{AdapterError, ToolAdapter};
use crate::runner::{DiskCache, RunRequest};
use crate::secrets_native::{
    cleartext_endpoint_to_finding, mask_secret, parse_endpoint_url, secret_to_finding,
    shannon_entropy_x100,
};

/// Combined output parsed from an `apkleaks` JSON report.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApkleaksResult {
    /// Masked secret candidates.
    pub secrets: Vec<SecretFinding>,
    /// Extracted network endpoints and links.
    pub endpoints: Vec<NetworkEndpoint>,
}

#[derive(Debug, Deserialize)]
struct ApkleaksReport {
    #[serde(default)]
    results: Vec<ApkleaksCategory>,
}

#[derive(Debug, Deserialize)]
struct ApkleaksCategory {
    name: String,
    #[serde(default)]
    matches: Vec<String>,
}

fn is_endpoint_category(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("linkfinder")
        || lower.contains("endpoint")
        || lower.contains("uri")
        || lower.contains("url")
}

/// Parses `apkleaks` JSON output into masked [`SecretFinding`] and
/// [`NetworkEndpoint`] records.
///
/// Supports both the standard `{ "package": ..., "results": [{ "name": ..., "matches": [...] }] }`
/// format and a flat map `{ "Rule_Name": ["..."] }`.
pub fn parse_apkleaks(
    json_output: &str,
    default_file: &str,
) -> Result<ApkleaksResult, AdapterError> {
    let trimmed = json_output.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(ApkleaksResult::default());
    }

    let mut out = ApkleaksResult::default();
    let categories: Vec<(String, Vec<String>)> =
        if let Ok(report) = serde_json::from_str::<ApkleaksReport>(trimmed) {
            if !report.results.is_empty() || trimmed.contains("\"results\"") {
                report
                    .results
                    .into_iter()
                    .map(|c| (c.name, c.matches))
                    .collect()
            } else {
                parse_flat_map(trimmed)?
            }
        } else {
            parse_flat_map(trimmed)?
        };

    for (name, matches) in categories {
        let is_ep = is_endpoint_category(&name);
        for raw_match in matches {
            let val = raw_match.trim();
            if val.is_empty() {
                continue;
            }
            if is_ep {
                if let Some(ep) = parse_endpoint_url(val, default_file, None, "apkleaks") {
                    out.endpoints.push(ep);
                }
            } else if let Some(ep) = parse_endpoint_url(val, default_file, None, "apkleaks") {
                out.endpoints.push(ep);
            } else {
                out.secrets.push(SecretFinding {
                    rule_id: name.to_ascii_lowercase().replace([' ', '-'], "_"),
                    description: name.replace('_', " "),
                    redacted_match: mask_secret(val),
                    file: default_file.to_string(),
                    line: None,
                    source: "apkleaks".into(),
                    entropy_x100: Some(shannon_entropy_x100(val)),
                });
            }
        }
    }

    out.secrets.sort_by(|a, b| {
        a.rule_id
            .cmp(&b.rule_id)
            .then_with(|| a.redacted_match.cmp(&b.redacted_match))
    });
    out.endpoints.sort_by(|a, b| a.url.cmp(&b.url));
    Ok(out)
}

fn parse_flat_map(trimmed: &str) -> Result<Vec<(String, Vec<String>)>, AdapterError> {
    let map: BTreeMap<String, Vec<String>> =
        serde_json::from_str(trimmed).map_err(|e| AdapterError::ParseError {
            tool: "apkleaks".into(),
            message: e.to_string(),
        })?;
    Ok(map.into_iter().collect())
}

/// Normalizes APKLeaks results into evidence-backed [`Finding`] values
/// (masked secret findings and cleartext endpoint findings).
pub fn normalize_apkleaks(result: &ApkleaksResult, tool_id: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    for secret in &result.secrets {
        findings.push(secret_to_finding(secret, tool_id));
    }
    for ep in &result.endpoints {
        if ep.cleartext {
            findings.push(cleartext_endpoint_to_finding(ep, tool_id));
        }
    }
    findings
}

/// Stage 3a adapter wrapping `apkleaks --json`.
#[derive(Debug, Clone)]
pub struct ApkleaksAdapter {
    executable: PathBuf,
    tool_version: String,
    timeout: Duration,
    cache: Option<DiskCache>,
    semaphore: Option<Arc<Semaphore>>,
}

impl ApkleaksAdapter {
    /// Creates an adapter pointing to `executable`.
    pub fn new(executable: PathBuf) -> Self {
        Self {
            executable,
            tool_version: "unknown".into(),
            timeout: Duration::from_secs(240),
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
}

#[async_trait]
impl ToolAdapter for ApkleaksAdapter {
    fn id(&self) -> &'static str {
        "apkleaks"
    }

    fn requires(&self) -> Vec<Requirement> {
        vec![Requirement::Binary {
            name: "apkleaks".into(),
        }]
    }

    fn applies(&self, ctx: &AppContext) -> bool {
        matches!(
            ctx.format,
            InputFormat::Apk | InputFormat::Xapk | InputFormat::Apks
        )
    }

    async fn run(&self, ctx: &AppContext, out: &Workdir) -> Result<RawOutput, AdapterError> {
        std::fs::create_dir_all(&out.root)?;
        let report_path = out.child("apkleaks.json");

        let req = RunRequest {
            tool_id: self.id().into(),
            executable: self.executable.clone(),
            args: vec![
                OsString::from("-f"),
                ctx.input_path.as_os_str().to_os_string(),
                OsString::from("-o"),
                report_path.as_os_str().to_os_string(),
                OsString::from("--json"),
            ],
            cwd: Some(out.root.clone()),
            timeout: self.timeout,
            tool_version: self.tool_version.clone(),
            input_sha256: ctx.hashes.sha256.clone(),
            permits: 1,
        };

        let mut raw = crate::runner::run_command_capturing_file(
            &req,
            self.semaphore.as_deref(),
            self.cache.as_ref(),
            Some(&report_path),
            true,
        )
        .await?;
        // Ensure apkleaks.json never remains on disk unmasked.
        let _ = std::fs::remove_file(&report_path);
        let trimmed = raw.stdout.trim();
        if trimmed.is_empty() || (!trimmed.starts_with('{') && !trimmed.starts_with('[')) {
            // APKLeaks deletes its report when it finds nothing, and still exits 0
            // when its own JADX step failed.
            let log = format!("{}\n{}", raw.stdout, raw.stderr);
            if log.contains("syntax is incorrect") || log.contains("is not recognized") {
                raw.exit_code = Some(1);
                raw.stderr = format!("APKLeaks could not run JADX\n{log}");
                raw.stdout = r#"{"results":[]}"#.to_string();
            } else if log.contains("Done with nothing") {
                raw.stdout = r#"{"results":[]}"#.to_string();
            }
        }
        Ok(raw)
    }

    fn normalize(&self, raw: RawOutput) -> Vec<Finding> {
        match parse_apkleaks(&raw.stdout, "sample.apk") {
            Ok(res) => normalize_apkleaks(&res, self.id()),
            Err(err) => {
                warn!(tool = self.id(), error = %err, "failed to parse apkleaks output");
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

    const SAMPLE_APKLEAKS: &str = r#"{
  "package": "com.example.app",
  "results": [
    {
      "name": "Google_API_Key",
      "matches": ["AIzaSyD-1234567890abcdefghijklmnopqrstuv"]
    },
    {
      "name": "LinkFinder",
      "matches": [
        "http://api.example.invalid/v1/users",
        "https://secure.example.invalid/v2/auth",
        "http://schemas.android.com/apk/res/android"
      ]
    }
  ]
}"#;

    #[test]
    fn parses_apkleaks_into_masked_secrets_and_endpoints() -> Result<(), AdapterError> {
        let res = parse_apkleaks(SAMPLE_APKLEAKS, "sample.apk")?;
        assert_eq!(res.secrets.len(), 1);
        assert!(!res.secrets[0]
            .redacted_match
            .contains("AIzaSyD-1234567890abcdefghijklmnopqrstuv"));
        assert_eq!(res.secrets[0].rule_id, "google_api_key");

        assert_eq!(res.endpoints.len(), 2);
        assert!(res
            .endpoints
            .iter()
            .any(|e| e.cleartext && e.url.starts_with("http://api.example")));
        assert!(res
            .endpoints
            .iter()
            .any(|e| !e.cleartext && e.url.starts_with("https://secure.example")));

        let findings = normalize_apkleaks(&res, "apkleaks");
        assert_eq!(findings.len(), 2); // 1 secret + 1 cleartext endpoint
        for f in &findings {
            assert!(!f.title.contains("AIzaSyD-1234567890abcdefghijklmnopqrstuv"));
            assert!(!f
                .summary
                .contains("AIzaSyD-1234567890abcdefghijklmnopqrstuv"));
        }
        Ok(())
    }

    #[test]
    fn parses_flat_map_format() -> Result<(), AdapterError> {
        let flat = r#"{"AWS_Key":["AKIA1234567890ABCDEF"]}"#;
        let res = parse_apkleaks(flat, "app.apk")?;
        assert_eq!(res.secrets.len(), 1);
        assert!(!res.secrets[0]
            .redacted_match
            .contains("AKIA1234567890ABCDEF"));
        Ok(())
    }
}
