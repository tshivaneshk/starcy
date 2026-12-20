//! Quark Engine Python sidecar parser, normalizer, and [`ToolAdapter`] implementation.
//!
//! Invokes `sidecars/python/quark_worker.py` and gracefully handles
//! `status: "unavailable"` payloads as [`StageStatus::Degraded`].

use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde::Deserialize;
use starcy_model::{
    compute_finding_id, AppContext, BehaviorChain, Category, Confidence, Evidence, Finding,
    InputFormat, RawOutput, Reachability, Remediation, Requirement, Severity, StageHealth,
    StageStatus, Workdir,
};
use tokio::sync::Semaphore;
use tracing::warn;

use crate::adapter::{AdapterError, ToolAdapter};
use crate::runner::{run_command, DiskCache, RunRequest};

/// Top-level result returned by [`parse_quark`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuarkResult {
    /// Sidecar succeeded and returned detected behavior chains.
    Ok(Vec<BehaviorChain>),
    /// Optional Python dependency (`quark-engine`) is not installed.
    Unavailable {
        error: String,
        fix_command: Option<String>,
    },
    /// Sidecar reported an execution error.
    Error { error: String },
}

#[derive(Debug, Deserialize)]
struct RawQuarkPayload {
    #[serde(default)]
    status: String,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    fix: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    total_score: Option<f64>,
    #[serde(default, alias = "crimes")]
    crime_results: Vec<RawCrimeEntry>,
}

#[derive(Debug, Deserialize)]
struct RawCrimeEntry {
    #[serde(default)]
    crime: String,
    #[serde(default)]
    confidence: String,
    #[serde(default, alias = "weight")]
    score: Option<f64>,
    #[serde(default)]
    permissions: Vec<String>,
    #[serde(default, alias = "native_api")]
    api_calls: Vec<String>,
    #[serde(default, alias = "register")]
    locations: Vec<String>,
}

fn severity_from_confidence(confidence: &str, score: Option<u32>) -> Severity {
    let pct = confidence.trim().trim_end_matches('%').parse::<u32>().ok();
    if let Some(p) = pct {
        if p >= 100 {
            return Severity::High;
        }
        if p >= 60 {
            return Severity::Medium;
        }
        return Severity::Low;
    }
    match score {
        Some(s) if s >= 4 => Severity::High,
        Some(s) if s >= 2 => Severity::Medium,
        _ => Severity::Low,
    }
}

/// Parses JSON stdout from `sidecars/python/quark_worker.py`.
pub fn parse_quark(json_output: &str) -> Result<QuarkResult, AdapterError> {
    let trimmed = json_output.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(QuarkResult::Error {
            error: "empty output from quark worker".into(),
        });
    }

    let raw: RawQuarkPayload =
        serde_json::from_str(trimmed).map_err(|e| AdapterError::ParseError {
            tool: "quark".into(),
            message: e.to_string(),
        })?;

    match raw.status.trim().to_ascii_lowercase().as_str() {
        "unavailable" => {
            return Ok(QuarkResult::Unavailable {
                error: raw
                    .error
                    .unwrap_or_else(|| "quark-engine sidecar unavailable".into()),
                fix_command: raw.fix.filter(|s| !s.trim().is_empty()),
            });
        }
        "error" => {
            return Ok(QuarkResult::Error {
                error: raw.error.unwrap_or_else(|| "quark worker error".into()),
            });
        }
        _ => {}
    }

    let mut chains: Vec<BehaviorChain> = raw
        .crime_results
        .into_iter()
        .filter_map(|entry| {
            let crime = entry.crime.trim().to_string();
            if crime.is_empty() {
                return None;
            }
            let mut permissions: Vec<String> = entry
                .permissions
                .into_iter()
                .map(|p| p.trim().to_string())
                .filter(|p| !p.is_empty())
                .collect();
            permissions.sort();
            permissions.dedup();

            let mut api_calls: Vec<String> = entry
                .api_calls
                .into_iter()
                .map(|a| a.trim().to_string())
                .filter(|a| !a.is_empty())
                .collect();
            api_calls.sort();
            api_calls.dedup();

            let mut locations: Vec<String> = entry
                .locations
                .into_iter()
                .map(|l| l.trim().replace('\\', "/"))
                .filter(|l| !l.is_empty())
                .collect();
            locations.sort();
            locations.dedup();

            Some(BehaviorChain {
                crime,
                confidence: entry.confidence.trim().to_string(),
                score: entry.score.map(|s| s.round().max(0.0) as u32),
                permissions,
                api_calls,
                locations,
            })
        })
        .collect();

    chains.sort_by(|a, b| {
        a.crime
            .cmp(&b.crime)
            .then_with(|| a.confidence.cmp(&b.confidence))
    });
    Ok(QuarkResult::Ok(chains))
}

/// Converts a [`QuarkResult`] into a visible [`StageHealth`] record.
pub fn quark_health(result: &QuarkResult, duration_ms: u64, cache_hit: bool) -> StageHealth {
    match result {
        QuarkResult::Ok(chains) => StageHealth {
            stage: "quark".into(),
            status: StageStatus::Ok,
            message: format!("{} behavior chains detected", chains.len()),
            fix_command: None,
            duration_ms,
            cache_hit,
            stderr: None,
        },
        QuarkResult::Unavailable { error, fix_command } => StageHealth {
            stage: "quark".into(),
            status: StageStatus::Degraded,
            message: error.clone(),
            fix_command: fix_command.clone(),
            duration_ms,
            cache_hit,
            stderr: None,
        },
        QuarkResult::Error { error } => StageHealth {
            stage: "quark".into(),
            status: StageStatus::Failed,
            message: error.clone(),
            fix_command: None,
            duration_ms,
            cache_hit,
            stderr: None,
        },
    }
}

/// Normalizes parsed Quark behavior chains into [`Category::Malware`] [`Finding`] values.
pub fn normalize_quark(result: &QuarkResult, tool_id: &str) -> Vec<Finding> {
    let QuarkResult::Ok(chains) = result else {
        return Vec::new();
    };

    chains
        .iter()
        .map(|chain| {
            let rule_id = "quark.behavior-chain".to_string();
            let primary_file = chain
                .locations
                .first()
                .map(String::as_str)
                .unwrap_or("classes.dex");
            let id = compute_finding_id(&rule_id, primary_file, None, &chain.crime);
            let severity = severity_from_confidence(&chain.confidence, chain.score);
            let confidence = if chain.confidence.trim() == "100%" {
                Confidence::High
            } else {
                Confidence::Medium
            };
            let snippet = if !chain.api_calls.is_empty() {
                chain.api_calls.join(" -> ")
            } else {
                chain.crime.clone()
            };

            Finding {
                id,
                rule_id: rule_id.clone(),
                title: format!("Suspicious behavior: {}", chain.crime),
                category: Category::Malware,
                severity,
                confidence,
                summary: format!(
                    "Quark Engine matched behavior '{}' with confidence {}.",
                    chain.crime,
                    if chain.confidence.is_empty() {
                        "unknown"
                    } else {
                        &chain.confidence
                    }
                ),
                impact: "Combined API and permission usage indicates potentially malicious or unwanted behavior."
                    .into(),
                evidence: vec![Evidence {
                    file: primary_file.to_string(),
                    line_range: None,
                    snippet,
                    tool: tool_id.to_string(),
                    jadx_link: None,
                    symbol: Some(chain.crime.clone()),
                }],
                remediation: Remediation {
                    summary: "Inspect the referenced methods and verify whether this behavior is legitimate and disclosed to users."
                        .into(),
                    severity_justification: format!(
                        "Quark reported confidence '{}'.",
                        chain.confidence
                    ),
                    code_fix: None,
                    effort: "medium".into(),
                    references: Vec::new(),
                },
                standards: Default::default(),
                cves: Vec::new(),
                reachability: Reachability::default(),
                sources: vec![tool_id.to_string()],
                tags: vec!["malware".into(), "behavior".into(), "quark".into()],
                occurrences: Vec::new(),
            }
        })
        .collect()
}

/// Stage 3 adapter invoking `python sidecars/python/quark_worker.py`.
#[derive(Debug, Clone)]
pub struct QuarkAdapter {
    python_executable: PathBuf,
    script_path: PathBuf,
    tool_version: String,
    timeout: Duration,
    cache: Option<DiskCache>,
    semaphore: Option<Arc<Semaphore>>,
}

impl QuarkAdapter {
    /// Creates an adapter invoking `script_path` with `python_executable`.
    pub fn new(python_executable: PathBuf, script_path: PathBuf) -> Self {
        Self {
            python_executable,
            script_path,
            tool_version: "unknown".into(),
            timeout: Duration::from_secs(300),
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
impl ToolAdapter for QuarkAdapter {
    fn id(&self) -> &'static str {
        "quark"
    }

    fn requires(&self) -> Vec<Requirement> {
        vec![
            Requirement::Python {
                min_major: 3,
                min_minor: 10,
            },
            Requirement::PythonPackage {
                name: "quark-engine".into(),
            },
        ]
    }

    fn applies(&self, ctx: &AppContext) -> bool {
        matches!(
            ctx.format,
            InputFormat::Apk | InputFormat::Xapk | InputFormat::Apks
        )
    }

    async fn run(&self, ctx: &AppContext, out: &Workdir) -> Result<RawOutput, AdapterError> {
        std::fs::create_dir_all(&out.root)?;
        let req = RunRequest {
            tool_id: self.id().into(),
            executable: self.python_executable.clone(),
            args: vec![
                self.script_path.as_os_str().to_os_string(),
                OsString::from(&ctx.input_path),
            ],
            cwd: Some(out.root.clone()),
            timeout: self.timeout,
            tool_version: self.tool_version.clone(),
            input_sha256: ctx.hashes.sha256.clone(),
            permits: 1,
        };

        run_command(&req, self.semaphore.as_deref(), self.cache.as_ref()).await
    }

    fn normalize(&self, raw: RawOutput) -> Vec<Finding> {
        match parse_quark(&raw.stdout) {
            Ok(result) => normalize_quark(&result, self.id()),
            Err(err) => {
                warn!(tool = self.id(), error = %err, "failed to parse quark output");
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

    const SAMPLE_QUARK_OK: &str = r#"{
  "status": "ok",
  "crime_results": [
    {
      "crime": "Send SMS message containing location data",
      "confidence": "100%",
      "score": 5,
      "permissions": ["android.permission.SEND_SMS", "android.permission.ACCESS_FINE_LOCATION"],
      "api_calls": ["LocationManager.getLastKnownLocation", "SmsManager.sendTextMessage"],
      "locations": ["Lcom/example/Tracker;->send()V"]
    },
    {
      "crime": "Read installed package list",
      "confidence": "60%",
      "score": 2,
      "permissions": [],
      "api_calls": ["PackageManager.getInstalledPackages"],
      "locations": []
    }
  ]
}"#;

    const SAMPLE_QUARK_UNAVAILABLE: &str = r#"{
  "status": "unavailable",
  "error": "quark-engine not installed",
  "fix": "pip install quark-engine"
}"#;

    #[test]
    fn parses_and_normalizes_quark_behavior_chains() -> Result<(), AdapterError> {
        let parsed = parse_quark(SAMPLE_QUARK_OK)?;
        let QuarkResult::Ok(chains) = &parsed else {
            panic!("expected Ok behavior chains");
        };
        assert_eq!(chains.len(), 2);
        assert_eq!(chains[0].crime, "Read installed package list");
        assert_eq!(chains[1].crime, "Send SMS message containing location data");
        assert_eq!(chains[1].permissions.len(), 2);

        let findings = normalize_quark(&parsed, "quark");
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].category, Category::Malware);
        assert_eq!(findings[0].severity, Severity::Medium);
        assert_eq!(findings[1].category, Category::Malware);
        assert_eq!(findings[1].severity, Severity::High);
        Ok(())
    }

    #[test]
    fn handles_unavailable_quark_as_degraded() -> Result<(), AdapterError> {
        let parsed = parse_quark(SAMPLE_QUARK_UNAVAILABLE)?;
        assert!(matches!(parsed, QuarkResult::Unavailable { .. }));
        let health = quark_health(&parsed, 10, false);
        assert_eq!(health.status, StageStatus::Degraded);
        assert_eq!(
            health.fix_command.as_deref(),
            Some("pip install quark-engine")
        );
        assert!(normalize_quark(&parsed, "quark").is_empty());
        Ok(())
    }

    #[test]
    fn parses_fractional_total_score_and_crime_scores() -> Result<(), AdapterError> {
        let payload = r#"{
  "status": "ok",
  "total_score": 10.7,
  "crime_results": [
    {
      "crime": "Dynamic code loading",
      "confidence": "80%",
      "score": 3.4,
      "permissions": ["android.permission.INTERNET"],
      "api_calls": ["DexClassLoader.loadClass"],
      "locations": ["Lcom/example/Loader;->run()V"]
    },
    {
      "crime": "Check debugger status",
      "confidence": "60%",
      "weight": 2.7,
      "permissions": [],
      "api_calls": [],
      "locations": []
    }
  ]
}"#;
        let parsed = parse_quark(payload)?;
        let QuarkResult::Ok(chains) = &parsed else {
            panic!("expected Ok behavior chains");
        };
        assert_eq!(chains.len(), 2);
        assert_eq!(chains[0].crime, "Check debugger status");
        assert_eq!(chains[0].score, Some(3));
        assert_eq!(chains[1].crime, "Dynamic code loading");
        assert_eq!(chains[1].score, Some(3));
        Ok(())
    }
}
