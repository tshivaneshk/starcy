//! Androguard Python sidecar parser, normalizer, and [`ToolAdapter`] implementation.
//!
//! Invokes `sidecars/python/androguard_worker.py` and gracefully handles
//! `status: "unavailable"` payloads as [`StageStatus::Degraded`].

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde::Deserialize;
use starcy_model::{
    compute_finding_id, AppContext, CallEdge, Category, Confidence, Evidence, Finding, InputFormat,
    RawOutput, Reachability, Remediation, Requirement, SbomComponent, Severity, StageHealth,
    StageStatus, Standards, Workdir,
};
use tokio::sync::Semaphore;
use tracing::warn;

use crate::adapter::{AdapterError, ToolAdapter};
use crate::runner::{run_command, DiskCache, RunRequest};

/// Parsed structured output from `androguard_worker.py`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AndroguardData {
    /// Directed caller -> callee edges extracted from DEX bytecode.
    pub call_graph: Vec<CallEdge>,
    /// Mapping from Android permission name to API signatures referencing it.
    pub permission_to_api: BTreeMap<String, Vec<String>>,
    /// Declared permissions with no observed API call sites.
    pub unused_permissions: Vec<String>,
    /// Fingerprinted third-party libraries mapped into SBOM components.
    pub libraries: Vec<SbomComponent>,
}

/// Top-level result returned by [`parse_androguard`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AndroguardResult {
    /// Sidecar executed and returned analysis data.
    Ok(AndroguardData),
    /// Optional Python dependency (`androguard`) is not installed.
    Unavailable {
        error: String,
        fix_command: Option<String>,
    },
    /// Sidecar reported an execution error.
    Error { error: String },
}

#[derive(Debug, Deserialize)]
struct RawAndroguardPayload {
    #[serde(default)]
    status: String,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    fix: Option<String>,
    #[serde(default)]
    call_graph: Vec<serde_json::Value>,
    #[serde(default)]
    permission_to_api: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    unused_permissions: Vec<String>,
    #[serde(default, alias = "library_fingerprints")]
    libraries: Vec<RawLibraryFingerprint>,
}

#[derive(Debug, Deserialize)]
struct RawLibraryFingerprint {
    #[serde(default)]
    name: String,
    #[serde(default)]
    group: Option<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    purl: Option<String>,
    #[serde(default)]
    ecosystem: Option<String>,
    #[serde(default, alias = "source")]
    location: Option<String>,
    #[serde(default)]
    licenses: Vec<String>,
}

fn parse_call_edge(val: &serde_json::Value) -> Option<CallEdge> {
    if let Some(obj) = val.as_object() {
        let caller = obj.get("caller")?.as_str()?.trim();
        let callee = obj.get("callee")?.as_str()?.trim();
        if !caller.is_empty() && !callee.is_empty() {
            return Some(CallEdge {
                caller: caller.to_string(),
                callee: callee.to_string(),
            });
        }
    } else if let Some(arr) = val.as_array() {
        if arr.len() >= 2 {
            let caller = arr.first()?.as_str()?.trim();
            let callee = arr.get(1)?.as_str()?.trim();
            if !caller.is_empty() && !callee.is_empty() {
                return Some(CallEdge {
                    caller: caller.to_string(),
                    callee: callee.to_string(),
                });
            }
        }
    }
    None
}

/// Parses JSON stdout from `sidecars/python/androguard_worker.py`.
pub fn parse_androguard(json_output: &str) -> Result<AndroguardResult, AdapterError> {
    let trimmed = json_output.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(AndroguardResult::Error {
            error: "empty output from androguard worker".into(),
        });
    }

    let raw: RawAndroguardPayload =
        serde_json::from_str(trimmed).map_err(|e| AdapterError::ParseError {
            tool: "androguard".into(),
            message: e.to_string(),
        })?;

    match raw.status.trim().to_ascii_lowercase().as_str() {
        "unavailable" => {
            return Ok(AndroguardResult::Unavailable {
                error: raw
                    .error
                    .unwrap_or_else(|| "androguard sidecar unavailable".into()),
                fix_command: raw.fix.filter(|s| !s.trim().is_empty()),
            });
        }
        "error" => {
            return Ok(AndroguardResult::Error {
                error: raw
                    .error
                    .unwrap_or_else(|| "androguard worker error".into()),
            });
        }
        _ => {}
    }

    let mut call_graph: Vec<CallEdge> = raw.call_graph.iter().filter_map(parse_call_edge).collect();
    call_graph.sort();
    call_graph.dedup();

    let mut permission_to_api = BTreeMap::new();
    for (perm, mut apis) in raw.permission_to_api {
        apis.sort();
        apis.dedup();
        permission_to_api.insert(perm.trim().to_string(), apis);
    }

    let mut unused_permissions: Vec<String> = raw
        .unused_permissions
        .into_iter()
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty())
        .collect();
    unused_permissions.sort();
    unused_permissions.dedup();

    let mut libraries: Vec<SbomComponent> = raw
        .libraries
        .into_iter()
        .filter_map(|lib| {
            let raw_name = lib.name.trim();
            if raw_name.is_empty() {
                return None;
            }
            let group = lib
                .group
                .as_deref()
                .map(str::trim)
                .filter(|g| !g.is_empty());
            let name = match group {
                Some(g) => format!("{g}:{raw_name}"),
                None => raw_name.to_string(),
            };
            let version = lib
                .version
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(ToOwned::to_owned);
            let purl = lib
                .purl
                .as_deref()
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .map(ToOwned::to_owned);
            let ecosystem = lib
                .ecosystem
                .as_deref()
                .map(str::trim)
                .filter(|e| !e.is_empty())
                .map(ToOwned::to_owned)
                .or_else(|| Some("maven".into()));
            let location = lib
                .location
                .as_deref()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(|l| l.replace('\\', "/"));

            let mut licenses: Vec<String> = lib
                .licenses
                .into_iter()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty())
                .collect();
            licenses.sort();
            licenses.dedup();

            Some(SbomComponent {
                name,
                version,
                purl,
                ecosystem,
                location,
                licenses,
                cve_status: None,
            })
        })
        .collect();
    libraries.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.version.cmp(&b.version)));

    Ok(AndroguardResult::Ok(AndroguardData {
        call_graph,
        permission_to_api,
        unused_permissions,
        libraries,
    }))
}

/// Converts an [`AndroguardResult`] into a visible [`StageHealth`] record.
pub fn androguard_health(
    result: &AndroguardResult,
    duration_ms: u64,
    cache_hit: bool,
) -> StageHealth {
    match result {
        AndroguardResult::Ok(data) => StageHealth {
            stage: "androguard".into(),
            status: StageStatus::Ok,
            message: format!(
                "{} call edges, {} mapped permissions, {} unused, {} libraries",
                data.call_graph.len(),
                data.permission_to_api.len(),
                data.unused_permissions.len(),
                data.libraries.len()
            ),
            fix_command: None,
            duration_ms,
            cache_hit,
            stderr: None,
        },
        AndroguardResult::Unavailable { error, fix_command } => StageHealth {
            stage: "androguard".into(),
            status: StageStatus::Degraded,
            message: error.clone(),
            fix_command: fix_command.clone(),
            duration_ms,
            cache_hit,
            stderr: None,
        },
        AndroguardResult::Error { error } => StageHealth {
            stage: "androguard".into(),
            status: StageStatus::Failed,
            message: error.clone(),
            fix_command: None,
            duration_ms,
            cache_hit,
            stderr: None,
        },
    }
}

/// Normalizes parsed Androguard results into canonical [`Finding`] records
/// (currently flagging declared-but-unused permissions).
pub fn normalize_androguard(result: &AndroguardResult, tool_id: &str) -> Vec<Finding> {
    let AndroguardResult::Ok(data) = result else {
        return Vec::new();
    };

    data.unused_permissions
        .iter()
        .map(|perm| {
            let rule_id = "androguard.unused-permission".to_string();
            let id = compute_finding_id(&rule_id, "AndroidManifest.xml", None, perm);
            Finding {
                id,
                rule_id: rule_id.clone(),
                title: format!("Unused declared permission: {perm}"),
                category: Category::Privacy,
                severity: Severity::Low,
                confidence: Confidence::Medium,
                summary: format!(
                    "Permission {perm} is declared in AndroidManifest.xml but no matching API call sites were observed in DEX bytecode."
                ),
                impact: "Over-privileged apps expand attack surface and user privacy exposure.".into(),
                evidence: vec![Evidence {
                    file: "AndroidManifest.xml".into(),
                    line_range: None,
                    snippet: format!("<uses-permission android:name=\"{perm}\" />"),
                    tool: tool_id.to_string(),
                    jadx_link: None,
                    symbol: Some(perm.clone()),
                }],
                remediation: Remediation {
                    summary: format!(
                        "Remove {perm} from AndroidManifest.xml if it is not required at runtime or by a dynamically loaded component."
                    ),
                    severity_justification:
                        "Unused permissions violate least-privilege but are not directly exploitable alone."
                            .into(),
                    code_fix: None,
                    effort: "low".into(),
                    references: Vec::new(),
                },
                standards: Standards {
                    masvs: vec!["MASVS-PRIVACY-1".into()],
                    mastg: Vec::new(),
                    cwe: vec!["CWE-250".into()],
                    cvss_score: None,
                    cvss_vector: None,
                },
                cves: Vec::new(),
                reachability: Reachability::default(),
                sources: vec![tool_id.to_string()],
                tags: vec!["permissions".into(), "androguard".into()],
                occurrences: Vec::new(),
                origin: Default::default(),
                origin_reason: String::new(),
            }
        })
        .collect()
}

/// Stage 3 adapter invoking `python sidecars/python/androguard_worker.py`.
#[derive(Debug, Clone)]
pub struct AndroguardAdapter {
    python_executable: PathBuf,
    script_path: PathBuf,
    tool_version: String,
    timeout: Duration,
    cache: Option<DiskCache>,
    semaphore: Option<Arc<Semaphore>>,
}

impl AndroguardAdapter {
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
impl ToolAdapter for AndroguardAdapter {
    fn id(&self) -> &'static str {
        "androguard"
    }

    fn requires(&self) -> Vec<Requirement> {
        vec![
            Requirement::Python {
                min_major: 3,
                min_minor: 10,
            },
            Requirement::PythonPackage {
                name: "androguard".into(),
            },
        ]
    }

    fn applies(&self, ctx: &AppContext) -> bool {
        matches!(
            ctx.format,
            InputFormat::Apk | InputFormat::Xapk | InputFormat::Apks | InputFormat::Dex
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
        match parse_androguard(&raw.stdout) {
            Ok(result) => normalize_androguard(&result, self.id()),
            Err(err) => {
                warn!(tool = self.id(), error = %err, "failed to parse androguard output");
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

    const SAMPLE_OK: &str = r#"{
  "status": "ok",
  "call_graph": [
    { "caller": "Lcom/example/Main;->onCreate()V", "callee": "Landroid/location/LocationManager;->getLastKnownLocation()Landroid/location/Location;" },
    ["Lcom/example/Main;->init()V", "Lcom/example/Net;->connect()V"]
  ],
  "permission_to_api": {
    "android.permission.ACCESS_FINE_LOCATION": ["Landroid/location/LocationManager;->getLastKnownLocation()Landroid/location/Location;"]
  },
  "unused_permissions": ["android.permission.READ_CONTACTS"],
  "library_fingerprints": [
    {
      "group": "com.squareup.okhttp3",
      "name": "okhttp",
      "version": "4.9.1",
      "purl": "pkg:maven/com.squareup.okhttp3/okhttp@4.9.1",
      "location": "META-INF/maven/com.squareup.okhttp3/okhttp/pom.properties"
    }
  ]
}"#;

    const SAMPLE_UNAVAILABLE: &str = r#"{
  "status": "unavailable",
  "error": "androguard not installed",
  "fix": "pip install androguard"
}"#;

    #[test]
    fn parses_androguard_ok_payload() -> Result<(), AdapterError> {
        let parsed = parse_androguard(SAMPLE_OK)?;
        let AndroguardResult::Ok(data) = &parsed else {
            panic!("expected Ok variant");
        };
        assert_eq!(data.call_graph.len(), 2);
        assert_eq!(data.permission_to_api.len(), 1);
        assert_eq!(
            data.unused_permissions,
            vec!["android.permission.READ_CONTACTS"]
        );
        assert_eq!(data.libraries.len(), 1);
        assert_eq!(data.libraries[0].name, "com.squareup.okhttp3:okhttp");
        assert_eq!(data.libraries[0].version.as_deref(), Some("4.9.1"));

        let health = androguard_health(&parsed, 120, false);
        assert_eq!(health.status, StageStatus::Ok);

        let findings = normalize_androguard(&parsed, "androguard");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].category, Category::Privacy);
        assert!(findings[0].title.contains("READ_CONTACTS"));
        Ok(())
    }

    #[test]
    fn handles_unavailable_androguard_as_degraded() -> Result<(), AdapterError> {
        let parsed = parse_androguard(SAMPLE_UNAVAILABLE)?;
        assert!(matches!(parsed, AndroguardResult::Unavailable { .. }));
        let health = androguard_health(&parsed, 15, false);
        assert_eq!(health.status, StageStatus::Degraded);
        assert_eq!(
            health.fix_command.as_deref(),
            Some("pip install androguard")
        );
        assert!(normalize_androguard(&parsed, "androguard").is_empty());
        Ok(())
    }
}
