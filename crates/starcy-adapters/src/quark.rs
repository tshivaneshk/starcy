//! Quark Engine Python sidecar parser, normalizer, and [`ToolAdapter`] implementation.
//!
//! Invokes `sidecars/python/quark_worker.py` and gracefully handles
//! `status: "unavailable"` payloads as [`StageStatus::Degraded`].
//!
//! Precision contract (WP1):
//! - Computes stages from `stages_passed` (or infers from `confidence` percentage).
//! - Drops partial matches (`stages < 4`, i.e., `< 80%`) into `SuppressedFinding`
//!   with explicit reason and `applies_to = "quark.behavior-chain"`.
//! - Emits 4-stage (`80%`) matches as `Severity::Info` / `Confidence::Low` tagged `"weak_signal"`.
//! - Emits 5-stage (`100%`) matches capped at `Severity::Medium` unless corroborated
//!   by both (a) declared dangerous permission actually used AND (b) reachable from an
//!   exported component or boot receiver.
//! - Collapses retained chains into one finding per canonical capability with at most
//!   5 representative call sites in `evidence` and the remainder in `occurrences`.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde::Deserialize;
use starcy_model::{
    compute_finding_id, AppContext, BehaviorChain, Category, Confidence, Evidence, Finding,
    InputFormat, RawOutput, Reachability, Remediation, Requirement, Severity, StageHealth,
    StageStatus, SuppressedFinding, Workdir,
};
use tokio::sync::Semaphore;
use tracing::warn;

use crate::adapter::{AdapterError, ToolAdapter};
use crate::runner::{run_command, DiskCache, RunRequest};

/// Maximum representative call sites placed directly in `Finding.evidence`.
const MAX_EVIDENCE_SITES: usize = 5;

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

/// Optional corroboration signals used to decide whether a 5-stage Quark chain
/// may be elevated above `Severity::Medium` to `Severity::High`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QuarkCorroboration {
    /// Permissions declared in `AndroidManifest.xml`.
    pub declared_permissions: BTreeSet<String>,
    /// True when the call chain is reachable from an exported component or boot receiver.
    pub reachable_from_exported_or_boot: bool,
    /// Optional hint indicating the chains originated in a library or engine rather than first-party code.
    pub non_first_party_origin: bool,
}

/// Normalized Quark output separating retained findings, suppressed partial matches,
/// and retained behavior chains (`>= 4` stages).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct QuarkNormalizedOutput {
    pub findings: Vec<Finding>,
    pub suppressed: Vec<SuppressedFinding>,
    pub retained_chains: Vec<BehaviorChain>,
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
    #[serde(default)]
    #[allow(dead_code)]
    suppressed_partial_count: usize,
    #[serde(default)]
    #[allow(dead_code)]
    suppressed_partial_crimes: Vec<String>,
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
    #[serde(default)]
    stages_passed: Option<u8>,
    #[serde(default)]
    caller: Option<String>,
    #[serde(default)]
    file: Option<String>,
}

/// Infers stage count (`0..=5`) from a Quark confidence string (e.g., `"100%"` -> `5`).
pub fn infer_stages_from_confidence(confidence: &str) -> u8 {
    let trimmed = confidence.trim().trim_end_matches('%');
    match trimmed.parse::<u32>() {
        Ok(100) => 5,
        Ok(80..=99) => 4,
        Ok(60..=79) => 3,
        Ok(40..=59) => 2,
        Ok(1..=39) => 1,
        _ => 0,
    }
}

/// Maps a Quark behavior crime description and API calls to a canonical capability label.
///
/// Classifies from the crime description first; falls back to exact API class/method
/// signatures only when the description does not match a known capability.
pub fn classify_capability(crime: &str, api_calls: &[String]) -> &'static str {
    let desc = crime.to_ascii_lowercase();
    if let Some(cap) = classify_from_crime(&desc) {
        return cap;
    }
    classify_from_apis(api_calls)
}

fn classify_from_crime(lower: &str) -> Option<&'static str> {
    if lower.contains("imei")
        || lower.contains("imsi")
        || lower.contains("device id")
        || lower.contains("deviceid")
        || lower.contains("android_id")
        || lower.contains("mac address")
        || lower.contains("subscriber")
    {
        Some("Device identifiers")
    } else if lower.contains("screen") || lower.contains("screenshot") {
        Some("Screen capture")
    } else if lower.contains("shell")
        || lower.contains("command line")
        || lower.contains("execute command")
        || lower.contains("run command")
        || lower.contains("root command")
        || lower.contains("su ")
    {
        Some("Shell exec")
    } else if lower.contains("nfc") || lower.contains("card communication") {
        Some("NFC / Card communication")
    } else if lower.contains("location") || lower.contains("gps") || lower.contains("latitude") {
        Some("Location tracking")
    } else if lower.contains("sms")
        || lower.contains("mms")
        || lower.contains("call log")
        || lower.contains("phone call")
    {
        Some("SMS / Telephony")
    } else if lower.contains("camera")
        || lower.contains("audio")
        || lower.contains("microphone")
        || lower.contains("record")
    {
        Some("Camera / Audio")
    } else if lower.contains("dynamic code")
        || lower.contains("load dex")
        || lower.contains("dex file")
        || lower.contains("load class")
        || lower.contains("classloader")
        || lower.contains("dynamically load")
    {
        Some("Dynamic code loading")
    } else if lower.contains("encrypt")
        || lower.contains("cipher")
        || lower.contains("keystore")
        || lower.contains("decrypt")
    {
        Some("Crypto / Keystore")
    } else if lower.contains("upload")
        || lower.contains("exfiltrat")
        || lower.contains("http")
        || lower.contains("socket")
        || lower.contains("send data")
        || lower.contains("remote server")
    {
        Some("Network / Exfiltration")
    } else if lower.contains("file")
        || lower.contains("storage")
        || lower.contains("sdcard")
        || lower.contains("external")
    {
        Some("File / Storage")
    } else {
        None
    }
}

fn classify_from_apis(api_calls: &[String]) -> &'static str {
    let apis: Vec<String> = api_calls.iter().map(|a| a.to_ascii_lowercase()).collect();
    let has_any = |needles: &[&str]| {
        apis.iter()
            .any(|api| needles.iter().any(|n| api.contains(n)))
    };

    if has_any(&[
        "ljava/lang/runtime;->exec",
        "ljava/lang/processbuilder;",
    ]) {
        "Shell exec"
    } else if has_any(&[
        "ldalvik/system/dexclassloader;",
        "ldalvik/system/pathclassloader;",
        "ldalvik/system/inmemorydexclassloader;",
        "ljava/lang/classloader;->loadclass",
    ]) {
        "Dynamic code loading"
    } else if has_any(&[
        "landroid/media/projection/mediaprojection",
    ]) {
        "Screen capture"
    } else if has_any(&["landroid/nfc/tech/isodep", "landroid/nfc/nfcadapter"]) {
        "NFC / Card communication"
    } else if has_any(&[
        "landroid/telephony/telephonymanager;->getdeviceid",
        "landroid/telephony/telephonymanager;->getimei",
        "landroid/telephony/telephonymanager;->getsubscriberid",
    ]) {
        "Device identifiers"
    } else if has_any(&[
        "landroid/location/locationmanager;",
        "fusedlocationproviderclient",
    ]) {
        "Location tracking"
    } else if has_any(&["landroid/telephony/smsmanager;"]) {
        "SMS / Telephony"
    } else if has_any(&[
        "landroid/hardware/camera",
        "landroid/media/mediarecorder;",
        "landroid/media/audiorecord;",
    ]) {
        "Camera / Audio"
    } else if has_any(&[
        "ljavax/crypto/cipher;",
        "ljava/security/keystore;",
    ]) {
        "Crypto / Keystore"
    } else if has_any(&[
        "ljava/net/httpurlconnection;",
        "ljava/net/socket;",
        "lokhttp3/okhttpclient;",
    ]) {
        "Network / Exfiltration"
    } else if has_any(&["ljava/io/file;", "landroid/os/environment;->getexternalstorage"]) {
        "File / Storage"
    } else {
        "Other behavior"
    }
}

fn severity_for_chain(
    stages: u8,
    chain: &BehaviorChain,
    corroboration: &QuarkCorroboration,
) -> (Severity, Confidence) {
    if stages < 4 {
        return (Severity::Info, Confidence::Low);
    }
    if stages == 4 {
        return (Severity::Info, Confidence::Low);
    }
    if corroboration.non_first_party_origin {
        return (Severity::Info, Confidence::Medium);
    }

    let base = match chain.score {
        Some(s) if s >= 2 => Severity::Medium,
        _ => Severity::Low,
    };

    let has_declared_perm = !chain.permissions.is_empty()
        && chain
            .permissions
            .iter()
            .any(|p| corroboration.declared_permissions.contains(p));

    if has_declared_perm && corroboration.reachable_from_exported_or_boot {
        (Severity::High, Confidence::High)
    } else {
        (base, Confidence::Medium)
    }
}

fn primary_dex_and_caller(chain: &BehaviorChain) -> (String, String) {
    let dex = chain
        .locations
        .iter()
        .find(|loc| loc.ends_with(".dex"))
        .cloned()
        .unwrap_or_else(|| "classes.dex".to_string());
    let caller = chain
        .caller
        .clone()
        .or_else(|| {
            chain
                .locations
                .iter()
                .find(|loc| loc.contains("->") || (loc.starts_with('L') && loc.contains(';')))
                .cloned()
        })
        .unwrap_or_else(|| chain.crime.clone());
    (dex, caller)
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

            let mut locations: Vec<String> = Vec::new();
            if let Some(file) = entry.file.as_deref() {
                let norm = file.trim().replace('\\', "/");
                if !norm.is_empty() {
                    locations.push(norm);
                }
            }
            for loc in entry.locations {
                let norm = loc.trim().replace('\\', "/");
                if !norm.is_empty() {
                    locations.push(norm);
                }
            }
            locations.sort();
            locations.dedup();

            let confidence_raw = entry.confidence.trim().to_string();
            let stages = entry.stages_passed.or_else(|| {
                if confidence_raw.is_empty() {
                    None
                } else {
                    Some(infer_stages_from_confidence(&confidence_raw))
                }
            });
            let confidence = if !confidence_raw.is_empty() {
                confidence_raw
            } else if let Some(s) = stages {
                format!("{}%", (s.min(5)) * 20)
            } else {
                String::new()
            };

            let caller = entry
                .caller
                .map(|c| c.trim().to_string())
                .filter(|c| !c.is_empty());
            let capability = Some(classify_capability(&crime, &api_calls).to_string());

            Some(BehaviorChain {
                crime,
                confidence,
                score: entry.score.map(|s| s.round().max(0.0) as u32),
                permissions,
                api_calls,
                locations,
                stages_passed: stages,
                caller,
                capability,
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

/// Normalizes parsed Quark behavior chains with stage gating, caller attribution,
/// corroboration-based severity ceilings, capability collapsing, and auditable suppression.
pub fn normalize_quark_with_suppressed(
    result: &QuarkResult,
    tool_id: &str,
    corroboration: &QuarkCorroboration,
) -> QuarkNormalizedOutput {
    let QuarkResult::Ok(chains) = result else {
        return QuarkNormalizedOutput::default();
    };

    let mut suppressed = Vec::new();
    let mut retained_chains = Vec::new();
    let mut grouped: BTreeMap<String, Vec<(BehaviorChain, u8, Severity, Confidence)>> =
        BTreeMap::new();

    for chain in chains {
        let stages = chain
            .stages_passed
            .unwrap_or_else(|| infer_stages_from_confidence(&chain.confidence));

        if stages < 4 {
            let (dex, caller) = primary_dex_and_caller(chain);
            let orig_sev = match chain.score {
                Some(s) if s >= 4 => Severity::High,
                Some(s) if s >= 2 => Severity::Medium,
                _ => Severity::Low,
            };
            suppressed.push(SuppressedFinding {
                rule_id: "quark.behavior-chain".to_string(),
                title: chain.crime.clone(),
                original_severity: orig_sev,
                reason: format!("Quark partial match ({}/5 stages, <80% confidence)", stages),
                applies_to: "quark.behavior-chain".to_string(),
                location: Some(format!("{dex} ({caller})")),
                source: Some(tool_id.to_string()),
            });
            continue;
        }

        let (sev, conf) = severity_for_chain(stages, chain, corroboration);
        let cap = chain
            .capability
            .clone()
            .unwrap_or_else(|| classify_capability(&chain.crime, &chain.api_calls).to_string());

        let mut retained = chain.clone();
        retained.stages_passed = Some(stages);
        retained.capability = Some(cap.clone());
        if retained.confidence.is_empty() {
            retained.confidence = format!("{}%", stages.min(5) * 20);
        }
        retained_chains.push(retained.clone());

        grouped
            .entry(cap)
            .or_default()
            .push((retained, stages, sev, conf));
    }

    let mut findings = Vec::new();
    for (capability, items) in grouped {
        let rule_id = "quark.behavior-chain".to_string();
        let max_sev = items
            .iter()
            .map(|(_, _, s, _)| *s)
            .max()
            .unwrap_or(Severity::Info);
        let max_conf = items
            .iter()
            .map(|(_, _, _, c)| *c)
            .max()
            .unwrap_or(Confidence::Low);
        let max_stages = items.iter().map(|(_, st, _, _)| *st).max().unwrap_or(4);
        let all_weak = items.iter().all(|(_, st, _, _)| *st == 4);

        let mut evidence = Vec::new();
        let mut occurrences = Vec::new();
        let mut unique_crimes = BTreeSet::new();

        for (idx, (chain, stages, _, _)) in items.iter().enumerate() {
            unique_crimes.insert(chain.crime.clone());
            let (dex, caller) = primary_dex_and_caller(chain);
            let snippet = if !chain.api_calls.is_empty() {
                format!("{} ({}/5 stages)", chain.api_calls.join(" -> "), stages)
            } else {
                format!("{} ({}/5 stages)", chain.crime, stages)
            };
            let ev = Evidence {
                file: dex,
                line_range: None,
                snippet,
                tool: tool_id.to_string(),
                jadx_link: None,
                symbol: Some(caller),
            };
            if idx < MAX_EVIDENCE_SITES {
                evidence.push(ev);
            } else {
                occurrences.push(ev);
            }
        }

        let primary_file = evidence
            .first()
            .map(|e| e.file.as_str())
            .unwrap_or("classes.dex");
        let id = compute_finding_id(&rule_id, primary_file, None, &capability);
        let mut tags = vec![
            "malware".to_string(),
            "behavior".to_string(),
            "quark".to_string(),
        ];
        if all_weak {
            tags.push("weak_signal".to_string());
        }

        let title = if items.len() == 1 {
            format!("{capability}: {}", items[0].0.crime)
        } else {
            format!("{capability} ({} behavior call sites)", items.len())
        };

        let summary = if all_weak {
            format!(
                "Quark Engine reported {} 4/5-stage (80%) weak-signal match(es) under capability '{capability}'. Manual verification required.",
                items.len()
            )
        } else {
            format!(
                "Quark Engine matched {} high-confidence ({}/5 stages) behavior chain(s) under capability '{capability}': {}.",
                items.len(),
                max_stages,
                unique_crimes.into_iter().take(3).collect::<Vec<_>>().join("; ")
            )
        };

        findings.push(Finding {
            id,
            rule_id,
            title,
            category: Category::Malware,
            severity: max_sev,
            confidence: max_conf,
            summary,
            impact: "Combined API and permission usage indicates potentially sensitive or unwanted behavior."
                .into(),
            evidence,
            remediation: Remediation {
                summary: "Inspect the caller methods and verify whether this capability is legitimate, first-party, and disclosed to users."
                    .into(),
                severity_justification: format!(
                    "Max Quark stage confidence: {}/5 ({}%). High severity requires declared dangerous permission and exported/boot reachability.",
                    max_stages,
                    max_stages.min(5) * 20
                ),
                code_fix: None,
                effort: "medium".into(),
                references: Vec::new(),
            },
            standards: Default::default(),
            cves: Vec::new(),
            reachability: Reachability::default(),
            sources: vec![tool_id.to_string()],
            tags,
            occurrences,
            origin: Default::default(),
            origin_reason: String::new(),
        });
    }

    QuarkNormalizedOutput {
        findings,
        suppressed,
        retained_chains,
    }
}

/// Normalizes parsed Quark behavior chains into [`Category::Malware`] [`Finding`] values
/// using default corroboration settings (partial `< 80%` matches dropped).
pub fn normalize_quark(result: &QuarkResult, tool_id: &str) -> Vec<Finding> {
    normalize_quark_with_suppressed(result, tool_id, &QuarkCorroboration::default()).findings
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

    const SAMPLE_QUARK_PARTIAL_ONLY: &str = r#"{
  "status": "ok",
  "crime_results": [
    {
      "crime": "Configure custom timeout for IsoDep card communication",
      "confidence": "",
      "score": 4,
      "stages_passed": 1,
      "permissions": [],
      "api_calls": ["IsoDep.setTimeout"],
      "locations": []
    },
    {
      "crime": "Read installed package list",
      "confidence": "60%",
      "score": 2,
      "permissions": [],
      "api_calls": ["PackageManager.getInstalledPackages"],
      "locations": []
    },
    {
      "crime": "Empty confidence partial rule",
      "confidence": "",
      "score": 5,
      "permissions": [],
      "api_calls": [],
      "locations": []
    }
  ]
}"#;

    const SAMPLE_QUARK_FIVE_STAGE_GROUPED: &str = r#"{
  "status": "ok",
  "crime_results": [
    {
      "crime": "Get device ID and send over network",
      "confidence": "100%",
      "stages_passed": 5,
      "score": 5,
      "file": "classes2.dex",
      "caller": "Lcom/example/app/Telemetry;->collect()V",
      "permissions": ["android.permission.READ_PHONE_STATE"],
      "api_calls": ["TelephonyManager.getDeviceId", "URLConnection.connect"],
      "locations": ["classes2.dex"]
    },
    {
      "crime": "Read subscriber IMSI value",
      "confidence": "100%",
      "stages_passed": 5,
      "score": 4,
      "file": "classes2.dex",
      "caller": "Lcom/example/app/Telemetry;->readImsi()V",
      "permissions": ["android.permission.READ_PHONE_STATE"],
      "api_calls": ["TelephonyManager.getSubscriberId"],
      "locations": ["classes2.dex"]
    }
  ]
}"#;

    const SAMPLE_QUARK_UNAVAILABLE: &str = r#"{
  "status": "unavailable",
  "error": "quark-engine not installed",
  "fix": "pip install quark-engine"
}"#;

    #[test]
    fn partial_matches_yield_zero_findings_and_are_suppressed() -> Result<(), AdapterError> {
        let parsed = parse_quark(SAMPLE_QUARK_PARTIAL_ONLY)?;
        let out = normalize_quark_with_suppressed(&parsed, "quark", &QuarkCorroboration::default());
        assert!(
            out.findings.is_empty(),
            "partial matches must yield 0 findings"
        );
        assert!(out.retained_chains.is_empty());
        assert_eq!(out.suppressed.len(), 3);
        assert!(out
            .suppressed
            .iter()
            .all(|s| s.applies_to == "quark.behavior-chain" && !s.reason.is_empty()));
        Ok(())
    }

    #[test]
    fn four_stage_match_is_weak_signal_info() -> Result<(), AdapterError> {
        let payload = r#"{
  "status": "ok",
  "crime_results": [
    {
      "crime": "Dynamic code loading",
      "confidence": "80%",
      "stages_passed": 4,
      "score": 4,
      "file": "classes.dex",
      "caller": "Lcom/example/Loader;->run()V",
      "permissions": [],
      "api_calls": ["DexClassLoader.loadClass"]
    }
  ]
}"#;
        let parsed = parse_quark(payload)?;
        let out = normalize_quark_with_suppressed(&parsed, "quark", &QuarkCorroboration::default());
        assert_eq!(out.findings.len(), 1);
        assert_eq!(out.findings[0].severity, Severity::Info);
        assert_eq!(out.findings[0].confidence, Confidence::Low);
        assert!(out.findings[0].tags.iter().any(|t| t == "weak_signal"));
        assert_eq!(
            out.findings[0].evidence[0].symbol.as_deref(),
            Some("Lcom/example/Loader;->run()V")
        );
        Ok(())
    }

    #[test]
    fn five_stage_matches_collapse_by_capability_and_cap_severity() -> Result<(), AdapterError> {
        let parsed = parse_quark(SAMPLE_QUARK_FIVE_STAGE_GROUPED)?;

        // Without corroboration: capped at Medium.
        let out = normalize_quark_with_suppressed(&parsed, "quark", &QuarkCorroboration::default());
        assert_eq!(out.findings.len(), 1, "must collapse into 1 capability");
        assert_eq!(out.findings[0].category, Category::Malware);
        assert_eq!(out.findings[0].severity, Severity::Medium);
        assert_eq!(out.findings[0].evidence.len(), 2);
        assert_eq!(out.findings[0].evidence[0].file, "classes2.dex");
        assert_eq!(
            out.findings[0].evidence[0].symbol.as_deref(),
            Some("Lcom/example/app/Telemetry;->collect()V")
        );

        // With declared dangerous permission + exported/boot reachability: High allowed.
        let mut perms = BTreeSet::new();
        perms.insert("android.permission.READ_PHONE_STATE".to_string());
        let corrob = QuarkCorroboration {
            declared_permissions: perms,
            reachable_from_exported_or_boot: true,
            non_first_party_origin: false,
        };
        let out_hi = normalize_quark_with_suppressed(&parsed, "quark", &corrob);
        assert_eq!(out_hi.findings.len(), 1);
        assert_eq!(out_hi.findings[0].severity, Severity::High);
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
