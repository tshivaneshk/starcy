//! Ghidra headless deep-mode native binary adapter, JSON parser, and normalizer.
//!
//! Strictly gated to `--deep` / `--profile deep` scans on flagged `.so` native
//! libraries. Invokes `analyzeHeadless.bat` on Windows (or `analyzeHeadless` on
//! other platforms) using argument arrays and double semaphore permit weight.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use starcy_model::{
    compute_finding_id, AppContext, Category, Confidence, Evidence, Finding, LineRange, RawOutput,
    Reachability, Remediation, Requirement, Severity, Standards, Workdir,
};
use tokio::sync::Semaphore;

use crate::adapter::{AdapterError, ToolAdapter};
use crate::flowdroid::DEEP_SEMAPHORE_WEIGHT;
use crate::runner::{DiskCache, RunRequest};

/// Function record emitted by the Ghidra headless analysis script.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GhidraFunction {
    /// Function symbol or auto-generated name.
    #[serde(default)]
    pub name: String,
    /// Hex or symbolic entry address (e.g., `"0x1040"`).
    #[serde(default)]
    pub address: String,
    /// True if the script flagged this function as suspicious.
    #[serde(default)]
    pub suspicious: bool,
    /// Optional reason why the function was flagged.
    #[serde(default)]
    pub reason: Option<String>,
    /// Notable callees referenced inside this function.
    #[serde(default)]
    pub calls: Vec<String>,
}

/// Structured report emitted by Ghidra headless JSON export.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GhidraReport {
    /// Relative or absolute path to the analyzed `.so` library.
    #[serde(default)]
    pub binary: String,
    /// Architecture string (e.g., `AARCH64:LE:64:v8A`).
    #[serde(default)]
    pub arch: Option<String>,
    /// Discovered/flagged functions.
    #[serde(default)]
    pub functions: Vec<GhidraFunction>,
    /// Exported JNI functions (`Java_*`, `JNI_OnLoad`, etc.).
    #[serde(default)]
    pub jni_exports: Vec<String>,
    /// Detected cryptographic API/symbol references.
    #[serde(default)]
    pub crypto_calls: Vec<String>,
    /// Detected process execution / shell API references.
    #[serde(default)]
    pub exec_calls: Vec<String>,
}

/// Parses JSON output from a Ghidra headless post-script into a [`GhidraReport`].
pub fn parse_ghidra_json(json: &str) -> Result<GhidraReport, AdapterError> {
    let trimmed = json.trim();
    if trimmed.is_empty() {
        return Ok(GhidraReport::default());
    }
    serde_json::from_str(trimmed).map_err(|e| AdapterError::ParseError {
        tool: "ghidra".into(),
        message: e.to_string(),
    })
}

/// Normalizes a [`GhidraReport`] into canonical [`Finding`] records.
pub fn normalize_ghidra(report: &GhidraReport) -> Vec<Finding> {
    let mut findings = Vec::new();
    let binary = if report.binary.trim().is_empty() {
        "lib/arm64-v8a/unknown.so"
    } else {
        report.binary.trim()
    };

    for call in &report.exec_calls {
        let trimmed = call.trim();
        if trimmed.is_empty() {
            continue;
        }
        let rule_id = "ghidra.native_exec_call";
        let snippet = format!("exec_call: {trimmed}");
        findings.push(Finding {
            id: compute_finding_id(rule_id, binary, None, trimmed),
            rule_id: rule_id.into(),
            title: format!("Native command execution reference `{trimmed}` in {binary}"),
            category: Category::Native,
            severity: Severity::High,
            confidence: Confidence::High,
            summary: format!(
                "Ghidra headless analysis observed process execution reference `{trimmed}` inside `{binary}`."
            ),
            impact: "If attacker-controlled input reaches native execution APIs, arbitrary command execution may occur.".into(),
            evidence: vec![Evidence {
                file: binary.into(),
                line_range: Some(LineRange::single(1)),
                snippet,
                tool: "ghidra".into(),
                jadx_link: None,
                symbol: Some(trimmed.to_string()),
            }],
            remediation: Remediation {
                summary: "Eliminate shell/command execution calls in native code or strictly allowlist arguments without invoking a shell.".into(),
                severity_justification: "Direct process execution primitives carry high risk when reachable from untrusted input.".into(),
                code_fix: None,
                effort: "high".into(),
                references: Vec::new(),
            },
            standards: Standards {
                masvs: vec!["MASVS-CODE-4".into()],
                mastg: Vec::new(),
                cwe: vec!["CWE-78".into()],
                cvss_score: None,
                cvss_vector: None,
            },
            cves: Vec::new(),
            reachability: Reachability::default(),
            sources: vec!["ghidra".into()],
            tags: vec!["deep".into(), "native".into(), "ghidra".into()],
            occurrences: Vec::new(),
            origin: Default::default(),
            origin_reason: String::new(),
        });
    }

    for call in &report.crypto_calls {
        let trimmed = call.trim();
        if trimmed.is_empty() {
            continue;
        }
        let rule_id = "ghidra.native_crypto_call";
        let snippet = format!("crypto_call: {trimmed}");
        findings.push(Finding {
            id: compute_finding_id(rule_id, binary, None, trimmed),
            rule_id: rule_id.into(),
            title: format!("Native crypto reference `{trimmed}` in {binary}"),
            category: Category::Crypto,
            severity: Severity::Medium,
            confidence: Confidence::Medium,
            summary: format!(
                "Ghidra headless analysis observed cryptographic symbol/call `{trimmed}` in `{binary}`."
            ),
            impact: "Custom or legacy native cryptography may contain weak algorithms, hardcoded keys, or improper modes.".into(),
            evidence: vec![Evidence {
                file: binary.into(),
                line_range: Some(LineRange::single(1)),
                snippet,
                tool: "ghidra".into(),
                jadx_link: None,
                symbol: Some(trimmed.to_string()),
            }],
            remediation: Remediation {
                summary: "Prefer platform-backed authenticated encryption (e.g., AES-GCM via Android Keystore) over legacy or custom native crypto.".into(),
                severity_justification: "Native crypto calls warrant manual verification of algorithm strength and key management.".into(),
                code_fix: None,
                effort: "medium".into(),
                references: Vec::new(),
            },
            standards: Standards {
                masvs: vec!["MASVS-CRYPTO-1".into()],
                mastg: Vec::new(),
                cwe: vec!["CWE-327".into()],
                cvss_score: None,
                cvss_vector: None,
            },
            cves: Vec::new(),
            reachability: Reachability::default(),
            sources: vec!["ghidra".into()],
            tags: vec!["deep".into(), "native".into(), "crypto".into()],
            occurrences: Vec::new(),
            origin: Default::default(),
            origin_reason: String::new(),
        });
    }

    for func in &report.functions {
        if !func.suspicious {
            continue;
        }
        let rule_id = "ghidra.suspicious_function";
        let reason = func
            .reason
            .as_deref()
            .unwrap_or("flagged by Ghidra heuristic script");
        let snippet = format!("{} @ {} ({reason})", func.name, func.address);
        findings.push(Finding {
            id: compute_finding_id(rule_id, binary, None, &func.name),
            rule_id: rule_id.into(),
            title: format!("Suspicious native function `{}` in {binary}", func.name),
            category: Category::Native,
            severity: Severity::Medium,
            confidence: Confidence::Medium,
            summary: format!(
                "Function `{}` at `{}` in `{binary}` was flagged: {reason}.",
                func.name, func.address
            ),
            impact: "Suspicious native routines may implement anti-tamper bypasses, unsafe memory handling, or hidden network/exec logic.".into(),
            evidence: vec![Evidence {
                file: binary.into(),
                line_range: Some(LineRange::single(1)),
                snippet,
                tool: "ghidra".into(),
                jadx_link: None,
                symbol: Some(func.name.clone()),
            }],
            remediation: Remediation {
                summary: "Audit the flagged native function for memory safety issues, unsafe libc usage, and unintended side effects.".into(),
                severity_justification: "Heuristic flag from deep native decompilation analysis.".into(),
                code_fix: None,
                effort: "medium".into(),
                references: Vec::new(),
            },
            standards: Standards {
                masvs: vec!["MASVS-CODE-4".into()],
                mastg: Vec::new(),
                cwe: Vec::new(),
                cvss_score: None,
                cvss_vector: None,
            },
            cves: Vec::new(),
            reachability: Reachability::default(),
            sources: vec!["ghidra".into()],
            tags: vec!["deep".into(), "native".into(), "ghidra".into()],
            occurrences: Vec::new(),
            origin: Default::default(),
            origin_reason: String::new(),
        });
    }

    if !report.jni_exports.is_empty() {
        let rule_id = "ghidra.jni_exports";
        let preview = report
            .jni_exports
            .iter()
            .take(5)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        let snippet = format!("{} JNI export(s): {preview}", report.jni_exports.len());
        findings.push(Finding {
            id: compute_finding_id(rule_id, binary, None, &preview),
            rule_id: rule_id.into(),
            title: format!("{} JNI export(s) discovered in {binary}", report.jni_exports.len()),
            category: Category::Native,
            severity: Severity::Info,
            confidence: Confidence::Confirmed,
            summary: format!("Ghidra identified JNI bridge exports in `{binary}`: {preview}."),
            impact: "Informational: JNI exports define the Java-to-native attack surface requiring input validation.".into(),
            evidence: vec![Evidence {
                file: binary.into(),
                line_range: Some(LineRange::single(1)),
                snippet,
                tool: "ghidra".into(),
                jadx_link: None,
                symbol: report.jni_exports.first().cloned(),
            }],
            remediation: Remediation {
                summary: "Ensure all JNI entry points validate lengths, nullability, and bounds before native memory operations.".into(),
                severity_justification: "Informational inventory of native JNI entry points.".into(),
                code_fix: None,
                effort: "low".into(),
                references: Vec::new(),
            },
            standards: Standards {
                masvs: vec!["MASVS-CODE-4".into()],
                mastg: Vec::new(),
                cwe: Vec::new(),
                cvss_score: None,
                cvss_vector: None,
            },
            cves: Vec::new(),
            reachability: Reachability::default(),
            sources: vec!["ghidra".into()],
            tags: vec!["deep".into(), "native".into(), "jni".into()],
            occurrences: Vec::new(),
            origin: Default::default(),
            origin_reason: String::new(),
        });
    }

    findings
}

fn default_headless_binary() -> &'static str {
    if cfg!(windows) {
        "analyzeHeadless.bat"
    } else {
        "analyzeHeadless"
    }
}

fn has_so_in_inventory(ctx: &AppContext) -> bool {
    ctx.inventory
        .iter()
        .any(|e| e.path.to_ascii_lowercase().ends_with(".so"))
}

/// Deep-mode Ghidra headless adapter for flagged native `.so` libraries.
pub struct GhidraAdapter {
    binary: PathBuf,
    deep_mode: bool,
    flagged_libs: Vec<String>,
    script_path: Option<PathBuf>,
    timeout: Duration,
    semaphore: Arc<Semaphore>,
    cache: Option<DiskCache>,
}

impl GhidraAdapter {
    /// Creates a new `GhidraAdapter` with `deep_mode = false` (skipped by default).
    pub fn new(semaphore: Arc<Semaphore>, cache: Option<DiskCache>) -> Self {
        Self {
            binary: PathBuf::from(default_headless_binary()),
            deep_mode: false,
            flagged_libs: Vec::new(),
            script_path: None,
            timeout: Duration::from_secs(600),
            semaphore,
            cache,
        }
    }

    /// Creates a new `GhidraAdapter` enabled for deep-mode scans.
    pub fn deep(semaphore: Arc<Semaphore>, cache: Option<DiskCache>) -> Self {
        Self::new(semaphore, cache).with_deep_mode(true)
    }

    /// Sets whether deep mode is active.
    pub fn with_deep_mode(mut self, is_deep: bool) -> Self {
        self.deep_mode = is_deep;
        self
    }

    /// Sets the list of flagged `.so` library paths to analyze.
    pub fn with_flagged_libs(mut self, libs: Vec<String>) -> Self {
        self.flagged_libs = libs;
        self
    }

    /// Sets the path to the Ghidra post-analysis script producing JSON output.
    pub fn with_script_path(mut self, script_path: PathBuf) -> Self {
        self.script_path = Some(script_path);
        self
    }

    /// Overrides the `analyzeHeadless` binary path.
    pub fn with_binary(mut self, binary: PathBuf) -> Self {
        self.binary = binary;
        self
    }

    /// Overrides the hard execution timeout.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Strictly gates Ghidra execution on deep mode and presence of target `.so` libraries.
    pub fn applies_deep(ctx: &AppContext, is_deep: bool, flagged_libs: &[String]) -> bool {
        if !is_deep {
            return false;
        }
        if !flagged_libs.is_empty() {
            return true;
        }
        has_so_in_inventory(ctx)
    }
}

#[async_trait]
impl ToolAdapter for GhidraAdapter {
    fn id(&self) -> &'static str {
        "ghidra"
    }

    fn requires(&self) -> Vec<Requirement> {
        vec![
            Requirement::Binary {
                name: default_headless_binary().into(),
            },
            Requirement::Java { min_major: 17 },
        ]
    }

    fn applies(&self, ctx: &AppContext) -> bool {
        Self::applies_deep(ctx, self.deep_mode, &self.flagged_libs)
    }

    async fn run(&self, ctx: &AppContext, out: &Workdir) -> Result<RawOutput, AdapterError> {
        let extracted = ctx.extracted_dir.as_ref().unwrap_or(&ctx.workdir);
        let target_rel = self.flagged_libs.first().cloned().or_else(|| {
            ctx.inventory
                .iter()
                .find(|e| e.path.to_ascii_lowercase().ends_with(".so"))
                .map(|e| e.path.clone())
        });
        let Some(rel) = target_rel else {
            return Ok(RawOutput {
                tool_id: self.id().into(),
                exit_code: Some(0),
                stdout: String::new(),
                stderr: "no .so library available for Ghidra analysis".into(),
                output_files: Vec::new(),
                duration_ms: 0,
                cache_hit: false,
            });
        };

        let target_so = extracted.join(&rel);
        let proj_dir = out.child("ghidra_proj");
        let report_json = out.child("ghidra_report.json");

        let mut args = vec![
            proj_dir.into_os_string(),
            "starcy_proj".into(),
            "-import".into(),
            target_so.into_os_string(),
            "-deleteProject".into(),
        ];
        if let Some(script) = &self.script_path {
            if let Some(script_dir) = script.parent() {
                args.push("-scriptPath".into());
                args.push(script_dir.as_os_str().to_os_string());
            }
            if let Some(script_name) = script.file_name() {
                args.push("-postScript".into());
                args.push(script_name.to_os_string());
                args.push(report_json.clone().into_os_string());
            }
        }

        let req = RunRequest {
            tool_id: self.id().into(),
            executable: self.binary.clone(),
            args,
            cwd: Some(out.root.clone()),
            timeout: self.timeout,
            tool_version: "unknown".into(),
            input_sha256: ctx.hashes.sha256.clone(),
            permits: DEEP_SEMAPHORE_WEIGHT.min(self.semaphore.available_permits().max(1) as u32),
        };
        let raw = crate::runner::run_command_capturing_file(
            &req,
            Some(&self.semaphore),
            self.cache.as_ref(),
            Some(&report_json),
            false,
        )
        .await?;
        Ok(raw)
    }

    fn normalize(&self, raw: RawOutput) -> Vec<Finding> {
        let mut payload = String::new();
        for path in &raw.output_files {
            if let Ok(content) = std::fs::read_to_string(path) {
                if !content.trim().is_empty() {
                    payload = content;
                    break;
                }
            }
        }
        if payload.is_empty() {
            payload = raw.stdout;
        }
        match parse_ghidra_json(&payload) {
            Ok(report) => normalize_ghidra(&report),
            Err(_) => Vec::new(),
        }
    }

    fn timeout(&self) -> Duration {
        self.timeout
    }
}
