//! Rizin (`rz-bin` / `rizin`) deep-mode fallback adapter, JSON parser, and normalizer.
//!
//! Runs when Ghidra is unavailable or times out on flagged `.so` libraries.
//! Parses `rz-bin -ij` JSON output into structured imports, exports, symbols,
//! sections, and strings, then emits canonical [`Finding`] records.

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
use crate::runner::{run_command, DiskCache, RunRequest};
use crate::secrets_native::{cleartext_endpoint_to_finding, scan_text};

/// Imported or exported symbol entry emitted by `rz-bin -ij`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RizinSymbol {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub vaddr: u64,
    #[serde(default, rename = "type")]
    pub sym_type: String,
    #[serde(default)]
    pub bind: String,
}

/// Extracted string entry emitted by `rz-bin -izj` / JSON export.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RizinString {
    #[serde(default)]
    pub string: String,
    #[serde(default)]
    pub vaddr: u64,
    #[serde(default)]
    pub section: String,
}

/// Basic binary metadata inside `rz-bin -ij` (`info` / `bin`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RizinBinInfo {
    #[serde(default)]
    pub arch: String,
    #[serde(default)]
    pub bits: Option<u32>,
    #[serde(default)]
    pub os: String,
    #[serde(default)]
    pub pic: Option<bool>,
    #[serde(default)]
    pub nx: Option<bool>,
    #[serde(default)]
    pub canary: Option<bool>,
}

/// Structured report parsed from `rz-bin -ij` or custom `rizin` JSON output.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RizinReport {
    #[serde(default, alias = "bin")]
    pub info: Option<RizinBinInfo>,
    #[serde(default)]
    pub imports: Vec<RizinSymbol>,
    #[serde(default)]
    pub exports: Vec<RizinSymbol>,
    #[serde(default)]
    pub symbols: Vec<RizinSymbol>,
    #[serde(default)]
    pub strings: Vec<RizinString>,
}

const DANGEROUS_IMPORTS: &[&str] = &[
    "system", "popen", "execve", "execl", "execlp", "execvp", "dlopen", "dlsym", "ptrace",
    "strcpy", "strcat", "sprintf", "vsprintf", "gets",
];

const WEAK_CRYPTO_IMPORTS: &[&str] = &[
    "MD5",
    "MD5_Init",
    "MD5_Final",
    "SHA1",
    "SHA1_Init",
    "DES_ecb_encrypt",
    "DES_cbc_encrypt",
    "RC4",
    "RC4_set_key",
];

/// Parses JSON output from `rz-bin -ij` (or combined `rizin` JSON) into a [`RizinReport`].
pub fn parse_rizin_json(json: &str) -> Result<RizinReport, AdapterError> {
    let trimmed = json.trim();
    if trimmed.is_empty() {
        return Ok(RizinReport::default());
    }
    serde_json::from_str(trimmed).map_err(|e| AdapterError::ParseError {
        tool: "rizin".into(),
        message: e.to_string(),
    })
}

/// Normalizes a [`RizinReport`] into canonical [`Finding`] records.
pub fn normalize_rizin(report: &RizinReport, binary_path: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let binary = if binary_path.trim().is_empty() {
        "lib/arm64-v8a/unknown.so"
    } else {
        binary_path.trim()
    };

    for imp in &report.imports {
        let name = imp.name.trim();
        if name.is_empty() {
            continue;
        }
        if DANGEROUS_IMPORTS
            .iter()
            .any(|d| name == *d || name.ends_with(&format!("@{d}")))
        {
            let rule_id = "rizin.dangerous_import";
            let snippet = format!("import {name} @ 0x{:x}", imp.vaddr);
            findings.push(Finding {
                id: compute_finding_id(rule_id, binary, None, name),
                rule_id: rule_id.into(),
                title: format!("Dangerous native import `{name}` in {binary}"),
                category: Category::Native,
                severity: if matches!(name, "system" | "popen" | "execve" | "execl" | "gets") {
                    Severity::High
                } else {
                    Severity::Medium
                },
                confidence: Confidence::High,
                summary: format!("Rizin (`rz-bin`) identified potentially unsafe imported symbol `{name}` in `{binary}`."),
                impact: "Unsafe libc or dynamic execution imports increase risk of command injection, memory corruption, or anti-analysis behavior.".into(),
                evidence: vec![Evidence {
                    file: binary.into(),
                    line_range: Some(LineRange::single(1)),
                    snippet,
                    tool: "rizin".into(),
                    jadx_link: None,
                    symbol: Some(name.to_string()),
                }],
                remediation: Remediation {
                    summary: "Replace unsafe libc calls with bounds-checked alternatives and avoid shell execution primitives.".into(),
                    severity_justification: format!("Imported native symbol `{name}` is commonly associated with memory safety or exec risk."),
                    code_fix: None,
                    effort: "medium".into(),
                    references: Vec::new(),
                },
                standards: Standards {
                    masvs: vec!["MASVS-CODE-4".into()],
                    mastg: Vec::new(),
                    cwe: vec![if matches!(name, "system" | "popen" | "execve" | "execl") {
                        "CWE-78".into()
                    } else {
                        "CWE-120".into()
                    }],
                    cvss_score: None,
                    cvss_vector: None,
                },
                cves: Vec::new(),
                reachability: Reachability::default(),
                sources: vec!["rizin".into()],
                tags: vec!["deep".into(), "native".into(), "rizin".into()],
                occurrences: Vec::new(),
                origin: Default::default(),
                origin_reason: String::new(),
            });
        } else if WEAK_CRYPTO_IMPORTS.contains(&name) {
            let rule_id = "rizin.weak_crypto_import";
            let snippet = format!("import {name} @ 0x{:x}", imp.vaddr);
            findings.push(Finding {
                id: compute_finding_id(rule_id, binary, None, name),
                rule_id: rule_id.into(),
                title: format!("Legacy/weak crypto import `{name}` in {binary}"),
                category: Category::Crypto,
                severity: Severity::Medium,
                confidence: Confidence::High,
                summary: format!("Rizin (`rz-bin`) observed legacy cryptographic symbol `{name}` imported by `{binary}`."),
                impact: "Legacy hash or cipher primitives (MD5, SHA-1, DES, RC4) may allow collisions, tampering, or plaintext recovery.".into(),
                evidence: vec![Evidence {
                    file: binary.into(),
                    line_range: Some(LineRange::single(1)),
                    snippet,
                    tool: "rizin".into(),
                    jadx_link: None,
                    symbol: Some(name.to_string()),
                }],
                remediation: Remediation {
                    summary: "Migrate to modern algorithms (SHA-256+, AES-GCM, ChaCha20-Poly1305).".into(),
                    severity_justification: format!("Weak cryptographic primitive `{name}` imported in native binary."),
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
                sources: vec!["rizin".into()],
                tags: vec!["deep".into(), "native".into(), "crypto".into()],
                occurrences: Vec::new(),
                origin: Default::default(),
                origin_reason: String::new(),
            });
        }
    }

    let jni_exports: Vec<String> = report
        .exports
        .iter()
        .chain(report.symbols.iter())
        .map(|s| s.name.trim())
        .filter(|n| n.starts_with("Java_") || *n == "JNI_OnLoad")
        .map(String::from)
        .collect();

    if !jni_exports.is_empty() {
        let mut unique = jni_exports;
        unique.sort();
        unique.dedup();
        let preview = unique
            .iter()
            .take(5)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        let rule_id = "rizin.jni_exports";
        let snippet = format!("{} JNI export(s): {preview}", unique.len());
        findings.push(Finding {
            id: compute_finding_id(rule_id, binary, None, &preview),
            rule_id: rule_id.into(),
            title: format!(
                "{} JNI export(s) in {binary} (rizin fallback)",
                unique.len()
            ),
            category: Category::Native,
            severity: Severity::Info,
            confidence: Confidence::Confirmed,
            summary: format!(
                "Rizin (`rz-bin`) identified JNI entry points in `{binary}`: {preview}."
            ),
            impact: "Informational: JNI exports define the Java-to-native interface boundary."
                .into(),
            evidence: vec![Evidence {
                file: binary.into(),
                line_range: Some(LineRange::single(1)),
                snippet,
                tool: "rizin".into(),
                jadx_link: None,
                symbol: unique.first().cloned(),
            }],
            remediation: Remediation {
                summary: "Validate all arguments received across JNI boundaries.".into(),
                severity_justification: "Informational JNI symbol inventory.".into(),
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
            sources: vec!["rizin".into()],
            tags: vec!["deep".into(), "native".into(), "jni".into()],
            occurrences: Vec::new(),
            origin: Default::default(),
            origin_reason: String::new(),
        });
    }

    if !report.strings.is_empty() {
        let joined = report
            .strings
            .iter()
            .map(|s| s.string.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        let scan = scan_text(&joined, binary, "rizin");
        for ep in &scan.endpoints {
            if ep.cleartext {
                let mut finding = cleartext_endpoint_to_finding(ep, "rizin");
                if !finding.sources.iter().any(|s| s == "rizin") {
                    finding.sources.push("rizin".into());
                }
                if !finding.tags.iter().any(|t| t == "native") {
                    finding.tags.push("native".into());
                }
                findings.push(finding);
            }
        }
    }

    findings
}

fn has_so_in_inventory(ctx: &AppContext) -> bool {
    ctx.inventory
        .iter()
        .any(|e| e.path.to_ascii_lowercase().ends_with(".so"))
}

/// Deep-mode Rizin / `rz-bin` fallback adapter when Ghidra is missing or times out.
pub struct RizinAdapter {
    binary: PathBuf,
    deep_mode: bool,
    flagged_libs: Vec<String>,
    timeout: Duration,
    semaphore: Arc<Semaphore>,
    cache: Option<DiskCache>,
}

impl RizinAdapter {
    /// Creates a new `RizinAdapter` with `deep_mode = false` (skipped by default).
    pub fn new(semaphore: Arc<Semaphore>, cache: Option<DiskCache>) -> Self {
        Self {
            binary: PathBuf::from("rz-bin"),
            deep_mode: false,
            flagged_libs: Vec::new(),
            timeout: Duration::from_secs(120),
            semaphore,
            cache,
        }
    }

    /// Creates a new `RizinAdapter` enabled for deep-mode fallback scans.
    pub fn deep(semaphore: Arc<Semaphore>, cache: Option<DiskCache>) -> Self {
        Self::new(semaphore, cache).with_deep_mode(true)
    }

    /// Sets whether deep mode is active.
    pub fn with_deep_mode(mut self, is_deep: bool) -> Self {
        self.deep_mode = is_deep;
        self
    }

    /// Sets the list of flagged `.so` library paths to inspect.
    pub fn with_flagged_libs(mut self, libs: Vec<String>) -> Self {
        self.flagged_libs = libs;
        self
    }

    /// Overrides the `rz-bin` / `rizin` executable path.
    pub fn with_binary(mut self, binary: PathBuf) -> Self {
        self.binary = binary;
        self
    }

    /// Overrides the hard execution timeout.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Strictly gates Rizin fallback execution on deep mode and available `.so` libraries.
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
impl ToolAdapter for RizinAdapter {
    fn id(&self) -> &'static str {
        "rizin"
    }

    fn requires(&self) -> Vec<Requirement> {
        vec![Requirement::Binary {
            name: "rz-bin".into(),
        }]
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
                stderr: "no .so library available for Rizin analysis".into(),
                output_files: Vec::new(),
                duration_ms: 0,
                cache_hit: false,
            });
        };

        let target_so = extracted.join(&rel);
        let req = RunRequest {
            tool_id: self.id().into(),
            executable: self.binary.clone(),
            args: vec!["-ij".into(), target_so.into_os_string()],
            cwd: Some(out.root.clone()),
            timeout: self.timeout,
            tool_version: "unknown".into(),
            input_sha256: ctx.hashes.sha256.clone(),
            permits: DEEP_SEMAPHORE_WEIGHT,
        };
        let mut raw = run_command(&req, Some(&self.semaphore), self.cache.as_ref()).await?;
        raw.stderr = format!("binary={rel}\n{}", raw.stderr);
        Ok(raw)
    }

    fn normalize(&self, raw: RawOutput) -> Vec<Finding> {
        let binary_hint = raw
            .stderr
            .lines()
            .find_map(|l| l.strip_prefix("binary="))
            .unwrap_or("lib/arm64-v8a/unknown.so");
        match parse_rizin_json(&raw.stdout) {
            Ok(report) => normalize_rizin(&report, binary_hint),
            Err(_) => Vec::new(),
        }
    }

    fn timeout(&self) -> Duration {
        self.timeout
    }
}
