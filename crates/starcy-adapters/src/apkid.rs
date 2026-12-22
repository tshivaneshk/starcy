//! `apkid --json` parser, normalizer, and [`ToolAdapter`] implementation.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde::Deserialize;
use starcy_model::{
    compute_finding_id, AppContext, Category, Confidence, Evidence, Finding, InputFormat,
    PackerDetection, RawOutput, Reachability, Remediation, Requirement, Severity, Standards,
    Workdir,
};
use tokio::sync::Semaphore;
use tracing::warn;

use crate::adapter::{AdapterError, ToolAdapter};
use crate::runner::{run_command, DiskCache, RunRequest};

#[derive(Debug, Deserialize)]
struct ApkidReport {
    #[serde(default)]
    files: Vec<ApkidFileEntry>,
}

#[derive(Debug, Deserialize)]
struct ApkidFileEntry {
    filename: String,
    #[serde(default)]
    matches: BTreeMap<String, Vec<String>>,
}

/// Parses `apkid --json` stdout into sorted [`PackerDetection`] records.
pub fn parse_apkid(json_output: &str) -> Result<Vec<PackerDetection>, AdapterError> {
    let report: ApkidReport =
        serde_json::from_str(json_output.trim()).map_err(|e| AdapterError::ParseError {
            tool: "apkid".into(),
            message: e.to_string(),
        })?;

    let mut detections = Vec::new();
    for entry in report.files {
        for (raw_kind, names) in entry.matches {
            let kind = raw_kind
                .trim()
                .to_ascii_lowercase()
                .replace([' ', '-'], "_");
            for name in names {
                let trimmed = name.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if is_apkid_tool_noise(trimmed) {
                    tracing::debug!(tool = "apkid", file = %entry.filename, noise = %trimmed, "stripped APKiD tool noise");
                    continue;
                }
                detections.push(PackerDetection {
                    file: entry.filename.clone(),
                    kind: kind.clone(),
                    name: trimmed.to_string(),
                    source: "apkid".into(),
                });
            }
        }
    }

    detections.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.name.cmp(&b.name))
    });
    detections.dedup_by(|a, b| a.file == b.file && a.kind == b.kind && a.name == b.name);
    Ok(detections)
}

fn is_apkid_tool_noise(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower.contains("please file")
        || lower.contains("yara issue")
        || lower.contains("detection issue")
        || lower.starts_with("unknown (")
}

fn is_obfuscator_or_protector_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("dexguard") || lower.contains("proguard") || lower == "r8"
}

/// Normalizes APKiD detections into canonical [`Finding`] records for
/// packers, protectors, obfuscators, anti-VM, and anti-debug signatures.
pub fn normalize_apkid(detections: &[PackerDetection], tool_id: &str) -> Vec<Finding> {
    let mut findings = Vec::new();

    for det in detections {
        let (rule_id, category, severity, summary_prefix) = match det.kind.as_str() {
            "packer" if is_obfuscator_or_protector_name(&det.name) => (
                "android.binary.obfuscator_detected",
                Category::Resilience,
                Severity::Info,
                "Anti-static control present",
            ),
            "packer" => (
                "android.binary.packer_detected",
                Category::Native,
                Severity::Low,
                "APKiD detected a packer",
            ),
            "protector" => (
                "android.binary.protector_detected",
                Category::Resilience,
                Severity::Info,
                "Anti-static control present",
            ),
            "obfuscator" => (
                "android.binary.obfuscator_detected",
                Category::Resilience,
                Severity::Info,
                "Anti-static control present",
            ),
            "anti_vm" => (
                "android.binary.anti_vm_detected",
                Category::Resilience,
                Severity::Info,
                "APKiD detected anti-VM checks (affects dynamic analysis; use dimic bypass hints)",
            ),
            "anti_debug" => (
                "android.binary.anti_debug_detected",
                Category::Resilience,
                Severity::Info,
                "APKiD detected anti-debug checks",
            ),
            "anti_disassembly" => (
                "android.binary.anti_disassembly_detected",
                Category::Resilience,
                Severity::Info,
                "APKiD detected anti-disassembly checks",
            ),
            _ => continue,
        };

        let key = format!("{}:{}", det.kind, det.name);
        let id = compute_finding_id(rule_id, &det.file, None, &key);
        findings.push(Finding {
            id,
            rule_id: rule_id.into(),
            title: format!("{summary_prefix}: {} ({})", det.name, det.file),
            category,
            severity,
            confidence: Confidence::High,
            summary: format!("{summary_prefix} `{}` inside `{}`.", det.name, det.file),
            impact: impact_for_kind(&det.kind).into(),
            evidence: vec![Evidence {
                file: det.file.clone(),
                line_range: None,
                snippet: format!("{}: {}", det.kind, det.name),
                tool: tool_id.into(),
                jadx_link: None,
                symbol: Some(det.name.clone()),
            }],
            remediation: Remediation {
                summary: "Review whether this protection/evasion mechanism is intentional. Packed or evasive code requires dynamic unpacking or manual review to verify runtime behavior.".into(),
                severity_justification: "Binary protection and anti-analysis techniques reduce static visibility and may warrant deeper inspection.".into(),
                code_fix: None,
                effort: "medium".into(),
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
            sources: vec![tool_id.into()],
            tags: vec!["apkid".into(), det.kind.clone()],
            occurrences: Vec::new(),
            origin: Default::default(),
            origin_reason: String::new(),
        });
    }

    findings
}

fn impact_for_kind(kind: &str) -> &'static str {
    match kind {
        "packer" => "Packed DEX/native payloads conceal application code from static inspection until unpacked at runtime.",
        "protector" => "Commercial protectors may tamper with decompilation and obscure security-relevant logic.",
        "obfuscator" => "Code obfuscation increases reverse-engineering effort and can hide sensitive control flows.",
        "anti_vm" => "Anti-VM checks detect emulators or sandboxes and may alter runtime behavior during dynamic analysis.",
        "anti_debug" => "Anti-debug checks detect attached debuggers and may exit or alter behavior under inspection.",
        "anti_disassembly" => "Anti-disassembly techniques hinder static disassembly and reverse engineering.",
        _ => "Binary fingerprinting indicator observed.",
    }
}

/// Stage 1 adapter wrapping `apkid --json`.
#[derive(Debug, Clone)]
pub struct ApkidAdapter {
    executable: PathBuf,
    tool_version: String,
    timeout: Duration,
    cache: Option<DiskCache>,
    semaphore: Option<Arc<Semaphore>>,
}

impl ApkidAdapter {
    /// Creates an adapter pointing to `executable`.
    pub fn new(executable: PathBuf) -> Self {
        Self {
            executable,
            tool_version: "unknown".into(),
            timeout: Duration::from_secs(120),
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
impl ToolAdapter for ApkidAdapter {
    fn id(&self) -> &'static str {
        "apkid"
    }

    fn requires(&self) -> Vec<Requirement> {
        vec![Requirement::Binary {
            name: "apkid".into(),
        }]
    }

    fn applies(&self, ctx: &AppContext) -> bool {
        matches!(ctx.format, InputFormat::Apk | InputFormat::Dex)
    }

    async fn run(&self, ctx: &AppContext, out: &Workdir) -> Result<RawOutput, AdapterError> {
        let req = RunRequest {
            tool_id: self.id().into(),
            executable: self.executable.clone(),
            args: vec![
                OsString::from("--json"),
                ctx.input_path.as_os_str().to_os_string(),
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
        match parse_apkid(&raw.stdout) {
            Ok(detections) => normalize_apkid(&detections, self.id()),
            Err(err) => {
                warn!(tool = self.id(), error = %err, "failed to parse apkid output");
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

    const SAMPLE_APKID: &str = r#"{
  "apkid_version": "2.1.5",
  "rules_sha256": "deadbeef",
  "files": [
    {
      "filename": "sample.apk!classes.dex",
      "matches": {
        "compiler": ["r8"],
        "packer": ["Bangcle"],
        "protector": ["SecShell"],
        "obfuscator": ["Obfuscator-LLVM"],
        "anti_vm": ["Build.FINGERPRINT check"],
        "anti_debug": ["Debug.isDebuggerConnected() check"]
      }
    }
  ]
}"#;

    #[test]
    fn parses_apkid_json_and_sorts_deterministically() -> Result<(), AdapterError> {
        let detections = parse_apkid(SAMPLE_APKID)?;
        assert_eq!(detections.len(), 6);
        assert_eq!(detections[0].kind, "anti_debug");
        assert_eq!(detections[1].kind, "anti_vm");
        assert_eq!(detections[2].kind, "compiler");
        assert_eq!(detections[3].kind, "obfuscator");
        assert_eq!(detections[4].kind, "packer");
        assert_eq!(detections[5].kind, "protector");
        Ok(())
    }

    #[test]
    fn normalizes_security_relevant_apkid_findings_only() -> Result<(), AdapterError> {
        let detections = parse_apkid(SAMPLE_APKID)?;
        let findings = normalize_apkid(&detections, "apkid");
        assert_eq!(findings.len(), 5);
        assert!(findings
            .iter()
            .any(|f| f.rule_id == "android.binary.packer_detected"));
        assert!(findings
            .iter()
            .any(|f| f.rule_id == "android.binary.protector_detected"));
        assert!(findings
            .iter()
            .any(|f| f.rule_id == "android.binary.obfuscator_detected"));
        assert!(findings.iter().any(|f| {
            f.rule_id == "android.binary.anti_vm_detected" && f.category == Category::Resilience
        }));
        assert!(findings.iter().any(|f| {
            f.rule_id == "android.binary.anti_debug_detected" && f.category == Category::Resilience
        }));
        assert!(!findings.iter().any(|f| f.title.contains("r8")));
        Ok(())
    }

    #[test]
    fn rejects_invalid_apkid_json() {
        let err = parse_apkid("not json");
        assert!(matches!(err, Err(AdapterError::ParseError { .. })));
    }

    #[test]
    fn reclassifies_dexguard_strips_noise_and_adds_dimic_hint_wp8() -> Result<(), AdapterError> {
        let json = r#"{
  "files": [
    {
      "filename": "app.apk!classes.dex",
      "matches": {
        "packer": ["DexGuard", "DexGuard"],
        "compiler": ["unknown (please file detection issue!)", "yara issue #123"],
        "anti_vm": ["Build.MANUFACTURER check"]
      }
    }
  ]
}"#;
        let detections = parse_apkid(json)?;
        assert_eq!(
            detections.len(),
            2,
            "noise stripped and DexGuard deduped: {detections:?}"
        );
        let findings = normalize_apkid(&detections, "apkid");
        let dg = findings
            .iter()
            .find(|f| f.title.contains("DexGuard"))
            .ok_or_else(|| AdapterError::ParseError {
                tool: "apkid".into(),
                message: "DexGuard missing".into(),
            })?;
        assert_eq!(dg.category, Category::Resilience);
        assert_eq!(dg.severity, Severity::Info);
        assert!(dg.title.contains("Anti-static control present"));

        let vm = findings
            .iter()
            .find(|f| f.rule_id == "android.binary.anti_vm_detected")
            .ok_or_else(|| AdapterError::ParseError {
                tool: "apkid".into(),
                message: "anti_vm missing".into(),
            })?;
        assert!(vm.title.contains("dimic bypass hints"));
        Ok(())
    }
}
