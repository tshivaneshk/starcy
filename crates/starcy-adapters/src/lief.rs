//! LIEF Python sidecar parser, normalizer, and [`ToolAdapter`] implementation.
//!
//! Invokes `sidecars/python/lief_worker.py` to extract deterministic ELF, DEX,
//! and OAT metadata. Gracefully handles `status: "unavailable"` as
//! [`StageStatus::Degraded`].

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde::Deserialize;
use starcy_model::{
    compute_finding_id, AppContext, Category, ChecksecResult, Confidence, Evidence, Finding,
    NativeLibInfo, RawOutput, Reachability, Remediation, Requirement, Severity, StageHealth,
    StageStatus, Standards, Workdir,
};
use tokio::sync::Semaphore;
use tracing::warn;

use crate::adapter::{AdapterError, ToolAdapter};
use crate::runner::{run_command, DiskCache, RunRequest};

/// Parsed section entry emitted by `lief_worker.py`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct LiefSection {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub virtual_address: u64,
    #[serde(default)]
    pub flags: serde_json::Value,
}

/// Parsed ELF security hardening flags emitted by `lief_worker.py`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct LiefSecurityFlags {
    #[serde(default)]
    pub canary: Option<bool>,
    #[serde(default)]
    pub fortify: Option<bool>,
    #[serde(default)]
    pub nx: Option<bool>,
    #[serde(default)]
    pub pie: Option<bool>,
    #[serde(default)]
    pub relro: Option<String>,
    #[serde(default)]
    pub stripped: Option<bool>,
}

/// Parsed DEX/OAT metadata emitted by `lief_worker.py`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct LiefDexMetadata {
    #[serde(default)]
    pub classes_count: u64,
    #[serde(default)]
    pub methods_count: u64,
    #[serde(default)]
    pub strings_count: u64,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub dex_files_count: Option<u64>,
}

/// Structured ELF/DEX/OAT metadata extracted by `lief_worker.py`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiefMetadata {
    pub path: String,
    pub format: String,
    pub arch: String,
    pub entrypoint: Option<u64>,
    pub libraries: Vec<String>,
    pub imports: Vec<String>,
    pub exports: Vec<String>,
    pub sections: Vec<LiefSection>,
    pub security_flags: LiefSecurityFlags,
    pub dex_metadata: Option<LiefDexMetadata>,
}

/// Top-level result returned by [`parse_lief`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LiefResult {
    /// Sidecar succeeded and emitted metadata.
    Ok(Box<LiefMetadata>),
    /// Optional Python dependency (`lief`) is not installed.
    Unavailable {
        error: String,
        fix_command: Option<String>,
    },
    /// Sidecar reported an execution or parse error.
    Error { error: String, path: Option<String> },
}

#[derive(Debug, Deserialize)]
struct RawLiefPayload {
    #[serde(default)]
    status: String,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    fix: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    format: String,
    #[serde(default)]
    arch: String,
    #[serde(default)]
    entrypoint: Option<u64>,
    #[serde(default)]
    libraries: Vec<String>,
    #[serde(default)]
    imports: Vec<String>,
    #[serde(default)]
    exports: Vec<String>,
    #[serde(default)]
    sections: Vec<LiefSection>,
    #[serde(default)]
    security_flags: LiefSecurityFlags,
    #[serde(default)]
    dex_metadata: Option<LiefDexMetadata>,
}

/// Parses JSON stdout from `sidecars/python/lief_worker.py`.
pub fn parse_lief(json_output: &str) -> Result<LiefResult, AdapterError> {
    let trimmed = json_output.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(LiefResult::Error {
            error: "empty output from lief worker".into(),
            path: None,
        });
    }

    let raw: RawLiefPayload =
        serde_json::from_str(trimmed).map_err(|e| AdapterError::ParseError {
            tool: "lief".into(),
            message: e.to_string(),
        })?;

    match raw.status.trim().to_ascii_lowercase().as_str() {
        "unavailable" => Ok(LiefResult::Unavailable {
            error: raw.error.unwrap_or_else(|| "lief not installed".into()),
            fix_command: raw.fix.filter(|s| !s.trim().is_empty()),
        }),
        "error" => Ok(LiefResult::Error {
            error: raw.error.unwrap_or_else(|| "lief worker error".into()),
            path: raw.path.map(|p| p.replace('\\', "/")),
        }),
        _ => Ok(LiefResult::Ok(Box::new(LiefMetadata {
            path: raw.path.unwrap_or_default().replace('\\', "/"),
            format: raw.format.trim().to_ascii_uppercase(),
            arch: raw.arch,
            entrypoint: raw.entrypoint,
            libraries: raw.libraries,
            imports: raw.imports,
            exports: raw.exports,
            sections: raw.sections,
            security_flags: raw.security_flags,
            dex_metadata: raw.dex_metadata,
        }))),
    }
}

/// Converts a [`LiefResult`] into a visible [`StageHealth`] record.
pub fn lief_health(result: &LiefResult, duration_ms: u64, cache_hit: bool) -> StageHealth {
    match result {
        LiefResult::Ok(meta) => StageHealth {
            stage: "lief".into(),
            status: StageStatus::Ok,
            message: format!("parsed {} binary ({})", meta.format, meta.arch),
            fix_command: None,
            duration_ms,
            cache_hit,
            stderr: None,
        },
        LiefResult::Unavailable { error, fix_command } => StageHealth {
            stage: "lief".into(),
            status: StageStatus::Degraded,
            message: error.clone(),
            fix_command: fix_command.clone(),
            duration_ms,
            cache_hit,
            stderr: None,
        },
        LiefResult::Error { error, .. } => StageHealth {
            stage: "lief".into(),
            status: StageStatus::Failed,
            message: error.clone(),
            fix_command: None,
            duration_ms,
            cache_hit,
            stderr: None,
        },
    }
}

/// Converts ELF [`LiefMetadata`] into a [`NativeLibInfo`] record.
pub fn lief_to_native_lib_info(meta: &LiefMetadata) -> Option<NativeLibInfo> {
    if meta.format != "ELF" {
        return None;
    }
    let norm_path = meta.path.replace('\\', "/");
    let p = Path::new(&norm_path);
    let name = p
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| norm_path.clone());
    let abi = p
        .parent()
        .and_then(|parent| parent.file_name())
        .map(|a| a.to_string_lossy().to_string())
        .unwrap_or_else(|| "unknown".into());

    let checksec = ChecksecResult {
        relro: meta
            .security_flags
            .relro
            .clone()
            .unwrap_or_else(|| "unknown".into()),
        nx: meta.security_flags.nx.unwrap_or(false),
        pie: meta.security_flags.pie.unwrap_or(false),
        stack_canary: meta.security_flags.canary.unwrap_or(false),
        fortify: meta.security_flags.fortify.unwrap_or(false),
        stripped: meta.security_flags.stripped.unwrap_or(false),
        rpath: false,
        textrel: false,
    };

    Some(NativeLibInfo {
        path: norm_path,
        abi,
        name,
        arch: meta.arch.clone(),
        size_bytes: 0,
        needed: meta.libraries.clone(),
        soname: None,
        checksec: Some(checksec),
    })
}

/// Normalizes ELF hardening gaps from [`LiefResult`] into canonical [`Finding`] records.
pub fn normalize_lief(result: &LiefResult, tool_id: &str) -> Vec<Finding> {
    let LiefResult::Ok(meta) = result else {
        return Vec::new();
    };
    if meta.format != "ELF" {
        return Vec::new();
    }

    let mut findings = Vec::new();
    let flags = &meta.security_flags;

    if flags.nx == Some(false) {
        findings.push(native_flag_finding(
            "lief.elf.nx-disabled",
            &meta.path,
            "Native library missing NX (non-executable stack)",
            Severity::High,
            "Enable NX stack protection by removing `-z execstack` linker flags.",
            "CWE-119",
            tool_id,
        ));
    }
    if flags.pie == Some(false) {
        findings.push(native_flag_finding(
            "lief.elf.no-pie",
            &meta.path,
            "Native library built without PIE/PIC",
            Severity::Medium,
            "Compile with `-fPIE`/`-fPIC` and link with `-pie`.",
            "CWE-693",
            tool_id,
        ));
    }
    if flags.relro.as_deref() == Some("none") {
        findings.push(native_flag_finding(
            "lief.elf.no-relro",
            &meta.path,
            "Native library missing RELRO hardening",
            Severity::Low,
            "Link with `-Wl,-z,relro,-z,now` for full RELRO protection.",
            "CWE-693",
            tool_id,
        ));
    }
    if flags.canary == Some(false) {
        findings.push(native_flag_finding(
            "lief.elf.no-canary",
            &meta.path,
            "Native library missing stack canary protection",
            Severity::Low,
            "Compile native code with `-fstack-protector-strong`.",
            "CWE-121",
            tool_id,
        ));
    }

    findings
}

fn native_flag_finding(
    rule_id: &str,
    path: &str,
    summary: &str,
    severity: Severity,
    remediation: &str,
    cwe: &str,
    tool_id: &str,
) -> Finding {
    let norm_path = path.replace('\\', "/");
    let id = compute_finding_id(rule_id, &norm_path, None, rule_id);
    Finding {
        id,
        rule_id: rule_id.to_string(),
        title: format!("{summary} ({norm_path})"),
        category: Category::Native,
        severity,
        confidence: Confidence::High,
        summary: summary.to_string(),
        impact: "Reduced binary exploit mitigation makes memory corruption bugs easier to exploit."
            .into(),
        evidence: vec![Evidence {
            file: norm_path,
            line_range: None,
            snippet: summary.to_string(),
            tool: tool_id.to_string(),
            jadx_link: None,
            symbol: Some(rule_id.to_string()),
        }],
        remediation: Remediation {
            summary: remediation.to_string(),
            severity_justification: "Missing ELF hardening flag reported by LIEF.".into(),
            code_fix: None,
            effort: "low".into(),
            references: Vec::new(),
        },
        standards: Standards {
            masvs: vec!["MASVS-RESILIENCE-3".into()],
            mastg: Vec::new(),
            cwe: vec![cwe.to_string()],
            cvss_score: None,
            cvss_vector: None,
        },
        cves: Vec::new(),
        reachability: Reachability::default(),
        sources: vec![tool_id.to_string()],
        tags: vec!["native".into(), "lief".into()],
        occurrences: Vec::new(),
    }
}

/// Stage 3 adapter invoking `python sidecars/python/lief_worker.py`.
#[derive(Debug, Clone)]
pub struct LiefAdapter {
    python_executable: PathBuf,
    script_path: PathBuf,
    target_path: Option<PathBuf>,
    tool_version: String,
    timeout: Duration,
    cache: Option<DiskCache>,
    semaphore: Option<Arc<Semaphore>>,
}

impl LiefAdapter {
    /// Creates an adapter invoking `script_path` with `python_executable`.
    pub fn new(python_executable: PathBuf, script_path: PathBuf) -> Self {
        Self {
            python_executable,
            script_path,
            target_path: None,
            tool_version: "unknown".into(),
            timeout: Duration::from_secs(120),
            cache: None,
            semaphore: None,
        }
    }

    /// Sets an explicit ELF/DEX/OAT target binary path (defaults to `ctx.input_path`).
    pub fn with_target(mut self, target: PathBuf) -> Self {
        self.target_path = Some(target);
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
}

#[async_trait]
impl ToolAdapter for LiefAdapter {
    fn id(&self) -> &'static str {
        "lief"
    }

    fn requires(&self) -> Vec<Requirement> {
        vec![
            Requirement::Python {
                min_major: 3,
                min_minor: 10,
            },
            Requirement::PythonPackage {
                name: "lief".into(),
            },
        ]
    }

    fn applies(&self, _ctx: &AppContext) -> bool {
        true
    }

    async fn run(&self, ctx: &AppContext, out: &Workdir) -> Result<RawOutput, AdapterError> {
        std::fs::create_dir_all(&out.root)?;
        let target = self
            .target_path
            .as_deref()
            .unwrap_or(ctx.input_path.as_path());
        let req = RunRequest {
            tool_id: self.id().into(),
            executable: self.python_executable.clone(),
            args: vec![
                self.script_path.as_os_str().to_os_string(),
                OsString::from(target),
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
        match parse_lief(&raw.stdout) {
            Ok(result) => normalize_lief(&result, self.id()),
            Err(err) => {
                warn!(tool = self.id(), error = %err, "failed to parse lief output");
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

    const SAMPLE_ELF: &str = r#"{
  "status": "ok",
  "format": "ELF",
  "arch": "AARCH64",
  "path": "lib\\arm64-v8a\\libdemo.so",
  "entrypoint": 4096,
  "libraries": ["libc.so", "liblog.so"],
  "imports": ["__stack_chk_fail"],
  "exports": ["JNI_OnLoad"],
  "sections": [
    { "name": ".text", "size": 1024, "virtual_address": 4096, "flags": 6 }
  ],
  "security_flags": {
    "canary": false,
    "fortify": true,
    "nx": false,
    "pie": true,
    "relro": "none",
    "stripped": true
  }
}"#;

    const SAMPLE_DEX: &str = r#"{
  "status": "ok",
  "format": "DEX",
  "arch": "dalvik",
  "path": "classes.dex",
  "dex_metadata": {
    "classes_count": 42,
    "methods_count": 210,
    "strings_count": 900,
    "version": "dex\n039"
  }
}"#;

    const SAMPLE_UNAVAILABLE: &str = r#"{
  "status": "unavailable",
  "error": "lief not installed",
  "fix": "pip install lief"
}"#;

    #[test]
    fn parses_elf_metadata_and_emits_hardening_findings() -> Result<(), AdapterError> {
        let parsed = parse_lief(SAMPLE_ELF)?;
        let LiefResult::Ok(meta) = &parsed else {
            panic!("expected Ok ELF metadata");
        };
        assert_eq!(meta.format, "ELF");
        assert_eq!(meta.path, "lib/arm64-v8a/libdemo.so");
        let info = lief_to_native_lib_info(meta);
        assert!(info.is_some());
        if let Some(lib) = info {
            assert_eq!(lib.abi, "arm64-v8a");
            assert_eq!(lib.name, "libdemo.so");
            assert_eq!(lib.needed, vec!["libc.so", "liblog.so"]);
        }

        let findings = normalize_lief(&parsed, "lief");
        assert_eq!(findings.len(), 3); // nx, relro, canary
        assert!(findings.iter().all(|f| f.category == Category::Native));
        Ok(())
    }

    #[test]
    fn parses_dex_metadata() -> Result<(), AdapterError> {
        let parsed = parse_lief(SAMPLE_DEX)?;
        let LiefResult::Ok(meta) = &parsed else {
            panic!("expected Ok DEX metadata");
        };
        assert_eq!(meta.format, "DEX");
        assert!(lief_to_native_lib_info(meta).is_none());
        assert_eq!(
            meta.dex_metadata.as_ref().map(|d| d.classes_count),
            Some(42)
        );
        assert!(normalize_lief(&parsed, "lief").is_empty());
        Ok(())
    }

    #[test]
    fn handles_unavailable_lief_as_degraded() -> Result<(), AdapterError> {
        let parsed = parse_lief(SAMPLE_UNAVAILABLE)?;
        assert!(matches!(parsed, LiefResult::Unavailable { .. }));
        let health = lief_health(&parsed, 12, false);
        assert_eq!(health.status, StageStatus::Degraded);
        assert_eq!(health.fix_command.as_deref(), Some("pip install lief"));
        assert!(normalize_lief(&parsed, "lief").is_empty());
        Ok(())
    }
}
