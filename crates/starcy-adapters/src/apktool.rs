//! `apktool` decoder adapter (with `baksmali` fallback for malformed DEX files).
//!
//! Decodes resources, smali, and manifest ground truth into `<out>/apktool/`.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use starcy_model::{
    compute_finding_id, AppContext, Category, Confidence, Evidence, Finding, InputFormat,
    RawOutput, Reachability, Remediation, Requirement, Severity, Standards, Workdir,
};
use tokio::sync::Semaphore;
use tracing::warn;

use crate::adapter::{AdapterError, ToolAdapter};
use crate::runner::{run_command, DiskCache, RunRequest};

/// Summary extracted from an `apktool d` decode run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApktoolSummary {
    /// Target output directory (`<out>/apktool`).
    pub output_dir: PathBuf,
    /// Decoded `AndroidManifest.xml` path if present.
    pub manifest_path: Option<PathBuf>,
    /// Discovered `smali*` directories.
    pub smali_dirs: Vec<PathBuf>,
    /// Decoded `res/` directory if present.
    pub res_dir: Option<PathBuf>,
    /// Decoded `assets/` directory if present.
    pub assets_dir: Option<PathBuf>,
    /// DEX names or error lines indicative of malformed DEX needing `baksmali` fallback.
    pub malformed_dex: Vec<String>,
    /// General warning/error lines emitted by apktool.
    pub warnings: Vec<String>,
}

/// Parses `apktool` stdout/stderr logs and inspects `output_dir` layout.
pub fn parse_apktool_output(stdout: &str, stderr: &str, output_dir: &Path) -> ApktoolSummary {
    let mut summary = ApktoolSummary {
        output_dir: output_dir.to_path_buf(),
        ..ApktoolSummary::default()
    };

    for line in stdout.lines().chain(stderr.lines()) {
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("invalid dex")
            || lower.contains("malformed dex")
            || lower.contains("could not decode") && lower.contains(".dex")
            || lower.contains("baksmali") && lower.contains("error")
        {
            if summary.malformed_dex.len() < 50 {
                summary.malformed_dex.push(trimmed.to_string());
            }
        } else if (lower.starts_with("w:")
            || lower.starts_with("e:")
            || lower.contains("exception"))
            && summary.warnings.len() < 100
        {
            summary.warnings.push(trimmed.to_string());
        }
    }

    let manifest = output_dir.join("AndroidManifest.xml");
    if manifest.is_file() {
        summary.manifest_path = Some(manifest);
    }
    let res = output_dir.join("res");
    if res.is_dir() {
        summary.res_dir = Some(res);
    }
    let assets = output_dir.join("assets");
    if assets.is_dir() {
        summary.assets_dir = Some(assets);
    }

    if let Ok(entries) = std::fs::read_dir(output_dir) {
        let mut smali_dirs: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|x| x.path()))
            .filter(|p| {
                p.is_dir()
                    && p.file_name()
                        .and_then(|n| n.to_str())
                        .map(|n| n.starts_with("smali"))
                        .unwrap_or(false)
            })
            .collect();
        smali_dirs.sort();
        summary.smali_dirs = smali_dirs;
    }

    summary
}

/// Normalizes malformed-DEX / decode error indicators into an informational finding.
pub fn normalize_apktool(summary: &ApktoolSummary, tool_id: &str) -> Vec<Finding> {
    if summary.malformed_dex.is_empty() {
        return Vec::new();
    }

    let snippet = summary
        .malformed_dex
        .iter()
        .take(5)
        .cloned()
        .collect::<Vec<_>>()
        .join("\n");
    let rule_id = "android.analysis.apktool_decode_errors";
    let key = format!("malformed_dex={}", summary.malformed_dex.len());
    let id = compute_finding_id(rule_id, "apktool/", None, &key);

    vec![Finding {
        id,
        rule_id: rule_id.into(),
        title: format!(
            "APKTool reported {} malformed DEX error(s)",
            summary.malformed_dex.len()
        ),
        category: Category::CodeQuality,
        severity: Severity::Info,
        confidence: Confidence::High,
        summary: format!(
            "APKTool encountered {} DEX decoding issue(s); run the baksmali fallback for deeper inspection.",
            summary.malformed_dex.len()
        ),
        impact: "Malformed or anti-tamper DEX headers can prevent full smali disassembly and reduce static rule coverage.".into(),
        evidence: vec![Evidence {
            file: "apktool/".into(),
            line_range: None,
            snippet,
            tool: tool_id.into(),
            jadx_link: None,
            symbol: Some("malformed_dex".into()),
        }],
        remediation: Remediation {
            summary: "Disassemble the affected DEX directly with the baksmali fallback or inspect it dynamically on a controlled test device.".into(),
            severity_justification: "Informational analysis-coverage indicator.".into(),
            code_fix: None,
            effort: "low".into(),
            references: Vec::new(),
        },
        standards: Standards::default(),
        cves: Vec::new(),
        reachability: Reachability::default(),
        sources: vec![tool_id.into()],
        tags: vec!["apktool".into(), "degraded".into()],
        occurrences: Vec::new(),
        origin: Default::default(),
        origin_reason: String::new(),
    }]
}

/// Stage 2 adapter wrapping `apktool d -f`.
#[derive(Debug, Clone)]
pub struct ApktoolAdapter {
    executable: PathBuf,
    tool_version: String,
    timeout: Duration,
    cache: Option<DiskCache>,
    semaphore: Option<Arc<Semaphore>>,
}

impl ApktoolAdapter {
    /// Creates an adapter pointing to `executable`.
    pub fn new(executable: PathBuf) -> Self {
        Self {
            executable,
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

    /// Returns the canonical `<out>/apktool` output directory.
    pub fn output_dir(out: &Workdir) -> PathBuf {
        out.child("apktool")
    }
}

#[async_trait]
impl ToolAdapter for ApktoolAdapter {
    fn id(&self) -> &'static str {
        "apktool"
    }

    fn requires(&self) -> Vec<Requirement> {
        vec![
            Requirement::Java { min_major: 17 },
            Requirement::Binary {
                name: "apktool".into(),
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
        let apktool_dir = Self::output_dir(out);
        std::fs::create_dir_all(&out.root)?;

        let req = RunRequest {
            tool_id: self.id().into(),
            executable: self.executable.clone(),
            args: vec![
                OsString::from("d"),
                OsString::from("-f"),
                OsString::from("-o"),
                apktool_dir.as_os_str().to_os_string(),
                ctx.input_path.as_os_str().to_os_string(),
            ],
            cwd: Some(out.root.clone()),
            timeout: self.timeout,
            tool_version: self.tool_version.clone(),
            input_sha256: ctx.hashes.sha256.clone(),
            permits: 2,
        };

        // apktool/baksmali write output trees to disk; do not rely on metadata-only cache.
        let mut raw = run_command(&req, self.semaphore.as_deref(), None).await?;
        let manifest = apktool_dir.join("AndroidManifest.xml");
        if manifest.is_file() {
            raw.output_files.push(manifest);
        }
        Ok(raw)
    }

    fn normalize(&self, raw: RawOutput) -> Vec<Finding> {
        let summary = parse_apktool_output(&raw.stdout, &raw.stderr, Path::new("apktool"));
        normalize_apktool(&summary, self.id())
    }

    fn timeout(&self) -> Duration {
        self.timeout
    }
}

/// Fallback helper adapter wrapping `baksmali disassemble` for malformed DEX files.
#[derive(Debug, Clone)]
pub struct BaksmaliAdapter {
    executable: PathBuf,
    tool_version: String,
    timeout: Duration,
    cache: Option<DiskCache>,
    semaphore: Option<Arc<Semaphore>>,
}

impl BaksmaliAdapter {
    /// Creates a `baksmali` fallback adapter pointing to `executable`.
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

    /// Runs `baksmali disassemble` on a single DEX file into `<out>/baksmali/<stem>`.
    pub async fn run_fallback(
        &self,
        dex_path: &Path,
        input_sha256: &str,
        out: &Workdir,
    ) -> Result<RawOutput, AdapterError> {
        let stem = dex_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("classes");
        let target_dir = out.child("baksmali").join(stem);
        std::fs::create_dir_all(&target_dir)?;

        let req = RunRequest {
            tool_id: self.id().into(),
            executable: self.executable.clone(),
            args: vec![
                OsString::from("disassemble"),
                OsString::from("-o"),
                target_dir.as_os_str().to_os_string(),
                dex_path.as_os_str().to_os_string(),
            ],
            cwd: Some(out.root.clone()),
            timeout: self.timeout,
            tool_version: self.tool_version.clone(),
            input_sha256: input_sha256.to_string(),
            permits: 1,
        };

        // apktool/baksmali write output trees to disk; do not rely on metadata-only cache.
        let mut raw = run_command(&req, self.semaphore.as_deref(), None).await?;
        if target_dir.is_dir() {
            raw.output_files.push(target_dir);
        }
        Ok(raw)
    }
}

#[async_trait]
impl ToolAdapter for BaksmaliAdapter {
    fn id(&self) -> &'static str {
        "baksmali"
    }

    fn requires(&self) -> Vec<Requirement> {
        vec![
            Requirement::Java { min_major: 17 },
            Requirement::Binary {
                name: "baksmali".into(),
            },
        ]
    }

    fn applies(&self, ctx: &AppContext) -> bool {
        matches!(ctx.format, InputFormat::Dex)
    }

    async fn run(&self, ctx: &AppContext, out: &Workdir) -> Result<RawOutput, AdapterError> {
        self.run_fallback(&ctx.input_path, &ctx.hashes.sha256, out)
            .await
    }

    fn normalize(&self, raw: RawOutput) -> Vec<Finding> {
        if raw.exit_code.unwrap_or(0) != 0 {
            warn!(tool = self.id(), code = ?raw.exit_code, "baksmali fallback exited non-zero");
        }
        Vec::new()
    }

    fn timeout(&self) -> Duration {
        self.timeout
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_APKTOOL_STDERR: &str = r#"I: Using Apktool 2.9.3
I: Baksmaling classes.dex...
W: Could not decode classes2.dex: Invalid DEX header
W: Uncompressed file warning
"#;

    #[test]
    fn parses_apktool_layout_and_malformed_dex() -> Result<(), AdapterError> {
        let dir = tempfile::tempdir()?;
        let apktool_dir = dir.path().join("apktool");
        std::fs::create_dir_all(apktool_dir.join("smali"))?;
        std::fs::create_dir_all(apktool_dir.join("smali_classes2"))?;
        std::fs::create_dir_all(apktool_dir.join("res"))?;
        std::fs::create_dir_all(apktool_dir.join("assets"))?;
        std::fs::write(apktool_dir.join("AndroidManifest.xml"), "<manifest/>")?;

        let summary = parse_apktool_output("", SAMPLE_APKTOOL_STDERR, &apktool_dir);
        assert!(summary.manifest_path.is_some());
        assert!(summary.res_dir.is_some());
        assert!(summary.assets_dir.is_some());
        assert_eq!(summary.smali_dirs.len(), 2);
        assert_eq!(summary.malformed_dex.len(), 1);
        assert_eq!(summary.warnings.len(), 1);

        let findings = normalize_apktool(&summary, "apktool");
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].rule_id,
            "android.analysis.apktool_decode_errors"
        );
        Ok(())
    }

    #[test]
    fn clean_apktool_run_emits_no_findings() {
        let summary = parse_apktool_output("I: Done.\n", "", Path::new("nonexistent"));
        assert!(summary.malformed_dex.is_empty());
        assert!(normalize_apktool(&summary, "apktool").is_empty());
    }
}
