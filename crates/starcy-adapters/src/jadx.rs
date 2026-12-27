//! `jadx` batch decompiler adapter (with `dex2jar` fallback when JADX fails
//! on a DEX file).
//!
//! Decompiled sources and any `.jadx` project file are written under
//! `<out>/jadx/` so downstream deep links and `starcy open` work directly.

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

/// Summary extracted from a `jadx` CLI batch decompilation run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JadxSummary {
    /// Target output directory (`<out>/jadx`).
    pub output_dir: PathBuf,
    /// Path to a `.jadx` project file if discovered under `output_dir`.
    pub project_file: Option<PathBuf>,
    /// Number of decompiled source files found under `output_dir/sources`.
    pub source_file_count: usize,
    /// Class names or error lines reported as failing decompilation.
    pub failed_classes: Vec<String>,
    /// True if JADX reported errors or exited non-zero (candidate for `dex2jar` fallback).
    pub degraded: bool,
    /// Reported error count from `finished with errors, count: N`, if present.
    pub error_count: usize,
}

/// Parses JADX stdout/stderr logs and inspects `output_dir` for sources and `.jadx` project file.
pub fn parse_jadx_output(stdout: &str, stderr: &str, output_dir: &Path) -> JadxSummary {
    let mut summary = JadxSummary {
        output_dir: output_dir.to_path_buf(),
        ..JadxSummary::default()
    };

    for line in stdout.lines().chain(stderr.lines()) {
        let trimmed = line.trim();
        if let Some(count) = parse_finished_error_count(trimmed) {
            summary.error_count = summary.error_count.max(count);
            if count > 0 {
                summary.degraded = true;
            }
        }
        if is_jadx_error_line(trimmed) {
            summary.degraded = true;
            if summary.failed_classes.len() < 100 {
                summary.failed_classes.push(trimmed.to_string());
            }
        }
    }

    summary.project_file = find_jadx_project_file(output_dir);
    let sources_dir = output_dir.join("sources");
    if sources_dir.is_dir() {
        summary.source_file_count = count_files_bounded(&sources_dir, 100_000);
    }

    if summary.error_count == 0 && !summary.failed_classes.is_empty() {
        summary.error_count = summary.failed_classes.len();
    }

    summary
}

fn parse_finished_error_count(line: &str) -> Option<usize> {
    let lower = line.to_ascii_lowercase();
    let idx = lower.find("finished with errors, count:")?;
    let tail = line.get(idx + "finished with errors, count:".len()..)?;
    let num_str = tail.split_whitespace().next()?;
    num_str.parse::<usize>().ok()
}

fn is_jadx_error_line(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    (lower.starts_with("error ") || lower.contains(" - error"))
        && (lower.contains("decompile")
            || lower.contains("method")
            || lower.contains("class")
            || lower.contains("dex"))
}

fn find_jadx_project_file(output_dir: &Path) -> Option<PathBuf> {
    let entries = std::fs::read_dir(output_dir).ok()?;
    let mut candidates: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|x| x.path()))
        .filter(|p| p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("jadx"))
        .collect();
    candidates.sort();
    candidates.into_iter().next()
}

fn count_files_bounded(root: &Path, limit: usize) -> usize {
    let mut count = 0usize;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            if count >= limit {
                return count;
            }
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.is_file() {
                count += 1;
            }
        }
    }
    count
}

/// Normalizes JADX decompilation error summaries into an informational finding
/// so analysts know static visibility may be partial.
pub fn normalize_jadx(summary: &JadxSummary, tool_id: &str) -> Vec<Finding> {
    if !summary.degraded && summary.failed_classes.is_empty() && summary.error_count == 0 {
        return Vec::new();
    }

    let snippet = if summary.failed_classes.is_empty() {
        format!("finished with errors, count: {}", summary.error_count)
    } else {
        summary
            .failed_classes
            .iter()
            .take(5)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    };
    let rule_id = "android.analysis.jadx_decompile_errors";
    let key = format!("errors={}", summary.error_count);
    let id = compute_finding_id(rule_id, "jadx/", None, &key);

    vec![Finding {
        id,
        rule_id: rule_id.into(),
        title: format!(
            "JADX reported {} decompilation error(s)",
            summary.error_count
        ),
        category: Category::CodeQuality,
        severity: Severity::Info,
        confidence: Confidence::High,
        summary: format!(
            "JADX completed with {} error(s); affected methods/classes may require smali or dex2jar inspection.",
            summary.error_count
        ),
        impact: "Incomplete Java decompilation can obscure control flow from source-level static rules.".into(),
        evidence: vec![Evidence {
            file: "jadx/".into(),
            line_range: None,
            snippet,
            tool: tool_id.into(),
            jadx_link: None,
            symbol: Some("jadx_errors".into()),
        }],
        remediation: Remediation {
            summary: "Inspect the affected classes in smali (apktool/baksmali) or run the dex2jar fallback to cross-check bytecode behavior.".into(),
            severity_justification: "Informational analysis-coverage indicator.".into(),
            code_fix: None,
            effort: "low".into(),
            references: Vec::new(),
        },
        standards: Standards::default(),
        cves: Vec::new(),
        reachability: Reachability::default(),
        sources: vec![tool_id.into()],
        tags: vec!["jadx".into(), "degraded".into()],
        occurrences: Vec::new(),
        origin: Default::default(),
        origin_reason: String::new(),
    }]
}

/// Stage 2 adapter wrapping the `jadx` CLI batch decompiler.
#[derive(Debug, Clone)]
pub struct JadxAdapter {
    executable: PathBuf,
    tool_version: String,
    timeout: Duration,
    threads: Option<usize>,
    fast_mode: bool,
    jvm_xmx_mb: Option<u32>,
    cache: Option<DiskCache>,
    semaphore: Option<Arc<Semaphore>>,
}

impl JadxAdapter {
    /// Creates an adapter pointing to `executable`.
    pub fn new(executable: PathBuf) -> Self {
        Self {
            executable,
            tool_version: "unknown".into(),
            timeout: Duration::from_secs(600),
            threads: None,
            fast_mode: false,
            jvm_xmx_mb: None,
            cache: None,
            semaphore: None,
        }
    }

    /// Enables fast-profile flags (`--no-res --no-imports`, omitting `--deobf`).
    pub fn with_fast_mode(mut self, fast: bool) -> Self {
        self.fast_mode = fast;
        self
    }

    /// Caps the JVM max heap size via `JAVA_OPTS=-Xmx<mb>m` for multi-worker scans.
    pub fn with_jvm_xmx_mb(mut self, mb: Option<u32>) -> Self {
        self.jvm_xmx_mb = mb;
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

    /// Configures optional worker thread count passed via `-j`.
    pub fn with_threads(mut self, threads: usize) -> Self {
        self.threads = Some(threads.max(1));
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

    /// Returns the canonical `<out>/jadx` output directory.
    pub fn output_dir(out: &Workdir) -> PathBuf {
        out.child("jadx")
    }
}

#[async_trait]
impl ToolAdapter for JadxAdapter {
    fn id(&self) -> &'static str {
        "jadx"
    }

    fn requires(&self) -> Vec<Requirement> {
        vec![
            Requirement::Java { min_major: 17 },
            Requirement::Binary {
                name: "jadx".into(),
            },
        ]
    }

    fn applies(&self, ctx: &AppContext) -> bool {
        matches!(
            ctx.format,
            InputFormat::Apk
                | InputFormat::Dex
                | InputFormat::Aab
                | InputFormat::Xapk
                | InputFormat::Apks
        )
    }

    async fn run(&self, ctx: &AppContext, out: &Workdir) -> Result<RawOutput, AdapterError> {
        let jadx_dir = Self::output_dir(out);
        std::fs::create_dir_all(&jadx_dir)?;

        let mut args = vec![
            OsString::from("-d"),
            jadx_dir.as_os_str().to_os_string(),
            OsString::from("--show-bad-code"),
        ];
        if self.fast_mode {
            args.push(OsString::from("--no-res"));
            args.push(OsString::from("--no-imports"));
        } else {
            args.push(OsString::from("--deobf"));
        }
        if let Some(threads) = self.threads {
            args.push(OsString::from("-j"));
            args.push(OsString::from(threads.to_string()));
        }
        // When a split APK bundle is provided, pass the primary APK (plus any DEX splits).
        if ctx.split_paths.len() > 1 {
            for sp in &ctx.split_paths {
                args.push(sp.as_os_str().to_os_string());
            }
        } else {
            args.push(ctx.input_path.as_os_str().to_os_string());
        }

        let req = RunRequest {
            tool_id: self.id().into(),
            executable: self.executable.clone(),
            args,
            cwd: Some(out.root.clone()),
            timeout: self.timeout,
            tool_version: self.tool_version.clone(),
            input_sha256: ctx.hashes.sha256.clone(),
            permits: 2,
        };

        // JADX writes its output tree to disk; do not rely on metadata-only cache.
        let mut raw = run_command(&req, self.semaphore.as_deref(), None).await?;
        if let Some(proj) = find_jadx_project_file(&jadx_dir) {
            raw.output_files.push(proj);
        }
        Ok(raw)
    }

    fn normalize(&self, raw: RawOutput) -> Vec<Finding> {
        let summary = parse_jadx_output(&raw.stdout, &raw.stderr, Path::new("jadx"));
        normalize_jadx(&summary, self.id())
    }

    fn timeout(&self) -> Duration {
        self.timeout
    }
}

/// Fallback helper adapter wrapping `d2j-dex2jar` when JADX fails on a DEX.
#[derive(Debug, Clone)]
pub struct Dex2JarAdapter {
    executable: PathBuf,
    tool_version: String,
    timeout: Duration,
    cache: Option<DiskCache>,
    semaphore: Option<Arc<Semaphore>>,
}

impl Dex2JarAdapter {
    /// Creates a `dex2jar` fallback adapter pointing to `executable`.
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

    /// Runs `dex2jar` against a specific `dex_or_apk` file into `<out>/dex2jar/<stem>.jar`.
    pub async fn run_fallback(
        &self,
        dex_or_apk: &Path,
        input_sha256: &str,
        out: &Workdir,
    ) -> Result<RawOutput, AdapterError> {
        let target_dir = out.child("dex2jar");
        std::fs::create_dir_all(&target_dir)?;
        let stem = dex_or_apk
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("classes");
        let jar_path = target_dir.join(format!("{stem}.jar"));

        let req = RunRequest {
            tool_id: self.id().into(),
            executable: self.executable.clone(),
            args: vec![
                OsString::from("-f"),
                OsString::from("-o"),
                jar_path.as_os_str().to_os_string(),
                dex_or_apk.as_os_str().to_os_string(),
            ],
            cwd: Some(target_dir),
            timeout: self.timeout,
            tool_version: self.tool_version.clone(),
            input_sha256: input_sha256.to_string(),
            permits: 1,
        };

        // JADX writes its output tree to disk; do not rely on metadata-only cache.
        let mut raw = run_command(&req, self.semaphore.as_deref(), None).await?;
        if jar_path.is_file() {
            raw.output_files.push(jar_path);
        }
        Ok(raw)
    }
}

#[async_trait]
impl ToolAdapter for Dex2JarAdapter {
    fn id(&self) -> &'static str {
        "dex2jar"
    }

    fn requires(&self) -> Vec<Requirement> {
        vec![
            Requirement::Java { min_major: 17 },
            Requirement::Binary {
                name: "d2j-dex2jar".into(),
            },
        ]
    }

    fn applies(&self, ctx: &AppContext) -> bool {
        matches!(ctx.format, InputFormat::Dex | InputFormat::Apk)
    }

    async fn run(&self, ctx: &AppContext, out: &Workdir) -> Result<RawOutput, AdapterError> {
        self.run_fallback(&ctx.input_path, &ctx.hashes.sha256, out)
            .await
    }

    fn normalize(&self, raw: RawOutput) -> Vec<Finding> {
        if raw.exit_code.unwrap_or(0) != 0 {
            warn!(tool = self.id(), code = ?raw.exit_code, "dex2jar fallback exited non-zero");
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

    const SAMPLE_JADX_ERRORS: &str = r#"INFO  - loading ...
INFO  - processing ...
ERROR - Method decompilation error: com.example.Vault.decrypt(String)
ERROR - Class decompilation failed: com.example.Obfuscated
INFO  - finished with errors, count: 2
"#;

    #[test]
    fn parses_jadx_errors_and_locates_project_file() -> Result<(), AdapterError> {
        let dir = tempfile::tempdir()?;
        let jadx_dir = dir.path().join("jadx");
        std::fs::create_dir_all(jadx_dir.join("sources/com/example"))?;
        std::fs::write(jadx_dir.join("app.jadx"), "{}")?;
        std::fs::write(
            jadx_dir.join("sources/com/example/Main.java"),
            "class Main {}",
        )?;

        let summary = parse_jadx_output(SAMPLE_JADX_ERRORS, "", &jadx_dir);
        assert!(summary.degraded);
        assert_eq!(summary.error_count, 2);
        assert_eq!(summary.failed_classes.len(), 2);
        assert_eq!(summary.source_file_count, 1);
        assert!(summary.project_file.is_some());

        let findings = normalize_jadx(&summary, "jadx");
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].rule_id,
            "android.analysis.jadx_decompile_errors"
        );
        Ok(())
    }

    #[test]
    fn clean_jadx_run_emits_no_findings() {
        let summary = parse_jadx_output("INFO - done\n", "", Path::new("nonexistent"));
        assert!(!summary.degraded);
        assert!(normalize_jadx(&summary, "jadx").is_empty());
    }
}
