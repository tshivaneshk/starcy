//! Stage 0 (Intake), Stage 1 (Identify), Stage 2 (Extract), and Stage 3a
//! (checksec, YARA-X, secret/endpoint scanning) pipeline orchestrator.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use starcy_adapters::{
    degraded_health, health_from_result, normalize_apkleaks, normalize_apktool, normalize_gitleaks,
    normalize_jadx, normalize_native_secrets, ok_health, parse_apkid, parse_apkleaks,
    parse_apksigner, parse_apktool_output, parse_badging, parse_gitleaks, parse_jadx_output,
    scan_directory, Aapt2Adapter, ApkidAdapter, ApkleaksAdapter, ApksignerAdapter, ApktoolAdapter,
    BaksmaliAdapter, Dex2JarAdapter, DiskCache, GitleaksAdapter, JadxAdapter, ToolAdapter,
    DEFAULT_MAX_FILES, DEFAULT_MAX_FILE_BYTES,
};
use starcy_model::{
    sort_components, sort_findings, sort_stage_health, AppContext, Finding, NativeLibInfo,
    NetworkEndpoint, PackerDetection, Report, ScoreBreakdown, SecretFinding, SigningInfo,
    StageHealth, StageStatus, Workdir,
};
use starcy_native::{
    analyze_elf_file, detect_abis, detect_frameworks, detect_packers, parse_manifest_file,
    run_intake, YaraScanner,
};
use starcy_toolmgr::ToolManager;
use tokio::sync::Semaphore;
use tracing::{debug, info, warn};

use crate::config::StarcyConfig;
use crate::error::CoreError;

const MANIFEST_FILENAME: &str = "AndroidManifest.xml";
const DEFAULT_YARA_RULES_DIR: &str = "rules/yara";

/// Scan depth profile controlling which stages and adapters run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanProfile {
    Quick,
    #[default]
    Standard,
    Deep,
}

/// Options passed to [`run_stage0_stage1`].
#[derive(Debug, Clone)]
pub struct ScanOptions {
    /// Path to the input artifact (`.apk`, `.aab`, `.xapk`, `.apks`, `.dex`, `.jar`).
    pub input_path: PathBuf,
    /// Output directory where `report.json` and extracted workspace live.
    pub out_dir: PathBuf,
    /// Selected scan profile.
    pub profile: ScanProfile,
    /// Optional stage allow-list (normalized lowercase). Empty means all Stage 0–1 steps.
    pub only_stages: BTreeSet<String>,
    /// Tool IDs explicitly skipped by the user.
    pub skip_tools: BTreeSet<String>,
    /// Optional concurrency override (falls back to `config.threads`).
    pub threads_override: Option<usize>,
    /// Loaded configuration (`starcy.toml` or defaults).
    pub config: StarcyConfig,
    /// Offline mode (disables network intel in later stages).
    pub offline: bool,
    /// Optional fixed timestamp for deterministic report generation (e.g., golden tests).
    pub fixed_timestamp: Option<DateTime<Utc>>,
    /// Whether to write `<out_dir>/report.json` automatically.
    pub write_report: bool,
    /// Optional pre-constructed `ToolManager` (useful for tests).
    pub tool_manager: Option<ToolManager>,
}

impl ScanOptions {
    /// Creates default Stage 0–1 options for `input_path` and `out_dir`.
    pub fn new(input_path: PathBuf, out_dir: PathBuf) -> Self {
        Self {
            input_path,
            out_dir,
            profile: ScanProfile::Standard,
            only_stages: BTreeSet::new(),
            skip_tools: BTreeSet::new(),
            threads_override: None,
            config: StarcyConfig::default(),
            offline: false,
            fixed_timestamp: None,
            write_report: true,
            tool_manager: None,
        }
    }

    fn effective_threads(&self) -> usize {
        self.threads_override.unwrap_or(self.config.threads).max(1)
    }

    fn stage_enabled(&self, stage_keys: &[&str]) -> bool {
        if self.only_stages.is_empty() {
            return true;
        }
        stage_keys
            .iter()
            .any(|k| self.only_stages.contains(&k.to_ascii_lowercase()))
    }

    fn is_tool_skipped(&self, tool_id: &str) -> bool {
        self.skip_tools.contains(&tool_id.to_ascii_lowercase())
    }
}

/// Result returned by [`run_stage0_stage1`].
#[derive(Debug, Clone)]
pub struct Stage01Output {
    /// Populated application context after Stage 0 and Stage 1.
    pub context: AppContext,
    /// Deterministically sorted Stage 0–1 report.
    pub report: Report,
    /// Path to the written `report.json`, if `write_report` was enabled.
    pub report_path: Option<PathBuf>,
}

/// Serializes `report` to `<out_dir>/report.json` with deterministic formatting.
pub fn write_report_json(report: &Report, out_dir: &Path) -> Result<PathBuf, CoreError> {
    std::fs::create_dir_all(out_dir).map_err(|source| CoreError::Io {
        path: out_dir.to_path_buf(),
        source,
    })?;
    let report_path = out_dir.join("report.json");
    let json = serde_json::to_string_pretty(report)?;
    std::fs::write(&report_path, format!("{json}\n")).map_err(|source| CoreError::Io {
        path: report_path.clone(),
        source,
    })?;
    Ok(report_path)
}

/// Executes Stage 0 (Intake) and Stage 1 (Identify) and builds a deterministic [`Report`].
///
/// External tool adapters (`aapt2`, `apksigner`, `apkid`) are discovered through
/// `ToolManager` and executed under a bounded `tokio` semaphore. Missing or failing
/// tools degrade cleanly into [`StageHealth`] entries and never crash the pipeline.
pub async fn run_stage0_stage1(options: &ScanOptions) -> Result<Stage01Output, CoreError> {
    if !options.input_path.is_file() {
        return Err(CoreError::InputNotFound(options.input_path.clone()));
    }

    let started_at = options.fixed_timestamp.unwrap_or_else(Utc::now);
    let workdir = options.out_dir.join("work");
    let extracted_dir = workdir.join("extracted");
    std::fs::create_dir_all(&workdir).map_err(|source| CoreError::Io {
        path: workdir.clone(),
        source,
    })?;

    let mut stage_health: Vec<StageHealth> = Vec::new();
    let mut findings: Vec<Finding> = Vec::new();
    let mut signing = SigningInfo::default();
    let mut packers: Vec<PackerDetection> = Vec::new();
    let mut native_libs: Vec<NativeLibInfo> = Vec::new();
    let mut secrets: Vec<SecretFinding> = Vec::new();
    let mut endpoints: Vec<NetworkEndpoint> = Vec::new();

    let semaphore = Arc::new(Semaphore::new(options.effective_threads()));
    let cache = options.config.cache_dir.clone().map(DiskCache::new);
    let timeout = options.config.tool_timeout();
    let deterministic = options.fixed_timestamp.is_some();

    let tool_manager = match options.tool_manager.clone() {
        Some(tm) => Ok(tm),
        None => ToolManager::load(
            options.config.lockfile_path.as_deref(),
            options.config.tools_dir.as_deref(),
        ),
    };

    // -----------------------------------------------------------------------
    // Stage 0: Intake (streaming hashes, format detection, safe extraction)
    // -----------------------------------------------------------------------
    let t0 = Instant::now();
    let intake_limits = options.config.intake_limits();
    let intake = run_intake(&options.input_path, &extracted_dir, &intake_limits)?;
    let stage0_ms = if options.fixed_timestamp.is_some() {
        0
    } else {
        t0.elapsed().as_millis() as u64
    };
    info!(
        format = ?intake.format,
        files = intake.inventory.len(),
        sha256 = %intake.hashes.sha256,
        "stage 0 intake complete"
    );
    stage_health.push(ok_health(
        "stage0.intake",
        format!(
            "extracted {} entries ({:?})",
            intake.inventory.len(),
            intake.format
        ),
        stage0_ms,
        false,
    ));

    let mut ctx = AppContext {
        input_path: options.input_path.clone(),
        format: intake.format,
        hashes: intake.hashes,
        workdir: workdir.clone(),
        extracted_dir: Some(intake.extracted_dir),
        apktool_dir: None,
        jadx_dir: None,
        inventory: intake.inventory,
        metadata: Default::default(),
    };

    // -----------------------------------------------------------------------
    // Stage 1: Native manifest parsing + framework/ABI/packer detection
    // -----------------------------------------------------------------------
    let run_stage1 = options.stage_enabled(&["stage1", "1", "identify"]);
    if run_stage1 {
        let t_manifest = Instant::now();
        let manifest_path = extracted_dir.join(MANIFEST_FILENAME);
        if manifest_path.is_file() {
            match parse_manifest_file(&manifest_path) {
                Ok(parsed) => {
                    ctx.metadata = parsed.metadata;
                    findings.extend(parsed.findings);
                    let ms = if options.fixed_timestamp.is_some() {
                        0
                    } else {
                        t_manifest.elapsed().as_millis() as u64
                    };
                    stage_health.push(ok_health(
                        "stage1.manifest",
                        format!(
                            "parsed {} ({})",
                            MANIFEST_FILENAME, ctx.metadata.package_name
                        ),
                        ms,
                        false,
                    ));
                }
                Err(err) => {
                    warn!(error = %err, "native manifest parsing failed; degrading");
                    let ms = if options.fixed_timestamp.is_some() {
                        0
                    } else {
                        t_manifest.elapsed().as_millis() as u64
                    };
                    stage_health.push(degraded_health(
                        "stage1.manifest",
                        format!("failed to parse {MANIFEST_FILENAME}: {err}"),
                        None,
                        ms,
                    ));
                }
            }
        } else {
            stage_health.push(StageHealth {
                stage: "stage1.manifest".to_string(),
                status: StageStatus::Skipped,
                message: format!("{MANIFEST_FILENAME} not present in artifact"),
                fix_command: None,
                duration_ms: 0,
                cache_hit: false,
            });
        }

        let t_fw = Instant::now();
        ctx.metadata.frameworks = detect_frameworks(&ctx.inventory, ctx.extracted_dir.as_deref());
        let detected_abis = detect_abis(&ctx.inventory);
        for abi in detected_abis {
            if !ctx.metadata.abis.contains(&abi) {
                ctx.metadata.abis.push(abi);
            }
        }
        packers.extend(detect_packers(&ctx.inventory, ctx.extracted_dir.as_deref()));
        let fw_ms = if options.fixed_timestamp.is_some() {
            0
        } else {
            t_fw.elapsed().as_millis() as u64
        };
        stage_health.push(ok_health(
            "stage1.framework",
            format!(
                "frameworks={:?}, abis={}",
                ctx.metadata.frameworks,
                ctx.metadata.abis.len()
            ),
            fw_ms,
            false,
        ));

        // -------------------------------------------------------------------
        // Stage 1: External adapters (aapt2, apksigner, apkid)
        // -------------------------------------------------------------------
        match &tool_manager {
            Ok(tm) => {
                let (aapt2_res, apksigner_res, apkid_res) = tokio::join!(
                    run_aapt2_stage(tm, &ctx, options, &semaphore, cache.as_ref(), timeout),
                    run_apksigner_stage(tm, &ctx, options, &semaphore, cache.as_ref(), timeout),
                    run_apkid_stage(tm, &ctx, options, &semaphore, cache.as_ref(), timeout),
                );

                // Merge aapt2 results
                stage_health.push(normalize_duration(aapt2_res.health, deterministic));
                if let Some(badging) = aapt2_res.badging {
                    badging.apply_to_metadata(&mut ctx.metadata);
                }
                findings.extend(aapt2_res.findings);

                // Merge apksigner results
                stage_health.push(normalize_duration(apksigner_res.health, deterministic));
                if let Some(sig) = apksigner_res.signing {
                    signing = sig;
                }
                findings.extend(apksigner_res.findings);

                // Merge apkid results
                stage_health.push(normalize_duration(apkid_res.health, deterministic));
                packers.extend(apkid_res.packers);
                findings.extend(apkid_res.findings);
            }
            Err(err) => {
                warn!(error = %err, "failed to initialize ToolManager; degrading Stage 1 adapters");
                for tool_id in ["aapt2", "apksigner", "apkid"] {
                    stage_health.push(degraded_health(
                        tool_id,
                        format!("tool manager unavailable: {err}"),
                        Some(format!("starcy tools install {tool_id}")),
                        0,
                    ));
                }
            }
        }
    } else {
        for stage in [
            "stage1.manifest",
            "stage1.framework",
            "aapt2",
            "apksigner",
            "apkid",
        ] {
            stage_health.push(StageHealth {
                stage: stage.to_string(),
                status: StageStatus::Skipped,
                message: "excluded by --only filter".to_string(),
                fix_command: None,
                duration_ms: 0,
                cache_hit: false,
            });
        }
    }

    // -----------------------------------------------------------------------
    // Stage 2: Extract (jadx || apktool || pure-Rust ELF checksec)
    // -----------------------------------------------------------------------
    let run_stage2 = options.stage_enabled(&["stage2", "2", "extract"]);
    if run_stage2 {
        let tm_opt = tool_manager.as_ref().ok();
        let (jadx_res, apktool_res, checksec_res) = tokio::join!(
            run_jadx_stage(tm_opt, &ctx, options, &semaphore, cache.as_ref(), timeout),
            run_apktool_stage(tm_opt, &ctx, options, &semaphore, cache.as_ref(), timeout),
            run_checksec_stage(&ctx, options),
        );

        for h in jadx_res.health {
            stage_health.push(normalize_duration(h, deterministic));
        }
        if let Some(dir) = jadx_res.output_dir {
            ctx.jadx_dir = Some(dir);
        }
        findings.extend(jadx_res.findings);

        for h in apktool_res.health {
            stage_health.push(normalize_duration(h, deterministic));
        }
        if let Some(dir) = apktool_res.output_dir {
            ctx.apktool_dir = Some(dir);
        }
        findings.extend(apktool_res.findings);

        stage_health.push(normalize_duration(checksec_res.health, deterministic));
        native_libs.extend(checksec_res.native_libs);
        findings.extend(checksec_res.findings);
    } else {
        for stage in ["jadx", "apktool", "checksec"] {
            stage_health.push(skipped_health(stage, "excluded by --only filter"));
        }
    }

    // -----------------------------------------------------------------------
    // Stage 3a: Analyze (yara-x || gitleaks || apkleaks || secrets_native)
    // -----------------------------------------------------------------------
    let run_stage3a = options.stage_enabled(&["stage3a", "stage3", "3", "3a", "analyze"]);
    if run_stage3a {
        let tm_opt = tool_manager.as_ref().ok();
        let scan_dirs = collect_scan_dirs(&ctx);

        let (yara_res, gitleaks_res, apkleaks_res, native_sec_res) = tokio::join!(
            run_yara_stage(&scan_dirs, options),
            run_gitleaks_stage(tm_opt, &ctx, options, &semaphore, cache.as_ref(), timeout),
            run_apkleaks_stage(tm_opt, &ctx, options, &semaphore, cache.as_ref(), timeout),
            run_native_secrets_stage(&scan_dirs, options),
        );

        stage_health.push(normalize_duration(yara_res.health, deterministic));
        findings.extend(yara_res.findings);

        stage_health.push(normalize_duration(gitleaks_res.health, deterministic));
        secrets.extend(gitleaks_res.secrets);
        findings.extend(gitleaks_res.findings);

        stage_health.push(normalize_duration(apkleaks_res.health, deterministic));
        secrets.extend(apkleaks_res.secrets);
        endpoints.extend(apkleaks_res.endpoints);
        findings.extend(apkleaks_res.findings);

        stage_health.push(normalize_duration(native_sec_res.health, deterministic));
        secrets.extend(native_sec_res.secrets);
        endpoints.extend(native_sec_res.endpoints);
        findings.extend(native_sec_res.findings);
    } else {
        for stage in ["yara-x", "gitleaks", "apkleaks", "secrets_native"] {
            stage_health.push(skipped_health(stage, "excluded by --only filter"));
        }
    }

    // -----------------------------------------------------------------------
    // Canonical deterministic ordering
    // -----------------------------------------------------------------------
    canonicalize_metadata(&mut ctx.metadata);
    canonicalize_packers(&mut packers);
    canonicalize_native_libs(&mut native_libs);
    canonicalize_secrets(&mut secrets);
    canonicalize_endpoints(&mut endpoints);
    sort_findings(&mut findings);
    sort_stage_health(&mut stage_health);

    let finished_at = options.fixed_timestamp.unwrap_or_else(Utc::now);
    let input_file = options
        .input_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| options.input_path.display().to_string());

    let report = Report {
        schema_version: "1.0".to_string(),
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        scan_started_at: started_at,
        scan_finished_at: finished_at,
        input_file,
        hashes: ctx.hashes.clone(),
        metadata: ctx.metadata.clone(),
        signing,
        packers,
        findings,
        stage_health,
        native_libs,
        sbom: Vec::new(),
        endpoints,
        secrets,
        behavior_chains: Vec::new(),
        taint_paths: Vec::new(),
        call_graph: Vec::new(),
        score: ScoreBreakdown::default(),
        masvs: Vec::new(),
        dynamic_hints: None,
    };

    let report_path = if options.write_report {
        Some(write_report_json(&report, &options.out_dir)?)
    } else {
        None
    };

    Ok(Stage01Output {
        context: ctx,
        report,
        report_path,
    })
}

fn normalize_duration(mut health: StageHealth, deterministic: bool) -> StageHealth {
    if deterministic {
        health.duration_ms = 0;
    }
    health
}

fn canonicalize_metadata(meta: &mut starcy_model::AppMetadata) {
    meta.frameworks.sort();
    meta.frameworks.dedup();
    meta.abis.sort();
    meta.abis.dedup();
    meta.permissions.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| a.is_definition.cmp(&b.is_definition))
    });
    meta.permissions
        .dedup_by(|a, b| a.name == b.name && a.is_definition == b.is_definition);
    sort_components(&mut meta.components);
}

fn canonicalize_packers(packers: &mut Vec<PackerDetection>) {
    packers.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.source.cmp(&b.source))
    });
    packers.dedup_by(|a, b| {
        a.file == b.file && a.kind == b.kind && a.name == b.name && a.source == b.source
    });
}

fn canonicalize_native_libs(libs: &mut Vec<NativeLibInfo>) {
    libs.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then_with(|| a.abi.cmp(&b.abi))
            .then_with(|| a.name.cmp(&b.name))
    });
    libs.dedup_by(|a, b| a.path == b.path && a.abi == b.abi && a.name == b.name);
}

fn canonicalize_secrets(secrets: &mut Vec<SecretFinding>) {
    secrets.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.source.cmp(&b.source))
            .then_with(|| a.redacted_match.cmp(&b.redacted_match))
    });
    secrets.dedup_by(|a, b| {
        a.file == b.file
            && a.line == b.line
            && a.rule_id == b.rule_id
            && a.source == b.source
            && a.redacted_match == b.redacted_match
    });
}

fn canonicalize_endpoints(endpoints: &mut Vec<NetworkEndpoint>) {
    endpoints.sort_by(|a, b| {
        a.url
            .cmp(&b.url)
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.source.cmp(&b.source))
    });
    endpoints.dedup_by(|a, b| {
        a.url == b.url && a.file == b.file && a.line == b.line && a.source == b.source
    });
}

#[derive(Debug, Clone)]
struct ScanDir {
    label: &'static str,
    target: PathBuf,
    base: PathBuf,
}

fn collect_scan_dirs(ctx: &AppContext) -> Vec<ScanDir> {
    let mut dirs = Vec::new();
    if let Some(dir) = &ctx.extracted_dir {
        if dir.is_dir() {
            dirs.push(ScanDir {
                label: "extracted",
                target: dir.clone(),
                base: dir.clone(),
            });
        }
    }
    if let Some(dir) = &ctx.jadx_dir {
        if dir.is_dir() {
            let base = dir.parent().unwrap_or(dir).to_path_buf();
            dirs.push(ScanDir {
                label: "jadx",
                target: dir.clone(),
                base,
            });
        }
    }
    if let Some(dir) = &ctx.apktool_dir {
        if dir.is_dir() {
            let base = dir.parent().unwrap_or(dir).to_path_buf();
            dirs.push(ScanDir {
                label: "apktool",
                target: dir.clone(),
                base,
            });
        }
    }
    dirs
}

fn prefix_relative_path(label: &str, rel: &str) -> String {
    let trimmed = rel.trim_start_matches(['/', '\\']);
    if label.is_empty() || trimmed.is_empty() {
        rel.to_string()
    } else if trimmed.starts_with(&format!("{label}/")) {
        trimmed.to_string()
    } else {
        format!("{label}/{trimmed}")
    }
}

fn extract_dex_filename(line: &str) -> Option<String> {
    let mut fallback: Option<String> = None;
    for raw_token in line.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '\'' | '"' | ',' | ';' | ':' | '(' | ')' | '[' | ']' | '<' | '>'
            )
    }) {
        let token = raw_token.trim_matches(|c: char| c == '.' || c == '\\' || c == '/');
        if token.is_empty() || token.contains("..") {
            continue;
        }
        if !token.to_ascii_lowercase().ends_with(".dex") {
            continue;
        }
        let Some(name) = Path::new(token)
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| !n.is_empty() && n.to_ascii_lowercase().ends_with(".dex"))
        else {
            continue;
        };
        if name.to_ascii_lowercase().starts_with("classes") {
            return Some(name.to_string());
        }
        if fallback.is_none() {
            fallback = Some(name.to_string());
        }
    }
    fallback
}

struct Aapt2StageResult {
    health: StageHealth,
    badging: Option<starcy_adapters::Aapt2Badging>,
    findings: Vec<Finding>,
}

async fn run_aapt2_stage(
    tm: &ToolManager,
    ctx: &AppContext,
    options: &ScanOptions,
    semaphore: &Arc<Semaphore>,
    cache: Option<&DiskCache>,
    timeout: std::time::Duration,
) -> Aapt2StageResult {
    const ID: &str = "aapt2";
    if options.is_tool_skipped(ID) {
        return Aapt2StageResult {
            health: skipped_health(ID, "skipped via --skip flag"),
            badging: None,
            findings: Vec::new(),
        };
    }

    let path = match tm.locate(ID) {
        Ok(p) => p,
        Err(err) => {
            debug!(tool = ID, error = %err, "tool unavailable; degrading");
            return Aapt2StageResult {
                health: degraded_health(ID, err.to_string(), install_hint(tm, ID), 0),
                badging: None,
                findings: Vec::new(),
            };
        }
    };

    let mut adapter = Aapt2Adapter::new(path)
        .with_timeout(timeout)
        .with_semaphore(Arc::clone(semaphore));
    if let Some(c) = cache {
        adapter = adapter.with_cache(c.clone());
    }
    if !adapter.applies(ctx) {
        return Aapt2StageResult {
            health: skipped_health(ID, format!("not applicable for {:?}", ctx.format)),
            badging: None,
            findings: Vec::new(),
        };
    }

    let tool_wd = Workdir::new(ctx.workdir.join(ID), ID);
    let _ = std::fs::create_dir_all(&tool_wd.root);
    let res = adapter.run(ctx, &tool_wd).await;
    let hint = install_hint(tm, ID);
    let health = health_from_result(ID, &res, hint.as_deref());
    match res {
        Ok(raw) if raw.exit_code == Some(0) || raw.exit_code.is_none() => {
            let badging = parse_badging(&raw.stdout);
            let findings = adapter.normalize(raw);
            Aapt2StageResult {
                health,
                badging: Some(badging),
                findings,
            }
        }
        _ => Aapt2StageResult {
            health,
            badging: None,
            findings: Vec::new(),
        },
    }
}

struct ApksignerStageResult {
    health: StageHealth,
    signing: Option<SigningInfo>,
    findings: Vec<Finding>,
}

async fn run_apksigner_stage(
    tm: &ToolManager,
    ctx: &AppContext,
    options: &ScanOptions,
    semaphore: &Arc<Semaphore>,
    cache: Option<&DiskCache>,
    timeout: std::time::Duration,
) -> ApksignerStageResult {
    const ID: &str = "apksigner";
    if options.is_tool_skipped(ID) {
        return ApksignerStageResult {
            health: skipped_health(ID, "skipped via --skip flag"),
            signing: None,
            findings: Vec::new(),
        };
    }

    let path = match tm.locate(ID) {
        Ok(p) => p,
        Err(err) => {
            debug!(tool = ID, error = %err, "tool unavailable; degrading");
            return ApksignerStageResult {
                health: degraded_health(ID, err.to_string(), install_hint(tm, ID), 0),
                signing: None,
                findings: Vec::new(),
            };
        }
    };

    let mut adapter = ApksignerAdapter::new(path)
        .with_timeout(timeout)
        .with_semaphore(Arc::clone(semaphore))
        .with_min_sdk(ctx.metadata.min_sdk);
    if let Some(c) = cache {
        adapter = adapter.with_cache(c.clone());
    }
    if !adapter.applies(ctx) {
        return ApksignerStageResult {
            health: skipped_health(ID, format!("not applicable for {:?}", ctx.format)),
            signing: None,
            findings: Vec::new(),
        };
    }

    let tool_wd = Workdir::new(ctx.workdir.join(ID), ID);
    let _ = std::fs::create_dir_all(&tool_wd.root);
    let res = adapter.run(ctx, &tool_wd).await;
    let hint = install_hint(tm, ID);
    let health = health_from_result(ID, &res, hint.as_deref());
    match res {
        Ok(raw) => {
            let signing = parse_apksigner(&raw.stdout);
            let findings = adapter.normalize(raw);
            ApksignerStageResult {
                health,
                signing: Some(signing),
                findings,
            }
        }
        Err(_) => ApksignerStageResult {
            health,
            signing: None,
            findings: Vec::new(),
        },
    }
}

struct ApkidStageResult {
    health: StageHealth,
    packers: Vec<PackerDetection>,
    findings: Vec<Finding>,
}

async fn run_apkid_stage(
    tm: &ToolManager,
    ctx: &AppContext,
    options: &ScanOptions,
    semaphore: &Arc<Semaphore>,
    cache: Option<&DiskCache>,
    timeout: std::time::Duration,
) -> ApkidStageResult {
    const ID: &str = "apkid";
    if options.is_tool_skipped(ID) {
        return ApkidStageResult {
            health: skipped_health(ID, "skipped via --skip flag"),
            packers: Vec::new(),
            findings: Vec::new(),
        };
    }

    let path = match tm.locate(ID) {
        Ok(p) => p,
        Err(err) => {
            debug!(tool = ID, error = %err, "tool unavailable; degrading");
            return ApkidStageResult {
                health: degraded_health(ID, err.to_string(), install_hint(tm, ID), 0),
                packers: Vec::new(),
                findings: Vec::new(),
            };
        }
    };

    let mut adapter = ApkidAdapter::new(path)
        .with_timeout(timeout)
        .with_semaphore(Arc::clone(semaphore));
    if let Some(c) = cache {
        adapter = adapter.with_cache(c.clone());
    }
    if !adapter.applies(ctx) {
        return ApkidStageResult {
            health: skipped_health(ID, format!("not applicable for {:?}", ctx.format)),
            packers: Vec::new(),
            findings: Vec::new(),
        };
    }

    let tool_wd = Workdir::new(ctx.workdir.join(ID), ID);
    let _ = std::fs::create_dir_all(&tool_wd.root);
    let res = adapter.run(ctx, &tool_wd).await;
    let hint = install_hint(tm, ID);
    let health = health_from_result(ID, &res, hint.as_deref());
    match res {
        Ok(raw) if raw.exit_code == Some(0) || raw.exit_code.is_none() => {
            let packers = parse_apkid(&raw.stdout).unwrap_or_default();
            let findings = adapter.normalize(raw);
            ApkidStageResult {
                health,
                packers,
                findings,
            }
        }
        _ => ApkidStageResult {
            health,
            packers: Vec::new(),
            findings: Vec::new(),
        },
    }
}

fn skipped_health(stage: &str, message: impl Into<String>) -> StageHealth {
    StageHealth {
        stage: stage.to_string(),
        status: StageStatus::Skipped,
        message: message.into(),
        fix_command: None,
        duration_ms: 0,
        cache_hit: false,
    }
}

fn install_hint(tm: &ToolManager, tool_id: &str) -> Option<String> {
    tm.lockfile()
        .tools
        .get(tool_id)
        .map(|s| s.install_hint.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| Some(format!("starcy tools install {tool_id}")))
}

// ---------------------------------------------------------------------------
// Stage 2 helpers: jadx (+ dex2jar fallback), apktool (+ baksmali fallback), checksec
// ---------------------------------------------------------------------------

struct JadxStageResult {
    health: Vec<StageHealth>,
    output_dir: Option<PathBuf>,
    findings: Vec<Finding>,
}

async fn run_jadx_stage(
    tm: Option<&ToolManager>,
    ctx: &AppContext,
    options: &ScanOptions,
    semaphore: &Arc<Semaphore>,
    cache: Option<&DiskCache>,
    timeout: std::time::Duration,
) -> JadxStageResult {
    const ID: &str = "jadx";
    if options.is_tool_skipped(ID) {
        return JadxStageResult {
            health: vec![skipped_health(ID, "skipped via --skip flag")],
            output_dir: None,
            findings: Vec::new(),
        };
    }

    let Some(tm) = tm else {
        return JadxStageResult {
            health: vec![degraded_health(
                ID,
                "tool manager unavailable",
                Some(format!("starcy tools install {ID}")),
                0,
            )],
            output_dir: None,
            findings: Vec::new(),
        };
    };

    let mut health = Vec::new();
    let mut findings = Vec::new();
    let mut output_dir: Option<PathBuf> = None;
    let needs_fallback;

    match tm.locate(ID) {
        Ok(path) => {
            let mut adapter = JadxAdapter::new(path)
                .with_timeout(timeout)
                .with_threads(options.effective_threads())
                .with_semaphore(Arc::clone(semaphore));
            if let Some(c) = cache {
                adapter = adapter.with_cache(c.clone());
            }
            if !adapter.applies(ctx) {
                return JadxStageResult {
                    health: vec![skipped_health(
                        ID,
                        format!("not applicable for {:?}", ctx.format),
                    )],
                    output_dir: None,
                    findings: Vec::new(),
                };
            }

            // Place output directly at <out>/jadx/ per M2 spec.
            let tool_wd = Workdir::new(options.out_dir.clone(), ID);
            let jadx_dir = JadxAdapter::output_dir(&tool_wd);
            let res = adapter.run(ctx, &tool_wd).await;
            let hint = install_hint(tm, ID);
            health.push(health_from_result(ID, &res, hint.as_deref()));

            match res {
                Ok(raw) => {
                    let summary = parse_jadx_output(&raw.stdout, &raw.stderr, &jadx_dir);
                    needs_fallback =
                        summary.degraded || raw.exit_code.is_some_and(|code| code != 0);
                    findings.extend(normalize_jadx(&summary, ID));
                    if jadx_dir.is_dir() {
                        output_dir = Some(jadx_dir);
                    }
                }
                Err(_) => {
                    needs_fallback = true;
                }
            }
        }
        Err(err) => {
            debug!(tool = ID, error = %err, "tool unavailable; degrading");
            health.push(degraded_health(
                ID,
                err.to_string(),
                install_hint(tm, ID),
                0,
            ));
            needs_fallback = true;
        }
    }

    if needs_fallback && !options.is_tool_skipped("dex2jar") {
        if let Ok(d2j_path) = tm.locate("dex2jar") {
            let mut d2j = Dex2JarAdapter::new(d2j_path)
                .with_timeout(timeout)
                .with_semaphore(Arc::clone(semaphore));
            if let Some(c) = cache {
                d2j = d2j.with_cache(c.clone());
            }
            let d2j_wd = Workdir::new(ctx.workdir.join("dex2jar"), "dex2jar");
            let _ = std::fs::create_dir_all(&d2j_wd.root);
            let fallback_target = ctx
                .extracted_dir
                .as_ref()
                .map(|d| d.join("classes.dex"))
                .filter(|p| p.is_file())
                .unwrap_or_else(|| ctx.input_path.clone());
            let res = d2j
                .run_fallback(&fallback_target, &ctx.hashes.sha256, &d2j_wd)
                .await;
            let hint = install_hint(tm, "dex2jar");
            health.push(health_from_result("dex2jar", &res, hint.as_deref()));
        }
    }

    JadxStageResult {
        health,
        output_dir,
        findings,
    }
}

struct ApktoolStageResult {
    health: Vec<StageHealth>,
    output_dir: Option<PathBuf>,
    findings: Vec<Finding>,
}

async fn run_apktool_stage(
    tm: Option<&ToolManager>,
    ctx: &AppContext,
    options: &ScanOptions,
    semaphore: &Arc<Semaphore>,
    cache: Option<&DiskCache>,
    timeout: std::time::Duration,
) -> ApktoolStageResult {
    const ID: &str = "apktool";
    if options.is_tool_skipped(ID) {
        return ApktoolStageResult {
            health: vec![skipped_health(ID, "skipped via --skip flag")],
            output_dir: None,
            findings: Vec::new(),
        };
    }

    let Some(tm) = tm else {
        return ApktoolStageResult {
            health: vec![degraded_health(
                ID,
                "tool manager unavailable",
                Some(format!("starcy tools install {ID}")),
                0,
            )],
            output_dir: None,
            findings: Vec::new(),
        };
    };

    let mut health = Vec::new();
    let mut findings = Vec::new();
    let mut output_dir: Option<PathBuf> = None;
    let mut needs_fallback = false;
    let mut malformed_dex_name: Option<String> = None;

    match tm.locate(ID) {
        Ok(path) => {
            let mut adapter = ApktoolAdapter::new(path)
                .with_timeout(timeout)
                .with_semaphore(Arc::clone(semaphore));
            if let Some(c) = cache {
                adapter = adapter.with_cache(c.clone());
            }
            if !adapter.applies(ctx) {
                return ApktoolStageResult {
                    health: vec![skipped_health(
                        ID,
                        format!("not applicable for {:?}", ctx.format),
                    )],
                    output_dir: None,
                    findings: Vec::new(),
                };
            }

            let tool_wd = Workdir::new(options.out_dir.clone(), ID);
            let apktool_dir = ApktoolAdapter::output_dir(&tool_wd);
            let res = adapter.run(ctx, &tool_wd).await;
            let hint = install_hint(tm, ID);
            health.push(health_from_result(ID, &res, hint.as_deref()));

            match res {
                Ok(raw) => {
                    let summary = parse_apktool_output(&raw.stdout, &raw.stderr, &apktool_dir);
                    if !summary.malformed_dex.is_empty() {
                        needs_fallback = true;
                        malformed_dex_name = summary
                            .malformed_dex
                            .iter()
                            .find_map(|line| extract_dex_filename(line));
                    } else if raw.exit_code.is_some_and(|code| code != 0) {
                        needs_fallback = true;
                    }
                    findings.extend(normalize_apktool(&summary, ID));
                    if apktool_dir.is_dir() {
                        output_dir = Some(apktool_dir);
                    }
                }
                Err(_) => {
                    needs_fallback = true;
                }
            }
        }
        Err(err) => {
            debug!(tool = ID, error = %err, "tool unavailable; degrading");
            health.push(degraded_health(
                ID,
                err.to_string(),
                install_hint(tm, ID),
                0,
            ));
            needs_fallback = true;
        }
    }

    if needs_fallback && !options.is_tool_skipped("baksmali") {
        if let (Ok(bs_path), Some(ext_dir)) = (tm.locate("baksmali"), ctx.extracted_dir.as_ref()) {
            let dex_candidate = malformed_dex_name
                .as_deref()
                .map(|n| ext_dir.join(n))
                .filter(|p| p.is_file())
                .or_else(|| {
                    let fallback = ext_dir.join("classes.dex");
                    fallback.is_file().then_some(fallback)
                });
            if let Some(dex_path) = dex_candidate {
                let mut bs = BaksmaliAdapter::new(bs_path)
                    .with_timeout(timeout)
                    .with_semaphore(Arc::clone(semaphore));
                if let Some(c) = cache {
                    bs = bs.with_cache(c.clone());
                }
                let bs_wd = Workdir::new(ctx.workdir.join("baksmali"), "baksmali");
                let _ = std::fs::create_dir_all(&bs_wd.root);
                let res = bs.run_fallback(&dex_path, &ctx.hashes.sha256, &bs_wd).await;
                let hint = install_hint(tm, "baksmali");
                health.push(health_from_result("baksmali", &res, hint.as_deref()));
            }
        }
    }

    ApktoolStageResult {
        health,
        output_dir,
        findings,
    }
}

struct ChecksecStageResult {
    health: StageHealth,
    native_libs: Vec<NativeLibInfo>,
    findings: Vec<Finding>,
}

async fn run_checksec_stage(ctx: &AppContext, options: &ScanOptions) -> ChecksecStageResult {
    const ID: &str = "checksec";
    if options.is_tool_skipped(ID) {
        return ChecksecStageResult {
            health: skipped_health(ID, "skipped via --skip flag"),
            native_libs: Vec::new(),
            findings: Vec::new(),
        };
    }

    let Some(ext_dir) = ctx.extracted_dir.clone() else {
        return ChecksecStageResult {
            health: skipped_health(ID, "no extracted directory available"),
            native_libs: Vec::new(),
            findings: Vec::new(),
        };
    };

    let mut so_paths: Vec<String> = ctx
        .inventory
        .iter()
        .filter(|e| e.path.to_ascii_lowercase().ends_with(".so"))
        .map(|e| e.path.clone())
        .collect();
    so_paths.sort();
    so_paths.dedup();

    if so_paths.is_empty() {
        return ChecksecStageResult {
            health: ok_health(ID, "no native .so libraries found", 0, false),
            native_libs: Vec::new(),
            findings: Vec::new(),
        };
    }

    let t0 = Instant::now();
    let join_res = tokio::task::spawn_blocking(move || {
        let mut native_libs = Vec::new();
        let mut findings = Vec::new();
        let mut skipped = 0usize;

        for rel in so_paths {
            let full = ext_dir.join(&rel);
            if !full.is_file() {
                continue;
            }
            match analyze_elf_file(&full, &rel) {
                Ok((analysis, elf_findings)) => {
                    native_libs.push(analysis.lib_info);
                    findings.extend(elf_findings);
                }
                Err(err) => {
                    debug!(path = %rel, error = %err, "skipping unparseable ELF file");
                    skipped += 1;
                }
            }
        }
        (native_libs, findings, skipped)
    })
    .await;

    let ms = t0.elapsed().as_millis() as u64;
    match join_res {
        Ok((native_libs, findings, skipped)) => {
            let msg = if skipped > 0 {
                format!(
                    "analyzed {} ELF libraries ({skipped} skipped/invalid)",
                    native_libs.len()
                )
            } else {
                format!("analyzed {} ELF libraries", native_libs.len())
            };
            ChecksecStageResult {
                health: ok_health(ID, msg, ms, false),
                native_libs,
                findings,
            }
        }
        Err(err) => ChecksecStageResult {
            health: degraded_health(ID, format!("checksec task failed: {err}"), None, ms),
            native_libs: Vec::new(),
            findings: Vec::new(),
        },
    }
}

// ---------------------------------------------------------------------------
// Stage 3a helpers: yara-x, gitleaks, apkleaks, native secrets/endpoints
// ---------------------------------------------------------------------------

struct YaraStageResult {
    health: StageHealth,
    findings: Vec<Finding>,
}

async fn run_yara_stage(scan_dirs: &[ScanDir], options: &ScanOptions) -> YaraStageResult {
    const ID: &str = "yara-x";
    if options.is_tool_skipped(ID) {
        return YaraStageResult {
            health: skipped_health(ID, "skipped via --skip flag"),
            findings: Vec::new(),
        };
    }

    if scan_dirs.is_empty() {
        return YaraStageResult {
            health: skipped_health(ID, "no directories available to scan"),
            findings: Vec::new(),
        };
    }

    let rules_dir = options
        .config
        .yara_rules_dir
        .clone()
        .unwrap_or_else(|| PathBuf::from(DEFAULT_YARA_RULES_DIR));
    let dirs = scan_dirs.to_vec();
    let t0 = Instant::now();

    let join_res = tokio::task::spawn_blocking(move || {
        let scanner = match YaraScanner::from_dir(&rules_dir)? {
            Some(s) => s,
            None => return Ok::<_, starcy_native::NativeError>(None),
        };
        let mut all_findings = Vec::new();
        for dir in &dirs {
            let mut f = scanner.scan_dir(&dir.target, &dir.base)?;
            all_findings.append(&mut f);
        }
        Ok(Some((scanner.rule_count(), all_findings)))
    })
    .await;

    let ms = t0.elapsed().as_millis() as u64;
    match join_res {
        Ok(Ok(Some((rule_count, findings)))) => YaraStageResult {
            health: ok_health(
                ID,
                format!(
                    "scanned with {rule_count} rule file(s), {} match(es)",
                    findings.len()
                ),
                ms,
                false,
            ),
            findings,
        },
        Ok(Ok(None)) => YaraStageResult {
            health: degraded_health(
                ID,
                "YARA rules directory missing or empty",
                Some("starcy rules update".to_string()),
                ms,
            ),
            findings: Vec::new(),
        },
        Ok(Err(err)) => YaraStageResult {
            health: degraded_health(ID, format!("yara-x scan failed: {err}"), None, ms),
            findings: Vec::new(),
        },
        Err(err) => YaraStageResult {
            health: degraded_health(ID, format!("yara-x task failed: {err}"), None, ms),
            findings: Vec::new(),
        },
    }
}

struct GitleaksStageResult {
    health: StageHealth,
    secrets: Vec<SecretFinding>,
    findings: Vec<Finding>,
}

async fn run_gitleaks_stage(
    tm: Option<&ToolManager>,
    ctx: &AppContext,
    options: &ScanOptions,
    semaphore: &Arc<Semaphore>,
    cache: Option<&DiskCache>,
    timeout: std::time::Duration,
) -> GitleaksStageResult {
    const ID: &str = "gitleaks";
    if options.is_tool_skipped(ID) {
        return GitleaksStageResult {
            health: skipped_health(ID, "skipped via --skip flag"),
            secrets: Vec::new(),
            findings: Vec::new(),
        };
    }

    let Some(tm) = tm else {
        return GitleaksStageResult {
            health: degraded_health(
                ID,
                "tool manager unavailable",
                Some(format!("starcy tools install {ID}")),
                0,
            ),
            secrets: Vec::new(),
            findings: Vec::new(),
        };
    };

    let path = match tm.locate(ID) {
        Ok(p) => p,
        Err(err) => {
            debug!(tool = ID, error = %err, "tool unavailable; degrading");
            return GitleaksStageResult {
                health: degraded_health(ID, err.to_string(), install_hint(tm, ID), 0),
                secrets: Vec::new(),
                findings: Vec::new(),
            };
        }
    };

    let mut adapter = GitleaksAdapter::new(path)
        .with_timeout(timeout)
        .with_semaphore(Arc::clone(semaphore));
    if let Some(c) = cache {
        adapter = adapter.with_cache(c.clone());
    }
    if !adapter.applies(ctx) {
        return GitleaksStageResult {
            health: skipped_health(ID, "no extracted or decompiled directory available"),
            secrets: Vec::new(),
            findings: Vec::new(),
        };
    }

    let tool_wd = Workdir::new(ctx.workdir.join(ID), ID);
    let _ = std::fs::create_dir_all(&tool_wd.root);
    let res = adapter.run(ctx, &tool_wd).await;
    let hint = install_hint(tm, ID);
    let mut health = health_from_result(ID, &res, hint.as_deref());
    match res {
        Ok(raw) => match parse_gitleaks(&raw.stdout) {
            Ok(secrets) => {
                let findings = normalize_gitleaks(&secrets, ID);
                GitleaksStageResult {
                    health,
                    secrets,
                    findings,
                }
            }
            Err(err) => {
                health.status = StageStatus::Degraded;
                health.message = if health.message.is_empty() {
                    format!("failed to parse {ID} output: {err}")
                } else {
                    format!("{}; failed to parse {ID} output: {err}", health.message)
                };
                GitleaksStageResult {
                    health,
                    secrets: Vec::new(),
                    findings: Vec::new(),
                }
            }
        },
        Err(_) => GitleaksStageResult {
            health,
            secrets: Vec::new(),
            findings: Vec::new(),
        },
    }
}

struct ApkleaksStageResult {
    health: StageHealth,
    secrets: Vec<SecretFinding>,
    endpoints: Vec<NetworkEndpoint>,
    findings: Vec<Finding>,
}

async fn run_apkleaks_stage(
    tm: Option<&ToolManager>,
    ctx: &AppContext,
    options: &ScanOptions,
    semaphore: &Arc<Semaphore>,
    cache: Option<&DiskCache>,
    timeout: std::time::Duration,
) -> ApkleaksStageResult {
    const ID: &str = "apkleaks";
    if options.is_tool_skipped(ID) {
        return ApkleaksStageResult {
            health: skipped_health(ID, "skipped via --skip flag"),
            secrets: Vec::new(),
            endpoints: Vec::new(),
            findings: Vec::new(),
        };
    }

    let Some(tm) = tm else {
        return ApkleaksStageResult {
            health: degraded_health(
                ID,
                "tool manager unavailable",
                Some(format!("starcy tools install {ID}")),
                0,
            ),
            secrets: Vec::new(),
            endpoints: Vec::new(),
            findings: Vec::new(),
        };
    };

    let path = match tm.locate(ID) {
        Ok(p) => p,
        Err(err) => {
            debug!(tool = ID, error = %err, "tool unavailable; degrading");
            return ApkleaksStageResult {
                health: degraded_health(ID, err.to_string(), install_hint(tm, ID), 0),
                secrets: Vec::new(),
                endpoints: Vec::new(),
                findings: Vec::new(),
            };
        }
    };

    let mut adapter = ApkleaksAdapter::new(path)
        .with_timeout(timeout)
        .with_semaphore(Arc::clone(semaphore));
    if let Some(c) = cache {
        adapter = adapter.with_cache(c.clone());
    }
    if !adapter.applies(ctx) {
        return ApkleaksStageResult {
            health: skipped_health(ID, format!("not applicable for {:?}", ctx.format)),
            secrets: Vec::new(),
            endpoints: Vec::new(),
            findings: Vec::new(),
        };
    }

    let tool_wd = Workdir::new(ctx.workdir.join(ID), ID);
    let _ = std::fs::create_dir_all(&tool_wd.root);
    let res = adapter.run(ctx, &tool_wd).await;
    let hint = install_hint(tm, ID);
    let mut health = health_from_result(ID, &res, hint.as_deref());
    match res {
        Ok(raw) => {
            let default_file = ctx
                .input_path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "sample.apk".to_string());
            match parse_apkleaks(&raw.stdout, &default_file) {
                Ok(parsed) => {
                    let findings = normalize_apkleaks(&parsed, ID);
                    ApkleaksStageResult {
                        health,
                        secrets: parsed.secrets,
                        endpoints: parsed.endpoints,
                        findings,
                    }
                }
                Err(err) => {
                    health.status = StageStatus::Degraded;
                    health.message = if health.message.is_empty() {
                        format!("failed to parse {ID} output: {err}")
                    } else {
                        format!("{}; failed to parse {ID} output: {err}", health.message)
                    };
                    ApkleaksStageResult {
                        health,
                        secrets: Vec::new(),
                        endpoints: Vec::new(),
                        findings: Vec::new(),
                    }
                }
            }
        }
        Err(_) => ApkleaksStageResult {
            health,
            secrets: Vec::new(),
            endpoints: Vec::new(),
            findings: Vec::new(),
        },
    }
}

struct NativeSecretsStageResult {
    health: StageHealth,
    secrets: Vec<SecretFinding>,
    endpoints: Vec<NetworkEndpoint>,
    findings: Vec<Finding>,
}

async fn run_native_secrets_stage(
    scan_dirs: &[ScanDir],
    options: &ScanOptions,
) -> NativeSecretsStageResult {
    const ID: &str = "secrets_native";
    if options.is_tool_skipped(ID) {
        return NativeSecretsStageResult {
            health: skipped_health(ID, "skipped via --skip flag"),
            secrets: Vec::new(),
            endpoints: Vec::new(),
            findings: Vec::new(),
        };
    }

    if scan_dirs.is_empty() {
        return NativeSecretsStageResult {
            health: skipped_health(ID, "no directories available to scan"),
            secrets: Vec::new(),
            endpoints: Vec::new(),
            findings: Vec::new(),
        };
    }

    let dirs = scan_dirs.to_vec();
    let t0 = Instant::now();
    let join_res = tokio::task::spawn_blocking(move || {
        let mut secrets = Vec::new();
        let mut endpoints = Vec::new();
        let mut findings = Vec::new();
        for dir in &dirs {
            let mut res = scan_directory(&dir.target, DEFAULT_MAX_FILE_BYTES, DEFAULT_MAX_FILES)?;
            for secret in &mut res.secrets {
                secret.file = prefix_relative_path(dir.label, &secret.file);
            }
            for ep in &mut res.endpoints {
                ep.file = prefix_relative_path(dir.label, &ep.file);
            }
            findings.extend(normalize_native_secrets(&res));
            secrets.extend(res.secrets);
            endpoints.extend(res.endpoints);
        }
        Ok::<_, starcy_adapters::AdapterError>((secrets, endpoints, findings))
    })
    .await;

    let ms = t0.elapsed().as_millis() as u64;
    match join_res {
        Ok(Ok((secrets, endpoints, findings))) => NativeSecretsStageResult {
            health: ok_health(
                ID,
                format!(
                    "found {} secret(s), {} endpoint(s)",
                    secrets.len(),
                    endpoints.len()
                ),
                ms,
                false,
            ),
            secrets,
            endpoints,
            findings,
        },
        Ok(Err(err)) => NativeSecretsStageResult {
            health: degraded_health(ID, format!("native secret scan failed: {err}"), None, ms),
            secrets: Vec::new(),
            endpoints: Vec::new(),
            findings: Vec::new(),
        },
        Err(err) => NativeSecretsStageResult {
            health: degraded_health(
                ID,
                format!("native secret scan task failed: {err}"),
                None,
                ms,
            ),
            secrets: Vec::new(),
            endpoints: Vec::new(),
            findings: Vec::new(),
        },
    }
}
