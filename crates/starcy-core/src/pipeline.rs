//! Stage 0 (Intake) and Stage 1 (Identify) pipeline orchestrator.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use starcy_adapters::{
    degraded_health, health_from_result, ok_health, parse_apkid, parse_apksigner, parse_badging,
    Aapt2Adapter, ApkidAdapter, ApksignerAdapter, DiskCache, ToolAdapter,
};
use starcy_model::{
    sort_components, sort_findings, sort_stage_health, AppContext, Finding, PackerDetection,
    Report, ScoreBreakdown, SigningInfo, StageHealth, StageStatus, Workdir,
};
use starcy_native::{
    detect_abis, detect_frameworks, detect_packers, parse_manifest_file, run_intake,
};
use starcy_toolmgr::ToolManager;
use tokio::sync::Semaphore;
use tracing::{debug, info, warn};

use crate::config::StarcyConfig;
use crate::error::CoreError;

const MANIFEST_FILENAME: &str = "AndroidManifest.xml";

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
        let tool_manager = match options.tool_manager.clone() {
            Some(tm) => Ok(tm),
            None => ToolManager::load(
                options.config.lockfile_path.as_deref(),
                options.config.tools_dir.as_deref(),
            ),
        };

        let semaphore = Arc::new(Semaphore::new(options.effective_threads()));
        let cache = options.config.cache_dir.clone().map(DiskCache::new);
        let timeout = options.config.tool_timeout();

        match tool_manager {
            Ok(tm) => {
                let (aapt2_res, apksigner_res, apkid_res) = tokio::join!(
                    run_aapt2_stage(&tm, &ctx, options, &semaphore, cache.as_ref(), timeout),
                    run_apksigner_stage(&tm, &ctx, options, &semaphore, cache.as_ref(), timeout),
                    run_apkid_stage(&tm, &ctx, options, &semaphore, cache.as_ref(), timeout),
                );

                // Merge aapt2 results
                stage_health.push(normalize_duration(
                    aapt2_res.health,
                    options.fixed_timestamp.is_some(),
                ));
                if let Some(badging) = aapt2_res.badging {
                    badging.apply_to_metadata(&mut ctx.metadata);
                }
                findings.extend(aapt2_res.findings);

                // Merge apksigner results
                stage_health.push(normalize_duration(
                    apksigner_res.health,
                    options.fixed_timestamp.is_some(),
                ));
                if let Some(sig) = apksigner_res.signing {
                    signing = sig;
                }
                findings.extend(apksigner_res.findings);

                // Merge apkid results
                stage_health.push(normalize_duration(
                    apkid_res.health,
                    options.fixed_timestamp.is_some(),
                ));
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
    // Canonical deterministic ordering
    // -----------------------------------------------------------------------
    canonicalize_metadata(&mut ctx.metadata);
    canonicalize_packers(&mut packers);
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
        native_libs: Vec::new(),
        sbom: Vec::new(),
        endpoints: Vec::new(),
        secrets: Vec::new(),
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
