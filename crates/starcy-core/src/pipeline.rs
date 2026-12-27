//! Stage 0 (Intake), Stage 1 (Identify), Stage 2 (Extract), and Stage 3a/3b
//! (checksec, YARA-X, secret/endpoint scanning, native rules, library
//! fingerprinting, DEX metadata, SAST, sidecars, and SBOM) pipeline orchestrator.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use starcy_adapters::{
    analyze_capacitor_config, analyze_cordova_config_xml, androguard_health,
    dedup_endpoints_across_abis, degraded_health, has_hermes_magic, health_from_result,
    inspect_hermes_bundle, lief_health, lief_to_native_lib_info, normalize_androguard,
    normalize_apkleaks, normalize_apktool, normalize_gitleaks, normalize_hermes, normalize_jadx,
    normalize_lief, normalize_native_secrets, normalize_osv_scanner,
    normalize_quark_with_suppressed, normalize_semgrep, ok_health, parse_androguard, parse_apkid,
    parse_apkleaks, parse_apksigner, parse_apktool_output, parse_badging, parse_flowdroid_output,
    parse_gitleaks, parse_jadx_output, parse_lief, parse_osv_scanner, parse_quark, parse_semgrep,
    parse_syft_cyclonedx, quark_health, scan_directory, Aapt2Adapter, AndroguardAdapter,
    AndroguardResult, ApkidAdapter, ApkleaksAdapter, ApksignerAdapter, ApktoolAdapter,
    BlutterAdapter, DiskCache, FlowdroidAdapter, GhidraAdapter, GitleaksAdapter, HermesAdapter,
    HermesSummary, JadxAdapter, LiefAdapter, LiefResult, OsvScannerAdapter, QuarkAdapter,
    QuarkCorroboration, RizinAdapter, SemgrepAdapter, SyftAdapter, ToolAdapter, UnityAdapter,
    DEFAULT_MAX_FILES, DEFAULT_MAX_FILE_BYTES,
};
use starcy_correlate::correlate_and_enrich_reachability;
use starcy_intel::{IntelCache, IntelClients, IntelEngine};
use starcy_model::{
    compute_finding_id, sort_components, sort_findings, sort_stage_health, AppContext,
    BehaviorChain, CacheMode, CallEdge, Category, Confidence, Evidence, ExportedComponent, Finding,
    MasvsStatus, NativeLibInfo, NetworkEndpoint, PackerDetection, Reachability, ReachabilityLevel,
    Remediation, Report, SbomComponent, ScoreBreakdown, SecretFinding, Severity, SigningInfo,
    StageHealth, StageStatus, Standards, SuppressedFinding, TaintPath, Workdir,
};
use starcy_native::{
    analyze_elf_file, build_framework_aware_native_findings, check_apk_so_zip_alignment_16k,
    compute_unused_permissions, detect_abis, detect_frameworks, detect_packers, fingerprint_dir,
    inspect_apk_signing_native, merge_components, parse_dex_dir, parse_manifest_file,
    resolve_native_lib_role, run_intake, run_intake_multi, RulesEngine, YaraScanner,
};
use starcy_report::{
    build_dynamic_hints, export_pdf_via_browser, render_cyclonedx, render_dynamic_hints,
    render_html, render_json, render_sarif, ReportError,
};
use starcy_score::score_and_assess;
use starcy_toolmgr::{check_python, ToolManager, MIN_PYTHON_MAJOR, MIN_PYTHON_MINOR};
use tokio::sync::Semaphore;
use tracing::{debug, info, warn};

use crate::call_graph::{
    build_call_graph_summary, write_call_graph_artifacts, DEFAULT_MAX_CALL_GRAPH_EDGES,
};
use crate::config::StarcyConfig;
use crate::error::CoreError;

const MANIFEST_FILENAME: &str = "AndroidManifest.xml";
const DEFAULT_YARA_RULES_DIR: &str = "rules/yara";
const DEFAULT_STARCY_RULES_DIR: &str = "rules/starcy";
const DEFAULT_SEMGREP_RULES_DIR: &str = "rules/semgrep";
const DEFAULT_SIDECARS_DIR: &str = "sidecars/python";

/// Scan depth profile controlling which stages and adapters run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanProfile {
    Fast,
    Quick,
    #[default]
    Standard,
    Deep,
}

/// Options passed to [`run_stage0_stage1`].
#[derive(Debug, Clone)]
pub struct ScanOptions {
    /// Path to the input artifact (`.apk`, `.aab`, `.xapk`, `.apks`, `.dex`, `.jar`, or directory).
    pub input_path: PathBuf,
    /// Optional explicit multi-APK split set (`--apk-set base.apk split_*.apk`).
    pub input_paths: Vec<PathBuf>,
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
    /// Optional JVM max heap cap in MB for Java decompilers (`jadx`).
    pub jvm_xmx_mb: Option<u32>,
    /// Emit Graphviz `call_graph.svg` (enabled automatically in Standard/Deep; opt-in in Fast).
    pub emit_callgraph_svg: bool,
    /// Emit real-time NDJSON `stage_started` / `stage_completed` progress lines on stdout.
    pub json_progress: bool,
    /// Loaded configuration (`starcy.toml` or defaults).
    pub config: StarcyConfig,
    /// Offline mode (disables network intel in Stage 5 and uses SQLite cache only).
    pub offline: bool,
    /// Force refresh of vulnerability intelligence cache in Stage 5.
    pub refresh_intel: bool,
    /// Optional fixed timestamp for deterministic report generation (e.g., golden tests).
    pub fixed_timestamp: Option<DateTime<Utc>>,
    /// Whether to write report outputs automatically.
    pub write_report: bool,
    /// Requested Stage 7 output formats (e.g., `json`, `sarif`, `cdx`, `html`, `pdf`).
    pub output_formats: Vec<String>,
    /// Optional pre-constructed `ToolManager` (useful for tests).
    pub tool_manager: Option<ToolManager>,
    /// Optional override for the per-scan work directory (`extracted/`, `jadx/`, `apktool/`).
    /// When `None`, defaults to `<repo_root>/.starcy-work/<app>-<sha12>`.
    pub work_dir: Option<PathBuf>,
    /// Cache lifecycle mode for per-app workdir management.
    pub cache_mode: CacheMode,
    /// Optional explicit tool path overrides (tool_id -> path).
    pub tool_overrides: BTreeMap<String, PathBuf>,
    /// Optional GitHub token for authenticated tool downloads.
    pub github_token: Option<String>,
}

impl ScanOptions {
    /// Creates default Stage 0–1 options for `input_path` and `out_dir`.
    pub fn new(input_path: PathBuf, out_dir: PathBuf) -> Self {
        Self {
            input_path,
            input_paths: Vec::new(),
            out_dir,
            profile: ScanProfile::Standard,
            only_stages: BTreeSet::new(),
            skip_tools: BTreeSet::new(),
            threads_override: None,
            jvm_xmx_mb: None,
            emit_callgraph_svg: false,
            json_progress: false,
            config: StarcyConfig::default(),
            offline: false,
            refresh_intel: false,
            fixed_timestamp: None,
            write_report: true,
            output_formats: vec![
                "html".to_string(),
                "json".to_string(),
                "sarif".to_string(),
                "cdx".to_string(),
            ],
            tool_manager: None,
            work_dir: None,
            cache_mode: CacheMode::AutoClean,
            tool_overrides: BTreeMap::new(),
            github_token: None,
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

    fn is_fast(&self) -> bool {
        self.profile == ScanProfile::Fast
    }

    fn is_quick(&self) -> bool {
        self.profile == ScanProfile::Quick
    }

    fn is_deep(&self) -> bool {
        self.profile == ScanProfile::Deep
    }
}

/// Result returned by [`run_stage0_stage1`].
#[derive(Debug, Clone)]
pub struct Stage01Output {
    /// Populated application context after Stage 0 and Stage 1.
    pub context: AppContext,
    /// Deterministically sorted and scored report.
    pub report: Report,
    /// Path to the written `report.json`, if `write_report` was enabled and `json` requested.
    pub report_path: Option<PathBuf>,
    /// All output files written by Stage 7 (in deterministic order).
    pub written_outputs: Vec<PathBuf>,
}

fn write_text_file(path: &Path, content: &str) -> Result<PathBuf, CoreError> {
    std::fs::write(path, format!("{content}\n")).map_err(|source| CoreError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(path.to_path_buf())
}

/// Serializes `report` to `<out_dir>/report.json` with deterministic formatting.
pub fn write_report_json(report: &Report, out_dir: &Path) -> Result<PathBuf, CoreError> {
    std::fs::create_dir_all(out_dir).map_err(|source| CoreError::Io {
        path: out_dir.to_path_buf(),
        source,
    })?;
    let report_path = out_dir.join("report.json");
    let json = render_json(report)?;
    write_text_file(&report_path, &json)
}

/// Writes requested structured Stage 7 outputs deterministically to `out_dir`.
///
/// Supported formats:
/// - `json` -> `report.json`
/// - `sarif` -> `report.sarif.json`
/// - `cdx` (or `cyclonedx`) -> `sbom.cdx.json`
/// - `html` -> `report.html`
/// - `pdf` -> `report.pdf` (ensures `report.html` exists; degrades gracefully with warning if no browser is installed)
///
/// `dynamic_hints.json` is always written alongside scan outputs.
pub fn write_outputs(
    report: &Report,
    out_dir: &Path,
    formats: &[String],
) -> Result<Vec<PathBuf>, CoreError> {
    std::fs::create_dir_all(out_dir).map_err(|source| CoreError::Io {
        path: out_dir.to_path_buf(),
        source,
    })?;

    let normalized: BTreeSet<String> = formats
        .iter()
        .map(|f| f.trim().to_ascii_lowercase())
        .filter(|f| !f.is_empty())
        .collect();

    let mut written = Vec::new();

    if normalized.contains("json") {
        let json = render_json(report)?;
        written.push(write_text_file(&out_dir.join("report.json"), &json)?);
    }

    if normalized.contains("sarif") {
        let sarif = render_sarif(report)?;
        written.push(write_text_file(&out_dir.join("report.sarif.json"), &sarif)?);
    }

    if normalized.contains("cdx") || normalized.contains("cyclonedx") {
        let cdx = render_cyclonedx(report)?;
        written.push(write_text_file(&out_dir.join("sbom.cdx.json"), &cdx)?);
    }

    let wants_html = normalized.contains("html");
    let wants_pdf = normalized.contains("pdf");
    let html_path = out_dir.join("report.html");
    if wants_html || (wants_pdf && !html_path.is_file()) {
        let html = render_html(report)?;
        written.push(write_text_file(&html_path, &html)?);
    }

    if wants_pdf {
        let pdf_path = out_dir.join("report.pdf");
        match export_pdf_via_browser(&html_path, &pdf_path) {
            Ok(()) => written.push(pdf_path),
            Err(ReportError::BrowserNotFound) => {
                warn!("PDF export skipped: no headless Chromium browser (Edge/Chrome) found");
            }
            Err(err) => {
                warn!(error = %err, "PDF export failed; continuing without report.pdf");
            }
        }
    }

    // Always emit dynamic_hints.json for sibling Frida dynamic analyzer integration.
    let hints = render_dynamic_hints(report)?;
    written.push(write_text_file(
        &out_dir.join("dynamic_hints.json"),
        &hints,
    )?);

    Ok(written)
}

/// Executes Stage 0 (Intake) and Stage 1 (Identify) and builds a deterministic [`Report`].
///
/// External tool adapters (`aapt2`, `apksigner`, `apkid`) are discovered through
/// `ToolManager` and executed under a bounded `tokio` semaphore. Missing or failing
fn canonical_clean_path(path: &Path) -> PathBuf {
    let resolved = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    #[cfg(windows)]
    {
        if let Some(s) = resolved.to_str() {
            if let Some(stripped) = s.strip_prefix(r"\\?\UNC\") {
                return PathBuf::from(format!(r"\\{stripped}"));
            }
            if let Some(stripped) = s.strip_prefix(r"\\?\") {
                return PathBuf::from(stripped);
            }
        }
    }
    resolved
}

/// Executes Stages 0 and 1 (intake, manifest, signing, framework detection, packer ID).
/// tools degrade cleanly into [`StageHealth`] entries and never crash the pipeline.
pub async fn run_stage0_stage1(options: &ScanOptions) -> Result<Stage01Output, CoreError> {
    let has_multi = !options.input_paths.is_empty();
    let canonical_input = if options.input_path.exists() {
        canonical_clean_path(&options.input_path)
    } else if has_multi {
        canonical_clean_path(&options.input_paths[0])
    } else {
        return Err(CoreError::InputNotFound(options.input_path.clone()));
    };
    let canonical_inputs: Vec<PathBuf> = if has_multi {
        options
            .input_paths
            .iter()
            .map(|p| canonical_clean_path(p))
            .collect()
    } else {
        vec![canonical_input.clone()]
    };

    let started_at = options.fixed_timestamp.unwrap_or_else(Utc::now);
    let sha12 = if canonical_input.is_file() {
        compute_file_sha256_prefix(&canonical_input, 12)?
    } else {
        "bundle".to_string()
    };
    let app_slug = sanitize_workdir_name(
        canonical_input
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("app"),
    );
    let workdir_raw = options
        .work_dir
        .clone()
        .unwrap_or_else(|| default_work_root().join(format!("{app_slug}-{sha12}")));
    match options.cache_mode {
        CacheMode::CleanCache | CacheMode::AutoClean => {
            if workdir_raw.exists() {
                let _ = std::fs::remove_dir_all(&workdir_raw);
            }
        }
        CacheMode::KeepCache => {}
    }
    std::fs::create_dir_all(&workdir_raw).map_err(|source| CoreError::Io {
        path: workdir_raw.clone(),
        source,
    })?;
    let workdir = canonical_clean_path(&workdir_raw);
    let extracted_dir = workdir.join("extracted");

    let mut stage_health: Vec<StageHealth> = Vec::new();
    let mut findings: Vec<Finding> = Vec::new();
    let mut signing = SigningInfo::default();
    let mut packers: Vec<PackerDetection> = Vec::new();
    let mut native_libs: Vec<NativeLibInfo> = Vec::new();
    let mut sbom: Vec<SbomComponent> = Vec::new();
    let mut secrets: Vec<SecretFinding> = Vec::new();
    let mut endpoints: Vec<NetworkEndpoint> = Vec::new();
    let mut behavior_chains: Vec<BehaviorChain> = Vec::new();
    let mut suppressed: Vec<SuppressedFinding> = Vec::new();
    let mut taint_paths: Vec<TaintPath> = Vec::new();
    let mut call_graph: Vec<CallEdge> = Vec::new();

    let semaphore = Arc::new(Semaphore::new(options.effective_threads()));
    let cache = options.config.cache_dir.clone().map(DiskCache::new);
    let timeout = options.config.tool_timeout();
    let deterministic = options.fixed_timestamp.is_some();

    let tool_manager = match options.tool_manager.clone() {
        Some(tm) => {
            if options.tool_overrides.is_empty() {
                Ok(tm)
            } else {
                let mut merged = tm.config().overrides.clone();
                merged.extend(options.tool_overrides.clone());
                Ok(tm.with_overrides(merged))
            }
        }
        None => ToolManager::load(
            options.config.lockfile_path.as_deref(),
            options.config.tools_dir.as_deref(),
        )
        .map(|tm| {
            if options.tool_overrides.is_empty() {
                tm
            } else {
                tm.with_overrides(options.tool_overrides.clone())
            }
        }),
    };

    // Part A5: deep_preflight check when deep profile is active.
    if options.is_deep() {
        let deep_tools = ["flowdroid", "ghidra", "rizin", "jadx", "apktool"];
        let mut usable = 0usize;
        if let Ok(tm) = &tool_manager {
            for id in deep_tools {
                if options.tool_overrides.contains_key(id) || tm.locate(id).is_ok() {
                    usable += 1;
                }
            }
        }
        let total = deep_tools.len();
        eprintln!("--deep requested: {usable}/{total} deep-relevant tools usable");
        let status = if usable == total {
            StageStatus::Ok
        } else {
            StageStatus::Degraded
        };
        stage_health.push(StageHealth {
            stage: "deep_preflight".to_string(),
            status,
            message: format!("{usable}/{total} deep-relevant tools usable"),
            fix_command: if usable < total {
                Some("starcy tools install --deep".to_string())
            } else {
                None
            },
            duration_ms: 0,
            cache_hit: false,
            stderr: None,
        });
    }

    // -----------------------------------------------------------------------
    // Stage 0: Intake (streaming hashes, format detection, safe extraction)
    // -----------------------------------------------------------------------
    let t0 = Instant::now();
    emit_stage_start(options.json_progress, "stage0.intake");
    let intake_limits = options.config.intake_limits();
    let intake = if canonical_inputs.len() > 1 || canonical_input.is_dir() {
        run_intake_multi(&canonical_inputs, &extracted_dir, &intake_limits)?
    } else {
        run_intake(&canonical_input, &extracted_dir, &intake_limits)?
    };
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
    let h0 = ok_health(
        "stage0.intake",
        format!(
            "extracted {} entries ({:?})",
            intake.inventory.len(),
            intake.format
        ),
        stage0_ms,
        false,
    );
    emit_stage_done(options.json_progress, &h0);
    stage_health.push(h0);

    // S7: Report duplicate ZIP entries as a High tamper finding instead of aborting Stage 0.
    for dup in &intake.duplicate_entries {
        let rule_id = "archive.duplicate_zip_entry";
        findings.push(Finding {
            id: compute_finding_id(rule_id, dup, None, dup),
            rule_id: rule_id.to_string(),
            title: format!("Duplicate ZIP entry detected: {dup}"),
            category: Category::Resilience,
            severity: Severity::High,
            confidence: Confidence::Confirmed,
            summary: format!(
                "Archive contains duplicate entry '{dup}', which can cause parser-differential tampering across Android/tooling ZIP readers."
            ),
            impact: "An attacker could ship different code or resources under the same entry name so static reviewers inspect a benign entry while the runtime executes a malicious duplicate.".to_string(),
            evidence: vec![Evidence {
                file: dup.clone(),
                line_range: None,
                snippet: format!("duplicate archive entry: {dup}"),
                tool: "starcy-native".to_string(),
                jadx_link: None,
                symbol: Some(dup.clone()),
            }],
            remediation: Remediation {
                summary: "Rebuild the package with unique ZIP entries and verify APK Signature Scheme v2/v3.".to_string(),
                severity_justification: "Duplicate ZIP entries are a strong indicator of archive tampering or differential parsing attacks.".to_string(),
                code_fix: None,
                effort: "low".to_string(),
                references: Vec::new(),
            },
            standards: Standards {
                masvs: vec!["MASVS-RESILIENCE-3".to_string()],
                mastg: Vec::new(),
                cwe: vec!["CWE-436".to_string()],
                cvss_score: None,
                cvss_vector: None,
            },
            cves: Vec::new(),
            reachability: Reachability::default(),
            sources: vec!["starcy-native".to_string()],
            tags: vec!["tamper".to_string(), "zip".to_string()],
            occurrences: Vec::new(),
            origin: starcy_model::Origin::FirstParty,
            origin_reason: "Detected during Stage 0 archive intake".to_string(),
        });
    }

    let primary_apk = intake
        .split_paths
        .first()
        .cloned()
        .unwrap_or_else(|| canonical_input.clone());
    let mut ctx = AppContext {
        input_path: primary_apk,
        format: intake.format,
        hashes: intake.hashes,
        workdir: workdir.clone(),
        extracted_dir: Some(intake.extracted_dir),
        apktool_dir: None,
        jadx_dir: None,
        inventory: intake.inventory,
        metadata: Default::default(),
        splits: intake.splits,
        split_paths: intake.split_paths,
    };

    // -----------------------------------------------------------------------
    // Stage 1: Native manifest parsing + framework/ABI/packer detection
    // -----------------------------------------------------------------------
    let run_stage1 = options.stage_enabled(&["stage1", "1", "identify"]);
    if run_stage1 {
        let t_manifest = Instant::now();
        let manifest_path = {
            let root_mf = extracted_dir.join(MANIFEST_FILENAME);
            let aab_mf = extracted_dir
                .join("base")
                .join("manifest")
                .join(MANIFEST_FILENAME);
            if root_mf.is_file() {
                root_mf
            } else if aab_mf.is_file() {
                aab_mf
            } else {
                root_mf
            }
        };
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
                stderr: None,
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

        // Native pure-Rust APK signature verification (primary path; zero Build-Tools dependency).
        if matches!(ctx.format, starcy_model::InputFormat::Apk) && ctx.input_path.is_file() {
            let t_sig = Instant::now();
            match inspect_apk_signing_native(&ctx.input_path) {
                Ok(native_sig) => {
                    let sig_ms = if deterministic {
                        0
                    } else {
                        t_sig.elapsed().as_millis() as u64
                    };
                    let scheme_summary = format!(
                        "native schemes: v1={} v2={} v3={} v3.1={} v4={} certs={}",
                        native_sig.v1,
                        native_sig.v2,
                        native_sig.v3,
                        native_sig.v3_1,
                        native_sig.v4,
                        native_sig.certificates.len()
                    );
                    stage_health.push(ok_health("stage1.signing", scheme_summary, sig_ms, false));
                    signing = native_sig;
                }
                Err(err) => {
                    stage_health.push(degraded_health(
                        "stage1.signing",
                        format!("native APK signature inspection failed: {err}"),
                        None,
                        0,
                    ));
                }
            }
        }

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

                // Merge apksigner results (only override native signing when apksigner
                // produced a real cryptographic verdict; never turn a tool crash into a finding).
                stage_health.push(normalize_duration(apksigner_res.health, deterministic));
                if let Some(sig) = apksigner_res.signing {
                    signing = sig;
                    findings.extend(apksigner_res.findings);
                } else if matches!(ctx.format, starcy_model::InputFormat::Apk)
                    && (signing.v1 || signing.v2 || signing.v3 || signing.v3_1 || signing.v4)
                {
                    findings.extend(starcy_adapters::normalize_signing(
                        &signing,
                        ctx.metadata.min_sdk,
                        "starcy-native",
                    ));
                }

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
                stderr: None,
            });
        }
    }

    // -----------------------------------------------------------------------
    // Stage 2: Extract (jadx || apktool || pure-Rust ELF checksec)
    // -----------------------------------------------------------------------
    let run_stage2 = options.stage_enabled(&["stage2", "2", "extract"]);
    if run_stage2 {
        let tm_opt = tool_manager.as_ref().ok();
        emit_stage_start(options.json_progress, "jadx");
        emit_stage_start(options.json_progress, "apktool");
        emit_stage_start(options.json_progress, "checksec");
        let (jadx_res, apktool_res, checksec_res) = tokio::join!(
            run_jadx_stage(
                tm_opt,
                &ctx,
                options,
                &workdir,
                &semaphore,
                cache.as_ref(),
                timeout,
            ),
            run_apktool_stage(
                tm_opt,
                &ctx,
                options,
                &workdir,
                &semaphore,
                cache.as_ref(),
                timeout,
            ),
            run_checksec_stage(&ctx, options),
        );

        for h in jadx_res.health {
            let h = normalize_duration(h, deterministic);
            emit_stage_done(options.json_progress, &h);
            stage_health.push(h);
        }
        if let Some(dir) = jadx_res.output_dir {
            ctx.jadx_dir = Some(dir);
        }
        findings.extend(jadx_res.findings);

        for h in apktool_res.health {
            let h = normalize_duration(h, deterministic);
            emit_stage_done(options.json_progress, &h);
            stage_health.push(h);
        }
        if let Some(dir) = apktool_res.output_dir {
            ctx.apktool_dir = Some(dir);
        }
        findings.extend(apktool_res.findings);

        let cs_h = normalize_duration(checksec_res.health, deterministic);
        emit_stage_done(options.json_progress, &cs_h);
        stage_health.push(cs_h);
        native_libs.extend(checksec_res.native_libs);
        findings.extend(checksec_res.findings);
        suppressed.extend(checksec_res.suppressed);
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
        emit_stage_start(options.json_progress, "yara-x");
        emit_stage_start(options.json_progress, "gitleaks");
        emit_stage_start(options.json_progress, "apkleaks");
        emit_stage_start(options.json_progress, "secrets_native");

        let (yara_res, gitleaks_res, apkleaks_res, native_sec_res) = tokio::join!(
            run_yara_stage(&scan_dirs, options),
            run_gitleaks_stage(tm_opt, &ctx, options, &semaphore, cache.as_ref(), timeout),
            run_apkleaks_stage(tm_opt, &ctx, options, &semaphore, cache.as_ref(), timeout),
            run_native_secrets_stage(&scan_dirs, options),
        );

        let yh = normalize_duration(yara_res.health, deterministic);
        emit_stage_done(options.json_progress, &yh);
        stage_health.push(yh);
        findings.extend(yara_res.findings);

        let gh = normalize_duration(gitleaks_res.health, deterministic);
        emit_stage_done(options.json_progress, &gh);
        stage_health.push(gh);
        secrets.extend(gitleaks_res.secrets);
        findings.extend(gitleaks_res.findings);

        let ah = normalize_duration(apkleaks_res.health, deterministic);
        emit_stage_done(options.json_progress, &ah);
        stage_health.push(ah);
        secrets.extend(apkleaks_res.secrets);
        endpoints.extend(apkleaks_res.endpoints);
        findings.extend(apkleaks_res.findings);

        let nh = normalize_duration(native_sec_res.health, deterministic);
        emit_stage_done(options.json_progress, &nh);
        stage_health.push(nh);
        secrets.extend(native_sec_res.secrets);
        endpoints.extend(native_sec_res.endpoints);
        findings.extend(native_sec_res.findings);
    } else {
        for stage in ["yara-x", "gitleaks", "apkleaks", "secrets_native"] {
            stage_health.push(skipped_health(stage, "excluded by --only filter"));
        }
    }

    // -----------------------------------------------------------------------
    // Stage 3b: Parallel SAST, native rules, library fingerprinting, DEX meta,
    //           Python sidecars (androguard, lief, quark), and SBOM/OSV
    // -----------------------------------------------------------------------
    let run_stage3b = options.stage_enabled(&["stage3b", "stage3", "3", "3b", "analyze"]);
    if run_stage3b {
        let tm_opt = tool_manager.as_ref().ok();
        let scan_dirs = collect_scan_dirs(&ctx);
        let declared_perms: Vec<String> = ctx
            .metadata
            .permissions
            .iter()
            .filter(|p| !p.is_definition)
            .map(|p| p.name.clone())
            .collect();
        let python_check = check_python(MIN_PYTHON_MAJOR, MIN_PYTHON_MINOR);
        let python_path = python_check
            .satisfied
            .then_some(python_check.path)
            .flatten();
        let sidecars_dir = options
            .config
            .sidecars_dir
            .clone()
            .unwrap_or_else(|| find_starcy_root().join(DEFAULT_SIDECARS_DIR));

        for st in [
            "starcy-rules",
            "lib_fingerprint",
            "dex_meta",
            "semgrep",
            "syft",
            "osv-scanner",
            "androguard",
            "lief",
            "quark",
        ] {
            emit_stage_start(options.json_progress, st);
        }

        let (
            starcy_rules_res,
            lib_fp_res,
            dex_meta_res,
            semgrep_res,
            syft_res,
            osv_res,
            androguard_res,
            lief_res,
            quark_res,
        ) = tokio::join!(
            run_starcy_rules_stage(&scan_dirs, options),
            run_lib_fingerprint_stage(&ctx, options),
            run_dex_meta_stage(&ctx, declared_perms, options),
            run_semgrep_stage(tm_opt, &ctx, options, &semaphore, cache.as_ref(), timeout),
            run_syft_stage(tm_opt, &ctx, options, &semaphore, cache.as_ref(), timeout),
            run_osv_scanner_stage(
                tm_opt,
                &ctx,
                options,
                &semaphore,
                cache.as_ref(),
                timeout,
                started_at,
            ),
            run_androguard_stage(
                python_path.as_deref(),
                &sidecars_dir,
                &ctx,
                options,
                &semaphore,
                cache.as_ref(),
                timeout,
            ),
            run_lief_stage(
                python_path.as_deref(),
                &sidecars_dir,
                &ctx,
                options,
                &semaphore,
                cache.as_ref(),
                timeout,
            ),
            run_quark_stage(
                python_path.as_deref(),
                &sidecars_dir,
                &ctx,
                options,
                &semaphore,
                cache.as_ref(),
                timeout,
            ),
        );

        let h_sr = normalize_duration(starcy_rules_res.health, deterministic);
        emit_stage_done(options.json_progress, &h_sr);
        stage_health.push(h_sr);
        findings.extend(starcy_rules_res.findings);

        let h_lf = normalize_duration(lib_fp_res.health, deterministic);
        emit_stage_done(options.json_progress, &h_lf);
        stage_health.push(h_lf);
        sbom.extend(lib_fp_res.components);

        let h_dm = normalize_duration(dex_meta_res.health, deterministic);
        emit_stage_done(options.json_progress, &h_dm);
        stage_health.push(h_dm);
        findings.extend(dex_meta_res.findings);

        let h_sg = normalize_duration(semgrep_res.health, deterministic);
        emit_stage_done(options.json_progress, &h_sg);
        stage_health.push(h_sg);
        findings.extend(semgrep_res.findings);

        let h_sy = normalize_duration(syft_res.health, deterministic);
        emit_stage_done(options.json_progress, &h_sy);
        stage_health.push(h_sy);
        sbom.extend(syft_res.components);

        let h_osv = normalize_duration(osv_res.health, deterministic);
        emit_stage_done(options.json_progress, &h_osv);
        stage_health.push(h_osv);
        findings.extend(osv_res.findings);

        let h_ag = normalize_duration(androguard_res.health, deterministic);
        emit_stage_done(options.json_progress, &h_ag);
        stage_health.push(h_ag);
        findings.extend(androguard_res.findings);
        call_graph.extend(androguard_res.call_graph);
        sbom.extend(androguard_res.libraries);

        let h_li = normalize_duration(lief_res.health, deterministic);
        emit_stage_done(options.json_progress, &h_li);
        stage_health.push(h_li);
        findings.extend(lief_res.findings);
        if let Some(lib_info) = lief_res.native_lib {
            native_libs.push(lib_info);
        }

        let h_qk = normalize_duration(quark_res.health, deterministic);
        emit_stage_done(options.json_progress, &h_qk);
        stage_health.push(h_qk);
        findings.extend(quark_res.findings);
        behavior_chains.extend(quark_res.behavior_chains);
        suppressed.extend(quark_res.suppressed);
    } else {
        for stage in [
            "starcy-rules",
            "lib_fingerprint",
            "dex_meta",
            "semgrep",
            "syft",
            "osv-scanner",
            "androguard",
            "lief",
            "quark",
        ] {
            stage_health.push(skipped_health(stage, "excluded by --only filter"));
        }
    }

    // -----------------------------------------------------------------------
    // Stage 3c: Conditional framework & hybrid config adapters
    //           (blutter, hermes + pure-Rust fallback, unity, Cordova/Capacitor)
    // -----------------------------------------------------------------------
    let run_stage3c = options.stage_enabled(&[
        "stage3c",
        "stage3",
        "3",
        "3c",
        "framework",
        "frameworks",
        "analyze",
    ]);
    if run_stage3c {
        let tm_opt = tool_manager.as_ref().ok();
        let (blutter_res, hermes_res, unity_res, hybrid_res) = tokio::join!(
            run_blutter_stage(tm_opt, &ctx, options, &semaphore, cache.as_ref(), timeout),
            run_hermes_stage(tm_opt, &ctx, options, &semaphore, cache.as_ref(), timeout),
            run_unity_stage(tm_opt, &ctx, options, &semaphore, cache.as_ref(), timeout),
            run_hybrid_config_stage(&ctx, options),
        );

        stage_health.push(normalize_duration(blutter_res.health, deterministic));
        findings.extend(blutter_res.findings);

        stage_health.push(normalize_duration(hermes_res.health, deterministic));
        findings.extend(hermes_res.findings);
        endpoints.extend(hermes_res.endpoints);
        secrets.extend(hermes_res.secrets);

        stage_health.push(normalize_duration(unity_res.health, deterministic));
        findings.extend(unity_res.findings);

        stage_health.push(normalize_duration(hybrid_res.health, deterministic));
        findings.extend(hybrid_res.findings);
    } else {
        for stage in ["blutter", "hermes", "unity", "hybrid.config"] {
            stage_health.push(skipped_health(stage, "excluded by --only filter"));
        }
    }

    // -----------------------------------------------------------------------
    // Stage 3d: Deep-mode analyzers (flowdroid, ghidra -> rizin fallback)
    // -----------------------------------------------------------------------
    let run_stage3d = options.stage_enabled(&["stage3d", "3d", "deep", "stage3", "3", "analyze"]);
    if !options.is_deep() {
        for stage in ["flowdroid", "ghidra", "rizin"] {
            stage_health.push(skipped_health(
                stage,
                "skipped in quick/standard profile (enable --deep / --profile deep)",
            ));
        }
    } else if !run_stage3d {
        for stage in ["flowdroid", "ghidra", "rizin"] {
            stage_health.push(skipped_health(stage, "excluded by --only filter"));
        }
    } else {
        let tm_opt = tool_manager.as_ref().ok();
        let flagged_libs = select_flagged_native_libs(&native_libs, &findings, &ctx);
        let (flowdroid_res, native_deep_res) = tokio::join!(
            run_flowdroid_stage(tm_opt, &ctx, options, &semaphore, cache.as_ref(), timeout),
            run_ghidra_or_rizin_stage(
                tm_opt,
                &ctx,
                &flagged_libs,
                options,
                &semaphore,
                cache.as_ref(),
                timeout,
            ),
        );

        stage_health.push(normalize_duration(flowdroid_res.health, deterministic));
        taint_paths.extend(flowdroid_res.taint_paths);
        findings.extend(flowdroid_res.findings);

        for h in native_deep_res.health {
            stage_health.push(normalize_duration(h, deterministic));
        }
        findings.extend(native_deep_res.findings);
    }

    // -----------------------------------------------------------------------
    // Canonicalize intermediate collections before Stage 4 / Stage 5
    // -----------------------------------------------------------------------
    canonicalize_metadata(&mut ctx.metadata);
    canonicalize_packers(&mut packers);
    canonicalize_native_libs(&mut native_libs);
    let mut sbom = merge_components(sbom);
    canonicalize_secrets(&mut secrets);
    canonicalize_endpoints(&mut endpoints);
    canonicalize_behavior_chains(&mut behavior_chains);
    canonicalize_taint_paths(&mut taint_paths);
    canonicalize_call_graph(&mut call_graph);

    // S2: Parse NSC & FileProvider paths BEFORE Stage 4 (preferring apktool plain XML,
    // falling back to in-process binary AXML decoding inside extracted_dir).
    {
        let mut nsc_roots: Vec<&Path> = Vec::with_capacity(2);
        if let Some(ref apktool_dir) = ctx.apktool_dir {
            nsc_roots.push(apktool_dir.as_path());
        }
        nsc_roots.push(&extracted_dir);
        if let Some((nsc_summary, nsc_findings)) = starcy_native::parse_nsc_from_dirs(
            &nsc_roots,
            ctx.metadata.network_security_config.as_deref(),
        ) {
            ctx.metadata.nsc_summary = Some(nsc_summary);
            findings.extend(nsc_findings);
        }
        if let Some(ref apktool_dir) = ctx.apktool_dir {
            findings.extend(starcy_native::scan_fileprovider_paths(apktool_dir));
        } else {
            findings.extend(starcy_native::scan_fileprovider_paths(&extracted_dir));
        }
    }

    // DET-05: Android API 34–36 manifest + source checks.
    findings.extend(starcy_native::check_api34_manifest(&ctx.metadata));
    if ctx.metadata.target_sdk.unwrap_or(0) >= 34 {
        let mut src_roots: Vec<&Path> = Vec::with_capacity(2);
        if let Some(ref jadx_dir) = ctx.jadx_dir {
            src_roots.push(jadx_dir.as_path());
        }
        src_roots.push(&extracted_dir);
        for root in src_roots {
            findings.extend(scan_dir_for_api34_source(root, ctx.metadata.target_sdk));
        }
    }

    // DET-06: Native attack surface (JNI export demangling + unsafe libc imports).
    for lib in &native_libs {
        let so_path = extracted_dir.join(&lib.path);
        if let Ok(bytes) = std::fs::read(&so_path) {
            if let Some(surface) =
                starcy_native::analyze_native_surface_bytes(&lib.name, &bytes, &call_graph)
            {
                if !surface.unsafe_libc_imports.is_empty() {
                    let jni_note = if surface.jni_exports.is_empty() {
                        "no Java_* JNI exports".to_string()
                    } else {
                        let names: Vec<String> = surface
                            .jni_exports
                            .iter()
                            .take(5)
                            .map(|j| {
                                format!(
                                    "{}.{} (reachable={})",
                                    j.java_class, j.java_method, j.reachable_from_java
                                )
                            })
                            .collect();
                        format!("JNI exports: {}", names.join(", "))
                    };
                    let imports_str = surface.unsafe_libc_imports.join(", ");
                    let summary = format!(
                        "{} imports unsafe libc function(s): {imports_str}. {jni_note}.",
                        lib.name
                    );
                    let id = starcy_model::compute_finding_id(
                        "android.native.unsafe_libc",
                        &lib.path,
                        None,
                        &imports_str,
                    );
                    findings.push(Finding {
                        id,
                        rule_id: "android.native.unsafe_libc".to_string(),
                        title: format!("Unsafe libc import(s) in {}", lib.name),
                        category: Category::Native,
                        severity: Severity::Medium,
                        confidence: Confidence::High,
                        summary,
                        impact: "Unsafe C string/process APIs may introduce memory corruption or command injection in native code.".to_string(),
                        evidence: vec![Evidence {
                            file: lib.path.clone(),
                            line_range: None,
                            snippet: imports_str,
                            tool: "starcy-jni-surface".to_string(),
                            jadx_link: None,
                            symbol: surface.jni_exports.first().map(|j| j.symbol.clone()),
                        }],
                        occurrences: Vec::new(),
                        standards: starcy_model::Standards {
                            cwe: vec!["CWE-120".to_string()],
                            masvs: vec!["MASVS-CODE-4".to_string()],
                            mastg: Vec::new(),
                            cvss_score: None,
                            cvss_vector: None,
                        },
                        cves: Vec::new(),
                        sources: vec!["starcy-jni-surface".to_string()],
                        remediation: Remediation {
                            summary: "Replace unsafe libc calls (strcpy/strcat/sprintf/gets/system/popen/scanf) with bounded, safe equivalents.".to_string(),
                            ..Remediation::default()
                        },
                        reachability: Reachability::default(),
                        tags: vec!["native".to_string(), "jni".to_string()],
                        origin: starcy_model::Origin::default(),
                        origin_reason: String::new(),
                    });
                }
            }
        }
    }

    // Normalize all finding paths (strip workdir / extracted / local user prefixes)
    // BEFORE Stage 4 correlation so deduplication matches across tools.
    sanitize_findings_paths(&mut findings, &workdir, &extracted_dir, &options.input_path);

    // S11: Apply origin attribution BEFORE Stage 4 correlation so dedup,
    // suppressions, and reachability see accurate origins.
    let pre_origin_resolver = crate::origin::OriginResolver::new(
        Some(&ctx.metadata.package_name),
        &ctx.metadata.frameworks,
        &sbom,
        &native_libs,
    );
    crate::origin::apply_origin_attribution(&mut findings, &pre_origin_resolver);

    // -----------------------------------------------------------------------
    // Stage 4: Correlate (cross-tool dedup, occurrence collapse, reachability)
    // -----------------------------------------------------------------------
    if options.stage_enabled(&["stage4", "4", "correlate"]) {
        let t4 = Instant::now();
        let pre_count = findings.len();
        let exported_components: Vec<ExportedComponent> = ctx
            .metadata
            .components
            .iter()
            .filter(|c| c.exported)
            .map(|c| ExportedComponent {
                name: c.name.clone(),
                kind: c.kind,
                permission: c.permission.clone(),
                read_permission: c.read_permission.clone(),
                write_permission: c.write_permission.clone(),
                authorities: c.authorities.clone(),
                actions: c
                    .intent_filters
                    .iter()
                    .flat_map(|f| f.actions.iter().cloned())
                    .collect(),
                deep_links: c.deep_links.clone(),
                risk_note: None,
            })
            .collect();

        findings =
            correlate_and_enrich_reachability(findings, &sbom, &exported_components, &call_graph);

        // DET-02: Inter-procedural taint tracing from exported entry points to sensitive sinks.
        taint_paths.extend(starcy_correlate::trace_exported_taint_paths(
            &exported_components,
            &call_graph,
            6,
        ));
        canonicalize_taint_paths(&mut taint_paths);

        let (mut reachable, mut potentially_reachable, mut unreachable, mut unknown) =
            (0usize, 0usize, 0usize, 0usize);
        for f in &findings {
            match f.reachability.level {
                ReachabilityLevel::Reachable => reachable += 1,
                ReachabilityLevel::PotentiallyReachable => potentially_reachable += 1,
                ReachabilityLevel::Unreachable => unreachable += 1,
                ReachabilityLevel::Unknown => unknown += 1,
            }
        }
        let stage4_ms = if deterministic {
            0
        } else {
            t4.elapsed().as_millis() as u64
        };
        stage_health.push(ok_health(
            "stage4.correlate",
            format!(
                "correlated {pre_count} -> {} finding(s) (reachable={reachable}, potentially_reachable={potentially_reachable}, unreachable={unreachable}, unknown={unknown})",
                findings.len()
            ),
            stage4_ms,
            false,
        ));
    } else {
        stage_health.push(skipped_health(
            "stage4.correlate",
            "excluded by --only filter",
        ));
    }

    // -----------------------------------------------------------------------
    // Stage 5: Intel (cached/live OSV, KEV, EPSS enrichment)
    // -----------------------------------------------------------------------
    if options.stage_enabled(&["stage5", "5", "intel"]) {
        let t5 = Instant::now();
        let engine_res = match options.config.intel_db_path.as_deref() {
            Some(db_path) => IntelCache::open(db_path).and_then(|cache| {
                IntelClients::from_env_with_github_token(options.github_token.clone())
                    .map(|clients| IntelEngine::new(cache, clients))
            }),
            None => IntelEngine::open_default_with_github_token(options.github_token.clone()),
        };
        match engine_res {
            Ok(engine) => {
                let health = engine
                    .enrich_sbom_and_findings(
                        &mut sbom,
                        &mut findings,
                        options.offline,
                        options.refresh_intel,
                    )
                    .await;
                stage_health.push(normalize_duration(health, deterministic));
            }
            Err(err) => {
                warn!(error = %err, "failed to initialize intel engine; degrading stage 5");
                let stage5_ms = if deterministic {
                    0
                } else {
                    t5.elapsed().as_millis() as u64
                };
                stage_health.push(degraded_health(
                    "stage5.intel",
                    format!("intel engine unavailable: {err}"),
                    Some("starcy intel status".to_string()),
                    stage5_ms,
                ));
            }
        }
    } else {
        stage_health.push(skipped_health("stage5.intel", "excluded by --only filter"));
    }

    // -----------------------------------------------------------------------
    // Canonical deterministic ordering
    // -----------------------------------------------------------------------
    sort_findings(&mut findings);
    sort_stage_health(&mut stage_health);

    let finished_at = options.fixed_timestamp.unwrap_or_else(Utc::now);
    let input_file = options
        .input_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| options.input_path.display().to_string());

    let exported_for_cg: Vec<ExportedComponent> = ctx
        .metadata
        .components
        .iter()
        .filter(|c| c.exported)
        .map(|c| ExportedComponent {
            name: c.name.clone(),
            kind: c.kind,
            permission: c.permission.clone(),
            read_permission: c.read_permission.clone(),
            write_permission: c.write_permission.clone(),
            authorities: c.authorities.clone(),
            actions: c
                .intent_filters
                .iter()
                .flat_map(|f| f.actions.iter().cloned())
                .collect(),
            deep_links: c.deep_links.clone(),
            risk_note: None,
        })
        .collect();
    let cg_summary = build_call_graph_summary(
        &call_graph,
        &exported_for_cg,
        &findings,
        DEFAULT_MAX_CALL_GRAPH_EDGES,
    );

    let mut report = Report {
        schema_version: "1.0".to_string(),
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        scan_started_at: started_at,
        scan_finished_at: finished_at,
        input_file,
        hashes: ctx.hashes.clone(),
        splits: ctx.splits.clone(),
        stage_timings_ms: BTreeMap::new(),
        metadata: ctx.metadata.clone(),
        signing,
        packers,
        findings,
        suppressed,
        stage_health,
        native_libs,
        sbom,
        endpoints,
        secrets,
        behavior_chains,
        taint_paths,
        call_graph: cg_summary.edges,
        call_graph_meta: Some(cg_summary.meta),
        call_graph_index: Some(cg_summary.index),
        cache_mode: options.cache_mode,
        work_dir: (options.cache_mode == CacheMode::KeepCache)
            .then(|| workdir.to_string_lossy().to_string()),
        score: ScoreBreakdown::default(),
        masvs: Vec::new(),
        dynamic_hints: None,
    };

    // Part C5: strip local absolute paths before Stage 6/7.
    sanitize_findings_paths(
        &mut report.findings,
        &workdir,
        &extracted_dir,
        &options.input_path,
    );
    sanitize_report_paths(&mut report, &extracted_dir, &options.input_path);

    // WP4: dedup native endpoints across ABIs (NSC & FileProvider already parsed before Stage 4).
    report.endpoints = dedup_endpoints_across_abis(std::mem::take(&mut report.endpoints));
    let is_flutter = report
        .metadata
        .frameworks
        .contains(&starcy_model::FrameworkKind::Flutter);
    let has_pin_set = report
        .metadata
        .nsc_summary
        .as_ref()
        .is_some_and(|n| n.domain_rules.iter().any(|r| r.pin_set.is_some()));
    if is_flutter && !has_pin_set {
        let rule_id = "network.flutter_dart_nsc_bypass".to_string();
        let file = "AndroidManifest.xml".to_string();
        report.findings.push(Finding {
            id: compute_finding_id(&rule_id, &file, None, "flutter_dart_nsc"),
            rule_id,
            title: "Flutter Dart HTTP stack ignores network_security_config.xml — manual pinning verification required".to_string(),
            category: Category::Network,
            severity: Severity::Medium,
            confidence: Confidence::High,
            summary: "Dart `dart:io` does not honour Android's `network_security_config.xml` and no pin-set was detected.".to_string(),
            impact: "Even with `usesCleartextTraffic=\"false\"` or OS pin-sets, Flutter Dart HTTPS traffic can be intercepted unless Dart-level certificate pinning is verified.".to_string(),
            evidence: vec![Evidence {
                file,
                line_range: None,
                snippet: "Framework: Flutter; pin-set absent in network_security_config.xml".to_string(),
                tool: "starcy-native".to_string(),
                jadx_link: None,
                symbol: Some("flutter.dart_io.nsc_bypass".to_string()),
            }],
            remediation: Remediation {
                summary: "Verify certificate pinning dynamically using reFlutter, Frida `SSL_CTX` hooks, or `dimic`, and implement Dart-level pinning (e.g., `SecurityContext` / `badCertificateCallback` validation).".to_string(),
                severity_justification: "Manual verification item: static OS-level NSC checks do not cover Dart's BoringSSL stack.".to_string(),
                code_fix: None,
                effort: "medium".to_string(),
                references: vec!["https://docs.flutter.dev/data-and-backend/networking".to_string()],
            },
            standards: starcy_model::Standards {
                masvs: vec!["MASVS-NETWORK-1".to_string(), "MASVS-NETWORK-2".to_string()],
                mastg: Vec::new(),
                cwe: vec!["CWE-295".to_string()],
                cvss_score: None,
                cvss_vector: None,
            },
            cves: Vec::new(),
            reachability: Reachability::default(),
            sources: vec!["starcy-native".to_string()],
            tags: vec!["flutter".to_string(), "network".to_string(), "manual_verify".to_string()],
            occurrences: Vec::new(),
            origin: starcy_model::Origin::FirstParty,
            origin_reason: "Flutter app-level network transport verification".to_string(),
        });
    }

    // WP5: reconcile unused-permission findings (ignore AndroidX custom perms, cap normal perms at Info).
    let mut kept_findings = Vec::with_capacity(report.findings.len());
    for mut f in report.findings.drain(..) {
        if f.rule_id == "androguard.unused-permission"
            || f.rule_id == "android.manifest.unused_permission"
        {
            let perm = f
                .evidence
                .first()
                .and_then(|e| e.symbol.as_deref())
                .unwrap_or(&f.title)
                .to_string();
            if starcy_native::is_ignored_library_permission(&perm) {
                report.suppressed.push(SuppressedFinding {
                    rule_id: f.rule_id,
                    title: f.title,
                    original_severity: f.severity,
                    reason: "Library-declared custom permission (AndroidX)".to_string(),
                    applies_to: "androguard.unused-permission".to_string(),
                    location: Some("AndroidManifest.xml".to_string()),
                    source: f.sources.first().cloned(),
                });
                continue;
            }
            if starcy_native::is_normal_permission(&perm) {
                f.severity = Severity::Info;
                if !f.tags.iter().any(|t| t == "normal_permission") {
                    f.tags.push("normal_permission".to_string());
                }
            }
        }
        kept_findings.push(f);
    }
    report.findings = kept_findings;

    // WP7: sanitize invalid SBOM versions and emit stale/pre-release dependency signals.
    for comp in &mut report.sbom {
        if let Some(ref v) = comp.version {
            if !starcy_native::is_valid_version(v) {
                comp.version = None;
            }
        }
    }
    report
        .findings
        .extend(starcy_native::detect_outdated_or_prerelease_components(
            &report.sbom,
        ));

    // WP3: apply data-driven origin attribution and severity ceilings before scoring.
    let origin_resolver = crate::origin::OriginResolver::new(
        Some(&report.metadata.package_name),
        &report.metadata.frameworks,
        &report.sbom,
        &report.native_libs,
    );
    crate::origin::apply_origin_attribution(&mut report.findings, &origin_resolver);

    // WP8: suppress Library/Engine-origin anti-VM checks (e.g. Play Integrity / Firebase).
    let mut after_wp8 = Vec::with_capacity(report.findings.len());
    for f in report.findings.drain(..) {
        if f.rule_id == "android.binary.anti_vm_detected"
            && matches!(
                f.origin,
                starcy_model::Origin::Library { .. } | starcy_model::Origin::Engine { .. }
            )
        {
            report.suppressed.push(SuppressedFinding {
                rule_id: f.rule_id,
                title: f.title,
                original_severity: f.severity,
                reason:
                    "Anti-VM check originates from a third-party SDK/engine (e.g., Play Integrity)"
                        .to_string(),
                applies_to: "android.binary.anti_vm_detected".to_string(),
                location: f.evidence.first().map(|e| e.file.clone()),
                source: f.sources.first().cloned(),
            });
            continue;
        }
        after_wp8.push(f);
    }
    report.findings = after_wp8;
    report.packers.sort_by(|a, b| a.name.cmp(&b.name));
    report
        .packers
        .dedup_by(|a, b| a.name == b.name && a.kind == b.kind);

    // S5: Apply user-configured [[suppressions]] from starcy.toml before Stage 6 scoring.
    if !options.config.suppressions.is_empty() {
        let mut unsuppressed = Vec::with_capacity(report.findings.len());
        for f in report.findings.drain(..) {
            let matched = options.config.suppressions.iter().find(|s| {
                let rule_ok = s.rule_id.trim() == f.rule_id.trim();
                let loc_ok = match s
                    .location
                    .as_deref()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                {
                    Some(sub) => f.evidence.iter().any(|ev| ev.file.contains(sub)),
                    None => true,
                };
                rule_ok && loc_ok
            });
            if let Some(rule) = matched {
                report.suppressed.push(SuppressedFinding {
                    rule_id: f.rule_id,
                    title: f.title,
                    original_severity: f.severity,
                    reason: rule.reason.clone(),
                    applies_to: rule.rule_id.clone(),
                    location: f.evidence.first().map(|e| e.file.clone()),
                    source: Some("starcy.toml [[suppressions]]".to_string()),
                });
            } else {
                unsuppressed.push(f);
            }
        }
        report.findings = unsuppressed;
    }

    // Post-decompile refinement: downgrade exported component findings if runtime
    // caller UID/permission checks are visible in the decompiled class.
    refine_exported_components_with_code(&mut report.findings, ctx.jadx_dir.as_deref());

    // -----------------------------------------------------------------------
    // Stage 6: Score (priority sorting, 0-100 posture score, MASVS v2 matrix)
    // -----------------------------------------------------------------------
    if options.stage_enabled(&["stage6", "6", "score"]) {
        let t6 = Instant::now();
        score_and_assess(&mut report);
        let stage6_ms = if deterministic {
            0
        } else {
            t6.elapsed().as_millis() as u64
        };
        let mut pass = 0usize;
        let mut fail = 0usize;
        let mut warn = 0usize;
        let mut not_assessed = 0usize;
        for ctrl in &report.masvs {
            match ctrl.status {
                MasvsStatus::Pass => pass += 1,
                MasvsStatus::Fail => fail += 1,
                MasvsStatus::Warning => warn += 1,
                MasvsStatus::NotTested | MasvsStatus::NotApplicable => not_assessed += 1,
            }
        }
        let msg = format!(
            "score={:.1}/100 grade={} masvs(pass={pass}, fail={fail}, warn={warn}, not_assessed={not_assessed})",
            report.score.score, report.score.grade
        );
        report
            .stage_health
            .push(ok_health("stage6.score", msg, stage6_ms, false));
    } else {
        report
            .stage_health
            .push(skipped_health("stage6.score", "excluded by --only filter"));
    }
    sort_stage_health(&mut report.stage_health);

    // Populate per-stage timings and split provenance in the report.
    report.splits = ctx.splits.clone();
    report.stage_timings_ms = report
        .stage_health
        .iter()
        .map(|s| (s.stage.clone(), s.duration_ms))
        .collect();

    report.dynamic_hints = Some(build_dynamic_hints(&report));

    // -----------------------------------------------------------------------
    // Stage 7: Structured machine-readable outputs
    // -----------------------------------------------------------------------
    let mut written_outputs = if options.write_report {
        write_outputs(&report, &options.out_dir, &options.output_formats)?
    } else {
        Vec::new()
    };
    if options.write_report && (!options.is_fast() || options.emit_callgraph_svg) {
        if let Some(cg_index) = &report.call_graph_index {
            let cg_files = write_call_graph_artifacts(
                &report.call_graph,
                cg_index,
                &report.findings,
                &report.metadata.package_name,
                &options.out_dir,
            )?;
            written_outputs.extend(cg_files);
        }
    }
    let report_path = written_outputs
        .iter()
        .find(|p| p.file_name().and_then(|n| n.to_str()) == Some("report.json"))
        .cloned();

    if options.cache_mode != CacheMode::KeepCache && workdir.exists() {
        let _ = std::fs::remove_dir_all(&workdir);
    }

    Ok(Stage01Output {
        context: ctx,
        report,
        report_path,
        written_outputs,
    })
}

/// Post-decompile refinement for `manifest.exported_component_no_permission`:
/// when a decompiled class performs explicit runtime caller UID/permission checks,
/// downgrade severity by one band and set confidence to `Medium` so analysts focus
/// on truly unguarded components.
fn refine_exported_components_with_code(findings: &mut [Finding], jadx_dir: Option<&Path>) {
    let Some(jadx_root) = jadx_dir else {
        return;
    };
    let sources_root = jadx_root.join("sources");
    if !sources_root.is_dir() {
        return;
    }
    const CALLER_CHECKS: &[&str] = &[
        "Binder.getCallingUid",
        "Binder.getCallingPid",
        "enforceCallingPermission",
        "enforceCallingOrSelfPermission",
        "checkCallingPermission",
        "checkCallingOrSelfPermission",
        "getPackagesForUid",
    ];
    for f in findings.iter_mut() {
        if f.rule_id != "manifest.exported_component_no_permission" {
            continue;
        }
        let Some(comp_name) = f.evidence.first().and_then(|e| e.symbol.as_deref()) else {
            continue;
        };
        let rel = comp_name.trim().replace('.', "/") + ".java";
        let candidate = sources_root.join(&rel);
        let Ok(src) = std::fs::read_to_string(&candidate) else {
            continue;
        };
        if CALLER_CHECKS.iter().any(|needle| src.contains(needle)) {
            f.severity = match f.severity {
                Severity::High => Severity::Medium,
                Severity::Medium => Severity::Low,
                other => other,
            };
            f.confidence = Confidence::Medium;
            if !f.summary.contains("Runtime caller") {
                f.summary.push_str(
                    " [Runtime caller permission/UID check detected in class; confirm dynamically]",
                );
            }
        }
    }
}

/// Resolve the repository/install root by walking up from `current_exe()` until `rules/` exists,
/// falling back to the current working directory.
pub fn find_starcy_root() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        let mut dir = exe.parent();
        while let Some(d) = dir {
            if d.join("rules").is_dir() {
                return d.to_path_buf();
            }
            dir = d.parent();
        }
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

fn default_work_root() -> PathBuf {
    find_starcy_root().join(".starcy-work")
}

fn absolutize_path(path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    }
}

fn compute_file_sha256_prefix(path: &Path, hex_len: usize) -> Result<String, CoreError> {
    let mut file = std::fs::File::open(path).map_err(|source| CoreError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = file.read(&mut buf).map_err(|source| CoreError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hex::encode(hasher.finalize());
    Ok(digest.chars().take(hex_len).collect())
}

fn sanitize_workdir_name(raw: &str) -> String {
    let sanitized: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = sanitized.trim_matches(|c| c == '.' || c == '_' || c == '-');
    if trimmed.is_empty() {
        "app".to_string()
    } else {
        trimmed.chars().take(64).collect()
    }
}

fn sanitize_single_path(
    raw: &str,
    workdir_norm: &str,
    extracted_norm: &str,
    input_norm: &str,
) -> String {
    let mut s = raw.replace('\\', "/");
    // Prefer stripping `workdir` first so paths remain `jadx/...`, `apktool/...`, `extracted/...`.
    if !workdir_norm.is_empty() {
        let prefix = workdir_norm.trim_end_matches('/');
        if let Some(rest) = strip_prefix_ignore_ascii_case(&s, prefix) {
            s = rest.trim_start_matches('/').to_string();
        }
    }
    if !extracted_norm.is_empty() {
        let prefix = extracted_norm.trim_end_matches('/');
        if let Some(rest) = strip_prefix_ignore_ascii_case(&s, prefix) {
            s = rest.trim_start_matches('/').to_string();
        }
    }
    if !input_norm.is_empty() && s.eq_ignore_ascii_case(input_norm) {
        if let Some(name) = input_norm.rsplit('/').next() {
            s = name.to_string();
        }
    }
    // Strip any leftover `.starcy-work/<slug>/` prefix.
    if let Some(idx) = s.find("/.starcy-work/") {
        let after = &s[idx + "/.starcy-work/".len()..];
        s = match after.find('/') {
            Some(slash) => after[slash + 1..].to_string(),
            None => after.to_string(),
        };
    }
    for marker in ["C:/Users/", "c:/Users/", "/Users/", "/home/"] {
        if let Some(idx) = s.find(marker) {
            let after = &s[idx + marker.len()..];
            // Strip `<user>/` segment as well so no local username leaks.
            s = match after.find('/') {
                Some(slash) => after[slash + 1..].to_string(),
                None => after.to_string(),
            };
        }
    }
    s.trim_start_matches('/').to_string()
}

fn strip_prefix_ignore_ascii_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let bytes = s.as_bytes();
    let pbytes = prefix.as_bytes();
    if bytes.len() >= pbytes.len() && bytes[..pbytes.len()].eq_ignore_ascii_case(pbytes) {
        Some(&s[pbytes.len()..])
    } else {
        None
    }
}

fn sanitize_findings_paths(
    findings: &mut [Finding],
    workdir: &Path,
    extracted_dir: &Path,
    input_path: &Path,
) {
    let workdir_norm = workdir.to_string_lossy().replace('\\', "/");
    let extracted_norm = extracted_dir.to_string_lossy().replace('\\', "/");
    let input_norm = input_path.to_string_lossy().replace('\\', "/");

    for finding in findings {
        for ev in &mut finding.evidence {
            let old = ev.file.clone();
            let clean = sanitize_single_path(&old, &workdir_norm, &extracted_norm, &input_norm);
            if old != clean && finding.title.contains(&old) {
                finding.title = finding.title.replace(&old, &clean);
            }
            if finding.title.contains('\\') {
                finding.title = finding.title.replace('\\', "/");
            }
            if !workdir_norm.is_empty() && finding.title.contains(&workdir_norm) {
                finding.title = finding
                    .title
                    .replace(&format!("{}/", workdir_norm.trim_end_matches('/')), "")
                    .replace(workdir_norm.trim_end_matches('/'), "");
            }
            ev.file = clean;
        }
        for occ in &mut finding.occurrences {
            occ.file = sanitize_single_path(&occ.file, &workdir_norm, &extracted_norm, &input_norm);
        }
    }
}

/// Strips local absolute path prefixes from report evidence, occurrences, native libs, and packers.
pub fn sanitize_report_paths(report: &mut Report, extracted_dir: &Path, input_path: &Path) {
    let extracted_norm = extracted_dir.to_string_lossy().replace('\\', "/");
    let input_norm = input_path.to_string_lossy().replace('\\', "/");

    for finding in &mut report.findings {
        for ev in &mut finding.evidence {
            ev.file = sanitize_single_path(&ev.file, "", &extracted_norm, &input_norm);
        }
        for occ in &mut finding.occurrences {
            occ.file = sanitize_single_path(&occ.file, "", &extracted_norm, &input_norm);
        }
    }
    for lib in &mut report.native_libs {
        lib.path = sanitize_single_path(&lib.path, "", &extracted_norm, &input_norm);
    }
    for packer in &mut report.packers {
        packer.file = sanitize_single_path(&packer.file, "", &extracted_norm, &input_norm);
    }
}

fn empty_sidecar_message(id: &str, exit_code: Option<i32>, stderr: &str) -> String {
    let err_detail = stderr.trim();
    if !err_detail.is_empty() {
        let truncated: String = err_detail.chars().take(240).collect();
        match exit_code {
            Some(code) => format!("{id} worker exited with {code} and empty stdout: {truncated}"),
            None => format!("{id} worker produced empty stdout: {truncated}"),
        }
    } else {
        match exit_code {
            Some(code) => format!("{id} worker exited with {code} and empty stdout"),
            None => format!("empty output from {id} worker"),
        }
    }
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

fn normalize_native_arch(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "aarch64" | "arm64" | "arm64-v8a" | "em_aarch64" => "AArch64".to_string(),
        "arm" | "armv7" | "armeabi" | "armeabi-v7a" | "em_arm" => "ARM".to_string(),
        "x86_64" | "x86-64" | "amd64" | "em_x86_64" => "x86_64".to_string(),
        "x86" | "i386" | "i686" | "386" | "em_386" => "x86".to_string(),
        "riscv" | "riscv64" | "em_riscv" => "RISC-V".to_string(),
        "mips" | "mips64" | "em_mips" => "MIPS".to_string(),
        "" => String::new(),
        _ => raw.trim().to_string(),
    }
}

fn normalize_native_lib_path(raw: &str, abi: &str, name: &str) -> String {
    let slash = raw.replace('\\', "/");
    if let Some(pos) = slash.rfind("/lib/") {
        return slash[pos + 1..].to_string();
    }
    if slash.starts_with("lib/") {
        return slash;
    }
    if !abi.is_empty() && !name.is_empty() {
        return format!("lib/{abi}/{name}");
    }
    slash
}

fn canonicalize_native_libs(libs: &mut Vec<NativeLibInfo>) {
    for lib in libs.iter_mut() {
        lib.arch = normalize_native_arch(&lib.arch);
        lib.path = normalize_native_lib_path(&lib.path, &lib.abi, &lib.name);
        if lib.abi.is_empty() {
            let parts: Vec<&str> = lib.path.split('/').collect();
            if parts.len() >= 3 && parts[0] == "lib" {
                lib.abi = parts[1].to_string();
            }
        }
    }
    libs.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then_with(|| a.abi.cmp(&b.abi))
            .then_with(|| a.name.cmp(&b.name))
            // Prefer entries with size_bytes > 0 / checksec populated (goblin checksec over LIEF metadata).
            .then_with(|| (b.size_bytes > 0).cmp(&(a.size_bytes > 0)))
            .then_with(|| b.checksec.is_some().cmp(&a.checksec.is_some()))
    });

    let mut merged: Vec<NativeLibInfo> = Vec::with_capacity(libs.len());
    for lib in libs.drain(..) {
        if let Some(existing) = merged
            .last_mut()
            .filter(|e| e.abi == lib.abi && e.path == lib.path)
        {
            if existing.arch.is_empty() && !lib.arch.is_empty() {
                existing.arch = lib.arch;
            }
            if existing.size_bytes == 0 && lib.size_bytes > 0 {
                existing.size_bytes = lib.size_bytes;
            }
            if existing.needed.is_empty() && !lib.needed.is_empty() {
                existing.needed = lib.needed;
            }
            if existing.soname.is_none() && lib.soname.is_some() {
                existing.soname = lib.soname;
            }
            if existing.role.is_none() && lib.role.is_some() {
                existing.role = lib.role;
            }
            if existing.page_size_16k_aligned.is_none() && lib.page_size_16k_aligned.is_some() {
                existing.page_size_16k_aligned = lib.page_size_16k_aligned;
            }
            if existing.zip_aligned_16k.is_none() && lib.zip_aligned_16k.is_some() {
                existing.zip_aligned_16k = lib.zip_aligned_16k;
            }
            if existing.checksec.is_none() && lib.checksec.is_some() {
                existing.checksec = lib.checksec;
            }
        } else {
            merged.push(lib);
        }
    }
    *libs = merged;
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

fn canonicalize_behavior_chains(chains: &mut Vec<BehaviorChain>) {
    chains.sort_by(|a, b| {
        a.crime
            .cmp(&b.crime)
            .then_with(|| a.confidence.cmp(&b.confidence))
            .then_with(|| a.score.cmp(&b.score))
            .then_with(|| a.permissions.cmp(&b.permissions))
            .then_with(|| a.api_calls.cmp(&b.api_calls))
            .then_with(|| a.locations.cmp(&b.locations))
    });
    chains.dedup_by(|a, b| {
        a.crime == b.crime
            && a.confidence == b.confidence
            && a.score == b.score
            && a.permissions == b.permissions
            && a.api_calls == b.api_calls
            && a.locations == b.locations
    });
}

fn canonicalize_call_graph(edges: &mut Vec<CallEdge>) {
    edges.sort_by(|a, b| {
        a.caller
            .cmp(&b.caller)
            .then_with(|| a.callee.cmp(&b.callee))
    });
    edges.dedup_by(|a, b| a.caller == b.caller && a.callee == b.callee);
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
    if options.is_fast() {
        return Aapt2StageResult {
            health: skipped_health(ID, "fast profile: using native AXML manifest parser"),
            badging: None,
            findings: Vec::new(),
        };
    }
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
    if options.is_fast() {
        return ApksignerStageResult {
            health: skipped_health(ID, "fast profile: using native APK signature inspector"),
            signing: None,
            findings: Vec::new(),
        };
    }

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
            let combined = format!("{}\n{}", raw.stdout, raw.stderr);
            let has_verdict = raw.exit_code == Some(0)
                || combined.contains("Verifies")
                || combined.contains("DOES NOT VERIFY");
            if !has_verdict {
                // Tool failed to run properly — emit coverage gap, NEVER a fake signature finding.
                return ApksignerStageResult {
                    health: degraded_health(
                        ID,
                        format!(
                            "apksigner exited {:?} without a signature verdict; using native inspector",
                            raw.exit_code
                        ),
                        hint,
                        raw.duration_ms,
                    ),
                    signing: None,
                    findings: Vec::new(),
                };
            }
            let signing = parse_apksigner(&combined);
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

    if options.is_fast() {
        return ApkidStageResult {
            health: skipped_health(ID, "fast profile: using native packer heuristics"),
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

fn emit_stage_start(enabled: bool, stage: &str) {
    if !enabled {
        return;
    }
    let line = serde_json::json!({
        "event": "stage_started",
        "stage": stage,
    });
    use std::io::Write as _;
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{line}");
    let _ = out.flush();
}

fn emit_stage_done(enabled: bool, h: &StageHealth) {
    if !enabled {
        return;
    }
    let status = format!("{:?}", h.status).to_ascii_lowercase();
    let line = serde_json::json!({
        "event": "stage_completed",
        "stage": h.stage,
        "status": status,
        "duration_ms": h.duration_ms,
        "message": h.message,
    });
    use std::io::Write as _;
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{line}");
    let _ = out.flush();
}

fn skipped_health(stage: &str, message: impl Into<String>) -> StageHealth {
    StageHealth {
        stage: stage.to_string(),
        status: StageStatus::Skipped,
        message: message.into(),
        fix_command: None,
        duration_ms: 0,
        cache_hit: false,
        stderr: None,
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
// Stage 2 helpers: jadx, apktool, checksec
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
    workdir: &Path,
    semaphore: &Arc<Semaphore>,
    cache: Option<&DiskCache>,
    timeout: std::time::Duration,
) -> JadxStageResult {
    const ID: &str = "jadx";
    if options.is_quick() {
        return JadxStageResult {
            health: vec![skipped_health(ID, "skipped in quick profile")],
            output_dir: None,
            findings: Vec::new(),
        };
    }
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

    match tm.locate(ID) {
        Ok(path) => {
            let mut adapter = JadxAdapter::new(path)
                .with_timeout(if options.is_fast() {
                    timeout.min(std::time::Duration::from_secs(180))
                } else {
                    timeout
                })
                .with_fast_mode(options.is_fast())
                .with_jvm_xmx_mb(options.jvm_xmx_mb)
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

            // Place JADX output in the scan workdir (never in the report folder).
            let tool_wd = Workdir::new(workdir.to_path_buf(), ID);
            let jadx_dir = JadxAdapter::output_dir(&tool_wd);
            let res = adapter.run(ctx, &tool_wd).await;
            let hint = install_hint(tm, ID);
            let mut jadx_health = health_from_result(ID, &res, hint.as_deref());

            if let Ok(raw) = res {
                let summary = parse_jadx_output(&raw.stdout, &raw.stderr, &jadx_dir);
                if summary.source_file_count > 0
                    && (raw.exit_code == Some(3) || raw.exit_code == Some(1))
                {
                    let status_msg = format!(
                        "decompiled {} source files ({} error(s))",
                        summary.source_file_count, summary.error_count
                    );
                    jadx_health = if summary.error_count == 0
                        || summary.source_file_count >= summary.error_count.saturating_mul(4)
                    {
                        ok_health(ID, status_msg, raw.duration_ms, raw.cache_hit)
                    } else {
                        degraded_health(ID, status_msg, hint.clone(), raw.duration_ms)
                    };
                }
                findings.extend(normalize_jadx(&summary, ID));
                if jadx_dir.is_dir() {
                    output_dir = Some(jadx_dir);
                }
            }
            health.push(jadx_health);
        }
        Err(err) => {
            debug!(tool = ID, error = %err, "tool unavailable; degrading");
            health.push(degraded_health(
                ID,
                err.to_string(),
                install_hint(tm, ID),
                0,
            ));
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
    workdir: &Path,
    semaphore: &Arc<Semaphore>,
    cache: Option<&DiskCache>,
    timeout: std::time::Duration,
) -> ApktoolStageResult {
    const ID: &str = "apktool";
    if options.is_quick() || options.is_fast() {
        return ApktoolStageResult {
            health: vec![skipped_health(
                ID,
                if options.is_fast() {
                    "skipped in fast profile (using jadx + native manifest)"
                } else {
                    "skipped in quick profile"
                },
            )],
            output_dir: None,
            findings: Vec::new(),
        };
    }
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

            let tool_wd = Workdir::new(workdir.to_path_buf(), ID);
            let apktool_dir = ApktoolAdapter::output_dir(&tool_wd);
            let res = adapter.run(ctx, &tool_wd).await;
            let hint = install_hint(tm, ID);
            health.push(health_from_result(ID, &res, hint.as_deref()));

            if let Ok(raw) = res {
                let summary = parse_apktool_output(&raw.stdout, &raw.stderr, &apktool_dir);
                findings.extend(normalize_apktool(&summary, ID));
                if apktool_dir.is_dir() {
                    output_dir = Some(apktool_dir);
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
    suppressed: Vec<SuppressedFinding>,
}

async fn run_checksec_stage(ctx: &AppContext, options: &ScanOptions) -> ChecksecStageResult {
    const ID: &str = "checksec";
    if options.is_tool_skipped(ID) {
        return ChecksecStageResult {
            health: skipped_health(ID, "skipped via --skip flag"),
            native_libs: Vec::new(),
            findings: Vec::new(),
            suppressed: Vec::new(),
        };
    }

    let Some(ext_dir) = ctx.extracted_dir.clone() else {
        return ChecksecStageResult {
            health: skipped_health(ID, "no extracted directory available"),
            native_libs: Vec::new(),
            findings: Vec::new(),
            suppressed: Vec::new(),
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
            suppressed: Vec::new(),
        };
    }

    let frameworks = ctx.metadata.frameworks.clone();
    let target_sdk = ctx.metadata.target_sdk;
    let input_path = ctx.input_path.clone();

    let t0 = Instant::now();
    let join_res = tokio::task::spawn_blocking(move || {
        let zip_align = check_apk_so_zip_alignment_16k(&input_path);
        let mut analyses = Vec::new();
        let mut skipped = 0usize;

        for rel in so_paths {
            let full = ext_dir.join(&rel);
            if !full.is_file() {
                continue;
            }
            match analyze_elf_file(&full, &rel) {
                Ok((mut analysis, _raw_findings)) => {
                    if let Some(&aligned) = zip_align.get(&analysis.lib_info.path) {
                        analysis.lib_info.zip_aligned_16k = Some(aligned);
                    }
                    let role = resolve_native_lib_role(&analysis.lib_info, &frameworks, &[]);
                    analysis.lib_info.role = Some(role);
                    analyses.push(analysis);
                }
                Err(err) => {
                    debug!(path = %rel, error = %err, "skipping unparseable ELF file");
                    skipped += 1;
                }
            }
        }

        let (findings, suppressed) =
            build_framework_aware_native_findings(&analyses, &frameworks, target_sdk, &[]);
        let native_libs: Vec<NativeLibInfo> = analyses.into_iter().map(|a| a.lib_info).collect();
        (native_libs, findings, suppressed, skipped)
    })
    .await;

    let ms = t0.elapsed().as_millis() as u64;
    match join_res {
        Ok((native_libs, findings, suppressed, skipped)) => {
            let msg = if skipped > 0 {
                format!(
                    "analyzed {} ELF libraries ({skipped} skipped/invalid, {} suppressed)",
                    native_libs.len(),
                    suppressed.len()
                )
            } else {
                format!(
                    "analyzed {} ELF libraries ({} suppressed)",
                    native_libs.len(),
                    suppressed.len()
                )
            };
            ChecksecStageResult {
                health: ok_health(ID, msg, ms, false),
                native_libs,
                findings,
                suppressed,
            }
        }
        Err(err) => ChecksecStageResult {
            health: degraded_health(ID, format!("checksec task failed: {err}"), None, ms),
            native_libs: Vec::new(),
            findings: Vec::new(),
            suppressed: Vec::new(),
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
        .unwrap_or_else(|| find_starcy_root().join(DEFAULT_YARA_RULES_DIR));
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
    if options.is_fast() {
        return GitleaksStageResult {
            health: skipped_health(ID, "fast profile: using native secrets scanner"),
            secrets: Vec::new(),
            findings: Vec::new(),
        };
    }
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
    if options.is_fast() || options.is_quick() {
        return ApkleaksStageResult {
            health: skipped_health(
                ID,
                if options.is_fast() {
                    "fast profile: using native secrets scanner"
                } else {
                    "quick profile: skipped slow apkleaks (using gitleaks + native secrets scanner)"
                },
            ),
            secrets: Vec::new(),
            endpoints: Vec::new(),
            findings: Vec::new(),
        };
    }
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

    let mut abs_ctx = ctx.clone();
    abs_ctx.input_path = absolutize_path(&ctx.input_path);
    abs_ctx.extracted_dir = ctx.extracted_dir.as_deref().map(absolutize_path);
    let tool_wd = Workdir::new(absolutize_path(&ctx.workdir.join(ID)), ID);
    let _ = std::fs::create_dir_all(&tool_wd.root);
    let res = adapter.run(&abs_ctx, &tool_wd).await;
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

// ---------------------------------------------------------------------------
// Stage 3b helpers: starcy-rules, lib_fingerprint, dex_meta, semgrep, syft,
//                   osv-scanner, androguard, lief, quark
// ---------------------------------------------------------------------------

async fn acquire_heavy_permits(
    semaphore: &Semaphore,
    effective_threads: usize,
) -> Option<tokio::sync::SemaphorePermit<'_>> {
    let count = if effective_threads >= 2 { 2 } else { 1 };
    semaphore.acquire_many(count).await.ok()
}

struct StarcyRulesStageResult {
    health: StageHealth,
    findings: Vec<Finding>,
}

async fn run_starcy_rules_stage(
    scan_dirs: &[ScanDir],
    options: &ScanOptions,
) -> StarcyRulesStageResult {
    const ID: &str = "starcy-rules";
    if options.is_tool_skipped(ID) {
        return StarcyRulesStageResult {
            health: skipped_health(ID, "skipped via --skip flag"),
            findings: Vec::new(),
        };
    }

    if scan_dirs.is_empty() {
        return StarcyRulesStageResult {
            health: skipped_health(ID, "no directories available to scan"),
            findings: Vec::new(),
        };
    }

    let rules_dir = options
        .config
        .starcy_rules_dir
        .clone()
        .unwrap_or_else(|| find_starcy_root().join(DEFAULT_STARCY_RULES_DIR));
    let dirs = scan_dirs.to_vec();
    let t0 = Instant::now();

    let join_res = tokio::task::spawn_blocking(move || {
        let engine = RulesEngine::from_dir(&rules_dir)?;
        let count = engine.rule_count();
        if count == 0 {
            return Ok::<_, starcy_native::NativeError>((0usize, Vec::new()));
        }
        let mut all_findings = Vec::new();
        for dir in &dirs {
            let mut f = engine.scan_dir(&dir.target, &dir.base)?;
            all_findings.append(&mut f);
        }
        Ok((count, all_findings))
    })
    .await;

    let ms = t0.elapsed().as_millis() as u64;
    match join_res {
        Ok(Ok((0, _))) => StarcyRulesStageResult {
            health: degraded_health(
                ID,
                "native Starcy rules directory missing or empty",
                Some("starcy rules list".to_string()),
                ms,
            ),
            findings: Vec::new(),
        },
        Ok(Ok((rule_count, findings))) => StarcyRulesStageResult {
            health: ok_health(
                ID,
                format!(
                    "scanned with {rule_count} rule(s), {} match(es)",
                    findings.len()
                ),
                ms,
                false,
            ),
            findings,
        },
        Ok(Err(err)) => StarcyRulesStageResult {
            health: degraded_health(ID, format!("starcy-rules scan failed: {err}"), None, ms),
            findings: Vec::new(),
        },
        Err(err) => StarcyRulesStageResult {
            health: degraded_health(ID, format!("starcy-rules task failed: {err}"), None, ms),
            findings: Vec::new(),
        },
    }
}

struct LibFingerprintStageResult {
    health: StageHealth,
    components: Vec<SbomComponent>,
}

async fn run_lib_fingerprint_stage(
    ctx: &AppContext,
    options: &ScanOptions,
) -> LibFingerprintStageResult {
    const ID: &str = "lib_fingerprint";
    if options.is_tool_skipped(ID) {
        return LibFingerprintStageResult {
            health: skipped_health(ID, "skipped via --skip flag"),
            components: Vec::new(),
        };
    }

    let Some(ext_dir) = ctx.extracted_dir.clone() else {
        return LibFingerprintStageResult {
            health: skipped_health(ID, "no extracted directory available"),
            components: Vec::new(),
        };
    };

    let t0 = Instant::now();
    let join_res = tokio::task::spawn_blocking(move || fingerprint_dir(&ext_dir)).await;
    let ms = t0.elapsed().as_millis() as u64;

    match join_res {
        Ok(Ok(components)) => LibFingerprintStageResult {
            health: ok_health(
                ID,
                format!("fingerprinted {} library component(s)", components.len()),
                ms,
                false,
            ),
            components,
        },
        Ok(Err(err)) => LibFingerprintStageResult {
            health: degraded_health(
                ID,
                format!("library fingerprinting failed: {err}"),
                None,
                ms,
            ),
            components: Vec::new(),
        },
        Err(err) => LibFingerprintStageResult {
            health: degraded_health(
                ID,
                format!("library fingerprinting task failed: {err}"),
                None,
                ms,
            ),
            components: Vec::new(),
        },
    }
}

struct DexMetaStageResult {
    health: StageHealth,
    findings: Vec<Finding>,
}

async fn run_dex_meta_stage(
    ctx: &AppContext,
    declared_permissions: Vec<String>,
    options: &ScanOptions,
) -> DexMetaStageResult {
    const ID: &str = "dex_meta";
    if options.is_tool_skipped(ID) {
        return DexMetaStageResult {
            health: skipped_health(ID, "skipped via --skip flag"),
            findings: Vec::new(),
        };
    }

    let Some(ext_dir) = ctx.extracted_dir.clone() else {
        return DexMetaStageResult {
            health: skipped_health(ID, "no extracted directory available"),
            findings: Vec::new(),
        };
    };

    let has_dex = ctx
        .inventory
        .iter()
        .any(|e| e.path.to_ascii_lowercase().ends_with(".dex"));
    if !has_dex {
        return DexMetaStageResult {
            health: skipped_health(ID, "no .dex files found in artifact"),
            findings: Vec::new(),
        };
    }

    let t0 = Instant::now();
    let join_res = tokio::task::spawn_blocking(move || {
        let mut meta = parse_dex_dir(&ext_dir)?;
        meta.unused_permissions = compute_unused_permissions(&declared_permissions, &meta);
        Ok::<_, starcy_native::NativeError>(meta)
    })
    .await;
    let ms = t0.elapsed().as_millis() as u64;

    match join_res {
        Ok(Ok(mut meta)) => {
            meta.unused_permissions.sort();
            meta.unused_permissions.dedup();
            let findings: Vec<Finding> = meta
                .unused_permissions
                .iter()
                .map(|perm| {
                    let rule_id = "dex_meta.unused-permission".to_string();
                    let id = compute_finding_id(&rule_id, MANIFEST_FILENAME, None, perm);
                    Finding {
                        id,
                        rule_id,
                        title: format!("Unused declared permission: {perm}"),
                        category: Category::Privacy,
                        severity: Severity::Info,
                        confidence: Confidence::Low,
                        summary: format!(
                            "Permission {perm} is declared in {MANIFEST_FILENAME} but no matching API reference was observed in DEX bytecode."
                        ),
                        impact: "Declared permissions without observed call sites may indicate over-privileged manifest configuration.".into(),
                        evidence: vec![Evidence {
                            file: MANIFEST_FILENAME.into(),
                            line_range: None,
                            snippet: format!("<uses-permission android:name=\"{perm}\" />"),
                            tool: ID.to_string(),
                            jadx_link: None,
                            symbol: Some(perm.clone()),
                        }],
                        remediation: Remediation {
                            summary: format!(
                                "Verify whether {perm} is used via reflection, native code, or dynamically loaded components; otherwise remove it from {MANIFEST_FILENAME}."
                            ),
                            severity_justification:
                                "Heuristic DEX cross-referencing alone cannot rule out reflective or native usage, so this is informational."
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
                        sources: vec![ID.to_string()],
                        tags: vec!["permissions".into(), "dex_meta".into()],
                        occurrences: Vec::new(),
                        origin: Default::default(),
                        origin_reason: String::new(),
                    }
                })
                .collect();
            DexMetaStageResult {
                health: ok_health(
                    ID,
                    format!(
                        "parsed {} classes, {} API categories, {} unused permission(s)",
                        meta.class_count,
                        meta.api_references.len(),
                        meta.unused_permissions.len()
                    ),
                    ms,
                    false,
                ),
                findings,
            }
        }
        Ok(Err(err)) => DexMetaStageResult {
            health: degraded_health(ID, format!("DEX metadata scan failed: {err}"), None, ms),
            findings: Vec::new(),
        },
        Err(err) => DexMetaStageResult {
            health: degraded_health(ID, format!("DEX metadata task failed: {err}"), None, ms),
            findings: Vec::new(),
        },
    }
}

struct SemgrepStageResult {
    health: StageHealth,
    findings: Vec<Finding>,
}

async fn run_semgrep_stage(
    tm: Option<&ToolManager>,
    ctx: &AppContext,
    options: &ScanOptions,
    semaphore: &Arc<Semaphore>,
    cache: Option<&DiskCache>,
    timeout: std::time::Duration,
) -> SemgrepStageResult {
    const ID: &str = "semgrep";
    if options.is_quick() {
        return SemgrepStageResult {
            health: skipped_health(ID, "skipped in quick profile"),
            findings: Vec::new(),
        };
    }
    if options.is_tool_skipped(ID) {
        return SemgrepStageResult {
            health: skipped_health(ID, "skipped via --skip flag"),
            findings: Vec::new(),
        };
    }

    let Some(tm) = tm else {
        return SemgrepStageResult {
            health: degraded_health(
                ID,
                "tool manager unavailable",
                Some(format!("starcy tools install {ID}")),
                0,
            ),
            findings: Vec::new(),
        };
    };

    let path = match tm.locate(ID) {
        Ok(p) => p,
        Err(err) => {
            debug!(tool = ID, error = %err, "tool unavailable; degrading");
            return SemgrepStageResult {
                health: degraded_health(ID, err.to_string(), install_hint(tm, ID), 0),
                findings: Vec::new(),
            };
        }
    };

    let mut adapter = SemgrepAdapter::new(path)
        .with_jobs(options.effective_threads())
        .with_fast_mode(options.is_fast())
        .with_timeout(if options.is_fast() {
            timeout.min(std::time::Duration::from_secs(90))
        } else {
            timeout
        });
    if options.is_fast() {
        adapter = adapter.with_excludes(crate::origin::known_sdk_exclude_globs(Some(
            &ctx.metadata.package_name,
        )));
    }
    let semgrep_rules_dir = options
        .config
        .semgrep_rules_dir
        .clone()
        .unwrap_or_else(|| find_starcy_root().join(DEFAULT_SEMGREP_RULES_DIR));
    if !semgrep_rules_dir.is_dir() {
        return SemgrepStageResult {
            health: degraded_health(
                ID,
                format!(
                    "semgrep rules directory not found: {}",
                    semgrep_rules_dir.display()
                ),
                Some("verify rules/semgrep exists".to_string()),
                0,
            ),
            findings: Vec::new(),
        };
    }
    adapter = adapter.with_config(absolutize_path(&semgrep_rules_dir));
    if let Some(c) = cache {
        adapter = adapter.with_cache(c.clone());
    }
    if !adapter.applies(ctx) {
        return SemgrepStageResult {
            health: skipped_health(ID, "no extracted or decompiled directory available"),
            findings: Vec::new(),
        };
    }

    // Heavy tool: acquire 2 permits when threads >= 2 without double-acquiring inside adapter.
    let _permit = acquire_heavy_permits(semaphore, options.effective_threads()).await;

    let mut abs_ctx = ctx.clone();
    abs_ctx.input_path = absolutize_path(&ctx.input_path);
    abs_ctx.extracted_dir = ctx.extracted_dir.as_deref().map(absolutize_path);
    let tool_wd = Workdir::new(absolutize_path(&ctx.workdir.join(ID)), ID);
    let _ = std::fs::create_dir_all(&tool_wd.root);
    let res = adapter.run(&abs_ctx, &tool_wd).await;
    let hint = install_hint(tm, ID);
    let mut health = health_from_result(ID, &res, hint.as_deref());
    match res {
        Ok(raw) => match parse_semgrep(&raw.stdout) {
            Ok(results) => {
                let findings = normalize_semgrep(&results, ID);
                SemgrepStageResult { health, findings }
            }
            Err(err) => {
                health.status = StageStatus::Degraded;
                health.message = if health.message.is_empty() {
                    format!("failed to parse {ID} output: {err}")
                } else {
                    format!("{}; failed to parse {ID} output: {err}", health.message)
                };
                SemgrepStageResult {
                    health,
                    findings: Vec::new(),
                }
            }
        },
        Err(_) => SemgrepStageResult {
            health,
            findings: Vec::new(),
        },
    }
}

struct SyftStageResult {
    health: StageHealth,
    components: Vec<SbomComponent>,
}

async fn run_syft_stage(
    tm: Option<&ToolManager>,
    ctx: &AppContext,
    options: &ScanOptions,
    semaphore: &Arc<Semaphore>,
    cache: Option<&DiskCache>,
    timeout: std::time::Duration,
) -> SyftStageResult {
    const ID: &str = "syft";
    if options.is_tool_skipped(ID) {
        return SyftStageResult {
            health: skipped_health(ID, "skipped via --skip flag"),
            components: Vec::new(),
        };
    }

    let Some(tm) = tm else {
        return SyftStageResult {
            health: degraded_health(
                ID,
                "tool manager unavailable",
                Some(format!("starcy tools install {ID}")),
                0,
            ),
            components: Vec::new(),
        };
    };

    let path = match tm.locate(ID) {
        Ok(p) => p,
        Err(err) => {
            debug!(tool = ID, error = %err, "tool unavailable; degrading");
            return SyftStageResult {
                health: degraded_health(ID, err.to_string(), install_hint(tm, ID), 0),
                components: Vec::new(),
            };
        }
    };

    let mut adapter = SyftAdapter::new(path).with_timeout(timeout);
    if let Some(c) = cache {
        adapter = adapter.with_cache(c.clone());
    }
    if !adapter.applies(ctx) {
        return SyftStageResult {
            health: skipped_health(ID, "no target available for syft"),
            components: Vec::new(),
        };
    }

    let _permit = acquire_heavy_permits(semaphore, options.effective_threads()).await;

    let mut abs_ctx = ctx.clone();
    abs_ctx.input_path = absolutize_path(&ctx.input_path);
    abs_ctx.extracted_dir = ctx.extracted_dir.as_deref().map(absolutize_path);
    let tool_wd = Workdir::new(absolutize_path(&ctx.workdir.join(ID)), ID);
    let _ = std::fs::create_dir_all(&tool_wd.root);
    let res = adapter.run(&abs_ctx, &tool_wd).await;
    let hint = install_hint(tm, ID);
    let mut health = health_from_result(ID, &res, hint.as_deref());
    match res {
        Ok(raw) => match parse_syft_cyclonedx(&raw.stdout) {
            Ok(components) => SyftStageResult { health, components },
            Err(err) => {
                health.status = StageStatus::Degraded;
                health.message = if health.message.is_empty() {
                    format!("failed to parse {ID} output: {err}")
                } else {
                    format!("{}; failed to parse {ID} output: {err}", health.message)
                };
                SyftStageResult {
                    health,
                    components: Vec::new(),
                }
            }
        },
        Err(_) => SyftStageResult {
            health,
            components: Vec::new(),
        },
    }
}

struct OsvScannerStageResult {
    health: StageHealth,
    findings: Vec<Finding>,
}

async fn run_osv_scanner_stage(
    tm: Option<&ToolManager>,
    ctx: &AppContext,
    options: &ScanOptions,
    semaphore: &Arc<Semaphore>,
    cache: Option<&DiskCache>,
    timeout: std::time::Duration,
    fetched_at: DateTime<Utc>,
) -> OsvScannerStageResult {
    const ID: &str = "osv-scanner";
    if options.is_fast() {
        return OsvScannerStageResult {
            health: skipped_health(ID, "fast profile: using syft + starcy-intel"),
            findings: Vec::new(),
        };
    }
    if options.is_tool_skipped(ID) || options.is_tool_skipped("osv_scanner") {
        return OsvScannerStageResult {
            health: skipped_health(ID, "skipped via --skip flag"),
            findings: Vec::new(),
        };
    }
    if options.offline {
        return OsvScannerStageResult {
            health: skipped_health(ID, "skipped in --offline mode"),
            findings: Vec::new(),
        };
    }

    let Some(tm) = tm else {
        return OsvScannerStageResult {
            health: degraded_health(
                ID,
                "tool manager unavailable",
                Some(format!("starcy tools install {ID}")),
                0,
            ),
            findings: Vec::new(),
        };
    };

    let path = match tm.locate(ID) {
        Ok(p) => p,
        Err(err) => {
            debug!(tool = ID, error = %err, "tool unavailable; degrading");
            return OsvScannerStageResult {
                health: degraded_health(ID, err.to_string(), install_hint(tm, ID), 0),
                findings: Vec::new(),
            };
        }
    };

    let mut adapter = OsvScannerAdapter::new(path)
        .with_timeout(timeout)
        .with_semaphore(Arc::clone(semaphore));
    if let Some(c) = cache {
        adapter = adapter.with_cache(c.clone());
    }
    if !adapter.applies(ctx) {
        return OsvScannerStageResult {
            health: skipped_health(ID, "no target available for osv-scanner"),
            findings: Vec::new(),
        };
    }

    let tool_wd = Workdir::new(ctx.workdir.join(ID), ID);
    let _ = std::fs::create_dir_all(&tool_wd.root);
    let res = adapter.run(ctx, &tool_wd).await;
    let hint = install_hint(tm, ID);
    let mut health = health_from_result(ID, &res, hint.as_deref());
    match res {
        Ok(raw) => match parse_osv_scanner(&raw.stdout) {
            Ok(advisories) => {
                let findings = normalize_osv_scanner(&advisories, ID, fetched_at);
                OsvScannerStageResult { health, findings }
            }
            Err(err) => {
                health.status = StageStatus::Degraded;
                health.message = if health.message.is_empty() {
                    format!("failed to parse {ID} output: {err}")
                } else {
                    format!("{}; failed to parse {ID} output: {err}", health.message)
                };
                OsvScannerStageResult {
                    health,
                    findings: Vec::new(),
                }
            }
        },
        Err(_) => OsvScannerStageResult {
            health,
            findings: Vec::new(),
        },
    }
}

struct AndroguardStageResult {
    health: StageHealth,
    findings: Vec<Finding>,
    call_graph: Vec<CallEdge>,
    libraries: Vec<SbomComponent>,
}

async fn run_androguard_stage(
    python_path: Option<&Path>,
    sidecars_dir: &Path,
    ctx: &AppContext,
    options: &ScanOptions,
    semaphore: &Arc<Semaphore>,
    cache: Option<&DiskCache>,
    timeout: std::time::Duration,
) -> AndroguardStageResult {
    const ID: &str = "androguard";
    if options.is_quick() || options.is_fast() {
        return AndroguardStageResult {
            health: skipped_health(
                ID,
                if options.is_fast() {
                    "skipped in fast profile (using native DEX metadata)"
                } else {
                    "skipped in quick profile"
                },
            ),
            findings: Vec::new(),
            call_graph: Vec::new(),
            libraries: Vec::new(),
        };
    }
    if options.is_tool_skipped(ID) {
        return AndroguardStageResult {
            health: skipped_health(ID, "skipped via --skip flag"),
            findings: Vec::new(),
            call_graph: Vec::new(),
            libraries: Vec::new(),
        };
    }

    let Some(python) = python_path else {
        return AndroguardStageResult {
            health: degraded_health(
                ID,
                "Python 3.10+ not available for androguard sidecar",
                Some("Install Python 3.10+ and `pip install androguard`".to_string()),
                0,
            ),
            findings: Vec::new(),
            call_graph: Vec::new(),
            libraries: Vec::new(),
        };
    };

    let script = absolutize_path(&sidecars_dir.join("androguard_worker.py"));
    if !script.is_file() {
        return AndroguardStageResult {
            health: degraded_health(
                ID,
                format!("sidecar script not found: {}", script.display()),
                Some("Ensure sidecars/python/androguard_worker.py exists".to_string()),
                0,
            ),
            findings: Vec::new(),
            call_graph: Vec::new(),
            libraries: Vec::new(),
        };
    }

    let mut abs_ctx = ctx.clone();
    abs_ctx.input_path = absolutize_path(&ctx.input_path);
    let mut adapter = AndroguardAdapter::new(python.to_path_buf(), script).with_timeout(timeout);
    if let Some(c) = cache {
        adapter = adapter.with_cache(c.clone());
    }
    if !adapter.applies(&abs_ctx) {
        return AndroguardStageResult {
            health: skipped_health(ID, format!("not applicable for {:?}", abs_ctx.format)),
            findings: Vec::new(),
            call_graph: Vec::new(),
            libraries: Vec::new(),
        };
    }

    let _permit = acquire_heavy_permits(semaphore, options.effective_threads()).await;

    let tool_wd = Workdir::new(ctx.workdir.join(ID), ID);
    let _ = std::fs::create_dir_all(&tool_wd.root);
    let res = adapter.run(&abs_ctx, &tool_wd).await;
    match res {
        Ok(raw) if raw.stdout.trim().is_empty() => AndroguardStageResult {
            health: degraded_health(
                ID,
                empty_sidecar_message(ID, raw.exit_code, &raw.stderr),
                Some("pip install androguard".to_string()),
                raw.duration_ms,
            ),
            findings: Vec::new(),
            call_graph: Vec::new(),
            libraries: Vec::new(),
        },
        Ok(raw) => match parse_androguard(&raw.stdout) {
            Ok(parsed) => {
                let health = androguard_health(&parsed, raw.duration_ms, raw.cache_hit);
                let findings = normalize_androguard(&parsed, ID);
                let (call_graph, libraries) = match parsed {
                    AndroguardResult::Ok(data) => (data.call_graph, data.libraries),
                    _ => (Vec::new(), Vec::new()),
                };
                AndroguardStageResult {
                    health,
                    findings,
                    call_graph,
                    libraries,
                }
            }
            Err(err) => AndroguardStageResult {
                health: degraded_health(
                    ID,
                    format!("failed to parse {ID} output: {err}"),
                    Some("pip install androguard".to_string()),
                    raw.duration_ms,
                ),
                findings: Vec::new(),
                call_graph: Vec::new(),
                libraries: Vec::new(),
            },
        },
        Err(err) => AndroguardStageResult {
            health: degraded_health(
                ID,
                err.to_string(),
                Some("pip install androguard".to_string()),
                0,
            ),
            findings: Vec::new(),
            call_graph: Vec::new(),
            libraries: Vec::new(),
        },
    }
}

struct LiefStageResult {
    health: StageHealth,
    findings: Vec<Finding>,
    native_lib: Option<NativeLibInfo>,
}

async fn run_lief_stage(
    python_path: Option<&Path>,
    sidecars_dir: &Path,
    ctx: &AppContext,
    options: &ScanOptions,
    semaphore: &Arc<Semaphore>,
    cache: Option<&DiskCache>,
    timeout: std::time::Duration,
) -> LiefStageResult {
    const ID: &str = "lief";
    if options.is_fast() {
        return LiefStageResult {
            health: skipped_health(ID, "fast profile: using native goblin checksec"),
            native_lib: None,
            findings: Vec::new(),
        };
    }
    if options.is_tool_skipped(ID) {
        return LiefStageResult {
            health: skipped_health(ID, "skipped via --skip flag"),
            findings: Vec::new(),
            native_lib: None,
        };
    }

    let Some(python) = python_path else {
        return LiefStageResult {
            health: degraded_health(
                ID,
                "Python 3.10+ not available for lief sidecar",
                Some("Install Python 3.10+ and `pip install lief`".to_string()),
                0,
            ),
            findings: Vec::new(),
            native_lib: None,
        };
    };

    let script = absolutize_path(&sidecars_dir.join("lief_worker.py"));
    if !script.is_file() {
        return LiefStageResult {
            health: degraded_health(
                ID,
                format!("sidecar script not found: {}", script.display()),
                Some("Ensure sidecars/python/lief_worker.py exists".to_string()),
                0,
            ),
            findings: Vec::new(),
            native_lib: None,
        };
    }

    let mut abs_ctx = ctx.clone();
    abs_ctx.input_path = absolutize_path(&ctx.input_path);
    let mut adapter = LiefAdapter::new(python.to_path_buf(), script)
        .with_timeout(timeout)
        .with_semaphore(Arc::clone(semaphore));
    if let Some(ext_dir) = &ctx.extracted_dir {
        let target = ctx
            .inventory
            .iter()
            .find(|e| e.path.to_ascii_lowercase().ends_with(".so"))
            .or_else(|| {
                ctx.inventory
                    .iter()
                    .find(|e| e.path.to_ascii_lowercase().ends_with(".dex"))
            })
            .map(|e| ext_dir.join(&e.path))
            .filter(|p| p.is_file())
            .map(|p| absolutize_path(&p));
        if let Some(t) = target {
            adapter = adapter.with_target(t);
        }
    }
    if let Some(c) = cache {
        adapter = adapter.with_cache(c.clone());
    }
    if !adapter.applies(&abs_ctx) {
        return LiefStageResult {
            health: skipped_health(ID, "no target available for lief"),
            findings: Vec::new(),
            native_lib: None,
        };
    }

    let tool_wd = Workdir::new(ctx.workdir.join(ID), ID);
    let _ = std::fs::create_dir_all(&tool_wd.root);
    let res = adapter.run(&abs_ctx, &tool_wd).await;
    match res {
        Ok(raw) if raw.stdout.trim().is_empty() => LiefStageResult {
            health: degraded_health(
                ID,
                empty_sidecar_message(ID, raw.exit_code, &raw.stderr),
                Some("pip install lief".to_string()),
                raw.duration_ms,
            ),
            findings: Vec::new(),
            native_lib: None,
        },
        Ok(raw) => match parse_lief(&raw.stdout) {
            Ok(parsed) => {
                let health = lief_health(&parsed, raw.duration_ms, raw.cache_hit);
                let findings = normalize_lief(&parsed, ID);
                let native_lib = match &parsed {
                    LiefResult::Ok(meta) => lief_to_native_lib_info(meta),
                    _ => None,
                };
                LiefStageResult {
                    health,
                    findings,
                    native_lib,
                }
            }
            Err(err) => LiefStageResult {
                health: degraded_health(
                    ID,
                    format!("failed to parse {ID} output: {err}"),
                    Some("pip install lief".to_string()),
                    raw.duration_ms,
                ),
                findings: Vec::new(),
                native_lib: None,
            },
        },
        Err(err) => LiefStageResult {
            health: degraded_health(ID, err.to_string(), Some("pip install lief".to_string()), 0),
            findings: Vec::new(),
            native_lib: None,
        },
    }
}

struct QuarkStageResult {
    health: StageHealth,
    findings: Vec<Finding>,
    behavior_chains: Vec<BehaviorChain>,
    suppressed: Vec<SuppressedFinding>,
}

impl QuarkStageResult {
    fn empty(health: StageHealth) -> Self {
        Self {
            health,
            findings: Vec::new(),
            behavior_chains: Vec::new(),
            suppressed: Vec::new(),
        }
    }
}

async fn run_quark_stage(
    python_path: Option<&Path>,
    sidecars_dir: &Path,
    ctx: &AppContext,
    options: &ScanOptions,
    semaphore: &Arc<Semaphore>,
    cache: Option<&DiskCache>,
    timeout: std::time::Duration,
) -> QuarkStageResult {
    const ID: &str = "quark";
    if options.is_quick() || options.is_fast() {
        return QuarkStageResult::empty(skipped_health(
            ID,
            if options.is_fast() {
                "skipped in fast profile"
            } else {
                "skipped in quick profile"
            },
        ));
    }
    if options.is_tool_skipped(ID) {
        return QuarkStageResult::empty(skipped_health(ID, "skipped via --skip flag"));
    }

    let Some(python) = python_path else {
        return QuarkStageResult::empty(degraded_health(
            ID,
            "Python 3.10+ not available for quark sidecar",
            Some("Install Python 3.10+ and `pip install quark-engine`".to_string()),
            0,
        ));
    };

    let script = absolutize_path(&sidecars_dir.join("quark_worker.py"));
    if !script.is_file() {
        return QuarkStageResult::empty(degraded_health(
            ID,
            format!("sidecar script not found: {}", script.display()),
            Some("Ensure sidecars/python/quark_worker.py exists".to_string()),
            0,
        ));
    }

    let mut abs_ctx = ctx.clone();
    abs_ctx.input_path = absolutize_path(&ctx.input_path);
    let mut adapter = QuarkAdapter::new(python.to_path_buf(), script).with_timeout(timeout);
    if let Some(c) = cache {
        adapter = adapter.with_cache(c.clone());
    }
    if !adapter.applies(&abs_ctx) {
        return QuarkStageResult::empty(skipped_health(
            ID,
            format!("not applicable for {:?}", abs_ctx.format),
        ));
    }

    let _permit = acquire_heavy_permits(semaphore, options.effective_threads()).await;

    let tool_wd = Workdir::new(ctx.workdir.join(ID), ID);
    let _ = std::fs::create_dir_all(&tool_wd.root);
    let res = adapter.run(&abs_ctx, &tool_wd).await;
    match res {
        Ok(raw) if raw.stdout.trim().is_empty() => QuarkStageResult::empty(degraded_health(
            ID,
            empty_sidecar_message(ID, raw.exit_code, &raw.stderr),
            Some("pip install quark-engine".to_string()),
            raw.duration_ms,
        )),
        Ok(raw) => match parse_quark(&raw.stdout) {
            Ok(parsed) => {
                let health = quark_health(&parsed, raw.duration_ms, raw.cache_hit);
                let declared_permissions = ctx
                    .metadata
                    .permissions
                    .iter()
                    .map(|p| p.name.clone())
                    .collect();
                let corroboration = QuarkCorroboration {
                    declared_permissions,
                    reachable_from_exported_or_boot: false,
                    non_first_party_origin: false,
                };
                let normalized = normalize_quark_with_suppressed(&parsed, ID, &corroboration);
                QuarkStageResult {
                    health,
                    findings: normalized.findings,
                    behavior_chains: normalized.retained_chains,
                    suppressed: normalized.suppressed,
                }
            }
            Err(err) => QuarkStageResult::empty(degraded_health(
                ID,
                format!("failed to parse {ID} output: {err}"),
                Some("pip install quark-engine".to_string()),
                raw.duration_ms,
            )),
        },
        Err(err) => QuarkStageResult::empty(degraded_health(
            ID,
            err.to_string(),
            Some("pip install quark-engine".to_string()),
            0,
        )),
    }
}

// ---------------------------------------------------------------------------
// Stage 3c helpers: conditional framework adapters (blutter, hermes, unity)
//                   and Cordova/Capacitor config checks
// ---------------------------------------------------------------------------

const MAX_HYBRID_CONFIG_BYTES: u64 = 2 * 1024 * 1024;
const MAX_HERMES_BUNDLE_BYTES: u64 = 64 * 1024 * 1024;

struct FrameworkStageResult {
    health: StageHealth,
    findings: Vec<Finding>,
}

struct HermesStageResult {
    health: StageHealth,
    findings: Vec<Finding>,
    endpoints: Vec<NetworkEndpoint>,
    secrets: Vec<SecretFinding>,
}

fn scan_dir_for_api34_source(root: &Path, target_sdk: Option<u32>) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    let mut scanned = 0usize;
    while let Some(dir) = stack.pop() {
        if scanned >= 2000 {
            break;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .map(|s| s.to_ascii_lowercase());
            if !matches!(ext.as_deref(), Some("java" | "kt")) {
                continue;
            }
            if let Ok(meta) = path.metadata() {
                if meta.len() > 2 * 1024 * 1024 {
                    continue;
                }
            }
            if let Ok(content) = std::fs::read_to_string(&path) {
                let rel = path
                    .strip_prefix(root)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                out.extend(starcy_native::check_api34_source(
                    &rel, &content, target_sdk,
                ));
                scanned += 1;
            }
        }
    }
    out
}

fn canonicalize_taint_paths(paths: &mut Vec<TaintPath>) {
    paths.sort_by(|a, b| {
        (
            a.source.as_str(),
            a.sink.as_str(),
            a.source_location.as_deref().unwrap_or(""),
            a.sink_location.as_deref().unwrap_or(""),
        )
            .cmp(&(
                b.source.as_str(),
                b.sink.as_str(),
                b.source_location.as_deref().unwrap_or(""),
                b.sink_location.as_deref().unwrap_or(""),
            ))
    });
    paths.dedup();
}

async fn run_blutter_stage(
    tm: Option<&ToolManager>,
    ctx: &AppContext,
    options: &ScanOptions,
    semaphore: &Arc<Semaphore>,
    cache: Option<&DiskCache>,
    timeout: std::time::Duration,
) -> FrameworkStageResult {
    const ID: &str = "blutter";
    let adapter = BlutterAdapter::new(Arc::clone(semaphore), cache.cloned());
    if !adapter.applies(ctx) {
        return FrameworkStageResult {
            health: skipped_health(ID, "not applicable (no Flutter/libapp.so detected)"),
            findings: Vec::new(),
        };
    }
    if options.is_tool_skipped(ID) {
        return FrameworkStageResult {
            health: skipped_health(ID, "skipped via --skip flag"),
            findings: Vec::new(),
        };
    }

    let Some(tm) = tm else {
        return FrameworkStageResult {
            health: degraded_health(
                ID,
                "tool manager unavailable",
                Some(format!("starcy tools install {ID}")),
                0,
            ),
            findings: Vec::new(),
        };
    };

    let binary = match tm.locate(ID) {
        Ok(p) => p,
        Err(err) => {
            debug!(tool = ID, error = %err, "blutter unavailable; degrading");
            return FrameworkStageResult {
                health: degraded_health(
                    ID,
                    format!("Flutter/libapp.so detected but blutter unavailable: {err}"),
                    install_hint(tm, ID),
                    0,
                ),
                findings: Vec::new(),
            };
        }
    };

    if binary.is_dir() {
        return FrameworkStageResult {
            health: degraded_health(
                ID,
                "Dart-level analysis: not performed (found a folder, not blutter.py)",
                Some("Pass --blutter-path <path to blutter.py>".to_string()),
                0,
            ),
            findings: Vec::new(),
        };
    }

    // Blutter compiles with MSVC on Windows, which needs the developer environment.
    if cfg!(windows) && std::env::var_os("VSCMD_VER").is_none() {
        return FrameworkStageResult {
            health: degraded_health(
                ID,
                "Dart-level analysis: not performed (Visual Studio environment not loaded)",
                Some("Run Starcy from the \"x64 Native Tools Command Prompt for VS\"".to_string()),
                0,
            ),
            findings: Vec::new(),
        };
    }

    let mut abs_ctx = ctx.clone();
    abs_ctx.input_path = absolutize_path(&ctx.input_path);
    abs_ctx.extracted_dir = ctx.extracted_dir.as_deref().map(absolutize_path);
    let adapter = adapter
        .with_binary(binary)
        // The first run for a Dart version downloads and compiles it.
        .with_timeout(timeout.max(std::time::Duration::from_secs(1800)));
    let tool_wd = Workdir::new(absolutize_path(&ctx.workdir.join(ID)), ID);
    let _ = std::fs::create_dir_all(&tool_wd.root);
    let res = adapter.run(&abs_ctx, &tool_wd).await;
    let hint = install_hint(tm, ID);
    let health = health_from_result(ID, &res, hint.as_deref());
    match res {
        Ok(raw) => {
            let findings = adapter.normalize(raw);
            FrameworkStageResult { health, findings }
        }
        Err(_) => FrameworkStageResult {
            health,
            findings: Vec::new(),
        },
    }
}

fn find_hermes_candidate_paths(ctx: &AppContext) -> Vec<(String, PathBuf)> {
    let Some(extracted) = ctx.extracted_dir.as_deref() else {
        return Vec::new();
    };
    let mut candidates = Vec::new();
    for entry in &ctx.inventory {
        let lower = entry.path.replace('\\', "/").to_ascii_lowercase();
        let matches = lower.ends_with(".hbc")
            || lower.ends_with("index.android.bundle")
            || (lower.starts_with("assets/") && lower.ends_with(".bundle"));
        if !matches {
            continue;
        }
        let full = extracted.join(&entry.path);
        if full.is_file() {
            candidates.push((entry.path.clone(), full));
        }
    }
    candidates.sort_by(|a, b| a.0.cmp(&b.0));
    candidates
}

async fn run_hermes_stage(
    tm: Option<&ToolManager>,
    ctx: &AppContext,
    options: &ScanOptions,
    semaphore: &Arc<Semaphore>,
    cache: Option<&DiskCache>,
    timeout: std::time::Duration,
) -> HermesStageResult {
    const ID: &str = "hermes";
    let base_adapter = HermesAdapter::new(Arc::clone(semaphore), cache.cloned());
    if !base_adapter.applies(ctx) {
        return HermesStageResult {
            health: skipped_health(
                ID,
                "not applicable (no React Native Hermes bundle detected)",
            ),
            findings: Vec::new(),
            endpoints: Vec::new(),
            secrets: Vec::new(),
        };
    }
    if options.is_tool_skipped(ID) {
        return HermesStageResult {
            health: skipped_health(ID, "skipped via --skip flag"),
            findings: Vec::new(),
            endpoints: Vec::new(),
            secrets: Vec::new(),
        };
    }

    let t0 = Instant::now();
    let mut findings = Vec::new();
    let mut endpoints = Vec::new();
    let mut secrets = Vec::new();
    let mut inspected_bundles = 0usize;
    let mut detected_versions: Vec<u32> = Vec::new();

    // Pure-Rust fallback always runs on detected Hermes bundles.
    for (_rel, path) in find_hermes_candidate_paths(ctx) {
        let Ok(meta) = std::fs::metadata(&path) else {
            continue;
        };
        if meta.len() > MAX_HERMES_BUNDLE_BYTES {
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        if !has_hermes_magic(&bytes) {
            continue;
        }
        let info = inspect_hermes_bundle(&bytes);
        if info.is_hermes {
            inspected_bundles += 1;
            if let Some(v) = info.bytecode_version {
                detected_versions.push(v);
            }
            let summary = HermesSummary {
                bytecode_version: info.bytecode_version,
                function_count: info.function_count,
                function_hints: Vec::new(),
                endpoints: info.endpoints.clone(),
                secrets: info.secrets.clone(),
            };
            findings.extend(normalize_hermes(&summary));
            endpoints.extend(info.endpoints);
            secrets.extend(info.secrets);
        }
    }

    let mut external_note: Option<String> = None;
    if let Some(tm) = tm {
        let located = tm
            .locate("hbc-decompiler")
            .or_else(|_| tm.locate("hermes-dec"))
            .or_else(|_| tm.locate(ID));
        if let Ok(binary) = located {
            let adapter = base_adapter.with_binary(binary).with_timeout(timeout);
            let tool_wd = Workdir::new(ctx.workdir.join(ID), ID);
            let _ = std::fs::create_dir_all(&tool_wd.root);
            match adapter.run(ctx, &tool_wd).await {
                Ok(raw) => {
                    let ext_findings = adapter.normalize(raw);
                    findings.extend(ext_findings);
                    external_note = Some("external decompiler completed".to_string());
                }
                Err(err) => {
                    debug!(tool = ID, error = %err, "hermes external decompiler failed; keeping pure-Rust results");
                    external_note = Some(format!("external decompiler failed: {err}"));
                }
            }
        }
    }

    let ms = t0.elapsed().as_millis() as u64;
    let health = if inspected_bundles > 0 {
        let ver_note = detected_versions
            .first()
            .map(|v| format!(" (bytecode v{v})"))
            .unwrap_or_default();
        let ext = external_note
            .map(|n| format!("; {n}"))
            .unwrap_or_else(|| "; pure-Rust inspector".to_string());
        ok_health(
            ID,
            format!("inspected {inspected_bundles} Hermes bundle(s){ver_note}{ext}"),
            ms,
            false,
        )
    } else if let Some(note) = external_note {
        if note.starts_with("external decompiler failed:") {
            degraded_health(
                ID,
                note,
                tm.and_then(|t| install_hint(t, "hermes"))
                    .or_else(|| Some("starcy tools install hermes".to_string())),
                ms,
            )
        } else {
            ok_health(ID, note, ms, false)
        }
    } else {
        degraded_health(
            ID,
            "Hermes indicator detected but no valid Hermes bytecode bundle was readable and no decompiler is installed",
            tm.and_then(|t| install_hint(t, "hermes"))
                .or_else(|| Some("starcy tools install hermes".to_string())),
            ms,
        )
    };

    HermesStageResult {
        health,
        findings,
        endpoints,
        secrets,
    }
}

async fn run_unity_stage(
    tm: Option<&ToolManager>,
    ctx: &AppContext,
    options: &ScanOptions,
    semaphore: &Arc<Semaphore>,
    cache: Option<&DiskCache>,
    timeout: std::time::Duration,
) -> FrameworkStageResult {
    const ID: &str = "unity";
    let adapter = UnityAdapter::new(Arc::clone(semaphore), cache.cloned());
    if !adapter.applies(ctx) {
        return FrameworkStageResult {
            health: skipped_health(
                ID,
                "not applicable (no Unity IL2CPP/Mono artifacts detected)",
            ),
            findings: Vec::new(),
        };
    }
    if options.is_tool_skipped(ID) {
        return FrameworkStageResult {
            health: skipped_health(ID, "skipped via --skip flag"),
            findings: Vec::new(),
        };
    }

    let Some(tm) = tm else {
        return FrameworkStageResult {
            health: degraded_health(
                ID,
                "tool manager unavailable",
                Some("starcy tools install il2cppdumper".to_string()),
                0,
            ),
            findings: Vec::new(),
        };
    };

    let binary = match tm.locate("il2cppdumper").or_else(|_| tm.locate(ID)) {
        Ok(p) => p,
        Err(err) => {
            debug!(tool = ID, error = %err, "unity/il2cppdumper unavailable; running pure-Rust metadata fallback");
            let mut dlls: Vec<String> = Vec::new();
            let mut has_metadata = false;
            for entry in &ctx.inventory {
                let lower = entry.path.replace('\\', "/").to_ascii_lowercase();
                if lower.contains("managed/") && lower.ends_with(".dll") {
                    dlls.push(entry.path.clone());
                }
                if lower.ends_with("global-metadata.dat") {
                    has_metadata = true;
                }
            }
            let backend = if !dlls.is_empty() { "mono" } else { "il2cpp" };
            let fallback_findings =
                starcy_adapters::normalize_unity(&starcy_adapters::UnitySummary {
                    backend: backend.to_string(),
                    metadata_version: None,
                    dlls: dlls.clone(),
                    type_hints: Vec::new(),
                    endpoints: Vec::new(),
                    secrets: Vec::new(),
                });
            let msg = if !dlls.is_empty() {
                format!(
                    "Unity Mono fallback inventory complete ({} managed DLL(s)); il2cppdumper not required",
                    dlls.len()
                )
            } else if has_metadata {
                format!(
                    "Unity IL2CPP metadata detected (fallback inventory only; il2cppdumper unavailable: {err})"
                )
            } else {
                format!("Unity artifacts detected but il2cppdumper unavailable: {err}")
            };
            let status = if !dlls.is_empty() {
                StageStatus::Ok
            } else {
                StageStatus::Degraded
            };
            return FrameworkStageResult {
                health: StageHealth {
                    stage: ID.to_string(),
                    status,
                    message: msg,
                    fix_command: if dlls.is_empty() {
                        install_hint(tm, "il2cppdumper")
                    } else {
                        None
                    },
                    duration_ms: 0,
                    cache_hit: false,
                    stderr: None,
                },
                findings: fallback_findings,
            };
        }
    };

    // Avoid spawning a source directory or raw .py script directly on Windows (os error 193).
    if binary.is_dir()
        || binary
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("py"))
    {
        return FrameworkStageResult {
            health: degraded_health(
                ID,
                "Unity IL2CPP analysis: compiled Il2CppDumper executable not found",
                install_hint(tm, "il2cppdumper"),
                0,
            ),
            findings: Vec::new(),
        };
    }

    let mut abs_ctx = ctx.clone();
    abs_ctx.input_path = absolutize_path(&ctx.input_path);
    abs_ctx.extracted_dir = ctx.extracted_dir.as_deref().map(absolutize_path);
    let adapter = adapter.with_binary(binary).with_timeout(timeout);
    let tool_wd = Workdir::new(absolutize_path(&ctx.workdir.join(ID)), ID);
    let _ = std::fs::create_dir_all(&tool_wd.root);
    let res = adapter.run(&abs_ctx, &tool_wd).await;
    let hint = install_hint(tm, "il2cppdumper");
    let health = health_from_result(ID, &res, hint.as_deref());
    match res {
        Ok(raw) => {
            let findings = adapter.normalize(raw);
            FrameworkStageResult { health, findings }
        }
        Err(_) => FrameworkStageResult {
            health,
            findings: Vec::new(),
        },
    }
}

async fn run_hybrid_config_stage(ctx: &AppContext, options: &ScanOptions) -> FrameworkStageResult {
    const ID: &str = "hybrid.config";
    if options.is_tool_skipped(ID) {
        return FrameworkStageResult {
            health: skipped_health(ID, "skipped via --skip flag"),
            findings: Vec::new(),
        };
    }

    let Some(extracted) = ctx.extracted_dir.as_deref() else {
        return FrameworkStageResult {
            health: skipped_health(ID, "no extracted directory available"),
            findings: Vec::new(),
        };
    };

    let t0 = Instant::now();
    let mut analyzed = 0usize;
    let mut findings = Vec::new();

    for entry in &ctx.inventory {
        let lower = entry.path.replace('\\', "/").to_ascii_lowercase();
        let is_capacitor =
            lower == "capacitor.config.json" || lower.ends_with("/capacitor.config.json");
        let is_cordova = lower == "config.xml" || lower.ends_with("/config.xml");
        if !is_capacitor && !is_cordova {
            continue;
        }
        let full = extracted.join(&entry.path);
        let Ok(meta) = std::fs::metadata(&full) else {
            continue;
        };
        if meta.len() > MAX_HYBRID_CONFIG_BYTES {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&full) else {
            continue;
        };
        analyzed += 1;
        if is_capacitor {
            findings.extend(analyze_capacitor_config(&text, &entry.path));
        } else if is_cordova {
            findings.extend(analyze_cordova_config_xml(&text, &entry.path));
        }
    }

    let ms = t0.elapsed().as_millis() as u64;
    if analyzed == 0 {
        FrameworkStageResult {
            health: skipped_health(
                ID,
                "not applicable (no capacitor.config.json or config.xml found)",
            ),
            findings: Vec::new(),
        }
    } else {
        FrameworkStageResult {
            health: ok_health(
                ID,
                format!(
                    "analyzed {analyzed} hybrid config file(s), {} finding(s)",
                    findings.len()
                ),
                ms,
                false,
            ),
            findings,
        }
    }
}

// ---------------------------------------------------------------------------
// Stage 3d helpers: deep-mode adapters (flowdroid, ghidra -> rizin fallback)
// ---------------------------------------------------------------------------

struct FlowdroidStageResult {
    health: StageHealth,
    taint_paths: Vec<TaintPath>,
    findings: Vec<Finding>,
}

struct NativeDeepStageResult {
    health: Vec<StageHealth>,
    findings: Vec<Finding>,
}

fn select_flagged_native_libs(
    native_libs: &[NativeLibInfo],
    findings: &[Finding],
    ctx: &AppContext,
) -> Vec<String> {
    let mut flagged = BTreeSet::new();
    let parsed_paths: BTreeSet<&str> = native_libs.iter().map(|l| l.path.as_str()).collect();
    for lib in native_libs {
        let missing_hardening = match &lib.checksec {
            Some(c) => {
                c.relro.eq_ignore_ascii_case("none")
                    || !c.nx
                    || !c.pie
                    || !c.stack_canary
                    || c.textrel
                    || c.rpath
            }
            None => true,
        };
        if missing_hardening {
            flagged.insert(lib.path.clone());
        }
    }

    // Also flag .so files in inventory that checksec could not parse (e.g. packed/obfuscated/stub ELF).
    for entry in &ctx.inventory {
        if entry.path.to_ascii_lowercase().ends_with(".so")
            && !parsed_paths.contains(entry.path.as_str())
        {
            flagged.insert(entry.path.clone());
        }
    }

    for f in findings {
        let rule_lower = f.rule_id.to_ascii_lowercase();
        let suspicious = rule_lower.contains("checksec")
            || rule_lower.contains("native")
            || rule_lower.contains("exec")
            || rule_lower.contains("crypto")
            || rule_lower.contains("suspicious")
            || f.tags.iter().any(|t| {
                let tl = t.to_ascii_lowercase();
                tl == "native" || tl == "checksec" || tl == "suspicious"
            });
        if !suspicious {
            continue;
        }
        for ev in &f.evidence {
            if ev.file.to_ascii_lowercase().ends_with(".so") {
                flagged.insert(ev.file.clone());
            }
        }
    }

    flagged.into_iter().collect()
}

fn deep_adapter_semaphore(semaphore: &Arc<Semaphore>, _effective_threads: usize) -> Arc<Semaphore> {
    // Always reuse the shared bounded semaphore so `--threads 1` strictly caps concurrency at 1.
    Arc::clone(semaphore)
}

async fn run_flowdroid_stage(
    tm: Option<&ToolManager>,
    ctx: &AppContext,
    options: &ScanOptions,
    semaphore: &Arc<Semaphore>,
    cache: Option<&DiskCache>,
    timeout: std::time::Duration,
) -> FlowdroidStageResult {
    const ID: &str = "flowdroid";
    if options.is_tool_skipped(ID) {
        return FlowdroidStageResult {
            health: skipped_health(ID, "skipped via --skip flag"),
            taint_paths: Vec::new(),
            findings: Vec::new(),
        };
    }
    if !FlowdroidAdapter::applies_deep(ctx, options.is_deep()) {
        return FlowdroidStageResult {
            health: skipped_health(ID, "not applicable for input format"),
            taint_paths: Vec::new(),
            findings: Vec::new(),
        };
    }

    let Some(tm) = tm else {
        return FlowdroidStageResult {
            health: degraded_health(
                ID,
                "tool manager unavailable",
                Some(format!("starcy tools install {ID}")),
                0,
            ),
            taint_paths: Vec::new(),
            findings: Vec::new(),
        };
    };

    let jar_path = match tm.locate(ID) {
        Ok(p) => p,
        Err(err) => {
            debug!(tool = ID, error = %err, "flowdroid unavailable; degrading");
            return FlowdroidStageResult {
                health: degraded_health(ID, err.to_string(), install_hint(tm, ID), 0),
                taint_paths: Vec::new(),
                findings: Vec::new(),
            };
        }
    };

    let effective_threads = options.effective_threads();
    let sem = deep_adapter_semaphore(semaphore, effective_threads);
    let flowdroid_timeout = timeout.max(options.config.timeout_for_tool(ID));

    let adapter = FlowdroidAdapter::deep(sem, cache.cloned())
        .with_jar_path(jar_path)
        .with_timeout(flowdroid_timeout);
    let tool_wd = Workdir::new(ctx.workdir.join(ID), ID);
    let _ = std::fs::create_dir_all(&tool_wd.root);

    let res = adapter.run(ctx, &tool_wd).await;
    let hint = install_hint(tm, ID);
    let health = health_from_result(ID, &res, hint.as_deref());
    match res {
        Ok(raw) => {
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
                payload = raw.stdout.clone();
            }
            let taint_paths = parse_flowdroid_output(&payload).unwrap_or_default();
            let findings = adapter.normalize(raw);
            FlowdroidStageResult {
                health,
                taint_paths,
                findings,
            }
        }
        Err(_) => FlowdroidStageResult {
            health,
            taint_paths: Vec::new(),
            findings: Vec::new(),
        },
    }
}

async fn run_ghidra_or_rizin_stage(
    tm: Option<&ToolManager>,
    ctx: &AppContext,
    flagged_libs: &[String],
    options: &ScanOptions,
    semaphore: &Arc<Semaphore>,
    cache: Option<&DiskCache>,
    timeout: std::time::Duration,
) -> NativeDeepStageResult {
    const GHIDRA_ID: &str = "ghidra";
    const RIZIN_ID: &str = "rizin";

    if flagged_libs.is_empty() {
        return NativeDeepStageResult {
            health: vec![
                skipped_health(
                    GHIDRA_ID,
                    "no flagged .so libraries requiring deep native analysis",
                ),
                skipped_health(RIZIN_ID, "not needed (no flagged .so libraries)"),
            ],
            findings: Vec::new(),
        };
    }

    let mut health = Vec::new();
    let mut findings = Vec::new();
    let mut ghidra_succeeded = false;

    let effective_threads = options.effective_threads();
    let sem = deep_adapter_semaphore(semaphore, effective_threads);

    if options.is_tool_skipped(GHIDRA_ID) {
        health.push(skipped_health(GHIDRA_ID, "skipped via --skip flag"));
    } else if !GhidraAdapter::applies_deep(ctx, options.is_deep(), flagged_libs) {
        health.push(skipped_health(
            GHIDRA_ID,
            "not applicable (no target .so libraries)",
        ));
    } else if let Some(tm) = tm {
        match tm.locate(GHIDRA_ID) {
            Ok(binary) => {
                let script_path = find_starcy_root()
                    .join("sidecars")
                    .join("ghidra")
                    .join("StarcyExport.java");
                let ghidra_timeout = timeout.max(options.config.timeout_for_tool(GHIDRA_ID));
                let mut adapter = GhidraAdapter::deep(Arc::clone(&sem), cache.cloned())
                    .with_binary(binary)
                    .with_flagged_libs(flagged_libs.to_vec())
                    .with_timeout(ghidra_timeout);
                if script_path.is_file() {
                    adapter = adapter.with_script_path(script_path);
                }
                let tool_wd = Workdir::new(ctx.workdir.join(GHIDRA_ID), GHIDRA_ID);
                let _ = std::fs::create_dir_all(&tool_wd.root);
                let res = adapter.run(ctx, &tool_wd).await;
                let hint = install_hint(tm, GHIDRA_ID);
                match res {
                    Ok(raw) if raw.exit_code == Some(0) => {
                        ghidra_succeeded = true;
                        let h = health_from_result(GHIDRA_ID, &Ok(raw.clone()), hint.as_deref());
                        health.push(h);
                        findings.extend(adapter.normalize(raw));
                    }
                    Ok(raw) => {
                        health.push(health_from_result(GHIDRA_ID, &Ok(raw), hint.as_deref()));
                    }
                    Err(err) => {
                        health.push(degraded_health(
                            GHIDRA_ID,
                            format!("ghidra failed ({err}); falling back to rizin"),
                            hint,
                            0,
                        ));
                    }
                }
            }
            Err(err) => {
                health.push(degraded_health(
                    GHIDRA_ID,
                    format!("ghidra unavailable ({err}); falling back to rizin"),
                    install_hint(tm, GHIDRA_ID),
                    0,
                ));
            }
        }
    } else {
        health.push(degraded_health(
            GHIDRA_ID,
            "tool manager unavailable; falling back to rizin",
            Some(format!("starcy tools install {GHIDRA_ID}")),
            0,
        ));
    }

    if ghidra_succeeded {
        health.push(skipped_health(RIZIN_ID, "not needed (ghidra succeeded)"));
    } else if options.is_tool_skipped(RIZIN_ID) {
        health.push(skipped_health(RIZIN_ID, "skipped via --skip flag"));
    } else if !RizinAdapter::applies_deep(ctx, options.is_deep(), flagged_libs) {
        health.push(skipped_health(
            RIZIN_ID,
            "not applicable (no target .so libraries)",
        ));
    } else if let Some(tm) = tm {
        match tm.locate("rz-bin").or_else(|_| tm.locate(RIZIN_ID)) {
            Ok(binary) => {
                let adapter = RizinAdapter::deep(sem, cache.cloned())
                    .with_binary(binary)
                    .with_flagged_libs(flagged_libs.to_vec())
                    .with_timeout(timeout);
                let tool_wd = Workdir::new(ctx.workdir.join(RIZIN_ID), RIZIN_ID);
                let _ = std::fs::create_dir_all(&tool_wd.root);
                let res = adapter.run(ctx, &tool_wd).await;
                let hint = install_hint(tm, RIZIN_ID);
                health.push(health_from_result(RIZIN_ID, &res, hint.as_deref()));
                if let Ok(raw) = res {
                    findings.extend(adapter.normalize(raw));
                }
            }
            Err(err) => {
                health.push(degraded_health(
                    RIZIN_ID,
                    format!("rizin fallback unavailable: {err}"),
                    install_hint(tm, RIZIN_ID),
                    0,
                ));
            }
        }
    } else {
        health.push(degraded_health(
            RIZIN_ID,
            "tool manager unavailable for rizin fallback",
            Some(format!("starcy tools install {RIZIN_ID}")),
            0,
        ));
    }

    NativeDeepStageResult { health, findings }
}

#[cfg(test)]
mod path_sanitization_tests {
    use super::*;

    #[test]
    fn sanitize_single_path_strips_local_prefixes_and_normalizes_slashes() {
        assert_eq!(
            sanitize_single_path(
                r"C:\Users\alice\scans\work\extracted\lib\arm64-v8a\libapp.so",
                "",
                r"C:/Users/alice/scans/work/extracted",
                r"C:/Users/alice/app.apk",
            ),
            "lib/arm64-v8a/libapp.so"
        );
        assert_eq!(
            sanitize_single_path(
                r"C:\Users\alice\repo\.starcy-work\app-abc123\jadx\sources\com\example\Main.java",
                r"C:/Users/alice/repo/.starcy-work/app-abc123",
                r"C:/Users/alice/repo/.starcy-work/app-abc123/extracted",
                r"C:/Users/alice/app.apk",
            ),
            "jadx/sources/com/example/Main.java"
        );
        assert_eq!(
            sanitize_single_path(
                r"C:\Users\bob\Downloads\sample.apk",
                "",
                "",
                r"C:/Users/bob/Downloads/sample.apk",
            ),
            "sample.apk"
        );
        assert_eq!(
            sanitize_single_path("/home/charlie/work/classes.dex", "", "", ""),
            "work/classes.dex"
        );
        assert_eq!(
            sanitize_single_path("/Users/dave/proj/AndroidManifest.xml", "", "", ""),
            "proj/AndroidManifest.xml"
        );
    }
}
