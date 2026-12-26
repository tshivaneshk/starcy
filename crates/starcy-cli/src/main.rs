//! CLI entrypoint for Starcy.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};
use indicatif::{ProgressBar, ProgressStyle};
use starcy_core::{
    compute_diff, compute_diff_details, load_report_from_scan_dir, render_html_with_diff,
    run_stage0_stage1, write_diff_details_json, write_diff_json, ScanOptions, ScanProfile,
    StarcyConfig,
};
use starcy_intel::{FeedStatus, IntelCache, IntelClients, IntelEngine};
use starcy_model::{CacheMode, Severity, StageStatus};
use starcy_native::{test_rules_fixtures, RulesEngine};
use starcy_serve::{open_in_jadx, register_starcy_protocol, serve_scan_dir, StarcyUri};
use starcy_toolmgr::{InstallAction, ToolManager, ToolStatus};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "starcy",
    version,
    about = "Android static security analysis engine (Stages 0-7)"
)]
struct Cli {
    /// Print version and protocol capability JSON and exit.
    #[arg(long)]
    version_json: bool,
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Scan an Android artifact (.apk, .aab, .xapk, .apks, .dex, .jar).
    Scan(Box<ScanArgs>),
    /// Start local read-only report viewer server (127.0.0.1 only).
    Serve(ServeArgs),
    /// Open a generated scan report in the browser.
    Open(OpenArgs),
    /// Diff two scan report directories.
    Diff(DiffArgs),
    /// Manage external analysis tools and runtime prerequisites.
    Tools(ToolsArgs),
    /// Manage live vulnerability intelligence cache (OSV/NVD/KEV/EPSS).
    Intel(IntelArgs),
    /// Validate or list detection rules.
    Rules(RulesArgs),
    /// Register the starcy:// protocol handler for deep links.
    RegisterProtocol,
    /// Check Java, Python, and external tools for a scan profile.
    Doctor(DoctorArgs),
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ProfileArg {
    Fast,
    Quick,
    Standard,
    Deep,
}

impl From<ProfileArg> for ScanProfile {
    fn from(value: ProfileArg) -> Self {
        match value {
            ProfileArg::Fast => Self::Fast,
            ProfileArg::Quick => Self::Quick,
            ProfileArg::Standard => Self::Standard,
            ProfileArg::Deep => Self::Deep,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum FailOnArg {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl From<FailOnArg> for Severity {
    fn from(value: FailOnArg) -> Self {
        match value {
            FailOnArg::Critical => Self::Critical,
            FailOnArg::High => Self::High,
            FailOnArg::Medium => Self::Medium,
            FailOnArg::Low => Self::Low,
            FailOnArg::Info => Self::Info,
        }
    }
}

#[derive(Debug, Args)]
struct ScanArgs {
    /// Input artifact path (.apk, .aab, .xapk, .apks, .dex, .jar, or split APK directory).
    file: PathBuf,
    /// Optional explicit multi-APK split set (`--apk-set base.apk split_*.apk`).
    #[arg(long = "apk-set", num_args = 1..)]
    apk_set: Vec<PathBuf>,
    /// Output directory for report.json and extracted workspace.
    #[arg(short, long, default_value = "starcy-out")]
    out: PathBuf,
    /// Analysis profile.
    #[arg(long, value_enum, default_value_t = ProfileArg::Standard)]
    profile: ProfileArg,
    /// Comma-separated stage allow-list (e.g., stage0,stage1).
    #[arg(long, value_delimiter = ',')]
    only: Vec<String>,
    /// Comma-separated tool IDs to skip (e.g., apkid,apksigner).
    #[arg(long, value_delimiter = ',')]
    skip: Vec<String>,
    /// Maximum concurrent tool executions.
    #[arg(long)]
    threads: Option<usize>,
    /// Optional JVM max heap cap in MB for Java decompilers (e.g. 1536).
    #[arg(long)]
    jvm_xmx_mb: Option<u32>,
    /// Emit Graphviz call_graph.svg even in fast profile.
    #[arg(long)]
    emit_callgraph_svg: bool,
    /// Emit structured NDJSON progress events on stdout (suppresses spinner).
    #[arg(long)]
    json_progress: bool,
    /// Optional path to starcy.toml configuration file.
    #[arg(long)]
    config: Option<PathBuf>,
    /// Disable network access (used by Stage 5 intel in later milestones).
    #[arg(long)]
    offline: bool,
    /// Force refresh of vulnerability intelligence cache.
    #[arg(long)]
    refresh_intel: bool,
    /// Enable deep analysis profile (shorthand for --profile deep).
    #[arg(long)]
    deep: bool,
    /// Optional baseline scan directory for diffing (later milestone).
    #[arg(long)]
    baseline: Option<PathBuf>,
    /// Comma-separated output formats (json,sarif,cdx,html,pdf).
    #[arg(long, value_delimiter = ',', default_value = "json,sarif,cdx,html")]
    format: Vec<String>,
    /// Exit non-zero if any finding meets or exceeds this severity.
    #[arg(long, value_enum)]
    fail_on: Option<FailOnArg>,
    /// Suppress non-error stdout and progress output (for CI).
    #[arg(short, long)]
    quiet: bool,
    /// Delete extracted workspace cache after scan finishes.
    #[arg(long, conflicts_with = "keep_cache")]
    clean_cache: bool,
    /// Keep extracted workspace cache after scan finishes.
    #[arg(long, conflicts_with = "clean_cache")]
    keep_cache: bool,
    /// Override a tool executable path (repeatable: --tool-path NAME=PATH).
    #[arg(long = "tool-path", value_name = "NAME=PATH")]
    tool_paths: Vec<String>,
    /// Override path to the Blutter tool executable.
    #[arg(long = "blutter-path", value_name = "PATH")]
    blutter_path: Option<PathBuf>,
    /// GitHub token for authenticated API requests (e.g. GHSA/release lookups).
    #[arg(long = "github-token", env = "GITHUB_TOKEN")]
    github_token: Option<String>,
    /// Append a timestamp to the `<app>` output subfolder instead of overwriting `out/<app>`.
    #[arg(long)]
    timestamp_dir: bool,
    /// Write outputs directly into `--out` (deprecated; overwriting `<out>/<app>` is now default).
    #[arg(long, hide = true)]
    no_timestamp_dir: bool,
}

#[derive(Debug, Args)]
struct ServeArgs {
    /// Scan output directory to serve.
    #[arg(default_value = "starcy-out")]
    dir: PathBuf,
    /// Loopback port.
    #[arg(long, default_value_t = 8787)]
    port: u16,
}

#[derive(Debug, Args)]
struct OpenArgs {
    /// Scan output directory or `starcy://open?scan=...&class=...&line=...` URI.
    #[arg(default_value = "starcy-out")]
    target: String,
    /// Fully qualified class name to open in JADX.
    #[arg(long)]
    class: Option<String>,
    /// Optional 1-based line number to navigate to in JADX.
    #[arg(long)]
    line: Option<u32>,
}

#[derive(Debug, Args)]
struct DiffArgs {
    /// Baseline scan directory.
    old_dir: PathBuf,
    /// Current scan directory.
    new_dir: PathBuf,
    /// Emit machine-readable deterministic JSON output.
    #[arg(long)]
    json: bool,
    /// Optional path to write the diff JSON output.
    #[arg(short, long)]
    out: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct DoctorArgs {
    /// Optional path to tools.lock.toml.
    #[arg(long)]
    lockfile: Option<PathBuf>,
    /// Optional local tools/ directory.
    #[arg(long)]
    tools_dir: Option<PathBuf>,
    /// Scan profile to validate required tools against.
    #[arg(long, value_enum, default_value_t = ProfileArg::Standard)]
    profile: ProfileArg,
    /// Emit machine-readable JSON output.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct ToolsArgs {
    /// Optional path to tools.lock.toml.
    #[arg(long, global = true)]
    lockfile: Option<PathBuf>,
    /// Optional local tools/ directory.
    #[arg(long, global = true)]
    tools_dir: Option<PathBuf>,
    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    action: ToolsAction,
}

#[derive(Debug, Subcommand)]
enum ToolsAction {
    /// List all declared tools and their discovery/verification status.
    List,
    /// Check Java 17+, Python 3.10+, and all declared tools with fix commands.
    Doctor,
    /// Install requested tools (or all tools if none specified).
    Install {
        /// Tool IDs to install.
        tools: Vec<String>,
    },
    /// Check/update requested tools (or all tools if none specified).
    Update {
        /// Tool IDs to update.
        tools: Vec<String>,
    },
}

#[derive(Debug, Args)]
struct IntelArgs {
    /// Optional path to the SQLite intelligence cache DB (defaults to `~/.starcy/intel.db`).
    #[arg(long, global = true)]
    db: Option<PathBuf>,
    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    action: IntelAction,
}

#[derive(Debug, Subcommand)]
enum IntelAction {
    /// Show cache DB path, feed timestamps, entry counts, and TTL status.
    Status,
    /// Fetch and update vulnerability intelligence feeds (CISA KEV).
    Update {
        /// Force refresh even when cached feeds are still within TTL.
        #[arg(long)]
        force: bool,
    },
}

#[derive(Debug, Args)]
struct RulesArgs {
    /// Optional rules directory override (defaults to `rules/starcy`).
    #[arg(long, global = true)]
    dir: Option<PathBuf>,
    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    action: RulesAction,
}

#[derive(Debug, Subcommand)]
enum RulesAction {
    /// List all loaded native YAML rules.
    List,
    /// Run positive and negative fixture assertions for rules.
    Test,
    /// Validate a YAML rule file and copy it into the rules directory.
    Add {
        /// Path to the YAML rule file to validate and add.
        file: PathBuf,
    },
}

fn init_tracing(quiet: bool) {
    let default_level = if quiet { "error" } else { "info" };
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_level));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_writer(std::io::stderr)
        .try_init();
}

/// Puts `tools/jadx/bin` on `PATH` so tools that call `jadx` themselves can find it.
fn add_bundled_jadx_to_path() {
    let bin = starcy_core::find_starcy_root()
        .join("tools")
        .join("jadx")
        .join("bin");
    if !bin.is_dir() {
        return;
    }
    let old = std::env::var_os("PATH").unwrap_or_default();
    let dirs = std::iter::once(bin).chain(std::env::split_paths(&old));
    if let Ok(joined) = std::env::join_paths(dirs) {
        std::env::set_var("PATH", joined);
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    add_bundled_jadx_to_path();
    let cli = Cli::parse();
    if cli.version_json {
        println!(
            "{{\"name\":\"starcy\",\"version\":\"{}\",\"protocol_version\":1,\"profiles\":[\"fast\",\"quick\",\"standard\",\"deep\"]}}",
            env!("CARGO_PKG_VERSION")
        );
        return ExitCode::SUCCESS;
    }
    let quiet =
        matches!(&cli.command, Some(Commands::Scan(args)) if args.quiet || args.json_progress);
    init_tracing(quiet);

    match run(cli).await {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<ExitCode> {
    let Some(command) = cli.command else {
        eprintln!("error: a subcommand is required (try `starcy --help`)");
        return Ok(ExitCode::FAILURE);
    };
    match command {
        Commands::Scan(args) => run_scan(*args).await,
        Commands::Tools(args) => run_tools(args),
        Commands::Serve(args) => run_serve(args).await,
        Commands::Open(args) => run_open(args),
        Commands::Diff(args) => run_diff(args),
        Commands::Intel(args) => run_intel(args).await,
        Commands::Rules(args) => run_rules(args),
        Commands::RegisterProtocol => run_register_protocol(),
        Commands::Doctor(args) => {
            let profile_name = match args.profile {
                ProfileArg::Fast => "fast",
                ProfileArg::Quick => "quick",
                ProfileArg::Standard => "standard",
                ProfileArg::Deep => "deep",
            };
            run_doctor(
                args.lockfile.as_deref(),
                args.tools_dir.as_deref(),
                Some(profile_name),
                args.json,
            )
        }
    }
}

fn sanitize_folder_segment(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches(|c| matches!(c, '_' | '.'));
    if trimmed.is_empty() {
        "app".to_string()
    } else {
        trimmed.to_string()
    }
}

fn resolve_scan_output_dir(
    base_out: &std::path::Path,
    input_file: &std::path::Path,
    use_timestamp_dir: bool,
    flat_out_dir: bool,
) -> PathBuf {
    if flat_out_dir {
        return base_out.to_path_buf();
    }
    let stem = input_file
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("app");
    let app_name = sanitize_folder_segment(stem);
    if use_timestamp_dir {
        let ts = chrono::Local::now().format("%Y-%m-%d_%H%M%S");
        base_out.join(format!("{app_name}_{ts}"))
    } else {
        base_out.join(app_name)
    }
}

async fn run_scan(args: ScanArgs) -> Result<ExitCode> {
    let default_cfg_path = starcy_core::find_starcy_root().join("starcy.toml");
    let cfg_path = args.config.as_deref().or_else(|| {
        default_cfg_path
            .is_file()
            .then_some(default_cfg_path.as_path())
    });
    let config =
        StarcyConfig::load_optional(cfg_path).context("failed to load Starcy configuration")?;

    let run_out = std::path::absolute(resolve_scan_output_dir(
        &args.out,
        &args.file,
        args.timestamp_dir,
        args.no_timestamp_dir,
    ))?;
    let mut options = ScanOptions::new(args.file.clone(), run_out.clone());
    options.input_paths = args.apk_set.clone();
    options.jvm_xmx_mb = args.jvm_xmx_mb;
    options.emit_callgraph_svg = args.emit_callgraph_svg;
    options.json_progress = args.json_progress;
    options.profile = if args.deep {
        ScanProfile::Deep
    } else {
        args.profile.into()
    };
    options.only_stages = args
        .only
        .into_iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect::<BTreeSet<_>>();
    options.skip_tools = args
        .skip
        .into_iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect::<BTreeSet<_>>();
    options.threads_override = args.threads;
    options.config = config;
    options.offline = args.offline;
    options.refresh_intel = args.refresh_intel;
    options.cache_mode = if args.clean_cache {
        CacheMode::CleanCache
    } else if args.keep_cache {
        CacheMode::KeepCache
    } else {
        CacheMode::AutoClean
    };
    for raw in args.tool_paths {
        let Some((name, path)) = raw.split_once('=') else {
            anyhow::bail!("invalid --tool-path '{raw}' (expected NAME=PATH)");
        };
        let key = name.trim().to_ascii_lowercase();
        let val = path.trim();
        if key.is_empty() || val.is_empty() {
            anyhow::bail!("invalid --tool-path '{raw}' (expected non-empty NAME=PATH)");
        }
        options.tool_overrides.insert(key, PathBuf::from(val));
    }
    if let Some(blutter) = args.blutter_path {
        options
            .tool_overrides
            .insert("blutter".to_string(), blutter);
    }
    options.github_token = args.github_token;
    let mut normalized_formats = Vec::new();
    for raw in &args.format {
        let fmt = raw.trim().to_ascii_lowercase();
        if fmt.is_empty() {
            continue;
        }
        match fmt.as_str() {
            "json" | "sarif" | "cdx" | "cyclonedx" | "html" | "pdf" => {
                normalized_formats.push(fmt);
            }
            other => {
                anyhow::bail!(
                    "unsupported --format '{other}' (expected comma-separated list of json,sarif,cdx,html,pdf)"
                );
            }
        }
    }
    options.output_formats = normalized_formats;
    options.write_report = true;

    let baseline_report = match args.baseline.as_deref() {
        Some(baseline_dir) => {
            let loaded = load_report_from_scan_dir(baseline_dir).with_context(|| {
                format!(
                    "failed to load baseline report from {}",
                    baseline_dir.join("report.json").display()
                )
            })?;
            Some(loaded)
        }
        None => None,
    };

    let spinner = if args.quiet || args.json_progress {
        ProgressBar::hidden()
    } else {
        let pb = ProgressBar::new_spinner();
        if let Ok(style) = ProgressStyle::with_template("{spinner:.cyan} {msg}") {
            pb.set_style(style);
        }
        pb.enable_steady_tick(Duration::from_millis(80));
        pb.set_message(format!("Scanning {}...", args.file.display()));
        pb
    };

    if args.json_progress {
        println!(
            "{}",
            serde_json::json!({
                "event": "scan_started",
                "input": args.file.display().to_string(),
                "profile": format!("{:?}", options.profile).to_ascii_lowercase(),
                "splits": options.input_paths.len().max(1),
            })
        );
    }

    let output = run_stage0_stage1(&options).await.context("scan failed")?;

    if !args.json_progress {
        spinner.finish_with_message("Scan complete");
    }

    let report = &output.report;
    if args.json_progress {
        println!(
            "{}",
            serde_json::json!({
                "event": "scan_completed",
                "report_json": output.report_path.as_ref().map(|p| p.display().to_string()),
                "findings": report.findings.len(),
                "score": report.score.score,
                "grade": report.score.grade,
                "low_confidence": report.score.low_confidence,
                "splits": report.splits.len(),
            })
        );
        if let Some(threshold) = args.fail_on {
            if report
                .findings
                .iter()
                .any(|f| f.severity.rank() >= Severity::from(threshold).rank())
            {
                return Ok(ExitCode::from(2));
            }
        }
        return Ok(ExitCode::SUCCESS);
    }
    let mut written_outputs = output.written_outputs.clone();
    let mut diff_summary = None;
    if let Some(ref baseline) = baseline_report {
        let diff = compute_diff(baseline, report);
        let diff_path = run_out.join("diff.json");
        write_diff_json(&diff, &diff_path)
            .with_context(|| format!("failed to write {}", diff_path.display()))?;
        written_outputs.push(diff_path);

        if options.output_formats.iter().any(|f| f == "html") {
            let html = render_html_with_diff(report, Some(&diff))
                .context("failed to render HTML report with diff view")?;
            let html_path = run_out.join("report.html");
            std::fs::write(&html_path, html)
                .with_context(|| format!("failed to write {}", html_path.display()))?;
            if !written_outputs.contains(&html_path) {
                written_outputs.push(html_path);
            }
        }
        diff_summary = Some(diff);
    }
    if !args.quiet {
        println!(
            "Input:    {} ({} bytes)",
            report.input_file, report.hashes.size_bytes
        );
        println!("SHA-256:  {}", report.hashes.sha256);
        if !report.metadata.package_name.is_empty() {
            println!(
                "Package:  {} (version={} minSdk={} targetSdk={})",
                report.metadata.package_name,
                report.metadata.version_name.as_deref().unwrap_or("?"),
                report
                    .metadata
                    .min_sdk
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "?".to_string()),
                report
                    .metadata
                    .target_sdk
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "?".to_string()),
            );
        }
        println!("Output:   {}", run_out.display());
        if report.score.low_confidence {
            let cov_pct = report
                .score
                .coverage
                .as_ref()
                .map(|c| c.stage_coverage_pct)
                .unwrap_or(0.0);
            println!("Score:    Withheld - Insufficient coverage ({cov_pct:.1}% stages ok)");
        } else {
            println!(
                "Score:    {:.1}/100 ({})",
                report.score.score, report.score.grade
            );
        }
        println!("Findings: {}", report.findings.len());
        for h in &report.stage_health {
            let status = match h.status {
                StageStatus::Ok => "ok",
                StageStatus::Degraded => "degraded",
                StageStatus::Skipped => "skipped",
                StageStatus::Failed => "failed",
            };
            match h.fix_command.as_deref() {
                Some(fix) if !h.message.contains("fix:") => {
                    println!("  [{status:>8}] {}: {} (fix: {fix})", h.stage, h.message);
                }
                _ => {
                    println!("  [{status:>8}] {}: {}", h.stage, h.message);
                }
            }
        }
        if let Some(ref diff) = diff_summary {
            let delta = diff.current_score - diff.baseline_score;
            let sign = if delta >= 0.0 { "+" } else { "" };
            println!(
                "Diff:     new={} fixed={} unchanged={} (score delta: {sign}{delta:.1})",
                diff.new_findings.len(),
                diff.fixed_findings.len(),
                diff.unchanged_findings.len()
            );
        }
        for path in &written_outputs {
            println!("Output:   {}", path.display());
        }
    }

    if let Some(threshold) = args.fail_on {
        let min_sev: Severity = threshold.into();
        if report.findings.iter().any(|f| f.severity >= min_sev) {
            eprintln!("scan exceeded --fail-on threshold ({threshold:?})");
            return Ok(ExitCode::from(2));
        }
    }

    Ok(ExitCode::SUCCESS)
}

fn run_diff(args: DiffArgs) -> Result<ExitCode> {
    let old_report = load_report_from_scan_dir(&args.old_dir).with_context(|| {
        format!(
            "failed to load baseline report from {}",
            args.old_dir.join("report.json").display()
        )
    })?;
    let new_report = load_report_from_scan_dir(&args.new_dir).with_context(|| {
        format!(
            "failed to load current report from {}",
            args.new_dir.join("report.json").display()
        )
    })?;

    let details = compute_diff_details(&old_report, &new_report);

    if let Some(ref out_path) = args.out {
        write_diff_details_json(&details, out_path)
            .with_context(|| format!("failed to write diff output to {}", out_path.display()))?;
    }

    if args.json {
        let json =
            serde_json::to_string_pretty(&details).context("failed to serialize diff report")?;
        println!("{json}");
    } else {
        let sign = if details.score_delta >= 0.0 { "+" } else { "" };
        println!(
            "Baseline: {} (score {:.1})",
            details.diff.baseline_sha256, details.diff.baseline_score
        );
        println!(
            "Current:  {} (score {:.1})",
            details.diff.current_sha256, details.diff.current_score
        );
        println!("Score delta: {sign}{:.1}", details.score_delta);
        println!(
            "Findings: new={} fixed={} unchanged={}",
            details.diff.new_findings.len(),
            details.diff.fixed_findings.len(),
            details.diff.unchanged_findings.len()
        );
        if !details.added_components.is_empty()
            || !details.removed_components.is_empty()
            || !details.changed_components.is_empty()
        {
            println!(
                "Components: added={} removed={} changed={}",
                details.added_components.len(),
                details.removed_components.len(),
                details.changed_components.len()
            );
        }
        if !details.added_cves.is_empty() || !details.removed_cves.is_empty() {
            println!(
                "CVEs: added={} removed={}",
                details.added_cves.len(),
                details.removed_cves.len()
            );
        }
        if let Some(ref out_path) = args.out {
            println!("Output:   {}", out_path.display());
        }
    }

    Ok(ExitCode::SUCCESS)
}

fn run_tools(args: ToolsArgs) -> Result<ExitCode> {
    let tm = ToolManager::load(args.lockfile.as_deref(), args.tools_dir.as_deref())
        .context("failed to initialize ToolManager")?;

    match args.action {
        ToolsAction::List => {
            let list = tm.list();
            if args.json {
                println!("{}", serde_json::to_string_pretty(&list)?);
            } else {
                for tool in list {
                    let status = match tool.status {
                        ToolStatus::Found => "FOUND",
                        ToolStatus::Missing => "MISSING",
                        ToolStatus::VerificationFailed => "BAD_HASH",
                    };
                    let loc = tool
                        .path
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| "-".to_string());
                    println!(
                        "{:<14} {:<9} {:<10} {}",
                        tool.id, status, tool.expected_version, loc
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        ToolsAction::Doctor => run_doctor(
            args.lockfile.as_deref(),
            args.tools_dir.as_deref(),
            None,
            args.json,
        ),
        ToolsAction::Install { tools } => {
            let report = tm.install(&tools);
            if args.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                for item in report.items {
                    let tag = match item.action {
                        InstallAction::Installed => "INSTALLED",
                        InstallAction::AlreadyPresent => "PRESENT",
                        InstallAction::SkippedUnpinned => "SKIPPED",
                        InstallAction::Failed => "FAILED",
                    };
                    println!("  [{tag:>9}] {}: {}", item.tool, item.message);
                    if let Some(fix) = item.fix_command {
                        println!("              fix: {fix}");
                    }
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        ToolsAction::Update { tools } => {
            let report = tm.update(&tools);
            if args.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                for item in report.items {
                    let tag = match item.action {
                        InstallAction::Installed => "UPDATED",
                        InstallAction::AlreadyPresent => "PRESENT",
                        InstallAction::SkippedUnpinned => "SKIPPED",
                        InstallAction::Failed => "FAILED",
                    };
                    println!("  [{tag:>9}] {}: {}", item.tool, item.message);
                    if let Some(fix) = item.fix_command {
                        println!("              fix: {fix}");
                    }
                }
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn run_doctor(
    lockfile: Option<&std::path::Path>,
    tools_dir: Option<&std::path::Path>,
    profile: Option<&str>,
    json: bool,
) -> Result<ExitCode> {
    let tm = ToolManager::load(lockfile, tools_dir).context("failed to initialize ToolManager")?;
    let doctor = match profile {
        Some(p) => tm.doctor_for_profile(Some(p)),
        None => tm.doctor(),
    };
    if json {
        println!("{}", serde_json::to_string_pretty(&doctor)?);
    } else {
        println!("Runtimes:");
        for rt in &doctor.runtimes {
            let state = if rt.satisfied { "OK" } else { "MISSING" };
            let ver = rt.version.as_deref().unwrap_or("-");
            let loc = rt
                .path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "-".to_string());
            println!(
                "  [{state:>7}] {} ({}, requires {}) {}",
                rt.name, ver, rt.required, loc
            );
            if !rt.satisfied {
                if let Some(ref fix) = rt.fix_command {
                    println!("            fix: {fix}");
                }
            }
        }
        println!(
            "\nTools ({}/{} found, {} usable):",
            doctor.summary.found, doctor.summary.total_tools, doctor.summary.usable
        );
        for tool in &doctor.tools {
            let state = match tool.status {
                ToolStatus::Found if tool.usable => "OK",
                ToolStatus::Found => "UNUSABLE",
                ToolStatus::Missing => "MISSING",
                ToolStatus::VerificationFailed => "BAD_HASH",
            };
            let loc = tool
                .path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "-".to_string());
            let tier = tool
                .resolution_tier
                .map(|t| format!("{t:?}"))
                .unwrap_or_else(|| "-".to_string());
            let aliases = if tool.aliases_checked.is_empty() {
                "-".to_string()
            } else {
                tool.aliases_checked.join(",")
            };
            let runnable = if tool.usable { "yes" } else { "no" };
            println!(
                "  [{state:>8}] {:<14} path={} tier={} runnable={} aliases=[{}]",
                tool.id, loc, tier, runnable, aliases
            );
            if !tool.usable {
                if let Some(ref probe) = tool.probe_output {
                    println!("             probe: {probe}");
                }
                if let Some(ref fix) = tool.fix_command {
                    println!("             fix: {fix}");
                }
            }
        }
    }
    let ok = if doctor.profile.is_some() {
        doctor.is_healthy_for_profile()
    } else {
        doctor.is_healthy()
    };
    if ok {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::from(1))
    }
}

fn run_rules(args: RulesArgs) -> Result<ExitCode> {
    let rules_dir = args
        .dir
        .unwrap_or_else(|| starcy_core::find_starcy_root().join("rules/starcy"));

    match args.action {
        RulesAction::List => {
            let engine = RulesEngine::from_dir(&rules_dir).with_context(|| {
                format!("failed to load native rules from {}", rules_dir.display())
            })?;
            let summaries = engine.summaries();
            if args.json {
                println!("{}", serde_json::to_string_pretty(&summaries)?);
            } else if summaries.is_empty() {
                println!("No rules found in {}", rules_dir.display());
            } else {
                for s in &summaries {
                    let langs = if s.languages.is_empty() {
                        "*".to_string()
                    } else {
                        s.languages.join(",")
                    };
                    println!(
                        "{:<38} {:<8} {:<14} {:<14} {}",
                        s.id,
                        format!("{:?}", s.severity).to_ascii_lowercase(),
                        format!("{:?}", s.category).to_ascii_lowercase(),
                        langs,
                        s.title
                    );
                }
                println!("\nTotal rules: {}", summaries.len());
            }
            Ok(ExitCode::SUCCESS)
        }
        RulesAction::Test => {
            let report = test_rules_fixtures(&rules_dir).with_context(|| {
                format!("failed to execute rule fixtures in {}", rules_dir.display())
            })?;
            if args.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                for res in &report.results {
                    let tag = if res.passed { "PASS" } else { "FAIL" };
                    println!(
                        "  [{tag}] {:<36} {} — {}",
                        res.rule_id, res.fixture_path, res.message
                    );
                }
                println!(
                    "\nRules: {} | Fixtures: {} ({} passed, {} failed)",
                    report.total_rules, report.total_fixtures, report.passed, report.failed
                );
            }
            if report.all_passed() {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(1))
            }
        }
        RulesAction::Add { file } => {
            if !file.is_file() {
                anyhow::bail!("rule file not found: {}", file.display());
            }
            let content = std::fs::read_to_string(&file)
                .with_context(|| format!("failed to read rule file {}", file.display()))?;
            let origin = file
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| file.display().to_string());
            let engine = RulesEngine::from_yaml_str(&content, &origin)
                .with_context(|| format!("rule validation failed for {}", file.display()))?;
            if engine.rule_count() == 0 {
                anyhow::bail!("rule file {} contains zero rules", file.display());
            }
            let ext = file
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if ext != "yaml" && ext != "yml" {
                anyhow::bail!(
                    "rule file {} must have .yaml or .yml extension",
                    file.display()
                );
            }
            std::fs::create_dir_all(&rules_dir).with_context(|| {
                format!("failed to create rules directory {}", rules_dir.display())
            })?;
            let dest = rules_dir.join(&origin);
            std::fs::copy(&file, &dest).with_context(|| {
                format!(
                    "failed to copy rule file {} to {}",
                    file.display(),
                    dest.display()
                )
            })?;
            println!(
                "Added {} ({} rule(s)) to {}",
                origin,
                engine.rule_count(),
                dest.display()
            );
            Ok(ExitCode::SUCCESS)
        }
    }
}

async fn run_intel(args: IntelArgs) -> Result<ExitCode> {
    let engine = match args.db.as_deref() {
        Some(path) => {
            let cache = IntelCache::open(path)
                .with_context(|| format!("failed to open intel cache {}", path.display()))?;
            let clients =
                IntelClients::from_env().context("failed to initialize intel HTTP clients")?;
            IntelEngine::new(cache, clients)
        }
        None => IntelEngine::open_default().context("failed to open default intel engine")?,
    };

    match args.action {
        IntelAction::Status => {
            let status = engine
                .status()
                .context("failed to read intel cache status")?;
            if args.json {
                let json = serde_json::to_string_pretty(&status)
                    .context("failed to serialize intel status")?;
                println!("{json}");
            } else {
                println!("Intel Cache DB : {}", status.db_path);
                println!("Total entries  : {}", status.total_entries);
                print_feed_status(&status.kev);
                print_feed_status(&status.epss);
                print_feed_status(&status.osv);
                print_feed_status(&status.nvd);
                print_feed_status(&status.ghsa);
            }
            Ok(ExitCode::SUCCESS)
        }
        IntelAction::Update { force } => {
            let summary = engine
                .update_feeds(force)
                .await
                .context("failed to update vulnerability intelligence feeds")?;
            if args.json {
                let json = serde_json::to_string_pretty(&summary)
                    .context("failed to serialize intel update summary")?;
                println!("{json}");
            } else {
                let action = if summary.kev_updated {
                    "updated"
                } else {
                    "up-to-date"
                };
                println!(
                    "Intel Cache DB : {}\nKEV feed       : {} ({} entries)",
                    summary.status.db_path, action, summary.kev_entries
                );
                print_feed_status(&summary.status.kev);
                print_feed_status(&summary.status.epss);
                print_feed_status(&summary.status.osv);
                print_feed_status(&summary.status.nvd);
                print_feed_status(&summary.status.ghsa);
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn locate_jadx_gui() -> Option<PathBuf> {
    let tm = ToolManager::load(None, None).ok()?;
    if let Ok(path) = tm.locate("jadx-gui") {
        return Some(path);
    }
    if let Ok(jadx_path) = tm.locate("jadx") {
        if let Some(parent) = jadx_path.parent() {
            for candidate in ["jadx-gui.bat", "jadx-gui.exe", "jadx-gui"] {
                let p = parent.join(candidate);
                if p.is_file() {
                    return Some(p);
                }
            }
        }
    }
    None
}

async fn run_serve(args: ServeArgs) -> Result<ExitCode> {
    let jadx_gui_path = locate_jadx_gui();
    println!(
        "Serving {} at http://127.0.0.1:{}/",
        args.dir.display(),
        args.port
    );
    serve_scan_dir(args.dir, args.port, jadx_gui_path)
        .await
        .context("local report server failed")?;
    Ok(ExitCode::SUCCESS)
}

fn run_open(args: OpenArgs) -> Result<ExitCode> {
    let jadx_gui_path = locate_jadx_gui();

    if args.target.starts_with("starcy://") {
        let uri = StarcyUri::parse(&args.target).context("invalid starcy:// URI")?;
        let scan_dir = PathBuf::from(&uri.scan);
        let class = args.class.as_deref().unwrap_or(&uri.class);
        let line = args.line.or(uri.line);
        let res = open_in_jadx(&scan_dir, class, line, jadx_gui_path.as_deref())
            .context("failed to open target in JADX")?;
        print_open_result(&res);
        return Ok(ExitCode::SUCCESS);
    }

    let scan_dir = PathBuf::from(&args.target);
    if let Some(ref class) = args.class {
        let res = open_in_jadx(&scan_dir, class, args.line, jadx_gui_path.as_deref())
            .context("failed to open target in JADX")?;
        print_open_result(&res);
    } else {
        let report_html = scan_dir.join("report.html");
        if report_html.is_file() {
            println!("Report: {}", report_html.display());
        } else {
            println!("Scan dir: {}", scan_dir.display());
        }
        println!("Hint: pass --class <FQCN> [--line <N>] to open a class in JADX.");
    }
    Ok(ExitCode::SUCCESS)
}

fn print_open_result(res: &starcy_serve::OpenResult) {
    if res.launched {
        let mode = if res.used_direct_nav {
            "direct navigation"
        } else {
            "project fallback"
        };
        println!("Opened {} ({mode})", res.target_path.display());
    } else {
        println!("jadx-gui not found; target: {}", res.target_path.display());
    }
    if res.copied_to_clipboard {
        println!("Copied to clipboard: {}", res.clipboard_text);
    } else if !res.used_direct_nav {
        println!("Reference: {}", res.clipboard_text);
    }
}

fn run_register_protocol() -> Result<ExitCode> {
    let exe_path =
        std::env::current_exe().context("failed to determine current executable path")?;
    register_starcy_protocol(&exe_path).context("failed to register starcy:// protocol handler")?;
    println!(
        "Registered starcy:// protocol handler for {}",
        exe_path.display()
    );
    Ok(ExitCode::SUCCESS)
}

fn print_feed_status(feed: &FeedStatus) {
    let last_updated = feed
        .last_updated
        .map(|ts| ts.to_rfc3339())
        .unwrap_or_else(|| "never".to_string());
    let ttl_state = if feed.fresh { "fresh" } else { "stale/expired" };
    println!(
        "  - {:<5}: {:>6} entries | updated: {} | ttl: {}s ({})",
        feed.name, feed.entry_count, last_updated, feed.ttl_secs, ttl_state
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn resolves_timestamped_app_output_dir_and_respects_opt_out() {
        let base = Path::new("out/my-scan");
        let apk = Path::new("C:/downloads/My Sample App v1.2.apk");

        let dir = resolve_scan_output_dir(base, apk, true, false);
        assert_eq!(dir.parent(), Some(base));
        let leaf = dir.file_name().and_then(|n| n.to_str()).unwrap_or("");
        assert!(
            leaf.starts_with("My_Sample_App_v1.2_"),
            "unexpected folder name: {leaf}"
        );
        // Suffix format: YYYY-MM-DD_HHMMSS (17 chars)
        let suffix = &leaf["My_Sample_App_v1.2_".len()..];
        assert_eq!(suffix.len(), 17, "unexpected timestamp suffix: {suffix}");

        let stable = resolve_scan_output_dir(base, apk, false, false);
        assert_eq!(stable, base.join("My_Sample_App_v1.2"));

        let flat = resolve_scan_output_dir(base, apk, false, true);
        assert_eq!(flat, base);
    }
}
