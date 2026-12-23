//! High-level `ToolManager` API for listing, diagnosing, locating, installing, and updating tools.

use crate::discover::{discover_tool, DiscoveryConfig};
use crate::env::{check_java, check_python, check_python_module, RuntimeCheck};
use crate::error::ToolError;
use crate::lockfile::{ToolKind, ToolSpec, ToolsLockfile};
use crate::report::{
    DoctorReport, DoctorSummary, InstallAction, InstallItemReport, InstallReport, ToolReport,
    ToolStatus,
};
use crate::verify::{verify_before_exec, verify_sha256, VerificationStatus};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Timeout for trivial execution probes during `doctor()`.
const PROBE_TIMEOUT: Duration = Duration::from_secs(20);

/// Minimum required Java major version.
pub const MIN_JAVA_MAJOR: u32 = 17;
/// Minimum required Python major version.
pub const MIN_PYTHON_MAJOR: u32 = 3;
/// Minimum required Python minor version.
pub const MIN_PYTHON_MINOR: u32 = 10;

/// Manages external tool discovery, integrity verification, and runtime checks.
#[derive(Debug, Clone)]
pub struct ToolManager {
    lockfile: ToolsLockfile,
    lockfile_path: Option<PathBuf>,
    config: DiscoveryConfig,
}

impl ToolManager {
    /// Creates a `ToolManager` from an already loaded lockfile and discovery config.
    pub fn new(lockfile: ToolsLockfile, config: DiscoveryConfig) -> Self {
        Self {
            lockfile,
            lockfile_path: None,
            config,
        }
    }

    /// Loads a `ToolManager` from an optional `tools.lock.toml` path (falling back to the
    /// embedded default lockfile) and an optional `tools/` directory.
    pub fn load(lockfile_path: Option<&Path>, tools_dir: Option<&Path>) -> Result<Self, ToolError> {
        let (lockfile, resolved_path) = match lockfile_path {
            Some(p) => (ToolsLockfile::load(p)?, Some(p.to_path_buf())),
            None => {
                let candidate = Path::new("tools.lock.toml");
                if candidate.is_file() {
                    (
                        ToolsLockfile::load(candidate)?,
                        Some(candidate.to_path_buf()),
                    )
                } else {
                    (ToolsLockfile::default_lockfile()?, None)
                }
            }
        };

        let config = match tools_dir {
            Some(d) => DiscoveryConfig::with_tools_dir(d),
            None => DiscoveryConfig::default(),
        };

        Ok(Self {
            lockfile,
            lockfile_path: resolved_path,
            config,
        })
    }

    /// Attaches explicit CLI/config tool path overrides (`tool_id -> path`).
    pub fn with_overrides(mut self, overrides: BTreeMap<String, PathBuf>) -> Self {
        self.config.overrides = overrides;
        self
    }

    /// Returns a reference to the loaded lockfile.
    pub fn lockfile(&self) -> &ToolsLockfile {
        &self.lockfile
    }

    /// Returns a reference to the discovery configuration.
    pub fn config(&self) -> &DiscoveryConfig {
        &self.config
    }

    /// Locates a tool by ID and verifies its SHA-256 digest if pinned in `tools.lock.toml`.
    pub fn locate(&self, tool_id: &str) -> Result<PathBuf, ToolError> {
        let spec = self
            .lockfile
            .tools
            .get(tool_id)
            .ok_or_else(|| ToolError::UnknownTool(tool_id.to_string()))?;

        let discovered =
            discover_tool(tool_id, &spec.executables, &self.config).ok_or_else(|| {
                ToolError::ToolNotFound {
                    tool: tool_id.to_string(),
                    install_hint: spec.install_hint.clone(),
                }
            })?;

        verify_before_exec(&discovered.path, spec)?;
        Ok(discovered.path)
    }

    /// Lists all declared tools with discovery and verification status (without running execution probes).
    pub fn list(&self) -> Vec<ToolReport> {
        let python = check_python(MIN_PYTHON_MAJOR, MIN_PYTHON_MINOR);
        self.build_tool_reports(None, python.path.as_deref(), false)
    }

    /// Runs full environment diagnostics: Java 17+, Python 3.10+, and all declared tools
    /// (including trivial execution probes for every discovered tool).
    pub fn doctor(&self) -> DoctorReport {
        self.doctor_for_profile(None)
    }

    /// Runs full environment diagnostics scoped to an optional scan profile (`quick`, `standard`, `deep`).
    pub fn doctor_for_profile(&self, profile: Option<&str>) -> DoctorReport {
        let java = check_java(MIN_JAVA_MAJOR);
        let python = check_python(MIN_PYTHON_MAJOR, MIN_PYTHON_MINOR);
        let python_path = python.path.clone();

        let tools = self.build_tool_reports(Some(&java), python_path.as_deref(), true);
        let runtimes: Vec<RuntimeCheck> = vec![java, python];

        let found = tools
            .iter()
            .filter(|t| t.status == ToolStatus::Found)
            .count();
        let usable = tools.iter().filter(|t| t.usable).count();
        let missing = tools
            .iter()
            .filter(|t| t.status == ToolStatus::Missing)
            .count();
        let verification_failed = tools
            .iter()
            .filter(|t| t.status == ToolStatus::VerificationFailed)
            .count();
        let runtimes_ok = runtimes.iter().filter(|r| r.satisfied).count();
        let runtimes_failed = runtimes.len() - runtimes_ok;

        DoctorReport {
            lockfile_path: self.lockfile_path.clone(),
            tools_dir: self.config.tools_dir.clone(),
            profile: profile.map(ToOwned::to_owned),
            runtimes,
            summary: DoctorSummary {
                total_tools: tools.len(),
                found,
                usable,
                missing,
                verification_failed,
                runtimes_ok,
                runtimes_failed,
            },
            tools,
        }
    }

    /// Installs requested tools (or all tools if `requested` is empty).
    ///
    /// Security invariant: `starcy-toolmgr` never downloads or executes unverified remote
    /// artifacts. Unpinned tools return `InstallAction::SkippedUnpinned` with their fix command.
    pub fn install(&self, requested: &[String]) -> InstallReport {
        let ids = self.select_tool_ids(requested);
        let mut items = Vec::with_capacity(ids.len());

        for id in ids {
            let Some(spec) = self.lockfile.tools.get(&id) else {
                items.push(InstallItemReport {
                    tool: id.clone(),
                    action: InstallAction::Failed,
                    path: None,
                    message: format!("unknown tool '{id}' (not in tools.lock.toml)"),
                    fix_command: None,
                });
                continue;
            };

            if let Some(found) = discover_tool(&id, &spec.executables, &self.config) {
                items.push(InstallItemReport {
                    tool: id,
                    action: InstallAction::AlreadyPresent,
                    path: Some(found.path),
                    message: "already available locally".to_string(),
                    fix_command: None,
                });
                continue;
            }

            if !spec.is_pinned_download() {
                items.push(InstallItemReport {
                    tool: id,
                    action: InstallAction::SkippedUnpinned,
                    path: None,
                    message: "no pinned URL and SHA-256 digest in tools.lock.toml; refusing unverified download".to_string(),
                    fix_command: non_empty_hint(&spec.install_hint),
                });
                continue;
            }

            items.push(InstallItemReport {
                tool: id,
                action: InstallAction::SkippedUnpinned,
                path: None,
                message: "automatic remote download is not yet enabled; install manually and verify SHA-256".to_string(),
                fix_command: non_empty_hint(&spec.install_hint),
            });
        }

        InstallReport { items }
    }

    /// Verifies and installs a local file override into `tools/<tool_id>/` when a SHA-256 digest
    /// is pinned in `tools.lock.toml` (or explicitly supplied).
    pub fn install_local_verified(
        &self,
        tool_id: &str,
        source_path: &Path,
        expected_sha256: Option<&str>,
    ) -> Result<PathBuf, ToolError> {
        let spec = self
            .lockfile
            .tools
            .get(tool_id)
            .ok_or_else(|| ToolError::UnknownTool(tool_id.to_string()))?;

        let digest = expected_sha256.or(spec.sha256.as_deref()).ok_or_else(|| {
            ToolError::UnverifiedDownload {
                tool: tool_id.to_string(),
            }
        })?;

        verify_sha256(source_path, digest)?;

        let dest_dir = self.config.tools_dir.join(tool_id);
        std::fs::create_dir_all(&dest_dir).map_err(|source| ToolError::Io {
            path: dest_dir.clone(),
            source,
        })?;

        let file_name = source_path
            .file_name()
            .ok_or_else(|| ToolError::LockfileInvalid("source path has no filename".to_string()))?;
        let dest_path = dest_dir.join(file_name);

        std::fs::copy(source_path, &dest_path).map_err(|source| ToolError::Io {
            path: dest_path.clone(),
            source,
        })?;

        Ok(dest_path)
    }

    /// Reports update guidance for requested tools (or all tools if `requested` is empty).
    ///
    /// Never performs unverified remote downloads.
    pub fn update(&self, requested: &[String]) -> InstallReport {
        let ids = self.select_tool_ids(requested);
        let mut items = Vec::with_capacity(ids.len());

        for id in ids {
            let Some(spec) = self.lockfile.tools.get(&id) else {
                items.push(InstallItemReport {
                    tool: id.clone(),
                    action: InstallAction::Failed,
                    path: None,
                    message: format!("unknown tool '{id}' (not in tools.lock.toml)"),
                    fix_command: None,
                });
                continue;
            };

            let current_path = discover_tool(&id, &spec.executables, &self.config).map(|d| d.path);
            let message = if spec.is_pinned_download() {
                "update requires pinned release verification in tools.lock.toml".to_string()
            } else {
                "tool is unpinned in tools.lock.toml; refusing unverified download".to_string()
            };

            items.push(InstallItemReport {
                tool: id,
                action: InstallAction::SkippedUnpinned,
                path: current_path,
                message,
                fix_command: non_empty_hint(&spec.install_hint),
            });
        }

        InstallReport { items }
    }

    fn select_tool_ids(&self, requested: &[String]) -> Vec<String> {
        if requested.is_empty() {
            self.lockfile.tools.keys().cloned().collect()
        } else {
            requested.to_vec()
        }
    }

    fn build_tool_reports(
        &self,
        java_check: Option<&RuntimeCheck>,
        python_path: Option<&Path>,
        run_probe: bool,
    ) -> Vec<ToolReport> {
        let mut reports = Vec::with_capacity(self.lockfile.tools.len());
        for (id, spec) in &self.lockfile.tools {
            reports.push(self.inspect_tool(id, spec, java_check, python_path, run_probe));
        }
        reports
    }

    fn inspect_tool(
        &self,
        id: &str,
        spec: &ToolSpec,
        java_check: Option<&RuntimeCheck>,
        python_path: Option<&Path>,
        run_probe: bool,
    ) -> ToolReport {
        let display_name = spec.label(id).to_string();
        let fix_command = non_empty_hint(&spec.install_hint);
        let aliases_checked = spec.executables.clone();

        // Try executable discovery first.
        if let Some(found) = discover_tool(id, &spec.executables, &self.config) {
            let (status, verification) = match verify_before_exec(&found.path, spec) {
                Ok(v) => (ToolStatus::Found, v),
                Err(err) => (
                    ToolStatus::VerificationFailed,
                    VerificationStatus::Failed {
                        reason: err.to_string(),
                    },
                ),
            };

            let (usable, probe_output) = if status != ToolStatus::Found {
                (false, None)
            } else if id == "ghidra" && java_check.is_some_and(|j| !j.satisfied) {
                (
                    false,
                    Some("Ghidra found, but required JDK (>=17) not detected on PATH".to_string()),
                )
            } else if run_probe {
                probe_tool_execution(id, &found.path, spec, java_check, python_path)
            } else {
                (true, None)
            };

            return ToolReport {
                id: id.to_string(),
                display_name,
                kind: spec.kind,
                category: spec.category.clone(),
                expected_version: spec.version.clone(),
                detected_version: None,
                status,
                path: Some(found.path),
                source: Some(found.source),
                aliases_checked,
                resolution_tier: Some(found.source),
                usable,
                probe_output,
                verification,
                pinned: spec.is_pinned_download(),
                requires: spec.requires.clone(),
                fix_command: if status == ToolStatus::Found && usable {
                    None
                } else {
                    fix_command
                },
            };
        }

        // For python_package tools (e.g. androguard, lief), probe module import directly.
        if spec.kind == ToolKind::PythonPackage {
            if let (Some(py), Some(module)) = (python_path, spec.python_module.as_deref()) {
                if let Some(ver) = check_python_module(py, module) {
                    return ToolReport {
                        id: id.to_string(),
                        display_name,
                        kind: spec.kind,
                        category: spec.category.clone(),
                        expected_version: spec.version.clone(),
                        detected_version: Some(ver.clone()),
                        status: ToolStatus::Found,
                        path: Some(py.to_path_buf()),
                        source: None,
                        aliases_checked,
                        resolution_tier: None,
                        usable: true,
                        probe_output: Some(format!("python module {module} ({ver})")),
                        verification: VerificationStatus::Unpinned,
                        pinned: spec.is_pinned_download(),
                        requires: spec.requires.clone(),
                        fix_command: None,
                    };
                }
            }
        }

        ToolReport {
            id: id.to_string(),
            display_name,
            kind: spec.kind,
            category: spec.category.clone(),
            expected_version: spec.version.clone(),
            detected_version: None,
            status: ToolStatus::Missing,
            path: None,
            source: None,
            aliases_checked,
            resolution_tier: None,
            usable: false,
            probe_output: None,
            verification: VerificationStatus::Unpinned,
            pinned: spec.is_pinned_download(),
            requires: spec.requires.clone(),
            fix_command,
        }
    }
}

/// Runs a quick trivial invocation (`--version`, `version`, `-h`, etc.) directly against the
/// resolved executable path (never via a shell) with a 5-second timeout.
fn probe_tool_execution(
    tool_id: &str,
    resolved_path: &Path,
    spec: &ToolSpec,
    java_check: Option<&RuntimeCheck>,
    python_path: Option<&Path>,
) -> (bool, Option<String>) {
    let file_name_lower = resolved_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    // Never launch Ghidra's GUI during a doctor probe.
    if tool_id == "ghidra" && file_name_lower.starts_with("ghidrarun") {
        return (
            true,
            Some("Ghidra launcher found with JDK >= 17".to_string()),
        );
    }

    let args: Vec<&str> = if !spec.version_args.is_empty() {
        spec.version_args.iter().map(String::as_str).collect()
    } else {
        default_probe_args(tool_id)
    };

    let mut cmd = if file_name_lower.ends_with(".jar") {
        let Some(java_bin) = java_check.and_then(|j| j.path.as_deref()) else {
            return (
                false,
                Some("JAR tool found, but Java runtime not detected on PATH".to_string()),
            );
        };
        let mut c = Command::new(java_bin);
        c.arg("-jar").arg(resolved_path).args(&args);
        c
    } else if file_name_lower.ends_with(".py") {
        let Some(py_bin) = python_path else {
            return (
                false,
                Some(
                    "Python script tool found, but Python runtime not detected on PATH".to_string(),
                ),
            );
        };
        let mut c = Command::new(py_bin);
        c.arg(resolved_path).args(&args);
        c
    } else {
        let mut c = Command::new(resolved_path);
        c.args(&args);
        c
    };

    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            if let Some(mismatch) = diagnose_binary_mismatch(resolved_path, &err) {
                return (false, Some(mismatch));
            }
            return (false, Some(format!("failed to execute: {err}")));
        }
    };

    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if start.elapsed() >= PROBE_TIMEOUT {
                    let _ = child.kill();
                    let _ = child.wait();
                    return (
                        false,
                        Some(format!(
                            "probe timed out after {}s",
                            PROBE_TIMEOUT.as_secs()
                        )),
                    );
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(err) => return (false, Some(format!("probe wait error: {err}"))),
        }
    };

    let mut out_buf = Vec::new();
    if let Some(mut stdout) = child.stdout.take() {
        let _ = stdout.read_to_end(&mut out_buf);
    }
    let mut err_buf = Vec::new();
    if let Some(mut stderr) = child.stderr.take() {
        let _ = stderr.read_to_end(&mut err_buf);
    }

    let stdout_text = String::from_utf8_lossy(&out_buf);
    let stderr_text = String::from_utf8_lossy(&err_buf);
    let combined = format!("{stdout_text}\n{stderr_text}");
    let first_line = combined
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(|l| truncate_str(l, 200));

    if status.code() == Some(127) {
        return (
            false,
            Some(first_line.unwrap_or_else(|| "exited with code 127 (not found)".to_string())),
        );
    }

    let combined_lower = combined.to_ascii_lowercase();
    // analyzeHeadless with no arguments prints its usage and exits non-zero.
    if tool_id == "ghidra" && combined_lower.contains("headless analyzer usage") {
        return (true, first_line);
    }
    let looks_fatal = combined_lower.contains("traceback (most recent call last)")
        || combined_lower.contains("modulenotfounderror")
        || combined_lower.contains("no module named")
        || combined_lower.contains("not a valid win32 application")
        || combined_lower.contains("cannot execute binary file");

    if status.success() && !looks_fatal {
        (true, first_line)
    } else if !status.success() {
        let diag = if let Some(hint) = classify_probe_error(&combined_lower) {
            match first_line {
                Some(line) => format!("{line} — {hint}"),
                None => hint.to_string(),
            }
        } else {
            first_line.unwrap_or_else(|| {
                format!(
                    "exited with status {}",
                    status
                        .code()
                        .map_or_else(|| "signal".to_string(), |c| c.to_string())
                )
            })
        };
        (false, Some(diag))
    } else {
        (false, first_line)
    }
}

/// Inspects a binary's header bytes when spawning fails to give an accurate
/// host-OS mismatch diagnosis (e.g., ELF/Mach-O/script on Windows, os error 193).
fn diagnose_binary_mismatch(path: &Path, err: &std::io::Error) -> Option<String> {
    #[cfg(windows)]
    let is_exec_format_err = err.raw_os_error() == Some(193);
    #[cfg(not(windows))]
    let is_exec_format_err = err.raw_os_error() == Some(8);

    if !is_exec_format_err {
        return None;
    }

    let mut header = [0u8; 4];
    let read_len = std::fs::File::open(path)
        .and_then(|mut f| f.read(&mut header))
        .unwrap_or(0);

    let kind = if read_len >= 4 && header == [0x7f, b'E', b'L', b'F'] {
        "Linux ELF binary"
    } else if read_len >= 4
        && matches!(
            header,
            [0xfe, 0xed, 0xfa, 0xce]
                | [0xfe, 0xed, 0xfa, 0xcf]
                | [0xcf, 0xfa, 0xed, 0xfe]
                | [0xce, 0xfa, 0xed, 0xfe]
                | [0xca, 0xfe, 0xba, 0xbe]
        )
    {
        "macOS Mach-O binary"
    } else if read_len >= 2 && header[0] == b'#' && header[1] == b'!' {
        "POSIX shell script (shebang)"
    } else {
        "incompatible binary format"
    };

    Some(format!(
        "cannot run {kind} on {} — rebuild natively or run via WSL/Docker",
        std::env::consts::OS
    ))
}

fn classify_probe_error(stderr_lower: &str) -> Option<&'static str> {
    if stderr_lower.contains("modulenotfounderror") || stderr_lower.contains("no module named") {
        Some("missing Python dependency; install into the active Python environment")
    } else if stderr_lower.contains("invalid config")
        || stderr_lower.contains("no such file")
        || stderr_lower.contains("rule") && stderr_lower.contains("not found")
    {
        Some("check rule/config path before reinstalling")
    } else if stderr_lower.contains("permission denied") {
        Some("check executable permissions on the tool binary")
    } else if stderr_lower.contains("out of memory") || stderr_lower.contains("outofmemoryerror") {
        Some("tool ran out of memory during probe")
    } else {
        None
    }
}

fn default_probe_args(tool_id: &str) -> Vec<&'static str> {
    match tool_id {
        "gitleaks" | "syft" | "aapt2" => vec!["version"],
        "apkleaks" | "flowdroid" => vec!["-h"],
        "dot" => vec!["-V"],
        "rizin" => vec!["-v"],
        "ghidra" => vec![],
        _ => vec!["--version"],
    }
}

fn truncate_str(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max_chars).collect();
        out.push_str("...");
        out
    }
}

fn non_empty_hint(hint: &str) -> Option<String> {
    let trimmed = hint.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}
