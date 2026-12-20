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
use std::path::{Path, PathBuf};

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

    /// Lists all declared tools with discovery and verification status.
    pub fn list(&self) -> Vec<ToolReport> {
        let python = check_python(MIN_PYTHON_MAJOR, MIN_PYTHON_MINOR);
        self.build_tool_reports(python.path.as_deref())
    }

    /// Runs full environment diagnostics: Java 17+, Python 3.10+, and all declared tools.
    pub fn doctor(&self) -> DoctorReport {
        let java = check_java(MIN_JAVA_MAJOR);
        let python = check_python(MIN_PYTHON_MAJOR, MIN_PYTHON_MINOR);
        let python_path = python.path.clone();
        let runtimes: Vec<RuntimeCheck> = vec![java, python];

        let tools = self.build_tool_reports(python_path.as_deref());

        let found = tools
            .iter()
            .filter(|t| t.status == ToolStatus::Found)
            .count();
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
            runtimes,
            summary: DoctorSummary {
                total_tools: tools.len(),
                found,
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

    fn build_tool_reports(&self, python_path: Option<&Path>) -> Vec<ToolReport> {
        let mut reports = Vec::with_capacity(self.lockfile.tools.len());
        for (id, spec) in &self.lockfile.tools {
            reports.push(self.inspect_tool(id, spec, python_path));
        }
        reports
    }

    fn inspect_tool(&self, id: &str, spec: &ToolSpec, python_path: Option<&Path>) -> ToolReport {
        let display_name = spec.label(id).to_string();
        let fix_command = non_empty_hint(&spec.install_hint);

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
                verification,
                pinned: spec.is_pinned_download(),
                requires: spec.requires.clone(),
                fix_command: if status == ToolStatus::Found {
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
                        detected_version: Some(ver),
                        status: ToolStatus::Found,
                        path: Some(py.to_path_buf()),
                        source: None,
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
            verification: VerificationStatus::Unpinned,
            pinned: spec.is_pinned_download(),
            requires: spec.requires.clone(),
            fix_command,
        }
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
