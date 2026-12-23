//! Cross-platform tool discovery across CLI overrides, `PATH`, Android SDKs, and bundled `tools/`.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// Where a discovered tool binary was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiscoverySource {
    CliOverride,
    PathEnv,
    AndroidSdk,
    ExtraDir,
    LocalTools,
}

/// Configuration for tool discovery search paths.
#[derive(Debug, Clone)]
pub struct DiscoveryConfig {
    /// Explicit CLI/config overrides mapping `tool_id -> executable_or_dir_path`.
    pub overrides: BTreeMap<String, PathBuf>,
    /// Local Starcy `tools/` directory (e.g. `<workspace>/tools`).
    pub tools_dir: PathBuf,
    /// Additional user-configured search directories.
    pub extra_search_dirs: Vec<PathBuf>,
    /// Whether to inspect `ANDROID_HOME`, `ANDROID_SDK_ROOT`, and sibling `PortableAndroid_Work/sdk`.
    pub include_android_sdk: bool,
    /// Whether to inspect the process `PATH` environment variable.
    pub include_path_env: bool,
    /// Optional custom `PATH` value used instead of `std::env::var_os("PATH")` (useful for tests).
    pub path_env_override: Option<OsString>,
}

impl Default for DiscoveryConfig {
    fn default() -> Self {
        Self {
            overrides: BTreeMap::new(),
            tools_dir: PathBuf::from("tools"),
            extra_search_dirs: Vec::new(),
            include_android_sdk: true,
            include_path_env: true,
            path_env_override: None,
        }
    }
}

impl DiscoveryConfig {
    /// Creates a config rooted at a specific `tools/` directory.
    pub fn with_tools_dir(tools_dir: impl Into<PathBuf>) -> Self {
        Self {
            tools_dir: tools_dir.into(),
            ..Default::default()
        }
    }

    /// Attaches explicit CLI/config tool path overrides.
    pub fn with_overrides(mut self, overrides: BTreeMap<String, PathBuf>) -> Self {
        self.overrides = overrides;
        self
    }
}

/// Result of discovering a tool executable on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredTool {
    pub path: PathBuf,
    pub source: DiscoverySource,
}

/// Candidate executable filename extensions for Windows vs Unix.
fn candidate_names(name: &str) -> Vec<String> {
    let mut out = Vec::new();
    let lower = name.to_ascii_lowercase();
    let has_known_ext = lower.ends_with(".exe")
        || lower.ends_with(".bat")
        || lower.ends_with(".cmd")
        || lower.ends_with(".jar")
        || lower.ends_with(".py");

    if cfg!(windows) && !has_known_ext {
        out.push(format!("{name}.exe"));
        out.push(format!("{name}.cmd"));
        out.push(format!("{name}.bat"));
        out.push(name.to_string());
    } else {
        out.push(name.to_string());
        if cfg!(windows) && !lower.ends_with(".exe") && !lower.ends_with(".jar") {
            out.push(format!("{name}.exe"));
        }
    }
    out
}

/// Parses a build-tools version directory name into numeric components for descending sort.
fn version_key(path: &Path) -> Vec<u32> {
    path.file_name()
        .and_then(|n| n.to_str())
        .map(|s| s.split('.').filter_map(|p| p.parse::<u32>().ok()).collect())
        .unwrap_or_default()
}

/// Lists subdirectories of `<sdk>/build-tools` sorted newest-first, plus `platform-tools`
/// and `cmdline-tools/latest/bin`.
pub fn android_sdk_bin_dirs(sdk_root: &Path) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let build_tools = sdk_root.join("build-tools");
    if let Ok(entries) = std::fs::read_dir(&build_tools) {
        let mut versions: Vec<PathBuf> = entries
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        versions.sort_by_key(|a| std::cmp::Reverse(version_key(a)));
        dirs.extend(versions);
    }

    for sub in [
        sdk_root.join("platform-tools"),
        sdk_root.join("cmdline-tools").join("latest").join("bin"),
    ] {
        if sub.is_dir() {
            dirs.push(sub);
        }
    }
    dirs
}

/// Finds candidate Android SDK roots from environment variables and sibling `PortableAndroid_Work/sdk`.
pub fn find_android_sdk_roots(tools_dir: &Path) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    for var in ["ANDROID_HOME", "ANDROID_SDK_ROOT"] {
        if let Some(val) = std::env::var_os(var) {
            let p = PathBuf::from(val);
            if p.is_dir() && !roots.contains(&p) {
                roots.push(p);
            }
        }
    }

    // Check sibling `PortableAndroid_Work/sdk` walking up a few ancestors from tools_dir, cwd, and exe.
    let mut seeds = vec![tools_dir.to_path_buf()];
    if let Ok(cwd) = std::env::current_dir() {
        seeds.push(cwd);
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            seeds.push(parent.to_path_buf());
        }
    }

    for seed in seeds {
        let mut cursor = Some(seed.as_path());
        for _ in 0..4 {
            let Some(dir) = cursor else {
                break;
            };
            let sibling = dir.join("PortableAndroid_Work").join("sdk");
            if sibling.is_dir() && !roots.contains(&sibling) {
                roots.push(sibling);
            }
            cursor = dir.parent();
        }
    }

    roots
}

/// Searches a single directory for any of the candidate executable names.
fn find_in_dir(dir: &Path, names: &[String]) -> Option<PathBuf> {
    if !dir.is_dir() {
        return None;
    }
    for name in names {
        for cand in candidate_names(name) {
            let full = dir.join(&cand);
            if full.is_file() {
                return Some(full);
            }
        }
    }
    None
}

/// Builds search directories under the local `tools/` folder for a specific tool ID.
fn local_tools_dirs(tools_dir: &Path, tool_id: &str) -> Vec<PathBuf> {
    let tool_sub = tools_dir.join(tool_id);
    vec![
        tool_sub.clone(),
        tool_sub.join("bin"),
        tool_sub.join("support"),
        tools_dir.join("bin"),
        tools_dir.to_path_buf(),
    ]
}

/// Discovers a tool executable in strict priority order:
/// 1. Explicit CLI/config override (`config.overrides`)
/// 2. Bundled `tools/<tool_id>/` (relative to `config.tools_dir` and next to `current_exe()` / repo root)
/// 3. System `PATH`
/// 4. Android SDK directories
/// 5. Extra configured search directories
pub fn discover_tool(
    tool_id: &str,
    executables: &[String],
    config: &DiscoveryConfig,
) -> Option<DiscoveredTool> {
    // 1. Explicit CLI/config override.
    if let Some(override_path) = config.overrides.get(tool_id) {
        if override_path.is_file() {
            return Some(DiscoveredTool {
                path: override_path.clone(),
                source: DiscoverySource::CliOverride,
            });
        }
        if override_path.is_dir() && !executables.is_empty() {
            for dir in [
                override_path.clone(),
                override_path.join("bin"),
                override_path.join("support"),
            ] {
                if let Some(path) = find_in_dir(&dir, executables) {
                    return Some(DiscoveredTool {
                        path,
                        source: DiscoverySource::CliOverride,
                    });
                }
            }
        }
    }

    if executables.is_empty() {
        return None;
    }

    // 2. Bundled tools/ directory (configured tools_dir, then walking up from current_exe()).
    for dir in local_tools_dirs(&config.tools_dir, tool_id) {
        if let Some(path) = find_in_dir(&dir, executables) {
            return Some(DiscoveredTool {
                path,
                source: DiscoverySource::LocalTools,
            });
        }
    }

    if config.include_path_env {
        if let Ok(exe) = std::env::current_exe() {
            let mut cursor = exe.parent();
            while let Some(dir) = cursor {
                let bundled_tools_dir = dir.join("tools");
                if bundled_tools_dir != config.tools_dir && bundled_tools_dir.is_dir() {
                    for tool_dir in local_tools_dirs(&bundled_tools_dir, tool_id) {
                        if let Some(path) = find_in_dir(&tool_dir, executables) {
                            return Some(DiscoveredTool {
                                path,
                                source: DiscoverySource::LocalTools,
                            });
                        }
                    }
                }
                if dir.join("rules").is_dir() {
                    break;
                }
                cursor = dir.parent();
            }
        }
    }

    // 3. Process PATH (or test override).
    if config.include_path_env {
        let path_os = config
            .path_env_override
            .clone()
            .or_else(|| std::env::var_os("PATH"));
        if let Some(path_os) = path_os {
            for dir in std::env::split_paths(&path_os) {
                if let Some(path) = find_in_dir(&dir, executables) {
                    return Some(DiscoveredTool {
                        path,
                        source: DiscoverySource::PathEnv,
                    });
                }
            }
        }
    }

    // 4. Android SDK directories (ANDROID_HOME, ANDROID_SDK_ROOT, PortableAndroid_Work/sdk).
    if config.include_android_sdk {
        for sdk_root in find_android_sdk_roots(&config.tools_dir) {
            for dir in android_sdk_bin_dirs(&sdk_root) {
                if let Some(path) = find_in_dir(&dir, executables) {
                    return Some(DiscoveredTool {
                        path,
                        source: DiscoverySource::AndroidSdk,
                    });
                }
            }
        }
    }

    // 5. Extra configured directories.
    for dir in &config.extra_search_dirs {
        if let Some(path) = find_in_dir(dir, executables) {
            return Some(DiscoveredTool {
                path,
                source: DiscoverySource::ExtraDir,
            });
        }
    }

    None
}
