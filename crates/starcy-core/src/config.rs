//! Configuration schema (`starcy.toml`) with safe defaults.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use starcy_native::{
    IntakeLimits, DEFAULT_MAX_COMPRESSION_RATIO, DEFAULT_MAX_ENTRY_BYTES, DEFAULT_MAX_FILE_COUNT,
    DEFAULT_MAX_TOTAL_BYTES,
};

use crate::error::CoreError;

/// Default per-tool execution timeout in seconds for light probes.
pub const DEFAULT_TOOL_TIMEOUT_SECS: u64 = 120;

/// Default per-tool execution timeout in seconds for heavy decompilers/analyzers.
pub const DEFAULT_HEAVY_TOOL_TIMEOUT_SECS: u64 = 600;

/// Top-level Starcy configuration loaded from optional `starcy.toml`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct StarcyConfig {
    /// Maximum concurrent tool executions (bounded semaphore permits).
    pub threads: usize,
    /// Per-tool hard timeout in seconds for light probes.
    pub timeout_secs: u64,
    /// Per-tool hard timeout in seconds for heavy tools (`jadx`, `apktool`, `flowdroid`, `ghidra`, `blutter`, `semgrep`).
    pub heavy_timeout_secs: u64,
    /// Optional per-tool timeout overrides in seconds (`[tool_timeouts]`).
    pub tool_timeouts: BTreeMap<String, u64>,
    /// Optional content-addressed cache directory for adapter outputs.
    pub cache_dir: Option<PathBuf>,
    /// Optional directory containing locally installed external tools.
    pub tools_dir: Option<PathBuf>,
    /// Optional path to `tools.lock.toml`.
    pub lockfile_path: Option<PathBuf>,
    /// Optional directory containing YARA rule files (`.yar`/`.yara`).
    /// Defaults to `rules/yara` relative to the current working directory.
    pub yara_rules_dir: Option<PathBuf>,
    /// Optional directory containing native Starcy YAML rules (`*.yaml`/`*.yml`).
    /// Defaults to `rules/starcy` relative to the current working directory.
    pub starcy_rules_dir: Option<PathBuf>,
    /// Optional directory containing Semgrep rule files.
    /// Defaults to `rules/semgrep` relative to the current working directory.
    pub semgrep_rules_dir: Option<PathBuf>,
    /// Optional directory containing Python sidecar worker scripts.
    /// Defaults to `sidecars/python` relative to the current working directory.
    pub sidecars_dir: Option<PathBuf>,
    /// Optional path to the local SQLite vulnerability intelligence cache.
    /// Defaults to `~/.starcy/intel.db`.
    pub intel_db_path: Option<PathBuf>,
    /// Optional user-overridable suppression ledger entries (`[[suppressions]]`).
    pub suppressions: Vec<SuppressionEntry>,
    /// Hard safety limits for Stage 0 archive extraction.
    pub intake: IntakeConfig,
}

/// User-overridable suppression entry configured in `starcy.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuppressionEntry {
    /// Rule ID (exact match) to suppress.
    pub rule_id: String,
    /// Optional relative file path substring to narrow the suppression.
    #[serde(default)]
    pub location: Option<String>,
    /// Required human-readable justification logged in `Report.suppressed`.
    pub reason: String,
}

impl Default for StarcyConfig {
    fn default() -> Self {
        let threads = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .max(1);
        Self {
            threads,
            timeout_secs: DEFAULT_TOOL_TIMEOUT_SECS,
            heavy_timeout_secs: DEFAULT_HEAVY_TOOL_TIMEOUT_SECS,
            tool_timeouts: BTreeMap::new(),
            cache_dir: None,
            tools_dir: None,
            lockfile_path: None,
            yara_rules_dir: None,
            starcy_rules_dir: None,
            semgrep_rules_dir: None,
            sidecars_dir: None,
            intel_db_path: None,
            suppressions: Vec::new(),
            intake: IntakeConfig::default(),
        }
    }
}

impl StarcyConfig {
    /// Loads configuration from an optional TOML file path.
    /// Returns safe defaults when `path` is `None`.
    pub fn load_optional(path: Option<&Path>) -> Result<Self, CoreError> {
        let Some(p) = path else {
            return Ok(Self::default());
        };
        Self::load(p)
    }

    /// Loads and parses configuration from a TOML file.
    pub fn load(path: &Path) -> Result<Self, CoreError> {
        let raw = std::fs::read_to_string(path).map_err(|source| CoreError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let mut cfg: Self = toml::from_str(&raw).map_err(|e| CoreError::Config {
            path: path.to_path_buf(),
            message: e.to_string(),
        })?;
        cfg.normalize();
        Ok(cfg)
    }

    /// Clamps numeric fields to safe non-zero bounds.
    pub fn normalize(&mut self) {
        if self.threads == 0 {
            self.threads = 1;
        }
        if self.timeout_secs == 0 {
            self.timeout_secs = DEFAULT_TOOL_TIMEOUT_SECS;
        }
        if self.heavy_timeout_secs == 0 {
            self.heavy_timeout_secs = DEFAULT_HEAVY_TOOL_TIMEOUT_SECS;
        }
        if self.intake.max_file_count == 0 {
            self.intake.max_file_count = DEFAULT_MAX_FILE_COUNT;
        }
        if self.intake.max_entry_bytes == 0 {
            self.intake.max_entry_bytes = DEFAULT_MAX_ENTRY_BYTES;
        }
        if self.intake.max_total_bytes == 0 {
            self.intake.max_total_bytes = DEFAULT_MAX_TOTAL_BYTES;
        }
        if self.intake.max_compression_ratio <= 0.0 {
            self.intake.max_compression_ratio = DEFAULT_MAX_COMPRESSION_RATIO;
        }
    }

    /// Returns the per-tool hard timeout as a [`Duration`].
    pub fn tool_timeout(&self) -> Duration {
        Duration::from_secs(self.timeout_secs.max(1))
    }

    /// Returns the effective timeout for a specific tool ID (honoring `[tool_timeouts]`,
    /// `heavy_timeout_secs` for decompilers/deep analyzers, and `timeout_secs` otherwise).
    pub fn timeout_for_tool(&self, tool_id: &str) -> Duration {
        let key = tool_id.trim().to_ascii_lowercase();
        if let Some(&secs) = self.tool_timeouts.get(&key) {
            return Duration::from_secs(secs.max(1));
        }
        if matches!(
            key.as_str(),
            "jadx" | "apktool" | "flowdroid" | "ghidra" | "blutter" | "semgrep" | "unity"
        ) {
            Duration::from_secs(self.heavy_timeout_secs.max(self.timeout_secs).max(1))
        } else {
            Duration::from_secs(self.timeout_secs.max(1))
        }
    }

    /// Converts intake limits into `starcy_native::IntakeLimits`.
    pub fn intake_limits(&self) -> IntakeLimits {
        IntakeLimits {
            max_entry_bytes: self.intake.max_entry_bytes,
            max_total_bytes: self.intake.max_total_bytes,
            max_file_count: self.intake.max_file_count,
            max_compression_ratio: self.intake.max_compression_ratio,
            ..IntakeLimits::default()
        }
    }
}

/// Configurable Stage 0 extraction limits serialized under `[intake]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct IntakeConfig {
    /// Maximum decompressed bytes per entry.
    pub max_entry_bytes: u64,
    /// Maximum total decompressed bytes across the archive.
    pub max_total_bytes: u64,
    /// Maximum number of archive entries.
    pub max_file_count: usize,
    /// Maximum compression ratio (`decompressed / compressed`) for entries >= 1 MiB.
    pub max_compression_ratio: f64,
}

impl Default for IntakeConfig {
    fn default() -> Self {
        Self {
            max_entry_bytes: DEFAULT_MAX_ENTRY_BYTES,
            max_total_bytes: DEFAULT_MAX_TOTAL_BYTES,
            max_file_count: DEFAULT_MAX_FILE_COUNT,
            max_compression_ratio: DEFAULT_MAX_COMPRESSION_RATIO,
        }
    }
}
