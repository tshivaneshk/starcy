//! Schema and loader for `tools.lock.toml`.

use crate::error::ToolError;
use crate::verify::normalize_sha256;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

/// Embedded default lockfile shipped with Starcy.
const DEFAULT_LOCKFILE_TOML: &str = include_str!("../../../tools.lock.toml");

/// Supported lockfile schema version.
pub const SUPPORTED_SCHEMA_VERSION: u32 = 1;

/// Category of external tool managed by Starcy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolKind {
    Binary,
    Jar,
    PythonPackage,
    PythonCli,
    SdkTool,
}

/// Pinned specification for a single external tool in `tools.lock.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolSpec {
    #[serde(default)]
    pub display_name: Option<String>,
    pub kind: ToolKind,
    #[serde(default)]
    pub category: Option<String>,
    pub version: String,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub sha256: Option<String>,
    /// Optional SHA-256 digest of the upstream release archive (for `setup.ps1` / download checks).
    #[serde(default)]
    pub archive_sha256: Option<String>,
    /// Optional companion JAR path relative to the discovered executable (e.g. `apktool.jar` for `apktool.bat`).
    #[serde(default)]
    pub jar_rel_path: Option<String>,
    /// Optional list of additional verified SHA-256 digests (e.g. multi-version SDK build-tools).
    #[serde(default)]
    pub allowed_sha256s: Vec<String>,
    #[serde(default)]
    pub pinned: bool,
    #[serde(default)]
    pub executables: Vec<String>,
    #[serde(default)]
    pub python_module: Option<String>,
    #[serde(default)]
    pub version_args: Vec<String>,
    #[serde(default)]
    pub requires: Vec<String>,
    #[serde(default)]
    pub install_hint: String,
}

impl ToolSpec {
    /// Human-readable display name, falling back to the tool identifier.
    pub fn label<'a>(&'a self, id: &'a str) -> &'a str {
        self.display_name.as_deref().unwrap_or(id)
    }

    /// Returns `true` only when `pinned = true` and both `url` and at least one SHA-256 digest are present.
    pub fn is_pinned_download(&self) -> bool {
        self.pinned
            && self.url.is_some()
            && (self.sha256.is_some()
                || self.archive_sha256.is_some()
                || !self.allowed_sha256s.is_empty())
    }
}

/// Parsed representation of `tools.lock.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolsLockfile {
    pub schema_version: u32,
    #[serde(default)]
    pub tools: BTreeMap<String, ToolSpec>,
}

impl ToolsLockfile {
    /// Loads and validates the embedded default `tools.lock.toml`.
    pub fn default_lockfile() -> Result<Self, ToolError> {
        Self::from_toml_str(DEFAULT_LOCKFILE_TOML)
    }

    /// Loads and validates a `tools.lock.toml` file from disk.
    pub fn load(path: &Path) -> Result<Self, ToolError> {
        let content = std::fs::read_to_string(path).map_err(|source| ToolError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let lockfile: Self =
            toml::from_str(&content).map_err(|source| ToolError::LockfileParse {
                path: path.to_path_buf(),
                source: Box::new(source),
            })?;
        lockfile.validate()?;
        Ok(lockfile)
    }

    /// Parses and validates lockfile TOML from a string slice.
    pub fn from_toml_str(content: &str) -> Result<Self, ToolError> {
        let lockfile: Self =
            toml::from_str(content).map_err(|err| ToolError::LockfileToml(Box::new(err)))?;
        lockfile.validate()?;
        Ok(lockfile)
    }

    /// Validates schema version, pinned fields, and SHA-256 format.
    pub fn validate(&self) -> Result<(), ToolError> {
        if self.schema_version != SUPPORTED_SCHEMA_VERSION {
            return Err(ToolError::LockfileInvalid(format!(
                "unsupported schema_version {} (expected {})",
                self.schema_version, SUPPORTED_SCHEMA_VERSION
            )));
        }

        for (id, spec) in &self.tools {
            if spec.version.trim().is_empty() {
                return Err(ToolError::LockfileInvalid(format!(
                    "tool '{id}' has an empty version"
                )));
            }
            if let Some(sha) = &spec.sha256 {
                normalize_sha256(sha).map_err(|_| {
                    ToolError::LockfileInvalid(format!(
                        "tool '{id}' has invalid sha256 digest format"
                    ))
                })?;
            }
            if let Some(sha) = &spec.archive_sha256 {
                normalize_sha256(sha).map_err(|_| {
                    ToolError::LockfileInvalid(format!(
                        "tool '{id}' has invalid archive_sha256 digest format"
                    ))
                })?;
            }
            for sha in &spec.allowed_sha256s {
                normalize_sha256(sha).map_err(|_| {
                    ToolError::LockfileInvalid(format!(
                        "tool '{id}' has invalid allowed_sha256s digest format"
                    ))
                })?;
            }
            if spec.pinned {
                if spec.url.as_deref().unwrap_or("").trim().is_empty() {
                    return Err(ToolError::LockfileInvalid(format!(
                        "tool '{id}' is marked pinned=true but is missing url"
                    )));
                }
                if spec.sha256.is_none()
                    && spec.archive_sha256.is_none()
                    && spec.allowed_sha256s.is_empty()
                {
                    return Err(ToolError::LockfileInvalid(format!(
                        "tool '{id}' is marked pinned=true but is missing sha256"
                    )));
                }
            }
        }
        Ok(())
    }
}
