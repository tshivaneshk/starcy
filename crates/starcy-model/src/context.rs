//! Execution context types shared across pipeline stages and `ToolAdapter`s.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::component::{AppMetadata, InputFormat};

/// Cryptographic hashes of an input artifact computed via streaming I/O.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Hashes {
    /// Lowercase hex SHA-256 digest.
    pub sha256: String,
    /// Lowercase hex SHA-1 digest.
    pub sha1: String,
    /// Lowercase hex MD5 digest.
    pub md5: String,
    /// Input artifact file size in bytes.
    pub size_bytes: u64,
}

/// Metadata for a single APK split artifact inside a multi-APK bundle.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SplitArtifact {
    /// Filename of the split APK (e.g. `base.apk`, `split_config.arm64_v8a.apk`).
    pub name: String,
    /// Lowercase hex SHA-256 digest of the split APK.
    pub sha256: String,
    /// File size in bytes.
    pub size_bytes: u64,
}

/// Entry in the extracted archive file inventory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileInventoryEntry {
    /// Normalized forward-slash relative path within the archive.
    pub path: String,
    /// Uncompressed size in bytes.
    pub size_bytes: u64,
    /// Compressed size in bytes, if known.
    #[serde(default)]
    pub compressed_size_bytes: u64,
    /// True if the entry is a directory.
    #[serde(default)]
    pub is_dir: bool,
    /// Optional lowercase hex SHA-256 of the file contents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Source split APK filename when extracted from a multi-APK bundle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub split: Option<String>,
}

/// Shared immutable/accumulated context passed to adapters across stages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppContext {
    /// Path to the original input artifact on disk.
    pub input_path: PathBuf,
    /// Detected input format.
    pub format: InputFormat,
    /// Streaming hashes of the input artifact.
    pub hashes: Hashes,
    /// Root workspace directory for this scan.
    pub workdir: PathBuf,
    /// Extracted archive contents directory (Stage 0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extracted_dir: Option<PathBuf>,
    /// APKTool output directory (Stage 2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apktool_dir: Option<PathBuf>,
    /// JADX decompiled source directory (Stage 2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jadx_dir: Option<PathBuf>,
    /// File inventory from Stage 0 intake.
    #[serde(default)]
    pub inventory: Vec<FileInventoryEntry>,
    /// Extracted application metadata from Stage 1.
    #[serde(default)]
    pub metadata: AppMetadata,
    /// Split APK artifacts belonging to this scan (empty for single-file inputs).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub splits: Vec<SplitArtifact>,
    /// Full local paths to split APKs holding code/resources (used by JADX multi-APK input).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub split_paths: Vec<PathBuf>,
}

/// Working directory handle handed to a `ToolAdapter::run` invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Workdir {
    /// Root directory dedicated to the adapter invocation.
    pub root: PathBuf,
    /// Tool identifier owning this directory.
    pub tool_id: String,
}

impl Workdir {
    /// Creates a new `Workdir` descriptor.
    pub fn new(root: PathBuf, tool_id: impl Into<String>) -> Self {
        Self {
            root,
            tool_id: tool_id.into(),
        }
    }

    /// Returns a child path inside this working directory.
    pub fn child(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }
}

/// Raw stdout/stderr/artifact output returned by `ToolAdapter::run`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawOutput {
    /// Adapter identifier that produced this output.
    pub tool_id: String,
    /// Process exit code, if the adapter launched a subprocess.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    /// Captured UTF-8 stdout (lossy-decoded if needed).
    #[serde(default)]
    pub stdout: String,
    /// Captured UTF-8 stderr (lossy-decoded if needed).
    #[serde(default)]
    pub stderr: String,
    /// Output files written by the tool inside its `Workdir`.
    #[serde(default)]
    pub output_files: Vec<PathBuf>,
    /// Execution duration in milliseconds.
    #[serde(default)]
    pub duration_ms: u64,
    /// True if served from the content-addressed cache.
    #[serde(default)]
    pub cache_hit: bool,
}

/// Runtime prerequisite declared by a `ToolAdapter`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Requirement {
    /// Java runtime with minimum major version (e.g., 17).
    Java { min_major: u32 },
    /// Python runtime with minimum major.minor version (e.g., 3.10).
    Python { min_major: u32, min_minor: u32 },
    /// Named executable discoverable on `PATH` or in `tools/`.
    Binary { name: String },
    /// Specific Python package importable by the sidecar interpreter.
    PythonPackage { name: String },
    /// Specific JAR artifact located under `tools/`.
    Jar { name: String },
}
