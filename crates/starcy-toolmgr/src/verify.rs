//! Streaming SHA-256 verification for external tool binaries and archives.

use crate::error::ToolError;
use crate::lockfile::ToolSpec;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::Path;

const HASH_BUFFER_SIZE: usize = 64 * 1024;

/// Verification outcome for a discovered tool binary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum VerificationStatus {
    /// File SHA-256 matched the pinned digest in `tools.lock.toml`.
    Verified,
    /// No SHA-256 digest is pinned in `tools.lock.toml` yet.
    Unpinned,
    /// Verification failed (checksum mismatch or read error).
    Failed { reason: String },
}

/// Validates and normalizes a SHA-256 hex digest string (lowercase, 64 hex chars).
pub fn normalize_sha256(input: &str) -> Result<String, ToolError> {
    let trimmed = input.trim().to_ascii_lowercase();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ToolError::InvalidSha256Format(input.to_string()));
    }
    Ok(trimmed)
}

/// Computes the lowercase hex SHA-256 digest of a file using streaming reads.
pub fn sha256_file(path: &Path) -> Result<String, ToolError> {
    let mut file = File::open(path).map_err(|source| ToolError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; HASH_BUFFER_SIZE];

    loop {
        let bytes_read = file.read(&mut buffer).map_err(|source| ToolError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        if bytes_read == 0 {
            break;
        }
        hasher.update(&buffer[..bytes_read]);
    }

    Ok(hex::encode(hasher.finalize()))
}

/// Verifies that `path` has the exact expected SHA-256 digest.
pub fn verify_sha256(path: &Path, expected_hex: &str) -> Result<(), ToolError> {
    let expected = normalize_sha256(expected_hex)?;
    let actual = sha256_file(path)?;
    if actual != expected {
        return Err(ToolError::ChecksumMismatch {
            path: path.to_path_buf(),
            expected,
            actual,
        });
    }
    Ok(())
}

/// Verifies a tool path against its `ToolSpec` prior to execution.
///
/// Resolves symlinks (e.g. WinGet shims) before hashing. When `spec.jar_rel_path`
/// is set and the discovered executable is a wrapper script (`.bat`/`.cmd`/`.sh`),
/// verifies the companion JAR instead.
pub fn verify_before_exec(path: &Path, spec: &ToolSpec) -> Result<VerificationStatus, ToolError> {
    let mut allowed: Vec<String> = Vec::new();
    if let Some(primary) = spec.sha256.as_deref() {
        allowed.push(normalize_sha256(primary)?);
    }
    for extra in &spec.allowed_sha256s {
        allowed.push(normalize_sha256(extra)?);
    }
    if allowed.is_empty() {
        return Ok(VerificationStatus::Unpinned);
    }

    let target = resolve_verification_target(path, spec);
    let canon = std::fs::canonicalize(&target).unwrap_or_else(|_| target.clone());
    let actual = sha256_file(&canon)?;
    if allowed.iter().any(|exp| exp == &actual) {
        Ok(VerificationStatus::Verified)
    } else {
        let expected = allowed.first().cloned().unwrap_or_default();
        Err(ToolError::ChecksumMismatch {
            path: canon,
            expected,
            actual,
        })
    }
}

fn resolve_verification_target(path: &Path, spec: &ToolSpec) -> std::path::PathBuf {
    if let Some(rel) = spec.jar_rel_path.as_deref() {
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .unwrap_or_default();
        let is_wrapper = matches!(ext.as_str(), "bat" | "cmd" | "sh" | "");
        if is_wrapper {
            if let Some(parent) = path.parent() {
                let candidate = parent.join(rel);
                if candidate.is_file() {
                    return candidate;
                }
            }
        }
    }
    path.to_path_buf()
}
