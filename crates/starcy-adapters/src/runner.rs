//! Hardened async subprocess runner with bounded concurrency, hard timeout,
//! Windows process-tree termination, content-addressed disk caching, and
//! graceful degradation helpers.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use starcy_model::{RawOutput, StageHealth, StageStatus};
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::sync::Semaphore;
use tracing::{debug, warn};

use crate::adapter::AdapterError;

/// Default cap on captured subprocess stdout (64 MiB).
const DEFAULT_MAX_STDOUT_BYTES: u64 = 64 * 1024 * 1024;

/// Default cap on captured subprocess stderr (8 MiB).
const DEFAULT_MAX_STDERR_BYTES: u64 = 8 * 1024 * 1024;

/// Content-addressed cache key composed of `(tool_version, input_sha256, args)`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CacheKey {
    /// Tool version string (or `"unknown"` when unavailable).
    pub tool_version: String,
    /// Lowercase hex SHA-256 of the input artifact.
    pub input_sha256: String,
    /// Exact argument vector passed to the tool.
    pub args: Vec<String>,
}

/// Strips volatile output-directory flags so cache keys hit across runs (PERF-02).
pub fn normalize_cache_args(args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    let mut skip_next = false;
    for arg in args {
        if skip_next {
            skip_next = false;
            continue;
        }
        if matches!(
            arg.as_str(),
            "--out" | "-o" | "--output" | "-d" | "--output-dir"
        ) {
            skip_next = true;
            continue;
        }
        if arg.starts_with("--out=")
            || arg.starts_with("--output=")
            || arg.starts_with("--output-dir=")
        {
            continue;
        }
        out.push(arg.clone());
    }
    out
}

impl CacheKey {
    /// Constructs a new cache key with volatile output-path arguments normalized.
    pub fn new(
        tool_version: impl Into<String>,
        input_sha256: impl Into<String>,
        args: Vec<String>,
    ) -> Self {
        Self {
            tool_version: tool_version.into(),
            input_sha256: input_sha256.into(),
            args: normalize_cache_args(&args),
        }
    }

    /// Computes a deterministic SHA-256 hex digest of this cache key.
    pub fn digest(&self) -> String {
        let mut hasher = Sha256::new();
        hash_len_prefixed(&mut hasher, self.tool_version.as_bytes());
        hash_len_prefixed(&mut hasher, self.input_sha256.as_bytes());
        hasher.update((self.args.len() as u64).to_le_bytes());
        for arg in &self.args {
            hash_len_prefixed(&mut hasher, arg.as_bytes());
        }
        hex::encode(hasher.finalize())
    }
}

fn hash_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

/// Content-addressed on-disk cache for [`RawOutput`] values.
#[derive(Debug, Clone)]
pub struct DiskCache {
    root: PathBuf,
}

impl DiskCache {
    /// Creates a cache rooted at `root`.
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    /// Returns the root directory path.
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn entry_path(&self, key: &CacheKey) -> PathBuf {
        let hash = key.digest();
        let shard = hash.get(..2).unwrap_or("00");
        self.root.join(shard).join(format!("{hash}.json"))
    }

    /// Looks up a cached [`RawOutput`] for `key`.
    pub fn get(&self, key: &CacheKey) -> Result<Option<RawOutput>, AdapterError> {
        let path = self.entry_path(key);
        if !path.is_file() {
            return Ok(None);
        }
        let bytes = std::fs::read(&path).map_err(|e| AdapterError::CacheError {
            message: format!("failed to read cache entry {}: {e}", path.display()),
        })?;
        let mut raw: RawOutput =
            serde_json::from_slice(&bytes).map_err(|e| AdapterError::CacheError {
                message: format!("failed to decode cache entry {}: {e}", path.display()),
            })?;
        raw.cache_hit = true;
        Ok(Some(raw))
    }

    /// Stores `raw` under `key` using a temporary file and rename.
    pub fn put(&self, key: &CacheKey, raw: &RawOutput) -> Result<(), AdapterError> {
        let path = self.entry_path(key);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| AdapterError::CacheError {
                message: format!("failed to create cache dir {}: {e}", parent.display()),
            })?;
        }
        let bytes = serde_json::to_vec(raw).map_err(|e| AdapterError::CacheError {
            message: format!("failed to serialize cache entry: {e}"),
        })?;
        let tmp_name = format!(
            "{}.tmp.{}",
            path.file_name().and_then(|n| n.to_str()).unwrap_or("cache"),
            std::process::id()
        );
        let tmp_path = path.with_file_name(tmp_name);
        std::fs::write(&tmp_path, &bytes).map_err(|e| AdapterError::CacheError {
            message: format!(
                "failed to write temp cache entry {}: {e}",
                tmp_path.display()
            ),
        })?;
        if let Err(e) = std::fs::rename(&tmp_path, &path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(AdapterError::CacheError {
                message: format!("failed to commit cache entry {}: {e}", path.display()),
            });
        }
        Ok(())
    }
}

/// Parameters for a hardened subprocess execution.
#[derive(Debug, Clone)]
pub struct RunRequest {
    /// Logical tool identifier for logging and errors.
    pub tool_id: String,
    /// Path to the executable binary (never passed through a shell).
    pub executable: PathBuf,
    /// Argument vector passed directly to the process.
    pub args: Vec<OsString>,
    /// Optional working directory.
    pub cwd: Option<PathBuf>,
    /// Hard timeout before process-tree termination is triggered.
    pub timeout: Duration,
    /// Tool version string used for cache keying.
    pub tool_version: String,
    /// SHA-256 of the input artifact used for cache keying.
    pub input_sha256: String,
    /// Number of semaphore permits required (default 1; heavy tools use 2).
    pub permits: u32,
}

impl RunRequest {
    /// Builds a [`CacheKey`] from this request.
    pub fn cache_key(&self) -> CacheKey {
        let args = self
            .args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        CacheKey::new(self.tool_version.clone(), self.input_sha256.clone(), args)
    }
}

/// Runs an external tool using argument arrays only (no shell interpolation),
/// optional semaphore throttling, optional content-addressed disk cache, and a
/// hard timeout that kills the entire process tree on Windows.
pub async fn run_command(
    req: &RunRequest,
    semaphore: Option<&Semaphore>,
    cache: Option<&DiskCache>,
) -> Result<RawOutput, AdapterError> {
    run_command_capturing_file(req, semaphore, cache, None, false).await
}

/// Returns `true` if `args` contains a flag that writes output files/folders to disk.
fn has_output_path_arg(args: &[OsString]) -> bool {
    args.iter().any(|a| {
        let s = a.to_string_lossy();
        matches!(
            s.as_ref(),
            "--out" | "-o" | "--output" | "-d" | "--output-dir"
        ) || s.starts_with("--out=")
            || s.starts_with("--output=")
            || s.starts_with("--output-dir=")
    })
}

/// Runs an external tool and optionally captures `output_file` into `RawOutput.stdout`
/// **before** writing to `DiskCache`, optionally deleting the file immediately afterwards.
///
/// Tools that write output files/folders to disk (e.g., `apktool`, `jadx`, `dex2jar`) are
/// never served from or written to `DiskCache`, because the cache stores only command stdout/stderr
/// and not the generated directory tree (PERF-02).
pub async fn run_command_capturing_file(
    req: &RunRequest,
    semaphore: Option<&Semaphore>,
    cache: Option<&DiskCache>,
    output_file: Option<&Path>,
    delete_after_read: bool,
) -> Result<RawOutput, AdapterError> {
    let allow_cache = match output_file {
        Some(_) => true,
        None => !has_output_path_arg(&req.args),
    };
    let cache_key = req.cache_key();
    if allow_cache {
        if let Some(c) = cache {
            match c.get(&cache_key) {
                Ok(Some(mut hit)) => {
                    let recorded_files_present = hit.output_files.iter().all(|p| p.exists());
                    if !recorded_files_present {
                        debug!(
                            tool = %req.tool_id,
                            key = %cache_key.digest(),
                            "ignoring cache hit because recorded output file(s) are missing"
                        );
                    } else {
                        let mut restored_ok = true;
                        if let Some(report_path) = output_file {
                            if !delete_after_read {
                                if let Some(parent) = report_path.parent() {
                                    let _ = std::fs::create_dir_all(parent);
                                }
                                if std::fs::write(report_path, hit.stdout.as_bytes()).is_ok() {
                                    if !hit.output_files.contains(&report_path.to_path_buf()) {
                                        hit.output_files.push(report_path.to_path_buf());
                                    }
                                } else {
                                    restored_ok = false;
                                }
                            }
                        }
                        if restored_ok {
                            debug!(tool = %req.tool_id, key = %cache_key.digest(), "adapter cache hit");
                            return Ok(hit);
                        }
                    }
                }
                Ok(None) => {}
                Err(err) => {
                    warn!(tool = %req.tool_id, error = %err, "cache read failed; running tool");
                }
            }
        }
    }

    let _permit = match semaphore {
        Some(sem) => {
            let count = req.permits.max(1);
            let p = sem
                .acquire_many(count)
                .await
                .map_err(|_| AdapterError::SemaphoreClosed)?;
            Some(p)
        }
        None => None,
    };

    let started = Instant::now();
    let mut cmd = Command::new(&req.executable);
    // Python tools crash on Windows when printing non-cp1252 characters.
    cmd.env("PYTHONUTF8", "1");
    cmd.args(&req.args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    if let Some(ref cwd) = req.cwd {
        cmd.current_dir(cwd);
    }

    let argv: Vec<String> = req
        .args
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    debug!(
        tool = %req.tool_id,
        executable = %req.executable.display(),
        argv = ?argv,
        timeout_ms = req.timeout.as_millis() as u64,
        "spawning tool subprocess"
    );

    let mut child = cmd.spawn().map_err(|source| {
        if source.kind() == std::io::ErrorKind::NotFound {
            AdapterError::ToolNotFound {
                tool: req.tool_id.clone(),
                fix_command: None,
            }
        } else {
            AdapterError::SpawnFailed {
                tool: req.tool_id.clone(),
                source,
            }
        }
    })?;

    let child_pid = child.id();

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let stdout_task = tokio::spawn(async move {
        match stdout_pipe {
            Some(out) => read_capped(out, DEFAULT_MAX_STDOUT_BYTES).await,
            None => (Vec::new(), false),
        }
    });

    let stderr_task = tokio::spawn(async move {
        match stderr_pipe {
            Some(err) => read_capped(err, DEFAULT_MAX_STDERR_BYTES).await,
            None => (Vec::new(), false),
        }
    });

    let wait_res = tokio::time::timeout(req.timeout, child.wait()).await;

    let status = match wait_res {
        Ok(Ok(status)) => status,
        Ok(Err(source)) => {
            stdout_task.abort();
            stderr_task.abort();
            return Err(AdapterError::Io(source));
        }
        Err(_) => {
            warn!(
                tool = %req.tool_id,
                pid = ?child_pid,
                timeout_ms = req.timeout.as_millis() as u64,
                "tool timed out; terminating process tree"
            );
            kill_process_tree(child_pid).await;
            let _ = child.kill().await;
            let _ = child.wait().await;
            stdout_task.abort();
            stderr_task.abort();
            return Err(AdapterError::Timeout {
                tool: req.tool_id.clone(),
                timeout_ms: req.timeout.as_millis() as u64,
            });
        }
    };

    let (stdout_bytes, stdout_truncated) = stdout_task.await.unwrap_or_default();
    let (stderr_bytes, stderr_truncated) = stderr_task.await.unwrap_or_default();
    let output_truncated = stdout_truncated || stderr_truncated;

    let stdout = String::from_utf8_lossy(&stdout_bytes).into_owned();
    let stderr = String::from_utf8_lossy(&stderr_bytes).into_owned();
    let duration_ms = started.elapsed().as_millis() as u64;

    if output_truncated {
        warn!(
            tool = %req.tool_id,
            stdout_truncated,
            stderr_truncated,
            "tool output exceeded capture cap; skipping cache write"
        );
    }

    let mut raw = RawOutput {
        tool_id: req.tool_id.clone(),
        exit_code: status.code(),
        stdout,
        stderr,
        output_files: Vec::new(),
        duration_ms,
        cache_hit: false,
    };

    if let Some(report_path) = output_file {
        if report_path.is_file() {
            if let Ok(content) = std::fs::read_to_string(report_path) {
                raw.stdout = content;
            }
            if delete_after_read {
                let _ = std::fs::remove_file(report_path);
            } else {
                raw.output_files.push(report_path.to_path_buf());
            }
        } else if delete_after_read {
            let _ = std::fs::remove_file(report_path);
        }
    }

    if allow_cache && status.success() && !output_truncated {
        if let Some(c) = cache {
            if let Err(err) = c.put(&cache_key, &raw) {
                warn!(tool = %req.tool_id, error = %err, "cache write failed");
            }
        }
    }

    Ok(raw)
}

async fn read_capped<R: tokio::io::AsyncRead + Unpin>(
    reader: R,
    max_bytes: u64,
) -> (Vec<u8>, bool) {
    let mut buf = Vec::new();
    let limit = max_bytes.saturating_add(1);
    let _ = reader.take(limit).read_to_end(&mut buf).await;
    let truncated = (buf.len() as u64) > max_bytes;
    if truncated {
        buf.truncate(max_bytes as usize);
    }
    (buf, truncated)
}

/// Kills a process and all its descendant processes.
/// On Windows, invokes `taskkill /T /F /PID <pid>` using argument arrays only.
async fn kill_process_tree(pid: Option<u32>) {
    let Some(pid) = pid else {
        return;
    };

    #[cfg(windows)]
    {
        let mut kill_cmd = Command::new("taskkill");
        kill_cmd
            .args(["/T", "/F", "/PID", &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        let _ = tokio::time::timeout(Duration::from_secs(5), kill_cmd.status()).await;
    }

    #[cfg(not(windows))]
    {
        let mut pkill_cmd = Command::new("pkill");
        pkill_cmd
            .args(["-TERM", "-P", &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), pkill_cmd.status()).await;

        let mut kill_cmd = Command::new("kill");
        kill_cmd
            .args(["-KILL", &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        let _ = tokio::time::timeout(Duration::from_secs(3), kill_cmd.status()).await;
    }
}

/// Truncates captured stderr cleanly to at most `max_bytes` UTF-8 bytes.
///
/// Returns `None` when `s` is empty or whitespace-only.
pub fn truncate_stderr(s: &str, max_bytes: usize) -> Option<String> {
    let trimmed = s.trim();
    if trimmed.is_empty() || max_bytes == 0 {
        return None;
    }
    if trimmed.len() <= max_bytes {
        return Some(trimmed.to_string());
    }
    let mut start = trimmed.len().saturating_sub(max_bytes);
    while start < trimmed.len() && !trimmed.is_char_boundary(start) {
        start += 1;
    }
    Some(trimmed[start..].to_string())
}

/// Builds a [`StageHealth`] record indicating successful completion.
pub fn ok_health(
    stage: impl Into<String>,
    message: impl Into<String>,
    duration_ms: u64,
    cache_hit: bool,
) -> StageHealth {
    StageHealth {
        stage: stage.into(),
        status: StageStatus::Ok,
        message: message.into(),
        fix_command: None,
        duration_ms,
        cache_hit,
        stderr: None,
    }
}

/// Builds a visible [`StageHealth`] record for graceful degradation.
pub fn degraded_health(
    stage: impl Into<String>,
    message: impl Into<String>,
    fix_command: Option<String>,
    duration_ms: u64,
) -> StageHealth {
    degraded_health_with_stderr(stage, message, fix_command, duration_ms, None)
}

/// Builds a visible [`StageHealth`] record for graceful degradation with optional stderr.
pub fn degraded_health_with_stderr(
    stage: impl Into<String>,
    message: impl Into<String>,
    fix_command: Option<String>,
    duration_ms: u64,
    stderr: Option<String>,
) -> StageHealth {
    StageHealth {
        stage: stage.into(),
        status: StageStatus::Degraded,
        message: message.into(),
        fix_command,
        duration_ms,
        cache_hit: false,
        stderr,
    }
}

/// Converts an adapter run result into a visible [`StageHealth`] record so
/// tool failures degrade cleanly instead of crashing the pipeline.
pub fn health_from_result(
    stage: &str,
    result: &Result<RawOutput, AdapterError>,
    default_fix_command: Option<&str>,
) -> StageHealth {
    match result {
        Ok(raw) => match (raw.tool_id.as_str(), raw.exit_code) {
            ("osv-scanner", Some(127 | 128)) => ok_health(
                stage,
                "no supported lockfiles/packages found",
                raw.duration_ms,
                raw.cache_hit,
            ),
            ("osv-scanner", Some(0 | 1)) | ("gitleaks", Some(0 | 1)) => ok_health(
                stage,
                format!("{} completed", raw.tool_id),
                raw.duration_ms,
                raw.cache_hit,
            ),
            (_, Some(0) | None) => ok_health(
                stage,
                format!("{} completed", raw.tool_id),
                raw.duration_ms,
                raw.cache_hit,
            ),
            _ => degraded_health_with_stderr(
                stage,
                format!("{} exited with code {:?}", raw.tool_id, raw.exit_code),
                default_fix_command.map(str::to_string),
                raw.duration_ms,
                truncate_stderr(&raw.stderr, 2048),
            ),
        },
        Err(AdapterError::ToolNotFound { fix_command, .. }) => degraded_health(
            stage,
            format!("{stage} is unavailable"),
            fix_command
                .clone()
                .or_else(|| default_fix_command.map(str::to_string)),
            0,
        ),
        Err(err) => degraded_health(
            stage,
            err.to_string(),
            default_fix_command.map(str::to_string),
            0,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_key_is_deterministic_and_sensitive_to_inputs() {
        let k1 = CacheKey::new("1.0.0", "abc123", vec!["dump".into(), "badging".into()]);
        let k2 = CacheKey::new("1.0.0", "abc123", vec!["dump".into(), "badging".into()]);
        let k3 = CacheKey::new("1.0.1", "abc123", vec!["dump".into(), "badging".into()]);
        let k4 = CacheKey::new("1.0.0", "def456", vec!["dump".into(), "badging".into()]);
        let k5 = CacheKey::new("1.0.0", "abc123", vec!["dump".into(), "xmltree".into()]);
        let k6 = CacheKey::new("1.0.0", "abc123", vec!["dumpbadging".into()]);

        assert_eq!(k1.digest(), k2.digest());
        assert_ne!(k1.digest(), k3.digest());
        assert_ne!(k1.digest(), k4.digest());
        assert_ne!(k1.digest(), k5.digest());
        // Length-prefixing avoids boundary collisions between args.
        assert_ne!(k1.digest(), k6.digest());
    }

    #[test]
    fn disk_cache_roundtrip_sets_cache_hit() -> Result<(), AdapterError> {
        let dir = tempfile::tempdir()?;
        let cache = DiskCache::new(dir.path().to_path_buf());
        let key = CacheKey::new("2.0.0", "sha256hex", vec!["verify".into()]);

        assert!(cache.get(&key)?.is_none());

        let raw = RawOutput {
            tool_id: "apksigner".into(),
            exit_code: Some(0),
            stdout: "Verifies".into(),
            stderr: String::new(),
            output_files: Vec::new(),
            duration_ms: 42,
            cache_hit: false,
        };
        cache.put(&key, &raw)?;

        let Some(hit) = cache.get(&key)? else {
            panic!("expected cached entry");
        };
        assert!(hit.cache_hit);
        assert_eq!(hit.stdout, "Verifies");
        assert_eq!(hit.tool_id, "apksigner");
        Ok(())
    }

    #[tokio::test]
    async fn read_capped_truncates_at_limit() {
        let data = b"0123456789abcdef";
        let (out, truncated) = read_capped(std::io::Cursor::new(&data[..]), 6).await;
        assert_eq!(out, b"012345");
        assert!(truncated);
    }

    #[test]
    fn cache_key_normalizes_volatile_output_paths() {
        let k1 = CacheKey::new(
            "jadx-1.5.0",
            "abc123",
            vec![
                "--threads".into(),
                "4".into(),
                "--out".into(),
                "/tmp/run1".into(),
            ],
        );
        let k2 = CacheKey::new(
            "jadx-1.5.0",
            "abc123",
            vec![
                "--threads".into(),
                "4".into(),
                "--out".into(),
                "/tmp/run2".into(),
            ],
        );
        assert_eq!(k1.digest(), k2.digest());
    }

    #[test]
    fn health_from_error_degrades_with_fix_command() {
        let err: Result<RawOutput, AdapterError> = Err(AdapterError::ToolNotFound {
            tool: "apkid".into(),
            fix_command: None,
        });
        let health = health_from_result("apkid", &err, Some("starcy tools install apkid"));
        assert_eq!(health.status, StageStatus::Degraded);
        assert_eq!(
            health.fix_command.as_deref(),
            Some("starcy tools install apkid")
        );
    }

    #[tokio::test]
    async fn run_command_captures_stdout_and_enforces_timeout() -> Result<(), AdapterError> {
        #[cfg(windows)]
        let (exec, ok_args, sleep_args) = (
            PathBuf::from("cmd.exe"),
            vec![OsString::from("/C"), OsString::from("echo hello-starcy")],
            vec![
                OsString::from("/C"),
                OsString::from("ping -n 10 127.0.0.1 >nul"),
            ],
        );

        #[cfg(not(windows))]
        let (exec, ok_args, sleep_args) = (
            PathBuf::from("sh"),
            vec![OsString::from("-c"), OsString::from("echo hello-starcy")],
            vec![OsString::from("-c"), OsString::from("sleep 10")],
        );

        let dir = tempfile::tempdir()?;
        let cache = DiskCache::new(dir.path().to_path_buf());
        let sem = Semaphore::new(2);

        let ok_req = RunRequest {
            tool_id: "echo-test".into(),
            executable: exec.clone(),
            args: ok_args,
            cwd: None,
            timeout: Duration::from_secs(5),
            tool_version: "1".into(),
            input_sha256: "deadbeef".into(),
            permits: 1,
        };
        let first = run_command(&ok_req, Some(&sem), Some(&cache)).await?;
        assert!(!first.cache_hit);
        assert!(first.stdout.contains("hello-starcy"));

        let second = run_command(&ok_req, Some(&sem), Some(&cache)).await?;
        assert!(second.cache_hit);
        assert_eq!(second.stdout, first.stdout);

        let timeout_req = RunRequest {
            tool_id: "timeout-test".into(),
            executable: exec,
            args: sleep_args,
            cwd: None,
            timeout: Duration::from_millis(250),
            tool_version: "1".into(),
            input_sha256: "cafebabe".into(),
            permits: 1,
        };
        let err = run_command(&timeout_req, Some(&sem), None).await;
        assert!(matches!(err, Err(AdapterError::Timeout { .. })));
        Ok(())
    }

    #[tokio::test]
    async fn output_writing_tool_does_not_lose_files_on_second_run_with_new_dir(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::TempDir::new()?;
        let cache = DiskCache::new(dir.path().join("cache"));
        let sem = Semaphore::new(2);
        let out1 = dir.path().join("run1");
        let out2 = dir.path().join("run2");
        std::fs::create_dir_all(&out1)?;
        std::fs::create_dir_all(&out2)?;

        #[cfg(windows)]
        let (exec, make_args) = {
            let script = dir.path().join("stub.cmd");
            std::fs::write(
                &script,
                "@echo off\r\necho decompiled>\"%2\\decompiled.java\"\r\n",
            )?;
            (
                script,
                (|d: &Path| vec![OsString::from("--out"), d.as_os_str().to_os_string()])
                    as fn(&Path) -> Vec<OsString>,
            )
        };
        #[cfg(not(windows))]
        let (exec, make_args) = {
            let script = dir.path().join("stub.sh");
            std::fs::write(
                &script,
                "#!/bin/sh\necho decompiled > \"$2/decompiled.java\"\n",
            )?;
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&script)?.permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&script, perms)?;
            (
                script,
                (|d: &Path| vec![OsString::from("--out"), d.as_os_str().to_os_string()])
                    as fn(&Path) -> Vec<OsString>,
            )
        };

        let req1 = RunRequest {
            tool_id: "stub-decompiler".into(),
            executable: exec.clone(),
            args: make_args(&out1),
            cwd: None,
            timeout: Duration::from_secs(5),
            tool_version: "1.0".into(),
            input_sha256: "abc123".into(),
            permits: 1,
        };
        let r1 = run_command(&req1, Some(&sem), Some(&cache)).await?;
        assert!(!r1.cache_hit);
        assert!(out1.join("decompiled.java").is_file());

        let req2 = RunRequest {
            args: make_args(&out2),
            ..req1
        };
        let r2 = run_command(&req2, Some(&sem), Some(&cache)).await?;
        assert!(
            !r2.cache_hit,
            "folder-writing tool must not hit metadata-only cache"
        );
        assert!(
            out2.join("decompiled.java").is_file(),
            "second run must produce output files"
        );
        Ok(())
    }

    #[tokio::test]
    async fn cache_hit_rejected_when_recorded_output_file_missing_and_restored_for_captured_file(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::TempDir::new()?;
        let cache = DiskCache::new(dir.path().join("cache"));
        let sem = Semaphore::new(2);

        #[cfg(windows)]
        let (exec, args) = (
            PathBuf::from("cmd"),
            vec![OsString::from("/C"), OsString::from("echo fresh-run")],
        );
        #[cfg(not(windows))]
        let (exec, args) = (
            PathBuf::from("sh"),
            vec![OsString::from("-c"), OsString::from("echo fresh-run")],
        );

        let req = RunRequest {
            tool_id: "missing-file-test".into(),
            executable: exec.clone(),
            args: args.clone(),
            cwd: None,
            timeout: Duration::from_secs(5),
            tool_version: "1.0".into(),
            input_sha256: "feedface".into(),
            permits: 1,
        };
        // Seed cache with a recorded output file that no longer exists on disk.
        let missing = dir.path().join("deleted-output.txt");
        let seeded = RawOutput {
            tool_id: req.tool_id.clone(),
            exit_code: Some(0),
            stdout: "stale-cached".into(),
            stderr: String::new(),
            output_files: vec![missing],
            duration_ms: 1,
            cache_hit: false,
        };
        cache.put(&req.cache_key(), &seeded)?;

        let res = run_command(&req, Some(&sem), Some(&cache)).await?;
        assert!(
            !res.cache_hit,
            "must NOT return cache hit when recorded output_files entry is missing"
        );
        assert!(res.stdout.contains("fresh-run"));

        // Now test run_command_capturing_file with delete_after_read=false restores the file.
        let report_path = dir.path().join("report.json");
        #[cfg(windows)]
        let (cap_exec, cap_args) = {
            let script = dir.path().join("cap.cmd");
            std::fs::write(&script, "@echo off\r\necho ok>\"%1\"\r\n")?;
            (script, vec![report_path.as_os_str().to_os_string()])
        };
        #[cfg(not(windows))]
        let (cap_exec, cap_args) = {
            let script = dir.path().join("cap.sh");
            std::fs::write(&script, "#!/bin/sh\necho ok > \"$1\"\n")?;
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&script)?.permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&script, perms)?;
            (script, vec![report_path.as_os_str().to_os_string()])
        };
        let req_file = RunRequest {
            tool_id: "cap-file-test".into(),
            executable: cap_exec,
            args: cap_args,
            cwd: None,
            timeout: Duration::from_secs(5),
            tool_version: "1.0".into(),
            input_sha256: "cafebabe".into(),
            permits: 1,
        };
        let f1 = run_command_capturing_file(
            &req_file,
            Some(&sem),
            Some(&cache),
            Some(&report_path),
            false,
        )
        .await?;
        assert!(!f1.cache_hit);
        assert!(report_path.is_file());

        // Clear the output file before run 2; missing recorded output_files triggers a fresh run.
        std::fs::remove_file(&report_path)?;
        let f2 = run_command_capturing_file(
            &req_file,
            Some(&sem),
            Some(&cache),
            Some(&report_path),
            false,
        )
        .await?;
        assert!(
            report_path.is_file(),
            "run 2 must leave captured output file present on disk (cache_hit={})",
            f2.cache_hit
        );
        Ok(())
    }
}
