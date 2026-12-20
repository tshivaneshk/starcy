//! Runtime environment checks for Java 17+ and Python 3.10+.

use regex::Regex;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

/// Structured result of checking a required runtime (Java, Python, etc.).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeCheck {
    pub name: String,
    pub found: bool,
    pub version: Option<String>,
    pub major: Option<u32>,
    pub minor: Option<u32>,
    pub required: String,
    pub satisfied: bool,
    pub path: Option<PathBuf>,
    pub fix_command: Option<String>,
}

fn java_version_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(?:openjdk|java)(?:\s+version)?\s+"?(\d+)(?:\.(\d+))?(?:\.(\d+))?([^"\s]*)"#,
        )
        .ok()
    })
    .as_ref()
}

fn python_version_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\bpython\s+(\d+)\.(\d+)(?:\.(\d+))?([^\s]*)").ok())
        .as_ref()
}

/// Parses Java version output from `java -version` (stderr and/or stdout).
///
/// Supports OpenJDK 17, 21, 25 (including single-integer `"25"` and EA tags),
/// as well as legacy `1.8.0_xxx` strings (reported as major=8).
pub fn parse_java_version(output: &str) -> Option<(u32, u32, String)> {
    let re = java_version_re()?;
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(caps) = re.captures(trimmed) {
            let first: u32 = caps.get(1)?.as_str().parse().ok()?;
            let second: u32 = caps
                .get(2)
                .and_then(|m| m.as_str().parse().ok())
                .unwrap_or(0);
            let patch = caps.get(3).map(|m| m.as_str());
            let suffix = caps.get(4).map(|m| m.as_str()).unwrap_or("");

            let raw = match (caps.get(2).map(|m| m.as_str()), patch) {
                (Some(s), Some(p)) => format!("{first}.{s}.{p}{suffix}"),
                (Some(s), None) => format!("{first}.{s}{suffix}"),
                (None, _) => format!("{first}{suffix}"),
            };

            // Legacy Java 1.x numbering (e.g., 1.8.0_401 -> major 8).
            if first == 1 && second > 0 {
                return Some((second, 0, raw));
            }
            return Some((first, second, raw));
        }
    }
    None
}

/// Parses Python version output from `python --version` (stdout and/or stderr).
pub fn parse_python_version(output: &str) -> Option<(u32, u32, String)> {
    let re = python_version_re()?;
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(caps) = re.captures(trimmed) {
            let major: u32 = caps.get(1)?.as_str().parse().ok()?;
            let minor: u32 = caps.get(2)?.as_str().parse().ok()?;
            let patch = caps.get(3).map(|m| m.as_str());
            let suffix = caps.get(4).map(|m| m.as_str()).unwrap_or("");
            let raw = match patch {
                Some(p) => format!("{major}.{minor}.{p}{suffix}"),
                None => format!("{major}.{minor}{suffix}"),
            };
            return Some((major, minor, raw));
        }
    }
    None
}

/// Probes Java availability and verifies `major >= min_major` (default 17).
pub fn check_java(min_major: u32) -> RuntimeCheck {
    let required = format!(">={min_major}");
    let fix = Some(format!(
        "Install OpenJDK {min_major}+ (e.g. `winget install EclipseAdoptium.Temurin.21.JDK`) and ensure `java` is on PATH or set JAVA_HOME"
    ));

    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(java_home) = std::env::var_os("JAVA_HOME") {
        let bin_name = if cfg!(windows) { "java.exe" } else { "java" };
        let candidate = PathBuf::from(java_home).join("bin").join(bin_name);
        if candidate.is_file() {
            candidates.push(candidate);
        }
    }
    candidates.push(PathBuf::from("java"));

    for program in candidates {
        if let Ok(output) = Command::new(&program).args(["-version"]).output() {
            let combined = format!(
                "{}\n{}",
                String::from_utf8_lossy(&output.stderr),
                String::from_utf8_lossy(&output.stdout)
            );
            if let Some((major, minor, version)) = parse_java_version(&combined) {
                let satisfied = major >= min_major;
                return RuntimeCheck {
                    name: "java".to_string(),
                    found: true,
                    version: Some(version),
                    major: Some(major),
                    minor: Some(minor),
                    required,
                    satisfied,
                    path: Some(program),
                    fix_command: if satisfied { None } else { fix },
                };
            }
        }
    }

    RuntimeCheck {
        name: "java".to_string(),
        found: false,
        version: None,
        major: None,
        minor: None,
        required,
        satisfied: false,
        path: None,
        fix_command: fix,
    }
}

/// Probes Python availability and verifies `(major, minor) >= (min_major, min_minor)` (default 3.10).
pub fn check_python(min_major: u32, min_minor: u32) -> RuntimeCheck {
    let required = format!(">={min_major}.{min_minor}");
    let fix = Some(format!(
        "Install Python {min_major}.{min_minor}+ (e.g. `winget install Python.Python.3.12`) and ensure `python` is on PATH"
    ));

    let candidates: &[&str] = if cfg!(windows) {
        &["python", "python3", "py"]
    } else {
        &["python3", "python"]
    };

    let mut fallback_old: Option<RuntimeCheck> = None;

    for prog in candidates {
        if let Ok(output) = Command::new(prog).args(["--version"]).output() {
            let combined = format!(
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            if let Some((major, minor, version)) = parse_python_version(&combined) {
                let satisfied = (major, minor) >= (min_major, min_minor);
                let check = RuntimeCheck {
                    name: "python".to_string(),
                    found: true,
                    version: Some(version),
                    major: Some(major),
                    minor: Some(minor),
                    required: required.clone(),
                    satisfied,
                    path: Some(PathBuf::from(prog)),
                    fix_command: if satisfied { None } else { fix.clone() },
                };
                if satisfied {
                    return check;
                }
                if fallback_old.is_none() {
                    fallback_old = Some(check);
                }
            }
        }
    }

    fallback_old.unwrap_or(RuntimeCheck {
        name: "python".to_string(),
        found: false,
        version: None,
        major: None,
        minor: None,
        required,
        satisfied: false,
        path: None,
        fix_command: fix,
    })
}

/// Checks whether a Python module is importable using argument arrays only.
///
/// Validates `module` against `[A-Za-z0-9_.-]+` before executing Python.
pub fn check_python_module(python_path: &Path, module: &str) -> Option<String> {
    if module.is_empty()
        || !module
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-')
    {
        return None;
    }

    let script = format!(
        "import importlib.metadata as m, importlib; importlib.import_module('{module}'); print(m.version('{module}'))"
    );
    let output = Command::new(python_path)
        .args(["-c", &script])
        .output()
        .ok()?;
    if output.status.success() {
        let ver = String::from_utf8_lossy(&output.stdout).trim().to_string();
        return if ver.is_empty() {
            Some("installed".to_string())
        } else {
            Some(ver)
        };
    }

    // Some packages have different distribution names than import names.
    let fallback_script = format!("import importlib; importlib.import_module('{module}')");
    let fb = Command::new(python_path)
        .args(["-c", &fallback_script])
        .output()
        .ok()?;
    if fb.status.success() {
        Some("installed".to_string())
    } else {
        None
    }
}
