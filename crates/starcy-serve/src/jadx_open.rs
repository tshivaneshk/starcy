//! `starcy://` URI validation, JADX GUI capability detection/launch, and
//! Windows `HKCU` protocol handler registration.

#[cfg(windows)]
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};

use crate::error::ServeError;

/// Parsed and strictly validated `starcy://open?scan=<id>&class=<fqcn>&line=<n>` URI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StarcyUri {
    /// Scan identifier (safe ASCII filename characters only).
    pub scan: String,
    /// Fully qualified Java/Kotlin class name.
    pub class: String,
    /// Optional 1-based line number.
    pub line: Option<u32>,
}

/// Detected navigation capabilities for a `jadx-gui` executable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JadxGuiCaps {
    /// Path to the `jadx-gui` executable that was inspected.
    pub path: PathBuf,
    /// Whether the executable advertises a direct class-navigation CLI flag.
    pub supports_direct_nav: bool,
    /// The detected navigation flag, if supported (e.g., `--select-class`).
    pub nav_flag: Option<String>,
}

/// Outcome of an `open_in_jadx` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenResult {
    /// Whether a `jadx-gui` process was spawned.
    pub launched: bool,
    /// Whether direct class/line navigation flags were passed to `jadx-gui`.
    pub used_direct_nav: bool,
    /// String intended for clipboard pasting (`class` or `class:line`).
    pub clipboard_text: String,
    /// Whether `clipboard_text` was successfully copied to the OS clipboard.
    pub copied_to_clipboard: bool,
    /// Project file (`.jadx`) or directory opened (or targeted).
    pub target_path: PathBuf,
}

impl StarcyUri {
    /// Parse and strictly validate a `starcy://open?scan=<id>&class=<fqcn>&line=<n>` URI.
    pub fn parse(raw: &str) -> Result<Self, ServeError> {
        if raw.chars().any(|c| c.is_control()) {
            return Err(ServeError::InvalidUri(
                "control characters are forbidden".to_string(),
            ));
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(ServeError::InvalidUri("empty URI".to_string()));
        }
        if trimmed.contains('#') {
            return Err(ServeError::InvalidUri(
                "URI fragments are not allowed".to_string(),
            ));
        }

        let rest = trimmed
            .strip_prefix("starcy://")
            .ok_or_else(|| ServeError::InvalidUri("scheme must be starcy://".to_string()))?;

        let (action, query) = rest
            .split_once('?')
            .ok_or_else(|| ServeError::InvalidUri("missing query string".to_string()))?;

        if action != "open" {
            return Err(ServeError::InvalidUri(format!(
                "unsupported action '{action}'; expected 'open'"
            )));
        }

        let mut scan: Option<String> = None;
        let mut class: Option<String> = None;
        let mut line: Option<u32> = None;

        for pair in query.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (raw_key, raw_val) = pair.split_once('=').ok_or_else(|| {
                ServeError::InvalidUri(format!("malformed query parameter '{pair}'"))
            })?;
            let key = percent_decode(raw_key)?;
            let value = percent_decode(raw_val)?;

            match key.as_str() {
                "scan" => {
                    if scan.is_some() {
                        return Err(ServeError::InvalidUri(
                            "duplicate 'scan' parameter".to_string(),
                        ));
                    }
                    validate_scan_id(&value)?;
                    scan = Some(value);
                }
                "class" => {
                    if class.is_some() {
                        return Err(ServeError::InvalidUri(
                            "duplicate 'class' parameter".to_string(),
                        ));
                    }
                    validate_fqcn(&value)?;
                    class = Some(value);
                }
                "line" => {
                    if line.is_some() {
                        return Err(ServeError::InvalidUri(
                            "duplicate 'line' parameter".to_string(),
                        ));
                    }
                    line = Some(parse_line_number(&value)?);
                }
                other => {
                    return Err(ServeError::InvalidUri(format!(
                        "unexpected query parameter '{other}'"
                    )));
                }
            }
        }

        let scan = scan.ok_or_else(|| ServeError::InvalidUri("missing 'scan'".to_string()))?;
        let class = class.ok_or_else(|| ServeError::InvalidUri("missing 'class'".to_string()))?;

        Ok(Self { scan, class, line })
    }
}

/// Strictly validate a scan identifier (`[A-Za-z0-9._-]+`, no `..`, no whitespace).
pub fn validate_scan_id(scan: &str) -> Result<(), ServeError> {
    if scan.is_empty() {
        return Err(ServeError::InvalidField {
            field: "scan",
            reason: "cannot be empty".to_string(),
        });
    }
    if scan.len() > 128 {
        return Err(ServeError::InvalidField {
            field: "scan",
            reason: "exceeds maximum length of 128".to_string(),
        });
    }
    if scan.contains("..") {
        return Err(ServeError::InvalidField {
            field: "scan",
            reason: "path traversal '..' is forbidden".to_string(),
        });
    }
    if !scan
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    {
        return Err(ServeError::InvalidField {
            field: "scan",
            reason: "contains forbidden characters".to_string(),
        });
    }
    if scan.starts_with('.') {
        return Err(ServeError::InvalidField {
            field: "scan",
            reason: "cannot start with '.'".to_string(),
        });
    }
    Ok(())
}

/// Strictly validate a Java/Kotlin fully qualified class name.
///
/// Allows ASCII alphanumerics plus `_`, `$`, and `.` segment separators.
/// Rejects empty strings, whitespace, `..`, leading/trailing dots, and any
/// shell metacharacters.
pub fn validate_fqcn(class: &str) -> Result<(), ServeError> {
    if class.is_empty() {
        return Err(ServeError::InvalidField {
            field: "class",
            reason: "cannot be empty".to_string(),
        });
    }
    if class.len() > 512 {
        return Err(ServeError::InvalidField {
            field: "class",
            reason: "exceeds maximum length of 512".to_string(),
        });
    }
    if class.contains("..") {
        return Err(ServeError::InvalidField {
            field: "class",
            reason: "path traversal '..' is forbidden".to_string(),
        });
    }
    if class.starts_with('.') || class.ends_with('.') {
        return Err(ServeError::InvalidField {
            field: "class",
            reason: "cannot start or end with '.'".to_string(),
        });
    }
    if !class
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$' || b == b'.')
    {
        return Err(ServeError::InvalidField {
            field: "class",
            reason: "contains forbidden characters".to_string(),
        });
    }
    for segment in class.split('.') {
        if segment.is_empty() {
            return Err(ServeError::InvalidField {
                field: "class",
                reason: "empty package/class segment".to_string(),
            });
        }
    }
    Ok(())
}

fn parse_line_number(value: &str) -> Result<u32, ServeError> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ServeError::InvalidField {
            field: "line",
            reason: "must be a positive integer".to_string(),
        });
    }
    let parsed = value.parse::<u32>().map_err(|_| ServeError::InvalidField {
        field: "line",
        reason: "integer out of range".to_string(),
    })?;
    if parsed == 0 {
        return Err(ServeError::InvalidField {
            field: "line",
            reason: "line number must be >= 1".to_string(),
        });
    }
    Ok(parsed)
}

fn percent_decode(input: &str) -> Result<String, ServeError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(ServeError::InvalidUri(
                    "incomplete percent-escape".to_string(),
                ));
            }
            let hi = hex_nibble(bytes[i + 1])?;
            let lo = hex_nibble(bytes[i + 2])?;
            let decoded = (hi << 4) | lo;
            if decoded == 0 {
                return Err(ServeError::InvalidUri(
                    "null byte in percent-escape is forbidden".to_string(),
                ));
            }
            out.push(decoded);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out)
        .map_err(|_| ServeError::InvalidUri("invalid UTF-8 in query parameter".to_string()))
}

fn hex_nibble(byte: u8) -> Result<u8, ServeError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(ServeError::InvalidUri("invalid hex digit in escape".into())),
    }
}

/// Inspect `jadx-gui --help` output to detect direct navigation capabilities.
pub fn parse_jadx_help_caps(path: &Path, help_text: &str) -> JadxGuiCaps {
    let candidates = ["--select-class", "--open-class", "--goto", "--single-class"];
    let nav_flag = candidates
        .iter()
        .find(|flag| help_text.contains(*flag))
        .map(|s| (*s).to_string());
    JadxGuiCaps {
        path: path.to_path_buf(),
        supports_direct_nav: nav_flag.is_some(),
        nav_flag,
    }
}

/// Probe `jadx-gui` at `jadx_gui_path` for direct class-navigation CLI flags.
pub fn detect_jadx_gui_caps(jadx_gui_path: &Path) -> JadxGuiCaps {
    let output = Command::new(jadx_gui_path)
        .arg("--help")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output();

    match output {
        Ok(out) => {
            let mut combined = String::from_utf8_lossy(&out.stdout).into_owned();
            combined.push('\n');
            combined.push_str(&String::from_utf8_lossy(&out.stderr));
            parse_jadx_help_caps(jadx_gui_path, &combined)
        }
        Err(_) => JadxGuiCaps {
            path: jadx_gui_path.to_path_buf(),
            supports_direct_nav: false,
            nav_flag: None,
        },
    }
}

/// Resolve the retained work directory for a scan (`work_dir` recorded in `report.json`
/// when `--keep-cache` was used, or `scan_dir` itself for legacy layouts).
pub fn resolve_work_dir(scan_dir: &Path) -> Option<PathBuf> {
    let report_path = scan_dir.join("report.json");
    if let Ok(text) = std::fs::read_to_string(&report_path) {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) {
            if let Some(wd) = val.get("work_dir").and_then(|v| v.as_str()) {
                let p = PathBuf::from(wd);
                if p.is_dir() {
                    return Some(p);
                }
            }
        }
    }
    if scan_dir.join("jadx").is_dir() || scan_dir.join("apktool").is_dir() {
        return Some(scan_dir.to_path_buf());
    }
    None
}

/// Find the best `.jadx` project file or `jadx/` directory for `scan_dir`.
pub fn resolve_jadx_target(scan_dir: &Path) -> PathBuf {
    if let Ok(entries) = std::fs::read_dir(scan_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) == Some("jadx") && p.is_file() {
                return p;
            }
        }
    }
    let work_base = resolve_work_dir(scan_dir).unwrap_or_else(|| scan_dir.to_path_buf());
    let jadx_subdir = work_base.join("jadx");
    if let Ok(entries) = std::fs::read_dir(&jadx_subdir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) == Some("jadx") && p.is_file() {
                return p;
            }
        }
    }
    if jadx_subdir.is_dir() {
        return jadx_subdir;
    }
    scan_dir.to_path_buf()
}

/// Format clipboard reference text (`class:line` or `class`).
pub fn format_clipboard_ref(class: &str, line: Option<u32>) -> String {
    match line {
        Some(n) => format!("{class}:{n}"),
        None => class.to_string(),
    }
}

/// Launch `jadx-gui` for the given `scan_dir`, `class`, and optional `line`.
///
/// Never uses shell interpolation. When `jadx-gui` does not support direct
/// class-navigation flags, launches the `.jadx` project (or `jadx/` folder)
/// and attempts to copy `class:line` to the Windows clipboard via stdin to
/// PowerShell `Set-Clipboard`.
pub fn open_in_jadx(
    scan_dir: &Path,
    class: &str,
    line: Option<u32>,
    jadx_gui_path: Option<&Path>,
) -> Result<OpenResult, ServeError> {
    validate_fqcn(class)?;
    if let Some(n) = line {
        if n == 0 {
            return Err(ServeError::InvalidField {
                field: "line",
                reason: "line number must be >= 1".to_string(),
            });
        }
    }

    let clipboard_text = format_clipboard_ref(class, line);
    let target_path = resolve_jadx_target(scan_dir);

    let Some(gui_path) = jadx_gui_path else {
        let copied = copy_to_clipboard(&clipboard_text);
        return Ok(OpenResult {
            launched: false,
            used_direct_nav: false,
            clipboard_text,
            copied_to_clipboard: copied,
            target_path,
        });
    };

    let caps = detect_jadx_gui_caps(gui_path);
    let mut cmd = Command::new(gui_path);
    let used_direct_nav = if let Some(ref flag) = caps.nav_flag {
        cmd.arg(flag).arg(class);
        if let Some(n) = line {
            if flag == "--goto" {
                cmd.arg(n.to_string());
            }
        }
        cmd.arg(&target_path);
        true
    } else {
        cmd.arg(&target_path);
        false
    };

    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| ServeError::Process {
            program: gui_path.display().to_string(),
            message: e.to_string(),
        })?;

    let copied_to_clipboard = if used_direct_nav {
        false
    } else {
        copy_to_clipboard(&clipboard_text)
    };

    Ok(OpenResult {
        launched: true,
        used_direct_nav,
        clipboard_text,
        copied_to_clipboard,
        target_path,
    })
}

/// Copy `text` to the system clipboard on Windows using PowerShell stdin
/// (completely immune to command/argument interpolation).
#[cfg(windows)]
fn copy_to_clipboard(text: &str) -> bool {
    let mut child = match Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "[Console]::In.ReadToEnd() | Set-Clipboard",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(_) => return false,
    };

    if let Some(mut stdin) = child.stdin.take() {
        if stdin.write_all(text.as_bytes()).is_err() {
            return false;
        }
    }
    child.wait().map(|s| s.success()).unwrap_or(false)
}

#[cfg(not(windows))]
fn copy_to_clipboard(_text: &str) -> bool {
    false
}

/// Build the `reg.exe` argument arrays required to register `starcy://` under
/// `HKCU\Software\Classes\starcy` (no administrator privileges required).
pub fn build_reg_commands(exe_path: &Path) -> Result<Vec<Vec<String>>, ServeError> {
    let exe_str = exe_path.to_str().ok_or_else(|| ServeError::InvalidField {
        field: "exe_path",
        reason: "path must be valid UTF-8".to_string(),
    })?;
    if exe_str.is_empty() {
        return Err(ServeError::InvalidField {
            field: "exe_path",
            reason: "path cannot be empty".to_string(),
        });
    }
    if exe_str.contains('"') || exe_str.chars().any(|c| c.is_control()) {
        return Err(ServeError::InvalidField {
            field: "exe_path",
            reason: "contains forbidden quote or control characters".to_string(),
        });
    }

    let command_value = format!("\"{exe_str}\" open --uri \"%1\"");

    Ok(vec![
        vec![
            "add".to_string(),
            r"HKCU\Software\Classes\starcy".to_string(),
            "/ve".to_string(),
            "/d".to_string(),
            "URL:Starcy Protocol".to_string(),
            "/f".to_string(),
        ],
        vec![
            "add".to_string(),
            r"HKCU\Software\Classes\starcy".to_string(),
            "/v".to_string(),
            "URL Protocol".to_string(),
            "/d".to_string(),
            String::new(),
            "/f".to_string(),
        ],
        vec![
            "add".to_string(),
            r"HKCU\Software\Classes\starcy\shell\open\command".to_string(),
            "/ve".to_string(),
            "/d".to_string(),
            command_value,
            "/f".to_string(),
        ],
    ])
}

/// Register the `starcy://` custom URL protocol for the current user under
/// `HKCU\Software\Classes\starcy` on Windows using `reg.exe add` arg arrays.
#[cfg(windows)]
pub fn register_starcy_protocol(exe_path: &Path) -> Result<(), ServeError> {
    let commands = build_reg_commands(exe_path)?;
    for args in commands {
        let status = Command::new("reg.exe")
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()
            .map_err(|e| ServeError::Process {
                program: "reg.exe".to_string(),
                message: e.to_string(),
            })?;

        if !status.status.success() {
            let stderr = String::from_utf8_lossy(&status.stderr).trim().to_string();
            return Err(ServeError::Process {
                program: "reg.exe".to_string(),
                message: if stderr.is_empty() {
                    format!("exited with status {}", status.status)
                } else {
                    stderr
                },
            });
        }
    }
    Ok(())
}

/// Non-Windows stub returning [`ServeError::UnsupportedPlatform`].
#[cfg(not(windows))]
pub fn register_starcy_protocol(_exe_path: &Path) -> Result<(), ServeError> {
    Err(ServeError::UnsupportedPlatform(
        "HKCU protocol registration is Windows-only".to_string(),
    ))
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn valid_starcy_uri_with_line() {
        let uri =
            StarcyUri::parse("starcy://open?scan=abc-123_v1&class=com.example.Main$Inner&line=42")
                .expect("should parse valid URI");
        assert_eq!(uri.scan, "abc-123_v1");
        assert_eq!(uri.class, "com.example.Main$Inner");
        assert_eq!(uri.line, Some(42));
    }

    #[test]
    fn valid_starcy_uri_without_line() {
        let uri = StarcyUri::parse("starcy://open?scan=scan01&class=com.example.App")
            .expect("should parse valid URI without line");
        assert_eq!(uri.line, None);
    }

    #[test]
    fn rejects_hostile_starcy_uris() {
        let cases = [
            "",
            "http://open?scan=s&class=com.example.A",
            "starcy://delete?scan=s&class=com.example.A",
            "starcy://open?scan=../evil&class=com.example.A",
            "starcy://open?scan=ok&class=com.example.A;calc",
            "starcy://open?scan=ok&class=com.example.A|whoami",
            "starcy://open?scan=ok&class=com.example.A&whoami",
            "starcy://open?scan=ok&class=com.example.A`id`",
            "starcy://open?scan=ok&class=com.example.A$(id)",
            "starcy://open?scan=ok&class=com.example.A%20B",
            "starcy://open?scan=ok&class=com.example..A",
            "starcy://open?scan=ok&class=com.example.A&line=0",
            "starcy://open?scan=ok&class=com.example.A&line=-5",
            "starcy://open?scan=ok&class=com.example.A&line=12;rm",
            "starcy://open?scan=ok&class=com.example.A&extra=1",
            "starcy://open?scan=ok&class=com.example.A%00",
            "starcy://open?scan=ok&class=com.example.A#frag",
            "starcy://open?scan=ok&class=com.example.A\r\n",
        ];
        for case in cases {
            assert!(
                StarcyUri::parse(case).is_err(),
                "expected rejection for URI: {case:?}"
            );
        }
    }

    #[test]
    fn parse_jadx_caps_detects_direct_nav_and_fallback() {
        let with_flag = parse_jadx_help_caps(
            Path::new("jadx-gui.exe"),
            "Options:\n  --select-class <fqcn>  open class in GUI\n",
        );
        assert!(with_flag.supports_direct_nav);
        assert_eq!(with_flag.nav_flag.as_deref(), Some("--select-class"));

        let without_flag = parse_jadx_help_caps(
            Path::new("jadx-gui.exe"),
            "Options:\n  -h, --help  print help\n",
        );
        assert!(!without_flag.supports_direct_nav);
        assert_eq!(without_flag.nav_flag, None);
    }

    #[test]
    fn build_reg_commands_validates_and_avoids_shell() {
        let cmds =
            build_reg_commands(Path::new(r"C:\Tools\starcy.exe")).expect("valid path succeeds");
        assert_eq!(cmds.len(), 3);
        assert_eq!(cmds[0][1], r"HKCU\Software\Classes\starcy");
        assert_eq!(cmds[2][4], r#""C:\Tools\starcy.exe" open --uri "%1""#);

        assert!(build_reg_commands(Path::new("C:\\bad\"path\\starcy.exe")).is_err());
        assert!(build_reg_commands(Path::new("")).is_err());
    }
}
