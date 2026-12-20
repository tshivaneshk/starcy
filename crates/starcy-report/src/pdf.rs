//! Optional headless browser PDF export for Starcy HTML reports.
//!
//! Invokes an installed Chromium-based browser (Microsoft Edge or Google Chrome)
//! with `--headless --disable-gpu --print-to-pdf=...`. Returns
//! [`ReportError::BrowserNotFound`] when no supported browser is present so scans
//! never fail because of optional PDF rendering.

use std::path::{Path, PathBuf};
use std::process::Command;

use crate::error::ReportError;

/// Finds a Chromium-based browser executable suitable for headless PDF export.
pub fn find_headless_browser() -> Option<PathBuf> {
    let candidates = candidate_browser_paths();
    candidates.into_iter().find(|p| p.is_file())
}

#[cfg(windows)]
fn candidate_browser_paths() -> Vec<PathBuf> {
    let mut paths = vec![
        PathBuf::from(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
        PathBuf::from(r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"),
        PathBuf::from(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
        PathBuf::from(r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"),
        PathBuf::from(r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe"),
    ];

    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        let base = PathBuf::from(local_app_data);
        paths.push(base.join(r"Microsoft\Edge\Application\msedge.exe"));
        paths.push(base.join(r"Google\Chrome\Application\chrome.exe"));
        paths.push(base.join(r"BraveSoftware\Brave-Browser\Application\brave.exe"));
    }

    paths
}

#[cfg(not(windows))]
fn candidate_browser_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    let names = [
        "microsoft-edge",
        "google-chrome",
        "chromium",
        "chromium-browser",
    ];
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            for name in names {
                paths.push(dir.join(name));
            }
        }
    }
    paths
}

/// Converts a local filesystem path to a `file://` URL string suitable for headless browsers.
fn path_to_file_url(path: &Path) -> String {
    let resolved = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    let raw = resolved.to_string_lossy();
    // Strip Windows extended-length prefix (\\?\) if present from canonicalize().
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    let normalized = stripped.replace('\\', "/");

    let mut encoded = String::with_capacity(normalized.len() + 16);
    if normalized.starts_with('/') {
        encoded.push_str("file://");
    } else {
        encoded.push_str("file:///");
    }

    for byte in normalized.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' | b':' => {
                encoded.push(char::from(byte));
            }
            other => {
                encoded.push('%');
                const HEX: &[u8; 16] = b"0123456789ABCDEF";
                encoded.push(char::from(HEX[usize::from(other >> 4)]));
                encoded.push(char::from(HEX[usize::from(other & 0x0f)]));
            }
        }
    }
    encoded
}

/// Exports an already-rendered self-contained HTML report to PDF using headless Edge/Chrome.
///
/// Returns [`ReportError::BrowserNotFound`] if no supported browser executable is installed.
pub fn export_pdf_via_browser(html_path: &Path, pdf_path: &Path) -> Result<(), ReportError> {
    if !html_path.is_file() {
        return Err(ReportError::PdfExport {
            message: format!("HTML input file does not exist: {}", html_path.display()),
        });
    }

    let browser = find_headless_browser().ok_or(ReportError::BrowserNotFound)?;

    if let Some(parent) = pdf_path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            std::fs::create_dir_all(parent).map_err(|err| ReportError::PdfExport {
                message: format!(
                    "failed to create output directory {}: {err}",
                    parent.display()
                ),
            })?;
        }
    }

    let abs_pdf = if pdf_path.is_absolute() {
        pdf_path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(pdf_path))
            .unwrap_or_else(|_| pdf_path.to_path_buf())
    };

    let print_arg = format!("--print-to-pdf={}", abs_pdf.display());
    let file_url = path_to_file_url(html_path);

    let output = Command::new(&browser)
        .args([
            "--headless",
            "--disable-gpu",
            "--no-pdf-header-footer",
            "--disable-extensions",
        ])
        .arg(&print_arg)
        .arg(&file_url)
        .output()
        .map_err(|err| ReportError::PdfExport {
            message: format!("failed to launch {}: {err}", browser.display()),
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(ReportError::PdfExport {
            message: format!(
                "browser exited with status {}: {}",
                output.status,
                stderr.trim()
            ),
        });
    }

    if !abs_pdf.is_file() {
        return Err(ReportError::PdfExport {
            message: format!(
                "browser completed without creating PDF at {}",
                abs_pdf.display()
            ),
        });
    }

    Ok(())
}
