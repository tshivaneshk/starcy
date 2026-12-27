//! Local loopback-only `axum` server for interactive Starcy reports.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use axum::extract::{Query, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, ORIGIN, REFERRER_POLICY};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use crate::error::ServeError;
use crate::jadx_open::{open_in_jadx, resolve_work_dir, validate_fqcn};

/// HTTP header carrying the per-session authorization token.
pub const SESSION_TOKEN_HEADER: &str = "x-starcy-token";

/// Maximum source file size returned by `/api/source` (5 MiB).
const MAX_SOURCE_BYTES: u64 = 5 * 1024 * 1024;

static TOKEN_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Shared state for the loopback server.
#[derive(Clone)]
struct AppState {
    scan_dir: Arc<PathBuf>,
    jadx_gui_path: Option<Arc<PathBuf>>,
    token: Arc<String>,
    port: u16,
}

/// Handle returned by [`start_server`] describing the bound loopback server.
#[derive(Debug, Clone)]
pub struct ServerHandle {
    /// Bound socket address (always `127.0.0.1:<port>`).
    pub addr: SocketAddr,
    /// Random per-session token required in `X-Starcy-Token`.
    pub token: String,
    /// Base URL (`http://127.0.0.1:<port>/`).
    pub url: String,
}

#[derive(Debug, Serialize)]
struct ErrorBody {
    error: String,
}

#[derive(Debug, Serialize)]
struct HealthBody {
    status: &'static str,
}

#[derive(Debug, Deserialize)]
struct SourceQuery {
    path: String,
}

#[derive(Debug, Serialize)]
struct SourceResponse {
    path: String,
    content: String,
    lines: usize,
}

#[derive(Debug, Deserialize)]
struct OpenJadxRequest {
    class: String,
    line: Option<u32>,
}

/// Generate a 256-bit hex-encoded per-session token using OS-seeded
/// `RandomState` entropy combined with high-resolution time, PID, and a
/// monotonic counter, hashed through SHA-256.
pub fn generate_session_token() -> String {
    let mut hasher = Sha256::new();
    for _ in 0..4 {
        let rs = RandomState::new();
        let mut h = rs.build_hasher();
        h.write_u64(TOKEN_COUNTER.fetch_add(1, Ordering::Relaxed));
        hasher.update(h.finish().to_le_bytes());
    }
    if let Ok(dur) = SystemTime::now().duration_since(UNIX_EPOCH) {
        hasher.update(dur.as_nanos().to_le_bytes());
    }
    let instant_bits = Instant::now().elapsed().as_nanos();
    hasher.update(instant_bits.to_le_bytes());
    hasher.update(std::process::id().to_le_bytes());
    hex::encode(hasher.finalize())
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    let max_len = ab.len().max(bb.len());
    let mut diff: u8 = u8::from(ab.len() != bb.len());
    for i in 0..max_len {
        let x = ab.get(i).copied().unwrap_or(0);
        let y = bb.get(i).copied().unwrap_or(0);
        diff |= x ^ y;
    }
    diff == 0
}

fn error_response(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(ErrorBody { error: msg.into() })).into_response()
}

fn is_allowed_host(host: &str, port: u16) -> bool {
    let expected_ip = format!("127.0.0.1:{port}");
    let expected_host = format!("localhost:{port}");
    host.eq_ignore_ascii_case(&expected_ip) || host.eq_ignore_ascii_case(&expected_host)
}

fn validate_host_header(headers: &HeaderMap, port: u16) -> Result<(), Response> {
    let host = headers
        .get(axum::http::header::HOST)
        .ok_or_else(|| error_response(StatusCode::FORBIDDEN, "missing Host header"))?
        .to_str()
        .map_err(|_| error_response(StatusCode::FORBIDDEN, "invalid Host header"))?;
    if !is_allowed_host(host, port) {
        return Err(error_response(
            StatusCode::FORBIDDEN,
            "Host header rejected",
        ));
    }
    Ok(())
}

async fn host_guard_middleware(
    State(state): State<AppState>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    if let Err(resp) = validate_host_header(req.headers(), state.port) {
        return resp;
    }
    next.run(req).await
}

fn is_allowed_origin(origin: &str, port: u16) -> bool {
    let expected_ip = format!("http://127.0.0.1:{port}");
    let expected_host = format!("http://localhost:{port}");
    origin == expected_ip || origin == expected_host
}

fn authorize_request(headers: &HeaderMap, state: &AppState) -> Result<(), Response> {
    if let Some(origin_val) = headers.get(ORIGIN) {
        let origin_str = origin_val
            .to_str()
            .map_err(|_| error_response(StatusCode::FORBIDDEN, "invalid Origin header"))?;
        if !is_allowed_origin(origin_str, state.port) {
            return Err(error_response(
                StatusCode::FORBIDDEN,
                "Origin header rejected",
            ));
        }
    }

    let provided = headers
        .get(SESSION_TOKEN_HEADER)
        .ok_or_else(|| error_response(StatusCode::UNAUTHORIZED, "missing X-Starcy-Token"))?
        .to_str()
        .map_err(|_| error_response(StatusCode::FORBIDDEN, "invalid X-Starcy-Token header"))?;

    if !constant_time_eq(provided, &state.token) {
        return Err(error_response(
            StatusCode::FORBIDDEN,
            "invalid X-Starcy-Token",
        ));
    }

    Ok(())
}

#[allow(dead_code)]
fn inject_session_meta(html: &str, token: &str) -> String {
    let meta = format!(r#"<meta name="starcy-session" content="{token}">"#);
    if let Some(idx) = html.to_ascii_lowercase().find("</head>") {
        let mut out = String::with_capacity(html.len() + meta.len() + 1);
        out.push_str(&html[..idx]);
        out.push_str(&meta);
        out.push('\n');
        out.push_str(&html[idx..]);
        out
    } else {
        format!("{meta}\n{html}")
    }
}

fn validate_relative_source_path(raw: &str) -> Result<PathBuf, ServeError> {
    if raw.is_empty() {
        return Err(ServeError::PathEscape("empty source path".to_string()));
    }
    if raw.contains('\0') {
        return Err(ServeError::PathEscape("null byte in path".to_string()));
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(ServeError::PathEscape(
            "absolute source paths are forbidden".to_string(),
        ));
    }
    // Normalize Windows separators for component inspection.
    let normalized = raw.replace('\\', "/");
    if normalized.contains(':') {
        return Err(ServeError::PathEscape(
            "drive-qualified or scheme paths are forbidden".to_string(),
        ));
    }

    let mut clean = PathBuf::new();
    for segment in normalized.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            return Err(ServeError::PathEscape(
                "parent directory traversal '..' is forbidden".to_string(),
            ));
        }
        clean.push(segment);
    }

    if clean.as_os_str().is_empty() {
        return Err(ServeError::PathEscape("empty normalized path".to_string()));
    }
    if clean
        .components()
        .any(|c| !matches!(c, Component::Normal(_)))
    {
        return Err(ServeError::PathEscape(
            "non-normal path component rejected".to_string(),
        ));
    }
    Ok(clean)
}

async fn handle_health() -> Json<HealthBody> {
    Json(HealthBody { status: "ok" })
}

async fn handle_index(State(state): State<AppState>) -> Response {
    let report_path = state.scan_dir.join("report.html");
    match tokio::fs::read_to_string(&report_path).await {
        Ok(html) => {
            let mut resp = Html(html).into_response();
            let headers = resp.headers_mut();
            headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
            headers.insert(
                "x-content-type-options",
                HeaderValue::from_static("nosniff"),
            );
            resp
        }
        Err(_) => error_response(StatusCode::NOT_FOUND, "report.html not found in scan dir"),
    }
}

async fn handle_source(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<SourceQuery>,
) -> Response {
    if let Err(resp) = authorize_request(&headers, &state) {
        return resp;
    }

    let rel = match validate_relative_source_path(&query.path) {
        Ok(p) => p,
        Err(e) => return error_response(StatusCode::FORBIDDEN, e.to_string()),
    };

    let work_base = match resolve_work_dir(&state.scan_dir) {
        Some(p) => p,
        None => {
            if let Some(snippet) = find_embedded_snippet(&state.scan_dir, &rel) {
                let note = format!(
                    "// Full source was not kept (re-run with --keep-cache to browse full files).\n{snippet}"
                );
                let lines = note.lines().count();
                let mut resp = Json(SourceResponse {
                    path: rel.to_string_lossy().replace('\\', "/"),
                    content: note,
                    lines,
                })
                .into_response();
                resp.headers_mut()
                    .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
                resp.headers_mut().insert(
                    "x-content-type-options",
                    HeaderValue::from_static("nosniff"),
                );
                resp.headers_mut()
                    .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
                return resp;
            }
            return error_response(
                StatusCode::NOT_FOUND,
                "source was not kept (re-run with --keep-cache to retain jadx/apktool output)",
            );
        }
    };
    let canon_work = match std::fs::canonicalize(&work_base) {
        Ok(p) => p,
        Err(_) => {
            return error_response(
                StatusCode::NOT_FOUND,
                "source work directory not found (re-run with --keep-cache)",
            );
        }
    };
    let rel_str = rel.to_string_lossy().replace('\\', "/");
    let mut candidates = Vec::with_capacity(4);
    if rel_str.starts_with("jadx/")
        || rel_str.starts_with("apktool/")
        || rel_str.starts_with("extracted/")
    {
        candidates.push(canon_work.join(&rel));
    } else {
        candidates.push(canon_work.join("jadx").join(&rel));
        candidates.push(canon_work.join("apktool").join(&rel));
        candidates.push(canon_work.join("extracted").join(&rel));
        candidates.push(canon_work.join(&rel));
    }

    let mut found_target: Option<PathBuf> = None;
    for candidate in candidates {
        if let Ok(canon_target) = std::fs::canonicalize(&candidate) {
            if !canon_target.starts_with(&canon_work) {
                return error_response(StatusCode::FORBIDDEN, "source path escapes work directory");
            }
            if canon_target.is_file() {
                found_target = Some(canon_target);
                break;
            }
        }
    }
    let Some(canon_target) = found_target else {
        return error_response(StatusCode::NOT_FOUND, "source file not found");
    };

    let meta = match tokio::fs::metadata(&canon_target).await {
        Ok(m) if m.is_file() => m,
        _ => return error_response(StatusCode::NOT_FOUND, "source file not found"),
    };

    if meta.len() > MAX_SOURCE_BYTES {
        return error_response(StatusCode::PAYLOAD_TOO_LARGE, "source file exceeds 5 MiB");
    }

    match tokio::fs::read_to_string(&canon_target).await {
        Ok(content) => {
            let lines = content.lines().count();
            let mut resp = Json(SourceResponse {
                path: rel.to_string_lossy().replace('\\', "/"),
                content,
                lines,
            })
            .into_response();
            resp.headers_mut()
                .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            resp.headers_mut().insert(
                "x-content-type-options",
                HeaderValue::from_static("nosniff"),
            );
            resp.headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            resp
        }
        Err(_) => error_response(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "source file is not valid UTF-8",
        ),
    }
}

async fn handle_open_jadx(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<OpenJadxRequest>,
) -> Response {
    if let Err(resp) = authorize_request(&headers, &state) {
        return resp;
    }

    if let Err(e) = validate_fqcn(&req.class) {
        return error_response(StatusCode::BAD_REQUEST, e.to_string());
    }
    if req.line == Some(0) {
        return error_response(StatusCode::BAD_REQUEST, "line number must be >= 1");
    }

    match open_in_jadx(
        &state.scan_dir,
        &req.class,
        req.line,
        state.jadx_gui_path.as_deref().map(|p| p.as_path()),
    ) {
        Ok(res) => Json(res).into_response(),
        Err(e) => error_response(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

fn is_viewable_source_file(path: &Path) -> bool {
    matches!(
        path.extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .as_deref(),
        Some(
            "java"
                | "kt"
                | "kts"
                | "xml"
                | "smali"
                | "json"
                | "txt"
                | "properties"
                | "yaml"
                | "yml"
                | "gradle"
                | "js"
                | "css"
                | "html"
                | "md"
        )
    )
}

fn collect_source_tree(root: &Path, dir: &Path, out: &mut Vec<String>, limit: usize) {
    if out.len() >= limit {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if out.len() >= limit {
            break;
        }
        let path = entry.path();
        if path.is_dir() {
            collect_source_tree(root, &path, out, limit);
        } else if path.is_file() && is_viewable_source_file(&path) {
            if let Ok(rel) = path.strip_prefix(root) {
                let norm = rel.to_string_lossy().replace('\\', "/");
                out.push(norm);
            }
        }
    }
}

fn find_embedded_snippet(scan_dir: &Path, rel: &Path) -> Option<String> {
    let rel_norm = rel.to_string_lossy().replace('\\', "/");
    let text = std::fs::read_to_string(scan_dir.join("report.json")).ok()?;
    let val: serde_json::Value = serde_json::from_str(&text).ok()?;
    let findings = val.get("findings")?.as_array()?;
    let mut snippets = Vec::new();
    for f in findings {
        let Some(evs) = f.get("evidence").and_then(|v| v.as_array()) else {
            continue;
        };
        for ev in evs {
            let loc = ev
                .get("file")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .replace('\\', "/");
            if loc.ends_with(&rel_norm) || rel_norm.ends_with(&loc) && !loc.is_empty() {
                if let Some(snip) = ev.get("snippet").and_then(|v| v.as_str()) {
                    if !snip.trim().is_empty() {
                        snippets.push(snip.to_string());
                    }
                }
            }
        }
    }
    if snippets.is_empty() {
        None
    } else {
        Some(snippets.join("\n\n"))
    }
}

async fn handle_tree(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = authorize_request(&headers, &state) {
        return resp;
    }
    let Some(work_base) = resolve_work_dir(&state.scan_dir) else {
        return Json(serde_json::json!({
            "root": "none",
            "source_kept": false,
            "message": "Full source was not kept; re-run with --keep-cache to browse decompiled files.",
            "files": []
        }))
        .into_response();
    };
    let jadx_dir = work_base.join("jadx");
    let root = if jadx_dir.is_dir() {
        jadx_dir
    } else {
        let apktool_dir = work_base.join("apktool");
        if apktool_dir.is_dir() {
            apktool_dir
        } else {
            return Json(serde_json::json!({
                "root": "none",
                "source_kept": false,
                "message": "Full source was not kept; re-run with --keep-cache to browse decompiled files.",
                "files": []
            }))
            .into_response();
        }
    };
    let root_name = root
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("jadx")
        .to_string();
    let mut files = Vec::new();
    collect_source_tree(&root, &root, &mut files, 5000);
    files.sort();
    Json(serde_json::json!({ "root": root_name, "files": files })).into_response()
}

async fn handle_browse(State(_state): State<AppState>) -> Response {
    let html = r#"<!doctype html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'">
<title>Starcy Source Browser</title>
<style>
  :root, [data-theme="dark"] { --bg:#0B0F14; --surface:#121821; --border:#243041; --text:#E6EDF3; --muted:#8B98A9; --accent:#5B8CFF; --hover:#18212D; --hl:rgba(245,197,66,0.22); }
  [data-theme="light"] { --bg:#F6F8FA; --surface:#FFFFFF; --border:#D0D7DE; --text:#1F2328; --muted:#57606A; --accent:#0969DA; --hover:#EEF2F6; --hl:rgba(255,212,59,0.35); }
  * { box-sizing:border-box; }
  body { margin:0; font-family:Inter,system-ui,sans-serif; background:var(--bg); color:var(--text); height:100vh; display:flex; flex-direction:column; }
  header { display:flex; align-items:center; gap:12px; padding:10px 16px; background:var(--surface); border-bottom:1px solid var(--border); }
  header a { color:var(--accent); text-decoration:none; font-size:13px; }
  header h1 { margin:0; font-size:15px; font-weight:600; }
  #theme-toggle { background:var(--bg); color:var(--text); border:1px solid var(--border); border-radius:6px; padding:4px 10px; font-size:12px; cursor:pointer; }
  #theme-toggle:hover { background:var(--hover); }
  #status { margin-left:auto; font-size:12px; color:var(--muted); }
  main { flex:1; display:flex; min-height:0; }
  aside { width:320px; min-width:220px; border-right:1px solid var(--border); background:var(--surface); display:flex; flex-direction:column; }
  #filter { margin:10px; padding:8px 10px; border-radius:8px; border:1px solid var(--border); background:var(--bg); color:var(--text); font-size:13px; }
  #file-list { flex:1; overflow:auto; list-style:none; margin:0; padding:0 0 12px 0; }
  #file-list li button { width:100%; text-align:left; background:none; border:0; color:var(--text); padding:6px 12px; font-family:"JetBrains Mono",ui-monospace,monospace; font-size:12px; cursor:pointer; white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
  #file-list li button:hover, #file-list li button.active { background:var(--hover); color:var(--accent); }
  section { flex:1; display:flex; flex-direction:column; min-width:0; }
  #file-header { padding:8px 14px; border-bottom:1px solid var(--border); font-family:"JetBrains Mono",ui-monospace,monospace; font-size:12px; color:var(--muted); background:var(--surface); }
  #code-view { flex:1; overflow:auto; padding:12px; font-family:"JetBrains Mono",ui-monospace,monospace; font-size:12.5px; line-height:1.5; }
  .line { display:flex; gap:14px; white-space:pre; }
  .line.hl { background:var(--hl); }
  .lno { min-width:44px; text-align:right; color:var(--muted); user-select:none; }
</style>
</head>
<body>
<header>
  <a href="/">&larr; Report</a>
  <h1>Starcy Source Browser</h1>
  <span id="status">Loading file tree...</span>
  <button id="theme-toggle" type="button" aria-label="Toggle color theme">Theme</button>
</header>
<main>
  <aside>
    <input id="filter" type="search" placeholder="Filter classes or files..." aria-label="Filter files">
    <ul id="file-list"></ul>
  </aside>
  <section>
    <div id="file-header">Select a file from the left panel.</div>
    <div id="code-view"></div>
  </section>
</main>
<script>
(function() {
  const root = document.documentElement;
  const themeBtn = document.getElementById('theme-toggle');
  function applyTheme(mode) {
    root.setAttribute('data-theme', mode);
    if (themeBtn) themeBtn.textContent = mode === 'dark' ? 'Light' : 'Dark';
    try { localStorage.setItem('starcy-theme', mode); } catch (_) {}
  }
  try {
    const saved = localStorage.getItem('starcy-theme');
    if (saved === 'light' || saved === 'dark') {
      applyTheme(saved);
    } else if (window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches) {
      applyTheme('light');
    } else {
      applyTheme('dark');
    }
  } catch (_) { applyTheme('dark'); }
  if (themeBtn) {
    themeBtn.addEventListener('click', () => {
      const cur = root.getAttribute('data-theme') || 'dark';
      applyTheme(cur === 'dark' ? 'light' : 'dark');
    });
  }
  const token = (function() {
    try {
      const hash = (window.location.hash || '').replace(/^#/, '');
      if (hash) {
        const fromHash = new URLSearchParams(hash).get('token');
        if (fromHash) {
          try { sessionStorage.setItem('starcy-token', fromHash); } catch (_) {}
          if (window.history && typeof window.history.replaceState === 'function') {
            window.history.replaceState(null, '', window.location.pathname + window.location.search);
          }
          return fromHash;
        }
      }
      return sessionStorage.getItem('starcy-token') || '';
    } catch (_) {
      return '';
    }
  })();
  const headers = { 'X-Starcy-Token': token };
  const statusEl = document.getElementById('status');
  const filterEl = document.getElementById('filter');
  const listEl = document.getElementById('file-list');
  const headerEl = document.getElementById('file-header');
  const viewEl = document.getElementById('code-view');
  let allFiles = [];

  function clear(el) { while (el.firstChild) el.removeChild(el.firstChild); }

  function renderList(ensureFile) {
    const q = (filterEl.value || '').toLowerCase();
    clear(listEl);
    let shown = allFiles.filter(f => !q || f.toLowerCase().indexOf(q) !== -1).slice(0, 1000);
    if (ensureFile && allFiles.indexOf(ensureFile) !== -1 && shown.indexOf(ensureFile) === -1) {
      shown = [ensureFile].concat(shown.slice(0, 999));
    }
    shown.forEach(file => {
      const li = document.createElement('li');
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.textContent = file;
      btn.title = file;
      btn.addEventListener('click', () => loadFile(file, btn));
      li.appendChild(btn);
      listEl.appendChild(li);
    });
    statusEl.textContent = shown.length + ' / ' + allFiles.length + ' files';
  }

  function loadFile(file, btn, targetLine, targetEndLine) {
    listEl.querySelectorAll('button.active').forEach(b => b.classList.remove('active'));
    if (btn) {
      btn.classList.add('active');
      if (btn.scrollIntoView) btn.scrollIntoView({ block: 'nearest' });
    }
    headerEl.textContent = 'Loading ' + file + '...';
    clear(viewEl);
    fetch('/api/source?path=' + encodeURIComponent(file), { headers })
      .then(r => r.ok ? r.json() : Promise.reject(new Error('HTTP ' + r.status)))
      .then(data => {
        headerEl.textContent = targetLine ? (file + ':' + targetLine) : file;
        const lines = (data.content || '').split(/\r?\n/);
        let scrollEl = null;
        const endLine = targetEndLine && targetEndLine >= targetLine ? targetEndLine : targetLine;
        lines.forEach((line, idx) => {
          const lineNo = idx + 1;
          const row = document.createElement('div');
          row.className = 'line';
          if (targetLine && lineNo >= targetLine && lineNo <= endLine) {
            row.className = 'line hl';
            if (!scrollEl) scrollEl = row;
          }
          const no = document.createElement('span');
          no.className = 'lno';
          no.textContent = String(lineNo);
          const code = document.createElement('span');
          code.textContent = line;
          row.appendChild(no);
          row.appendChild(code);
          viewEl.appendChild(row);
        });
        if (scrollEl) scrollEl.scrollIntoView({ block: 'center' });
      })
      .catch(err => { headerEl.textContent = 'Could not load ' + file + ': ' + err.message; });
  }

  const params = new URLSearchParams(window.location.search);
  const initialFile = params.get('file');
  const rawLine = params.get('line') || '0';
  const lineParts = rawLine.split('-');
  const initialLine = parseInt(lineParts[0] || '0', 10) || 0;
  const initialEndLine = parseInt(lineParts[1] || '0', 10) || initialLine;

  filterEl.addEventListener('input', () => renderList());
  fetch('/api/tree', { headers })
    .then(r => r.ok ? r.json() : Promise.reject(new Error('HTTP ' + r.status)))
    .then(data => {
      allFiles = data.files || [];
      const match = initialFile ? allFiles.find(f => f === initialFile || f.endsWith(initialFile) || initialFile.endsWith(f)) : null;
      renderList(match);
      if (initialFile) {
        const btn = match ? Array.from(listEl.querySelectorAll('button')).find(b => b.textContent === match) : null;
        loadFile(match || initialFile, btn, initialLine, initialEndLine);
      } else if (!allFiles.length) {
        headerEl.textContent = data.message || 'Source was not kept (re-run with --keep-cache to browse decompiled files).';
      }
    })
    .catch(err => { statusEl.textContent = 'Error: ' + err.message; });
})();
</script>
</body>
</html>"#.to_string();
    Html(html).into_response()
}

fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/", get(handle_index))
        .route("/browse", get(handle_browse))
        .route("/api/health", get(handle_health))
        .route("/api/tree", get(handle_tree))
        .route("/api/source", get(handle_source))
        .route("/api/open-jadx", post(handle_open_jadx))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            host_guard_middleware,
        ))
        .with_state(state)
}

/// Bind and start the loopback-only server on `127.0.0.1:<port>`.
///
/// Pass `port = 0` to bind to an OS-assigned ephemeral port.
pub async fn start_server(
    scan_dir: PathBuf,
    port: u16,
    jadx_gui_path: Option<PathBuf>,
) -> Result<(ServerHandle, JoinHandle<Result<(), ServeError>>), ServeError> {
    let bind_addr = SocketAddr::from(([127, 0, 0, 1], port));
    let listener = TcpListener::bind(bind_addr)
        .await
        .map_err(|e| ServeError::Server(format!("failed to bind {bind_addr}: {e}")))?;

    let local_addr = listener
        .local_addr()
        .map_err(|e| ServeError::Server(format!("failed to read local_addr: {e}")))?;

    let token = generate_session_token();
    let state = AppState {
        scan_dir: Arc::new(scan_dir),
        jadx_gui_path: jadx_gui_path.map(Arc::new),
        token: Arc::new(token.clone()),
        port: local_addr.port(),
    };

    let router = build_router(state);
    let url = format!("http://127.0.0.1:{}/#token={}", local_addr.port(), token);
    tracing::info!(addr = %local_addr, "starcy-serve listening on loopback");

    let handle = ServerHandle {
        addr: local_addr,
        token,
        url,
    };

    let task = tokio::spawn(async move {
        axum::serve(listener, router)
            .await
            .map_err(|e| ServeError::Server(format!("axum serve error: {e}")))
    });

    Ok((handle, task))
}

/// Bind strictly to `127.0.0.1:<port>` and serve `scan_dir` until terminated.
pub async fn serve_scan_dir(
    scan_dir: PathBuf,
    port: u16,
    jadx_gui_path: Option<PathBuf>,
) -> Result<(), ServeError> {
    let (handle, task) = start_server(scan_dir, port, jadx_gui_path).await?;
    tracing::info!(url = %handle.url, "Starcy report server ready");
    task.await
        .map_err(|e| ServeError::Server(format!("server task join error: {e}")))?
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod sec02_host_tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn host_header_validation_rejects_dns_rebinding() {
        let mut bad = HeaderMap::new();
        bad.insert(
            axum::http::header::HOST,
            HeaderValue::from_static("evil.test"),
        );
        assert!(validate_host_header(&bad, 8080).is_err());

        let mut ok_ip = HeaderMap::new();
        ok_ip.insert(
            axum::http::header::HOST,
            HeaderValue::from_static("127.0.0.1:8080"),
        );
        assert!(validate_host_header(&ok_ip, 8080).is_ok());

        let mut ok_host = HeaderMap::new();
        ok_host.insert(
            axum::http::header::HOST,
            HeaderValue::from_static("localhost:8080"),
        );
        assert!(validate_host_header(&ok_host, 8080).is_ok());

        let empty = HeaderMap::new();
        assert!(validate_host_header(&empty, 8080).is_err());
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    async fn raw_request(addr: SocketAddr, request: &str) -> (u16, String) {
        let mut stream = TcpStream::connect(addr)
            .await
            .expect("connect to loopback server");
        stream
            .write_all(request.as_bytes())
            .await
            .expect("write request");
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.expect("read response");
        let text = String::from_utf8_lossy(&buf).into_owned();
        let status_line = text.lines().next().unwrap_or("");
        let code = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        (code, text)
    }

    fn setup_scan_dir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("create tempdir");
        std::fs::write(
            dir.path().join("report.html"),
            "<!doctype html><html><head><title>R</title></head><body>ok</body></html>",
        )
        .expect("write report.html");
        let src_dir = dir.path().join("jadx/sources/com/example");
        std::fs::create_dir_all(&src_dir).expect("create jadx subdir");
        std::fs::write(src_dir.join("Main.java"), "class Main {}\n").expect("write Main.java");
        dir
    }

    #[tokio::test]
    async fn binds_loopback_and_serves_report_with_session_token() {
        let dir = setup_scan_dir();
        let (handle, task) = start_server(dir.path().to_path_buf(), 0, None)
            .await
            .expect("start server");
        assert!(handle.addr.ip().is_loopback());
        assert_eq!(handle.token.len(), 64);

        let req = format!(
            "GET / HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            handle.addr
        );
        let (code, body) = raw_request(handle.addr, &req).await;
        assert_eq!(code, 200);
        // SEC-02: Session token is delivered in the launch URL fragment, never injected into HTML.
        assert!(!body.contains(&handle.token));
        assert!(handle.url.contains(&format!("#token={}", handle.token)));
        assert!(body
            .to_ascii_lowercase()
            .contains("cache-control: no-store"));
        task.abort();
    }

    #[tokio::test]
    async fn rejects_missing_wrong_token_and_bad_origin() {
        let dir = setup_scan_dir();
        let (handle, task) = start_server(dir.path().to_path_buf(), 0, None)
            .await
            .expect("start server");

        // Missing token -> 401
        let req_no_tok = format!(
            "GET /api/source?path=sources/com/example/Main.java HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            handle.addr
        );
        let (code, _) = raw_request(handle.addr, &req_no_tok).await;
        assert_eq!(code, 401);

        // Wrong token -> 403
        let req_bad_tok = format!(
            "GET /api/source?path=sources/com/example/Main.java HTTP/1.1\r\nHost: {}\r\nX-Starcy-Token: deadbeef\r\nConnection: close\r\n\r\n",
            handle.addr
        );
        let (code, _) = raw_request(handle.addr, &req_bad_tok).await;
        assert_eq!(code, 403);

        // External Origin -> 403 even with valid token
        let req_bad_origin = format!(
            "GET /api/source?path=sources/com/example/Main.java HTTP/1.1\r\nHost: {}\r\nX-Starcy-Token: {}\r\nOrigin: https://evil.example\r\nConnection: close\r\n\r\n",
            handle.addr, handle.token
        );
        let (code, _) = raw_request(handle.addr, &req_bad_origin).await;
        assert_eq!(code, 403);

        // Valid Origin + valid token -> 200
        let req_ok = format!(
            "GET /api/source?path=sources/com/example/Main.java HTTP/1.1\r\nHost: {}\r\nX-Starcy-Token: {}\r\nOrigin: http://127.0.0.1:{}\r\nConnection: close\r\n\r\n",
            handle.addr,
            handle.token,
            handle.addr.port()
        );
        let (code, body) = raw_request(handle.addr, &req_ok).await;
        assert_eq!(code, 200);
        assert!(body.contains("class Main {}"));

        task.abort();
    }

    #[tokio::test]
    async fn rejects_path_traversal_and_enforces_open_jadx_auth() {
        let dir = setup_scan_dir();
        let (handle, task) = start_server(dir.path().to_path_buf(), 0, None)
            .await
            .expect("start server");

        let traversal = format!(
            "GET /api/source?path=../../Cargo.toml HTTP/1.1\r\nHost: {}\r\nX-Starcy-Token: {}\r\nConnection: close\r\n\r\n",
            handle.addr, handle.token
        );
        let (code, _) = raw_request(handle.addr, &traversal).await;
        assert_eq!(code, 403);

        let payload = r#"{"class":"com.example.Main;whoami","line":10}"#;
        let bad_class = format!(
            "POST /api/open-jadx HTTP/1.1\r\nHost: {}\r\nX-Starcy-Token: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            handle.addr,
            handle.token,
            payload.len(),
            payload
        );
        let (code, _) = raw_request(handle.addr, &bad_class).await;
        assert_eq!(code, 400);

        let payload_evil_origin = r#"{"class":"com.example.Main","line":10}"#;
        let bad_origin = format!(
            "POST /api/open-jadx HTTP/1.1\r\nHost: {}\r\nX-Starcy-Token: {}\r\nOrigin: https://evil.example\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            handle.addr,
            handle.token,
            payload_evil_origin.len(),
            payload_evil_origin
        );
        let (code, _) = raw_request(handle.addr, &bad_origin).await;
        assert_eq!(code, 403);

        task.abort();
    }

    #[tokio::test]
    async fn view_in_file_uses_token_from_url_fragment_and_browse_has_no_injected_token() {
        let dir = setup_scan_dir();
        let (handle, task) = start_server(dir.path().to_path_buf(), 0, None)
            .await
            .expect("start server");

        let idx_req = format!(
            "GET / HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            handle.addr
        );
        let (code, idx_body) = raw_request(handle.addr, &idx_req).await;
        assert_eq!(code, 200);
        assert!(!idx_body.contains(&handle.token));

        let browse_req = format!(
            "GET /browse HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            handle.addr
        );
        let (code, browse_body) = raw_request(handle.addr, &browse_req).await;
        assert_eq!(code, 200);
        assert!(
            !browse_body.contains(&handle.token),
            "/browse HTML must not inject the session token"
        );
        assert!(
            browse_body.contains("location.hash"),
            "/browse JS must read session token from location.hash"
        );

        let frag_token = handle
            .url
            .split_once("#token=")
            .map(|(_, t)| t)
            .expect("launch URL must contain #token=");
        assert_eq!(frag_token, handle.token);

        let src_req = format!(
            "GET /api/source?path=sources/com/example/Main.java HTTP/1.1\r\nHost: {}\r\nX-Starcy-Token: {}\r\nConnection: close\r\n\r\n",
            handle.addr, frag_token
        );
        let (code, src_body) = raw_request(handle.addr, &src_req).await;
        assert_eq!(code, 200, "View in File API request failed: {src_body}");
        assert!(src_body.contains("class Main"));

        task.abort();
    }
}
