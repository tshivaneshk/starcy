//! Local loopback-only `axum` server for interactive Starcy reports.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::net::SocketAddr;
use std::path::{Component, PathBuf};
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
use crate::jadx_open::{open_in_jadx, validate_fqcn};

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
            let injected = inject_session_meta(&html, &state.token);
            let mut resp = Html(injected).into_response();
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

    let jadx_root = state.scan_dir.join("jadx");
    let canon_root = match std::fs::canonicalize(&jadx_root) {
        Ok(p) => p,
        Err(_) => {
            return error_response(
                StatusCode::NOT_FOUND,
                "jadx source directory not found in scan dir",
            );
        }
    };

    let candidate = canon_root.join(&rel);
    let canon_target = match std::fs::canonicalize(&candidate) {
        Ok(p) => p,
        Err(_) => return error_response(StatusCode::NOT_FOUND, "source file not found"),
    };

    if !canon_target.starts_with(&canon_root) {
        return error_response(StatusCode::FORBIDDEN, "source path escapes jadx directory");
    }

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

fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/", get(handle_index))
        .route("/api/health", get(handle_health))
        .route("/api/source", get(handle_source))
        .route("/api/open-jadx", post(handle_open_jadx))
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
    let url = format!("http://127.0.0.1:{}/", local_addr.port());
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
        assert!(body.contains(&format!(
            r#"<meta name="starcy-session" content="{}">"#,
            handle.token
        )));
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
}
