# Starcy — Architecture & Engineering Decisions

| ID | Area | Decision | Rationale |
|---|---|---|---|
| D-001 | Language & Edition | Rust stable, edition 2021 | Mature ecosystem compatibility, single `starcy.exe` release artifact on Windows 10/11 |
| D-002 | Workspace Lints | `clippy --all-targets -- -D warnings`, `fmt --check`, forbid `unwrap`/`expect` in non-test code | Catch bugs early and guarantee graceful error handling on hostile APKs |
| D-003 | Error Handling | `thiserror` in libraries, `anyhow` only in `starcy-cli`, `tracing` for logs | Typed, matchable errors in core/adapters; clean user-facing context at CLI boundary |
| D-004 | Fast Paths vs Sidecars | Pure-Rust fast paths (`goblin` checksec/ELF, `yara-x`, `tree-sitter`, manifest parser, zip-safe extractor, `layout-rs` graph fallback) + thin Python sidecars only for Python-native tools (Androguard, LIEF, Quark Engine) | Minimize external runtime dependencies and startup overhead while preserving unique DEX/behavior capabilities |
| D-005 | Vulnerability Intelligence | Zero hardcoded CVEs or vulnerable version ranges; live OSV.dev, NVD API 2.0, GHSA, CISA KEV, FIRST EPSS cached in SQLite (`~/.starcy/intel.db`) | Accuracy never goes stale; `--offline` transparently reports cache date |
| D-006 | MobSF | Excluded from engine; benchmark target only | Ensure Starcy delivers a superset of real findings with fewer false positives |
| D-007 | Tool Roles (Core) | JADX, APKTool, Androguard, APKLeaks, Semgrep (isolated venv), Gitleaks, APKiD, YARA (`yara-x`), LIEF, Syft, OSV-Scanner, APKSigner, AAPT2, Tree-sitter, Graphviz (`layout-rs` fallback), Quark Engine, Checksec (`goblin`) | Best-in-class coverage across decompilation, SAST, secrets, DEX, native, SBOM, and behavior |
| D-008 | Tool Roles (Conditional/Deep/Fallback) | Conditional: Blutter (Flutter), Hermes tools (RN). Deep (`--deep`): FlowDroid, Ghidra. Fallback: Rizin (Ghidra), Baksmali (APKTool), dex2jar (JADX). Feature flag (not wired v1): SootUp | Fast default `standard` scans while supporting heavy/framework-specific analysis when needed |
| D-009 | Tool Verification | `starcy-toolmgr` checks PATH first, downloads pinned versions into `tools/`, verifies SHA-256 against `tools.lock.toml` | Never execute unverified binaries; reproducible builds and scans |
| D-010 | Subprocess Safety | Argument arrays only (no shell interpolation), `PathBuf` everywhere, hard timeouts, Windows process-tree kill | Safe handling of hostile filenames, spaces, long paths, and hung tools |
| D-011 | Local Report Server | `axum` bound to `127.0.0.1` only, random per-session token, strict `Origin` check | Prevent CSRF/DNS-rebinding attacks from arbitrary browser tabs when launching `jadx-gui` |
| D-012 | HTML Report Security | Single self-contained offline file, inline CSS/JS, strict CSP, HTML-escape all sample-derived strings | APK metadata is hostile input; zero CDN requests or XSS execution |
