# Starcy — Performance, Safety, Milestones & Final Acceptance

## 12. Performance and Safety Invariants
- **Bounded concurrency:** Bounded `tokio` semaphore for external processes (default = CPU cores; heavy tools count double). Stream long-running tool output to the progress UI.
- **Content-addressed cache:** Unchanged APK and tool versions rescan in seconds.
- **Memory guard:** 200MB+ APKs must not exhaust memory; stream hashing and extraction.
- **Hostile input:**
  - Prevent zip-slip on all archive extractions.
  - Prevent zip bombs (cap decompressed size and file count).
  - Never execute sample code.
  - Sanitize all file names passed to subprocesses (no shell interpolation, argument arrays only).
  - Kill process trees on timeout (including Windows child processes).
  - Escape all sample-derived strings in HTML reports (inert rendering, strict CSP).
  - `starcy serve` binds to `127.0.0.1` only, uses random per-session token and strict `Origin` check.
- **Deterministic output:** Sorted findings, stable IDs, byte-identical JSON for identical inputs and tool versions.
- **Rules coverage:** Real, tested rules in `rules/` with positive and negative fixtures covering:
  - exported components without permission
  - insecure WebView settings and JS bridges
  - weak crypto and hardcoded keys/IVs
  - ECB mode
  - insecure random
  - cleartext traffic
  - trust-all `TrustManager`s
  - disabled hostname verification
  - insecure storage and world-readable files
  - SQL injection and path traversal in content providers
  - intent redirection
  - mutable `PendingIntent`s
  - backup flags and debuggable builds
  - sensitive data in logs

## Code Quality Invariants
- Idiomatic Rust (edition 2021); no `unwrap`/`expect` in non-test code.
- `thiserror` in libraries; `anyhow` only in `starcy-cli`.
- `tracing` for structured logs.
- `cargo clippy --all-targets -- -D warnings` and `cargo fmt --check` must pass.
- Fixture-based tests for every adapter (raw tool output → expected normalized findings).
- Integration tests per stage, golden-file test for report JSON, fuzz or property tests for manifest parser and zip extractor.
- No mock or placeholder code presented as done; unfinished work is marked TODO in Serena memory `status`.
- Non-obvious decisions recorded in `docs/decisions.md` and Serena memory `decisions`.

## 13. Milestones (strict order)
- **M1:** workspace, model crate, CLI skeleton, toolmgr and `doctor`, Stage 0–1 (intake, aapt2, native manifest parser, apksigner, APKiD).
- **M2:** extraction (jadx, apktool), native analyzers (checksec, yara-x), Gitleaks and APKLeaks adapters.
- **M3:** Semgrep ruleset plus tree-sitter rules, Androguard and Quark sidecars, Syft SBOM.
- **M4:** intel crate (OSV, NVD, GHSA, KEV, EPSS, SQLite cache), reachability, correlation and dedup.
- **M5:** scoring, MASVS matrix, JSON/SARIF/CycloneDX output, `dynamic_hints.json`.
- **M6:** HTML report and design system, attack-surface graph, findings explorer, `serve`, JADX deep links and protocol handler.
- **M7:** conditional frameworks (Flutter/Blutter, Hermes, Unity), deep mode (FlowDroid, Ghidra), diff mode.
- **M8:** benchmarks, hardening, docs, release build.

Do not start milestone N+1 until N passes integrator and reviewer.

## Final Acceptance Criteria (all 9 must pass)
1. `cargo build --release` yields a single `starcy.exe`; `clippy -D warnings` clean.
2. `starcy tools doctor` is accurate on a clean machine.
3. A scan of a known-vulnerable app (InsecureBankv2, DIVA, or fixture) finds the known issues, each with evidence and a working JADX deep link.
4. Flutter, React Native (Hermes) and Unity samples each take the correct conditional path.
5. CVE section is live and timestamped; `--offline` works from cache and says so; no CVE data in source code.
6. A finding detected by 3 tools appears once with 3 sources.
7. The HTML report works offline, loads instantly, passes contrast and keyboard checks, and a payload like `<img src=x onerror=alert(1)>` in a component name renders inert.
8. Unit tests for normalizers, integration tests per stage, golden-file test for report JSON, fuzz or property tests for the manifest parser and zip extractor.
9. Benchmark against MobSF on 5 APKs documented in `docs/benchmark.md`: Starcy finds a superset of real issues with fewer false positives.
