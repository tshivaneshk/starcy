# Contributing to Starcy

Thank you for contributing to Starcy.

## Hard Rules
- Keep `#![forbid(unsafe_code)]` across all Rust crates.
- No `.unwrap()` or `.expect()` in non-test production code.
- No app-specific suppression hacks. All filtering belongs in data files under `rules/` (`policy.toml`, `sdk_prefixes.toml`, `permission_api_map.toml`, `flutter_engine_versions.toml`, `androidx_latest.toml`).
- Suppressed items must never be silently dropped; record them in `Report.suppressed` with `reason` and `applies_to`.

## Verification
Before opening a pull request:
```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```
