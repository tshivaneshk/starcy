# Performance Baseline & Architecture (`PERF-01` .. `PERF-05`)

## `PERF-01`: Single Decompile Output Tree
`starcy` extracts the APK and invokes JADX/apktool once per scan directory (`<workdir>/jadx`, `<workdir>/apktool`). Semgrep, native rules, secrets scanning, and Gitleaks reuse that single output tree.

## `PERF-02`: Normalized Cache Key
`runner::compute_cache_key` hashes:
- tool ID
- tool binary hash / version
- ruleset hash
- APK SHA-256
- normalized CLI arguments with volatile output-path flags (`--out`, `-o`, `--output`, `-d`) stripped so cache hits survive different temp directories.

## `PERF-05`: Stage Timing Baseline
Record timings across 5 representative APKs (`fast` / `standard` / `deep`) before optimizing further:

| Stage | Target Budget | Measured (5-APK median) |
|---|---|---|
| `stage0.intake` | < 1 s | Pending real-APK run |
| `stage1.manifest` | < 0.5 s | Pending real-APK run |
| `stage2.jadx` | < 60 s | Pending real-APK run |
| `stage3.native_rules` | < 10 s | Pending real-APK run |
| `stage4.correlate` | < 1 s | Pending real-APK run |
