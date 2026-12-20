# Starcy 5-APK Benchmark & MobSF Comparison

> **Environment Note:** All Starcy numbers below are **measured** on this Windows host (debug build, offline mode, 2026-12-20). External tools installed on this host: `java` 25.0.3, `python` 3.13.0, and `androguard` (1/21 tools in `starcy tools doctor`; `jadx`, `semgrep`, `apkid`, `apksigner`, `apktool`, `gitleaks`, `apkleaks`, `quark`, `syft`, `osv-scanner` were not installed). **MobSF server was not executed** during this run; MobSF comparisons are strictly factual architectural and rule-inventory comparisons read from the local MobSF repository (`MobSF/mobsf/StaticAnalyzer/views/android/`), with zero fabricated MobSF runtime scan numbers.

---

## 1. Test Corpus (5 APKs)

| # | APK | Source | Size | Package | Min / Target SDK |
|---|-----|--------|------|---------|------------------|
| 1 | `starcy_vuln_bench.apk` | Synthetic DIVA/InsecureBankv2-style fixture built in `crates/starcy-core/tests/benchmark_suite.rs` | Generated in-test | `com.starcy.bench.vulnapp` | 21 / 33 |
| 2 | `JustTrustMe.apk` | Workspace read-only (`MobSF/.../xposed/modules/JustTrustMe.apk`) | 11,493 B | `just.trust.me` | 16 / 22 |
| 3 | `ClipDump.apk` | Workspace read-only (`MobSF/.../xposed/ClipDump.apk`) | 1,315,920 B | `opensecurity.clipdump` | 15 / 24 |
| 4 | `Droidmon.apk` | Workspace read-only (`MobSF/.../xposed/modules/Droidmon.apk`) | 512,898 B | `com.cuckoodroid.droidmon` | 14 / 22 |
| 5 | `mobi.acpm.sslunpinning_v2_37f44f.apk` | Workspace read-only (`MobSF/.../xposed/modules/mobi.acpm.sslunpinning_v2_37f44f.apk`) | 1,065,123 B | `mobi.acpm.sslunpinning` | 11 / 23 |

No MobSF files were modified.

---

## 2. Measured Starcy Results

### 2.1 CLI Timings (`target\debug\starcy.exe scan --offline --quiet`)

| APK | `--profile standard` | `--profile quick` | Exit | Score (Grade) | Findings (C/H/M/L/I) | Exported | SBOM |
|-----|---------------------|-------------------|------|---------------|----------------------|----------|------|
| `JustTrustMe.apk` | **502 ms** | **390 ms** | 0 | 93.0 (A) | 2 (0/0/2/0/0) | 0 | 0 |
| `ClipDump.apk` | **2,648 ms** | **2,010 ms** | 0 | 91.5 (A) | 3 (0/0/3/0/0) | 1 | 0 |
| `Droidmon.apk` | **566 ms** | **580 ms** | 0 | 75.0 (B) | 3 (0/1/2/0/0) | 0 | 0 |
| `mobi.acpm.sslunpinning_v2_37f44f.apk` | **2,031 ms** | **1,712 ms** | 0 | 75.0 (B) | 3 (0/1/2/0/0) | 1 | 0 |

### 2.2 Integration Benchmark (`cargo test -p starcy-core --test benchmark_suite -- --nocapture`)

| APK | Pipeline Time | Score (Grade) | Findings (C/H/M/L/I) | SBOM | Secrets | Endpoints | Native Libs |
|-----|---------------|---------------|----------------------|------|---------|-----------|-------------|
| `starcy_vuln_bench.apk` | **297 ms** | 14.0 (F) | 36 (2/18/15/0/1) | 1 | 1 | 2 | 1 |
| `JustTrustMe.apk` | **188 ms** | 93.0 (A) | 2 (0/0/2/0/0) | 0 | 0 | 0 | 0 |
| `ClipDump.apk` | **1,363 ms** | 91.5 (A) | 3 (0/0/3/0/0) | 0 | 0 | 0 | 0 |
| `Droidmon.apk` | **291 ms** | 75.0 (B) | 3 (0/1/2/0/0) | 0 | 0 | 0 | 0 |
| `mobi.acpm.sslunpinning_v2_37f44f.apk` | **1,759 ms** | 75.0 (B) | 3 (0/1/2/0/0) | 0 | 0 | 0 | 0 |

Total `benchmark_suite` execution time (all 5 APKs + determinism re-scan of `starcy_vuln_bench.apk`): **4.24 s**.

### 2.3 Findings Breakdown by APK

- **`starcy_vuln_bench.apk` (36 findings, 100% deterministic JSON across repeated scans):**
  - Manifest & hardening: `manifest.debuggable`, `android-manifest-debuggable`, `manifest.allow_backup`, `android-manifest-allow-backup`, `manifest.cleartext_traffic`, `android-cleartext-traffic-manifest`, `manifest.exported_component_no_permission`, `android-exported-component-no-permission`
  - WebView: `android-webview-javascript-enabled`, `android-webview-add-javascript-interface`, `android-webview-file-access-from-file-urls`, `android-webview-ssl-error-proceed`
  - Weak crypto & randomness: `android-weak-crypto-cipher`, `android-weak-crypto-hash`, `android-crypto-static-iv`, `android-crypto-hardcoded-key`, `android-insecure-random`
  - TLS & network: `android-trust-all-trustmanager`, `android-disabled-hostname-verifier`, `android-cleartext-http-url`, `android.network.cleartext_endpoint`
  - Storage & components: `android-storage-world-readable-writable`, `android-content-provider-sqli`, `android-content-provider-path-traversal`, `android-intent-redirection`, `android-pending-intent-mutable`, `android-sensitive-logging`
  - Native ELF (`lib/arm64-v8a/libvuln.so`): `native.no_relro`, `native.no_nx`, `native.no_pie`, `native.no_canary`, `native.suspicious_rpath`, `native.textrel`, `native.suspicious_imports`
  - Secrets & YARA: `android.secrets.private_key_pem`, `yara.Hardcoded_PEM_Private_Key`
  - SBOM: `com.squareup.okhttp3:okhttp@4.12.0` extracted from `META-INF/maven/com.squareup.okhttp3/okhttp/pom.properties`
  - Evidence quality: Java code findings include file, `line_range`, and snippet evidence; `starcy-report` HTML generation attaches `starcy://` JADX deep links (`crates/starcy-report/src/html.rs`).
- **`JustTrustMe.apk` (2 findings):** `manifest.allow_backup`, `manifest.cleartext_traffic`
- **`ClipDump.apk` (3 findings):** `manifest.allow_backup`, `manifest.cleartext_traffic`, `manifest.exported_component_no_permission` (`opensecurity.clipdump.ClipDumper`)
- **`Droidmon.apk` (3 findings):** `manifest.debuggable`, `manifest.allow_backup`, `manifest.cleartext_traffic` (`dex_meta` also parsed **676 classes** and **4 API categories** in pure Rust)
- **`mobi.acpm.sslunpinning_v2_37f44f.apk` (3 findings):** `manifest.debuggable`, `manifest.allow_backup`, `manifest.cleartext_traffic` (flagged implicit exported activity `mobi.acpm.sslunpinning.AppListActivity`)

### 2.4 Stage Health Observed on Real APKs

Pure-Rust stages succeeding (`status: ok`) on all 4 MobSF APKs without any external binary:
`stage0.intake`, `stage1.manifest`, `stage1.framework`, `checksec`, `dex_meta`, `lib_fingerprint`, `secrets_native`, `yara-x`, `starcy-rules`, `stage4.correlate`, `stage5.intel`, `stage6.score`.

Stages gracefully degraded (`status: degraded`) due to missing external tools on this host:
`aapt2`, `androguard`, `apkid`, `apkleaks`, `apksigner`, `apktool`, `gitleaks`, `jadx`, `lief`, `quark`, `semgrep`, `syft`.

---

## 3. Architectural & Rule-Coverage Comparison vs MobSF (Static Analyzer)

### 3.1 Inspected Rule Inventory

| Metric | Starcy (local repo) | MobSF StaticAnalyzer (local repo) |
|--------|---------------------|-----------------------------------|
| Native YAML rules | 24 (`rules/starcy/android_rules.yaml`) | 54 (`android_rules.yaml`, all `Regex*`: 27 `RegexAnd`, 12 `RegexOr`, 15 other) |
| Semgrep / AST rules | 24 (`rules/semgrep/android_security.yaml`) | None in default `android/rules/` (uses `Regex*` engine in `code_analysis.py`) |
| API / NIAP catalogs | `dex_meta` API categorizer + dynamic hints | 55 (`android_apis.yaml`) + 25 (`android_niap.yaml`) |
| YARA rules | 5 (`rules/yara/android_security.yar`) | Separate malware/signature helpers |
| CWE & MASVS mapping | Mapped on findings + MASVS matrix | 54/54 rules in `android_rules.yaml` include `cwe` and `masvs` |
| Native ELF hardening | Built-in pure-Rust checksec (`libvuln.so` verified) | Python `so.py` via LIEF |
| SBOM & live CVE intel | Built-in `pom.properties` + Syft + SQLite OSV/NVD/KEV/EPSS cache | `sbom_analysis.py` |
| Positive/negative rule fixtures | 48 fixture files (`rules/starcy/fixtures/`) | Not bundled with `android_rules.yaml` |

### 3.2 Capability & False-Positive Analysis

| Dimension | Starcy | MobSF StaticAnalyzer |
|-----------|--------|----------------------|
| **Execution model** | Single Rust binary, zero server startup, bounded concurrency, offline-first | Python/Django web app with database and background tasks |
| **Determinism** | Byte-identical JSON verified on `starcy_vuln_bench.apk` | Web report / DB-backed timestamps |
| **Code rule precision** | Dual-layer: negative-pattern guards in native YAML + AST Semgrep rules + multi-tool dedup (`stage4.correlate`) | Pure `Regex`/`RegexAnd`/`RegexOr` matching in `android_rules.yaml` |
| **Multi-tool correlation** | Merges duplicate findings from multiple tools into a single finding with `sources[]` | Single rule engine per analyzer |
| **Observed Starcy gaps (this run)** | 1. **Without `jadx` installed**, bytecode-only APKs (`JustTrustMe`, `ClipDump`, `Droidmon`, `SSLUnpinning`) only get manifest/DEX-meta/native/YARA coverage — `starcy-rules` and `semgrep` cannot inspect decompiled Java.<br>2. **Manifest rule overlap:** on `starcy_vuln_bench.apk`, both `stage1.manifest` (`manifest.*`) and `starcy-rules` (`android-manifest-*`) emitted separate findings for the same 4 manifest flags (debuggable, allowBackup, cleartext, exported) — worth tightening in Stage 4 dedup.<br>3. **Line-based native regex:** `android-webview-ssl-error-proceed` requires `handler.proceed()` inside a clean matching context and benefits from Semgrep AST matching on multiline methods.<br>4. **No live MobSF server run:** side-by-side runtime FP/FN counts against MobSF require running MobSF with `jadx` available on both tools. | Broader out-of-the-box API/NIAP catalogs (55 + 25), but relies heavily on regex patterns and Django runtime setup. |

---

## 4. Verification & Reproducibility

```powershell
cargo test -p starcy-core --test benchmark_suite -- --nocapture
```

Result on 2026-12-20: **`test benchmark_suite_five_apks ... ok`** (1 passed, 0 failed, 4.24 s).
