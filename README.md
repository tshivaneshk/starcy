# Starcy

Universal, evidence-first Rust Android static-analysis engine targeting Windows 10/11 (edition 2021).
Starcy analyzes `.apk`, `.aab`, `.xapk`, `.apks`, `.dex`, and `.jar` artifacts across Java/Kotlin, Flutter, React Native (Hermes/JSC), Unity (Mono/IL2CPP), Xamarin/.NET MAUI, and Cordova/Ionic/Capacitor, producing a single offline interactive HTML report alongside deterministic machine-readable outputs.

## Quick start (Windows)

Run `setup.ps1` from PowerShell to check runtimes, install Python sidecars from `requirements.txt`, download Quark rules (`freshquark`), build `target\release\starcy.exe`, and verify everything with `starcy.exe doctor`:

```powershell
powershell -ExecutionPolicy Bypass -File .\setup.ps1
```

To also install optional CLI tools (`Gitleaks`, `Graphviz`, `Syft`, `OSV-Scanner`, `Rizin`) via `winget`:

```powershell
powershell -ExecutionPolicy Bypass -File .\setup.ps1 -InstallCliTools
```

Useful flags: `-SkipPython`, `-SkipBuild`, `-InstallCliTools`.

Once setup finishes, scan an APK and open the report:

```powershell
.\target\release\starcy.exe scan "C:\path\to\app.apk" --out out\my-scan
Start-Process out\my-scan\report.html          # offline report
.\target\release\starcy.exe serve out\my-scan  # interactive local server (127.0.0.1)
```

Use `--profile quick` for a fast pass or `--deep` to add FlowDroid and Ghidra/Rizin.

## Key Advantages

- **Live vulnerability intelligence (zero hardcoded CVEs):** Queries OSV.dev, NVD API 2.0, GHSA, CISA KEV, and FIRST EPSS at scan time with SQLite caching (`~/.starcy/intel.db`). No CVE IDs or vulnerable version ranges are hardcoded in source code or rules. `--offline` scans transparently report cache status and timestamps.
- **Reachability-aware risk scoring:** Correlates findings with Androguard call-graph reachability from exported components so reachable vulnerabilities rank above unreachable code.
- **Evidence-first findings:** Every finding carries file path, line range, snippet, source tool(s), standards mapping (OWASP MASVS v2 / MASTG, CWE, CVSS), remediation guidance with before/after examples, and a `starcy://` deep link to open the class and line in `jadx-gui`.
- **Cross-tool correlation:** Duplicate findings reported by multiple tools merge into a single entry with all contributing `sources` preserved and upgraded confidence; repeated occurrences collapse cleanly.
- **Offline interactive HTML report:** Single self-contained HTML file with inline CSS/JS, dark/light themes, strict CSP, and zero external CDN requests. Sample-derived strings are HTML-escaped for inert rendering.
- **Frida handoff (`dynamic_hints.json`):** Emits deterministic targeting hints for the sibling Frida dynamic analyzer (`dimic`).
- **Hardened Rust implementation:** Workspace-enforced `#![forbid(unsafe_code)]`, `unwrap_used = "deny"`, and `expect_used = "deny"` in non-test code; `thiserror` in libraries and `anyhow` only in `starcy-cli`.

## Architecture

### Workspace (11 Crates)

| Crate | Responsibility |
|---|---|
| `starcy-cli` | `clap` CLI (`scan`, `serve`, `open`, `diff`, `tools`, `intel`, `rules`, `register-protocol`), `indicatif` progress, `anyhow` boundary |
| `starcy-core` | Pipeline orchestrator (Stages 0–7), bounded `tokio` semaphore, content-addressed cache, config (`starcy.toml`), scan diffing |
| `starcy-model` | Shared `serde` data model (`Finding`, `Evidence`, `Remediation`, `Standards`, `CveRef`, `Reachability`, `Component`, `DynamicHints`, `Report`) |
| `starcy-adapters` | One module per external tool implementing `ToolAdapter` (JADX, APKTool, AAPT2, APKSigner, APKiD, Gitleaks, APKLeaks, Semgrep, Syft, OSV-Scanner, Blutter, Hermes, FlowDroid, Ghidra, Rizin, Baksmali, dex2jar, Python sidecars) |
| `starcy-native` | Pure-Rust `checksec` (`goblin`), `yara-x` scanner, YAML rules engine & fixture runner, binary manifest parser, streaming zip-safe intake, framework detection, native Hermes `.hbc` metadata/string inspector, DEX metadata parser |
| `starcy-intel` | Live OSV.dev, NVD API 2.0, GHSA, CISA KEV, FIRST EPSS clients with SQLite cache (`~/.starcy/intel.db`) |
| `starcy-correlate` | Cross-tool deduplication, finding merge, confidence upgrade, occurrence collapse, reachability attachment |
| `starcy-score` | Risk scoring, 0–100 posture score breakdown, OWASP MASVS v2 compliance matrix |
| `starcy-report` | Self-contained HTML, deterministic JSON, SARIF, CycloneDX, optional PDF, and `dynamic_hints.json` renderers |
| `starcy-serve` | `axum` loopback-only (`127.0.0.1`) report server with per-session token, strict `Origin` check, and `jadx-gui` launcher |
| `starcy-toolmgr` | `PATH` discovery, pinned downloads into `tools/`, SHA-256 verification against `tools.lock.toml` |

### Python Sidecars (3)

Only tools that are Python-native use thin JSON-over-stdout worker scripts under `sidecars/python/`:

- `androguard_worker.py` — DEX call graph, cross-references, API usage, and permission-to-API mapping
- `lief_worker.py` — ELF/DEX/OAT binary metadata extraction (complementing the pure-Rust `goblin` fast path)
- `quark_worker.py` — Android behavior-chain detection

### Rulesets

- `rules/starcy/android_rules.yaml` — **24** native YAML rules with positive/negative test fixtures under `rules/starcy/fixtures/`
- `rules/semgrep/android_security.yaml` — **24** Semgrep rules for Java, Kotlin, and XML
- `rules/yara/android_security.yar` — **5** YARA-X rules (root detection, Frida/anti-tamper indicators, commercial packer markers, hardcoded PEM private keys, suspicious dynamic loading/exec)

### Pipeline DAG

```text
Stage 0  Intake     Unpack apk/aab/xapk/apks/dex/jar, streaming hashes (SHA-256/MD5/SHA-1), file inventory
Stage 1  Identify   AAPT2 + native manifest parser, APKiD, framework detection, APKSigner
Stage 2  Extract    apktool || jadx || LIEF/goblin (native libraries)
Stage 3  Analyze    (parallel) Semgrep + native rules; Gitleaks + APKLeaks; Androguard;
                    Quark; YARA-X; checksec-native; Syft SBOM -> OSV-Scanner + live intel;
                    conditional Blutter / Hermes / Unity; deep mode: FlowDroid, Ghidra (Rizin fallback)
Stage 4  Correlate  Deduplicate, merge sources, upgrade confidence, compute reachability
Stage 5  Intel      Live CVE / KEV / EPSS enrichment (or cached --offline)
Stage 6  Score      Risk score, posture breakdown, MASVS v2 compliance matrix
Stage 7  Report     HTML, JSON, SARIF, CycloneDX, optional PDF, dynamic_hints.json
```

Stages that cannot run degrade gracefully and report the exact fix command rather than failing silently.

## Windows Setup & Tool Management

### Prerequisites

- **Rust stable** (edition 2021) for building from source
- **Java 17+** (for JADX, APKTool, APKSigner, FlowDroid, Ghidra, Baksmali, dex2jar)
- **Python 3.10+** (for Androguard, LIEF, Quark Engine, APKiD, APKLeaks, Semgrep)

### Build

```powershell
cargo build --release
```

This produces `target\release\starcy.exe`.

### Tool Manager (`starcy tools`)

`starcy-toolmgr` checks `PATH` first, installs pinned versions into `tools/`, and verifies SHA-256 checksums against `tools.lock.toml`.

```powershell
# Diagnose Java 17+, Python 3.10+, and all declared tools with fix commands
starcy tools doctor

# List all declared tools and their discovery/verification status
starcy tools list

# Install specific tools (or all tools if none are named)
starcy tools install jadx apktool gitleaks

# Check/update specific tools (or all tools if none are named)
starcy tools update jadx apktool

# Machine-readable JSON output + custom lockfile/directory overrides
starcy tools doctor --json
starcy tools list --lockfile tools.lock.toml --tools-dir tools
```

## CLI Usage

### Subcommands

| Command | Purpose |
|---|---|
| `starcy scan <file>` | Analyze an Android artifact (`.apk`, `.aab`, `.xapk`, `.apks`, `.dex`, `.jar`) |
| `starcy serve [dir] [--port 8787]` | Start loopback-only read-only report server with JADX launch endpoint |
| `starcy open [target] [--class ...] [--line ...]` | Open a scan report in the browser or launch a `starcy://` URI in JADX |
| `starcy diff <old_dir> <new_dir> [--json] [--out <file>]` | Diff two scan output directories (`new`, `fixed`, `unchanged`) |
| `starcy tools <doctor\|list\|install\|update>` | Inspect and manage external analysis tools |
| `starcy intel <status\|update [--force]>` | Inspect or refresh `~/.starcy/intel.db` (override with `--db <path>`) |
| `starcy rules <list\|test\|add <file>>` | List, fixture-test, or validate and add native YAML rules (override with `--dir <path>`) |
| `starcy register-protocol` | Register the `starcy://` protocol handler for JADX deep links on Windows |

### Scan Profiles

| Profile | Flag | Description |
|---|---|---|
| `quick` | `--profile quick` | Fast triage profile |
| `standard` | `--profile standard` (default) | Balanced full static analysis |
| `deep` | `--profile deep` or `--deep` | Enables heavy analysis stages (FlowDroid, Ghidra with Rizin fallback; double semaphore weight) |

### Common Scan & CI Flags

```powershell
# Standard scan (outputs json, sarif, cdx, html by default into starcy-out/)
starcy scan app.apk -o out\app

# CI scan: offline intel, SARIF + JSON only, fail on High+, quiet stderr/progress
starcy scan app.apk -o out\app --offline --format json,sarif --fail-on high --quiet

# Refresh live vulnerability intel cache explicitly
starcy scan app.apk -o out\app --refresh-intel

# Deep scan with baseline comparison (adds diff section when html format is enabled)
starcy scan app-v2.apk -o out\v2 --deep --baseline out\v1

# Run only specific stages or skip specific tools
starcy scan app.apk --only stage0,stage1 --skip apkid,apksigner --threads 4 --config starcy.toml
```

Supported `--format` values (comma-separated): `json`, `sarif`, `cdx` (alias `cyclonedx`), `html`, `pdf`.
Supported `--fail-on` thresholds: `critical`, `high`, `medium`, `low`, `info`.

### Intel & Rules Commands

```powershell
starcy intel status
starcy intel update --force
starcy intel status --db C:\path\to\intel.db --json

starcy rules list
starcy rules test
starcy rules add my-rule.yaml
starcy rules list --dir rules\starcy --json
```

### Diffing Two Scans

```powershell
starcy diff out\v1 out\v2
starcy diff out\v1 out\v2 --json --out out\diff.json
```

### Interactive Report Server & JADX Deep Links

```powershell
starcy register-protocol
starcy serve out\app --port 8787
starcy open "starcy://open?scan=out/app&class=com.example.MainActivity&line=42"
```

## Rule Authoring Guide

Starcy supports three rule formats:

1. **Native Starcy YAML rules (`rules/starcy/android_rules.yaml`)**
   - Executed directly by `starcy-native` with zero external binary dependencies.
   - Fields: `id`, `title`, `category`, `severity`, `confidence`, `languages`, `pattern`, `regex`, `negative_pattern`, `summary`, `impact`, `masvs`, `mastg`, `cwe`, `remediation_summary`, `before`, `after`.
   - Validate and register a new rule file with:
     ```powershell
     starcy rules add path\to\new_rule.yaml
     ```
   - Pair every rule with positive (`<rule-id>.pos.<ext>`) and negative (`<rule-id>.neg.<ext>`) fixtures in `rules/starcy/fixtures/` registered in `fixtures.yaml`, then run:
     ```powershell
     starcy rules test
     ```

2. **Semgrep rules (`rules/semgrep/android_security.yaml`)**
   - Standard Semgrep YAML rules targeting `java`, `kotlin`, and `xml`.
   - Include `metadata` keys `category`, `severity`, `masvs`, `mastg`, `cwe`, `remediation_summary`, `before`, and `after` so normalized findings integrate seamlessly into the HTML report and MASVS matrix.

3. **YARA-X rules (`rules/yara/android_security.yar`)**
   - Compiled and executed in-process by the `yara-x` Rust crate across extracted APK content and native libraries.
   - Include `meta` fields `description`, `author`, `severity`, `category`, and `masvs`.

## Integration with Sibling Frida Dynamic Analyzer (`dynamic_hints.json`)

Every scan emits `dynamic_hints.json` (schema version `1.0`) designed for consumption by the sibling Frida dynamic security analysis project (`dimic`). It deterministically summarizes static targets worth instrumenting dynamically:

- `schema_version`, `package_name`
- `exported_components` (name, kind, guarding permission, actions, deep links, risk note when unguarded)
- `deep_links` (App Links and custom URI schemes)
- `webview_js_bridges` (`addJavascriptInterface` sites)
- `crypto_call_sites` (locations of cryptographic API usage)
- `pinning_classes` (`TrustManager` / `HostnameVerifier` / pinning candidates)
- `native_libs` (shared libraries in the APK)
- `interesting_classes` (application class, auth, storage, anti-tamper, and root-check candidates)

## Hostile-Input Safety Guarantees

Starcy treats every input artifact, manifest, filename, and tool output as hostile:

- **Memory-safe Rust:** `#![forbid(unsafe_code)]`, `unwrap_used = "deny"`, and `expect_used = "deny"` enforced workspace-wide.
- **Zip-slip & zip-bomb defenses:** Streaming intake (`starcy-native`) sanitizes all archive paths and enforces default limits of **512 MiB** per entry (`DEFAULT_MAX_ENTRY_BYTES`), **2 GiB** total extracted size (`DEFAULT_MAX_TOTAL_BYTES`), **50,000** files (`DEFAULT_MAX_FILE_COUNT`), and **100.0×** compression ratio (`DEFAULT_MAX_COMPRESSION_RATIO`).
- **No sample execution:** Starcy never executes target APK code.
- **Safe subprocess execution:** Argument arrays only (no shell interpolation), `PathBuf` handling for Windows spaces/long paths, hard timeouts, and process-tree termination (including Windows child processes).
- **Inert HTML reports & strict CSP:** All sample-derived strings are HTML-escaped, and reports carry the policy:
  `default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; font-src data:; connect-src 'self'`
- **Loopback-only local server:** `starcy serve` binds exclusively to `127.0.0.1`, enforces a random per-session token, and performs strict `Origin` verification to prevent CSRF and DNS-rebinding attacks from arbitrary browser tabs.
- **Deterministic output:** Findings are stably hashed and sorted so repeated scans on identical inputs and tool versions emit byte-identical JSON.
