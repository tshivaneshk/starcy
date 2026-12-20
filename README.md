# Starcy

Starcy is a Rust Android static-analysis tool for Windows 10/11. It scans `.apk`, `.aab`, `.xapk`, `.apks`, `.dex`, and `.jar` files across Java/Kotlin, Flutter, React Native (Hermes and JSC), Unity (Mono and IL2CPP), Xamarin/.NET MAUI, and Cordova/Ionic/Capacitor apps. Each scan writes an offline HTML report along with JSON, SARIF, CycloneDX SBOM, and Frida hint files.

## Quick start (Windows)

Run `setup.ps1` from PowerShell. It checks your runtimes, installs the Python dependencies from `requirements.txt`, downloads Quark rules (`freshquark`), builds `target\release\starcy.exe`, and checks every tool with `starcy.exe doctor`.

```powershell
powershell -ExecutionPolicy Bypass -File .\setup.ps1
```

Pass `-InstallCliTools` if you also want `winget` to install Gitleaks, Graphviz, Syft, OSV-Scanner, and Rizin:

```powershell
powershell -ExecutionPolicy Bypass -File .\setup.ps1 -InstallCliTools
```

Other flags: `-SkipPython` and `-SkipBuild`.

After setup finishes, scan an APK and open the report:

```powershell
.\target\release\starcy.exe scan "C:\path\to\app.apk" --out out\my-scan
Start-Process out\my-scan\report.html          # offline report
.\target\release\starcy.exe serve out\my-scan  # interactive local server (127.0.0.1)
```

Use `--profile quick` for a fast pass, or `--deep` to add FlowDroid and Ghidra (with Rizin fallback).

## What Starcy does

- Looks up live vulnerability data at scan time from OSV.dev, NVD API 2.0, GHSA, CISA KEV, and FIRST EPSS, cached in SQLite at `~/.starcy/intel.db`. No CVE IDs or version ranges are hardcoded in source code or rules. With `--offline`, Starcy uses only the cache and prints the cache date.
- Links findings to Androguard call-graph reachability from exported components, so issues reachable from the outside rank higher than dead code.
- Attaches file path, line range, code snippet, source tool, MASVS v2 / MASTG / CWE / CVSS mappings, a fix example, and a `starcy://` link for `jadx-gui` to each finding.
- Merges duplicate findings reported by multiple tools into one entry that lists every source and raises confidence.
- Writes a single self-contained HTML report with inline CSS and JS, dark/light themes, strict CSP, and no CDN calls. Sample-derived strings are HTML-escaped so hostile app names or snippets render inert.
- Exports `dynamic_hints.json` for the sibling Frida dynamic analyzer (`dimic`).
- Enforces `#![forbid(unsafe_code)]`, `unwrap_used = "deny"`, and `expect_used = "deny"` across non-test Rust code. Libraries use `thiserror`; only `starcy-cli` uses `anyhow`.

## Architecture

### Rust workspace (11 crates)

| Crate | What it does |
|---|---|
| `starcy-cli` | `clap` CLI (`scan`, `doctor`, `serve`, `open`, `diff`, `tools`, `intel`, `rules`, `register-protocol`) and progress output |
| `starcy-core` | Pipeline runner (Stages 0 to 7), bounded `tokio` semaphore, per-app cache, `starcy.toml` config, call graph DOT/SVG export, and scan diffing |
| `starcy-model` | Shared `serde` types (`Finding`, `Evidence`, `Remediation`, `Standards`, `CveRef`, `Reachability`, `Component`, `DynamicHints`, `Report`) |
| `starcy-adapters` | One `ToolAdapter` module per external tool (JADX, APKTool, AAPT2, APKSigner, APKiD, Gitleaks, APKLeaks, Semgrep, Syft, OSV-Scanner, Blutter, Hermes, FlowDroid, Ghidra, Rizin, Baksmali, dex2jar, and Python sidecars) |
| `starcy-native` | Pure-Rust ELF `checksec` (`goblin`), `yara-x` scanner, YAML rules engine and fixture runner, AXML/XML manifest parser, streaming zip-safe intake, framework detection, Hermes `.hbc` inspector, and DEX metadata parser |
| `starcy-intel` | Live OSV.dev, NVD 2.0, GHSA, CISA KEV, and FIRST EPSS clients with SQLite cache |
| `starcy-correlate` | Cross-tool deduplication, confidence boost, occurrence collapse, and reachability tagging |
| `starcy-score` | Risk scoring, 0 to 100 posture score with deductions, coverage check, and MASVS v2 matrix |
| `starcy-report` | HTML, JSON, SARIF, CycloneDX, optional PDF, and `dynamic_hints.json` renderers |
| `starcy-serve` | `axum` loopback server (`127.0.0.1`) with per-session token, `Origin` check, jailed `/api/source`, and `jadx-gui` launcher |
| `starcy-toolmgr` | Tool discovery (`CLI override -> PATH -> Android SDK -> tools/`), execution probes, and SHA-256 verification against `tools.lock.toml` |

### Python sidecars (3)

Python-native tools run through thin JSON-over-stdout scripts in `sidecars/python/`:

- `androguard_worker.py`: DEX call graph, cross-references, API usage, and permission-to-API map
- `lief_worker.py`: ELF/DEX/OAT metadata (complements the pure-Rust `goblin` fast path)
- `quark_worker.py`: Android behavior-chain detection

### Rulesets

- `rules/starcy/android_rules.yaml`: 24 native YAML rules with positive and negative fixtures in `rules/starcy/fixtures/`
- `rules/semgrep/android_security.yaml`: 24 Semgrep rules for Java, Kotlin, and XML
- `rules/yara/android_security.yar`: 5 YARA-X rules (root checks, Frida/anti-tamper markers, packer signatures, PEM private keys, and dynamic loading/exec strings)

### Pipeline stages

```text
Stage 0  Intake     Unpack apk/aab/xapk/apks/dex/jar, stream SHA-256/MD5/SHA-1 hashes, inventory files
Stage 1  Identify   AAPT2 + native manifest parser, APKiD, framework detection, APKSigner
Stage 2  Extract    apktool || jadx || LIEF/goblin (native libraries)
Stage 3  Analyze    (parallel) Semgrep + native rules; Gitleaks + APKLeaks + .so string scan;
                    Androguard; Quark; YARA-X; checksec; Syft -> OSV-Scanner;
                    conditional Blutter / Hermes / Unity; deep mode: FlowDroid, Ghidra (Rizin fallback)
Stage 4  Correlate  Merge duplicates, raise confidence, compute reachability
Stage 5  Intel      Live CVE / KEV / EPSS lookup (or cached --offline)
Stage 6  Score      Risk score, posture breakdown, coverage check, MASVS v2 matrix
Stage 7  Report     HTML, JSON, SARIF, CycloneDX, optional PDF, dynamic_hints.json, call graph DOT/SVG
```

If a tool is missing or fails, that stage is marked `degraded` with its install command or error instead of crashing the scan.

## Manual setup and tool checks

You need Rust stable (edition 2021) to build from source, Java 17+ for the JVM tools, and Python 3.10+ for the sidecars.

```powershell
cargo build --release
```

The binary is written to `target\release\starcy.exe`.

Check every tool and verify it actually executes:

```powershell
starcy doctor
starcy tools list
starcy tools doctor --json
starcy tools install jadx apktool gitleaks
starcy tools update jadx apktool
```

## CLI reference

| Command | Purpose |
|---|---|
| `starcy scan <file>` | Scan an Android package (`.apk`, `.aab`, `.xapk`, `.apks`, `.dex`, `.jar`) |
| `starcy doctor [--profile <p>] [--json]` | Check runtimes and verify every tool executes |
| `starcy serve [dir] [--port 8787]` | Serve a scan report locally on `127.0.0.1` |
| `starcy open [target] [--class ...] [--line ...]` | Open a report or dispatch a `starcy://` link to JADX |
| `starcy diff <old_dir> <new_dir> [--json] [--out <file>]` | Compare two scans (`new`, `fixed`, `unchanged`) |
| `starcy tools <doctor\|list\|install\|update>` | Inspect or manage external tools |
| `starcy intel <status\|update [--force]>` | Inspect or refresh `~/.starcy/intel.db` (override with `--db`) |
| `starcy rules <list\|test\|add <file>>` | List, test, or add native YAML rules |
| `starcy register-protocol` | Register the `starcy://` URL handler on Windows (HKCU, no admin) |

### Scan profiles

| Profile | Flag | What it runs |
|---|---|---|
| `quick` | `--profile quick` | Fast triage, skips heavy decompilers and SAST |
| `standard` | `--profile standard` (default) | All non-deep stages |
| `deep` | `--profile deep` or `--deep` | Adds FlowDroid and Ghidra (Rizin fallback) |

### Common flags

```powershell
# Standard scan (writes json, sarif, cdx, html, dynamic_hints.json)
starcy scan app.apk -o out\app

# CI scan: offline intel, JSON + SARIF only, fail on High or Critical, quiet output
starcy scan app.apk -o out\app --offline --format json,sarif --fail-on high --quiet

# Force fresh intel lookup
starcy scan app.apk -o out\app --refresh-intel

# Deep scan compared against an earlier baseline
starcy scan app-v2.apk -o out\v2 --deep --baseline out\v1

# Cache control (default auto-cleans only this app's workdir)
starcy scan app.apk -o out\app --clean-cache
starcy scan app.apk -o out\app --keep-cache

# Override a specific tool path or pass a GitHub token for GHSA rate limits
starcy scan app.apk --tool-path jadx=C:\tools\jadx\bin\jadx.bat --blutter-path C:\tools\blutter\blutter.py
starcy scan app.apk --github-token $env:GITHUB_TOKEN

# Run only selected stages or skip specific tools
starcy scan app.apk --only stage0,stage1 --skip apkid,apksigner --threads 4 --config starcy.toml
```

Supported `--format` values: `json`, `sarif`, `cdx` (or `cyclonedx`), `html`, `pdf`.
Supported `--fail-on` values: `critical`, `high`, `medium`, `low`, `info`.

### Intel and rules

```powershell
starcy intel status
starcy intel update --force
starcy rules list
starcy rules test
starcy rules add my-rule.yaml
```

### Diff and local server

```powershell
starcy diff out\v1 out\v2
starcy diff out\v1 out\v2 --json --out out\diff.json

starcy register-protocol
starcy serve out\app --port 8787
starcy open "starcy://open?scan=out/app&class=com.example.MainActivity&line=42"
```

## Writing rules

1. Native Starcy YAML (`rules/starcy/android_rules.yaml`): runs in-process with no external binary. Fields are `id`, `title`, `category`, `severity`, `confidence`, `languages`, `pattern`, `regex`, `negative_pattern`, `summary`, `impact`, `masvs`, `mastg`, `cwe`, `remediation_summary`, `before`, and `after`. Add a rule with `starcy rules add path\to\new_rule.yaml`, pair it with `<rule-id>.pos.<ext>` and `<rule-id>.neg.<ext>` fixtures under `rules/starcy/fixtures/`, register them in `fixtures.yaml`, and run `starcy rules test`.
2. Semgrep (`rules/semgrep/android_security.yaml`): standard Semgrep YAML rules for `java`, `kotlin`, and `xml` with `metadata` keys `category`, `severity`, `masvs`, `mastg`, `cwe`, `remediation_summary`, `before`, and `after`.
3. YARA-X (`rules/yara/android_security.yar`): compiled in-process by `yara-x` and run across extracted files and native libraries. Include `meta` fields `description`, `author`, `severity`, `category`, and `masvs`.

## Frida integration (`dynamic_hints.json`)

Every scan writes `dynamic_hints.json` (schema `1.0`) for the sibling Frida analyzer (`dimic`). It lists `schema_version`, `package_name`, `exported_components`, `deep_links`, `webview_js_bridges`, `crypto_call_sites`, `pinning_classes`, `native_libs`, and `interesting_classes`.

## Safety guarantees

Starcy treats every APK, manifest, filename, and tool output as untrusted input:

- Rust code compiles with `#![forbid(unsafe_code)]`, `unwrap_used = "deny"`, and `expect_used = "deny"` outside tests.
- Archive extraction blocks zip-slip paths and symlinks, with default caps of 512 MiB per entry, 2 GiB total extracted bytes, 50,000 files, and 100.0x compression ratio.
- Target APK code is never executed.
- External tools run via argument arrays (no shell interpolation) with hard timeouts and process-tree termination on Windows.
- Sample-derived text in `report.html` is HTML-escaped under the CSP `default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; font-src data:; connect-src 'self'`.
- `starcy serve` binds to `127.0.0.1` only, checks a random per-session token, and validates `Origin`.
- Findings have stable hashed IDs and sorted order, so identical inputs and tool versions produce byte-identical JSON.
