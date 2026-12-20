# Starcy — Overview

Universal, evidence-first Rust Android static-analysis engine (successor to MobSF).
Primary platform: Windows 10/11. Language: Rust stable, edition 2021, with thin Python sidecars only for Python-native tools (Androguard, LIEF, Quark Engine).
Non-goals v1: iOS, dynamic analysis, hosted SaaS, accounts.

## Product Requirements
1. **Live vulnerability intel (zero hardcoded CVEs):** OSV.dev, NVD API 2.0, GHSA, CISA KEV, FIRST EPSS at scan time, SQLite-cached.
2. **Reachability-aware risk:** Vulnerable code reachable from exported components ranks above unreachable code.
3. **Evidence-first:** Every finding has file, line range, snippet, source tool(s), and an Open-in-JADX link.
4. **Attack-surface map:** Exported activities/services/receivers/providers, deep links, WebView bridges, guarding permissions.
5. **Correlation:** Cross-tool duplicates merge into one finding with higher confidence; repeats collapse to an occurrence list.
6. **Standards:** OWASP MASVS v2 / MASTG, CWE, CVSS + compliance matrix.
7. **Diff mode:** Compare two scans (`new`, `fixed`, `unchanged`).
8. **Dynamic hints:** Emit `dynamic_hints.json` for sibling Frida project.
9. **Fast:** Parallel stages, content-addressed cache, streaming I/O.
10. **Universal:** Java/Kotlin, Flutter, React Native (Hermes/JSC), Unity (Mono/IL2CPP), Xamarin/.NET MAUI, Cordova/Ionic/Capacitor. Inputs: `.apk`, `.aab`, `.xapk`, `.apks`, `.dex`, `.jar`.
11. **Writing quality:** Specific class names/URLs/versions; what/where/why/how-to-fix with real before/after code and 1-line severity justification.

## Tool Decisions (Final)
| Tool | Decision | Role |
|---|---|---|
| MobSF | Excluded | Benchmark only (ensure Starcy finds a superset) |
| JADX | Core | Decompiler (CLI batch) and manual viewer (`jadx-gui`) |
| APKTool | Core | Resources, smali, manifest ground truth, rebuild check |
| Androguard | Core | DEX call graph, xrefs, API usage, perm-to-API (Python sidecar) |
| APKLeaks | Core | APK secrets/endpoints; merged with Gitleaks |
| Semgrep | Core | SAST on Java/Kotlin with Starcy + community rules |
| Gitleaks | Core | Secrets on source, resources, assets, configs |
| APKiD | Core | Packer/protector/obfuscator fingerprints |
| YARA | Core | Native `yara-x` Rust crate (no external binary) |
| LIEF | Core | ELF/DEX/OAT metadata (Python sidecar); `goblin` fast path |
| Syft | Core | CycloneDX SBOM |
| OSV-Scanner | Core | Dependency vulns + direct OSV.dev API |
| APKSigner | Core | v1/v2/v3/v3.1/v4 signatures & cert analysis |
| AAPT2 | Core | Authoritative badging and xmltree |
| Tree-sitter | Core (crate) | Embedded Java/Kotlin/smali parsing for native rules |
| Graphviz | Core | Graph rendering; pure-Rust `layout-rs` fallback |
| Quark Engine | Core | Behavior chains (Python sidecar) |
| Checksec | Core (native) | Rust via `goblin`: RELRO, NX, PIE, canary, FORTIFY, stripped |
| Blutter | Conditional | Flutter/Dart AOT (`libapp.so` only) |
| Hermes tools | Conditional | React Native Hermes bundles only |
| FlowDroid | Deep mode | Taint analysis (`--deep` only) |
| Ghidra | Deep mode | Headless analysis of flagged `.so` only |
| Rizin | Fallback | When Ghidra unavailable or too slow |
| Baksmali | Fallback | Malformed DEX rejected by APKTool |
| dex2jar | Fallback | If JADX fails on a DEX |
| SootUp | Feature flag | Not wired in v1 |

## Architecture
```
starcy/
  Cargo.toml (workspace, Rust 2021)
  crates/
    starcy-cli/        clap CLI, indicatif progress
    starcy-core/       pipeline orchestrator, scheduler, cache, config
    starcy-model/      Finding, Evidence, Severity, Component, Report (serde)
    starcy-adapters/   one module per external tool (trait ToolAdapter)
    starcy-native/     checksec (goblin), yara-x, tree-sitter rules, manifest parser, zip-safe extractor
    starcy-intel/      OSV, NVD, GHSA, KEV, EPSS clients + SQLite cache
    starcy-correlate/  dedup, merge, confidence, reachability
    starcy-score/      risk scoring and MASVS matrix
    starcy-report/     HTML/JSON/SARIF/CycloneDX/PDF renderers, templates, assets
    starcy-serve/      axum local server for interactive report & JADX launcher
    starcy-toolmgr/    discovery, pinned downloads, SHA-256 verify
  sidecars/python/     androguard_worker.py, lief_worker.py, quark_worker.py (JSON stdout)
  rules/semgrep/ rules/yara/ rules/starcy/
  tools/ (gitignored)  tests/ fixtures/ benches/ docs/
```

## Pipeline DAG (Parallel Where Independent)
```
Stage 0 Intake     unpack apk/aab/xapk/apks, hashes (SHA-256/MD5/SHA-1), file inventory
Stage 1 Identify   aapt2 + native manifest parse, APKiD, framework detection, apksigner
Stage 2 Extract    apktool || jadx || LIEF/goblin (native libs)
Stage 3 Analyze    (parallel) Semgrep + tree-sitter; Gitleaks + APKLeaks; Androguard;
                   Quark; YARA-X; checksec-native; Syft SBOM -> OSV-Scanner + live intel;
                   conditional Blutter / Hermes / Unity IL2CPP; deep: FlowDroid, Ghidra
Stage 4 Correlate  merge duplicates, confidence, reachability, attach evidence
Stage 5 Intel      live CVE/KEV/EPSS enrichment
Stage 6 Score      risk score + MASVS matrix
Stage 7 Report     HTML, JSON, SARIF, CycloneDX, optional PDF, dynamic_hints.json
```
Stages that cannot run degrade gracefully and report the fix command. Never omit silently.

## Core Data Model (`starcy-model`)
```rust
struct Finding {
    id: String,                 // stable hash of (rule, location, evidence)
    title: String,              // specific, never generic
    category: Category,         // Manifest|Crypto|Network|Storage|Secrets|Components|Native|Malware|Privacy|SupplyChain|CodeQuality
    severity: Severity,         // Critical|High|Medium|Low|Info
    confidence: Confidence,     // Confirmed|High|Medium|Low
    summary: String,
    impact: String,
    evidence: Vec<Evidence>,    // file, line range, snippet, tool, jadx deep link
    remediation: Remediation,   // concrete fix, before/after code, effort
    standards: Standards,       // masvs, mastg, cwe, cvss
    cves: Vec<CveRef>,          // live only: id, cvss, epss, kev, fixed_in, urls, fetched_at, source
    reachability: Reachability, // Reachable|PotentiallyReachable|Unreachable|Unknown (+ path)
    sources: Vec<String>,
    tags: Vec<String>,
}
```
