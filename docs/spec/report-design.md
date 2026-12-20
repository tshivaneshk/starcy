## 9. REPORT DESIGN (modern successor to the MobSF report)

One self-contained HTML file: inline CSS and JS, no CDN, works offline on double-click. Also served interactively by `starcy serve`. Strict CSP. The APK is hostile input: every sample-derived string (component names, strings, URLs) is HTML-escaped and rendered inert.

Visual system:
- Dark default, light theme via OS preference and header toggle. Inter (UI) and JetBrains Mono (code), embedded as base64 subsets.
- Tokens: background `#0B0F14`, surface `#121821`, surface-2 `#18212D`, border `#243041`, text `#E6EDF3`, muted `#8B98A9`, accent `#5B8CFF`. Severity: critical `#FF4D6D`, high `#FF8A3D`, medium `#F5C542`, low `#4CC9F0`, info `#8B98A9`. Always pair color with a label or icon.
- 8px grid, 12px radius cards, subtle borders over heavy shadows, 150ms ease transitions, honor `prefers-reduced-motion`. No emojis; inline SVG icons.
- Accessibility: contrast AA, full keyboard navigation, labels. Print stylesheet gives a clean PDF.

Layout:
1. **Header:** app icon, name, package, version, SHA-256, scan time, Starcy version, intel freshness badge, theme toggle, export menu (JSON, SARIF, SBOM, PDF), global search (findings, classes, CVE IDs).
2. **Executive summary (top fold):** posture score ring with expandable breakdown; clickable severity counts; "Fix these first" top 5 with a one-line reason each; key-facts strip (target/min SDK, signature schemes, debuggable, backup, cleartext, packer/obfuscator, framework, native lib count).
3. **Findings explorer:** left filter rail (severity, category, confidence, reachability, tool, MASVS control, has CVE, KEV only); right list. Collapsed card: title, severity, category, confidence, location. Expanded: Summary, Impact, Evidence (highlighted snippet, line numbers, Open in JADX), Remediation (before/after), standards chips, CVEs, "found by N tools".
4. **Attack surface:** interactive graph; click a node for code and related findings.
5. **Components and supply chain:** SBOM table with version, license, live CVEs, EPSS, KEV badge, fixed version, reachability; sortable and filterable.
6. **Permissions:** grouped by protection level with the API call sites using each; flag declared-but-unused.
7. **Network and secrets:** URLs/domains/IPs grouped and classified with TLS/cleartext flags; network security config analysis; pinning detection; secrets masked by default, reveal on click, with validation notes.
8. **Native code:** per-library hardening table, detected library versions, suspicious imports.
9. **Behavior and malware:** Quark chains, YARA matches, plain-language behavior summary.
10. **Code intelligence:** call graph for a selected method; taint paths (deep mode) as source, steps, sink.
11. **MASVS matrix.**
12. **Scan metadata and tool health:** each tool, version, duration, status, degraded notes.
13. **Diff view** when a baseline is supplied.
