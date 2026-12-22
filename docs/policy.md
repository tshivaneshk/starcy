# Policy Reference (`rules/starcy/policy.toml`)

Starcy v0.2 replaces hardcoded noise filters with data-driven TOML policy files under `rules/`. Every suppressed item is preserved in `Report.suppressed` with `reason` and `applies_to` so engineers can audit every filter decision.

## Files
- `rules/starcy/policy.toml` — native third-party SDK library map, canonical native severities, 16 KB page-size threshold, and `[network]` ignore hosts/URL prefixes/native `.so` doc suffixes.
- `rules/flutter_engine_versions.toml` — minimum supported Flutter engine version baseline for outdated-engine checks.
- `rules/sdk_prefixes.toml` — Java/Kotlin package prefixes mapped to `Library { name, version }` or `Engine { framework }`.
- `rules/permission_api_map.toml` — permission-to-DEX/library API indicators, normal-protection permission list, and library-declared custom permission suffixes (e.g., `.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION`).
- `rules/androidx_latest.toml` — bundled latest-known versions for stale/pre-release dependency signals.
