//! `IntelEngine` orchestrating cached & live vulnerability enrichment.

use std::collections::{BTreeSet, HashMap};
use std::path::Path;
use std::time::Instant;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use starcy_model::{
    display_component_coord_version, finding_id_from_primary, sort_cves, Category, Confidence,
    CveRef, Evidence, Finding, Reachability, ReachabilityLevel, Remediation, SbomComponent,
    Severity, StageHealth, StageStatus, Standards,
};
use tracing::{info, warn};

use crate::cache::{CacheStatus, IntelCache};
use crate::clients::{component_cache_key, IntelClients, IntelEndpoints};
use crate::error::IntelError;

/// Summary returned by `IntelEngine::update_feeds`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedUpdateSummary {
    pub kev_entries: u64,
    pub kev_updated: bool,
    pub status: CacheStatus,
}

/// Orchestrates SQLite caching, feed refreshes, and finding/SBOM enrichment.
pub struct IntelEngine {
    cache: IntelCache,
    clients: IntelClients,
}

impl IntelEngine {
    /// Creates an engine with the given cache and HTTP client bundle.
    pub fn new(cache: IntelCache, clients: IntelClients) -> Self {
        Self { cache, clients }
    }

    /// Opens the default SQLite cache (`~/.starcy/intel.db`) and default HTTP clients.
    pub fn open_default() -> Result<Self, IntelError> {
        Self::open_default_with_github_token(None)
    }

    /// Opens the default SQLite cache (`~/.starcy/intel.db`) and default HTTP clients
    /// with an optional explicit GitHub token (falling back to `GITHUB_TOKEN` env var).
    pub fn open_default_with_github_token(
        github_token: Option<String>,
    ) -> Result<Self, IntelError> {
        let cache = IntelCache::open_default()?;
        let clients = IntelClients::from_env_with_github_token(github_token)?;
        Ok(Self::new(cache, clients))
    }

    /// Opens a cache at `path` with custom endpoint configuration.
    pub fn with_cache_and_endpoints(
        path: impl AsRef<Path>,
        endpoints: IntelEndpoints,
    ) -> Result<Self, IntelError> {
        let cache = IntelCache::open(path)?;
        let clients = IntelClients::new(endpoints)?;
        Ok(Self::new(cache, clients))
    }

    /// Returns a reference to the underlying SQLite cache.
    pub fn cache(&self) -> &IntelCache {
        &self.cache
    }

    /// Returns current cache status and freshness metadata.
    pub fn status(&self) -> Result<CacheStatus, IntelError> {
        self.cache.status(Utc::now())
    }

    /// Updates global feeds (CISA KEV) unless fresh and `refresh` is false.
    pub async fn update_feeds(&self, refresh: bool) -> Result<FeedUpdateSummary, IntelError> {
        let now = Utc::now();
        let mut kev_updated = false;
        let kev_entries = if refresh || !self.cache.is_kev_fresh(now)? {
            let entries = self.clients.fetch_kev().await?;
            let count = entries.len() as u64;
            self.cache.store_kev_entries(&entries, now)?;
            kev_updated = true;
            info!(entries = count, "updated CISA KEV cache");
            count
        } else {
            self.cache.status(now)?.kev.entry_count
        };

        Ok(FeedUpdateSummary {
            kev_entries,
            kev_updated,
            status: self.cache.status(Utc::now())?,
        })
    }

    /// Looks up advisories for all SBOM components using cache/offline/refresh rules.
    ///
    /// Never returns an error on network failure; degrades gracefully and reports status
    /// via `StageHealth`.
    pub async fn lookup_components(
        &self,
        sbom: &[SbomComponent],
        offline: bool,
        refresh: bool,
    ) -> (HashMap<String, Vec<CveRef>>, StageHealth) {
        let started = Instant::now();
        let now = Utc::now();
        let mut results: HashMap<String, Vec<CveRef>> = HashMap::new();
        let mut degraded_reasons: Vec<String> = Vec::new();
        let mut cache_hits = 0usize;
        let mut uncached: Vec<(usize, SbomComponent)> = Vec::new();
        let attempted_components = sbom.len();
        let mut osv_ok = vec![false; sbom.len()];
        let mut ghsa_rate_limited = 0usize;
        let mut ghsa_other_errors = 0usize;
        let mut first_upstream_error: Option<String> = None;

        for (idx, comp) in sbom.iter().enumerate() {
            let key = component_cache_key(comp);
            let allow_stale = offline;
            let check_cache = offline || !refresh;
            if check_cache {
                match self
                    .cache
                    .get_component_query("osv", &key, now, allow_stale)
                {
                    Ok(Some((refs, _ts))) => {
                        cache_hits += 1;
                        osv_ok[idx] = true;
                        results.insert(key, refs);
                        continue;
                    }
                    Ok(None) => {}
                    Err(err) => {
                        degraded_reasons.push(format!("cache read error for {key}: {err}"));
                    }
                }
            }
            if !offline {
                uncached.push((idx, comp.clone()));
            }
        }

        if !offline && !uncached.is_empty() {
            let uncached_comps: Vec<SbomComponent> =
                uncached.iter().map(|(_, c)| c.clone()).collect();
            match self.clients.query_osv_batch(&uncached_comps).await {
                Ok(batch) => {
                    let fetched_at = Utc::now();
                    for ((idx, _), (key, refs)) in uncached.iter().zip(batch) {
                        if let Err(err) = self
                            .cache
                            .store_component_query("osv", &key, &refs, fetched_at)
                        {
                            degraded_reasons.push(format!("cache write error for {key}: {err}"));
                        }
                        osv_ok[*idx] = true;
                        results.insert(key, refs);
                    }
                }
                Err(err) => {
                    warn!(error = %err, "OSV batch query failed; degrading intel stage");
                    let err_str = format!("OSV unavailable: {err}");
                    if first_upstream_error.is_none() {
                        first_upstream_error = Some(err_str.clone());
                    }
                    degraded_reasons.push(err_str);
                    // Fall back to stale cache entries when upstream fails.
                    for (idx, comp) in &uncached {
                        let key = component_cache_key(comp);
                        if let Ok(Some((refs, _))) =
                            self.cache.get_component_query("osv", &key, now, true)
                        {
                            cache_hits += 1;
                            osv_ok[*idx] = true;
                            results.insert(key, refs);
                        }
                    }
                }
            }
        }

        // Supplemental GHSA lookup when OSV returns no advisories for a component.
        let mut succeeded_components = 0usize;
        for (idx, comp) in sbom.iter().enumerate() {
            let key = component_cache_key(comp);
            let osv_has_advisories = results.get(&key).is_some_and(|refs| !refs.is_empty());
            if osv_has_advisories {
                if osv_ok[idx] {
                    succeeded_components += 1;
                }
                continue;
            }

            let check_cache = offline || !refresh;
            let mut ghsa_refs: Option<Vec<CveRef>> = None;
            let mut ghsa_ok = false;
            if check_cache {
                match self.cache.get_component_query("ghsa", &key, now, offline) {
                    Ok(Some((refs, _ts))) => {
                        cache_hits += 1;
                        ghsa_refs = Some(refs);
                        ghsa_ok = true;
                    }
                    Ok(None) => {}
                    Err(err) => {
                        degraded_reasons.push(format!("GHSA cache read error for {key}: {err}"));
                    }
                }
            }

            if ghsa_refs.is_none() && !offline {
                let eco = comp.ecosystem.as_deref().unwrap_or("maven");
                match self
                    .clients
                    .query_ghsa_package(eco, &comp.name, comp.version.as_deref())
                    .await
                {
                    Ok(refs) => {
                        let fetched_at = Utc::now();
                        if let Err(err) = self
                            .cache
                            .store_component_query("ghsa", &key, &refs, fetched_at)
                        {
                            degraded_reasons
                                .push(format!("GHSA cache write error for {key}: {err}"));
                        }
                        ghsa_refs = Some(refs);
                        ghsa_ok = true;
                    }
                    Err(err) => {
                        warn!(component = %key, error = %err, "GHSA lookup failed; degrading intel stage");
                        if matches!(
                            &err,
                            IntelError::UpstreamStatus {
                                status: 403 | 429,
                                ..
                            }
                        ) {
                            ghsa_rate_limited += 1;
                        } else {
                            ghsa_other_errors += 1;
                        }
                        if first_upstream_error.is_none() {
                            first_upstream_error = Some(format!("GHSA unavailable: {err}"));
                        }
                        if let Ok(Some((refs, _))) =
                            self.cache.get_component_query("ghsa", &key, now, true)
                        {
                            cache_hits += 1;
                            ghsa_refs = Some(refs);
                            ghsa_ok = true;
                        }
                    }
                }
            }

            if osv_ok[idx] && (offline || ghsa_ok) {
                succeeded_components += 1;
            }

            if let Some(refs) = ghsa_refs {
                if !refs.is_empty() {
                    let entry = results.entry(key).or_default();
                    for r in refs {
                        if !entry.iter().any(|existing| existing.id == r.id) {
                            entry.push(r);
                        }
                    }
                }
            }
        }

        if ghsa_rate_limited > 0 {
            degraded_reasons.push(format!(
                "GHSA HTTP 403 rate-limited for {ghsa_rate_limited} component(s); set GITHUB_TOKEN or --github-token"
            ));
        }
        if ghsa_other_errors > 0 {
            degraded_reasons.push(format!(
                "GHSA lookup failed for {ghsa_other_errors} component(s)"
            ));
        }

        let duration_ms = started.elapsed().as_millis() as u64;
        let all_from_cache = offline || (uncached.is_empty() && cache_hits > 0);
        let below_enrichment_threshold = !offline
            && attempted_components > 0
            && (succeeded_components as f64 / attempted_components as f64) < 0.5;
        let status = if below_enrichment_threshold || !degraded_reasons.is_empty() {
            StageStatus::Degraded
        } else {
            StageStatus::Ok
        };
        let message = if offline {
            format_offline_message(&self.cache, results.len())
        } else if below_enrichment_threshold {
            let reason = if ghsa_rate_limited > 0 {
                "GHSA HTTP 403 rate-limited; set GITHUB_TOKEN or --github-token".to_string()
            } else if let Some(err) = first_upstream_error {
                err
            } else if !degraded_reasons.is_empty() {
                degraded_reasons.join("; ")
            } else {
                "upstream enrichment failed".to_string()
            };
            format!("enriched {succeeded_components}/{attempted_components} components ({reason})")
        } else if !degraded_reasons.is_empty() {
            degraded_reasons.join("; ")
        } else {
            format!(
                "resolved {} component(s) ({} from cache, {} live)",
                results.len(),
                cache_hits,
                uncached.len()
            )
        };

        let health = StageHealth {
            stage: "stage5.intel".to_string(),
            status,
            message,
            fix_command: None,
            duration_ms,
            cache_hit: all_from_cache,
            stderr: None,
        };
        (results, health)
    }

    /// Enriches `sbom` and `findings` in place with OSV, KEV, and EPSS intelligence.
    ///
    /// Network failures never fail the scan: errors degrade `StageHealth.status` to
    /// `StageStatus::Degraded` and fall back to cached data when available.
    pub async fn enrich_sbom_and_findings(
        &self,
        sbom: &mut [SbomComponent],
        findings: &mut Vec<Finding>,
        offline: bool,
        refresh: bool,
    ) -> StageHealth {
        let started = Instant::now();
        let now = Utc::now();
        let mut degraded_reasons: Vec<String> = Vec::new();
        let mut cache_hit_any = false;

        // 1. Refresh KEV feed if online and stale (or refresh forced).
        if !offline {
            let need_kev = if refresh {
                true
            } else {
                match self.cache.is_kev_fresh(now) {
                    Ok(fresh) => !fresh,
                    Err(err) => {
                        degraded_reasons.push(format!("KEV freshness check failed: {err}"));
                        true
                    }
                }
            };
            if need_kev {
                match self.clients.fetch_kev().await {
                    Ok(entries) => {
                        if let Err(err) = self.cache.store_kev_entries(&entries, Utc::now()) {
                            degraded_reasons.push(format!("KEV cache write error: {err}"));
                        }
                    }
                    Err(err) => {
                        warn!(error = %err, "KEV refresh failed; using cache if available");
                        degraded_reasons.push(format!("KEV unavailable: {err}"));
                    }
                }
            } else {
                cache_hit_any = true;
            }
        } else {
            cache_hit_any = true;
        }

        // 2. Lookup OSV advisories for SBOM components.
        let (component_advisories, comp_health) =
            self.lookup_components(sbom, offline, refresh).await;
        if comp_health.status == StageStatus::Degraded {
            degraded_reasons.push(comp_health.message.clone());
        }
        if comp_health.cache_hit {
            cache_hit_any = true;
        }

        // Attach matching component advisories to findings and emit SupplyChain findings
        // for vulnerable SBOM components that have no matching SupplyChain finding yet.
        if !component_advisories.is_empty() {
            let mut new_findings: Vec<Finding> = Vec::new();
            for comp in sbom.iter() {
                let key = component_cache_key(comp);
                let Some(refs) = component_advisories.get(&key) else {
                    continue;
                };
                if refs.is_empty() {
                    continue;
                }

                let mut matched_supply_chain = false;
                for finding in findings.iter_mut() {
                    if finding_matches_component(finding, comp) {
                        for r in refs {
                            if !finding.cves.iter().any(|existing| existing.id == r.id) {
                                finding.cves.push(r.clone());
                            }
                        }
                        if finding.category == Category::SupplyChain {
                            matched_supply_chain = true;
                        }
                    }
                }

                if !matched_supply_chain {
                    new_findings.push(build_supply_chain_finding(comp, refs));
                }
            }
            findings.extend(new_findings);
        }

        // 3. Collect all CVE IDs across findings for EPSS & KEV enrichment.
        let mut all_cve_ids = BTreeSet::new();
        for finding in findings.iter() {
            for cve in &finding.cves {
                let upper = cve.id.trim().to_ascii_uppercase();
                if upper.starts_with("CVE-") {
                    all_cve_ids.insert(upper);
                }
            }
        }

        let mut epss_map: HashMap<String, f32> = HashMap::new();
        let mut missing_epss: Vec<String> = Vec::new();
        for id in &all_cve_ids {
            let check_cache = offline || !refresh;
            if check_cache {
                match self.cache.get_epss_score(id, now, offline) {
                    Ok(Some((score, _))) => {
                        epss_map.insert(id.clone(), score.score);
                        cache_hit_any = true;
                        continue;
                    }
                    Ok(None) => {}
                    Err(err) => {
                        degraded_reasons.push(format!("EPSS cache read error for {id}: {err}"));
                    }
                }
            }
            if !offline {
                missing_epss.push(id.clone());
            }
        }

        if !offline && !missing_epss.is_empty() {
            match self.clients.fetch_epss_batch(&missing_epss).await {
                Ok(scores) => {
                    let fetched_at = Utc::now();
                    if let Err(err) = self.cache.store_epss_scores(&scores, fetched_at) {
                        degraded_reasons.push(format!("EPSS cache write error: {err}"));
                    }
                    for s in scores {
                        epss_map.insert(s.cve_id.to_ascii_uppercase(), s.score);
                    }
                }
                Err(err) => {
                    warn!(error = %err, "EPSS batch fetch failed; using stale cache if available");
                    degraded_reasons.push(format!("EPSS unavailable: {err}"));
                    for id in &missing_epss {
                        if let Ok(Some((score, _))) = self.cache.get_epss_score(id, now, true) {
                            epss_map.insert(id.clone(), score.score);
                        }
                    }
                }
            }
        }

        // 4. Apply KEV flag and EPSS score to every CveRef across all findings.
        let mut enriched_cves = 0usize;
        for finding in findings.iter_mut() {
            for cve in finding.cves.iter_mut() {
                let upper = cve.id.trim().to_ascii_uppercase();
                if let Ok(Some(_)) = self.cache.get_kev_entry(&upper) {
                    cve.kev = true;
                }
                if let Some(score) = epss_map.get(&upper) {
                    cve.epss = Some(*score);
                }
                enriched_cves += 1;
            }
            sort_cves(&mut finding.cves);
        }

        let duration_ms = started.elapsed().as_millis() as u64;
        let cache_empty = self
            .cache
            .status(now)
            .map(|s| s.total_entries == 0)
            .unwrap_or(true);

        let (status, message) = if offline {
            if cache_empty {
                (
                    StageStatus::Degraded,
                    "offline mode: intel cache is empty".to_string(),
                )
            } else {
                (
                    StageStatus::Ok,
                    format_offline_message(&self.cache, enriched_cves),
                )
            }
        } else if !degraded_reasons.is_empty() {
            (StageStatus::Degraded, degraded_reasons.join("; "))
        } else {
            (
                StageStatus::Ok,
                format!(
                    "enriched {enriched_cves} advisory ref(s) across {} SBOM component(s)",
                    sbom.len()
                ),
            )
        };

        StageHealth {
            stage: "stage5.intel".to_string(),
            status,
            message,
            fix_command: if offline && cache_empty {
                Some("starcy intel update".to_string())
            } else {
                None
            },
            duration_ms,
            cache_hit: cache_hit_any,
            stderr: None,
        }
    }
}

fn finding_matches_component(finding: &Finding, comp: &SbomComponent) -> bool {
    let name_lower = comp.name.trim().to_ascii_lowercase();
    let purl_lower = comp
        .purl
        .as_deref()
        .map(|p| p.trim().to_ascii_lowercase())
        .filter(|p| !p.is_empty());
    let coord_lower = if name_lower.contains(':') {
        Some(name_lower.clone())
    } else {
        purl_lower.as_deref().and_then(coord_from_purl)
    };
    let bare_name_lower = name_lower
        .rsplit_once(':')
        .map(|(_, artifact)| artifact.to_string())
        .unwrap_or_else(|| name_lower.clone());

    let title_lower = finding.title.to_ascii_lowercase();

    // 1. Exact package match on existing CVE references.
    if finding.cves.iter().any(|c| {
        let Some(pkg) = c.package.as_deref() else {
            return false;
        };
        let pkg_lower = pkg.trim().to_ascii_lowercase();
        pkg_lower == name_lower
            || purl_lower.as_deref() == Some(pkg_lower.as_str())
            || coord_lower.as_deref() == Some(pkg_lower.as_str())
    }) {
        return true;
    }

    // 2. Match by full purl.
    if let Some(purl) = purl_lower.as_deref() {
        if title_lower.contains(purl)
            || finding
                .tags
                .iter()
                .any(|t| t.to_ascii_lowercase().contains(purl))
        {
            return true;
        }
    }

    // 3. Match by group:name coordinate.
    if let Some(coord) = coord_lower.as_deref() {
        if contains_on_boundary(&title_lower, coord)
            || finding.tags.iter().any(|t| t.to_ascii_lowercase() == coord)
        {
            return true;
        }
    }

    // 4. Match bare component name only if length >= 4 and on word boundary.
    bare_name_lower.len() >= 4
        && (contains_on_boundary(&title_lower, &bare_name_lower)
            || finding
                .tags
                .iter()
                .any(|t| contains_on_boundary(&t.to_ascii_lowercase(), &bare_name_lower)))
}

fn coord_from_purl(purl_lower: &str) -> Option<String> {
    let rest = purl_lower.strip_prefix("pkg:")?;
    let without_ver = rest.split('@').next()?;
    let without_qual = without_ver.split('?').next()?;
    let (_, path) = without_qual.split_once('/')?;
    let (group, name) = path.rsplit_once('/')?;
    if group.is_empty() || name.is_empty() {
        return None;
    }
    Some(format!("{group}:{name}"))
}

fn contains_on_boundary(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    let bytes = haystack.as_bytes();
    let mut start = 0;
    while let Some(rel) = haystack[start..].find(needle) {
        let idx = start + rel;
        let end = idx + needle.len();
        let left_ok = idx == 0 || !is_word_byte(bytes[idx - 1]);
        let right_ok = end == bytes.len() || !is_word_byte(bytes[end]);
        if left_ok && right_ok {
            return true;
        }
        start = idx + 1;
    }
    false
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn build_supply_chain_finding(comp: &SbomComponent, refs: &[CveRef]) -> Finding {
    let mut cves = refs.to_vec();
    sort_cves(&mut cves);

    let coord = comp
        .purl
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&comp.name);
    let version = comp
        .version
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("unknown");
    let coord_version = display_component_coord_version(comp);

    let max_cvss = cves.iter().filter_map(|c| c.cvss).reduce(f32::max);
    let severity = match max_cvss {
        Some(s) if s >= 9.0 => Severity::Critical,
        Some(s) if s >= 7.0 => Severity::High,
        Some(s) if s >= 4.0 => Severity::Medium,
        Some(s) if s > 0.0 => Severity::Low,
        _ => Severity::Medium,
    };
    let confidence = if comp.version.is_some() {
        Confidence::High
    } else {
        Confidence::Medium
    };

    let mut fixed_versions: Vec<String> = Vec::new();
    let mut ref_urls: Vec<String> = Vec::new();
    let mut sources_set: BTreeSet<String> = BTreeSet::new();
    for c in &cves {
        sources_set.insert(c.source.clone());
        if let Some(fix) = c.fixed_in.as_deref().filter(|s| !s.trim().is_empty()) {
            if !fixed_versions.iter().any(|existing| existing == fix) {
                fixed_versions.push(fix.to_string());
            }
        }
        for u in &c.urls {
            if !ref_urls.iter().any(|existing| existing == u) {
                ref_urls.push(u.clone());
            }
        }
    }

    let cve_ids: Vec<&str> = cves.iter().map(|c| c.id.as_str()).collect();
    let summary = if fixed_versions.is_empty() {
        format!(
            "Component {coord_version} is affected by {}: {}.",
            if cves.len() == 1 {
                "1 known advisory"
            } else {
                "multiple known advisories"
            },
            cve_ids.join(", ")
        )
    } else {
        format!(
            "Component {coord_version} is affected by {} ({}); fixed in {}.",
            if cves.len() == 1 {
                "1 known advisory"
            } else {
                "multiple known advisories"
            },
            cve_ids.join(", "),
            fixed_versions.join(", ")
        )
    };

    let remediation_summary = if let Some(target) = fixed_versions.first() {
        format!("Upgrade {coord} from {version} to {target} or newer.")
    } else {
        format!("Upgrade {coord} from {version} to a patched release or replace the dependency.")
    };

    let evidence = vec![Evidence {
        file: comp.location.clone().unwrap_or_else(|| "sbom".to_string()),
        line_range: None,
        snippet: coord_version.clone(),
        tool: "starcy-intel".to_string(),
        jadx_link: None,
        symbol: Some(coord_version.clone()),
    }];

    let rule_id = "intel-vulnerable-dependency";

    let mut tags = vec![
        "supply-chain".to_string(),
        "dependency".to_string(),
        comp.name.clone(),
    ];
    if let Some(eco) = comp.ecosystem.as_deref().filter(|s| !s.trim().is_empty()) {
        tags.push(eco.to_string());
    }

    let mut sources: Vec<String> = sources_set.into_iter().collect();
    if sources.is_empty() {
        sources.push("starcy-intel".to_string());
    }

    let mut finding = Finding {
        id: String::new(),
        rule_id: rule_id.to_string(),
        title: format!(
            "Vulnerable dependency {coord_version} ({} advisory/ies)",
            cves.len()
        ),
        category: Category::SupplyChain,
        severity,
        confidence,
        summary,
        impact: format!(
            "Known vulnerabilities in bundled dependency {coord} ({version}) may be exploitable if affected code paths are reachable."
        ),
        evidence,
        remediation: Remediation {
            summary: remediation_summary,
            severity_justification: max_cvss
                .map(|s| format!("Derived from maximum advisory CVSS score {s:.1}."))
                .unwrap_or_else(|| "No CVSS score reported; defaulted to medium severity.".to_string()),
            code_fix: None,
            effort: "medium".to_string(),
            references: ref_urls,
        },
        standards: Standards {
            masvs: vec!["MASVS-CODE-3".to_string()],
            mastg: Vec::new(),
            cwe: vec!["CWE-1104".to_string()],
            cvss_score: max_cvss,
            cvss_vector: None,
        },
        cves,
        reachability: Reachability {
            level: ReachabilityLevel::Unknown,
            example_path: Vec::new(),
            entry_permission: None,
        },
        sources,
        tags,
        occurrences: Vec::new(),
        origin: Default::default(),
        origin_reason: String::new(),
    };
    finding.id = finding_id_from_primary(rule_id, &finding, &coord_version);
    finding
}

fn format_offline_message(cache: &IntelCache, count: usize) -> String {
    match cache.oldest_cache_date() {
        Ok(Some(date)) => {
            format!(
                "offline mode (cache date {}): served {count} item(s)",
                date.format("%Y-%m-%d")
            )
        }
        _ => format!("offline mode (cache date unknown): served {count} item(s)"),
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tempfile::TempDir;
    use tokio::net::TcpListener;

    async fn spawn_server(app: Router) -> String {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind listener");
        let addr = listener.local_addr().expect("local addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{addr}")
    }

    fn test_comp(name: &str, version: &str) -> SbomComponent {
        SbomComponent {
            name: name.to_string(),
            version: Some(version.to_string()),
            purl: Some(format!("pkg:maven/{name}@{version}")),
            ecosystem: Some("maven".to_string()),
            location: Some("gradle.lockfile".to_string()),
            licenses: Vec::new(),
            cve_status: None,
        }
    }

    #[test]
    fn matching_avoids_short_name_and_substring_false_positives() {
        let short_comp = test_comp("ok", "1.0.0");
        let token_finding = Finding {
            id: "f1".to_string(),
            rule_id: "r1".to_string(),
            title: "Hardcoded token detected".to_string(),
            category: Category::Secrets,
            severity: Severity::High,
            confidence: Confidence::High,
            summary: String::new(),
            impact: String::new(),
            evidence: Vec::new(),
            remediation: Remediation::default(),
            standards: Standards::default(),
            cves: Vec::new(),
            reachability: Reachability::default(),
            sources: Vec::new(),
            tags: Vec::new(),
            occurrences: Vec::new(),
            origin: Default::default(),
            origin_reason: String::new(),
        };
        assert!(!finding_matches_component(&token_finding, &short_comp));

        let coord_comp = test_comp("com.squareup.okhttp3:okhttp", "3.12.0");
        let exact_finding = Finding {
            title: "Outdated com.squareup.okhttp3:okhttp library".to_string(),
            ..token_finding.clone()
        };
        assert!(finding_matches_component(&exact_finding, &coord_comp));

        let boundary_mismatch = Finding {
            title: "Using okhttp3x wrapper".to_string(),
            ..token_finding
        };
        assert!(!finding_matches_component(&boundary_mismatch, &coord_comp));
    }

    #[tokio::test]
    async fn emits_supply_chain_finding_when_missing_and_uses_ghsa_supplement() {
        let ghsa_calls = Arc::new(AtomicUsize::new(0));
        let ghsa_calls_clone = Arc::clone(&ghsa_calls);

        let app = Router::new()
            .route(
                "/kev.json",
                get(|| async { Json(json!({ "vulnerabilities": [] })) }),
            )
            .route(
                "/v1/querybatch",
                post(|| async { Json(json!({ "results": [{ "vulns": [] }] })) }),
            )
            .route(
                "/advisories",
                get(move || {
                    let c = Arc::clone(&ghsa_calls_clone);
                    async move {
                        c.fetch_add(1, Ordering::SeqCst);
                        Json(json!([{
                            "ghsa_id": "GHSA-test-0001-abcd",
                            "cvss": { "score": 8.1 },
                            "html_url": "https://example.invalid/ghsa/1",
                            "vulnerabilities": [{
                                "vulnerable_version_range": "< 2.5.0",
                                "first_patched_version": "2.5.0"
                            }]
                        }]))
                    }
                }),
            );

        let base = spawn_server(app).await;
        let dir = TempDir::new().expect("tempdir");
        let db = dir.path().join("intel.db");
        let endpoints = IntelEndpoints {
            osv_base_url: base.clone(),
            nvd_base_url: base.clone(),
            ghsa_base_url: base.clone(),
            kev_url: format!("{base}/kev.json"),
            epss_base_url: base,
            nvd_api_key: None,
            github_token: None,
            max_retries: 0,
            base_backoff_ms: 1,
            request_timeout_secs: 5,
        };
        let engine = IntelEngine::with_cache_and_endpoints(&db, endpoints).expect("engine");

        let mut sbom = vec![test_comp("com.example:widget", "1.2.3")];
        let mut findings: Vec<Finding> = Vec::new();

        let health = engine
            .enrich_sbom_and_findings(&mut sbom, &mut findings, false, false)
            .await;
        assert_eq!(health.status, StageStatus::Ok);
        assert_eq!(ghsa_calls.load(Ordering::SeqCst), 1);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].category, Category::SupplyChain);
        assert_eq!(findings[0].severity, Severity::High);
        assert!(findings[0].title.contains("com.example:widget@1.2.3"));
        assert_eq!(findings[0].cves.len(), 1);
        assert_eq!(findings[0].cves[0].fixed_in.as_deref(), Some("2.5.0"));
        assert_eq!(findings[0].cves[0].source, "ghsa");
        assert_eq!(findings[0].reachability.level, ReachabilityLevel::Unknown);

        // Second run serves GHSA from cache without hitting upstream again.
        let mut findings_second: Vec<Finding> = Vec::new();
        let health2 = engine
            .enrich_sbom_and_findings(&mut sbom, &mut findings_second, false, false)
            .await;
        assert_eq!(health2.status, StageStatus::Ok);
        assert_eq!(ghsa_calls.load(Ordering::SeqCst), 1);
        assert_eq!(findings_second.len(), 1);
    }

    #[tokio::test]
    async fn kev_freshness_sqlite_error_is_recorded_as_degraded() {
        let app = Router::new().route(
            "/kev.json",
            get(|| async { Json(json!({ "vulnerabilities": [] })) }),
        );
        let base = spawn_server(app).await;
        let dir = TempDir::new().expect("tempdir");
        let db = dir.path().join("intel.db");
        let endpoints = IntelEndpoints {
            osv_base_url: base.clone(),
            nvd_base_url: base.clone(),
            ghsa_base_url: base.clone(),
            kev_url: format!("{base}/kev.json"),
            epss_base_url: base,
            nvd_api_key: None,
            github_token: None,
            max_retries: 0,
            base_backoff_ms: 1,
            request_timeout_secs: 5,
        };
        let engine = IntelEngine::with_cache_and_endpoints(&db, endpoints).expect("engine");

        // Inject an invalid timestamp into feed_meta for 'kev' so is_kev_fresh returns Err.
        {
            let conn = rusqlite::Connection::open(&db).expect("open db");
            conn.execute(
                "INSERT OR REPLACE INTO feed_meta (feed_name, last_updated, entry_count)
                 VALUES ('kev', 'not-a-timestamp', 0)",
                [],
            )
            .expect("corrupt kev meta");
        }

        let mut sbom: Vec<SbomComponent> = Vec::new();
        let mut findings: Vec<Finding> = Vec::new();
        let health = engine
            .enrich_sbom_and_findings(&mut sbom, &mut findings, false, false)
            .await;
        assert_eq!(health.status, StageStatus::Degraded);
        assert!(health.message.contains("KEV freshness check failed"));
    }
}
