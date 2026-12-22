//! `osv-scanner --json` output parser, normalizer, and [`ToolAdapter`] implementation.
//!
//! No vulnerability IDs or version ranges are hardcoded; every advisory
//! reference originates directly from upstream scanner JSON output.

use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use starcy_model::{
    compute_finding_id, AppContext, Category, Confidence, CveRef, Evidence, Finding, RawOutput,
    Reachability, Remediation, Requirement, Severity, Workdir,
};
use tokio::sync::Semaphore;
use tracing::warn;

use crate::adapter::{AdapterError, ToolAdapter};
use crate::runner::{run_command, DiskCache, RunRequest};

/// Normalized advisory entry parsed from `osv-scanner --json`.
#[derive(Debug, Clone, PartialEq)]
pub struct OsvAdvisory {
    /// Upstream advisory identifier (as emitted by OSV).
    pub id: String,
    /// Optional alias IDs emitted by upstream feed.
    pub aliases: Vec<String>,
    /// Package name reported by the scanner.
    pub package_name: String,
    /// Package ecosystem reported by the scanner.
    pub ecosystem: String,
    /// Installed package version.
    pub version: String,
    /// Source file or manifest path where the package was found.
    pub source_path: String,
    /// Human-readable advisory summary.
    pub summary: String,
    /// Numeric CVSS score if reported.
    pub cvss: Option<f32>,
    /// First fixed version reported by upstream ranges, if any.
    pub fixed_in: Option<String>,
    /// Reference URLs reported by upstream feed.
    pub urls: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct OsvReport {
    #[serde(default)]
    results: Vec<OsvResultEntry>,
}

#[derive(Debug, Deserialize)]
struct OsvResultEntry {
    #[serde(default)]
    source: OsvSource,
    #[serde(default)]
    packages: Vec<OsvPackageEntry>,
}

#[derive(Debug, Default, Deserialize)]
struct OsvSource {
    #[serde(default)]
    path: String,
}

#[derive(Debug, Deserialize)]
struct OsvPackageEntry {
    #[serde(default)]
    package: OsvPackageMeta,
    #[serde(default)]
    vulnerabilities: Vec<OsvVulnerability>,
}

#[derive(Debug, Default, Deserialize)]
struct OsvPackageMeta {
    #[serde(default)]
    name: String,
    #[serde(default)]
    version: String,
    #[serde(default)]
    ecosystem: String,
}

#[derive(Debug, Deserialize)]
struct OsvVulnerability {
    #[serde(default)]
    id: String,
    #[serde(default)]
    summary: String,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    references: Vec<OsvReference>,
    #[serde(default)]
    affected: Vec<OsvAffected>,
    #[serde(default)]
    severity: Vec<OsvSeverityEntry>,
    #[serde(default)]
    database_specific: serde_json::Value,
}

#[derive(Debug, Deserialize)]
struct OsvReference {
    #[serde(default)]
    url: String,
}

#[derive(Debug, Deserialize)]
struct OsvAffected {
    #[serde(default)]
    ranges: Vec<OsvRange>,
}

#[derive(Debug, Deserialize)]
struct OsvRange {
    #[serde(default)]
    events: Vec<OsvRangeEvent>,
}

#[derive(Debug, Deserialize)]
struct OsvRangeEvent {
    #[serde(default)]
    fixed: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OsvSeverityEntry {
    #[serde(default)]
    score: String,
}

fn extract_fixed_version(affected: &[OsvAffected]) -> Option<String> {
    for aff in affected {
        for range in &aff.ranges {
            for event in &range.events {
                if let Some(fixed) = event.fixed.as_deref() {
                    let trimmed = fixed.trim();
                    if !trimmed.is_empty() {
                        return Some(trimmed.to_string());
                    }
                }
            }
        }
    }
    None
}

fn extract_cvss_score(vuln: &OsvVulnerability) -> Option<f32> {
    for sev in &vuln.severity {
        if let Ok(parsed) = sev.score.trim().parse::<f32>() {
            if (0.0..=10.0).contains(&parsed) {
                return Some(parsed);
            }
        }
    }
    if let Some(score) = vuln
        .database_specific
        .get("cvss_score")
        .and_then(|v| v.as_f64())
    {
        let s = score as f32;
        if (0.0..=10.0).contains(&s) {
            return Some(s);
        }
    }
    None
}

fn severity_from_cvss(cvss: Option<f32>, db_sev: Option<&str>) -> Severity {
    if let Some(score) = cvss {
        if score >= 9.0 {
            return Severity::Critical;
        }
        if score >= 7.0 {
            return Severity::High;
        }
        if score >= 4.0 {
            return Severity::Medium;
        }
        if score > 0.0 {
            return Severity::Low;
        }
    }
    match db_sev.unwrap_or("").trim().to_ascii_uppercase().as_str() {
        "CRITICAL" => Severity::Critical,
        "HIGH" => Severity::High,
        "MODERATE" | "MEDIUM" => Severity::Medium,
        "LOW" => Severity::Low,
        _ => Severity::Medium,
    }
}

/// Parses `osv-scanner --json` output into sorted [`OsvAdvisory`] records.
///
/// Empty stdout or `"null"` is treated as zero advisories.
pub fn parse_osv_scanner(json_output: &str) -> Result<Vec<OsvAdvisory>, AdapterError> {
    let trimmed = json_output.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(Vec::new());
    }

    let report: OsvReport =
        serde_json::from_str(trimmed).map_err(|e| AdapterError::ParseError {
            tool: "osv-scanner".into(),
            message: e.to_string(),
        })?;

    let mut advisories = Vec::new();
    for res in report.results {
        let source_path = res.source.path.replace('\\', "/");
        for pkg in res.packages {
            for vuln in pkg.vulnerabilities {
                let id = vuln.id.trim().to_string();
                if id.is_empty() {
                    continue;
                }
                let fixed_in = extract_fixed_version(&vuln.affected);
                let cvss = extract_cvss_score(&vuln);
                let mut urls: Vec<String> = vuln
                    .references
                    .into_iter()
                    .map(|r| r.url.trim().to_string())
                    .filter(|u| !u.is_empty())
                    .collect();
                urls.sort();
                urls.dedup();
                let mut aliases: Vec<String> = vuln
                    .aliases
                    .into_iter()
                    .map(|a| a.trim().to_string())
                    .filter(|a| !a.is_empty())
                    .collect();
                aliases.sort();
                aliases.dedup();

                advisories.push(OsvAdvisory {
                    id,
                    aliases,
                    package_name: pkg.package.name.trim().to_string(),
                    ecosystem: pkg.package.ecosystem.trim().to_string(),
                    version: pkg.package.version.trim().to_string(),
                    source_path: source_path.clone(),
                    summary: vuln.summary.trim().to_string(),
                    cvss,
                    fixed_in,
                    urls,
                });
            }
        }
    }

    advisories.sort_by(|a, b| {
        a.package_name
            .cmp(&b.package_name)
            .then_with(|| a.version.cmp(&b.version))
            .then_with(|| a.id.cmp(&b.id))
    });
    Ok(advisories)
}

/// Converts an [`OsvAdvisory`] into a canonical [`CveRef`].
pub fn advisory_to_cve_ref(adv: &OsvAdvisory, fetched_at: DateTime<Utc>) -> CveRef {
    CveRef {
        id: adv.id.clone(),
        cvss: adv.cvss,
        epss: None,
        kev: false,
        fixed_in: adv.fixed_in.clone(),
        urls: adv.urls.clone(),
        fetched_at,
        source: "osv-scanner".into(),
        package: Some(format!("{}@{}", adv.package_name, adv.version)),
    }
}

/// Normalizes [`OsvAdvisory`] records into [`Category::SupplyChain`] [`Finding`] values.
pub fn normalize_osv_scanner(
    advisories: &[OsvAdvisory],
    tool_id: &str,
    fetched_at: DateTime<Utc>,
) -> Vec<Finding> {
    advisories
        .iter()
        .map(|adv| {
            let rule_id = format!("osv.{}", adv.id);
            let pkg_key = format!("{}@{}", adv.package_name, adv.version);
            let id = compute_finding_id(&rule_id, &adv.source_path, None, &pkg_key);
            let severity = severity_from_cvss(adv.cvss, None);
            let title = format!("Advisory {} in {}", adv.id, pkg_key);
            let summary = if adv.summary.is_empty() {
                format!(
                    "Upstream OSV advisory {} reported for {} ({}).",
                    adv.id, pkg_key, adv.ecosystem
                )
            } else {
                adv.summary.clone()
            };
            let remediation_summary = match &adv.fixed_in {
                Some(fixed) => format!(
                    "Upgrade {} from {} to {} or later.",
                    adv.package_name, adv.version, fixed
                ),
                None => format!(
                    "Review advisory {} and update {} when a patched release is available.",
                    adv.id, adv.package_name
                ),
            };

            Finding {
                id,
                rule_id,
                title,
                category: Category::SupplyChain,
                severity,
                confidence: Confidence::High,
                summary,
                impact: format!("Dependency {pkg_key} matches upstream advisory {}.", adv.id),
                evidence: vec![Evidence {
                    file: adv.source_path.clone(),
                    line_range: None,
                    snippet: format!("{pkg_key} ({})", adv.ecosystem),
                    tool: tool_id.to_string(),
                    jadx_link: None,
                    symbol: Some(adv.id.clone()),
                }],
                remediation: Remediation {
                    summary: remediation_summary,
                    severity_justification: "Derived from upstream OSV scanner advisory metadata."
                        .into(),
                    code_fix: None,
                    effort: "medium".into(),
                    references: adv.urls.clone(),
                },
                standards: Default::default(),
                cves: vec![advisory_to_cve_ref(adv, fetched_at)],
                reachability: Reachability::default(),
                sources: vec![tool_id.to_string()],
                tags: vec!["supply-chain".into(), "osv".into()],
                occurrences: Vec::new(),
                origin: Default::default(),
                origin_reason: String::new(),
            }
        })
        .collect()
}

/// Stage 3/5 adapter wrapping `osv-scanner --format json`.
#[derive(Debug, Clone)]
pub struct OsvScannerAdapter {
    executable: PathBuf,
    tool_version: String,
    timeout: Duration,
    cache: Option<DiskCache>,
    semaphore: Option<Arc<Semaphore>>,
}

impl OsvScannerAdapter {
    /// Creates an adapter pointing to `executable`.
    pub fn new(executable: PathBuf) -> Self {
        Self {
            executable,
            tool_version: "unknown".into(),
            timeout: Duration::from_secs(180),
            cache: None,
            semaphore: None,
        }
    }

    /// Configures tool version for cache keying.
    pub fn with_version(mut self, version: impl Into<String>) -> Self {
        self.tool_version = version.into();
        self
    }

    /// Configures the hard execution timeout.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Configures an optional content-addressed disk cache.
    pub fn with_cache(mut self, cache: DiskCache) -> Self {
        self.cache = Some(cache);
        self
    }

    /// Configures an optional shared concurrency semaphore.
    pub fn with_semaphore(mut self, semaphore: Arc<Semaphore>) -> Self {
        self.semaphore = Some(semaphore);
        self
    }

    fn scan_target(ctx: &AppContext) -> Option<PathBuf> {
        ctx.extracted_dir.clone().or_else(|| ctx.jadx_dir.clone())
    }
}

#[async_trait]
impl ToolAdapter for OsvScannerAdapter {
    fn id(&self) -> &'static str {
        "osv-scanner"
    }

    fn requires(&self) -> Vec<Requirement> {
        vec![Requirement::Binary {
            name: "osv-scanner".into(),
        }]
    }

    fn applies(&self, ctx: &AppContext) -> bool {
        Self::scan_target(ctx).is_some()
    }

    async fn run(&self, ctx: &AppContext, out: &Workdir) -> Result<RawOutput, AdapterError> {
        let target = Self::scan_target(ctx).ok_or_else(|| AdapterError::ParseError {
            tool: self.id().into(),
            message: "no extracted or decompiled directory available for osv-scanner".into(),
        })?;
        std::fs::create_dir_all(&out.root)?;

        let req = RunRequest {
            tool_id: self.id().into(),
            executable: self.executable.clone(),
            args: vec![
                OsString::from("--format"),
                OsString::from("json"),
                OsString::from("--recursive"),
                target.as_os_str().to_os_string(),
            ],
            cwd: Some(out.root.clone()),
            timeout: self.timeout,
            tool_version: self.tool_version.clone(),
            input_sha256: ctx.hashes.sha256.clone(),
            permits: 1,
        };

        let mut raw = run_command(&req, self.semaphore.as_deref(), self.cache.as_ref()).await?;
        if raw.exit_code == Some(127) {
            raw.stdout.clear();
        }
        Ok(raw)
    }

    fn normalize(&self, raw: RawOutput) -> Vec<Finding> {
        match parse_osv_scanner(&raw.stdout) {
            Ok(advisories) => normalize_osv_scanner(&advisories, self.id(), Utc::now()),
            Err(err) => {
                warn!(tool = self.id(), error = %err, "failed to parse osv-scanner output");
                Vec::new()
            }
        }
    }

    fn timeout(&self) -> Duration {
        self.timeout
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_OSV: &str = r#"{
  "results": [
    {
      "source": { "path": "sbom\\cyclonedx.json", "type": "sbom" },
      "packages": [
        {
          "package": {
            "name": "com.example:demo-lib",
            "version": "1.2.3",
            "ecosystem": "Maven"
          },
          "vulnerabilities": [
            {
              "id": "OSV-TEST-0001",
              "summary": "Synthetic advisory for unit test parsing",
              "aliases": ["ALIAS-TEST-0001"],
              "severity": [{ "type": "CVSS_V3", "score": "7.5" }],
              "references": [{ "url": "https://example.invalid/advisories/0001" }],
              "affected": [
                {
                  "ranges": [
                    {
                      "type": "ECOSYSTEM",
                      "events": [{ "introduced": "0" }, { "fixed": "1.2.4" }]
                    }
                  ]
                }
              ]
            }
          ]
        }
      ]
    }
  ]
}"#;

    #[test]
    fn parses_and_normalizes_osv_scanner_output() -> Result<(), AdapterError> {
        let advisories = parse_osv_scanner(SAMPLE_OSV)?;
        assert_eq!(advisories.len(), 1);
        assert_eq!(advisories[0].id, "OSV-TEST-0001");
        assert_eq!(advisories[0].aliases, vec!["ALIAS-TEST-0001"]);
        assert_eq!(advisories[0].fixed_in.as_deref(), Some("1.2.4"));
        assert_eq!(advisories[0].cvss, Some(7.5));
        assert_eq!(advisories[0].source_path, "sbom/cyclonedx.json");

        let findings = normalize_osv_scanner(&advisories, "osv-scanner", Utc::now());
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].category, Category::SupplyChain);
        assert_eq!(findings[0].severity, Severity::High);
        assert_eq!(findings[0].cves.len(), 1);
        assert_eq!(findings[0].cves[0].id, "OSV-TEST-0001");
        assert_eq!(findings[0].cves[0].fixed_in.as_deref(), Some("1.2.4"));
        assert!(findings[0].remediation.summary.contains("1.2.4"));
        Ok(())
    }

    #[test]
    fn handles_empty_and_null_osv_output() -> Result<(), AdapterError> {
        assert!(parse_osv_scanner("")?.is_empty());
        assert!(parse_osv_scanner("null")?.is_empty());
        assert!(parse_osv_scanner(r#"{"results":[]}"#)?.is_empty());
        Ok(())
    }
}
