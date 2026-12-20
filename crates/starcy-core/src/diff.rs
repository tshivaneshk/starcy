//! Scan diff engine comparing baseline and current `Report` artifacts.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::{Deserialize, Serialize};
use starcy_model::{DiffReport, Finding, Report, SbomComponent, Severity};

use crate::error::CoreError;

/// Summary of an SBOM component added or removed between two scans.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ComponentDelta {
    /// Component name.
    pub name: String,
    /// Package URL, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purl: Option<String>,
    /// Component version, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Component ecosystem, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ecosystem: Option<String>,
}

impl From<&SbomComponent> for ComponentDelta {
    fn from(component: &SbomComponent) -> Self {
        Self {
            name: component.name.clone(),
            purl: component.purl.clone(),
            version: component.version.clone(),
            ecosystem: component.ecosystem.clone(),
        }
    }
}

/// Version change for an SBOM component present in both scans.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentVersionChange {
    /// Component name.
    pub name: String,
    /// Component ecosystem, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ecosystem: Option<String>,
    /// Baseline component version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_version: Option<String>,
    /// Current component version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_version: Option<String>,
}

/// Extended deterministic diff view including score delta, SBOM changes, and CVE changes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiffDetails {
    /// Core finding and posture comparison (`starcy_model::DiffReport`).
    pub diff: DiffReport,
    /// Posture score delta (`current_score - baseline_score`).
    pub score_delta: f32,
    /// Components present only in the current scan.
    #[serde(default)]
    pub added_components: Vec<ComponentDelta>,
    /// Components present only in the baseline scan.
    #[serde(default)]
    pub removed_components: Vec<ComponentDelta>,
    /// Components whose version changed between baseline and current scans.
    #[serde(default)]
    pub changed_components: Vec<ComponentVersionChange>,
    /// Advisory/CVE identifiers introduced in the current scan.
    #[serde(default)]
    pub added_cves: Vec<String>,
    /// Advisory/CVE identifiers resolved since the baseline scan.
    #[serde(default)]
    pub removed_cves: Vec<String>,
}

/// Loads and deserializes `<dir>/report.json`.
pub fn load_report_from_scan_dir(dir: &Path) -> Result<Report, CoreError> {
    let report_path = dir.join("report.json");
    let raw = std::fs::read_to_string(&report_path).map_err(|source| CoreError::Io {
        path: report_path.clone(),
        source,
    })?;
    let report: Report = serde_json::from_str(&raw)?;
    Ok(report)
}

/// Returns the posture score delta (`current_score - baseline_score`).
pub fn score_delta(diff: &DiffReport) -> f32 {
    diff.current_score - diff.baseline_score
}

/// Compares a baseline `old` report against a current `new` report by stable finding `id`.
///
/// Output finding lists are deterministically sorted by severity (highest first),
/// then by finding `id` ascending.
pub fn compute_diff(old: &Report, new: &Report) -> DiffReport {
    let old_by_id: BTreeMap<&str, &Finding> =
        old.findings.iter().map(|f| (f.id.as_str(), f)).collect();
    let new_by_id: BTreeMap<&str, &Finding> =
        new.findings.iter().map(|f| (f.id.as_str(), f)).collect();

    let mut new_findings = Vec::new();
    let mut unchanged_findings = Vec::new();
    for (id, finding) in &new_by_id {
        if old_by_id.contains_key(id) {
            unchanged_findings.push((*finding).clone());
        } else {
            new_findings.push((*finding).clone());
        }
    }

    let mut fixed_findings = Vec::new();
    for (id, finding) in &old_by_id {
        if !new_by_id.contains_key(id) {
            fixed_findings.push((*finding).clone());
        }
    }

    sort_findings(&mut new_findings);
    sort_findings(&mut fixed_findings);
    sort_findings(&mut unchanged_findings);

    DiffReport {
        baseline_sha256: old.hashes.sha256.clone(),
        current_sha256: new.hashes.sha256.clone(),
        baseline_score: old.score.score,
        current_score: new.score.score,
        new_findings,
        fixed_findings,
        unchanged_findings,
    }
}

/// Computes `DiffReport` together with score delta, SBOM component deltas, and CVE deltas.
pub fn compute_diff_details(old: &Report, new: &Report) -> DiffDetails {
    let diff = compute_diff(old, new);
    let delta = score_delta(&diff);

    let old_components = index_components(&old.sbom);
    let new_components = index_components(&new.sbom);

    let mut added_components = Vec::new();
    let mut removed_components = Vec::new();
    let mut changed_components = Vec::new();

    for (key, new_comp) in &new_components {
        match old_components.get(key) {
            None => added_components.push(ComponentDelta::from(*new_comp)),
            Some(old_comp) => {
                if old_comp.version != new_comp.version {
                    changed_components.push(ComponentVersionChange {
                        name: new_comp.name.clone(),
                        ecosystem: new_comp
                            .ecosystem
                            .clone()
                            .or_else(|| old_comp.ecosystem.clone()),
                        baseline_version: old_comp.version.clone(),
                        current_version: new_comp.version.clone(),
                    });
                }
            }
        }
    }

    for (key, old_comp) in &old_components {
        if !new_components.contains_key(key) {
            removed_components.push(ComponentDelta::from(*old_comp));
        }
    }

    added_components.sort();
    removed_components.sort();
    changed_components.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| a.ecosystem.cmp(&b.ecosystem))
            .then_with(|| a.baseline_version.cmp(&b.baseline_version))
            .then_with(|| a.current_version.cmp(&b.current_version))
    });

    let old_cves = collect_cve_ids(old);
    let new_cves = collect_cve_ids(new);

    let added_cves = new_cves.difference(&old_cves).cloned().collect();
    let removed_cves = old_cves.difference(&new_cves).cloned().collect();

    DiffDetails {
        diff,
        score_delta: delta,
        added_components,
        removed_components,
        changed_components,
        added_cves,
        removed_cves,
    }
}

/// Serializes a `DiffReport` deterministically to `path`.
pub fn write_diff_json(diff: &DiffReport, path: &Path) -> Result<(), CoreError> {
    write_pretty_json(diff, path)
}

/// Serializes a `DiffDetails` payload deterministically to `path`.
pub fn write_diff_details_json(details: &DiffDetails, path: &Path) -> Result<(), CoreError> {
    write_pretty_json(details, path)
}

fn write_pretty_json<T: Serialize>(value: &T, path: &Path) -> Result<(), CoreError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|source| CoreError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }
    }
    let mut json = serde_json::to_string_pretty(value)?;
    json.push('\n');
    std::fs::write(path, json).map_err(|source| CoreError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(())
}

fn severity_rank(severity: Severity) -> u8 {
    match severity {
        Severity::Critical => 4,
        Severity::High => 3,
        Severity::Medium => 2,
        Severity::Low => 1,
        Severity::Info => 0,
    }
}

fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        Reverse(severity_rank(a.severity))
            .cmp(&Reverse(severity_rank(b.severity)))
            .then_with(|| a.id.cmp(&b.id))
    });
}

fn component_key(component: &SbomComponent) -> (String, String) {
    let eco = component.ecosystem.clone().unwrap_or_default();
    let name = component.name.clone();
    (eco, name)
}

fn index_components(components: &[SbomComponent]) -> BTreeMap<(String, String), &SbomComponent> {
    let mut map = BTreeMap::new();
    for component in components {
        map.entry(component_key(component)).or_insert(component);
    }
    map
}

fn collect_cve_ids(report: &Report) -> BTreeSet<String> {
    let mut ids = BTreeSet::new();
    for finding in &report.findings {
        for cve in &finding.cves {
            ids.insert(cve.id.clone());
        }
    }
    ids
}
