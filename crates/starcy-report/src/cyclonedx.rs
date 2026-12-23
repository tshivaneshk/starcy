//! CycloneDX 1.5 SBOM + VEX JSON renderer enriched from live `CveRef` data.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use starcy_model::{CveRef, ReachabilityLevel, Report, SbomComponent};

use crate::error::ReportError;
use crate::json_out::sort_json_keys;

const CYCLONEDX_FORMAT: &str = "CycloneDX";
const CYCLONEDX_SPEC_VERSION: &str = "1.5";

/// Renders a `Report` as deterministic CycloneDX 1.5 JSON including live CVE/VEX entries.
pub fn render_cyclonedx(report: &Report) -> Result<String, ReportError> {
    let app_ref = format!(
        "pkg:android/{}@{}",
        if report.metadata.package_name.is_empty() {
            "unknown-app"
        } else {
            &report.metadata.package_name
        },
        report.metadata.version_name.as_deref().unwrap_or("unknown")
    );

    let mut sbom_refs: Vec<&SbomComponent> = report.sbom.iter().collect();
    sbom_refs.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| a.version.cmp(&b.version))
            .then_with(|| a.purl.cmp(&b.purl))
    });

    let components: Vec<Value> = sbom_refs.iter().map(|c| build_component(c)).collect();
    let vulnerabilities = build_vulnerabilities(report, &sbom_refs, &app_ref);

    let mut app_hashes = Vec::new();
    if !report.hashes.sha256.is_empty() {
        app_hashes.push(json!({ "alg": "SHA-256", "content": report.hashes.sha256 }));
    }
    if !report.hashes.sha1.is_empty() {
        app_hashes.push(json!({ "alg": "SHA-1", "content": report.hashes.sha1 }));
    }
    if !report.hashes.md5.is_empty() {
        app_hashes.push(json!({ "alg": "MD5", "content": report.hashes.md5 }));
    }

    let safe_input = crate::json_out::sanitize_relative_path(&report.input_file);
    let app_name = report
        .metadata
        .app_name
        .as_deref()
        .filter(|s| !s.is_empty())
        .or(Some(report.metadata.package_name.as_str()))
        .filter(|s| !s.is_empty())
        .unwrap_or(&safe_input);

    let mut app_component = json!({
        "type": "application",
        "bom-ref": app_ref,
        "name": app_name,
    });
    if let Some(obj) = app_component.as_object_mut() {
        if let Some(ver) = &report.metadata.version_name {
            obj.insert("version".to_string(), json!(ver));
        }
        if !app_hashes.is_empty() {
            obj.insert("hashes".to_string(), json!(app_hashes));
        }
    }

    let bom = json!({
        "bomFormat": CYCLONEDX_FORMAT,
        "specVersion": CYCLONEDX_SPEC_VERSION,
        "serialNumber": deterministic_serial_number(&report.hashes.sha256),
        "version": 1,
        "metadata": {
            "timestamp": report.scan_finished_at.to_rfc3339(),
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "Starcy",
                        "version": report.tool_version,
                    }
                ]
            },
            "component": app_component,
        },
        "components": components,
        "vulnerabilities": vulnerabilities,
    });

    let sorted = sort_json_keys(bom);
    serde_json::to_string_pretty(&sorted).map_err(|source| ReportError::Serialization {
        format: "cyclonedx",
        source,
    })
}

fn deterministic_serial_number(sha256: &str) -> String {
    let hex_chars: String = sha256
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if hex_chars.len() >= 32 {
        format!(
            "urn:uuid:{}-{}-{}-{}-{}",
            &hex_chars[0..8],
            &hex_chars[8..12],
            &hex_chars[12..16],
            &hex_chars[16..20],
            &hex_chars[20..32]
        )
    } else {
        "urn:uuid:00000000-0000-0000-0000-000000000000".to_string()
    }
}

fn component_bom_ref(comp: &SbomComponent) -> String {
    if let Some(purl) = &comp.purl {
        if !purl.is_empty() {
            return purl.clone();
        }
    }
    let version = comp.version.as_deref().unwrap_or("unknown");
    format!("{}@{}", comp.name, version)
}

fn parse_group_and_name(comp: &SbomComponent) -> (Option<String>, String) {
    if let Some(purl) = &comp.purl {
        if let Some(after_scheme) = purl.strip_prefix("pkg:") {
            let without_qualifiers = after_scheme
                .split(['?', '#'])
                .next()
                .unwrap_or(after_scheme);
            let without_version = without_qualifiers
                .split('@')
                .next()
                .unwrap_or(without_qualifiers);
            let mut parts = without_version.split('/').collect::<Vec<_>>();
            if parts.len() >= 3 {
                // parts[0] = type, parts[1..len-1] = namespace, parts[len-1] = name
                let name = parts.pop().unwrap_or(&comp.name).to_string();
                let group = parts[1..].join("/");
                if !group.is_empty() {
                    return (Some(group), name);
                }
            }
        }
    }
    if let Some((group, name)) = comp.name.split_once(':') {
        if !group.is_empty() && !name.is_empty() {
            return (Some(group.to_string()), name.to_string());
        }
    }
    (None, comp.name.clone())
}

fn build_component(comp: &SbomComponent) -> Value {
    let (group, name) = parse_group_and_name(comp);
    let mut obj = serde_json::Map::new();
    obj.insert("type".to_string(), json!("library"));
    obj.insert("bom-ref".to_string(), json!(component_bom_ref(comp)));
    if let Some(g) = group {
        obj.insert("group".to_string(), json!(g));
    }
    obj.insert("name".to_string(), json!(name));
    if let Some(version) = &comp.version {
        obj.insert("version".to_string(), json!(version));
    }
    if let Some(purl) = &comp.purl {
        obj.insert("purl".to_string(), json!(purl));
    }

    if !comp.licenses.is_empty() {
        let mut lics = comp.licenses.clone();
        lics.sort();
        lics.dedup();
        let license_entries: Vec<Value> = lics
            .into_iter()
            .map(|lic| {
                if lic.contains(' ') {
                    json!({ "license": { "name": lic } })
                } else {
                    json!({ "license": { "id": lic } })
                }
            })
            .collect();
        obj.insert("licenses".to_string(), json!(license_entries));
    }

    let mut props = Vec::new();
    if let Some(eco) = &comp.ecosystem {
        props.push(json!({ "name": "starcy:ecosystem", "value": eco }));
    }
    if let Some(loc) = &comp.location {
        props.push(json!({
            "name": "starcy:location",
            "value": crate::json_out::sanitize_relative_path(loc),
        }));
    }
    if !props.is_empty() {
        obj.insert("properties".to_string(), json!(props));
    }

    Value::Object(obj)
}

struct AggregatedCve {
    source: String,
    cvss: Option<f32>,
    epss: Option<f32>,
    kev: bool,
    fixed_in: Option<String>,
    fetched_at: DateTime<Utc>,
    finding_ids: BTreeSet<String>,
    reachability: ReachabilityLevel,
    affected_refs: BTreeSet<String>,
    urls: BTreeSet<String>,
}

fn max_opt_f32(a: Option<f32>, b: Option<f32>) -> Option<f32> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.max(y)),
        (Some(x), None) => Some(x),
        (None, Some(y)) => Some(y),
        (None, None) => None,
    }
}

fn min_non_empty_opt(a: Option<String>, b: Option<&str>) -> Option<String> {
    let b_non_empty = b.filter(|s| !s.is_empty());
    match (a.filter(|s| !s.is_empty()), b_non_empty) {
        (Some(x), Some(y)) => {
            if y < x.as_str() {
                Some(y.to_string())
            } else {
                Some(x)
            }
        }
        (Some(x), None) => Some(x),
        (None, Some(y)) => Some(y.to_string()),
        (None, None) => None,
    }
}

fn merge_min_non_empty(target: &mut String, incoming: &str) {
    if incoming.is_empty() {
        return;
    }
    if target.is_empty() || incoming < target.as_str() {
        target.clear();
        target.push_str(incoming);
    }
}

impl AggregatedCve {
    fn from_cve(cve: &CveRef, reachability: ReachabilityLevel) -> Self {
        Self {
            source: cve.source.clone(),
            cvss: cve.cvss,
            epss: cve.epss,
            kev: cve.kev,
            fixed_in: cve.fixed_in.clone().filter(|s| !s.is_empty()),
            fetched_at: cve.fetched_at,
            finding_ids: BTreeSet::new(),
            reachability,
            affected_refs: BTreeSet::new(),
            urls: BTreeSet::new(),
        }
    }

    fn merge(&mut self, cve: &CveRef) {
        self.cvss = max_opt_f32(self.cvss, cve.cvss);
        self.epss = max_opt_f32(self.epss, cve.epss);
        self.kev |= cve.kev;
        self.fixed_in = min_non_empty_opt(self.fixed_in.take(), cve.fixed_in.as_deref());
        merge_min_non_empty(&mut self.source, &cve.source);
        if cve.fetched_at > self.fetched_at {
            self.fetched_at = cve.fetched_at;
        }
    }
}

fn build_vulnerabilities(report: &Report, sbom: &[&SbomComponent], app_ref: &str) -> Vec<Value> {
    let mut map: BTreeMap<String, AggregatedCve> = BTreeMap::new();

    for finding in &report.findings {
        for cve in &finding.cves {
            let entry = map
                .entry(cve.id.clone())
                .or_insert_with(|| AggregatedCve::from_cve(cve, finding.reachability.level));
            entry.merge(cve);
            entry.finding_ids.insert(finding.id.clone());
            if finding.reachability.level > entry.reachability {
                entry.reachability = finding.reachability.level;
            }
            for url in &cve.urls {
                entry.urls.insert(url.clone());
            }
            if let Some(pkg) = &cve.package {
                let mut matched = false;
                for comp in sbom {
                    let matches_purl = comp
                        .purl
                        .as_deref()
                        .is_some_and(|p| p == pkg || p.contains(pkg.as_str()));
                    let matches_name = comp.name == *pkg || comp.name.contains(pkg.as_str());
                    if matches_purl || matches_name {
                        entry.affected_refs.insert(component_bom_ref(comp));
                        matched = true;
                    }
                }
                if !matched {
                    entry.affected_refs.insert(app_ref.to_string());
                }
            } else {
                entry.affected_refs.insert(app_ref.to_string());
            }
        }
    }

    map.into_iter()
        .map(|(id, agg)| build_vuln(&id, agg))
        .collect()
}

fn severity_from_cvss(cvss: f32) -> &'static str {
    if cvss >= 9.0 {
        "critical"
    } else if cvss >= 7.0 {
        "high"
    } else if cvss >= 4.0 {
        "medium"
    } else if cvss > 0.0 {
        "low"
    } else {
        "info"
    }
}

fn vex_analysis(level: ReachabilityLevel, finding_ids: &BTreeSet<String>) -> Value {
    let ids: Vec<&str> = finding_ids.iter().map(String::as_str).collect();
    let detail = format!("Assessed from Starcy finding(s): {}", ids.join(", "));
    match level {
        ReachabilityLevel::Reachable => json!({
            "state": "exploitable",
            "detail": detail,
        }),
        ReachabilityLevel::Unreachable => json!({
            "state": "not_affected",
            "justification": "code_not_reachable",
            "detail": detail,
        }),
        ReachabilityLevel::PotentiallyReachable | ReachabilityLevel::Unknown => json!({
            "state": "in_triage",
            "detail": detail,
        }),
    }
}

fn build_vuln(id: &str, agg: AggregatedCve) -> Value {
    let mut obj = serde_json::Map::new();
    obj.insert("id".to_string(), json!(id));

    let mut source = json!({ "name": agg.source });
    if let Some(first_url) = agg.urls.iter().next() {
        if let Some(s_obj) = source.as_object_mut() {
            s_obj.insert("url".to_string(), json!(first_url));
        }
    }
    obj.insert("source".to_string(), source);

    if let Some(score) = agg.cvss {
        obj.insert(
            "ratings".to_string(),
            json!([
                {
                    "source": { "name": agg.source },
                    "score": score,
                    "severity": severity_from_cvss(score),
                    "method": "CVSSv3",
                }
            ]),
        );
    }

    if !agg.urls.is_empty() {
        let advisories: Vec<Value> = agg.urls.iter().map(|u| json!({ "url": u })).collect();
        obj.insert("advisories".to_string(), json!(advisories));
    }

    let affects: Vec<Value> = agg
        .affected_refs
        .iter()
        .map(|r| json!({ "ref": r }))
        .collect();
    obj.insert("affects".to_string(), json!(affects));

    obj.insert(
        "analysis".to_string(),
        vex_analysis(agg.reachability, &agg.finding_ids),
    );

    if let Some(fixed_in) = &agg.fixed_in {
        obj.insert(
            "recommendation".to_string(),
            json!(format!("Upgrade to version {fixed_in}")),
        );
    }

    let mut props = vec![
        json!({ "name": "starcy:kev", "value": agg.kev.to_string() }),
        json!({ "name": "starcy:fetched_at", "value": agg.fetched_at.to_rfc3339() }),
    ];
    if let Some(epss) = agg.epss {
        props.push(json!({ "name": "starcy:epss", "value": format!("{epss:.4}") }));
    }
    let finding_ids_csv: String = agg
        .finding_ids
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(",");
    props.push(json!({ "name": "starcy:finding_ids", "value": finding_ids_csv }));
    obj.insert("properties".to_string(), json!(props));

    Value::Object(obj)
}
