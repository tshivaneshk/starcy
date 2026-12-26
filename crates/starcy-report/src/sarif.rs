//! SARIF 2.1.0 output renderer for CI/CD and GitHub Code Scanning.

use std::collections::BTreeMap;

use serde_json::{json, Value};
use starcy_model::{Evidence, Finding, Report, Severity, StageStatus};

use crate::error::ReportError;
use crate::json_out::{compare_findings, sort_json_keys};

const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
const SARIF_VERSION: &str = "2.1.0";
const TOOL_INFO_URI: &str = "https://github.com/starcy/starcy";

/// Renders a `Report` as deterministic SARIF 2.1.0 JSON.
pub fn render_sarif(report: &Report) -> Result<String, ReportError> {
    let mut findings: Vec<&Finding> = report.findings.iter().collect();
    findings.sort_by(|a, b| compare_findings(a, b));

    let mut rules_map: BTreeMap<String, Value> = BTreeMap::new();
    let mut results: Vec<Value> = Vec::with_capacity(findings.len());

    for finding in &findings {
        let rule_id = effective_rule_id(finding);
        rules_map
            .entry(rule_id.to_string())
            .or_insert_with(|| build_rule(finding, rule_id));
        results.push(build_result(finding, rule_id));
    }

    let rules: Vec<Value> = rules_map.into_values().collect();
    let execution_successful = !report
        .stage_health
        .iter()
        .any(|h| h.status == StageStatus::Failed);

    let mut run = json!({
        "tool": {
            "driver": {
                "name": "Starcy",
                "version": report.tool_version,
                "informationUri": TOOL_INFO_URI,
                "rules": rules,
            }
        },
        "invocations": [
            {
                "executionSuccessful": execution_successful,
                "endTimeUtc": report.scan_finished_at.to_rfc3339(),
            }
        ],
        "results": results,
    });

    if !report.metadata.package_name.is_empty() {
        if let Some(obj) = run.as_object_mut() {
            obj.insert(
                "automationDetails".to_string(),
                json!({
                    "id": format!("starcy/{}", report.metadata.package_name),
                }),
            );
        }
    }

    let sarif = json!({
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [run],
    });

    let sorted = sort_json_keys(sarif);
    serde_json::to_string_pretty(&sorted).map_err(|source| ReportError::Serialization {
        format: "sarif",
        source,
    })
}

fn effective_rule_id(finding: &Finding) -> &str {
    if finding.rule_id.is_empty() {
        &finding.id
    } else {
        &finding.rule_id
    }
}

fn sarif_level(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Info => "note",
    }
}

fn normalize_uri(path: &str) -> String {
    crate::json_out::sanitize_relative_path(path)
}

fn security_severity_score(finding: &Finding) -> String {
    let score = finding
        .standards
        .cvss_score
        .unwrap_or(match finding.severity {
            Severity::Critical => 9.5,
            Severity::High => 7.5,
            Severity::Medium => 5.0,
            Severity::Low => 2.5,
            Severity::Info => 0.5,
        });
    format!("{:.1}", score.clamp(0.0, 10.0))
}

fn build_rule(finding: &Finding, rule_id: &str) -> Value {
    let mut tags = finding.tags.clone();
    tags.sort();
    tags.dedup();
    let mut masvs = finding.standards.masvs.clone();
    masvs.sort();
    masvs.dedup();
    let mut mastg = finding.standards.mastg.clone();
    mastg.sort();
    mastg.dedup();
    let mut cwe = finding.standards.cwe.clone();
    cwe.sort();
    cwe.dedup();
    let sec_sev = security_severity_score(finding);

    let mut rule = json!({
        "id": rule_id,
        "name": rule_id,
        "shortDescription": {
            "text": finding.title,
        },
        "fullDescription": {
            "text": if finding.summary.is_empty() {
                &finding.title
            } else {
                &finding.summary
            },
        },
        "defaultConfiguration": {
            "level": sarif_level(finding.severity),
        },
        "properties": {
            "category": finding.category,
            "security-severity": sec_sev,
            "tags": tags,
            "masvs": masvs,
            "mastg": mastg,
            "cwe": cwe,
        },
    });

    if !finding.remediation.summary.is_empty() {
        if let Some(obj) = rule.as_object_mut() {
            obj.insert(
                "help".to_string(),
                json!({
                    "text": finding.remediation.summary,
                }),
            );
        }
    }

    rule
}

fn build_result(finding: &Finding, rule_id: &str) -> Value {
    let mut evidence_refs: Vec<&Evidence> = finding.evidence.iter().collect();
    evidence_refs.sort_by(|a, b| {
        normalize_uri(&a.file)
            .cmp(&normalize_uri(&b.file))
            .then_with(|| a.line_range.cmp(&b.line_range))
            .then_with(|| a.tool.cmp(&b.tool))
            .then_with(|| a.snippet.cmp(&b.snippet))
    });

    let locations: Vec<Value> = evidence_refs.into_iter().map(build_location).collect();

    let mut cwe = finding.standards.cwe.clone();
    cwe.sort();
    cwe.dedup();
    let mut masvs = finding.standards.masvs.clone();
    masvs.sort();
    masvs.dedup();
    let mut mastg = finding.standards.mastg.clone();
    mastg.sort();
    mastg.dedup();
    let mut sources = finding.sources.clone();
    sources.sort();
    sources.dedup();
    let mut tags = finding.tags.clone();
    tags.sort();
    tags.dedup();

    let mut cves = finding.cves.clone();
    for cve in &mut cves {
        cve.urls.sort();
        cve.urls.dedup();
    }
    cves.sort_by(|a, b| a.id.cmp(&b.id).then_with(|| a.source.cmp(&b.source)));

    let mut remediation = finding.remediation.clone();
    remediation.references.sort();
    remediation.references.dedup();

    let message_text = if finding.summary.is_empty() {
        finding.title.clone()
    } else {
        format!("{}: {}", finding.title, finding.summary)
    };

    json!({
        "ruleId": rule_id,
        "level": sarif_level(finding.severity),
        "message": {
            "text": message_text,
        },
        "fingerprints": {
            "starcy/v1": finding.id,
        },
        "locations": locations,
        "properties": {
            "findingId": finding.id,
            "category": finding.category,
            "severity": finding.severity,
            "security-severity": security_severity_score(finding),
            "confidence": finding.confidence,
            "reachability": finding.reachability,
            "cwe": cwe,
            "masvs": masvs,
            "mastg": mastg,
            "cves": cves,
            "sources": sources,
            "tags": tags,
            "impact": finding.impact,
            "remediation": remediation,
        },
    })
}

fn build_location(ev: &Evidence) -> Value {
    let mut physical = json!({
        "artifactLocation": {
            "uri": normalize_uri(&ev.file),
        }
    });

    if let Some(lr) = ev.line_range {
        let start_line = lr.start.max(1);
        let end_line = lr.end.max(start_line);
        let mut region = json!({
            "startLine": start_line,
            "endLine": end_line,
        });
        if !ev.snippet.is_empty() {
            if let Some(r_obj) = region.as_object_mut() {
                r_obj.insert("snippet".to_string(), json!({ "text": ev.snippet }));
            }
        }
        if let Some(p_obj) = physical.as_object_mut() {
            p_obj.insert("region".to_string(), region);
        }
    } else if !ev.snippet.is_empty() {
        // Preserve snippet even when a finding has no line_range.
        if let Some(p_obj) = physical.as_object_mut() {
            p_obj.insert(
                "region".to_string(),
                json!({
                    "startLine": 1,
                    "snippet": { "text": ev.snippet },
                }),
            );
        }
    }

    json!({
        "physicalLocation": physical,
    })
}
