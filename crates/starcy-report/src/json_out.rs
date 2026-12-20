//! Deterministic JSON report renderer (`report.json`).

use std::cmp::Ordering;
use std::collections::BTreeMap;

use serde_json::Value;
use starcy_model::{CveRef, DynamicHints, Evidence, Finding, Report, SbomComponent};

use crate::error::ReportError;

/// Renders a `Report` as deterministic, pretty-printed JSON with sorted arrays and keys.
pub fn render_json(report: &Report) -> Result<String, ReportError> {
    let mut normalized = report.clone();
    normalize_report(&mut normalized);

    let value = serde_json::to_value(&normalized).map_err(|source| ReportError::Serialization {
        format: "report.json",
        source,
    })?;
    let sorted = sort_json_keys(value);

    serde_json::to_string_pretty(&sorted).map_err(|source| ReportError::Serialization {
        format: "report.json",
        source,
    })
}

/// Recursively sorts all JSON object keys alphabetically regardless of `serde_json` features.
pub(crate) fn sort_json_keys(value: Value) -> Value {
    match value {
        Value::Object(map) => {
            let sorted: BTreeMap<String, Value> = map
                .into_iter()
                .map(|(k, v)| (k, sort_json_keys(v)))
                .collect();
            let mut out = serde_json::Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.into_iter().map(sort_json_keys).collect()),
        other => other,
    }
}

/// Sorts findings and nested collections deterministically in place.
pub(crate) fn normalize_report(report: &mut Report) {
    report.metadata.abis.sort();
    report.metadata.abis.dedup();
    report.metadata.frameworks.sort();
    report.metadata.frameworks.dedup();
    report.metadata.permissions.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| a.is_definition.cmp(&b.is_definition))
    });
    report
        .metadata
        .components
        .sort_by(|a, b| a.kind.cmp(&b.kind).then_with(|| a.name.cmp(&b.name)));
    for comp in &mut report.metadata.components {
        comp.authorities.sort();
        comp.deep_links.sort_by(|a, b| {
            a.scheme
                .cmp(&b.scheme)
                .then_with(|| a.host.cmp(&b.host))
                .then_with(|| a.path.cmp(&b.path))
                .then_with(|| a.component.cmp(&b.component))
        });
        for filter in &mut comp.intent_filters {
            filter.actions.sort();
            filter.categories.sort();
            filter.data_schemes.sort();
            filter.data_hosts.sort();
            filter.data_paths.sort();
            filter.data_mime_types.sort();
        }
    }

    report.signing.warnings.sort();
    report.signing.errors.sort();
    report
        .signing
        .certificates
        .sort_by(|a, b| a.sha256_fingerprint.cmp(&b.sha256_fingerprint));

    report.packers.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.source.cmp(&b.source))
    });

    for finding in &mut report.findings {
        normalize_finding(finding);
    }
    report.findings.sort_by(compare_findings);

    report.stage_health.sort_by(|a, b| a.stage.cmp(&b.stage));

    for lib in &mut report.native_libs {
        lib.needed.sort();
    }
    report.native_libs.sort_by(|a, b| {
        a.abi
            .cmp(&b.abi)
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.path.cmp(&b.path))
    });

    for comp in &mut report.sbom {
        normalize_sbom_component(comp);
    }
    report.sbom.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| a.version.cmp(&b.version))
            .then_with(|| a.purl.cmp(&b.purl))
    });

    report.endpoints.sort_by(|a, b| {
        a.url
            .cmp(&b.url)
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.source.cmp(&b.source))
    });

    report.secrets.sort_by(|a, b| {
        a.rule_id
            .cmp(&b.rule_id)
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.source.cmp(&b.source))
    });

    for chain in &mut report.behavior_chains {
        chain.permissions.sort();
        chain.api_calls.sort();
        chain.locations.sort();
    }
    report.behavior_chains.sort_by(|a, b| {
        a.crime
            .cmp(&b.crime)
            .then_with(|| a.confidence.cmp(&b.confidence))
    });

    report.taint_paths.sort_by(|a, b| {
        a.source
            .cmp(&b.source)
            .then_with(|| a.sink.cmp(&b.sink))
            .then_with(|| a.source_location.cmp(&b.source_location))
            .then_with(|| a.sink_location.cmp(&b.sink_location))
    });

    report.call_graph.sort();
    report.call_graph.dedup();

    report.score.deductions.sort_by(|a, b| {
        b.points
            .total_cmp(&a.points)
            .then_with(|| a.source.cmp(&b.source))
            .then_with(|| a.reason.cmp(&b.reason))
    });

    for control in &mut report.masvs {
        control.finding_ids.sort();
        control.finding_ids.dedup();
    }
    report.masvs.sort_by(|a, b| a.control_id.cmp(&b.control_id));

    if let Some(hints) = &mut report.dynamic_hints {
        normalize_hints(hints);
    }
}

pub(crate) fn compare_findings(a: &Finding, b: &Finding) -> Ordering {
    b.severity
        .rank()
        .cmp(&a.severity.rank())
        .then_with(|| b.confidence.rank().cmp(&a.confidence.rank()))
        .then_with(|| b.reachability.level.cmp(&a.reachability.level))
        .then_with(|| a.rule_id.cmp(&b.rule_id))
        .then_with(|| a.id.cmp(&b.id))
}

fn normalize_finding(finding: &mut Finding) {
    finding.evidence.sort_by(compare_evidence);
    finding.occurrences.sort_by(compare_evidence);
    finding.remediation.references.sort();
    finding.remediation.references.dedup();
    finding.standards.masvs.sort();
    finding.standards.masvs.dedup();
    finding.standards.mastg.sort();
    finding.standards.mastg.dedup();
    finding.standards.cwe.sort();
    finding.standards.cwe.dedup();
    for cve in &mut finding.cves {
        normalize_cve(cve);
    }
    finding
        .cves
        .sort_by(|a, b| a.id.cmp(&b.id).then_with(|| a.source.cmp(&b.source)));
    finding.sources.sort();
    finding.sources.dedup();
    finding.tags.sort();
    finding.tags.dedup();
}

fn compare_evidence(a: &Evidence, b: &Evidence) -> Ordering {
    a.file
        .cmp(&b.file)
        .then_with(|| a.line_range.cmp(&b.line_range))
        .then_with(|| a.tool.cmp(&b.tool))
        .then_with(|| a.snippet.cmp(&b.snippet))
}

fn normalize_cve(cve: &mut CveRef) {
    cve.urls.sort();
    cve.urls.dedup();
}

fn normalize_sbom_component(comp: &mut SbomComponent) {
    comp.licenses.sort();
    comp.licenses.dedup();
}

pub(crate) fn normalize_hints(hints: &mut DynamicHints) {
    for comp in &mut hints.exported_components {
        comp.actions.sort();
        comp.actions.dedup();
        comp.deep_links.sort_by(|a, b| {
            a.scheme
                .cmp(&b.scheme)
                .then_with(|| a.host.cmp(&b.host))
                .then_with(|| a.path.cmp(&b.path))
                .then_with(|| a.component.cmp(&b.component))
        });
    }
    hints
        .exported_components
        .sort_by(|a, b| a.kind.cmp(&b.kind).then_with(|| a.name.cmp(&b.name)));
    hints.deep_links.sort_by(|a, b| {
        a.scheme
            .cmp(&b.scheme)
            .then_with(|| a.host.cmp(&b.host))
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.component.cmp(&b.component))
    });
    hints.deep_links.dedup();
    hints.webview_js_bridges.sort_by(|a, b| {
        a.interface_name
            .cmp(&b.interface_name)
            .then_with(|| a.class_name.cmp(&b.class_name))
            .then_with(|| a.location.cmp(&b.location))
    });
    hints.webview_js_bridges.dedup();
    hints.crypto_call_sites.sort_by(|a, b| {
        a.class_name
            .cmp(&b.class_name)
            .then_with(|| a.method_name.cmp(&b.method_name))
            .then_with(|| a.api.cmp(&b.api))
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
    });
    hints.crypto_call_sites.dedup();
    hints.pinning_classes.sort();
    hints.pinning_classes.dedup();
    hints.native_libs.sort();
    hints.native_libs.dedup();
    hints.interesting_classes.sort();
    hints.interesting_classes.dedup();
}
