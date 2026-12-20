//! Deterministic finding ID hashing and canonical sort helpers.

use sha2::{Digest, Sha256};

use crate::analysis::StageHealth;
use crate::component::Component;
use crate::finding::{CveRef, Finding, LineRange};

/// Computes a stable deterministic SHA-256 hex ID for a finding from:
/// `(rule_id, file, line_range, normalized_key)`.
///
/// Path separators are normalized to `/` so IDs remain identical across OSes.
pub fn compute_finding_id(
    rule_id: &str,
    file: &str,
    line_range: Option<LineRange>,
    normalized_key: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(rule_id.trim().as_bytes());
    hasher.update(b"\x1f");
    let norm_file = file.replace('\\', "/");
    hasher.update(norm_file.trim().as_bytes());
    hasher.update(b"\x1f");
    if let Some(range) = line_range {
        let normalized = LineRange::new(range.start, range.end);
        hasher.update(normalized.start.to_string().as_bytes());
        hasher.update(b"-");
        hasher.update(normalized.end.to_string().as_bytes());
    }
    hasher.update(b"\x1f");
    hasher.update(normalized_key.trim().as_bytes());
    hex::encode(hasher.finalize())
}

/// Computes a deterministic finding ID using the finding's primary evidence
/// (or empty location when no evidence is present).
pub fn finding_id_from_primary(rule_id: &str, finding: &Finding, normalized_key: &str) -> String {
    let (file, line_range) = finding
        .evidence
        .first()
        .map(|ev| (ev.file.as_str(), ev.line_range))
        .unwrap_or(("", None));
    compute_finding_id(rule_id, file, line_range, normalized_key)
}

/// Deterministically sorts findings:
/// 1. Severity descending (`Critical` -> `Info`)
/// 2. Reachability descending (`Reachable` -> `Unknown`)
/// 3. Confidence descending (`Confirmed` -> `Low`)
/// 4. Primary evidence file ascending
/// 5. Primary evidence start line ascending
/// 6. Title ascending
/// 7. ID ascending (final tie-breaker)
pub fn sort_findings(findings: &mut [Finding]) {
    for f in findings.iter_mut() {
        sort_cves(&mut f.cves);
        f.sources.sort();
        f.sources.dedup();
        f.tags.sort();
        f.tags.dedup();
    }
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| b.reachability.level.cmp(&a.reachability.level))
            .then_with(|| b.confidence.cmp(&a.confidence))
            .then_with(|| {
                let af = a.evidence.first().map(|e| e.file.as_str()).unwrap_or("");
                let bf = b.evidence.first().map(|e| e.file.as_str()).unwrap_or("");
                af.cmp(bf)
            })
            .then_with(|| {
                let al = a
                    .evidence
                    .first()
                    .and_then(|e| e.line_range)
                    .map(|r| r.start)
                    .unwrap_or(0);
                let bl = b
                    .evidence
                    .first()
                    .and_then(|e| e.line_range)
                    .map(|r| r.start)
                    .unwrap_or(0);
                al.cmp(&bl)
            })
            .then_with(|| a.title.cmp(&b.title))
            .then_with(|| a.id.cmp(&b.id))
    });
}

/// Deterministically sorts CVE references: KEV first, then CVSS descending, then ID ascending.
pub fn sort_cves(cves: &mut [CveRef]) {
    cves.sort_by(|a, b| {
        b.kev
            .cmp(&a.kev)
            .then_with(|| {
                let ac = a.cvss.unwrap_or(-1.0);
                let bc = b.cvss.unwrap_or(-1.0);
                bc.total_cmp(&ac)
            })
            .then_with(|| a.id.cmp(&b.id))
    });
}

/// Deterministically sorts components by kind then class name.
pub fn sort_components(components: &mut [Component]) {
    components.sort_by(|a, b| a.kind.cmp(&b.kind).then_with(|| a.name.cmp(&b.name)));
}

/// Deterministically sorts stage health entries by stage name.
pub fn sort_stage_health(entries: &mut [StageHealth]) {
    entries.sort_by(|a, b| a.stage.cmp(&b.stage));
}
