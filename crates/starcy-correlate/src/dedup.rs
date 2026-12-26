//! Cross-tool deduplication and multi-occurrence collapsing for findings.

use std::collections::{BTreeMap, BTreeSet};

use starcy_model::{
    compute_finding_id, sort_cves, Confidence, CveRef, Evidence, Finding, LineRange, Reachability,
    Standards,
};

/// Maximum line distance between two findings to be considered the same location
/// during cross-tool deduplication when symbols are absent.
const LINE_WINDOW: u32 = 5;

/// Known tool prefixes stripped from rule IDs when falling back to rule-based correlation.
const TOOL_PREFIXES: &[&str] = &[
    "mobsf.",
    "mobsf_",
    "semgrep.",
    "semgrep_",
    "jadx.",
    "jadx_",
    "quark.",
    "quark_",
    "apkleaks.",
    "apkleaks_",
    "gitleaks.",
    "gitleaks_",
    "androguard.",
    "androguard_",
    "yara.",
    "yara_",
    "native.",
    "native_",
    "starcy.",
    "starcy_",
    "osv.",
    "nvd.",
    "ghsa.",
    "checksec.",
    "checksec_",
    "lief.",
    "lief_",
    "manifest.",
    "manifest_",
    "android-manifest-",
    "android_manifest_",
    "apkid.",
    "apkid_",
];

/// Deduplicates findings across multiple tools.
///
/// Findings sharing a normalized correlation key (`rule family / CWE` +
/// `normalized file/component` + `line window or symbol`) are merged into one
/// [`Finding`], unioning `sources`, `evidence`, `occurrences`, `tags`, `cves`,
/// and `standards`, keeping the highest `severity` and `reachability`, and
/// upgrading `confidence` when independent tools agree (`2` tools -> at least
/// [`Confidence::High`], `3+` tools -> [`Confidence::Confirmed`]).
pub fn deduplicate_findings(findings: Vec<Finding>) -> Vec<Finding> {
    if findings.is_empty() {
        return Vec::new();
    }

    // Group by (rule_family, normalized_file) using BTreeMap for deterministic iteration.
    let mut buckets: BTreeMap<(String, String), Vec<Finding>> = BTreeMap::new();
    for finding in findings {
        let key = (rule_family(&finding), primary_normalized_file(&finding));
        buckets.entry(key).or_default().push(finding);
    }

    let mut result = Vec::new();
    for ((family, norm_file), mut bucket) in buckets {
        // Canonical ordering before clustering ensures identical clusters regardless of input order.
        bucket.sort_by(compare_findings_for_clustering);

        let mut clusters: Vec<Vec<Finding>> = Vec::new();
        for finding in bucket {
            if let Some(cluster) = clusters
                .iter_mut()
                .find(|c| c.iter().any(|existing| locations_match(existing, &finding)))
            {
                cluster.push(finding);
            } else {
                clusters.push(vec![finding]);
            }
        }

        for cluster in clusters {
            if let Some(mut merged) = merge_cluster(cluster, true) {
                let id_key = format!("{family}|{norm_file}|{}", primary_symbol_or_empty(&merged));
                merged.id = recompute_id(&merged, &id_key);
                result.push(merged);
            }
        }
    }

    result
}

/// Collapses repeated findings from the same rule across multiple occurrences
/// into a single [`Finding`], preserving every evidence location deterministically.
///
/// Both `evidence` and `occurrences` retain the deduplicated, deterministically
/// sorted locations when multiple occurrences are collapsed.
pub fn collapse_occurrences(findings: Vec<Finding>) -> Vec<Finding> {
    if findings.is_empty() {
        return Vec::new();
    }

    let mut groups: BTreeMap<(String, String), Vec<Finding>> = BTreeMap::new();
    let mut ungrouped: Vec<Finding> = Vec::new();

    for finding in findings {
        let norm_rule = finding.rule_id.trim().to_ascii_lowercase();
        if norm_rule.is_empty() {
            ungrouped.push(finding);
            continue;
        }
        let cat_key = format!("{:?}", finding.category);
        groups
            .entry((norm_rule, cat_key))
            .or_default()
            .push(finding);
    }

    let mut result = ungrouped;
    for ((norm_rule, _cat), mut group) in groups {
        group.sort_by(compare_findings_for_clustering);
        if group.len() == 1 {
            if let Some(single) = group.into_iter().next() {
                result.push(single);
            }
            continue;
        }

        if let Some(mut merged) = merge_cluster(group, true) {
            // Preserve every collapsed location deterministically in occurrences as well.
            merged.occurrences = merged.evidence.clone();
            let id_key = format!("rule:{norm_rule}|count:{}", merged.evidence.len());
            merged.id = recompute_id(&merged, &id_key);
            result.push(merged);
        }
    }

    result
}

/// Computes a stable finding ID from a finding's rule, primary evidence, and key.
pub(crate) fn recompute_id(finding: &Finding, normalized_key: &str) -> String {
    let (file, line_range) = finding
        .evidence
        .first()
        .map(|ev| (normalize_file_path(&ev.file), ev.line_range))
        .unwrap_or_default();
    let rule = if finding.rule_id.trim().is_empty() {
        rule_family(finding)
    } else {
        finding.rule_id.trim().to_string()
    };
    compute_finding_id(&rule, &file, line_range, normalized_key)
}

/// Returns the canonical weakness family for well-known cross-tool binary and
/// manifest checks so findings from different tools (e.g. `checksec` vs `lief`,
/// `manifest.*` vs `android-manifest-*`) always correlate on the same key.
fn canonical_weakness_family(finding: &Finding) -> Option<&'static str> {
    let raw_rule = finding.rule_id.trim().to_ascii_lowercase();
    if raw_rule.is_empty() {
        return None;
    }

    let tokens: Vec<&str> = raw_rule
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty())
        .collect();
    let underscored = tokens.join("_");

    if tokens.contains(&"relro") {
        return Some("weakness:no_relro");
    }
    if tokens.contains(&"canary") {
        return Some("weakness:no_canary");
    }
    if tokens.contains(&"pie") {
        return Some("weakness:no_pie");
    }
    if tokens.contains(&"nx") {
        return Some("weakness:no_nx");
    }
    if tokens.contains(&"fortify") {
        return Some("weakness:no_fortify");
    }
    if tokens.contains(&"debuggable") {
        return Some("weakness:debuggable");
    }
    if underscored.contains("allow_backup") || underscored.contains("allowbackup") {
        return Some("weakness:allow_backup");
    }
    if underscored.contains("cleartext") {
        return Some("weakness:cleartext_traffic");
    }
    let title_lower = finding.title.to_ascii_lowercase();
    if tokens.contains(&"ecb")
        || title_lower
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|t| t == "ecb")
    {
        return Some("weakness:crypto_ecb");
    }
    if tokens.contains(&"exported")
        && (tokens.contains(&"component")
            || tokens.contains(&"activity")
            || tokens.contains(&"service")
            || tokens.contains(&"receiver")
            || tokens.contains(&"provider")
            || tokens.contains(&"manifest"))
    {
        return Some("weakness:exported_component");
    }

    None
}

/// Returns the normalized correlation rule family for a finding.
///
/// Prefers canonical cross-tool weakness families for well-known binary/manifest
/// checks, then sorted, deduplicated CWE identifiers when available so different
/// tools reporting the same weakness class correlate together.
pub(crate) fn rule_family(finding: &Finding) -> String {
    if let Some(canonical) = canonical_weakness_family(finding) {
        return canonical.to_string();
    }

    let mut cwes: BTreeSet<String> = finding
        .standards
        .cwe
        .iter()
        .map(|c| c.trim().to_ascii_uppercase())
        .filter(|c| !c.is_empty())
        .collect();
    if !cwes.is_empty() {
        let joined: Vec<String> = std::mem::take(&mut cwes).into_iter().collect();
        return format!("cwe:{}", joined.join(","));
    }

    let raw_rule = finding.rule_id.trim().to_ascii_lowercase();
    if !raw_rule.is_empty() {
        let mut normalized = raw_rule.as_str();
        for prefix in TOOL_PREFIXES {
            if let Some(stripped) = normalized.strip_prefix(prefix) {
                normalized = stripped;
                break;
            }
        }
        return format!("rule:{normalized}");
    }

    format!(
        "title:{:?}:{}",
        finding.category,
        finding.title.trim().to_ascii_lowercase()
    )
}

/// Normalizes a file path to lowercase forward slashes without a leading `./`.
///
/// For native shared libraries (`.so`), also normalizes any longer path prefix
/// down to the canonical `lib/<abi>/<name>.so` suffix so tools reporting
/// unpacked absolute/relative paths cluster on the exact same binary.
pub(crate) fn normalize_file_path(path: &str) -> String {
    let mut norm = path.trim().replace('\\', "/");
    while let Some(stripped) = norm.strip_prefix("./") {
        norm = stripped.to_string();
    }
    let lower = norm.to_ascii_lowercase();
    if lower.ends_with(".so") {
        if let Some(idx) = lower.rfind("/lib/") {
            let suffix = &lower[idx + 1..];
            if suffix.matches('/').count() == 2 {
                return suffix.to_string();
            }
        }
    }
    lower
}

fn primary_normalized_file(finding: &Finding) -> String {
    finding
        .evidence
        .first()
        .map(|ev| normalize_file_path(&ev.file))
        .unwrap_or_default()
}

fn primary_symbol(finding: &Finding) -> Option<String> {
    finding
        .evidence
        .first()
        .and_then(|ev| ev.symbol.as_deref())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
}

fn primary_symbol_or_empty(finding: &Finding) -> String {
    primary_symbol(finding).unwrap_or_default()
}

fn primary_line_range(finding: &Finding) -> Option<LineRange> {
    finding
        .evidence
        .first()
        .and_then(|ev| ev.line_range)
        .map(|r| LineRange::new(r.start, r.end))
}

fn rule_token_similarity(a: &Finding, b: &Finding) -> f64 {
    fn tokens(f: &Finding) -> BTreeSet<String> {
        let mut set = BTreeSet::new();
        for raw in [f.rule_id.as_str(), f.title.as_str()] {
            for t in raw.split(|c: char| !c.is_ascii_alphanumeric()) {
                let lower = t.to_ascii_lowercase();
                if lower.len() >= 3
                    && !matches!(
                        lower.as_str(),
                        "the"
                            | "and"
                            | "for"
                            | "with"
                            | "from"
                            | "this"
                            | "that"
                            | "into"
                            | "android"
                            | "app"
                            | "file"
                            | "found"
                            | "detected"
                            | "rule"
                            | "semgrep"
                            | "starcy"
                            | "mobsf"
                            | "jadx"
                    )
                {
                    set.insert(lower);
                }
            }
        }
        set
    }
    let ta = tokens(a);
    let tb = tokens(b);
    if ta.is_empty() || tb.is_empty() {
        return 0.0;
    }
    let inter = ta.intersection(&tb).count() as f64;
    let union = ta.union(&tb).count() as f64;
    inter / union
}

fn normalized_rule_key(finding: &Finding) -> String {
    let raw_rule = finding.rule_id.trim().to_ascii_lowercase();
    let mut normalized = raw_rule.as_str();
    for prefix in TOOL_PREFIXES {
        if let Some(stripped) = normalized.strip_prefix(prefix) {
            normalized = stripped;
            break;
        }
    }
    normalized.to_string()
}

fn locations_match(a: &Finding, b: &Finding) -> bool {
    let sym_a = primary_symbol(a);
    let sym_b = primary_symbol(b);

    // Require rule/token similarity when neither finding belongs to a canonical weakness family.
    let same_canonical = canonical_weakness_family(a).is_some()
        && canonical_weakness_family(a) == canonical_weakness_family(b);
    if !same_canonical {
        let ra = normalized_rule_key(a);
        let rb = normalized_rule_key(b);
        let same_rule = !ra.is_empty() && ra == rb;
        if !same_rule && rule_token_similarity(a, b) < 0.35 {
            return false;
        }
    }

    // If both carry a symbol, require symbol equality.
    if let (Some(sa), Some(sb)) = (sym_a.as_deref(), sym_b.as_deref()) {
        return sa == sb;
    }

    // If both carry a line range, check overlap within LINE_WINDOW.
    let range_a = primary_line_range(a);
    let range_b = primary_line_range(b);
    match (range_a, range_b) {
        (Some(ra), Some(rb)) => {
            let a_start = ra.start.saturating_sub(LINE_WINDOW);
            let a_end = ra.end.saturating_add(LINE_WINDOW);
            rb.start <= a_end && rb.end >= a_start
        }
        // Do not merge unrelated symbol-less, line-less findings in the same file.
        (None, None) => {
            same_canonical
                || (!normalized_rule_key(a).is_empty()
                    && normalized_rule_key(a) == normalized_rule_key(b))
        }
        _ => canonical_weakness_family(a).is_some() && (sym_a.is_none() || sym_b.is_none()),
    }
}

fn compare_findings_for_clustering(a: &Finding, b: &Finding) -> std::cmp::Ordering {
    primary_symbol_or_empty(a)
        .cmp(&primary_symbol_or_empty(b))
        .then_with(|| {
            let al = primary_line_range(a).map(|r| r.start).unwrap_or(0);
            let bl = primary_line_range(b).map(|r| r.start).unwrap_or(0);
            al.cmp(&bl)
        })
        .then_with(|| b.severity.cmp(&a.severity))
        .then_with(|| b.confidence.cmp(&a.confidence))
        .then_with(|| a.rule_id.cmp(&b.rule_id))
        .then_with(|| a.title.cmp(&b.title))
        .then_with(|| a.id.cmp(&b.id))
}

fn merge_cluster(mut cluster: Vec<Finding>, upgrade_confidence: bool) -> Option<Finding> {
    if cluster.is_empty() {
        return None;
    }

    // Select the canonical base deterministically:
    // highest severity, highest confidence, longest summary, smallest title/rule_id.
    cluster.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| b.confidence.cmp(&a.confidence))
            .then_with(|| b.summary.len().cmp(&a.summary.len()))
            .then_with(|| a.title.cmp(&b.title))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });

    let mut iter = cluster.into_iter();
    let mut base = iter.next()?;

    let mut sources: BTreeSet<String> = BTreeSet::new();
    let mut tags: BTreeSet<String> = BTreeSet::new();
    let mut evidence: Vec<Evidence> = Vec::new();
    let mut occurrences: Vec<Evidence> = Vec::new();
    let mut cves_map: BTreeMap<String, CveRef> = BTreeMap::new();
    let mut standards = Standards::default();
    let mut max_severity = base.severity;
    let mut max_confidence = base.confidence;
    let mut best_reachability = base.reachability.clone();

    let mut absorb = |f: Finding| {
        if f.severity > max_severity {
            max_severity = f.severity;
        }
        if f.confidence > max_confidence {
            max_confidence = f.confidence;
        }
        best_reachability = merge_reachability(best_reachability.clone(), f.reachability);

        for src in f.sources {
            let trimmed = src.trim();
            if !trimmed.is_empty() {
                sources.insert(trimmed.to_string());
            }
        }
        for ev in f.evidence {
            let tool = ev.tool.trim();
            if !tool.is_empty() {
                sources.insert(tool.to_string());
            }
            evidence.push(ev);
        }
        for occ in f.occurrences {
            occurrences.push(occ);
        }
        for tag in f.tags {
            let trimmed = tag.trim();
            if !trimmed.is_empty() {
                tags.insert(trimmed.to_string());
            }
        }
        for cve in f.cves {
            merge_cve_into(&mut cves_map, cve);
        }
        merge_standards_into(&mut standards, f.standards);
    };

    absorb(base.clone());
    for other in iter {
        if base.remediation.summary.trim().is_empty()
            && !other.remediation.summary.trim().is_empty()
        {
            base.remediation = other.remediation.clone();
        } else if base.remediation.code_fix.is_none() && other.remediation.code_fix.is_some() {
            base.remediation.code_fix = other.remediation.code_fix.clone();
        }
        absorb(other);
    }

    let final_sources: Vec<String> = sources.into_iter().collect();
    if upgrade_confidence {
        max_confidence = boost_confidence(max_confidence, final_sources.len());
    }

    base.severity = max_severity;
    base.confidence = max_confidence;
    base.reachability = best_reachability;
    base.sources = final_sources;
    base.tags = tags.into_iter().collect();
    base.evidence = dedup_and_sort_evidence(evidence);
    base.occurrences = dedup_and_sort_evidence(occurrences);

    let mut merged_cves: Vec<CveRef> = cves_map.into_values().collect();
    sort_cves(&mut merged_cves);
    base.cves = merged_cves;

    standards.masvs.sort();
    standards.masvs.dedup();
    standards.mastg.sort();
    standards.mastg.dedup();
    standards.cwe.sort();
    standards.cwe.dedup();
    base.standards = standards;

    Some(base)
}

fn boost_confidence(current: Confidence, tool_count: usize) -> Confidence {
    let min_from_tools = if tool_count >= 3 {
        Confidence::Confirmed
    } else if tool_count == 2 {
        Confidence::High
    } else {
        Confidence::Low
    };
    current.max(min_from_tools)
}

fn merge_reachability(a: Reachability, b: Reachability) -> Reachability {
    if b.level > a.level {
        b
    } else if a.level > b.level {
        a
    } else if !b.example_path.is_empty()
        && (a.example_path.is_empty() || b.example_path.len() < a.example_path.len())
    {
        b
    } else {
        a
    }
}

fn merge_cve_into(map: &mut BTreeMap<String, CveRef>, incoming: CveRef) {
    let key = incoming.id.trim().to_ascii_uppercase();
    if let Some(existing) = map.get_mut(&key) {
        existing.kev = existing.kev || incoming.kev;
        existing.cvss = match (existing.cvss, incoming.cvss) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        existing.epss = match (existing.epss, incoming.epss) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        if existing.fixed_in.is_none() {
            existing.fixed_in = incoming.fixed_in;
        }
        if existing.package.is_none() {
            existing.package = incoming.package;
        }
        if incoming.fetched_at > existing.fetched_at {
            existing.fetched_at = incoming.fetched_at;
        }
        let mut urls: BTreeSet<String> = existing.urls.iter().cloned().collect();
        urls.extend(incoming.urls);
        existing.urls = urls.into_iter().collect();
    } else {
        let mut normalized = incoming;
        normalized.urls.sort();
        normalized.urls.dedup();
        map.insert(key, normalized);
    }
}

fn merge_standards_into(target: &mut Standards, incoming: Standards) {
    for v in incoming.masvs {
        let t = v.trim();
        if !t.is_empty() {
            target.masvs.push(t.to_string());
        }
    }
    for v in incoming.mastg {
        let t = v.trim();
        if !t.is_empty() {
            target.mastg.push(t.to_string());
        }
    }
    for v in incoming.cwe {
        let t = v.trim();
        if !t.is_empty() {
            target.cwe.push(t.to_ascii_uppercase());
        }
    }
    if let Some(score) = incoming.cvss_score {
        let replace = match target.cvss_score {
            Some(existing) => score > existing,
            None => true,
        };
        if replace {
            target.cvss_score = Some(score);
            if incoming.cvss_vector.is_some() {
                target.cvss_vector = incoming.cvss_vector;
            }
        }
    } else if target.cvss_vector.is_none() {
        target.cvss_vector = incoming.cvss_vector;
    }
}

fn dedup_and_sort_evidence(mut items: Vec<Evidence>) -> Vec<Evidence> {
    items.sort_by(|a, b| {
        normalize_file_path(&a.file)
            .cmp(&normalize_file_path(&b.file))
            .then_with(|| {
                let al = a.line_range.map(|r| (r.start, r.end)).unwrap_or((0, 0));
                let bl = b.line_range.map(|r| (r.start, r.end)).unwrap_or((0, 0));
                al.cmp(&bl)
            })
            .then_with(|| a.tool.cmp(&b.tool))
            .then_with(|| a.snippet.cmp(&b.snippet))
            .then_with(|| a.symbol.cmp(&b.symbol))
    });
    items.dedup_by(|a, b| {
        normalize_file_path(&a.file) == normalize_file_path(&b.file)
            && a.line_range == b.line_range
            && a.tool == b.tool
            && a.snippet == b.snippet
            && a.symbol == b.symbol
    });
    items
}

#[cfg(test)]
mod tests {
    use super::*;
    use starcy_model::{Category, Remediation, Severity};

    fn make_binary_finding(
        rule_id: &str,
        title: &str,
        severity: Severity,
        confidence: Confidence,
        tool: &str,
        file: &str,
        cwe: &[&str],
    ) -> Finding {
        Finding {
            id: String::new(),
            rule_id: rule_id.to_string(),
            title: title.to_string(),
            category: Category::Crypto,
            severity,
            confidence,
            summary: format!("{title} reported by {tool}"),
            impact: "Reduced binary hardening.".to_string(),
            evidence: vec![Evidence {
                file: file.to_string(),
                line_range: None,
                snippet: format!("{tool}: {title}"),
                tool: tool.to_string(),
                jadx_link: None,
                symbol: None,
            }],
            remediation: Remediation::default(),
            standards: Standards {
                cwe: cwe.iter().map(|s| (*s).to_string()).collect(),
                ..Standards::default()
            },
            cves: Vec::new(),
            reachability: Reachability::default(),
            sources: vec![tool.to_string()],
            tags: Vec::new(),
            occurrences: Vec::new(),
            origin: Default::default(),
            origin_reason: String::new(),
        }
    }

    #[test]
    fn checksec_and_lief_merge_relro_and_canary_on_same_binary() {
        let checksec_relro = make_binary_finding(
            "checksec.no-relro",
            "No RELRO protection",
            Severity::Medium,
            Confidence::Medium,
            "checksec",
            "./lib/arm64-v8a/libapp.so",
            &["CWE-693"],
        );
        let lief_relro = make_binary_finding(
            "lief.no-relro",
            "Missing RELRO",
            Severity::High,
            Confidence::Low,
            "lief",
            r"C:\tmp\unpacked\lib\arm64-v8a\libapp.so",
            &[],
        );
        let checksec_canary = make_binary_finding(
            "checksec.no-canary",
            "No stack canary",
            Severity::Medium,
            Confidence::Medium,
            "checksec",
            "lib/arm64-v8a/libapp.so",
            &["CWE-693"],
        );
        let lief_canary = make_binary_finding(
            "lief.stack_canary",
            "Missing stack canary",
            Severity::Low,
            Confidence::Low,
            "lief",
            "/tmp/apk/lib/arm64-v8a/libapp.so",
            &["CWE-121"],
        );

        let merged = deduplicate_findings(vec![
            checksec_relro,
            lief_relro,
            checksec_canary,
            lief_canary,
        ]);

        assert_eq!(merged.len(), 2);

        let relro = merged
            .iter()
            .find(|f| rule_family(f) == "weakness:no_relro");
        assert!(relro.is_some());
        if let Some(relro) = relro {
            assert_eq!(relro.sources, vec!["checksec", "lief"]);
            assert_eq!(relro.severity, Severity::High);
            assert_eq!(relro.confidence, Confidence::High);
            assert_eq!(relro.evidence.len(), 2);
        }

        let canary = merged
            .iter()
            .find(|f| rule_family(f) == "weakness:no_canary");
        assert!(canary.is_some());
        if let Some(canary) = canary {
            assert_eq!(canary.sources, vec!["checksec", "lief"]);
            assert_eq!(canary.severity, Severity::Medium);
            assert_eq!(canary.confidence, Confidence::High);
            assert_eq!(canary.evidence.len(), 2);
        }
    }

    #[test]
    fn manifest_rules_merge_across_tools() {
        let m1 = make_binary_finding(
            "manifest.debuggable",
            "Application is debuggable",
            Severity::High,
            Confidence::Medium,
            "manifest",
            "AndroidManifest.xml",
            &["CWE-489"],
        );
        let mut m2 = make_binary_finding(
            "android-manifest-debuggable",
            "android:debuggable=true",
            Severity::Medium,
            Confidence::Medium,
            "semgrep",
            "./AndroidManifest.xml",
            &[],
        );
        m2.evidence[0].line_range = Some(LineRange::single(12));

        let merged = deduplicate_findings(vec![m1, m2]);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].sources, vec!["manifest", "semgrep"]);
        assert_eq!(merged[0].severity, Severity::High);
        assert_eq!(merged[0].confidence, Confidence::High);
    }
}
