//! Cross-tool deduplication, multi-occurrence collapsing, and call-graph
//! reachability analysis for the Starcy Android static-analysis engine.

pub mod dedup;
pub mod error;
pub mod reachability;
pub mod taint;

pub use dedup::{collapse_occurrences, deduplicate_findings};
pub use error::CorrelateError;
pub use reachability::{enrich_reachability, CallGraph, ReachabilityIndex};
pub use taint::{classify_taint_sink, trace_exported_taint_paths};

use starcy_model::{sort_findings, CallEdge, ExportedComponent, Finding, SbomComponent};

/// Runs the full Stage 4 correlation pipeline:
/// 1. Cross-tool deduplication (merging duplicate findings, unioning sources/evidence/tags/CVEs,
///    upgrading confidence when multiple independent tools agree).
/// 2. Multi-occurrence collapsing (collapsing repeated hits of the same rule while preserving
///    every evidence location deterministically).
/// 3. Call-graph reachability enrichment from exported Android component entrypoints.
/// 4. Stable deterministic ID generation and canonical sorting.
pub fn correlate_and_enrich_reachability(
    findings: Vec<Finding>,
    sbom: &[SbomComponent],
    exported_components: &[ExportedComponent],
    call_graph: &[CallEdge],
) -> Vec<Finding> {
    tracing::debug!(
        input_findings = findings.len(),
        sbom_components = sbom.len(),
        exported_components = exported_components.len(),
        call_edges = call_graph.len(),
        "starting correlation and reachability analysis"
    );

    let deduped = deduplicate_findings(findings);
    let mut collapsed = collapse_occurrences(deduped);
    enrich_reachability(&mut collapsed, sbom, exported_components, call_graph);

    for finding in &mut collapsed {
        let key = format!(
            "{}|{}",
            dedup::rule_family(finding),
            finding
                .evidence
                .first()
                .map(|ev| dedup::normalize_file_path(&ev.file))
                .unwrap_or_default()
        );
        finding.id = dedup::recompute_id(finding, &key);
    }

    sort_findings(&mut collapsed);

    tracing::debug!(
        output_findings = collapsed.len(),
        "completed correlation and reachability analysis"
    );

    collapsed
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use starcy_model::{
        Category, ComponentKind, Confidence, CveRef, Evidence, LineRange, Reachability,
        ReachabilityLevel, Remediation, Severity, Standards,
    };

    #[allow(clippy::too_many_arguments)]
    fn make_finding(
        rule_id: &str,
        title: &str,
        severity: Severity,
        confidence: Confidence,
        tool: &str,
        file: &str,
        line: u32,
        symbol: Option<&str>,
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
            impact: "Attacker may decrypt data.".to_string(),
            evidence: vec![Evidence {
                file: file.to_string(),
                line_range: Some(LineRange::single(line)),
                snippet: format!("snippet from {tool} at line {line}"),
                tool: tool.to_string(),
                jadx_link: None,
                symbol: symbol.map(ToString::to_string),
            }],
            remediation: Remediation {
                summary: "Use AES-GCM.".to_string(),
                ..Remediation::default()
            },
            standards: Standards {
                cwe: cwe.iter().map(|s| (*s).to_string()).collect(),
                ..Standards::default()
            },
            cves: Vec::new(),
            reachability: Reachability::default(),
            sources: vec![tool.to_string()],
            tags: vec![format!("tag-{tool}")],
            occurrences: Vec::new(),
            origin: Default::default(),
            origin_reason: String::new(),
        }
    }

    #[test]
    fn dedup_three_tools_merges_into_single_confirmed_finding() {
        let f1 = make_finding(
            "semgrep.weak-cipher",
            "Weak cipher ECB mode",
            Severity::Medium,
            Confidence::Medium,
            "semgrep",
            "sources/com/example/CryptoHelper.java",
            42,
            None,
            &["CWE-327"],
        );
        let f2 = make_finding(
            "mobsf.crypto_ecb",
            "ECB cipher detected",
            Severity::High,
            Confidence::Low,
            "mobsf",
            "sources/com/example/CryptoHelper.java",
            44, // within 5-line window
            None,
            &["CWE-327"],
        );
        let f3 = make_finding(
            "jadx.cipher-ecb",
            "Insecure Cipher.getInstance",
            Severity::Medium,
            Confidence::High,
            "jadx",
            "sources/com/example/CryptoHelper.java",
            43,
            None,
            &["CWE-327"],
        );

        let result = correlate_and_enrich_reachability(vec![f1, f2, f3], &[], &[], &[]);
        assert_eq!(result.len(), 1);
        let merged = &result[0];
        assert_eq!(merged.sources, vec!["jadx", "mobsf", "semgrep"]);
        assert_eq!(merged.confidence, Confidence::Confirmed);
        assert_eq!(merged.severity, Severity::High);
        assert_eq!(merged.evidence.len(), 3);
        assert_eq!(merged.tags, vec!["tag-jadx", "tag-mobsf", "tag-semgrep"]);
        assert!(!merged.id.is_empty());
    }

    #[test]
    fn multi_occurrence_collapse_preserves_all_evidence_entries() {
        let f1 = make_finding(
            "starcy.hardcoded-iv",
            "Hardcoded IV in AuthManager",
            Severity::High,
            Confidence::High,
            "semgrep",
            "sources/com/example/AuthManager.java",
            15,
            Some("com.example.AuthManager.encrypt"),
            &["CWE-329"],
        );
        let f2 = make_finding(
            "starcy.hardcoded-iv",
            "Hardcoded IV in TokenStore",
            Severity::High,
            Confidence::High,
            "semgrep",
            "sources/com/example/TokenStore.java",
            88,
            Some("com.example.TokenStore.save"),
            &["CWE-329"],
        );
        let f3 = make_finding(
            "starcy.hardcoded-iv",
            "Hardcoded IV in Cache",
            Severity::Medium,
            Confidence::Medium,
            "semgrep",
            "sources/com/example/Cache.java",
            120,
            Some("com.example.Cache.put"),
            &["CWE-329"],
        );

        let result = correlate_and_enrich_reachability(vec![f1, f2, f3], &[], &[], &[]);
        assert_eq!(result.len(), 1);
        let collapsed = &result[0];
        assert_eq!(collapsed.evidence.len(), 3);
        assert_eq!(collapsed.occurrences.len(), 3);
        // Evidence sorted deterministically by file path.
        let files: Vec<&str> = collapsed.evidence.iter().map(|e| e.file.as_str()).collect();
        assert_eq!(
            files,
            vec![
                "sources/com/example/AuthManager.java",
                "sources/com/example/Cache.java",
                "sources/com/example/TokenStore.java",
            ]
        );
    }

    #[test]
    fn reachability_distinguishes_reachable_unreachable_and_unknown() {
        let exported = vec![ExportedComponent {
            name: "com.example.MainActivity".to_string(),
            kind: ComponentKind::Activity,
            permission: Some("com.example.PERMISSION".to_string()),
            read_permission: None,
            write_permission: None,
            authorities: Vec::new(),
            actions: vec!["android.intent.action.MAIN".to_string()],
            deep_links: Vec::new(),
            risk_note: None,
        }];

        let call_graph = vec![
            CallEdge {
                caller: "Lcom/example/MainActivity;->onCreate(Landroid/os/Bundle;)V".to_string(),
                callee: "Lcom/example/NetClient;->send()V".to_string(),
            },
            CallEdge {
                caller: "Lcom/example/NetClient;->send()V".to_string(),
                callee: "Lorg/example/active/Lib;->connect()V".to_string(),
            },
            CallEdge {
                caller: "Lcom/example/UnusedHelper;->run()V".to_string(),
                callee: "Lorg/example/dead/DeadLib;->legacy()V".to_string(),
            },
        ];

        let sbom = vec![
            SbomComponent {
                name: "org.example.active:lib".to_string(),
                version: Some("1.0.0".to_string()),
                purl: Some("pkg:maven/org.example.active/lib@1.0.0".to_string()),
                ecosystem: Some("maven".to_string()),
                location: None,
                licenses: Vec::new(),
                cve_status: None,
            },
            SbomComponent {
                name: "org.example.dead:deadlib".to_string(),
                version: Some("0.9.0".to_string()),
                purl: Some("pkg:maven/org.example.dead/deadlib@0.9.0".to_string()),
                ecosystem: Some("maven".to_string()),
                location: None,
                licenses: Vec::new(),
                cve_status: None,
            },
        ];

        let mut f_reachable = make_finding(
            "osv.active-lib",
            "Active library advisory",
            Severity::High,
            Confidence::High,
            "osv",
            "build.gradle",
            10,
            None,
            &[],
        );
        f_reachable.category = Category::SupplyChain;
        f_reachable.cves.push(CveRef {
            id: "GHSA-test-0001".to_string(),
            cvss: Some(7.5),
            epss: None,
            kev: false,
            fixed_in: Some("1.1.0".to_string()),
            urls: Vec::new(),
            fetched_at: Utc::now(),
            source: "osv".to_string(),
            package: Some("org.example.active:lib".to_string()),
        });

        let mut f_dead = make_finding(
            "osv.dead-lib",
            "Dead library advisory",
            Severity::High,
            Confidence::High,
            "osv",
            "build.gradle",
            11,
            None,
            &[],
        );
        f_dead.category = Category::SupplyChain;
        f_dead.evidence[0].symbol = Some("Lorg/example/dead/DeadLib;->legacy()V".to_string());

        let f_absent = make_finding(
            "rule.absent",
            "Not in graph",
            Severity::Low,
            Confidence::Low,
            "jadx",
            "sources/com/example/NotInGraph.java",
            5,
            None,
            &[],
        );

        let enriched = correlate_and_enrich_reachability(
            vec![f_reachable.clone(), f_dead.clone(), f_absent.clone()],
            &sbom,
            &exported,
            &call_graph,
        );

        let active = enriched.iter().find(|f| f.rule_id == "osv.active-lib");
        assert!(active.is_some());
        if let Some(a) = active {
            assert_eq!(a.reachability.level, ReachabilityLevel::Reachable);
            assert_eq!(
                a.reachability.example_path,
                vec![
                    "Lcom/example/MainActivity;->onCreate(Landroid/os/Bundle;)V",
                    "Lcom/example/NetClient;->send()V",
                    "Lorg/example/active/Lib;->connect()V",
                ]
            );
            assert_eq!(
                a.reachability.entry_permission.as_deref(),
                Some("com.example.PERMISSION")
            );
        }

        // DeadLib is called only by an unreachable non-exported helper (UnusedHelper -> DeadLib),
        // so it must classify as Unreachable.
        let dead = enriched.iter().find(|f| f.rule_id == "osv.dead-lib");
        assert!(dead.is_some());
        if let Some(d) = dead {
            assert_eq!(d.reachability.level, ReachabilityLevel::Unreachable);
        }

        // Direct isolated node check -> Unreachable.
        let mut f_isolated = make_finding(
            "rule.isolated",
            "Isolated dead entrypoint",
            Severity::Medium,
            Confidence::High,
            "jadx",
            "sources/com/example/UnusedHelper.java",
            1,
            Some("Lcom/example/UnusedHelper;->run()V"),
            &[],
        );
        let isolated_res = correlate_and_enrich_reachability(
            vec![f_isolated.clone()],
            &sbom,
            &exported,
            &call_graph,
        );
        assert_eq!(
            isolated_res[0].reachability.level,
            ReachabilityLevel::Unreachable
        );
        f_isolated.reachability = Reachability::default();

        // Empty call graph -> Unknown.
        let unknown_res = correlate_and_enrich_reachability(
            vec![f_reachable, f_dead, f_absent],
            &sbom,
            &exported,
            &[],
        );
        assert!(unknown_res
            .iter()
            .all(|f| f.reachability.level == ReachabilityLevel::Unknown));
    }

    #[test]
    fn determinism_shuffled_inputs_yield_byte_identical_json() {
        let base_findings = vec![
            make_finding(
                "semgrep.rule-a",
                "Issue A",
                Severity::High,
                Confidence::Medium,
                "semgrep",
                "sources/com/example/A.java",
                10,
                None,
                &["CWE-327"],
            ),
            make_finding(
                "mobsf.rule-a",
                "Issue A from MobSF",
                Severity::Medium,
                Confidence::High,
                "mobsf",
                "sources/com/example/A.java",
                12,
                None,
                &["CWE-327"],
            ),
            make_finding(
                "jadx.rule-b",
                "Issue B",
                Severity::Critical,
                Confidence::High,
                "jadx",
                "sources/com/example/B.java",
                20,
                Some("com.example.B.foo"),
                &["CWE-89"],
            ),
            make_finding(
                "jadx.rule-b",
                "Issue B second hit",
                Severity::High,
                Confidence::Medium,
                "jadx",
                "sources/com/example/C.java",
                30,
                Some("com.example.C.bar"),
                &["CWE-89"],
            ),
        ];

        let mut reversed = base_findings.clone();
        reversed.reverse();

        let mut rotated = base_findings.clone();
        rotated.rotate_left(2);

        let edges = vec![CallEdge {
            caller: "Lcom/example/MainActivity;->onCreate(Landroid/os/Bundle;)V".to_string(),
            callee: "Lcom/example/A;->run()V".to_string(),
        }];
        let exported = vec![ExportedComponent {
            name: "com.example.MainActivity".to_string(),
            kind: ComponentKind::Activity,
            permission: None,
            read_permission: None,
            write_permission: None,
            authorities: Vec::new(),
            actions: Vec::new(),
            deep_links: Vec::new(),
            risk_note: None,
        }];

        let out1 = correlate_and_enrich_reachability(base_findings, &[], &exported, &edges);
        let out2 = correlate_and_enrich_reachability(reversed, &[], &exported, &edges);
        let out3 = correlate_and_enrich_reachability(rotated, &[], &exported, &edges);

        let json1 = serde_json::to_string_pretty(&out1).ok();
        let json2 = serde_json::to_string_pretty(&out2).ok();
        let json3 = serde_json::to_string_pretty(&out3).ok();

        assert!(json1.is_some());
        assert_eq!(json1, json2);
        assert_eq!(json2, json3);
    }
}
