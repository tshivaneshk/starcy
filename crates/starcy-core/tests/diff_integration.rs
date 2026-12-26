//! Integration tests for scan diffing and HTML Section 13 diff rendering.

use chrono::{TimeZone, Utc};
use starcy_core::{
    compute_diff, compute_diff_details, load_report_from_scan_dir, render_html_with_diff,
    score_delta, write_diff_json, write_report_json,
};
use starcy_model::{
    AppMetadata, Category, Confidence, CveRef, Finding, Hashes, Reachability, Remediation, Report,
    SbomComponent, ScoreBreakdown, Severity, SigningInfo, Standards,
};

fn sample_finding(id: &str, title: &str, severity: Severity, advisory_ids: &[&str]) -> Finding {
    let fetched_at = Utc
        .with_ymd_and_hms(2026, 1, 15, 0, 0, 0)
        .single()
        .unwrap_or_else(Utc::now);
    Finding {
        id: id.to_string(),
        rule_id: format!("rule-{id}"),
        title: title.to_string(),
        category: Category::Crypto,
        severity,
        confidence: Confidence::High,
        summary: format!("Summary for {title}"),
        impact: format!("Impact for {title}"),
        evidence: Vec::new(),
        remediation: Remediation::default(),
        standards: Standards::default(),
        cves: advisory_ids
            .iter()
            .map(|adv| CveRef {
                id: (*adv).to_string(),
                cvss: Some(7.5),
                epss: None,
                kev: false,
                fixed_in: None,
                urls: Vec::new(),
                fetched_at,
                source: "osv".to_string(),
                package: None,
            })
            .collect(),
        reachability: Reachability::default(),
        sources: vec!["native".to_string()],
        tags: Vec::new(),
        occurrences: Vec::new(),
        origin: Default::default(),
        origin_reason: String::new(),
    }
}

fn sample_report(
    sha256: &str,
    score: f32,
    grade: &str,
    findings: Vec<Finding>,
    sbom: Vec<SbomComponent>,
) -> Report {
    let ts = Utc
        .with_ymd_and_hms(2026, 1, 15, 12, 0, 0)
        .single()
        .unwrap_or_else(Utc::now);
    Report {
        schema_version: "1.0".to_string(),
        tool_version: "0.1.0".to_string(),
        scan_started_at: ts,
        scan_finished_at: ts,
        input_file: "sample.apk".to_string(),
        hashes: Hashes {
            sha256: sha256.to_string(),
            sha1: "0".repeat(40),
            md5: "0".repeat(32),
            size_bytes: 1024,
        },
        splits: Vec::new(),
        stage_timings_ms: std::collections::BTreeMap::new(),
        metadata: AppMetadata {
            package_name: "com.example.diffapp".to_string(),
            app_name: Some("DiffApp".to_string()),
            ..AppMetadata::default()
        },
        signing: SigningInfo::default(),
        packers: Vec::new(),
        findings,
        suppressed: Vec::new(),
        stage_health: Vec::new(),
        native_libs: Vec::new(),
        sbom,
        endpoints: Vec::new(),
        secrets: Vec::new(),
        behavior_chains: Vec::new(),
        taint_paths: Vec::new(),
        call_graph: Vec::new(),
        call_graph_meta: Default::default(),
        call_graph_index: Default::default(),
        score: ScoreBreakdown {
            score,
            grade: grade.to_string(),
            deductions: Vec::new(),
            coverage: None,
            low_confidence: false,
        },
        masvs: Vec::new(),
        dynamic_hints: None,
        cache_mode: Default::default(),
        work_dir: None,
    }
}

#[test]
fn compute_diff_classifies_findings_score_components_and_advisories(
) -> Result<(), Box<dyn std::error::Error>> {
    let old_report = sample_report(
        "aaaa1111bbbb2222cccc3333dddd4444eeee5555ffff66660000111122223333",
        62.0,
        "C",
        vec![
            sample_finding(
                "f-fixed",
                "Fixed Weak Cipher",
                Severity::High,
                &["ADV-TEST-100"],
            ),
            sample_finding(
                "f-unchanged",
                "Unchanged Exported Receiver",
                Severity::Medium,
                &["ADV-TEST-200"],
            ),
        ],
        vec![
            SbomComponent {
                name: "old-lib".to_string(),
                version: Some("1.0.0".to_string()),
                purl: None,
                ecosystem: Some("maven".to_string()),
                location: None,
                licenses: Vec::new(),
                cve_status: None,
            },
            SbomComponent {
                name: "shared-lib".to_string(),
                version: Some("1.2.0".to_string()),
                purl: None,
                ecosystem: Some("maven".to_string()),
                location: None,
                licenses: Vec::new(),
                cve_status: None,
            },
        ],
    );

    let new_report = sample_report(
        "9999888877776666555544443333222211110000aaaabbbbccccddddeeeeffff",
        74.5,
        "B",
        vec![
            sample_finding(
                "f-unchanged",
                "Unchanged Exported Receiver",
                Severity::Medium,
                &["ADV-TEST-200"],
            ),
            sample_finding("f-new-low", "New Debug Log", Severity::Low, &[]),
            sample_finding(
                "f-new-crit",
                "New Cleartext Token Leak",
                Severity::Critical,
                &["ADV-TEST-300"],
            ),
        ],
        vec![
            SbomComponent {
                name: "new-lib".to_string(),
                version: Some("2.0.0".to_string()),
                purl: None,
                ecosystem: Some("maven".to_string()),
                location: None,
                licenses: Vec::new(),
                cve_status: None,
            },
            SbomComponent {
                name: "shared-lib".to_string(),
                version: Some("1.3.0".to_string()),
                purl: None,
                ecosystem: Some("maven".to_string()),
                location: None,
                licenses: Vec::new(),
                cve_status: None,
            },
        ],
    );

    let diff = compute_diff(&old_report, &new_report);
    assert_eq!(diff.new_findings.len(), 2);
    assert_eq!(diff.new_findings[0].id, "f-new-crit");
    assert_eq!(diff.new_findings[1].id, "f-new-low");
    assert_eq!(diff.fixed_findings.len(), 1);
    assert_eq!(diff.fixed_findings[0].id, "f-fixed");
    assert_eq!(diff.unchanged_findings.len(), 1);
    assert_eq!(diff.unchanged_findings[0].id, "f-unchanged");
    assert!((score_delta(&diff) - 12.5).abs() < f32::EPSILON);

    let details = compute_diff_details(&old_report, &new_report);
    assert_eq!(details.added_components.len(), 1);
    assert_eq!(details.added_components[0].name, "new-lib");
    assert_eq!(details.removed_components.len(), 1);
    assert_eq!(details.removed_components[0].name, "old-lib");
    assert_eq!(details.changed_components.len(), 1);
    assert_eq!(details.changed_components[0].name, "shared-lib");
    assert_eq!(
        details.changed_components[0].baseline_version.as_deref(),
        Some("1.2.0")
    );
    assert_eq!(
        details.changed_components[0].current_version.as_deref(),
        Some("1.3.0")
    );
    assert_eq!(details.added_cves, vec!["ADV-TEST-300".to_string()]);
    assert_eq!(details.removed_cves, vec!["ADV-TEST-100".to_string()]);

    // Render HTML Section 13 with diff content.
    let html = render_html_with_diff(&new_report, Some(&diff))?;
    assert!(html.contains("id=\"sec-diff\""));
    assert!(html.contains("data-has-diff=\"true\""));
    assert!(html.contains("New: 2"));
    assert!(html.contains("Fixed: 1"));
    assert!(html.contains("Unchanged: 1"));
    assert!(html.contains("+12.5 pts"));
    assert!(html.contains("New Cleartext Token Leak"));
    assert!(html.contains("Fixed Weak Cipher"));
    Ok(())
}

#[test]
fn load_report_and_write_diff_json_roundtrip() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let old_dir = dir.path().join("old");
    let new_dir = dir.path().join("new");
    std::fs::create_dir_all(&old_dir)?;
    std::fs::create_dir_all(&new_dir)?;

    let old_report = sample_report(
        "1".repeat(64).as_str(),
        50.0,
        "D",
        vec![sample_finding("f-1", "Finding One", Severity::High, &[])],
        Vec::new(),
    );
    let new_report = sample_report(
        "2".repeat(64).as_str(),
        80.0,
        "B",
        vec![sample_finding("f-2", "Finding Two", Severity::Medium, &[])],
        Vec::new(),
    );

    write_report_json(&old_report, &old_dir)?;
    write_report_json(&new_report, &new_dir)?;

    let loaded_old = load_report_from_scan_dir(&old_dir)?;
    let loaded_new = load_report_from_scan_dir(&new_dir)?;
    let diff = compute_diff(&loaded_old, &loaded_new);

    let diff_path = new_dir.join("diff.json");
    write_diff_json(&diff, &diff_path)?;
    let serialized_a = std::fs::read_to_string(&diff_path)?;

    let diff_path_b = new_dir.join("diff-b.json");
    write_diff_json(&diff, &diff_path_b)?;
    let serialized_b = std::fs::read_to_string(&diff_path_b)?;

    assert_eq!(
        serialized_a, serialized_b,
        "diff.json must be deterministic"
    );
    Ok(())
}
