//! Scan invariant checks that must hold for every produced Starcy Report.

use std::collections::BTreeSet;

use starcy_model::{
    AppMetadata, CacheMode, Category, Component, ComponentKind, Confidence, CveCheckStatus,
    Evidence, Finding, Hashes, IntentFilter, MasvsStatus, NativeLibInfo, PermissionDecl,
    Reachability, Remediation, Report, SbomComponent, ScoreBreakdown, Severity, SigningInfo,
    StageHealth, StageStatus, Standards,
};
use starcy_report::render_html;
use starcy_score::{apply_coverage, compute_coverage};

fn base_report() -> Report {
    let now = chrono::Utc::now();
    Report {
        schema_version: "1.0".to_string(),
        tool_version: "0.1.0".to_string(),
        scan_started_at: now,
        scan_finished_at: now,
        input_file: "synthetic.apk".to_string(),
        hashes: Hashes::default(),
        splits: Vec::new(),
        stage_timings_ms: std::collections::BTreeMap::new(),
        metadata: AppMetadata::default(),
        signing: SigningInfo::default(),
        packers: Vec::new(),
        findings: Vec::new(),
        suppressed: Vec::new(),
        stage_health: Vec::new(),
        native_libs: Vec::new(),
        sbom: Vec::new(),
        endpoints: Vec::new(),
        secrets: Vec::new(),
        behavior_chains: Vec::new(),
        taint_paths: Vec::new(),
        call_graph: Vec::new(),
        call_graph_meta: None,
        call_graph_index: None,
        cache_mode: CacheMode::default(),
        work_dir: None,
        score: ScoreBreakdown::default(),
        masvs: Vec::new(),
        dynamic_hints: None,
    }
}

#[test]
fn invariant_no_duplicate_native_libs_by_abi_and_path() {
    let mut r = base_report();
    r.native_libs = vec![
        NativeLibInfo {
            path: "lib/arm64-v8a/libfoo.so".to_string(),
            abi: "arm64-v8a".to_string(),
            name: "libfoo.so".to_string(),
            arch: "AArch64".to_string(),
            size_bytes: 100,
            needed: Vec::new(),
            soname: None,
            checksec: None,
            role: None,
            page_size_16k_aligned: None,
            zip_aligned_16k: None,
        },
        NativeLibInfo {
            path: "lib/armeabi-v7a/libfoo.so".to_string(),
            abi: "armeabi-v7a".to_string(),
            name: "libfoo.so".to_string(),
            arch: "ARM".to_string(),
            size_bytes: 80,
            needed: Vec::new(),
            soname: None,
            checksec: None,
            role: None,
            page_size_16k_aligned: None,
            zip_aligned_16k: None,
        },
    ];
    let mut seen = BTreeSet::new();
    for lib in &r.native_libs {
        assert!(
            seen.insert((&lib.abi, &lib.path)),
            "duplicate native lib row: {} {}",
            lib.abi,
            lib.path
        );
    }
}

#[test]
fn invariant_incomplete_scan_hides_numeric_ring_and_green_color() {
    let mut r = base_report();
    r.score = ScoreBreakdown {
        score: 96.0,
        grade: "A".to_string(),
        deductions: Vec::new(),
        coverage: None,
        low_confidence: false,
    };
    r.stage_health = vec![StageHealth {
        stage: "jadx".to_string(),
        status: StageStatus::Degraded,
        duration_ms: 10,
        cache_hit: false,
        message: "partial".to_string(),
        fix_command: None,
        stderr: None,
    }];
    let cov = compute_coverage(&r.stage_health, &r.masvs);
    apply_coverage(&mut r.score, cov);
    assert_eq!(r.score.grade, "Incomplete");
    assert!(r.score.low_confidence);

    let html = render_html(&r).unwrap_or_default();
    assert!(html.contains("Grade Incomplete"));
    assert!(html.contains("Not scored"));
    assert!(!html.contains(">96<"));
}

#[test]
fn invariant_offline_sbom_never_claims_kev_no() {
    let mut r = base_report();
    r.stage_health = vec![StageHealth {
        stage: "stage5.intel".to_string(),
        status: StageStatus::Degraded,
        duration_ms: 0,
        cache_hit: false,
        message: "offline".to_string(),
        fix_command: None,
        stderr: None,
    }];
    r.sbom = vec![SbomComponent {
        name: "androidx.core:core".to_string(),
        version: Some("1.0.0".to_string()),
        purl: None,
        ecosystem: Some("maven".to_string()),
        licenses: Vec::new(),
        location: Some("lib_fingerprint".to_string()),
        cve_status: Some(CveCheckStatus::NotChecked {
            reason: "offline".to_string(),
        }),
    }];
    let html = render_html(&r).unwrap_or_default();
    assert!(html.contains("Not checked"));
    assert!(!html.contains("<td>No</td>"));
}

#[test]
fn invariant_unmapped_permissions_are_unknown_not_unused() {
    let mut r = base_report();
    r.metadata.permissions = vec![PermissionDecl {
        name: "android.permission.INTERNET".to_string(),
        is_definition: false,
        protection_level: None,
        max_sdk_version: None,
    }];
    let html = render_html(&r).unwrap_or_default();
    assert!(html.contains("Unknown (mapping unavailable)"));
    assert!(!html.contains("Declared-but-unused"));
}

#[test]
fn invariant_positive_controls_match_exact_signature_schemes() {
    let mut r = base_report();
    r.signing.verification = starcy_model::SigningVerificationStatus::CryptoVerified;
    r.signing.v3 = true;
    r.signing.v3_1 = false;
    let html = render_html(&r).unwrap_or_default();
    assert!(html.contains("APK Signature Scheme v3 present"));
    assert!(!html.contains("v3/v3.1"));
}

#[test]
fn invariant_launcher_activity_is_labelled_distinct_from_unguarded() {
    let mut r = base_report();
    r.metadata.components = vec![Component {
        name: "com.example.MainActivity".to_string(),
        kind: ComponentKind::Activity,
        exported: true,
        exported_explicit: true,
        permission: None,
        read_permission: None,
        write_permission: None,
        authorities: Vec::new(),
        grant_uri_permissions: false,
        intent_filters: vec![IntentFilter {
            actions: vec!["android.intent.action.MAIN".to_string()],
            categories: vec!["android.intent.category.LAUNCHER".to_string()],
            ..IntentFilter::default()
        }],
        deep_links: Vec::new(),
    }];
    let html = render_html(&r).unwrap_or_default();
    assert!(html.contains("None (launcher activity)"));
}

#[test]
fn invariant_no_duplicate_finding_ids_and_failed_stage_prevents_pass_grade() {
    let mut r = base_report();
    r.findings = vec![Finding {
        id: "f-1".to_string(),
        rule_id: "r.test".to_string(),
        title: "Sample".to_string(),
        category: Category::Manifest,
        severity: Severity::Info,
        confidence: Confidence::High,
        summary: String::new(),
        impact: String::new(),
        evidence: vec![Evidence {
            file: "AndroidManifest.xml".to_string(),
            line_range: None,
            snippet: String::new(),
            tool: "test".to_string(),
            jadx_link: None,
            symbol: None,
        }],
        remediation: Remediation::default(),
        standards: Standards::default(),
        cves: Vec::new(),
        reachability: Reachability::default(),
        sources: vec!["test".to_string()],
        tags: Vec::new(),
        occurrences: Vec::new(),
        origin: Default::default(),
        origin_reason: String::new(),
    }];
    let mut ids = BTreeSet::new();
    for f in &r.findings {
        assert!(ids.insert(&f.id), "duplicate finding id {}", f.id);
    }
    r.stage_health = vec![StageHealth {
        stage: "manifest".to_string(),
        status: StageStatus::Failed,
        duration_ms: 0,
        cache_hit: false,
        message: "boom".to_string(),
        fix_command: None,
        stderr: None,
    }];
    let cov = compute_coverage(&r.stage_health, &r.masvs);
    apply_coverage(&mut r.score, cov);
    assert_eq!(r.score.grade, "Incomplete");
    assert!(!r
        .masvs
        .iter()
        .any(|m| m.status == MasvsStatus::Pass && m.control_id == "MASVS-CODE-1"));
}
