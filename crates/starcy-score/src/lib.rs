//! Stage 6 scoring, Security Posture calculation, and OWASP MASVS v2 matrix
//! for the Starcy Android static-analysis engine.

pub mod masvs;
pub mod scoring;

pub use masvs::build_masvs_matrix;
pub use scoring::{
    apply_coverage, compute_coverage, compute_posture_score, confidence_factor,
    exploit_intel_factor, finding_priority, letter_grade, reachability_factor, severity_weight,
    sort_findings,
};
use starcy_model::Report;

/// Scores and sorts findings, computes the 0–100 Security Posture breakdown,
/// and populates the honest OWASP MASVS v2 compliance matrix on `report`.
pub fn score_and_assess(report: &mut Report) {
    scoring::sort_findings(&mut report.findings);
    report.masvs = masvs::build_masvs_matrix(report);
    let mut score = scoring::compute_posture_score(
        &report.findings,
        &report.signing,
        &report.metadata,
        &report.native_libs,
    );
    let coverage = scoring::compute_coverage(&report.stage_health, &report.masvs);
    scoring::apply_coverage(&mut score, coverage);
    report.score = score;
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use starcy_model::{
        AppMetadata, CacheMode, Category, CertInfo, ChecksecResult, Component, ComponentKind,
        Confidence, CveRef, Finding, Hashes, MasvsControlResult, MasvsStatus, NativeLibInfo,
        Reachability, ReachabilityLevel, Remediation, Report, Severity, SigningInfo, StageHealth,
        StageStatus, Standards,
    };

    use super::*;

    fn make_finding(
        id: &str,
        severity: Severity,
        confidence: Confidence,
        reachability: ReachabilityLevel,
        category: Category,
        masvs: &[&str],
        cves: Vec<CveRef>,
    ) -> Finding {
        Finding {
            id: id.to_string(),
            rule_id: format!("rule-{id}"),
            title: format!("Finding {id}"),
            category,
            severity,
            confidence,
            summary: "summary".to_string(),
            impact: "impact".to_string(),
            evidence: Vec::new(),
            remediation: Remediation::default(),
            standards: Standards {
                masvs: masvs.iter().map(|s| s.to_string()).collect(),
                ..Standards::default()
            },
            cves,
            reachability: Reachability {
                level: reachability,
                ..Reachability::default()
            },
            sources: vec!["unit-test".to_string()],
            tags: Vec::new(),
            occurrences: Vec::new(),
            origin: starcy_model::Origin::FirstParty,
            origin_reason: String::new(),
        }
    }

    fn make_cve(kev: bool, epss: Option<f32>) -> CveRef {
        CveRef {
            id: "TEST-ADVISORY-0001".to_string(),
            cvss: Some(9.0),
            epss,
            kev,
            fixed_in: None,
            urls: Vec::new(),
            fetched_at: Utc::now(),
            source: "test".to_string(),
            package: None,
        }
    }

    fn empty_report() -> Report {
        let now = Utc::now();
        Report {
            schema_version: "1.0".to_string(),
            tool_version: "0.1.0".to_string(),
            scan_started_at: now,
            scan_finished_at: now,
            input_file: "app.apk".to_string(),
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
            score: Default::default(),
            masvs: Vec::new(),
            dynamic_hints: None,
        }
    }

    #[test]
    fn priority_formula_respects_reachability_and_exploit_intel() {
        let reachable = make_finding(
            "a",
            Severity::Critical,
            Confidence::Confirmed,
            ReachabilityLevel::Reachable,
            Category::Crypto,
            &[],
            vec![],
        );
        let unreachable = make_finding(
            "b",
            Severity::Critical,
            Confidence::Confirmed,
            ReachabilityLevel::Unreachable,
            Category::Crypto,
            &[],
            vec![],
        );
        let kev_boosted = make_finding(
            "c",
            Severity::Critical,
            Confidence::Confirmed,
            ReachabilityLevel::Reachable,
            Category::SupplyChain,
            &[],
            vec![make_cve(true, Some(0.2))],
        );
        let high_epss = make_finding(
            "d",
            Severity::Critical,
            Confidence::Confirmed,
            ReachabilityLevel::Reachable,
            Category::SupplyChain,
            &[],
            vec![make_cve(false, Some(0.85))],
        );

        let p_reach = finding_priority(&reachable);
        let p_unreach = finding_priority(&unreachable);
        let p_kev = finding_priority(&kev_boosted);
        let p_epss = finding_priority(&high_epss);

        assert!((p_reach - 12.5).abs() < 1e-4);
        assert!((p_unreach - 4.0).abs() < 1e-4);
        assert!(p_reach > p_unreach);
        assert!(p_kev > p_epss);
        assert!(p_epss > p_reach);
    }

    #[test]
    fn posture_score_deductions_sum_cleanly_and_clamp() {
        let findings = vec![
            make_finding(
                "f1",
                Severity::Critical,
                Confidence::Confirmed,
                ReachabilityLevel::Reachable,
                Category::Components,
                &[],
                vec![],
            ),
            make_finding(
                "f2",
                Severity::Critical,
                Confidence::High,
                ReachabilityLevel::Reachable,
                Category::Network,
                &[],
                vec![],
            ),
        ];
        let meta = AppMetadata {
            allow_backup: Some(true),
            ..AppMetadata::default()
        };
        let breakdown = compute_posture_score(&findings, &SigningInfo::default(), &meta, &[]);
        let deducted: f32 = breakdown.deductions.iter().map(|d| d.points).sum();
        assert!((100.0 - deducted - breakdown.score).abs() < 1e-4);
        assert!((breakdown.score - 78.0).abs() < 1e-4);
        assert_eq!(breakdown.grade, "B");

        // Force clamping to 0 with many findings + hardening gaps.
        let mut many = Vec::new();
        for i in 0..20 {
            many.push(make_finding(
                &format!("c{i}"),
                Severity::Critical,
                Confidence::Confirmed,
                ReachabilityLevel::Reachable,
                Category::SupplyChain,
                &[],
                vec![make_cve(true, Some(0.95))],
            ));
        }
        let bad_meta = AppMetadata {
            debuggable: true,
            uses_cleartext_traffic: Some(true),
            allow_backup: Some(true),
            ..AppMetadata::default()
        };
        let bad_sig = SigningInfo {
            verification: starcy_model::SigningVerificationStatus::Failed,
            v1: true,
            certificates: vec![CertInfo {
                is_debug_cert: true,
                ..CertInfo::default()
            }],
            ..SigningInfo::default()
        };
        let zero = compute_posture_score(&many, &bad_sig, &bad_meta, &[]);
        let zero_sum: f32 = zero.deductions.iter().map(|d| d.points).sum();
        assert!((zero.score - 0.0).abs() < 1e-4);
        assert!((100.0 - zero_sum - zero.score).abs() < 1e-4);
        assert_eq!(zero.grade, "F");
    }

    #[test]
    fn structure_only_signing_is_not_passed_in_masvs_or_penalized_as_failed() {
        let mut report = empty_report();
        report.signing = SigningInfo {
            verification: starcy_model::SigningVerificationStatus::StructureOnly,
            v1: true,
            v2: true,
            ..SigningInfo::default()
        };
        score_and_assess(&mut report);
        let code1 = report
            .masvs
            .iter()
            .find(|c| c.control_id == "MASVS-CODE-1")
            .map(|c| c.status);
        assert_eq!(code1, Some(MasvsStatus::NotTested));
        let score = compute_posture_score(&[], &report.signing, &report.metadata, &[]);
        assert!(!score
            .deductions
            .iter()
            .any(|d| d.source == "hardening:signing_unverified"));
    }

    #[test]
    fn letter_grades_match_documented_bands() {
        assert_eq!(letter_grade(100.0), "A");
        assert_eq!(letter_grade(90.0), "A");
        assert_eq!(letter_grade(89.9), "B");
        assert_eq!(letter_grade(75.0), "B");
        assert_eq!(letter_grade(60.0), "C");
        assert_eq!(letter_grade(40.0), "D");
        assert_eq!(letter_grade(39.9), "F");
        assert_eq!(letter_grade(0.0), "F");
    }

    #[test]
    fn masvs_matrix_covers_all_eight_domains_and_stays_honest() {
        let mut report = empty_report();
        report.metadata = AppMetadata {
            package_name: "com.example.app".to_string(),
            debuggable: false,
            allow_backup: Some(false),
            uses_cleartext_traffic: Some(true),
            components: vec![Component {
                name: "com.example.MainActivity".to_string(),
                kind: ComponentKind::Activity,
                exported: false,
                exported_explicit: true,
                permission: None,
                read_permission: None,
                write_permission: None,
                authorities: Vec::new(),
                grant_uri_permissions: false,
                intent_filters: Vec::new(),
                deep_links: Vec::new(),
            }],
            ..AppMetadata::default()
        };
        report.signing = SigningInfo {
            verification: starcy_model::SigningVerificationStatus::CryptoVerified,
            v2: true,
            ..SigningInfo::default()
        };
        report.native_libs = vec![NativeLibInfo {
            path: "lib/arm64-v8a/libapp.so".to_string(),
            abi: "arm64-v8a".to_string(),
            name: "libapp.so".to_string(),
            arch: "AArch64".to_string(),
            size_bytes: 1024,
            needed: Vec::new(),
            soname: None,
            checksec: Some(ChecksecResult {
                relro: "full".to_string(),
                nx: true,
                pie: true,
                stack_canary: true,
                fortify: true,
                stripped: true,
                rpath: false,
                textrel: false,
            }),
            role: None,
            page_size_16k_aligned: None,
            zip_aligned_16k: None,
        }];
        report.findings = vec![
            make_finding(
                "z-low",
                Severity::Low,
                Confidence::Medium,
                ReachabilityLevel::Unknown,
                Category::Crypto,
                &["MASVS-CRYPTO-1"],
                vec![],
            ),
            make_finding(
                "a-high",
                Severity::High,
                Confidence::High,
                ReachabilityLevel::Reachable,
                Category::Privacy,
                &["MASVS-PRIVACY-1"],
                vec![],
            ),
        ];

        score_and_assess(&mut report);

        // Findings sorted by priority desc, then id asc.
        assert_eq!(report.findings[0].id, "a-high");
        assert_eq!(report.findings[1].id, "z-low");

        // All 8 MASVS v2 categories represented.
        for cat in [
            "STORAGE",
            "CRYPTO",
            "AUTH",
            "NETWORK",
            "PLATFORM",
            "CODE",
            "RESILIENCE",
            "PRIVACY",
        ] {
            assert!(
                report.masvs.iter().any(|m| m.category == cat),
                "missing MASVS category {cat}"
            );
        }

        let by_id = |id: &str| report.masvs.iter().find(|m| m.control_id == id);
        assert_eq!(
            by_id("MASVS-STORAGE-2").map(|c| c.status),
            Some(MasvsStatus::Warning)
        );
        assert_eq!(
            by_id("MASVS-NETWORK-1").map(|c| c.status),
            Some(MasvsStatus::Fail)
        );
        assert_eq!(
            by_id("MASVS-CRYPTO-1").map(|c| c.status),
            Some(MasvsStatus::Warning)
        );
        assert_eq!(
            by_id("MASVS-CODE-1").map(|c| c.status),
            Some(MasvsStatus::Pass)
        );
        assert_eq!(
            by_id("MASVS-CODE-4").map(|c| c.status),
            Some(MasvsStatus::Pass)
        );
        assert_eq!(
            by_id("MASVS-RESILIENCE-2").map(|c| c.status),
            Some(MasvsStatus::NotTested)
        );
        assert_eq!(
            by_id("MASVS-PRIVACY-1").map(|c| c.status),
            Some(MasvsStatus::Fail)
        );

        // Unassessable controls stay honestly NotTested.
        assert_eq!(
            by_id("MASVS-AUTH-1").map(|c| c.status),
            Some(MasvsStatus::NotTested)
        );
        assert_eq!(
            by_id("MASVS-AUTH-2").map(|c| c.status),
            Some(MasvsStatus::NotTested)
        );
        assert_eq!(
            by_id("MASVS-CRYPTO-2").map(|c| c.status),
            Some(MasvsStatus::NotTested)
        );
        assert_eq!(
            by_id("MASVS-RESILIENCE-4").map(|c| c.status),
            Some(MasvsStatus::NotTested)
        );
    }

    fn make_stage(name: &str, status: StageStatus) -> StageHealth {
        StageHealth {
            stage: name.to_string(),
            status,
            message: String::new(),
            fix_command: None,
            duration_ms: 10,
            cache_hit: false,
            stderr: None,
        }
    }

    fn make_masvs(id: &str, status: MasvsStatus) -> MasvsControlResult {
        MasvsControlResult {
            control_id: id.to_string(),
            category: "TEST".to_string(),
            title: id.to_string(),
            status,
            finding_ids: Vec::new(),
            note: None,
        }
    }

    #[test]
    fn low_coverage_caps_ab_grade_at_c_and_sets_low_confidence() {
        // 1 ok, 3 degraded, 2 skipped => 25.0% stage coverage (< 50%), 2/10 MASVS (20% < 40%)
        let stages = vec![
            make_stage("s1", StageStatus::Ok),
            make_stage("s2", StageStatus::Degraded),
            make_stage("s3", StageStatus::Degraded),
            make_stage("s4", StageStatus::Degraded),
            make_stage("s5", StageStatus::Skipped),
            make_stage("s6", StageStatus::Skipped),
        ];
        let mut masvs = Vec::new();
        for i in 0..2 {
            masvs.push(make_masvs(&format!("M-{i}"), MasvsStatus::Pass));
        }
        for i in 2..10 {
            masvs.push(make_masvs(&format!("M-{i}"), MasvsStatus::NotTested));
        }

        let cov = compute_coverage(&stages, &masvs);
        assert_eq!(cov.stages_ok, 1);
        assert_eq!(cov.stages_degraded, 3);
        assert_eq!(cov.stages_skipped, 2);
        assert_eq!(cov.stages_failed, 0);
        assert!((cov.stage_coverage_pct - 25.0).abs() < 1e-4);
        assert_eq!(cov.masvs_assessed, 2);
        assert_eq!(cov.masvs_total, 10);
        assert!((cov.masvs_coverage_pct - 20.0).abs() < 1e-4);
        assert!(cov.low_confidence);
        assert!(cov.low_confidence_reason.is_some());

        // Grade A (100.0) should become Incomplete under low coverage (WP9).
        let mut score_a =
            compute_posture_score(&[], &SigningInfo::default(), &AppMetadata::default(), &[]);
        assert_eq!(score_a.grade, "A");
        apply_coverage(&mut score_a, cov.clone());
        assert_eq!(score_a.grade, "Incomplete");
        assert!(score_a.low_confidence);
        assert_eq!(score_a.coverage, Some(cov.clone()));

        // Grade B (85.0) should also be capped at C.
        let mut score_b = compute_posture_score(
            &[],
            &SigningInfo::default(),
            &AppMetadata {
                debuggable: true,
                ..AppMetadata::default()
            },
            &[],
        );
        assert_eq!(score_b.grade, "B");
        apply_coverage(&mut score_b, cov);
        assert_eq!(score_b.grade, "Incomplete");
        assert!(score_b.low_confidence);
    }

    #[test]
    fn high_coverage_leaves_ab_grade_uncapped() {
        // 3 ok, 1 degraded, 4 skipped => 75.0% stage coverage (>= 50%), 5/10 MASVS (50% >= 40%)
        let stages = vec![
            make_stage("s1", StageStatus::Ok),
            make_stage("s2", StageStatus::Ok),
            make_stage("s3", StageStatus::Ok),
            make_stage("s4", StageStatus::Degraded),
            make_stage("s5", StageStatus::Skipped),
            make_stage("s6", StageStatus::Skipped),
            make_stage("s7", StageStatus::Skipped),
            make_stage("s8", StageStatus::Skipped),
        ];
        let mut masvs = Vec::new();
        for i in 0..5 {
            masvs.push(make_masvs(&format!("M-{i}"), MasvsStatus::Pass));
        }
        for i in 5..10 {
            masvs.push(make_masvs(&format!("M-{i}"), MasvsStatus::NotTested));
        }

        let cov = compute_coverage(&stages, &masvs);
        assert!((cov.stage_coverage_pct - 75.0).abs() < 1e-4);
        assert!((cov.masvs_coverage_pct - 50.0).abs() < 1e-4);
        assert!(!cov.low_confidence);
        assert!(cov.low_confidence_reason.is_none());

        let mut score_a =
            compute_posture_score(&[], &SigningInfo::default(), &AppMetadata::default(), &[]);
        apply_coverage(&mut score_a, cov);
        assert_eq!(score_a.grade, "A");
        assert!(!score_a.low_confidence);
        assert!(score_a.coverage.is_some());
    }
}
