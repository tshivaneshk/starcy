//! Transparent per-finding priority scoring and 0–100 app Security Posture scoring.
//!
//! All weights, multipliers, thresholds, and caps are exported as named constants
//! so that every score and deduction can be audited without hidden magic numbers.

use starcy_model::{
    AppMetadata, CoverageSummary, CveRef, Finding, MasvsControlResult, MasvsStatus, NativeLibInfo,
    Origin, ReachabilityLevel, ScoreBreakdown, ScoreDeduction, Severity, SigningInfo, StageHealth,
    StageStatus,
};

// ---------------------------------------------------------------------------
// Per-finding priority formula constants
// priority = severity_weight * confidence_factor * reachability_factor * exploit_intel_factor
// ---------------------------------------------------------------------------

/// Base priority weight for a `Critical` finding.
pub const SEVERITY_WEIGHT_CRITICAL: f32 = 10.0;
/// Base priority weight for a `High` finding.
pub const SEVERITY_WEIGHT_HIGH: f32 = 7.0;
/// Base priority weight for a `Medium` finding.
pub const SEVERITY_WEIGHT_MEDIUM: f32 = 4.0;
/// Base priority weight for a `Low` finding.
pub const SEVERITY_WEIGHT_LOW: f32 = 1.5;
/// Base priority weight for an `Info` finding.
pub const SEVERITY_WEIGHT_INFO: f32 = 0.0;

/// Confidence multiplier for `Confirmed` findings.
pub const CONFIDENCE_FACTOR_CONFIRMED: f32 = 1.0;
/// Confidence multiplier for `High` findings.
pub const CONFIDENCE_FACTOR_HIGH: f32 = 0.85;
/// Confidence multiplier for `Medium` findings.
pub const CONFIDENCE_FACTOR_MEDIUM: f32 = 0.6;
/// Confidence multiplier for `Low` findings.
pub const CONFIDENCE_FACTOR_LOW: f32 = 0.35;

/// Reachability multiplier when a finding is directly reachable from an exported entry point.
pub const REACHABILITY_FACTOR_REACHABLE: f32 = 1.25;
/// Reachability multiplier when a finding is potentially reachable.
pub const REACHABILITY_FACTOR_POTENTIALLY_REACHABLE: f32 = 1.0;
/// Reachability multiplier when reachability could not be determined statically.
pub const REACHABILITY_FACTOR_UNKNOWN: f32 = 0.85;
/// Reachability multiplier when a finding is proven unreachable from exported entry points.
pub const REACHABILITY_FACTOR_UNREACHABLE: f32 = 0.4;

/// Origin weight for first-party code, manifest, and resources (WP3).
pub const ORIGIN_WEIGHT_FIRST_PARTY: f32 = 1.0;
/// Origin weight for unattributable or obfuscated code (WP3).
pub const ORIGIN_WEIGHT_UNKNOWN: f32 = 0.5;
/// Origin weight for third-party libraries/SDKs (WP3).
pub const ORIGIN_WEIGHT_LIBRARY: f32 = 0.2;
/// Origin weight for framework engine runtimes (WP3).
pub const ORIGIN_WEIGHT_ENGINE: f32 = 0.1;

/// Returns the transparent origin weight multiplier for scoring (WP3).
pub fn origin_weight(origin: &Origin) -> f32 {
    match origin {
        Origin::FirstParty => ORIGIN_WEIGHT_FIRST_PARTY,
        Origin::Unknown => ORIGIN_WEIGHT_UNKNOWN,
        Origin::Library { .. } => ORIGIN_WEIGHT_LIBRARY,
        Origin::Engine { .. } => ORIGIN_WEIGHT_ENGINE,
    }
}

/// Baseline exploit-intelligence multiplier when no KEV or elevated EPSS signal is present.
pub const EXPLOIT_INTEL_BASE: f32 = 1.0;
/// Exploit-intelligence multiplier when any linked CVE appears in CISA KEV.
pub const EXPLOIT_INTEL_KEV_FACTOR: f32 = 1.5;
/// EPSS probability threshold considered high exploitation likelihood.
pub const EXPLOIT_INTEL_HIGH_EPSS_THRESHOLD: f32 = 0.7;
/// Exploit-intelligence multiplier when max linked EPSS >= `EXPLOIT_INTEL_HIGH_EPSS_THRESHOLD`.
pub const EXPLOIT_INTEL_HIGH_EPSS_FACTOR: f32 = 1.35;
/// EPSS probability threshold considered elevated exploitation likelihood.
pub const EXPLOIT_INTEL_ELEVATED_EPSS_THRESHOLD: f32 = 0.3;
/// Exploit-intelligence multiplier when max linked EPSS >= `EXPLOIT_INTEL_ELEVATED_EPSS_THRESHOLD`.
pub const EXPLOIT_INTEL_ELEVATED_EPSS_FACTOR: f32 = 1.15;

// ---------------------------------------------------------------------------
// App-level Security Posture score constants (0..=100)
// ---------------------------------------------------------------------------

/// Starting posture score before deductions are applied.
pub const BASE_POSTURE_SCORE: f32 = 100.0;
/// Minimum possible posture score.
pub const MIN_POSTURE_SCORE: f32 = 0.0;
/// Maximum possible posture score.
pub const MAX_POSTURE_SCORE: f32 = 100.0;

/// Minimum score required for grade `A`.
pub const GRADE_A_MIN: f32 = 90.0;
/// Minimum score required for grade `B`.
pub const GRADE_B_MIN: f32 = 75.0;
/// Minimum score required for grade `C`.
pub const GRADE_C_MIN: f32 = 60.0;
/// Minimum score required for grade `D`.
pub const GRADE_D_MIN: f32 = 40.0;

/// Minimum applicable stage `ok` percentage before the scan is marked low confidence (WP9).
pub const STAGE_COVERAGE_LOW_THRESHOLD: f32 = 70.0;
/// Minimum assessed MASVS control percentage before the scan is marked low confidence.
pub const MASVS_COVERAGE_LOW_THRESHOLD: f32 = 40.0;

/// Points deducted per reachable `Critical` finding.
pub const DEDUCTION_CRITICAL_REACHABLE: f32 = 9.0;
/// Points deducted per non-reachable `Critical` finding.
pub const DEDUCTION_CRITICAL_OTHER: f32 = 6.0;
/// Maximum total points deducted for `Critical` findings.
pub const DEDUCTION_CRITICAL_CAP: f32 = 45.0;

/// Points deducted per reachable `High` finding.
pub const DEDUCTION_HIGH_REACHABLE: f32 = 5.0;
/// Points deducted per non-reachable `High` finding.
pub const DEDUCTION_HIGH_OTHER: f32 = 3.0;
/// Maximum total points deducted for `High` findings.
pub const DEDUCTION_HIGH_CAP: f32 = 30.0;

/// Points deducted per `Medium` finding.
pub const DEDUCTION_MEDIUM_PER_FINDING: f32 = 1.5;
/// Maximum total points deducted for `Medium` findings.
pub const DEDUCTION_MEDIUM_CAP: f32 = 15.0;

/// Points deducted per `Low` finding.
pub const DEDUCTION_LOW_PER_FINDING: f32 = 0.5;
/// Maximum total points deducted for `Low` findings.
pub const DEDUCTION_LOW_CAP: f32 = 5.0;

/// Additional deduction per finding linked to a CISA KEV advisory.
pub const DEDUCTION_KEV_BONUS: f32 = 5.0;
/// Maximum total additional deduction for KEV-linked findings.
pub const DEDUCTION_KEV_CAP: f32 = 15.0;

/// Additional deduction per non-KEV finding with high EPSS (`>= 0.7`).
pub const DEDUCTION_HIGH_EPSS_BONUS: f32 = 2.0;
/// Maximum total additional deduction for high-EPSS findings.
pub const DEDUCTION_HIGH_EPSS_CAP: f32 = 8.0;

/// Hardening gap deduction when `android:debuggable="true"`.
pub const DEDUCTION_DEBUGGABLE: f32 = 15.0;
/// Hardening gap deduction when signed with a debug/test certificate.
pub const DEDUCTION_DEBUG_CERT: f32 = 10.0;
/// Hardening gap deduction when `android:usesCleartextTraffic="true"`.
pub const DEDUCTION_CLEARTEXT_TRAFFIC: f32 = 8.0;
/// Hardening gap deduction when APK signature verification failed.
pub const DEDUCTION_SIGNING_UNVERIFIED: f32 = 6.0;
/// Hardening gap deduction when only legacy v1 JAR signing is present.
pub const DEDUCTION_LEGACY_V1_SIGNING: f32 = 4.0;
/// Hardening gap deduction when `android:allowBackup="true"`.
pub const DEDUCTION_ALLOW_BACKUP: f32 = 4.0;
/// Hardening gap deduction per native library with checksec weaknesses.
pub const DEDUCTION_NATIVE_HARDENING_PER_LIB: f32 = 2.0;
/// Maximum total hardening gap deduction for native library checksec weaknesses.
pub const DEDUCTION_NATIVE_HARDENING_CAP: f32 = 8.0;

/// Returns the documented base priority weight for a [`Severity`].
pub fn severity_weight(severity: Severity) -> f32 {
    match severity {
        Severity::Critical => SEVERITY_WEIGHT_CRITICAL,
        Severity::High => SEVERITY_WEIGHT_HIGH,
        Severity::Medium => SEVERITY_WEIGHT_MEDIUM,
        Severity::Low => SEVERITY_WEIGHT_LOW,
        Severity::Info => SEVERITY_WEIGHT_INFO,
    }
}

/// Returns the documented multiplier for a [`starcy_model::Confidence`].
pub fn confidence_factor(confidence: starcy_model::Confidence) -> f32 {
    match confidence {
        starcy_model::Confidence::Confirmed => CONFIDENCE_FACTOR_CONFIRMED,
        starcy_model::Confidence::High => CONFIDENCE_FACTOR_HIGH,
        starcy_model::Confidence::Medium => CONFIDENCE_FACTOR_MEDIUM,
        starcy_model::Confidence::Low => CONFIDENCE_FACTOR_LOW,
    }
}

/// Returns the documented multiplier for a [`ReachabilityLevel`].
pub fn reachability_factor(level: ReachabilityLevel) -> f32 {
    match level {
        ReachabilityLevel::Reachable => REACHABILITY_FACTOR_REACHABLE,
        ReachabilityLevel::PotentiallyReachable => REACHABILITY_FACTOR_POTENTIALLY_REACHABLE,
        ReachabilityLevel::Unknown => REACHABILITY_FACTOR_UNKNOWN,
        ReachabilityLevel::Unreachable => REACHABILITY_FACTOR_UNREACHABLE,
    }
}

/// Returns the exploit-intelligence priority multiplier derived from live CVE/KEV/EPSS refs.
pub fn exploit_intel_factor(cves: &[CveRef]) -> f32 {
    if cves.is_empty() {
        return EXPLOIT_INTEL_BASE;
    }
    if cves.iter().any(|c| c.kev) {
        return EXPLOIT_INTEL_KEV_FACTOR;
    }
    let max_epss = cves
        .iter()
        .filter_map(|c| c.epss)
        .fold(0.0_f32, |acc, v| if v > acc { v } else { acc });
    if max_epss >= EXPLOIT_INTEL_HIGH_EPSS_THRESHOLD {
        EXPLOIT_INTEL_HIGH_EPSS_FACTOR
    } else if max_epss >= EXPLOIT_INTEL_ELEVATED_EPSS_THRESHOLD {
        EXPLOIT_INTEL_ELEVATED_EPSS_FACTOR
    } else {
        EXPLOIT_INTEL_BASE
    }
}

/// Computes the transparent per-finding priority score:
/// `severity_weight * confidence_factor * reachability_factor * exploit_intel_factor * origin_weight`.
pub fn finding_priority(finding: &Finding) -> f32 {
    severity_weight(finding.severity)
        * confidence_factor(finding.confidence)
        * reachability_factor(finding.reachability.level)
        * exploit_intel_factor(&finding.cves)
        * origin_weight(&finding.origin)
}

/// Sorts findings deterministically by priority descending, then stable `id` ascending.
pub fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        let pa = finding_priority(a);
        let pb = finding_priority(b);
        pb.total_cmp(&pa).then_with(|| a.id.cmp(&b.id))
    });
}

/// Maps a 0–100 posture score to its letter band (`A`, `B`, `C`, `D`, or `F`).
pub fn letter_grade(score: f32) -> String {
    let band = if score >= GRADE_A_MIN {
        "A"
    } else if score >= GRADE_B_MIN {
        "B"
    } else if score >= GRADE_C_MIN {
        "C"
    } else if score >= GRADE_D_MIN {
        "D"
    } else {
        "F"
    };
    band.to_string()
}

/// Returns `true` if a finding carries at least one CISA KEV advisory.
fn has_kev(finding: &Finding) -> bool {
    finding.cves.iter().any(|c| c.kev)
}

/// Returns `true` if a finding has a CVE with EPSS >= [`EXPLOIT_INTEL_HIGH_EPSS_THRESHOLD`].
fn has_high_epss(finding: &Finding) -> bool {
    finding
        .cves
        .iter()
        .filter_map(|c| c.epss)
        .any(|epss| epss >= EXPLOIT_INTEL_HIGH_EPSS_THRESHOLD)
}

/// Counts native libraries that exhibit at least one checksec hardening weakness.
fn count_weak_native_libs(native_libs: &[NativeLibInfo]) -> usize {
    native_libs
        .iter()
        .filter(|lib| match &lib.checksec {
            Some(cs) => {
                !cs.nx || cs.textrel || !cs.pie || cs.relro.eq_ignore_ascii_case("none") || cs.rpath
            }
            None => false,
        })
        .count()
}

fn push_capped(
    deductions: &mut Vec<ScoreDeduction>,
    remaining: &mut f32,
    source: &str,
    reason: String,
    raw_points: f32,
) {
    if raw_points <= 0.0 || *remaining <= 0.0 {
        return;
    }
    let rounded = (raw_points * 10.0).round() / 10.0;
    let applied = if rounded > *remaining {
        *remaining
    } else {
        rounded
    };
    if applied > 0.0 {
        *remaining = ((*remaining - applied) * 10.0).round() / 10.0;
        if *remaining < 0.0 {
            *remaining = 0.0;
        }
        deductions.push(ScoreDeduction {
            source: source.to_string(),
            reason,
            points: applied,
        });
    }
}

fn plural_s(count: usize) -> &'static str {
    if count == 1 {
        ""
    } else {
        "s"
    }
}

/// Computes the 0–100 Security Posture score, letter grade, and itemized deductions.
///
/// The sum of all `deductions[i].points` equals `100.0 - score` cleanly, even when
/// clamped at `0.0`.
pub fn compute_posture_score(
    findings: &[Finding],
    signing: &SigningInfo,
    metadata: &AppMetadata,
    native_libs: &[NativeLibInfo],
) -> ScoreBreakdown {
    let mut deductions = Vec::new();
    let mut remaining = BASE_POSTURE_SCORE;

    let mut crit_reachable = 0usize;
    let mut crit_other = 0usize;
    let mut high_reachable = 0usize;
    let mut high_other = 0usize;
    let mut medium_count = 0usize;
    let mut low_count = 0usize;
    let mut kev_count = 0usize;
    let mut high_epss_count = 0usize;

    for f in findings {
        let is_reachable = f.reachability.level == ReachabilityLevel::Reachable;
        match f.severity {
            Severity::Critical => {
                if is_reachable {
                    crit_reachable += 1;
                } else {
                    crit_other += 1;
                }
            }
            Severity::High => {
                if is_reachable {
                    high_reachable += 1;
                } else {
                    high_other += 1;
                }
            }
            Severity::Medium => medium_count += 1,
            Severity::Low => low_count += 1,
            Severity::Info => {}
        }

        if has_kev(f) {
            kev_count += 1;
        } else if has_high_epss(f) {
            high_epss_count += 1;
        }
    }

    // Critical findings (combined cap across reachable and non-reachable).
    let mut crit_budget = DEDUCTION_CRITICAL_CAP;
    if crit_reachable > 0 {
        let pts = (crit_reachable as f32 * DEDUCTION_CRITICAL_REACHABLE).min(crit_budget);
        crit_budget -= pts;
        push_capped(
            &mut deductions,
            &mut remaining,
            "findings:critical_reachable",
            format!(
                "{crit_reachable} reachable critical issue{}",
                plural_s(crit_reachable)
            ),
            pts,
        );
    }
    if crit_other > 0 && crit_budget > 0.0 {
        let pts = (crit_other as f32 * DEDUCTION_CRITICAL_OTHER).min(crit_budget);
        push_capped(
            &mut deductions,
            &mut remaining,
            "findings:critical_other",
            format!(
                "{crit_other} critical issue{} (not confirmed reachable)",
                plural_s(crit_other)
            ),
            pts,
        );
    }

    // High findings (combined cap across reachable and non-reachable).
    let mut high_budget = DEDUCTION_HIGH_CAP;
    if high_reachable > 0 {
        let pts = (high_reachable as f32 * DEDUCTION_HIGH_REACHABLE).min(high_budget);
        high_budget -= pts;
        push_capped(
            &mut deductions,
            &mut remaining,
            "findings:high_reachable",
            format!(
                "{high_reachable} reachable high issue{}",
                plural_s(high_reachable)
            ),
            pts,
        );
    }
    if high_other > 0 && high_budget > 0.0 {
        let pts = (high_other as f32 * DEDUCTION_HIGH_OTHER).min(high_budget);
        push_capped(
            &mut deductions,
            &mut remaining,
            "findings:high_other",
            format!(
                "{high_other} high issue{} (not confirmed reachable)",
                plural_s(high_other)
            ),
            pts,
        );
    }

    // Medium findings.
    if medium_count > 0 {
        let pts = (medium_count as f32 * DEDUCTION_MEDIUM_PER_FINDING).min(DEDUCTION_MEDIUM_CAP);
        push_capped(
            &mut deductions,
            &mut remaining,
            "findings:medium",
            format!("{medium_count} medium issue{}", plural_s(medium_count)),
            pts,
        );
    }

    // Low findings.
    if low_count > 0 {
        let pts = (low_count as f32 * DEDUCTION_LOW_PER_FINDING).min(DEDUCTION_LOW_CAP);
        push_capped(
            &mut deductions,
            &mut remaining,
            "findings:low",
            format!("{low_count} low issue{}", plural_s(low_count)),
            pts,
        );
    }

    // Exploit intelligence bonuses (KEV / high EPSS).
    if kev_count > 0 {
        let pts = (kev_count as f32 * DEDUCTION_KEV_BONUS).min(DEDUCTION_KEV_CAP);
        push_capped(
            &mut deductions,
            &mut remaining,
            "intel:kev",
            format!(
                "{kev_count} issue{} with CISA KEV advisory",
                plural_s(kev_count)
            ),
            pts,
        );
    }
    if high_epss_count > 0 {
        let pts = (high_epss_count as f32 * DEDUCTION_HIGH_EPSS_BONUS).min(DEDUCTION_HIGH_EPSS_CAP);
        push_capped(
            &mut deductions,
            &mut remaining,
            "intel:high_epss",
            format!(
                "{high_epss_count} issue{} with high EPSS (>= {EXPLOIT_INTEL_HIGH_EPSS_THRESHOLD})",
                plural_s(high_epss_count)
            ),
            pts,
        );
    }

    // Manifest, signing, and native hardening gaps.
    if metadata.debuggable {
        push_capped(
            &mut deductions,
            &mut remaining,
            "hardening:debuggable",
            "android:debuggable is enabled".to_string(),
            DEDUCTION_DEBUGGABLE,
        );
    }
    if signing.certificates.iter().any(|c| c.is_debug_cert) {
        push_capped(
            &mut deductions,
            &mut remaining,
            "hardening:debug_cert",
            "app is signed with a debug/test certificate".to_string(),
            DEDUCTION_DEBUG_CERT,
        );
    }
    if metadata.uses_cleartext_traffic == Some(true) {
        push_capped(
            &mut deductions,
            &mut remaining,
            "hardening:cleartext_traffic",
            "android:usesCleartextTraffic is enabled".to_string(),
            DEDUCTION_CLEARTEXT_TRAFFIC,
        );
    }
    let is_verified =
        signing.verification == starcy_model::SigningVerificationStatus::CryptoVerified;
    if signing.verification == starcy_model::SigningVerificationStatus::Failed {
        push_capped(
            &mut deductions,
            &mut remaining,
            "hardening:signing_unverified",
            "APK signature verification failed".to_string(),
            DEDUCTION_SIGNING_UNVERIFIED,
        );
    } else if is_verified && signing.v1 && !signing.v2 && !signing.v3 && !signing.v3_1 {
        push_capped(
            &mut deductions,
            &mut remaining,
            "hardening:legacy_v1_signing",
            "app uses legacy v1-only JAR signing".to_string(),
            DEDUCTION_LEGACY_V1_SIGNING,
        );
    }
    if metadata.allow_backup == Some(true) {
        push_capped(
            &mut deductions,
            &mut remaining,
            "hardening:allow_backup",
            "android:allowBackup is enabled".to_string(),
            DEDUCTION_ALLOW_BACKUP,
        );
    }
    // WP9: remove `hardening:native_checksec` aggregate double-deduction —
    // individual native findings already deduct once per root cause.
    let _ = native_libs;
    let _ = count_weak_native_libs;

    let total_deducted: f32 = deductions.iter().map(|d| d.points).sum();
    let score = ((BASE_POSTURE_SCORE - total_deducted) * 10.0).round() / 10.0;
    let clamped = score.clamp(MIN_POSTURE_SCORE, MAX_POSTURE_SCORE);
    let grade = letter_grade(clamped);

    ScoreBreakdown {
        score: clamped,
        grade,
        deductions,
        coverage: None,
        low_confidence: false,
    }
}

/// Computes stage and MASVS coverage metrics and determines whether the scan
/// has low confidence.
pub fn compute_coverage(
    stage_health: &[StageHealth],
    masvs: &[MasvsControlResult],
) -> CoverageSummary {
    let mut stages_ok = 0usize;
    let mut stages_degraded = 0usize;
    let mut stages_skipped = 0usize;
    let mut stages_failed = 0usize;

    for s in stage_health {
        match s.status {
            StageStatus::Ok => stages_ok += 1,
            StageStatus::Degraded => stages_degraded += 1,
            StageStatus::Skipped => stages_skipped += 1,
            StageStatus::Failed => stages_failed += 1,
        }
    }

    let applicable_stages = stages_ok + stages_degraded + stages_failed;
    let stage_coverage_pct = if applicable_stages == 0 {
        0.0
    } else {
        (((stages_ok as f32 / applicable_stages as f32) * 100.0) * 10.0).round() / 10.0
    };

    let masvs_total = masvs.len();
    let masvs_assessed = masvs
        .iter()
        .filter(|m| {
            !matches!(
                m.status,
                MasvsStatus::NotTested | MasvsStatus::NotApplicable
            )
        })
        .count();
    let masvs_coverage_pct = if masvs_total == 0 {
        0.0
    } else {
        (((masvs_assessed as f32 / masvs_total as f32) * 100.0) * 10.0).round() / 10.0
    };

    let critical_degraded: Vec<&str> = stage_health
        .iter()
        .filter(|s| {
            matches!(
                s.stage.as_str(),
                "stage0.intake"
                    | "stage1.manifest"
                    | "manifest"
                    | "stage1.signing"
                    | "dex_meta"
                    | "jadx"
                    | "androguard"
            ) && matches!(s.status, StageStatus::Degraded | StageStatus::Failed)
        })
        .map(|s| s.stage.as_str())
        .collect();

    let low_stage = stage_coverage_pct < STAGE_COVERAGE_LOW_THRESHOLD;
    let low_masvs = masvs_coverage_pct < MASVS_COVERAGE_LOW_THRESHOLD;
    let has_critical_degraded = !critical_degraded.is_empty();
    let low_confidence = low_stage || low_masvs || has_critical_degraded;

    let mut reasons = Vec::new();
    if low_stage {
        reasons.push(format!(
            "low stage coverage ({stage_coverage_pct:.1}% ok; {stages_ok}/{applicable_stages})"
        ));
    }
    if low_masvs {
        reasons.push(format!(
            "low MASVS coverage ({masvs_assessed}/{masvs_total}, {masvs_coverage_pct:.1}%)"
        ));
    }
    if has_critical_degraded {
        reasons.push(format!(
            "critical stage(s) degraded/failed: {}",
            critical_degraded.join(", ")
        ));
    }
    let low_confidence_reason = if reasons.is_empty() {
        None
    } else {
        Some(reasons.join("; "))
    };

    CoverageSummary {
        stages_ok,
        stages_degraded,
        stages_skipped,
        stages_failed,
        stage_coverage_pct,
        masvs_assessed,
        masvs_total,
        masvs_coverage_pct,
        low_confidence,
        low_confidence_reason,
    }
}

/// Attaches `coverage` to `score` and marks the grade `"Incomplete"` when
/// coverage is below thresholds or a critical stage is degraded (WP9).
pub fn apply_coverage(score: &mut ScoreBreakdown, coverage: CoverageSummary) {
    if coverage.low_confidence {
        score.low_confidence = true;
        score.grade = "Incomplete".to_string();
    } else {
        score.low_confidence = false;
    }
    score.coverage = Some(coverage);
}

#[cfg(test)]
mod tests {
    use super::*;
    use starcy_model::{Category, Confidence, Evidence, Reachability, Remediation, Standards};

    fn base_finding(origin: Origin) -> Finding {
        Finding {
            id: "o-1".to_string(),
            rule_id: "test.origin".to_string(),
            title: "Origin test".to_string(),
            category: Category::Crypto,
            severity: Severity::High,
            confidence: Confidence::High,
            summary: String::new(),
            impact: String::new(),
            evidence: vec![Evidence {
                file: "a.java".to_string(),
                line_range: None,
                snippet: String::new(),
                tool: "test".to_string(),
                jadx_link: None,
                symbol: None,
            }],
            remediation: Remediation {
                summary: String::new(),
                severity_justification: String::new(),
                code_fix: None,
                effort: "low".to_string(),
                references: Vec::new(),
            },
            standards: Standards::default(),
            cves: Vec::new(),
            reachability: Reachability::default(),
            sources: Vec::new(),
            tags: Vec::new(),
            occurrences: Vec::new(),
            origin,
            origin_reason: String::new(),
        }
    }

    #[test]
    fn finding_priority_respects_origin_weights_wp3() {
        let p_fp = finding_priority(&base_finding(Origin::FirstParty));
        let p_unk = finding_priority(&base_finding(Origin::Unknown));
        let p_lib = finding_priority(&base_finding(Origin::Library {
            name: "Firebase".to_string(),
            version: Some("22.0.0".to_string()),
        }));
        let p_eng = finding_priority(&base_finding(Origin::Engine {
            framework: "Flutter".to_string(),
        }));
        assert!(p_fp > p_unk && p_unk > p_lib && p_lib > p_eng);
        assert!((p_lib / p_fp - ORIGIN_WEIGHT_LIBRARY).abs() < 1e-4);
        assert!((p_eng / p_fp - ORIGIN_WEIGHT_ENGINE).abs() < 1e-4);
        assert!((p_unk / p_fp - ORIGIN_WEIGHT_UNKNOWN).abs() < 1e-4);
    }
}
