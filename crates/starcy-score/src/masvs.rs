//! Honest OWASP MASVS v2 compliance matrix builder.
//!
//! Covers all 8 MASVS v2 categories (`STORAGE`, `CRYPTO`, `AUTH`, `NETWORK`,
//! `PLATFORM`, `CODE`, `RESILIENCE`, `PRIVACY`). Controls that cannot be decided
//! reliably from static analysis alone are explicitly marked as
//! [`MasvsStatus::NotTested`] with an explanatory note.

use std::collections::BTreeSet;

use starcy_model::{Category, Finding, MasvsControlResult, MasvsStatus, Report, Severity};

/// Helper returning sorted, deduplicated finding IDs matching a control ID or optional category.
fn matching_findings<'a>(
    findings: &'a [Finding],
    control_id: &str,
    fallback_category: Option<Category>,
) -> Vec<&'a Finding> {
    let mut matched = Vec::new();
    for f in findings {
        let tag_match = f
            .standards
            .masvs
            .iter()
            .any(|m| m.eq_ignore_ascii_case(control_id));
        let cat_match =
            fallback_category.is_some_and(|cat| f.category == cat && f.standards.masvs.is_empty());
        if tag_match || cat_match {
            matched.push(f);
        }
    }
    matched
}

fn sorted_ids(findings: &[&Finding]) -> Vec<String> {
    let set: BTreeSet<String> = findings.iter().map(|f| f.id.clone()).collect();
    set.into_iter().collect()
}

fn is_manual_verification_item(finding: &Finding) -> bool {
    finding.tags.iter().any(|t| {
        let tl = t.to_ascii_lowercase();
        tl == "manual_verify" || tl == "needs_review" || tl == "manual_verification"
    })
}

fn status_from_findings(findings: &[&Finding]) -> Option<MasvsStatus> {
    if findings.is_empty() {
        return None;
    }
    let has_fail = findings.iter().any(|f| {
        !is_manual_verification_item(f)
            && f.confidence >= starcy_model::Confidence::Medium
            && matches!(
                f.severity,
                Severity::Critical | Severity::High | Severity::Medium
            )
    });
    if has_fail {
        return Some(MasvsStatus::Fail);
    }
    let has_warn = findings.iter().any(|f| {
        f.severity == Severity::Low
            || is_manual_verification_item(f)
            || (f.confidence == starcy_model::Confidence::Low
                && matches!(
                    f.severity,
                    Severity::Critical | Severity::High | Severity::Medium
                ))
    });
    if has_warn {
        return Some(MasvsStatus::Warning);
    }
    None
}

fn control(
    control_id: &str,
    category: &str,
    title: &str,
    status: MasvsStatus,
    finding_ids: Vec<String>,
    note: impl Into<Option<String>>,
) -> MasvsControlResult {
    MasvsControlResult {
        control_id: control_id.to_string(),
        category: category.to_string(),
        title: title.to_string(),
        status,
        finding_ids,
        note: note.into(),
    }
}

fn default_unassessed(
    findings: &[Finding],
    control_id: &str,
    category: &str,
    title: &str,
    fallback_category: Option<Category>,
    unassessed_note: &str,
) -> MasvsControlResult {
    let matched = matching_findings(findings, control_id, fallback_category);
    let ids = sorted_ids(&matched);
    match status_from_findings(&matched) {
        Some(status) => control(
            control_id,
            category,
            title,
            status,
            ids,
            Some(format!(
                "{} static finding(s) mapped to {control_id}",
                matched.len()
            )),
        ),
        None => control(
            control_id,
            category,
            title,
            MasvsStatus::NotTested,
            ids,
            Some(unassessed_note.to_string()),
        ),
    }
}

/// Builds a deterministic OWASP MASVS v2 compliance matrix covering all 8 domains.
pub fn build_masvs_matrix(report: &Report) -> Vec<MasvsControlResult> {
    let findings = &report.findings;
    let meta = &report.metadata;
    let signing = &report.signing;

    let mut results = Vec::with_capacity(24);

    // -----------------------------------------------------------------------
    // 1. MASVS-STORAGE
    // -----------------------------------------------------------------------
    results.push(default_unassessed(
        findings,
        "MASVS-STORAGE-1",
        "STORAGE",
        "Secure storage of sensitive data",
        Some(Category::Storage),
        "Static analysis cannot prove all sensitive data is encrypted or stored safely at runtime.",
    ));

    {
        let matched = matching_findings(findings, "MASVS-STORAGE-2", None);
        let ids = sorted_ids(&matched);
        let (status, note) = if let Some(s) = status_from_findings(&matched) {
            (
                s,
                "Mapped static findings indicate potential data leakage risk.",
            )
        } else if meta.allow_backup == Some(true) {
            (
                MasvsStatus::Fail,
                "android:allowBackup is enabled, allowing app data extraction via backup.",
            )
        } else if meta.allow_backup == Some(false) {
            (
                MasvsStatus::Warning,
                "android:allowBackup=false only (weak evidence — runtime storage, clipboard, and log leakage not verified).",
            )
        } else {
            (
                MasvsStatus::NotTested,
                "Backup flag is not explicitly set and runtime leakage channels require dynamic testing.",
            )
        };
        results.push(control(
            "MASVS-STORAGE-2",
            "STORAGE",
            "Prevention of sensitive data leakage",
            status,
            ids,
            Some(note.to_string()),
        ));
    }

    // -----------------------------------------------------------------------
    // 2. MASVS-CRYPTO
    // -----------------------------------------------------------------------
    results.push(default_unassessed(
        findings,
        "MASVS-CRYPTO-1",
        "CRYPTO",
        "Strong cryptography for sensitive data",
        Some(Category::Crypto),
        "No weak crypto findings detected statically; confirm runtime algorithms and modes.",
    ));
    results.push(default_unassessed(
        findings,
        "MASVS-CRYPTO-2",
        "CRYPTO",
        "Proper cryptographic key management",
        None,
        "Key lifecycle and hardware-backed Keystore/StrongBox attestation require runtime verification.",
    ));

    // -----------------------------------------------------------------------
    // 3. MASVS-AUTH
    // -----------------------------------------------------------------------
    results.push(default_unassessed(
        findings,
        "MASVS-AUTH-1",
        "AUTH",
        "Secure authentication and session management",
        None,
        "Server-side authentication and session enforcement cannot be verified statically.",
    ));
    results.push(default_unassessed(
        findings,
        "MASVS-AUTH-2",
        "AUTH",
        "Secure local authentication and biometrics",
        None,
        "Runtime biometric strength and CryptoObject binding require dynamic verification.",
    ));
    results.push(default_unassessed(
        findings,
        "MASVS-AUTH-3",
        "AUTH",
        "Step-up authentication for sensitive actions",
        None,
        "Requires functional and server-side testing.",
    ));

    // -----------------------------------------------------------------------
    // 4. MASVS-NETWORK
    // -----------------------------------------------------------------------
    {
        let matched = matching_findings(findings, "MASVS-NETWORK-1", Some(Category::Network));
        let actionable: Vec<&Finding> = matched
            .iter()
            .copied()
            .filter(|f| {
                !matches!(f.origin, starcy_model::Origin::Engine { .. })
                    && !f
                        .evidence
                        .iter()
                        .all(|e| e.file.to_ascii_lowercase().ends_with(".so"))
            })
            .collect();
        let ids = sorted_ids(&actionable);
        let has_runtime_cleartext = report.endpoints.iter().any(|e| {
            e.cleartext
                && e.kind.unwrap_or_else(|| {
                    if e.file.to_ascii_lowercase().ends_with(".so") {
                        starcy_model::EndpointKind::EmbeddedText
                    } else {
                        starcy_model::EndpointKind::RuntimeCandidate
                    }
                }) == starcy_model::EndpointKind::RuntimeCandidate
        });
        let nsc_base_cleartext = meta
            .nsc_summary
            .as_ref()
            .and_then(|n| n.base_cleartext_permitted)
            == Some(true);
        let is_flutter = meta
            .frameworks
            .contains(&starcy_model::FrameworkKind::Flutter);

        let (status, mut note) = if meta.uses_cleartext_traffic == Some(true) || nsc_base_cleartext
        {
            (
                MasvsStatus::Fail,
                "Manifest or network_security_config permits cleartext HTTP traffic.".to_string(),
            )
        } else if let Some(s) = status_from_findings(&actionable) {
            (
                s,
                "Mapped first-party/runtime network findings indicate insecure transport risk."
                    .to_string(),
            )
        } else if has_runtime_cleartext {
            (
                MasvsStatus::Warning,
                "Cleartext runtime endpoint URL(s) observed; verify transport enforcement at runtime.".to_string(),
            )
        } else if meta.uses_cleartext_traffic == Some(false) {
            if is_flutter {
                (
                    MasvsStatus::Warning,
                    "Blocked at OS layer only — Dart dart:io HTTP stack does not honour network_security_config.xml; verify pinning dynamically (reFlutter / Frida SSL_CTX hooks / dimic).".to_string(),
                )
            } else {
                (
                    MasvsStatus::Pass,
                    "android:usesCleartextTraffic is disabled and no runtime cleartext endpoints or network findings were detected.".to_string(),
                )
            }
        } else {
            (
                MasvsStatus::NotTested,
                "Transport security config is not explicit; verify TLS enforcement at runtime."
                    .to_string(),
            )
        };
        if is_flutter && status == MasvsStatus::Pass {
            note.push_str(
                " Note: Dart dart:io HTTP stack does not honour network_security_config.xml.",
            );
        }
        results.push(control(
            "MASVS-NETWORK-1",
            "NETWORK",
            "Secure network communication",
            status,
            ids,
            Some(note),
        ));
    }
    results.push(default_unassessed(
        findings,
        "MASVS-NETWORK-2",
        "NETWORK",
        "TLS verification and certificate pinning",
        None,
        "Certificate pinning and TrustManager behavior require dynamic verification.",
    ));

    // -----------------------------------------------------------------------
    // 5. MASVS-PLATFORM
    // -----------------------------------------------------------------------
    {
        let matched = matching_findings(findings, "MASVS-PLATFORM-1", Some(Category::Components));
        let ids = sorted_ids(&matched);
        let unguarded_exported = meta
            .components
            .iter()
            .filter(|c| {
                c.exported
                    && c.permission.is_none()
                    && c.read_permission.is_none()
                    && c.write_permission.is_none()
            })
            .count();
        let (status, note) = if let Some(s) = status_from_findings(&matched) {
            (
                s,
                "Mapped static findings indicate IPC or exported-component exposure.".to_string(),
            )
        } else if unguarded_exported == 0 && !meta.components.is_empty() {
            (
                MasvsStatus::Pass,
                "All declared components are non-exported or guarded by a permission.".to_string(),
            )
        } else {
            (
                MasvsStatus::NotTested,
                format!(
                    "{unguarded_exported} unguarded exported component(s) present; intent validation requires manual/dynamic review."
                ),
            )
        };
        results.push(control(
            "MASVS-PLATFORM-1",
            "PLATFORM",
            "Secure IPC and exported components",
            status,
            ids,
            Some(note),
        ));
    }
    results.push(default_unassessed(
        findings,
        "MASVS-PLATFORM-2",
        "PLATFORM",
        "Secure WebView configuration",
        None,
        "No WebView findings mapped statically; verify WebView settings and JS bridges at runtime.",
    ));
    results.push(default_unassessed(
        findings,
        "MASVS-PLATFORM-3",
        "PLATFORM",
        "Secure user interface and overlay protection",
        None,
        "UI security controls (FLAG_SECURE, tapjacking) require dynamic verification.",
    ));

    // -----------------------------------------------------------------------
    // 6. MASVS-CODE
    // -----------------------------------------------------------------------
    {
        let matched = matching_findings(findings, "MASVS-CODE-1", None);
        let ids = sorted_ids(&matched);
        let has_debug_cert = signing.certificates.iter().any(|c| c.is_debug_cert);
        let has_modern_sig = signing.v2 || signing.v3 || signing.v3_1;
        let is_verified =
            signing.verification == starcy_model::SigningVerificationStatus::CryptoVerified;
        let is_failed = signing.verification == starcy_model::SigningVerificationStatus::Failed;
        let is_structure_only =
            signing.verification == starcy_model::SigningVerificationStatus::StructureOnly;
        let (status, note) = if has_debug_cert {
            (
                MasvsStatus::Fail,
                "APK is signed with a debug/test certificate.",
            )
        } else if is_failed {
            (MasvsStatus::Fail, "APK signature verification failed.")
        } else if let Some(s) = status_from_findings(&matched) {
            (
                s,
                "Mapped static findings affect app signing or build integrity.",
            )
        } else if is_verified && signing.v1 && !has_modern_sig {
            (
                MasvsStatus::Warning,
                "APK uses legacy v1-only JAR signing without v2/v3+ schemes.",
            )
        } else if is_verified && has_modern_sig {
            (
                MasvsStatus::Pass,
                "APK signature verified with modern APK Signature Scheme (v2/v3+).",
            )
        } else if is_structure_only {
            (
                MasvsStatus::NotTested,
                "Signing structure detected, but cryptographic verification was not performed.",
            )
        } else {
            (
                MasvsStatus::NotTested,
                "Signing verification metadata was not available.",
            )
        };
        results.push(control(
            "MASVS-CODE-1",
            "CODE",
            "App signing and build integrity",
            status,
            ids,
            Some(note.to_string()),
        ));
    }
    results.push(default_unassessed(
        findings,
        "MASVS-CODE-2",
        "CODE",
        "Up-to-date platform and SDK configuration",
        None,
        "Target SDK enforcement and patch posture require manual review against current platform guidance.",
    ));
    results.push(default_unassessed(
        findings,
        "MASVS-CODE-3",
        "CODE",
        "Up-to-date third-party dependencies",
        Some(Category::SupplyChain),
        "Dependency vulnerability status requires live SBOM/advisory coverage.",
    ));
    {
        let matched = matching_findings(findings, "MASVS-CODE-4", Some(Category::Native));
        let ids = sorted_ids(&matched);
        let checksec_libs: Vec<_> = report
            .native_libs
            .iter()
            .filter_map(|l| l.checksec.as_ref())
            .collect();
        let has_severe_native_gap = checksec_libs.iter().any(|cs| !cs.nx || cs.textrel);
        let has_minor_native_gap = checksec_libs
            .iter()
            .any(|cs| !cs.pie || cs.relro.eq_ignore_ascii_case("none") || cs.rpath);
        let (status, note) = if let Some(s) = status_from_findings(&matched) {
            (
                s,
                "Mapped static findings indicate input validation or native hardening issues.",
            )
        } else if has_severe_native_gap {
            (
                MasvsStatus::Fail,
                "One or more native libraries lack NX or contain text relocations (DT_TEXTREL).",
            )
        } else if has_minor_native_gap {
            (
                MasvsStatus::Warning,
                "One or more native libraries have RELRO/PIE/RPATH hardening gaps.",
            )
        } else if !checksec_libs.is_empty() {
            (
                MasvsStatus::Pass,
                "All analyzed native libraries passed baseline checksec hardening checks.",
            )
        } else {
            (
                MasvsStatus::NotTested,
                "Input validation and memory safety cannot be verified completely statically.",
            )
        };
        results.push(control(
            "MASVS-CODE-4",
            "CODE",
            "Input validation and native binary hardening",
            status,
            ids,
            Some(note.to_string()),
        ));
    }

    // -----------------------------------------------------------------------
    // 7. MASVS-RESILIENCE
    // -----------------------------------------------------------------------
    results.push(default_unassessed(
        findings,
        "MASVS-RESILIENCE-1",
        "RESILIENCE",
        "Device integrity and root detection",
        Some(Category::Resilience),
        "Runtime root/tamper detection effectiveness requires dynamic verification.",
    ));
    {
        let matched = matching_findings(findings, "MASVS-RESILIENCE-2", None);
        let ids = sorted_ids(&matched);
        let (status, note) = if meta.debuggable {
            (
                MasvsStatus::Fail,
                "android:debuggable is enabled, allowing trivial debugger attachment.",
            )
        } else if let Some(s) = status_from_findings(&matched) {
            (
                s,
                "Mapped static findings indicate anti-tampering weaknesses.",
            )
        } else if !meta.package_name.is_empty() {
            (
                MasvsStatus::NotTested,
                "android:debuggable is disabled, but anti-tampering and repackaging defenses require dynamic/manual verification.",
            )
        } else {
            (
                MasvsStatus::NotTested,
                "Manifest metadata was not available; anti-tampering and debuggability controls require dynamic/manual verification.",
            )
        };
        results.push(control(
            "MASVS-RESILIENCE-2",
            "RESILIENCE",
            "Anti-tampering and debuggability controls",
            status,
            ids,
            Some(note.to_string()),
        ));
    }
    results.push(default_unassessed(
        findings,
        "MASVS-RESILIENCE-3",
        "RESILIENCE",
        "Anti-static analysis and obfuscation",
        None,
        "Obfuscation and anti-static-analysis effectiveness require manual review.",
    ));
    results.push(default_unassessed(
        findings,
        "MASVS-RESILIENCE-4",
        "RESILIENCE",
        "Anti-dynamic analysis controls",
        None,
        "Anti-debugging and anti-instrumentation controls require runtime testing.",
    ));

    // -----------------------------------------------------------------------
    // 8. MASVS-PRIVACY
    // -----------------------------------------------------------------------
    results.push(default_unassessed(
        findings,
        "MASVS-PRIVACY-1",
        "PRIVACY",
        "Minimize sensitive data collection",
        Some(Category::Privacy),
        "Data collection scope requires privacy policy and runtime traffic review.",
    ));
    results.push(default_unassessed(
        findings,
        "MASVS-PRIVACY-2",
        "PRIVACY",
        "Data minimization and sharing transparency",
        None,
        "Backend data sharing and disclosures cannot be verified statically.",
    ));
    results.push(default_unassessed(
        findings,
        "MASVS-PRIVACY-3",
        "PRIVACY",
        "User consent and privacy controls",
        None,
        "Consent UX flows require dynamic and manual verification.",
    ));
    results.push(default_unassessed(
        findings,
        "MASVS-PRIVACY-4",
        "PRIVACY",
        "Prevention of unauthorized tracking",
        None,
        "Tracking behavior requires runtime network and identifier inspection.",
    ));

    results
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use starcy_model::{
        AppMetadata, CacheMode, Confidence, EndpointKind, Evidence, FrameworkKind, Hashes,
        NetworkEndpoint, Origin, Reachability, Remediation, SigningInfo, Standards,
    };

    #[test]
    fn manual_verify_item_never_raises_fail() {
        let now = chrono::Utc::now();
        let report = Report {
            schema_version: "1.0".to_string(),
            tool_version: "0.1.0".to_string(),
            scan_started_at: now,
            scan_finished_at: now,
            input_file: "app.apk".to_string(),
            hashes: Hashes::default(),
            splits: Vec::new(),
            stage_timings_ms: std::collections::BTreeMap::new(),
            metadata: AppMetadata {
                uses_cleartext_traffic: Some(false),
                frameworks: vec![FrameworkKind::Flutter],
                ..AppMetadata::default()
            },
            signing: SigningInfo::default(),
            packers: Vec::new(),
            findings: vec![Finding {
                id: "mv1".to_string(),
                rule_id: "network.flutter_dart_nsc_bypass".to_string(),
                title: "Flutter Dart HTTP stack ignores network_security_config.xml — manual pinning verification required".to_string(),
                category: Category::Network,
                severity: Severity::Medium,
                confidence: Confidence::High,
                summary: String::new(),
                impact: String::new(),
                evidence: vec![Evidence {
                    file: "AndroidManifest.xml".to_string(),
                    line_range: None,
                    snippet: String::new(),
                    tool: "starcy-native".to_string(),
                    jadx_link: None,
                    symbol: None,
                }],
                remediation: Remediation::default(),
                standards: Standards {
                    masvs: vec!["MASVS-NETWORK-1".to_string(), "MASVS-NETWORK-2".to_string()],
                    mastg: Vec::new(),
                    cwe: vec!["CWE-295".to_string()],
                    cvss_score: None,
                    cvss_vector: None,
                },
                cves: Vec::new(),
                reachability: Reachability::default(),
                sources: vec!["starcy-native".to_string()],
                tags: vec!["manual_verify".to_string()],
                occurrences: Vec::new(),
                origin: Origin::FirstParty,
                origin_reason: String::new(),
            }],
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
        };
        let matrix = build_masvs_matrix(&report);
        for cid in ["MASVS-NETWORK-1", "MASVS-NETWORK-2"] {
            let c = matrix
                .iter()
                .find(|m| m.control_id == cid)
                .expect("control present");
            assert_eq!(
                c.status,
                MasvsStatus::Warning,
                "manual_verify item must map to Warning, not Fail, for {cid}"
            );
        }
    }

    #[test]
    fn network1_ignores_embedded_so_and_adds_flutter_caveat_wp4() {
        let now = chrono::Utc::now();
        let mut report = Report {
            schema_version: "1.0".to_string(),
            tool_version: "0.1.0".to_string(),
            scan_started_at: now,
            scan_finished_at: now,
            input_file: "app.apk".to_string(),
            hashes: Hashes::default(),
            splits: Vec::new(),
            stage_timings_ms: std::collections::BTreeMap::new(),
            metadata: AppMetadata {
                uses_cleartext_traffic: Some(false),
                frameworks: vec![FrameworkKind::Flutter],
                ..AppMetadata::default()
            },
            signing: SigningInfo::default(),
            packers: Vec::new(),
            findings: vec![Finding {
                id: "f1".to_string(),
                rule_id: "android.network.cleartext_endpoint".to_string(),
                title: "Cleartext endpoint (www.unicode.org) in libflutter.so".to_string(),
                category: Category::Network,
                severity: Severity::Medium,
                confidence: Confidence::Medium,
                summary: String::new(),
                impact: String::new(),
                evidence: vec![Evidence {
                    file: "lib/arm64-v8a/libflutter.so".to_string(),
                    line_range: None,
                    snippet: String::new(),
                    tool: "native_strings".to_string(),
                    jadx_link: None,
                    symbol: None,
                }],
                remediation: Remediation::default(),
                standards: Standards::default(),
                cves: Vec::new(),
                reachability: Reachability::default(),
                sources: vec!["native_strings".to_string()],
                tags: Vec::new(),
                occurrences: Vec::new(),
                origin: Origin::Engine {
                    framework: "Flutter".to_string(),
                },
                origin_reason: String::new(),
            }],
            suppressed: Vec::new(),
            stage_health: Vec::new(),
            native_libs: Vec::new(),
            sbom: Vec::new(),
            endpoints: vec![NetworkEndpoint {
                url: "http://www.unicode.org/copyright.html".to_string(),
                scheme: Some("http".to_string()),
                host: Some("www.unicode.org".to_string()),
                file: "lib/arm64-v8a/libflutter.so".to_string(),
                line: None,
                source: "native_strings".to_string(),
                cleartext: true,
                kind: Some(EndpointKind::EmbeddedText),
                abis: Vec::new(),
            }],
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
        };
        let matrix = build_masvs_matrix(&report);
        let net1 = matrix
            .iter()
            .find(|c| c.control_id == "MASVS-NETWORK-1")
            .expect("MASVS-NETWORK-1 present");
        assert_ne!(net1.status, MasvsStatus::Fail);
        assert!(net1
            .note
            .as_deref()
            .unwrap_or("")
            .contains("Dart dart:io HTTP stack"));

        report.metadata.frameworks.clear();
        let matrix2 = build_masvs_matrix(&report);
        let net1_pass = matrix2
            .iter()
            .find(|c| c.control_id == "MASVS-NETWORK-1")
            .expect("MASVS-NETWORK-1 present");
        assert_eq!(net1_pass.status, MasvsStatus::Pass);
    }

    #[test]
    fn low_confidence_finding_alone_never_fails_masvs() {
        let f = Finding {
            id: "lc1".to_string(),
            rule_id: "crypto.weak_hint".to_string(),
            title: "Low-confidence crypto hint".to_string(),
            category: Category::Crypto,
            severity: Severity::High,
            confidence: Confidence::Low,
            summary: String::new(),
            impact: String::new(),
            evidence: Vec::new(),
            remediation: Remediation::default(),
            standards: Standards::default(),
            cves: Vec::new(),
            reachability: Reachability::default(),
            sources: vec!["heuristic".to_string()],
            tags: Vec::new(),
            occurrences: Vec::new(),
            origin: Origin::FirstParty,
            origin_reason: String::new(),
        };
        assert_eq!(status_from_findings(&[&f]), Some(MasvsStatus::Warning));
    }
}
