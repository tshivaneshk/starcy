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

fn status_from_findings(findings: &[&Finding]) -> Option<MasvsStatus> {
    if findings.is_empty() {
        return None;
    }
    let has_fail = findings.iter().any(|f| {
        matches!(
            f.severity,
            Severity::Critical | Severity::High | Severity::Medium
        )
    });
    if has_fail {
        return Some(MasvsStatus::Fail);
    }
    let has_warn = findings.iter().any(|f| f.severity == Severity::Low);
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
                MasvsStatus::Pass,
                "android:allowBackup is disabled and no mapped data-leakage findings were detected.",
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
        let ids = sorted_ids(&matched);
        let has_cleartext_endpoint = report.endpoints.iter().any(|e| e.cleartext);
        let (status, note) = if meta.uses_cleartext_traffic == Some(true) {
            (
                MasvsStatus::Fail,
                "android:usesCleartextTraffic is explicitly enabled.",
            )
        } else if let Some(s) = status_from_findings(&matched) {
            (
                s,
                "Mapped static network findings indicate insecure transport risk.",
            )
        } else if has_cleartext_endpoint {
            (
                MasvsStatus::Warning,
                "Cleartext endpoint URL(s) observed in static artifacts; verify transport enforcement at runtime.",
            )
        } else if meta.uses_cleartext_traffic == Some(false) {
            (
                MasvsStatus::Pass,
                "android:usesCleartextTraffic is disabled and no cleartext endpoints or network findings were detected.",
            )
        } else {
            (
                MasvsStatus::NotTested,
                "Transport security config is not explicit; verify TLS enforcement at runtime.",
            )
        };
        results.push(control(
            "MASVS-NETWORK-1",
            "NETWORK",
            "Secure network communication",
            status,
            ids,
            Some(note.to_string()),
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
        let has_sig_data = signing.v1 || has_modern_sig || !signing.certificates.is_empty();
        let (status, note) = if has_debug_cert {
            (
                MasvsStatus::Fail,
                "APK is signed with a debug/test certificate.",
            )
        } else if has_sig_data && !signing.verified {
            (MasvsStatus::Fail, "APK signature verification failed.")
        } else if let Some(s) = status_from_findings(&matched) {
            (
                s,
                "Mapped static findings affect app signing or build integrity.",
            )
        } else if signing.verified && signing.v1 && !has_modern_sig {
            (
                MasvsStatus::Warning,
                "APK uses legacy v1-only JAR signing without v2/v3+ schemes.",
            )
        } else if signing.verified && has_modern_sig {
            (
                MasvsStatus::Pass,
                "APK signature verified with modern APK Signature Scheme (v2/v3+).",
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
