//! WP0 regression corpus and precision contract suite.
//!
//! Loads the four golden `report.json` fixtures in `tests/corpus/`:
//! - `moglog_flutter.report.json` (Flutter, 3 ABIs, SQLCipher, Firebase)
//! - `java_kotlin.report.json` (Java/Kotlin + JNI)
//! - `react_native_hermes.report.json` (React Native / Hermes)
//! - `unity_il2cpp.report.json` (Unity IL2CPP)
//!
//! Moglog v3.2.0 baseline (WP0):
//! - `findings.len() == 13`
//! - `high_count == 1`
//! - `behavior_chains.len() == 271`
//!
//! Target after WP10: `<= 5` actionable findings, `0` High from tooling noise,
//! everything else grouped or suppressed with explicit reasons.

use std::path::PathBuf;

use starcy_model::{Report, Severity};

fn corpus_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/corpus")
}

fn load_corpus_report(filename: &str) -> Report {
    let path = corpus_dir().join(filename);
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("failed to read corpus file {}: {err}", path.display()));
    serde_json::from_str::<Report>(&raw).unwrap_or_else(|err| {
        panic!(
            "failed to deserialize corpus file {}: {err}",
            path.display()
        )
    })
}

fn normalize_file(path: &str) -> String {
    path.replace('\\', "/")
}

fn finding_set(report: &Report) -> Vec<(String, String, Severity)> {
    let mut set: Vec<(String, String, Severity)> = report
        .findings
        .iter()
        .map(|f| {
            let file = f
                .evidence
                .first()
                .map(|e| normalize_file(&e.file))
                .unwrap_or_default();
            (f.rule_id.clone(), file, f.severity)
        })
        .collect();
    set.sort();
    set
}

fn summarize_report(name: &str, report: &Report) -> String {
    let critical = report
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Critical)
        .count();
    let high = report
        .findings
        .iter()
        .filter(|f| f.severity == Severity::High)
        .count();
    let medium = report
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Medium)
        .count();
    let low = report
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Low)
        .count();
    let info = report
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Info)
        .count();
    format!(
        "{name}: findings={} (C={critical} H={high} M={medium} L={low} I={info}), behavior_chains={}",
        report.findings.len(),
        report.behavior_chains.len(),
    )
}

#[test]
fn corpus_all_four_apps_deserialize_and_summarize() {
    let apps = [
        "moglog_flutter.report.json",
        "java_kotlin.report.json",
        "react_native_hermes.report.json",
        "unity_il2cpp.report.json",
    ];
    for app in apps {
        let report = load_corpus_report(app);
        eprintln!("{}", summarize_report(app, &report));
        assert!(!report.input_file.is_empty(), "{app} missing input_file");
    }
}

#[test]
fn moglog_flutter_baseline_contract() {
    let report = load_corpus_report("moglog_flutter.report.json");
    assert_eq!(report.findings.len(), 13, "baseline findings count");
    assert_eq!(
        report
            .findings
            .iter()
            .filter(|f| f.severity == Severity::High)
            .count(),
        1,
        "baseline high findings count"
    );
    assert_eq!(
        report.behavior_chains.len(),
        271,
        "baseline quark behavior chains count"
    );

    let rules: Vec<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(rules.contains(&"quark.behavior-chain"));
    assert!(rules.contains(&"native.no_relro"));
    assert!(rules.contains(&"android.network.cleartext_endpoint"));
    assert!(rules.contains(&"androguard.unused-permission"));
}

#[test]
fn java_kotlin_corpus_contract() {
    let report = load_corpus_report("java_kotlin.report.json");
    let set = finding_set(&report);
    assert_eq!(set.len(), 5);
    assert!(set.contains(&(
        "manifest.exported_component".to_string(),
        "AndroidManifest.xml".to_string(),
        Severity::Medium
    )));
    assert!(set.contains(&(
        "native.no_canary".to_string(),
        "lib/arm64-v8a/libcrypto_jni.so".to_string(),
        Severity::Medium
    )));
    assert!(set.contains(&(
        "native.no_canary".to_string(),
        "lib/armeabi-v7a/libcrypto_jni.so".to_string(),
        Severity::Medium
    )));
    assert!(set.contains(&(
        "android.network.cleartext_endpoint".to_string(),
        "sources/com/example/app/NetClient.java".to_string(),
        Severity::Medium
    )));
    assert!(set.contains(&(
        "quark.behavior-chain".to_string(),
        "classes.dex".to_string(),
        Severity::High
    )));
    assert_eq!(report.behavior_chains.len(), 2);
}

#[test]
fn react_native_hermes_corpus_contract() {
    let report = load_corpus_report("react_native_hermes.report.json");
    let set = finding_set(&report);
    assert_eq!(set.len(), 3);
    assert!(set.contains(&(
        "native.no_canary".to_string(),
        "lib/arm64-v8a/libhermes.so".to_string(),
        Severity::Medium
    )));
    assert!(set.contains(&(
        "native.no_canary".to_string(),
        "lib/arm64-v8a/libfbjni.so".to_string(),
        Severity::Medium
    )));
    assert!(set.contains(&(
        "android.network.cleartext_endpoint".to_string(),
        "lib/arm64-v8a/libhermes.so".to_string(),
        Severity::Medium
    )));
}

#[test]
fn moglog_quark_chains_partial_matches_suppressed_wp1() {
    let report = load_corpus_report("moglog_flutter.report.json");
    let quark_res = starcy_adapters::QuarkResult::Ok(report.behavior_chains.clone());
    let out = starcy_adapters::normalize_quark_with_suppressed(
        &quark_res,
        "quark",
        &starcy_adapters::QuarkCorroboration::default(),
    );
    assert_eq!(
        out.findings.len(),
        0,
        "Moglog partial/empty-confidence Quark chains must yield 0 findings"
    );
    assert_eq!(out.retained_chains.len(), 0);
    assert_eq!(out.suppressed.len(), report.behavior_chains.len());
    assert!(out
        .suppressed
        .iter()
        .all(|s| s.applies_to == "quark.behavior-chain" && !s.reason.is_empty()));
}

#[test]
fn moglog_native_roles_suppress_flutter_aot_and_engine_wp2() {
    let report = load_corpus_report("moglog_flutter.report.json");
    let frameworks = [starcy_model::FrameworkKind::Flutter];
    let mut analyses = Vec::new();
    for lib in &report.native_libs {
        let mut info = lib.clone();
        info.role = Some(starcy_native::resolve_native_lib_role(
            &info,
            &frameworks,
            &report.sbom,
        ));
        analyses.push(starcy_native::ElfAnalysis {
            lib_info: info,
            has_debug_info: false,
            rpaths: Vec::new(),
            runpaths: Vec::new(),
            suspicious_imports: Vec::new(),
            embedded_versions: Vec::new(),
        });
    }
    let (findings, suppressed) = starcy_native::build_framework_aware_native_findings(
        &analyses,
        &frameworks,
        report.metadata.target_sdk,
        &report.sbom,
    );
    assert!(
        findings
            .iter()
            .all(|f| !f.title.contains("libapp.so") || f.rule_id == "native.flutter_aot_snapshot"),
        "libapp.so must not emit hardening findings: {findings:?}"
    );
    assert!(
        findings.iter().all(|f| !f.title.contains("libflutter.so")),
        "libflutter.so must not emit hardening/import findings: {findings:?}"
    );
    assert!(!suppressed.is_empty());
}

#[test]
fn moglog_origin_attribution_separates_engine_and_unknown_wp3() {
    let mut report = load_corpus_report("moglog_flutter.report.json");
    let frameworks = [starcy_model::FrameworkKind::Flutter];
    for lib in &mut report.native_libs {
        lib.role = Some(starcy_native::resolve_native_lib_role(
            lib,
            &frameworks,
            &report.sbom,
        ));
    }
    let resolver = starcy_core::origin::OriginResolver::new(
        Some(&report.metadata.package_name),
        &frameworks,
        &report.sbom,
        &report.native_libs,
    );
    starcy_core::origin::apply_origin_attribution(&mut report.findings, &resolver);
    assert!(
        report
            .findings
            .iter()
            .any(|f| matches!(f.origin, starcy_model::Origin::Engine { .. })),
        "expected Flutter engine findings to be attributed as Engine"
    );
    for f in &report.findings {
        if f.origin == starcy_model::Origin::Unknown {
            assert!(
                f.severity <= Severity::Low,
                "unknown-origin finding {} must be capped at Low",
                f.rule_id
            );
        }
    }
}

#[test]
fn moglog_unicode_and_embedded_so_endpoints_suppressed_wp4() {
    let report = load_corpus_report("moglog_flutter.report.json");
    let scan = starcy_adapters::NativeScanResult {
        secrets: Vec::new(),
        endpoints: report.endpoints.clone(),
    };
    let (findings, suppressed) = starcy_adapters::normalize_native_secrets_with_suppressed(&scan);
    assert!(
        findings.iter().all(|f| !f.title.contains("unicode.org")),
        "unicode.org must never produce a cleartext finding: {findings:?}"
    );
    assert!(
        suppressed.iter().any(|s| s.title.contains("unicode.org")),
        "suppressed unicode.org must be recorded in audit list"
    );
    let deduped = starcy_adapters::dedup_endpoints_across_abis(report.endpoints);
    assert!(deduped.len() <= scan.endpoints.len());
}

#[test]
fn moglog_read_gservices_is_normal_permission_wp5() {
    assert!(starcy_native::is_normal_permission(
        "com.google.android.providers.gsf.permission.READ_GSERVICES"
    ));
    assert!(starcy_native::is_normal_permission(
        "android.permission.ACCESS_NETWORK_STATE"
    ));
    assert!(starcy_native::is_ignored_library_permission(
        "com.example.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION"
    ));
    assert!(!starcy_native::is_normal_permission(
        "android.permission.CAMERA"
    ));
}

#[test]
fn moglog_sbom_version_validation_rejects_gradle_placeholder_wp7() {
    assert!(!starcy_native::is_valid_version(
        "task ':arch:core:core-runtime:writeVersionFile' property 'version'"
    ));
    assert!(starcy_native::is_valid_version("4.12.0"));
}

#[test]
fn moglog_wp10_precision_target_met() {
    let report = load_corpus_report("moglog_flutter.report.json");
    let frameworks = [starcy_model::FrameworkKind::Flutter];

    // 1. Quark chains through WP1 pipeline.
    let quark_res = starcy_adapters::QuarkResult::Ok(report.behavior_chains.clone());
    let q_out = starcy_adapters::normalize_quark_with_suppressed(
        &quark_res,
        "quark",
        &starcy_adapters::QuarkCorroboration::default(),
    );

    // 2. Native libs through WP2 pipeline.
    let mut analyses = Vec::new();
    for lib in &report.native_libs {
        let mut info = lib.clone();
        info.role = Some(starcy_native::resolve_native_lib_role(
            &info,
            &frameworks,
            &report.sbom,
        ));
        analyses.push(starcy_native::ElfAnalysis {
            lib_info: info,
            has_debug_info: false,
            rpaths: Vec::new(),
            runpaths: Vec::new(),
            suspicious_imports: Vec::new(),
            embedded_versions: Vec::new(),
        });
    }
    let (native_findings, native_suppressed) = starcy_native::build_framework_aware_native_findings(
        &analyses,
        &frameworks,
        report.metadata.target_sdk,
        &report.sbom,
    );

    // 3. Endpoints through WP4 pipeline.
    let scan = starcy_adapters::NativeScanResult {
        secrets: Vec::new(),
        endpoints: report.endpoints.clone(),
    };
    let (net_findings, net_suppressed) =
        starcy_adapters::normalize_native_secrets_with_suppressed(&scan);

    // Combine & apply WP3 origin attribution.
    let mut all_findings = Vec::new();
    all_findings.extend(q_out.findings);
    all_findings.extend(native_findings);
    all_findings.extend(net_findings);

    let mut all_suppressed = Vec::new();
    all_suppressed.extend(q_out.suppressed);
    all_suppressed.extend(native_suppressed);
    all_suppressed.extend(net_suppressed);

    let resolver = starcy_core::origin::OriginResolver::new(
        Some(&report.metadata.package_name),
        &frameworks,
        &report.sbom,
        &report.native_libs,
    );
    starcy_core::origin::apply_origin_attribution(&mut all_findings, &resolver);

    let high_count = all_findings
        .iter()
        .filter(|f| f.severity >= Severity::High)
        .count();
    let actionable_count = all_findings
        .iter()
        .filter(|f| f.severity >= Severity::Low)
        .count();

    eprintln!(
        "Moglog WP10 result: high={high_count}, actionable={actionable_count}, info={}, suppressed={}",
        all_findings.iter().filter(|f| f.severity == Severity::Info).count(),
        all_suppressed.len()
    );

    assert_eq!(high_count, 0, "target: 0 High findings from tooling noise");
    assert!(
        actionable_count <= 5,
        "target: <= 5 actionable findings, got {actionable_count}"
    );
    assert!(all_suppressed
        .iter()
        .all(|s| !s.reason.is_empty() && !s.applies_to.is_empty()));
}

#[test]
fn unity_il2cpp_corpus_contract() {
    let report = load_corpus_report("unity_il2cpp.report.json");
    let set = finding_set(&report);
    assert_eq!(set.len(), 2);
    assert!(set.contains(&(
        "native.no_canary".to_string(),
        "lib/arm64-v8a/libil2cpp.so".to_string(),
        Severity::Medium
    )));
    assert!(set.contains(&(
        "native.suspicious_imports".to_string(),
        "lib/arm64-v8a/libunity.so".to_string(),
        Severity::Info
    )));
}
