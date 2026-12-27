use std::collections::BTreeMap;
use std::path::PathBuf;

use chrono::{TimeZone, Utc};
use starcy_model::{
    compute_finding_id, finding_id_from_primary, sort_components, sort_cves, sort_findings,
    sort_stage_health, AppContext, AppMetadata, BehaviorChain, CacheMode, CallEdge, CallGraphIndex,
    CallGraphMeta, Category, CertInfo, ChecksecResult, CodeLocationHint, CodeSnippetFix, Component,
    ComponentKind, Confidence, CoverageSummary, CveRef, DeepLink, DiffReport, DynamicHints,
    Evidence, ExportedComponent, FileInventoryEntry, Finding, FrameworkKind, Hashes, InputFormat,
    IntentFilter, LineRange, MasvsControlResult, MasvsStatus, NativeLibInfo, NetworkEndpoint,
    PackerDetection, PermissionDecl, RawOutput, Reachability, ReachabilityLevel, Remediation,
    Report, Requirement, SbomComponent, ScoreBreakdown, ScoreDeduction, SecretFinding, Severity,
    SigningInfo, StageHealth, StageStatus, Standards, TaintPath, WebViewBridgeHint, Workdir,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn sample_finding(
    rule_id: &str,
    title: &str,
    severity: Severity,
    confidence: Confidence,
    reach: ReachabilityLevel,
    file: &str,
    line: u32,
) -> Finding {
    let range = LineRange::single(line);
    let id = compute_finding_id(rule_id, file, Some(range), title);
    Finding {
        id,
        rule_id: rule_id.to_string(),
        title: title.to_string(),
        category: Category::Crypto,
        severity,
        confidence,
        summary: "Weak cipher mode used".to_string(),
        impact: "Ciphertext leaks block patterns".to_string(),
        evidence: vec![Evidence {
            file: file.to_string(),
            line_range: Some(range),
            snippet: "Cipher.getInstance(\"AES/ECB/PKCS5Padding\")".to_string(),
            tool: "semgrep".to_string(),
            jadx_link: Some("jadx://com.example.Crypto?line=42".to_string()),
            symbol: Some("encrypt".to_string()),
        }],
        remediation: Remediation {
            summary: "Switch to AES/GCM/NoPadding".to_string(),
            severity_justification: "Predictable ciphertext weakens confidentiality".to_string(),
            code_fix: Some(CodeSnippetFix {
                language: "java".to_string(),
                before: "Cipher.getInstance(\"AES/ECB/PKCS5Padding\")".to_string(),
                after: "Cipher.getInstance(\"AES/GCM/NoPadding\")".to_string(),
            }),
            effort: "low".to_string(),
            references: vec!["https://mas.owasp.org/".to_string()],
        },
        standards: Standards {
            masvs: vec!["MASVS-CRYPTO-1".to_string()],
            mastg: vec!["MASTG-TEST-0014".to_string()],
            cwe: vec!["CWE-327".to_string()],
            cvss_score: Some(6.5),
            cvss_vector: Some("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N".to_string()),
        },
        cves: vec![],
        reachability: Reachability {
            level: reach,
            example_path: vec!["MainActivity.onCreate".to_string()],
            entry_permission: None,
        },
        sources: vec!["tree-sitter".to_string(), "semgrep".to_string()],
        tags: vec!["ecb".to_string(), "crypto".to_string()],
        occurrences: vec![],
        origin: Default::default(),
        origin_reason: String::new(),
    }
}

#[test]
fn deterministic_finding_id_normalizes_paths_and_ranges() {
    let a = compute_finding_id(
        "rule.crypto.ecb",
        "src\\com\\example\\A.java",
        Some(LineRange::new(20, 10)),
        "encrypt",
    );
    let b = compute_finding_id(
        "rule.crypto.ecb",
        "src/com/example/A.java",
        Some(LineRange::new(10, 20)),
        "encrypt",
    );
    let c = compute_finding_id(
        "rule.crypto.ecb",
        "src/com/example/B.java",
        Some(LineRange::new(10, 20)),
        "encrypt",
    );

    assert_eq!(a.len(), 64);
    assert_eq!(a, b);
    assert_ne!(a, c);

    let f = sample_finding(
        "rule.crypto.ecb",
        "ECB in Crypto.java",
        Severity::High,
        Confidence::High,
        ReachabilityLevel::Reachable,
        "com/example/Crypto.java",
        42,
    );
    let from_primary = finding_id_from_primary("rule.crypto.ecb", &f, "ECB in Crypto.java");
    assert_eq!(f.id, from_primary);
}

#[test]
fn deterministic_sort_orders_findings_cves_components_and_stages() {
    let mut findings = vec![
        sample_finding(
            "r1",
            "Low finding",
            Severity::Low,
            Confidence::Confirmed,
            ReachabilityLevel::Reachable,
            "a.java",
            1,
        ),
        sample_finding(
            "r2",
            "High unknown",
            Severity::High,
            Confidence::Confirmed,
            ReachabilityLevel::Unknown,
            "a.java",
            1,
        ),
        sample_finding(
            "r3",
            "High reachable medium",
            Severity::High,
            Confidence::Medium,
            ReachabilityLevel::Reachable,
            "a.java",
            1,
        ),
        sample_finding(
            "r4",
            "High reachable high b",
            Severity::High,
            Confidence::High,
            ReachabilityLevel::Reachable,
            "b.java",
            5,
        ),
        sample_finding(
            "r5",
            "High reachable high a",
            Severity::High,
            Confidence::High,
            ReachabilityLevel::Reachable,
            "a.java",
            10,
        ),
        sample_finding(
            "r6",
            "Critical finding",
            Severity::Critical,
            Confidence::Low,
            ReachabilityLevel::Unreachable,
            "z.java",
            99,
        ),
    ];
    findings[0].sources = vec!["b".to_string(), "a".to_string(), "a".to_string()];
    findings[0].tags = vec!["z".to_string(), "m".to_string(), "m".to_string()];

    sort_findings(&mut findings);

    let titles: Vec<&str> = findings.iter().map(|f| f.title.as_str()).collect();
    assert_eq!(
        titles,
        vec![
            "Critical finding",
            "High reachable high a",
            "High reachable high b",
            "High reachable medium",
            "High unknown",
            "Low finding",
        ]
    );
    assert_eq!(findings[5].sources, vec!["a", "b"]);
    assert_eq!(findings[5].tags, vec!["m", "z"]);

    let now = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).single();
    let Some(ts) = now else {
        panic!("valid fixed timestamp");
    };
    let mut cves = vec![
        CveRef {
            id: "ADVISORY-B".to_string(),
            cvss: Some(9.8),
            epss: Some(0.5),
            kev: false,
            fixed_in: Some("2.0.0".to_string()),
            urls: vec![],
            fetched_at: ts,
            source: "osv".to_string(),
            package: None,
        },
        CveRef {
            id: "ADVISORY-A".to_string(),
            cvss: Some(7.5),
            epss: Some(0.8),
            kev: true,
            fixed_in: None,
            urls: vec![],
            fetched_at: ts,
            source: "nvd".to_string(),
            package: None,
        },
        CveRef {
            id: "ADVISORY-C".to_string(),
            cvss: Some(9.8),
            epss: Some(0.2),
            kev: false,
            fixed_in: None,
            urls: vec![],
            fetched_at: ts,
            source: "ghsa".to_string(),
            package: None,
        },
    ];
    sort_cves(&mut cves);
    let ids: Vec<&str> = cves.iter().map(|c| c.id.as_str()).collect();
    assert_eq!(ids, vec!["ADVISORY-A", "ADVISORY-B", "ADVISORY-C"]);

    let mut comps = vec![
        Component {
            name: "com.example.ZService".to_string(),
            kind: ComponentKind::Service,
            exported: false,
            exported_explicit: true,
            permission: None,
            read_permission: None,
            write_permission: None,
            authorities: vec![],
            grant_uri_permissions: false,
            intent_filters: vec![],
            deep_links: vec![],
        },
        Component {
            name: "com.example.AActivity".to_string(),
            kind: ComponentKind::Activity,
            exported: true,
            exported_explicit: true,
            permission: None,
            read_permission: None,
            write_permission: None,
            authorities: vec![],
            grant_uri_permissions: false,
            intent_filters: vec![],
            deep_links: vec![],
        },
    ];
    sort_components(&mut comps);
    assert_eq!(comps[0].name, "com.example.AActivity");

    let mut health = vec![
        StageHealth {
            stage: "stage1.identify".to_string(),
            status: StageStatus::Degraded,
            message: "apkid missing".to_string(),
            fix_command: Some("starcy tools install apkid".to_string()),
            duration_ms: 12,
            cache_hit: false,
            stderr: Some("apkid not found".to_string()),
        },
        StageHealth {
            stage: "stage0.intake".to_string(),
            status: StageStatus::Ok,
            message: "done".to_string(),
            fix_command: None,
            duration_ms: 5,
            cache_hit: false,
            stderr: None,
        },
    ];
    sort_stage_health(&mut health);
    assert_eq!(health[0].stage, "stage0.intake");
}

#[test]
fn report_and_context_serde_roundtrip() -> TestResult {
    let ts = Utc
        .with_ymd_and_hms(2026, 6, 15, 12, 0, 0)
        .single()
        .ok_or("invalid timestamp")?;

    let deep_link = DeepLink {
        scheme: "https".to_string(),
        host: Some("example.com".to_string()),
        path: Some("/open".to_string()),
        component: "com.example.MainActivity".to_string(),
        auto_verify: true,
    };

    let metadata = AppMetadata {
        package_name: "com.example.app".to_string(),
        app_name: Some("Example".to_string()),
        version_name: Some("1.0.0".to_string()),
        version_code: Some(10),
        min_sdk: Some(24),
        target_sdk: Some(34),
        compile_sdk: Some(34),
        debuggable: false,
        allow_backup: Some(false),
        uses_cleartext_traffic: Some(false),
        network_security_config: Some("@xml/network_security_config".to_string()),
        extract_native_libs: Some(false),
        application_class: Some("com.example.App".to_string()),
        frameworks: vec![FrameworkKind::JavaKotlin, FrameworkKind::Flutter],
        abis: vec!["arm64-v8a".to_string()],
        permissions: vec![PermissionDecl {
            name: "android.permission.INTERNET".to_string(),
            is_definition: false,
            protection_level: None,
            max_sdk_version: None,
        }],
        nsc_summary: None,
        components: vec![Component {
            name: "com.example.MainActivity".to_string(),
            kind: ComponentKind::Activity,
            exported: true,
            exported_explicit: true,
            permission: None,
            read_permission: None,
            write_permission: None,
            authorities: vec![],
            grant_uri_permissions: false,
            intent_filters: vec![IntentFilter {
                actions: vec!["android.intent.action.VIEW".to_string()],
                categories: vec!["android.intent.category.BROWSABLE".to_string()],
                data_schemes: vec!["https".to_string()],
                data_hosts: vec!["example.com".to_string()],
                data_paths: vec!["/open".to_string()],
                data_mime_types: vec![],
                auto_verify: true,
            }],
            deep_links: vec![deep_link.clone()],
        }],
    };

    let hints = DynamicHints {
        schema_version: "1.0".to_string(),
        package_name: "com.example.app".to_string(),
        exported_components: vec![ExportedComponent {
            name: "com.example.MainActivity".to_string(),
            kind: ComponentKind::Activity,
            permission: None,
            read_permission: None,
            write_permission: None,
            authorities: Vec::new(),
            actions: vec!["android.intent.action.VIEW".to_string()],
            deep_links: vec![deep_link.clone()],
            risk_note: Some("Handles browsable deep links".to_string()),
        }],
        deep_links: vec![deep_link],
        webview_js_bridges: vec![WebViewBridgeHint {
            interface_name: "AndroidBridge".to_string(),
            class_name: "com.example.Bridge".to_string(),
            location: Some("com/example/WebActivity.java:30".to_string()),
        }],
        crypto_call_sites: vec![CodeLocationHint {
            class_name: "com.example.Crypto".to_string(),
            method_name: Some("encrypt".to_string()),
            api: "javax.crypto.Cipher.getInstance".to_string(),
            file: Some("com/example/Crypto.java".to_string()),
            line: Some(42),
        }],
        pinning_classes: vec!["com.example.PinningTrustManager".to_string()],
        native_libs: vec!["libapp.so".to_string()],
        interesting_classes: vec!["com.example.AuthManager".to_string()],
    };

    let report = Report {
        schema_version: "1.0".to_string(),
        tool_version: "0.1.0".to_string(),
        scan_started_at: ts,
        scan_finished_at: ts,
        input_file: "sample.apk".to_string(),
        hashes: Hashes {
            sha256: "a".repeat(64),
            sha1: "b".repeat(40),
            md5: "c".repeat(32),
            size_bytes: 12345,
        },
        splits: Vec::new(),
        stage_timings_ms: std::collections::BTreeMap::new(),
        metadata: metadata.clone(),
        signing: SigningInfo {
            verification: starcy_model::SigningVerificationStatus::CryptoVerified,
            v1: false,
            v2: true,
            v3: true,
            v3_1: false,
            v4: false,
            certificates: vec![CertInfo {
                subject: "CN=Example".to_string(),
                issuer: "CN=Example".to_string(),
                sha256_fingerprint: "d".repeat(64),
                sha1_fingerprint: None,
                md5_fingerprint: None,
                key_algorithm: Some("RSA".to_string()),
                key_size: Some(2048),
                signature_algorithm: Some("SHA256withRSA".to_string()),
                valid_from: Some(ts),
                valid_to: Some(ts),
                is_debug_cert: false,
            }],
            warnings: vec![],
            errors: vec![],
        },
        packers: vec![PackerDetection {
            file: "classes.dex".to_string(),
            kind: "compiler".to_string(),
            name: "r8".to_string(),
            source: "apkid".to_string(),
        }],
        findings: vec![sample_finding(
            "rule.crypto.ecb",
            "ECB mode in Crypto.encrypt",
            Severity::High,
            Confidence::High,
            ReachabilityLevel::Reachable,
            "com/example/Crypto.java",
            42,
        )],
        suppressed: Vec::new(),
        stage_health: vec![StageHealth {
            stage: "stage0.intake".to_string(),
            status: StageStatus::Ok,
            message: "ok".to_string(),
            fix_command: None,
            duration_ms: 10,
            cache_hit: false,
            stderr: None,
        }],
        native_libs: vec![NativeLibInfo {
            path: "lib/arm64-v8a/libapp.so".to_string(),
            abi: "arm64-v8a".to_string(),
            name: "libapp.so".to_string(),
            arch: "AArch64".to_string(),
            size_bytes: 1024,
            needed: vec!["libc.so".to_string()],
            soname: Some("libapp.so".to_string()),
            checksec: Some(ChecksecResult {
                relro: "full".to_string(),
                nx: true,
                pie: true,
                stack_canary: true,
                fortify: false,
                stripped: true,
                rpath: false,
                textrel: false,
            }),
            role: None,
            page_size_16k_aligned: None,
            zip_aligned_16k: None,
        }],
        sbom: vec![SbomComponent {
            name: "okhttp".to_string(),
            version: Some("4.12.0".to_string()),
            purl: Some("pkg:maven/com.squareup.okhttp3/okhttp@4.12.0".to_string()),
            ecosystem: Some("maven".to_string()),
            location: Some("META-INF/maven".to_string()),
            licenses: vec!["Apache-2.0".to_string()],
            cve_status: None,
        }],
        endpoints: vec![NetworkEndpoint {
            url: "https://api.example.com/v1".to_string(),
            scheme: Some("https".to_string()),
            host: Some("api.example.com".to_string()),
            file: "com/example/Api.java".to_string(),
            line: Some(12),
            source: "apkleaks".to_string(),
            cleartext: false,
            kind: None,
            abis: Vec::new(),
        }],
        secrets: vec![SecretFinding {
            rule_id: "generic-api-key".to_string(),
            description: "API key".to_string(),
            redacted_match: "abcd****wxyz".to_string(),
            file: "res/values/strings.xml".to_string(),
            line: Some(7),
            source: "gitleaks".to_string(),
            entropy_x100: Some(420),
        }],
        behavior_chains: vec![BehaviorChain {
            crime: "Read SMS and send over network".to_string(),
            confidence: "80%".to_string(),
            score: Some(4),
            permissions: vec!["android.permission.READ_SMS".to_string()],
            api_calls: vec!["SmsManager.getDefault".to_string()],
            locations: vec!["com/example/Sms.java".to_string()],
            stages_passed: Some(4),
            caller: Some("Lcom/example/Sms;->send()V".to_string()),
            capability: Some("SMS / Telephony".to_string()),
        }],
        taint_paths: vec![TaintPath {
            source: "getDeviceId".to_string(),
            sink: "HttpURLConnection.connect".to_string(),
            source_location: Some("com/example/A.java:10".to_string()),
            sink_location: Some("com/example/B.java:20".to_string()),
            steps: vec!["var1".to_string()],
        }],
        call_graph: vec![CallEdge {
            caller: "Lcom/example/MainActivity;->onCreate()V".to_string(),
            callee: "Lcom/example/Crypto;->encrypt()V".to_string(),
        }],
        call_graph_meta: Some(CallGraphMeta {
            total_edges: 10,
            emitted_edges: 1,
            truncated: true,
            truncation_strategy: "security_priority".to_string(),
        }),
        call_graph_index: Some(CallGraphIndex {
            categories: BTreeMap::from([(
                "crypto".to_string(),
                vec![CallEdge {
                    caller: "Lcom/example/MainActivity;->onCreate()V".to_string(),
                    callee: "Lcom/example/Crypto;->encrypt()V".to_string(),
                }],
            )]),
        }),
        cache_mode: CacheMode::AutoClean,
        work_dir: None,
        score: ScoreBreakdown {
            score: 82.5,
            grade: "B".to_string(),
            deductions: vec![ScoreDeduction {
                source: "rule.crypto.ecb".to_string(),
                reason: "Weak cipher mode".to_string(),
                points: 17.5,
            }],
            coverage: Some(CoverageSummary {
                stages_ok: 1,
                stages_degraded: 0,
                stages_skipped: 0,
                stages_failed: 0,
                stage_coverage_pct: 100.0,
                masvs_assessed: 1,
                masvs_total: 1,
                masvs_coverage_pct: 100.0,
                low_confidence: false,
                low_confidence_reason: None,
            }),
            low_confidence: false,
        },
        masvs: vec![MasvsControlResult {
            control_id: "MASVS-CRYPTO-1".to_string(),
            category: "CRYPTO".to_string(),
            title: "Use strong cryptography".to_string(),
            status: MasvsStatus::Fail,
            finding_ids: vec!["id-1".to_string()],
            note: None,
        }],
        dynamic_hints: Some(hints),
    };

    let json_a = serde_json::to_string_pretty(&report)?;
    let decoded: Report = serde_json::from_str(&json_a)?;
    assert_eq!(report, decoded);
    let json_b = serde_json::to_string_pretty(&decoded)?;
    assert_eq!(json_a, json_b);

    let diff = DiffReport {
        baseline_sha256: "1".repeat(64),
        current_sha256: "2".repeat(64),
        baseline_score: 70.0,
        current_score: 82.5,
        new_findings: report.findings.clone(),
        fixed_findings: vec![],
        unchanged_findings: vec![],
    };
    let diff_roundtrip: DiffReport = serde_json::from_str(&serde_json::to_string(&diff)?)?;
    assert_eq!(diff, diff_roundtrip);

    let ctx = AppContext {
        input_path: PathBuf::from("C:\\samples\\app.apk"),
        format: InputFormat::Apk,
        hashes: report.hashes.clone(),
        workdir: PathBuf::from("C:\\work\\scan1"),
        extracted_dir: Some(PathBuf::from("C:\\work\\scan1\\extracted")),
        apktool_dir: None,
        jadx_dir: None,
        inventory: vec![FileInventoryEntry {
            path: "AndroidManifest.xml".to_string(),
            size_bytes: 512,
            compressed_size_bytes: 256,
            is_dir: false,
            sha256: None,
            split: None,
        }],
        metadata,
        splits: Vec::new(),
        split_paths: Vec::new(),
    };
    let ctx_roundtrip: AppContext = serde_json::from_str(&serde_json::to_string(&ctx)?)?;
    assert_eq!(ctx, ctx_roundtrip);

    let workdir = Workdir::new(PathBuf::from("C:\\work\\aapt2"), "aapt2");
    assert_eq!(
        workdir.child("out.txt"),
        PathBuf::from("C:\\work\\aapt2").join("out.txt")
    );

    let raw = RawOutput {
        tool_id: "aapt2".to_string(),
        exit_code: Some(0),
        stdout: "package: name='com.example.app'".to_string(),
        stderr: String::new(),
        output_files: vec![],
        duration_ms: 42,
        cache_hit: false,
    };
    let raw_roundtrip: RawOutput = serde_json::from_str(&serde_json::to_string(&raw)?)?;
    assert_eq!(raw, raw_roundtrip);

    let reqs = vec![
        Requirement::Java { min_major: 17 },
        Requirement::Python {
            min_major: 3,
            min_minor: 10,
        },
        Requirement::Binary {
            name: "aapt2".to_string(),
        },
        Requirement::PythonPackage {
            name: "androguard".to_string(),
        },
        Requirement::Jar {
            name: "apksigner.jar".to_string(),
        },
    ];
    let reqs_roundtrip: Vec<Requirement> = serde_json::from_str(&serde_json::to_string(&reqs)?)?;
    assert_eq!(reqs, reqs_roundtrip);

    assert_eq!(
        serde_json::to_string(&Category::Resilience)?,
        "\"resilience\""
    );
    assert_eq!(CacheMode::default(), CacheMode::AutoClean);
    assert_eq!(
        serde_json::to_string(&CacheMode::CleanCache)?,
        "\"clean_cache\""
    );
    assert_eq!(
        serde_json::to_string(&CacheMode::KeepCache)?,
        "\"keep_cache\""
    );

    Ok(())
}
