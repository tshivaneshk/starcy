//! Golden-file, structural validation, and determinism tests for `starcy-report`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use chrono::{TimeZone, Utc};
use serde_json::Value;
use starcy_model::{
    AppMetadata, Category, ChecksecResult, CodeSnippetFix, Component, ComponentKind, Confidence,
    CveRef, DeepLink, Evidence, Finding, Hashes, IntentFilter, LineRange, MasvsControlResult,
    MasvsStatus, NativeLibInfo, Reachability, ReachabilityLevel, Remediation, Report,
    SbomComponent, ScoreBreakdown, ScoreDeduction, Severity, SigningInfo, StageHealth, StageStatus,
    Standards,
};
use starcy_report::{
    build_dynamic_hints, render_cyclonedx, render_dynamic_hints, render_json, render_sarif,
};

fn sample_report(reversed: bool) -> Report {
    let t_start = Utc
        .with_ymd_and_hms(2026, 1, 15, 10, 0, 0)
        .single()
        .unwrap();
    let t_end = Utc
        .with_ymd_and_hms(2026, 1, 15, 10, 0, 12)
        .single()
        .unwrap();
    let t_fetched = Utc
        .with_ymd_and_hms(2026, 1, 15, 9, 55, 0)
        .single()
        .unwrap();

    let mut finding_crypto = Finding {
        id: "f-crypto-001".to_string(),
        rule_id: "crypto.ecb_mode".to_string(),
        title: "AES/ECB cipher mode in com.example.app.CryptoHelper".to_string(),
        category: Category::Crypto,
        severity: Severity::High,
        confidence: Confidence::High,
        summary: "Deterministic ECB mode leaks plaintext patterns.".to_string(),
        impact: "An attacker observing ciphertext blocks can infer repeated plaintext.".to_string(),
        evidence: vec![Evidence {
            file: "sources/com/example/app/CryptoHelper.java".to_string(),
            line_range: Some(LineRange::new(42, 44)),
            snippet: r#"Cipher.getInstance("AES/ECB/PKCS5Padding")"#.to_string(),
            tool: "semgrep".to_string(),
            jadx_link: Some("jadx://com.example.app.CryptoHelper:42".to_string()),
            symbol: Some("javax.crypto.Cipher.getInstance".to_string()),
        }],
        remediation: Remediation {
            summary: "Switch to AES/GCM/NoPadding with a random 96-bit IV.".to_string(),
            severity_justification: "Weak cipher mode weakens confidentiality.".to_string(),
            code_fix: Some(CodeSnippetFix {
                language: "java".to_string(),
                before: r#"Cipher.getInstance("AES/ECB/PKCS5Padding")"#.to_string(),
                after: r#"Cipher.getInstance("AES/GCM/NoPadding")"#.to_string(),
            }),
            effort: "low".to_string(),
            references: vec![
                "https://mas.owasp.org/MASTG/".to_string(),
                "https://cwe.mitre.org/data/definitions/327.html".to_string(),
            ],
        },
        standards: Standards {
            masvs: vec!["MASVS-CRYPTO-1".to_string()],
            mastg: vec!["MASTG-TEST-0014".to_string()],
            cwe: vec!["CWE-327".to_string()],
            cvss_score: Some(7.4),
            cvss_vector: None,
        },
        cves: Vec::new(),
        reachability: Reachability {
            level: ReachabilityLevel::Reachable,
            example_path: vec![
                "MainActivity.onCreate".to_string(),
                "CryptoHelper.encrypt".to_string(),
            ],
            entry_permission: None,
        },
        sources: vec!["semgrep".to_string(), "jadx".to_string()],
        tags: vec!["crypto".to_string(), "cipher".to_string()],
        occurrences: Vec::new(),
        origin: Default::default(),
        origin_reason: String::new(),
    };

    let mut finding_webview = Finding {
        id: "f-web-002".to_string(),
        rule_id: "webview.js_interface".to_string(),
        title: "WebView exposes JavaScript bridge 'NativeBridge'".to_string(),
        category: Category::Components,
        severity: Severity::Critical,
        confidence: Confidence::Confirmed,
        summary: "addJavascriptInterface exposes native methods to loaded web content.".to_string(),
        impact: "Untrusted pages may invoke privileged app methods.".to_string(),
        evidence: vec![Evidence {
            file: r"sources\com\example\app\WebActivity.java".to_string(),
            line_range: Some(LineRange::new(88, 90)),
            snippet: r#"webView.addJavascriptInterface(new Bridge(), "NativeBridge");"#.to_string(),
            tool: "tree-sitter".to_string(),
            jadx_link: None,
            symbol: Some("com.example.app.WebActivity".to_string()),
        }],
        remediation: Remediation {
            summary: "Restrict WebView navigation and validate origins.".to_string(),
            severity_justification: "Exposed JS bridge on reachable activity.".to_string(),
            code_fix: None,
            effort: "medium".to_string(),
            references: vec!["https://developer.android.com/privacy-and-security/risks/insecure-webview-native-bridges".to_string()],
        },
        standards: Standards {
            masvs: vec!["MASVS-PLATFORM-2".to_string()],
            mastg: vec!["MASTG-TEST-0032".to_string()],
            cwe: vec!["CWE-749".to_string()],
            cvss_score: Some(9.1),
            cvss_vector: None,
        },
        cves: Vec::new(),
        reachability: Reachability {
            level: ReachabilityLevel::PotentiallyReachable,
            example_path: Vec::new(),
            entry_permission: None,
        },
        sources: vec!["tree-sitter".to_string()],
        tags: vec!["webview".to_string(), "js_bridge".to_string()],
        occurrences: Vec::new(),
        origin: Default::default(),
        origin_reason: String::new(),
    };

    let finding_supply = Finding {
        id: "f-dep-003".to_string(),
        rule_id: "supply_chain.advisory".to_string(),
        title: "Vulnerable dependency com.example:netlib 1.2.3".to_string(),
        category: Category::SupplyChain,
        severity: Severity::High,
        confidence: Confidence::High,
        summary: "Advisory reported by live intel feed for bundled library.".to_string(),
        impact: "Known defect in bundled HTTP client library.".to_string(),
        evidence: vec![Evidence {
            file: "META-INF/com.example_netlib.version".to_string(),
            line_range: Some(LineRange::single(1)),
            snippet: "1.2.3".to_string(),
            tool: "osv".to_string(),
            jadx_link: None,
            symbol: None,
        }],
        remediation: Remediation {
            summary: "Upgrade com.example:netlib to 1.2.4 or later.".to_string(),
            severity_justification: "High severity live advisory.".to_string(),
            code_fix: None,
            effort: "low".to_string(),
            references: Vec::new(),
        },
        standards: Standards {
            masvs: vec!["MASVS-CODE-3".to_string()],
            mastg: Vec::new(),
            cwe: vec!["CWE-1104".to_string()],
            cvss_score: Some(8.2),
            cvss_vector: None,
        },
        cves: vec![CveRef {
            id: "SYNTH-ADV-2026-0001".to_string(),
            cvss: Some(8.2),
            epss: Some(0.4512),
            kev: true,
            fixed_in: Some("1.2.4".to_string()),
            urls: vec![
                "https://osv.example/advisory/SYNTH-ADV-2026-0001".to_string(),
                "https://vendor.example/security/0001".to_string(),
            ],
            fetched_at: t_fetched,
            source: "osv".to_string(),
            package: Some("pkg:maven/com.example/netlib@1.2.3".to_string()),
        }],
        reachability: Reachability {
            level: ReachabilityLevel::Reachable,
            example_path: vec!["ApiClient.call".to_string()],
            entry_permission: None,
        },
        sources: vec!["osv".to_string()],
        tags: vec!["pinning".to_string(), "ssl".to_string()],
        occurrences: Vec::new(),
        origin: Default::default(),
        origin_reason: String::new(),
    };

    if reversed {
        finding_crypto.sources.reverse();
        finding_crypto.tags.reverse();
        finding_crypto.remediation.references.reverse();
        finding_webview.tags.reverse();
    }

    let mut findings = vec![finding_crypto, finding_webview, finding_supply];
    let mut components = vec![
        Component {
            name: "com.example.app.WebActivity".to_string(),
            kind: ComponentKind::Activity,
            exported: true,
            exported_explicit: true,
            permission: None,
            read_permission: None,
            write_permission: None,
            authorities: Vec::new(),
            grant_uri_permissions: false,
            intent_filters: vec![IntentFilter {
                actions: vec!["android.intent.action.VIEW".to_string()],
                categories: vec!["android.intent.category.DEFAULT".to_string()],
                data_schemes: vec!["myapp".to_string()],
                data_hosts: vec!["open".to_string()],
                data_paths: vec!["/web".to_string()],
                data_mime_types: Vec::new(),
                auto_verify: true,
            }],
            deep_links: vec![DeepLink {
                scheme: "myapp".to_string(),
                host: Some("open".to_string()),
                path: Some("/web".to_string()),
                component: "com.example.app.WebActivity".to_string(),
                auto_verify: true,
            }],
        },
        Component {
            name: "com.example.app.InternalService".to_string(),
            kind: ComponentKind::Service,
            exported: false,
            exported_explicit: true,
            permission: None,
            read_permission: None,
            write_permission: None,
            authorities: Vec::new(),
            grant_uri_permissions: false,
            intent_filters: Vec::new(),
            deep_links: Vec::new(),
        },
    ];

    let mut sbom = vec![
        SbomComponent {
            name: "netlib".to_string(),
            version: Some("1.2.3".to_string()),
            purl: Some("pkg:maven/com.example/netlib@1.2.3".to_string()),
            ecosystem: Some("maven".to_string()),
            location: Some("META-INF/com.example_netlib.version".to_string()),
            licenses: vec!["Apache-2.0".to_string()],
            cve_status: None,
        },
        SbomComponent {
            name: "core-util".to_string(),
            version: Some("2.0.0".to_string()),
            purl: Some("pkg:maven/org.sample/core-util@2.0.0".to_string()),
            ecosystem: Some("maven".to_string()),
            location: Some("META-INF/org.sample_core-util.version".to_string()),
            licenses: vec!["MIT".to_string()],
            cve_status: None,
        },
    ];

    let mut native_libs = vec![NativeLibInfo {
        path: "lib/arm64-v8a/libcrypto_app.so".to_string(),
        abi: "arm64-v8a".to_string(),
        name: "libcrypto_app.so".to_string(),
        arch: "AArch64".to_string(),
        size_bytes: 65536,
        needed: vec!["libc.so".to_string(), "liblog.so".to_string()],
        soname: Some("libcrypto_app.so".to_string()),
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

    if reversed {
        findings.reverse();
        components.reverse();
        sbom.reverse();
        native_libs[0].needed.reverse();
    }

    Report {
        schema_version: "1.0".to_string(),
        tool_version: "0.1.0".to_string(),
        scan_started_at: t_start,
        scan_finished_at: t_end,
        input_file: "sample.apk".to_string(),
        hashes: Hashes {
            sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
            sha1: "0123456789abcdef0123456789abcdef01234567".to_string(),
            md5: "0123456789abcdef0123456789abcdef".to_string(),
            size_bytes: 1_048_576,
        },
        splits: Vec::new(),
        stage_timings_ms: std::collections::BTreeMap::new(),
        metadata: AppMetadata {
            package_name: "com.example.app".to_string(),
            app_name: Some("Example App".to_string()),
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
            application_class: Some("com.example.app.MyApp".to_string()),
            frameworks: Vec::new(),
            abis: vec!["arm64-v8a".to_string()],
            permissions: Vec::new(),
            components,
            nsc_summary: None,
        },
        signing: SigningInfo {
            verification: starcy_model::SigningVerificationStatus::CryptoVerified,
            v2: true,
            ..SigningInfo::default()
        },
        packers: Vec::new(),
        findings,
        stage_health: vec![StageHealth {
            stage: "stage0.intake".to_string(),
            status: StageStatus::Ok,
            message: "ok".to_string(),
            fix_command: None,
            duration_ms: 12,
            cache_hit: false,
            stderr: None,
        }],
        native_libs,
        suppressed: Vec::new(),
        sbom,
        endpoints: Vec::new(),
        secrets: Vec::new(),
        behavior_chains: Vec::new(),
        taint_paths: Vec::new(),
        call_graph: Vec::new(),
        call_graph_meta: None,
        call_graph_index: None,
        cache_mode: starcy_model::CacheMode::AutoClean,
        work_dir: None,
        score: ScoreBreakdown {
            score: 64.0,
            grade: "D".to_string(),
            deductions: vec![ScoreDeduction {
                source: "f-web-002".to_string(),
                reason: "critical webview bridge".to_string(),
                points: 20.0,
            }],
            coverage: None,
            low_confidence: false,
        },
        masvs: vec![MasvsControlResult {
            control_id: "MASVS-CRYPTO-1".to_string(),
            category: "CRYPTO".to_string(),
            title: "Use strong cryptography".to_string(),
            status: MasvsStatus::Fail,
            finding_ids: vec!["f-crypto-001".to_string()],
            note: None,
        }],
        dynamic_hints: None,
    }
}

#[test]
fn golden_report_json_matches_snapshot() {
    let report = sample_report(false);
    let rendered = render_json(&report).expect("render_json should succeed");
    let golden_path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/golden/report.golden.json"
    );
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        if let Some(parent) = std::path::Path::new(golden_path).parent() {
            std::fs::create_dir_all(parent).expect("create golden dir");
        }
        std::fs::write(golden_path, &rendered).expect("write golden file");
    }
    let expected = std::fs::read_to_string(golden_path)
        .expect("golden file tests/golden/report.golden.json must exist")
        .replace("\r\n", "\n");
    assert_eq!(rendered.replace("\r\n", "\n"), expected);
}

#[test]
fn sarif_structural_validation() {
    let report = sample_report(false);
    let json = render_sarif(&report).expect("render_sarif should succeed");
    let doc: Value = serde_json::from_str(&json).expect("valid sarif json");

    assert_eq!(
        doc["$schema"].as_str(),
        Some("https://json.schemastore.org/sarif-2.1.0.json")
    );
    assert_eq!(doc["version"].as_str(), Some("2.1.0"));

    let run = &doc["runs"][0];
    assert_eq!(run["tool"]["driver"]["name"].as_str(), Some("Starcy"));
    let rules = run["tool"]["driver"]["rules"]
        .as_array()
        .expect("rules array");
    assert_eq!(rules.len(), 3);

    let results = run["results"].as_array().expect("results array");
    assert_eq!(results.len(), 3);

    // Highest severity (Critical webview) must sort first.
    let first = &results[0];
    assert_eq!(first["ruleId"].as_str(), Some("webview.js_interface"));
    assert_eq!(first["level"].as_str(), Some("error"));
    assert!(first["message"]["text"]
        .as_str()
        .unwrap()
        .contains("NativeBridge"));

    let loc = &first["locations"][0]["physicalLocation"];
    assert_eq!(
        loc["artifactLocation"]["uri"].as_str(),
        Some("sources/com/example/app/WebActivity.java")
    );
    assert_eq!(loc["region"]["startLine"].as_u64(), Some(88));
    assert_eq!(loc["region"]["endLine"].as_u64(), Some(90));

    let props = &first["properties"];
    for key in [
        "severity",
        "confidence",
        "reachability",
        "cwe",
        "masvs",
        "cves",
        "sources",
        "remediation",
    ] {
        assert!(props.get(key).is_some(), "missing SARIF property '{key}'");
    }
}

#[test]
fn cyclonedx_structural_validation() {
    let report = sample_report(false);
    let json = render_cyclonedx(&report).expect("render_cyclonedx should succeed");
    let doc: Value = serde_json::from_str(&json).expect("valid cyclonedx json");

    assert_eq!(doc["bomFormat"].as_str(), Some("CycloneDX"));
    assert_eq!(doc["specVersion"].as_str(), Some("1.5"));
    assert!(doc["metadata"]["component"]["name"].as_str().is_some());

    let components = doc["components"].as_array().expect("components array");
    assert_eq!(components.len(), 2);
    let netlib = components
        .iter()
        .find(|c| c["name"].as_str() == Some("netlib"))
        .expect("netlib component");
    assert_eq!(netlib["group"].as_str(), Some("com.example"));
    assert_eq!(netlib["version"].as_str(), Some("1.2.3"));
    assert_eq!(
        netlib["purl"].as_str(),
        Some("pkg:maven/com.example/netlib@1.2.3")
    );
    assert_eq!(
        netlib["licenses"][0]["license"]["id"].as_str(),
        Some("Apache-2.0")
    );

    let vulns = doc["vulnerabilities"]
        .as_array()
        .expect("vulnerabilities array");
    assert_eq!(vulns.len(), 1);
    let v = &vulns[0];
    assert_eq!(v["id"].as_str(), Some("SYNTH-ADV-2026-0001"));
    assert_eq!(
        v["ratings"][0]["score"]
            .as_f64()
            .map(|x| (x * 10.0).round()),
        Some(82.0)
    );
    assert_eq!(v["ratings"][0]["severity"].as_str(), Some("high"));
    assert_eq!(
        v["affects"][0]["ref"].as_str(),
        Some("pkg:maven/com.example/netlib@1.2.3")
    );
    assert_eq!(v["analysis"]["state"].as_str(), Some("exploitable"));
    assert_eq!(
        v["recommendation"].as_str(),
        Some("Upgrade to version 1.2.4")
    );
}

#[test]
fn dynamic_hints_structural_validation() {
    let report = sample_report(false);
    let hints = build_dynamic_hints(&report);

    assert_eq!(hints.package_name, "com.example.app");
    assert_eq!(hints.exported_components.len(), 1);
    assert_eq!(
        hints.exported_components[0].name,
        "com.example.app.WebActivity"
    );
    assert_eq!(hints.deep_links.len(), 1);
    assert_eq!(hints.deep_links[0].scheme, "myapp");
    assert_eq!(hints.webview_js_bridges.len(), 1);
    assert_eq!(hints.webview_js_bridges[0].interface_name, "NativeBridge");
    assert_eq!(hints.crypto_call_sites.len(), 1);
    assert_eq!(
        hints.crypto_call_sites[0].class_name,
        "javax.crypto.Cipher.getInstance"
    );
    assert!(hints.pinning_classes.is_empty());
    assert_eq!(hints.native_libs, vec!["libcrypto_app.so".to_string()]);
    assert!(hints
        .interesting_classes
        .contains(&"com.example.app.MyApp".to_string()));
    assert!(hints
        .interesting_classes
        .contains(&"com.example.app.WebActivity".to_string()));
}

#[test]
fn all_formats_are_deterministic() {
    let a = sample_report(false);
    let b = sample_report(true);

    assert_eq!(
        render_json(&a).expect("json a"),
        render_json(&b).expect("json b")
    );
    assert_eq!(
        render_sarif(&a).expect("sarif a"),
        render_sarif(&b).expect("sarif b")
    );
    assert_eq!(
        render_cyclonedx(&a).expect("cdx a"),
        render_cyclonedx(&b).expect("cdx b")
    );
    assert_eq!(
        render_dynamic_hints(&a).expect("hints a"),
        render_dynamic_hints(&b).expect("hints b")
    );
}
