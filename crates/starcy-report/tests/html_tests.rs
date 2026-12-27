use chrono::{TimeZone, Utc};
use starcy_model::{
    AppMetadata, BehaviorChain, CallEdge, Category, ChecksecResult, CodeSnippetFix, Component,
    ComponentKind, Confidence, CveRef, DeepLink, DiffReport, Evidence, Finding, FrameworkKind,
    Hashes, IntentFilter, LineRange, MasvsControlResult, MasvsStatus, NativeLibInfo,
    NetworkEndpoint, PackerDetection, PermissionDecl, Reachability, ReachabilityLevel, Remediation,
    Report, SbomComponent, ScoreBreakdown, ScoreDeduction, SecretFinding, Severity, SigningInfo,
    StageHealth, StageStatus, Standards, TaintPath,
};
use starcy_report::{export_pdf_via_browser, render_html, render_html_with_diff};

fn sample_report() -> Result<Report, &'static str> {
    let started = Utc
        .with_ymd_and_hms(2026, 5, 1, 10, 0, 0)
        .single()
        .ok_or("invalid start timestamp")?;
    let finished = Utc
        .with_ymd_and_hms(2026, 5, 1, 10, 0, 42)
        .single()
        .ok_or("invalid finish timestamp")?;

    Ok(Report {
        schema_version: "1.0".to_string(),
        tool_version: "0.1.0".to_string(),
        scan_started_at: started,
        scan_finished_at: finished,
        input_file: "sample.apk".to_string(),
        hashes: Hashes {
            sha256: "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90".to_string(),
            sha1: "0123456789abcdef0123456789abcdef01234567".to_string(),
            md5: "0123456789abcdef0123456789abcdef".to_string(),
            size_bytes: 1_234_567,
        },
        splits: Vec::new(),
        stage_timings_ms: std::collections::BTreeMap::new(),
        metadata: AppMetadata {
            package_name: "com.example.bank".to_string(),
            app_name: Some("Example Bank".to_string()),
            version_name: Some("2.4.1".to_string()),
            version_code: Some(20401),
            min_sdk: Some(24),
            target_sdk: Some(34),
            compile_sdk: Some(34),
            debuggable: false,
            allow_backup: Some(false),
            uses_cleartext_traffic: Some(true),
            network_security_config: Some("@xml/network_security_config".to_string()),
            extract_native_libs: Some(false),
            application_class: Some("com.example.bank.App".to_string()),
            frameworks: vec![FrameworkKind::JavaKotlin],
            abis: vec!["arm64-v8a".to_string()],
            permissions: vec![
                PermissionDecl {
                    name: "android.permission.INTERNET".to_string(),
                    is_definition: false,
                    protection_level: Some("normal".to_string()),
                    max_sdk_version: None,
                },
                PermissionDecl {
                    name: "android.permission.CAMERA".to_string(),
                    is_definition: false,
                    protection_level: Some("dangerous".to_string()),
                    max_sdk_version: None,
                },
            ],
            nsc_summary: None,
            components: vec![Component {
                name: "com.example.bank.DeepLinkActivity".to_string(),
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
                    categories: vec!["android.intent.category.BROWSABLE".to_string()],
                    data_schemes: vec!["bankapp".to_string()],
                    data_hosts: vec!["pay".to_string()],
                    data_paths: vec!["/transfer".to_string()],
                    data_mime_types: Vec::new(),
                    auto_verify: false,
                }],
                deep_links: vec![DeepLink {
                    scheme: "bankapp".to_string(),
                    host: Some("pay".to_string()),
                    path: Some("/transfer".to_string()),
                    component: "com.example.bank.DeepLinkActivity".to_string(),
                    auto_verify: false,
                }],
            }],
        },
        signing: SigningInfo {
            verification: starcy_model::SigningVerificationStatus::CryptoVerified,
            v1: false,
            v2: true,
            v3: true,
            v3_1: false,
            v4: false,
            certificates: Vec::new(),
            warnings: Vec::new(),
            errors: Vec::new(),
        },
        packers: vec![PackerDetection {
            file: "classes.dex".to_string(),
            kind: "obfuscator".to_string(),
            name: "R8".to_string(),
            source: "apkid".to_string(),
        }],
        suppressed: Vec::new(),
        findings: vec![Finding {
            id: "f-001".to_string(),
            rule_id: "net.cleartext".to_string(),
            title: "Cleartext HTTP endpoint in ApiClient".to_string(),
            category: Category::Network,
            severity: Severity::High,
            confidence: Confidence::Confirmed,
            summary: "Application sends traffic over unencrypted HTTP.".to_string(),
            impact: "Network attackers can intercept or modify traffic.".to_string(),
            evidence: vec![Evidence {
                file: "sources/com/example/bank/ApiClient.java".to_string(),
                line_range: Some(LineRange::new(42, 44)),
                snippet: "String url = \"http://api.example.com/v1\";\nopen(url);".to_string(),
                tool: "semgrep".to_string(),
                jadx_link: None,
                symbol: Some("com.example.bank.ApiClient".to_string()),
            }],
            remediation: Remediation {
                summary: "Enforce HTTPS and disable cleartext traffic.".to_string(),
                severity_justification: "Interceptable API requests on untrusted networks."
                    .to_string(),
                code_fix: Some(CodeSnippetFix {
                    language: "java".to_string(),
                    before: "String url = \"http://api.example.com/v1\";".to_string(),
                    after: "String url = \"https://api.example.com/v1\";".to_string(),
                }),
                effort: "low".to_string(),
                references: vec!["https://mas.owasp.org/MASVS/".to_string()],
            },
            standards: Standards {
                masvs: vec!["MASVS-NETWORK-1".to_string()],
                mastg: vec!["MASTG-TEST-0019".to_string()],
                cwe: vec!["CWE-319".to_string()],
                cvss_score: Some(7.4),
                cvss_vector: None,
            },
            cves: vec![CveRef {
                id: "OSV-TEST-0001".to_string(),
                cvss: Some(7.5),
                epss: Some(0.42),
                kev: true,
                fixed_in: Some("4.12.0".to_string()),
                urls: Vec::new(),
                fetched_at: finished,
                source: "osv".to_string(),
                package: Some("okhttp".to_string()),
            }],
            reachability: Reachability {
                level: ReachabilityLevel::Reachable,
                example_path: vec!["DeepLinkActivity.onCreate".to_string()],
                entry_permission: None,
            },
            sources: vec!["semgrep".to_string(), "mobsfscan".to_string()],
            tags: vec!["network".to_string(), "pinning".to_string()],
            occurrences: Vec::new(),
            origin: Default::default(),
            origin_reason: String::new(),
        }],
        stage_health: vec![StageHealth {
            stage: "stage1.manifest".to_string(),
            status: StageStatus::Ok,
            message: "parsed successfully".to_string(),
            fix_command: None,
            duration_ms: 120,
            cache_hit: false,
            stderr: None,
        }],
        native_libs: vec![NativeLibInfo {
            path: "lib/arm64-v8a/libcrypto.so".to_string(),
            abi: "arm64-v8a".to_string(),
            name: "libcrypto.so".to_string(),
            arch: "AArch64".to_string(),
            size_bytes: 512_000,
            needed: vec!["libc.so".to_string()],
            soname: Some("libcrypto.so".to_string()),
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
        }],
        sbom: vec![SbomComponent {
            name: "okhttp".to_string(),
            version: Some("4.10.0".to_string()),
            purl: Some("pkg:maven/com.squareup.okhttp3/okhttp@4.10.0".to_string()),
            ecosystem: Some("maven".to_string()),
            location: Some("META-INF/maven".to_string()),
            licenses: vec!["Apache-2.0".to_string()],
            cve_status: None,
        }],
        endpoints: vec![NetworkEndpoint {
            url: "http://api.example.com/v1".to_string(),
            scheme: Some("http".to_string()),
            host: Some("api.example.com".to_string()),
            file: "ApiClient.java".to_string(),
            line: Some(42),
            source: "apkleaks".to_string(),
            cleartext: true,
            kind: None,
            abis: Vec::new(),
        }],
        secrets: vec![SecretFinding {
            rule_id: "generic-api-key".to_string(),
            description: "API Key".to_string(),
            redacted_match: "AIza****90AB".to_string(),
            file: "strings.xml".to_string(),
            line: Some(12),
            source: "gitleaks".to_string(),
            entropy_x100: Some(430),
        }],
        behavior_chains: vec![BehaviorChain {
            crime: "Read device ID and send over network".to_string(),
            confidence: "80%".to_string(),
            score: Some(80),
            permissions: vec!["android.permission.INTERNET".to_string()],
            api_calls: vec!["getDeviceId".to_string(), "openConnection".to_string()],
            locations: vec!["com.example.bank.Tracker".to_string()],
            stages_passed: Some(4),
            caller: Some("Lcom/example/bank/Tracker;->run()V".to_string()),
            capability: Some("Device identifiers".to_string()),
        }],
        taint_paths: vec![TaintPath {
            source: "Intent.getStringExtra".to_string(),
            sink: "WebView.loadUrl".to_string(),
            source_location: Some("DeepLinkActivity:20".to_string()),
            sink_location: Some("DeepLinkActivity:38".to_string()),
            steps: vec!["Uri.parse".to_string()],
        }],
        call_graph: vec![CallEdge {
            caller: "DeepLinkActivity.onCreate".to_string(),
            callee: "ApiClient.fetch".to_string(),
        }],
        call_graph_meta: None,
        call_graph_index: None,
        cache_mode: starcy_model::CacheMode::AutoClean,
        work_dir: None,
        score: ScoreBreakdown {
            score: 72.0,
            grade: "C".to_string(),
            deductions: vec![ScoreDeduction {
                source: "f-001".to_string(),
                reason: "Cleartext HTTP endpoint".to_string(),
                points: 28.0,
            }],
            coverage: None,
            low_confidence: false,
        },
        masvs: vec![MasvsControlResult {
            control_id: "MASVS-NETWORK-1".to_string(),
            category: "NETWORK".to_string(),
            title: "Secure network communications".to_string(),
            status: MasvsStatus::Fail,
            finding_ids: vec!["f-001".to_string()],
            note: Some("Cleartext endpoint detected".to_string()),
        }],
        dynamic_hints: None,
    })
}

#[test]
fn report_js_reads_session_token_from_location_hash() -> Result<(), Box<dyn std::error::Error>> {
    let report = sample_report()?;
    let html = render_html(&report)?;
    assert!(
        html.contains("location.hash"),
        "report JS must read session token from location.hash"
    );
    assert!(
        html.contains("sessionStorage"),
        "report JS must persist session token in sessionStorage"
    );
    assert!(
        !html.contains(r#"querySelector('meta[name="starcy-session"]')"#),
        "report JS must not rely on injected meta[name=\"starcy-session\"]"
    );
    Ok(())
}

#[test]
fn hostile_xss_payloads_are_strictly_escaped() -> Result<(), Box<dyn std::error::Error>> {
    let mut report = sample_report()?;
    let img_xss = "<img src=x onerror=alert(1)>";
    let script_breakout = "</script><script>alert(1)</script>";

    report.metadata.components[0].name = format!("com.evil.{img_xss}.{script_breakout}");
    report.endpoints[0].url = format!("https://evil.example/{img_xss}?q={script_breakout}");
    report.secrets[0].description = format!("Secret {img_xss} {script_breakout}");
    report.findings[0].title = format!("Title {img_xss} {script_breakout}");
    report.findings[0].evidence[0].snippet =
        format!("String s = \"{img_xss}\";\n// {script_breakout}\u{2028}\u{2029}");

    let html = render_html(&report)?;

    // Zero raw unescaped payloads anywhere in HTML or embedded JSON.
    assert!(
        !html.contains(img_xss),
        "raw <img> XSS payload leaked into HTML"
    );
    assert!(
        !html.contains(script_breakout),
        "raw </script> breakout payload leaked into HTML"
    );
    assert!(
        !html.contains("<script>alert(1)"),
        "unescaped injected <script> tag found"
    );
    assert!(
        !html.contains('\u{2028}') && !html.contains('\u{2029}'),
        "raw JS line/paragraph separator leaked into HTML"
    );

    // Confirm escaped representation IS present.
    assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;"));
    assert!(html.contains("\\u003c/script\\u003e\\u003cscript\\u003ealert(1)\\u003c/script\\u003e"));
    Ok(())
}

#[test]
fn report_is_offline_self_contained_with_strict_csp() -> Result<(), Box<dyn std::error::Error>> {
    let html = render_html(&sample_report()?)?;

    assert!(html.contains(
        "http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; font-src data:; connect-src 'self'\""
    ));

    // Ensure zero external script, link, or @import references.
    let lower = html.to_lowercase();
    assert!(!lower.contains("<script src=\"http://"));
    assert!(!lower.contains("<script src=\"https://"));
    assert!(!lower.contains("<link href=\"http://"));
    assert!(!lower.contains("<link href=\"https://"));
    assert!(!lower.contains("<link rel=\"stylesheet\""));
    assert!(!lower.contains("@import url("));
    assert!(!lower.contains("@import \"http"));

    // Inline JS must never use unsafe DOM injection sinks.
    assert!(!html.contains(".innerHTML"));
    assert!(!html.contains(".outerHTML"));
    assert!(!html.contains("insertAdjacentHTML"));
    assert!(!html.contains("document.write("));
    Ok(())
}

#[test]
fn all_13_sections_design_tokens_and_accessibility_landmarks_present(
) -> Result<(), Box<dyn std::error::Error>> {
    let report = sample_report()?;
    let diff = DiffReport {
        baseline_sha256: "0000000000000000".to_string(),
        current_sha256: report.hashes.sha256.clone(),
        baseline_score: 65.0,
        current_score: 72.0,
        new_findings: Vec::new(),
        fixed_findings: vec![report.findings[0].clone()],
        unchanged_findings: Vec::new(),
    };

    let html = render_html_with_diff(&report, Some(&diff))?;

    // 13 sections / landmarks
    for id in [
        "class=\"app-header\"",
        "id=\"sec-summary\"",
        "id=\"sec-findings\"",
        "id=\"sec-attack-surface\"",
        "id=\"sec-sbom\"",
        "id=\"sec-permissions\"",
        "id=\"sec-network-secrets\"",
        "id=\"sec-native\"",
        "id=\"sec-behavior\"",
        "id=\"sec-code-intel\"",
        "id=\"sec-masvs\"",
        "id=\"sec-health\"",
        "id=\"sec-diff\"",
    ] {
        assert!(html.contains(id), "missing required section marker: {id}");
    }

    // Exact design tokens
    for token in [
        "#0B0F14", "#121821", "#18212D", "#243041", "#E6EDF3", "#8B98A9", "#5B8CFF", "#FF4D6D",
        "#FF8A3D", "#F5C542", "#4CC9F0",
    ] {
        assert!(html.contains(token), "missing design token: {token}");
    }

    // Theme toggle, print CSS, reduced motion, JADX deep link, dialog, diff content
    assert!(html.contains("id=\"theme-toggle\""));
    assert!(html.contains("prefers-color-scheme: light"));
    assert!(html.contains("prefers-reduced-motion: reduce"));
    assert!(html.contains("@media print"));
    assert!(html.contains("/browse?file="));
    assert!(html.contains("View in File"));
    assert!(html.contains("id=\"code-modal\""));
    assert!(html.contains("aria-label=\"Findings filters\""));
    assert!(html.contains("data-has-diff=\"true\""));
    assert!(html.contains("+7.0 pts"));
    Ok(())
}

#[test]
fn pdf_export_fails_gracefully_for_missing_input() {
    let err = export_pdf_via_browser(
        std::path::Path::new("does_not_exist_report.html"),
        std::path::Path::new("does_not_exist_report.pdf"),
    );
    assert!(err.is_err());
}

#[test]
fn wp3_origin_filters_sdk_rollup_and_suppressed_audit_table(
) -> Result<(), Box<dyn std::error::Error>> {
    let mut report = sample_report()?;
    report.findings[0].origin = starcy_model::Origin::Library {
        name: "Firebase".to_string(),
        version: Some("22.3.0".to_string()),
    };
    report.suppressed.push(starcy_model::SuppressedFinding {
        rule_id: "quark.behavior-chain".to_string(),
        title: "Partial NFC match".to_string(),
        original_severity: Severity::High,
        reason: "Quark partial match (1/5 stages, <80% confidence)".to_string(),
        applies_to: "quark.behavior-chain".to_string(),
        location: Some("classes.dex".to_string()),
        source: Some("quark".to_string()),
    });
    let html = render_html(&report)?;
    assert!(html.contains("class=\"flt-origin\""));
    assert!(html.contains("Library Findings Rollup"));
    assert!(html.contains("Firebase 22.3.0"));
    assert!(html.contains("id=\"suppressed-audit\""));
    assert!(html.contains("Suppressed (1)"));
    assert!(html.contains("Partial NFC match"));
    assert!(html.contains("Exported Components Table"));
    assert!(html.contains("Verify (adb)"));
    assert!(html.contains("adb shell am start -n"));
    assert!(html.contains("id=\"posture-by-area\""));
    assert!(html.contains("id=\"positive-controls\""));
    assert!(html.contains("id=\"triage-queue\""));
    Ok(())
}
