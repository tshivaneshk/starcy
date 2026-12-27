//! Stage 4 (Correlate) and Stage 5 (Intel) integration tests for `starcy-core`.

use std::io::Write;
use std::path::Path;

use chrono::{TimeZone, Utc};
use starcy_core::{run_stage0_stage1, ScanOptions, StarcyConfig};
use starcy_correlate::correlate_and_enrich_reachability;
use starcy_intel::{IntelCache, IntelClients, IntelEndpoints, IntelEngine};
use starcy_model::{
    CallEdge, Category, ComponentKind, Confidence, CveRef, Evidence, ExportedComponent, Finding,
    LineRange, Reachability, ReachabilityLevel, Remediation, SbomComponent, Severity, StageStatus,
    Standards,
};
use starcy_toolmgr::{DiscoveryConfig, ToolManager, ToolsLockfile};
use tempfile::TempDir;
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

fn build_synthetic_apk(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let file = std::fs::File::create(path)?;
    let mut zip = ZipWriter::new(file);
    let opts = SimpleFileOptions::default();

    let manifest = r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.stage45"
    android:versionCode="1"
    android:versionName="1.0.0">
    <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="33" />
    <application android:label="Stage45Demo" android:debuggable="true">
        <activity android:name="com.example.stage45.MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
    </application>
</manifest>"#;

    zip.start_file("AndroidManifest.xml", opts)?;
    zip.write_all(manifest.as_bytes())?;
    zip.start_file("classes.dex", opts)?;
    zip.write_all(b"dex\n035\0stub")?;
    zip.finish()?;
    Ok(())
}

fn make_finding(
    rule_id: &str,
    title: &str,
    tool: &str,
    file: &str,
    line: u32,
    symbol: Option<&str>,
    cwe: &[&str],
) -> Finding {
    Finding {
        id: String::new(),
        rule_id: rule_id.to_string(),
        title: title.to_string(),
        category: Category::Crypto,
        severity: Severity::High,
        confidence: Confidence::Medium,
        summary: format!("{title} detected by {tool}"),
        impact: "Attacker may compromise sensitive data.".to_string(),
        evidence: vec![Evidence {
            file: file.to_string(),
            line_range: Some(LineRange::single(line)),
            snippet: format!("sample code at {file}:{line}"),
            tool: tool.to_string(),
            jadx_link: None,
            symbol: symbol.map(ToString::to_string),
        }],
        remediation: Remediation {
            summary: "Use a secure alternative.".to_string(),
            ..Remediation::default()
        },
        standards: Standards {
            cwe: cwe.iter().map(|s| (*s).to_string()).collect(),
            ..Standards::default()
        },
        cves: Vec::new(),
        reachability: Reachability::default(),
        sources: vec![tool.to_string()],
        tags: vec![format!("src-{tool}")],
        occurrences: Vec::new(),
        origin: Default::default(),
        origin_reason: String::new(),
    }
}

#[test]
fn stage4_three_tool_dedup_and_reachability() {
    let f1 = make_finding(
        "semgrep.weak-cipher",
        "Weak cipher ECB mode",
        "semgrep",
        "src/com/example/CryptoHelper.java",
        42,
        Some("Lcom/example/CryptoHelper;->encrypt()V"),
        &["CWE-327"],
    );
    let f2 = make_finding(
        "starcy.crypto-ecb",
        "Insecure ECB cipher usage",
        "starcy-native",
        "src/com/example/CryptoHelper.java",
        42,
        Some("Lcom/example/CryptoHelper;->encrypt()V"),
        &["CWE-327"],
    );
    let f3 = make_finding(
        "quark.ecb-mode",
        "ECB mode detected",
        "quark",
        "src/com/example/CryptoHelper.java",
        42,
        Some("Lcom/example/CryptoHelper;->encrypt()V"),
        &["CWE-327"],
    );

    let mut dead_finding = make_finding(
        "osv.sample-advisory",
        "Sample advisory in unused library",
        "osv-scanner",
        "META-INF/unused.pom",
        1,
        Some("Lorg/unused/DeadLib;->parse()V"),
        &["CWE-1395"],
    );
    dead_finding.category = Category::SupplyChain;
    dead_finding.cves.push(CveRef {
        id: "GHSA-0000-0000-0001".to_string(),
        cvss: None,
        epss: None,
        kev: false,
        fixed_in: None,
        urls: Vec::new(),
        fetched_at: Utc.timestamp_opt(0, 0).single().unwrap_or_else(Utc::now),
        source: "osv".to_string(),
        package: Some("org.unused:deadlib".to_string()),
    });

    let sbom = vec![SbomComponent {
        name: "org.unused:deadlib".to_string(),
        version: Some("0.0.1".to_string()),
        purl: None,
        ecosystem: Some("Maven".to_string()),
        location: None,
        licenses: Vec::new(),
        cve_status: None,
    }];
    let exported = vec![ExportedComponent {
        name: "com.example.MainActivity".to_string(),
        kind: ComponentKind::Activity,
        permission: None,
        read_permission: None,
        write_permission: None,
        authorities: Vec::new(),
        actions: vec!["android.intent.action.MAIN".to_string()],
        deep_links: Vec::new(),
        risk_note: None,
    }];
    let call_graph = vec![
        CallEdge {
            caller: "Lcom/example/MainActivity;->onCreate()V".to_string(),
            callee: "Lcom/example/CryptoHelper;->encrypt()V".to_string(),
        },
        CallEdge {
            caller: "Lorg/unused/DeadLib;->parse()V".to_string(),
            callee: "Lorg/other/NoopHelper;->nop()V".to_string(),
        },
    ];

    let correlated = correlate_and_enrich_reachability(
        vec![f1, f2, f3, dead_finding],
        &sbom,
        &exported,
        &call_graph,
    );

    assert_eq!(
        correlated.len(),
        2,
        "3 duplicate crypto findings must merge into 1, leaving 2 total"
    );

    let crypto = correlated
        .iter()
        .find(|f| f.category == Category::Crypto)
        .ok_or("missing crypto finding");
    assert!(crypto.is_ok());
    if let Ok(c) = crypto {
        assert_eq!(c.sources.len(), 3);
        assert!(c.sources.contains(&"semgrep".to_string()));
        assert!(c.sources.contains(&"starcy-native".to_string()));
        assert!(c.sources.contains(&"quark".to_string()));
        assert_eq!(c.confidence, Confidence::Confirmed);
        assert_eq!(c.reachability.level, ReachabilityLevel::Reachable);
        assert!(!c.reachability.example_path.is_empty());
    }

    let dead = correlated
        .iter()
        .find(|f| f.category == Category::SupplyChain)
        .ok_or("missing supply chain finding");
    assert!(dead.is_ok());
    if let Ok(d) = dead {
        assert_eq!(d.reachability.level, ReachabilityLevel::Unreachable);
    }
}

#[tokio::test]
async fn stage5_offline_intel_degrades_gracefully_with_cache_date(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let db_path = tmp.path().join("intel.db");

    // 1. Empty cache in offline mode -> Degraded with update fix hint.
    let engine = IntelEngine::with_cache_and_endpoints(&db_path, IntelEndpoints::default())?;
    let mut sbom = Vec::new();
    let mut findings = Vec::new();
    let empty_health = engine
        .enrich_sbom_and_findings(&mut sbom, &mut findings, true, false)
        .await;
    assert_eq!(empty_health.stage, "stage5.intel");
    assert_eq!(empty_health.status, StageStatus::Degraded);
    assert!(empty_health.cache_hit);
    assert_eq!(
        empty_health.fix_command.as_deref(),
        Some("starcy intel update")
    );

    // 2. Populated cache in offline mode -> Ok and reports cache date.
    let cached_at = Utc.with_ymd_and_hms(2026, 5, 10, 12, 0, 0).single();
    if let Some(ts) = cached_at {
        engine.cache().store_kev_entries(&[], ts)?;
        let cache = IntelCache::open(&db_path)?;
        let clients = IntelClients::from_env()?;
        let seeded_engine = IntelEngine::new(cache, clients);
        seeded_engine.cache().store_component_query(
            "osv",
            "maven:com.example:lib@1.0.0",
            &[],
            ts,
        )?;

        let seeded_health = seeded_engine
            .enrich_sbom_and_findings(&mut sbom, &mut findings, true, false)
            .await;
        assert_eq!(seeded_health.stage, "stage5.intel");
        assert_eq!(seeded_health.status, StageStatus::Ok);
        assert!(seeded_health.cache_hit);
        assert!(
            seeded_health.message.contains("2026-05-10"),
            "expected cache date in offline message, got: {}",
            seeded_health.message
        );
    }

    Ok(())
}

#[tokio::test]
async fn pipeline_stage45_deterministic_json_output() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let apk_path = tmp.path().join("sample.apk");
    build_synthetic_apk(&apk_path)?;

    let intel_db = tmp.path().join("intel.db");
    let fixed_ts = Utc
        .with_ymd_and_hms(2026, 6, 1, 0, 0, 0)
        .single()
        .ok_or("invalid fixed timestamp")?;

    // Pre-seed intel cache so offline Stage 5 reports a stable cache date.
    let cache = IntelCache::open(&intel_db)?;
    cache.store_component_query("osv", "maven:com.example:seed@1.0.0", &[], fixed_ts)?;
    drop(cache);

    let out_a = tmp.path().join("out_a");
    let out_b = tmp.path().join("out_b");

    let mut config = StarcyConfig {
        intel_db_path: Some(intel_db),
        ..StarcyConfig::default()
    };
    config.normalize();

    let empty_tools_dir = tmp.path().join("empty_tools");
    std::fs::create_dir_all(&empty_tools_dir)?;
    let empty_tm = ToolManager::new(
        ToolsLockfile::default_lockfile()?,
        DiscoveryConfig {
            tools_dir: empty_tools_dir,
            extra_search_dirs: Vec::new(),
            include_android_sdk: false,
            include_path_env: false,
            overrides: Default::default(),
            path_env_override: None,
        },
    );

    let mut opts_a = ScanOptions::new(apk_path.clone(), out_a.clone());
    opts_a.config = config.clone();
    opts_a.offline = true;
    opts_a.refresh_intel = false;
    opts_a.fixed_timestamp = Some(fixed_ts);
    opts_a.tool_manager = Some(empty_tm.clone());

    let mut opts_b = ScanOptions::new(apk_path, out_b.clone());
    opts_b.config = config;
    opts_b.offline = true;
    opts_b.refresh_intel = false;
    opts_b.fixed_timestamp = Some(fixed_ts);
    opts_b.tool_manager = Some(empty_tm);

    let res_a = run_stage0_stage1(&opts_a).await?;
    let res_b = run_stage0_stage1(&opts_b).await?;

    let has_stage4 = res_a
        .report
        .stage_health
        .iter()
        .any(|h| h.stage == "stage4.correlate" && h.status == StageStatus::Ok);
    assert!(has_stage4, "expected stage4.correlate Ok in stage_health");

    let stage5 = res_a
        .report
        .stage_health
        .iter()
        .find(|h| h.stage == "stage5.intel")
        .ok_or("missing stage5.intel in stage_health")?;
    assert_eq!(stage5.status, StageStatus::Ok);
    assert!(stage5.message.contains("2026-06-01"));

    let json_a = std::fs::read_to_string(res_a.report_path.ok_or("missing report_a")?)?;
    let json_b = std::fs::read_to_string(res_b.report_path.ok_or("missing report_b")?)?;
    assert_eq!(
        json_a, json_b,
        "identical inputs with fixed timestamp and offline intel must produce byte-identical JSON"
    );

    Ok(())
}
