use std::io::Write;
use std::path::Path;

use chrono::{TimeZone, Utc};
use starcy_core::{run_stage0_stage1, ScanOptions, StarcyConfig};
use starcy_model::{FrameworkKind, StageStatus};
use starcy_toolmgr::{DiscoveryConfig, ToolManager, ToolsLockfile};
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

fn build_fixture_apk(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let manifest_xml = r#"<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.vuln"
    android:versionCode="7"
    android:versionName="1.2.3">
    <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="33" />
    <uses-permission android:name="android.permission.INTERNET" />
    <application
        android:label="VulnDemo"
        android:debuggable="true"
        android:allowBackup="true"
        android:usesCleartextTraffic="true">
        <activity
            android:name=".ExportedActivity"
            android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.VIEW" />
            </intent-filter>
        </activity>
        <activity
            android:name=".InternalActivity"
            android:exported="false" />
    </application>
</manifest>
"#;

    let file = std::fs::File::create(path)?;
    let mut zip = ZipWriter::new(file);
    let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);

    zip.start_file("AndroidManifest.xml", opts)?;
    zip.write_all(manifest_xml.as_bytes())?;

    zip.start_file("classes.dex", opts)?;
    let mut dex = b"dex\n035\0".to_vec();
    dex.resize(112, 0u8);
    zip.write_all(&dex)?;

    zip.start_file("lib/arm64-v8a/libnative.so", opts)?;
    zip.write_all(b"\x7fELFdummy")?;

    zip.finish()?;
    Ok(())
}

fn empty_tool_manager(empty_tools_dir: &Path) -> Result<ToolManager, Box<dyn std::error::Error>> {
    let lockfile = ToolsLockfile::default_lockfile()?;
    let config = DiscoveryConfig {
        tools_dir: empty_tools_dir.to_path_buf(),
        extra_search_dirs: Vec::new(),
        include_android_sdk: false,
        include_path_env: false,
        overrides: Default::default(),
        path_env_override: None,
    };
    Ok(ToolManager::new(lockfile, config))
}

#[tokio::test]
async fn stage01_deterministic_findings_and_graceful_degradation(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let apk_path = tmp.path().join("vuln-fixture.apk");
    let empty_tools = tmp.path().join("no-tools");
    std::fs::create_dir_all(&empty_tools)?;
    build_fixture_apk(&apk_path)?;

    let fixed_ts = Utc
        .with_ymd_and_hms(2026, 1, 15, 12, 0, 0)
        .single()
        .ok_or("invalid fixed timestamp")?;

    let out1 = tmp.path().join("run1");
    let out2 = tmp.path().join("run2");
    let tm = empty_tool_manager(&empty_tools)?;

    let intel_db = tmp.path().join("intel.db");
    let mut opts1 = ScanOptions::new(apk_path.clone(), out1.clone());
    opts1.config.intel_db_path = Some(intel_db.clone());
    opts1.offline = true;
    opts1.fixed_timestamp = Some(fixed_ts);
    opts1.tool_manager = Some(tm.clone());

    let mut opts2 = ScanOptions::new(apk_path.clone(), out2.clone());
    opts2.config.intel_db_path = Some(intel_db);
    opts2.offline = true;
    opts2.fixed_timestamp = Some(fixed_ts);
    opts2.tool_manager = Some(tm);

    let res1 = run_stage0_stage1(&opts1).await?;
    let res2 = run_stage0_stage1(&opts2).await?;

    let json1 = std::fs::read_to_string(res1.report_path.ok_or("missing report1 path")?)?;
    let json2 = std::fs::read_to_string(res2.report_path.ok_or("missing report2 path")?)?;
    assert_eq!(json1, json2, "Stage 0-1 report JSON must be byte-identical");

    let report = &res1.report;
    assert_eq!(report.metadata.package_name, "com.example.vuln");
    assert!(report.metadata.debuggable);
    assert_eq!(report.metadata.allow_backup, Some(true));
    assert!(report
        .metadata
        .frameworks
        .contains(&FrameworkKind::JavaKotlin));
    assert!(report.metadata.abis.contains(&"arm64-v8a".to_string()));
    assert!(!report.findings.is_empty(), "expected manifest findings");

    let finding_titles: String = report
        .findings
        .iter()
        .map(|f| f.title.to_ascii_lowercase())
        .collect::<Vec<_>>()
        .join(" | ");
    assert!(
        finding_titles.contains("debug"),
        "expected debuggable finding in: {finding_titles}"
    );
    assert!(
        finding_titles.contains("backup"),
        "expected allowBackup finding in: {finding_titles}"
    );
    assert!(
        finding_titles.contains("exported") || finding_titles.contains("activity"),
        "expected exported component finding in: {finding_titles}"
    );

    // Missing external tools must degrade cleanly with fix commands.
    for tool_id in ["aapt2", "apksigner", "apkid"] {
        let entry = report
            .stage_health
            .iter()
            .find(|h| h.stage == tool_id)
            .ok_or_else(|| format!("missing stage_health entry for {tool_id}"))?;
        assert_eq!(entry.status, StageStatus::Degraded);
        assert!(
            entry.fix_command.is_some(),
            "expected fix_command for degraded {tool_id}"
        );
    }

    Ok(())
}

#[tokio::test]
async fn multi_apk_splits_extract_arm64_so_and_missing_apksigner_never_emits_finding(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let base_apk = tmp.path().join("base.apk");
    let split_apk = tmp.path().join("split_config.arm64_v8a.apk");

    let manifest = r#"<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.splitapp"
    android:versionCode="10"
    android:versionName="1.0.0">
    <uses-sdk android:minSdkVersion="26" android:targetSdkVersion="34" />
    <application android:allowBackup="false" />
</manifest>"#;

    {
        let f = std::fs::File::create(&base_apk)?;
        let mut z = zip::ZipWriter::new(f);
        let opts = zip::write::SimpleFileOptions::default();
        z.start_file("AndroidManifest.xml", opts)?;
        z.write_all(manifest.as_bytes())?;
        z.start_file("classes.dex", opts)?;
        z.write_all(b"dex\n035\0")?;
        z.finish()?;
    }
    {
        let f = std::fs::File::create(&split_apk)?;
        let mut z = zip::ZipWriter::new(f);
        let opts = zip::write::SimpleFileOptions::default();
        z.start_file("lib/arm64-v8a/libsplitnative.so", opts)?;
        z.write_all(b"\x7fELF\x02\x01\x01\x00")?;
        z.finish()?;
    }

    let empty_tools = tmp.path().join("empty_tools");
    std::fs::create_dir_all(&empty_tools)?;
    let mut lock = starcy_toolmgr::ToolsLockfile::default_lockfile()?;
    for spec in lock.tools.values_mut() {
        spec.pinned = false;
        spec.executables = vec!["nonexistent_starcy_test_bin".to_string()];
    }
    let mut disc = starcy_toolmgr::DiscoveryConfig::with_tools_dir(&empty_tools);
    disc.include_path_env = false;
    disc.include_android_sdk = false;

    let mut opts = ScanOptions::new(base_apk.clone(), tmp.path().join("out"));
    opts.input_paths = vec![base_apk, split_apk];
    opts.profile = starcy_core::ScanProfile::Fast;
    opts.offline = true;
    opts.tool_manager = Some(ToolManager::new(lock, disc));
    opts.output_formats = vec!["json".to_string()];

    let res = run_stage0_stage1(&opts).await?;
    assert_eq!(res.report.splits.len(), 2, "expected base + arm64 split");
    assert!(
        !res.report
            .findings
            .iter()
            .any(|f| f.rule_id == "android.signing.verification_failed"),
        "missing apksigner must never emit android.signing.verification_failed"
    );
    Ok(())
}

#[test]
fn config_loads_from_toml_with_safe_defaults() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let cfg_path = tmp.path().join("starcy.toml");
    std::fs::write(
        &cfg_path,
        r#"
threads = 0
timeout_secs = 45

[intake]
max_file_count = 1234
"#,
    )?;

    let cfg = StarcyConfig::load(&cfg_path)?;
    assert_eq!(cfg.threads, 1, "zero threads must be clamped to 1");
    assert_eq!(cfg.timeout_secs, 45);
    assert_eq!(cfg.intake.max_file_count, 1234);
    assert!(cfg.intake.max_entry_bytes > 0);
    Ok(())
}
