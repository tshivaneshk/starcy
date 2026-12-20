use std::io::Write;
use std::path::Path;

use chrono::{TimeZone, Utc};
use starcy_core::{run_stage0_stage1, ScanOptions, ScanProfile, StarcyConfig};
use starcy_model::{FrameworkKind, StageStatus};
use starcy_toolmgr::{DiscoveryConfig, ToolManager, ToolsLockfile};
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

fn empty_tool_manager(tmp: &Path) -> Result<ToolManager, Box<dyn std::error::Error>> {
    let lockfile = ToolsLockfile::default_lockfile()?;
    let config = DiscoveryConfig {
        tools_dir: tmp.join("empty-tools"),
        extra_search_dirs: Vec::new(),
        include_android_sdk: false,
        include_path_env: false,
        overrides: Default::default(),
        path_env_override: None,
    };
    Ok(ToolManager::new(lockfile, config))
}

fn build_apk_with_entries(
    path: &Path,
    package: &str,
    entries: &[(&str, &[u8])],
) -> Result<(), Box<dyn std::error::Error>> {
    let manifest_xml = format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="{package}"
    android:versionCode="1"
    android:versionName="1.0.0">
    <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="34" />
    <uses-permission android:name="android.permission.INTERNET" />
    <application android:label="M7Fixture" />
</manifest>
"#
    );

    let file = std::fs::File::create(path)?;
    let mut zip = ZipWriter::new(file);
    let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);

    zip.start_file("AndroidManifest.xml", opts)?;
    zip.write_all(manifest_xml.as_bytes())?;

    zip.start_file("classes.dex", opts)?;
    let mut dex = b"dex\n035\0".to_vec();
    dex.resize(112, 0u8);
    zip.write_all(&dex)?;

    for (name, bytes) in entries {
        zip.start_file(*name, opts)?;
        zip.write_all(bytes)?;
    }

    zip.finish()?;
    Ok(())
}

fn make_options(
    apk: &Path,
    out: &Path,
    tmp: &Path,
    profile: ScanProfile,
) -> Result<ScanOptions, Box<dyn std::error::Error>> {
    let config = StarcyConfig {
        intel_db_path: Some(tmp.join("intel.db")),
        ..StarcyConfig::default()
    };
    let mut options = ScanOptions::new(apk.to_path_buf(), out.to_path_buf());
    options.profile = profile;
    options.config = config;
    options.offline = true;
    options.write_report = false;
    options.fixed_timestamp = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).single();
    options.tool_manager = Some(empty_tool_manager(tmp)?);
    Ok(options)
}

fn stage_status(report: &starcy_model::Report, stage: &str) -> Option<StageStatus> {
    report
        .stage_health
        .iter()
        .find(|h| h.stage == stage)
        .map(|h| h.status)
}

#[tokio::test]
async fn flutter_fixture_triggers_blutter_and_skips_hermes_and_unity(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let apk = tmp.path().join("flutter.apk");
    let out = tmp.path().join("out");

    build_apk_with_entries(
        &apk,
        "com.example.flutterapp",
        &[
            ("lib/arm64-v8a/libapp.so", b"\x7fELFflutter_aot"),
            ("lib/arm64-v8a/libflutter.so", b"\x7fELFflutter_engine"),
        ],
    )?;

    let options = make_options(&apk, &out, tmp.path(), ScanProfile::Standard)?;
    let result = run_stage0_stage1(&options).await?;

    assert!(result
        .context
        .metadata
        .frameworks
        .contains(&FrameworkKind::Flutter));
    // blutter must be attempted (Degraded when binary absent, never Skipped).
    assert_eq!(
        stage_status(&result.report, "blutter"),
        Some(StageStatus::Degraded)
    );
    assert_eq!(
        stage_status(&result.report, "hermes"),
        Some(StageStatus::Skipped)
    );
    assert_eq!(
        stage_status(&result.report, "unity"),
        Some(StageStatus::Skipped)
    );
    Ok(())
}

#[tokio::test]
async fn hermes_fixture_runs_pure_rust_inspector_and_skips_blutter_and_unity(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let apk = tmp.path().join("hermes.apk");
    let out = tmp.path().join("out");

    // Build a minimal Hermes bytecode header starting with magic c6 1f bc 03.
    let mut bundle = vec![0u8; 64];
    bundle[0..8].copy_from_slice(&[0xc6, 0x1f, 0xbc, 0x03, 0xc1, 0x03, 0x19, 0x1f]);
    bundle[8..12].copy_from_slice(&94u32.to_le_bytes()); // bytecode version 94
    bundle[40..44].copy_from_slice(&12u32.to_le_bytes()); // 12 functions
    bundle.extend_from_slice(b"\0http://insecure.example.test/api\0");

    build_apk_with_entries(
        &apk,
        "com.example.hermesapp",
        &[("assets/index.android.bundle", &bundle)],
    )?;

    let options = make_options(&apk, &out, tmp.path(), ScanProfile::Standard)?;
    let result = run_stage0_stage1(&options).await?;

    assert_eq!(
        stage_status(&result.report, "hermes"),
        Some(StageStatus::Ok)
    );
    assert_eq!(
        stage_status(&result.report, "blutter"),
        Some(StageStatus::Skipped)
    );
    assert_eq!(
        stage_status(&result.report, "unity"),
        Some(StageStatus::Skipped)
    );
    assert!(
        result
            .report
            .findings
            .iter()
            .any(|f| f.rule_id == "hermes.bytecode_detected"),
        "expected hermes.bytecode_detected finding from pure-Rust inspector"
    );
    Ok(())
}

#[tokio::test]
async fn unity_il2cpp_fixture_triggers_unity_and_skips_blutter_and_hermes(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let apk = tmp.path().join("unity.apk");
    let out = tmp.path().join("out");

    build_apk_with_entries(
        &apk,
        "com.example.unityapp",
        &[
            ("lib/arm64-v8a/libil2cpp.so", b"\x7fELFil2cpp"),
            (
                "assets/bin/Data/Managed/Metadata/global-metadata.dat",
                b"\xaf\x1b\xb1\xfa\x1d\x00\x00\x00",
            ),
        ],
    )?;

    let options = make_options(&apk, &out, tmp.path(), ScanProfile::Standard)?;
    let result = run_stage0_stage1(&options).await?;

    assert_eq!(
        stage_status(&result.report, "unity"),
        Some(StageStatus::Degraded)
    );
    assert_eq!(
        stage_status(&result.report, "blutter"),
        Some(StageStatus::Skipped)
    );
    assert_eq!(
        stage_status(&result.report, "hermes"),
        Some(StageStatus::Skipped)
    );
    Ok(())
}

#[tokio::test]
async fn standard_skips_deep_tools_and_deep_schedules_them_with_graceful_degrade(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let apk = tmp.path().join("native.apk");
    let std_out = tmp.path().join("out-std");
    let deep_out = tmp.path().join("out-deep");

    build_apk_with_entries(
        &apk,
        "com.example.nativeapp",
        &[("lib/arm64-v8a/libunhardened.so", b"\x7fELFdummy")],
    )?;

    // Standard profile must skip flowdroid, ghidra, and rizin.
    let std_opts = make_options(&apk, &std_out, tmp.path(), ScanProfile::Standard)?;
    let std_res = run_stage0_stage1(&std_opts).await?;
    for stage in ["flowdroid", "ghidra", "rizin"] {
        assert_eq!(
            stage_status(&std_res.report, stage),
            Some(StageStatus::Skipped),
            "standard profile should skip {stage}"
        );
    }

    // Deep profile schedules flowdroid, ghidra, and fallback rizin (degrading cleanly when absent).
    let deep_opts = make_options(&apk, &deep_out, tmp.path(), ScanProfile::Deep)?;
    let deep_res = run_stage0_stage1(&deep_opts).await?;
    for stage in ["flowdroid", "ghidra", "rizin"] {
        assert_eq!(
            stage_status(&deep_res.report, stage),
            Some(StageStatus::Degraded),
            "deep profile should schedule (and gracefully degrade) {stage}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn quick_profile_skips_heavy_stages_and_analyzes_capacitor_config(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let apk = tmp.path().join("quick.apk");
    let out = tmp.path().join("out-quick");

    let cap_json = br#"{"server":{"cleartext":true,"allowNavigation":["*"]}}"#;
    build_apk_with_entries(
        &apk,
        "com.example.hybridapp",
        &[("assets/capacitor.config.json", cap_json)],
    )?;

    let options = make_options(&apk, &out, tmp.path(), ScanProfile::Quick)?;
    let result = run_stage0_stage1(&options).await?;

    for heavy in ["jadx", "apktool", "semgrep", "androguard", "quark"] {
        assert_eq!(
            stage_status(&result.report, heavy),
            Some(StageStatus::Skipped),
            "quick profile should skip {heavy}"
        );
    }
    assert_eq!(
        stage_status(&result.report, "hybrid.config"),
        Some(StageStatus::Ok)
    );
    assert!(result
        .report
        .findings
        .iter()
        .any(|f| f.rule_id == "capacitor.server.cleartext"));
    assert_eq!(
        stage_status(&result.report, "stage6.score"),
        Some(StageStatus::Ok)
    );
    Ok(())
}
