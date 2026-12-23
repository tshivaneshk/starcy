//! CLI integration tests for `--format`, `--fail-on`, and `--quiet`.

use std::io::Write;
use std::path::Path;
use std::process::Command;

use tempfile::TempDir;
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

fn build_apk(path: &Path, manifest: &str) -> Result<(), Box<dyn std::error::Error>> {
    let file = std::fs::File::create(path)?;
    let mut zip = ZipWriter::new(file);
    let opts = SimpleFileOptions::default();

    zip.start_file("AndroidManifest.xml", opts)?;
    zip.write_all(manifest.as_bytes())?;
    zip.start_file("classes.dex", opts)?;
    zip.write_all(b"dex\n035\0stub")?;
    zip.finish()?;
    Ok(())
}

fn starcy_bin() -> &'static str {
    env!("CARGO_BIN_EXE_starcy")
}

#[test]
fn fail_on_high_exits_nonzero_for_high_finding_and_writes_outputs(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let apk = tmp.path().join("vuln.apk");
    let out = tmp.path().join("out");

    let manifest = r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.vuln"
    android:versionCode="1"
    android:versionName="1.0.0">
    <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="33" />
    <application android:label="VulnApp" android:debuggable="true" android:allowBackup="true">
        <activity android:name="com.example.vuln.MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
    </application>
</manifest>"#;
    build_apk(&apk, manifest)?;

    let apk_str = apk.to_str().ok_or("apk path not utf-8")?;
    let out_str = out.to_str().ok_or("out path not utf-8")?;

    let output = Command::new(starcy_bin())
        .args([
            "scan",
            apk_str,
            "--out",
            out_str,
            "--offline",
            "--only",
            "stage0,stage1,stage6",
            "--skip",
            "apksigner",
            "--format",
            "json,sarif,cdx,html",
            "--fail-on",
            "high",
            "--no-timestamp-dir",
            "--quiet",
        ])
        .output()?;

    assert_eq!(
        output.status.code(),
        Some(2),
        "expected exit code 2 for high finding, stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stdout.is_empty(),
        "expected empty stdout with --quiet, got: {}",
        String::from_utf8_lossy(&output.stdout)
    );

    assert!(out.join("report.json").is_file());
    assert!(out.join("report.sarif.json").is_file());
    assert!(out.join("sbom.cdx.json").is_file());
    assert!(out.join("dynamic_hints.json").is_file());
    Ok(())
}

#[test]
fn fail_on_high_exits_zero_when_no_high_findings_exist() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let apk = tmp.path().join("clean.apk");
    let out = tmp.path().join("out");

    let manifest = r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.clean"
    android:versionCode="1"
    android:versionName="1.0.0">
    <uses-sdk android:minSdkVersion="28" android:targetSdkVersion="34" />
    <application android:label="CleanApp" android:debuggable="false" android:allowBackup="false">
        <activity android:name="com.example.clean.MainActivity" android:exported="false" />
    </application>
</manifest>"#;
    build_apk(&apk, manifest)?;

    let apk_str = apk.to_str().ok_or("apk path not utf-8")?;
    let out_str = out.to_str().ok_or("out path not utf-8")?;

    let output = Command::new(starcy_bin())
        .args([
            "scan",
            apk_str,
            "--out",
            out_str,
            "--offline",
            "--only",
            "stage0,stage1,stage6",
            "--skip",
            "apksigner",
            "--format",
            "json,sarif,cdx",
            "--fail-on",
            "high",
            "--no-timestamp-dir",
            "--quiet",
        ])
        .output()?;

    assert_eq!(
        output.status.code(),
        Some(0),
        "expected exit code 0 when no high/critical findings, stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(out.join("report.json").is_file());
    assert!(out.join("report.sarif.json").is_file());
    assert!(out.join("sbom.cdx.json").is_file());
    assert!(out.join("dynamic_hints.json").is_file());
    Ok(())
}
