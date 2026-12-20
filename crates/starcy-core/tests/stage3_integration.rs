#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::Write;
use std::path::{Path, PathBuf};

use chrono::{TimeZone, Utc};
use starcy_core::{run_stage0_stage1, ScanOptions};
use starcy_model::{Category, StageStatus};
use starcy_toolmgr::{DiscoveryConfig, ToolManager, ToolsLockfile};
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn empty_tool_manager(temp: &Path) -> ToolManager {
    let lock = ToolsLockfile {
        schema_version: 1,
        tools: Default::default(),
    };
    let disc = DiscoveryConfig {
        tools_dir: temp.join("no-tools"),
        extra_search_dirs: Vec::new(),
        include_android_sdk: false,
        include_path_env: false,
        overrides: Default::default(),
        path_env_override: None,
    };
    ToolManager::new(lock, disc)
}

/// Encodes an unsigned LEB128 integer.
fn write_uleb128(out: &mut Vec<u8>, mut val: usize) {
    loop {
        let mut byte = (val & 0x7f) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if val == 0 {
            break;
        }
    }
}

/// Builds a minimal valid little-endian DEX binary (`dex\n035\0`) containing
/// `strings` in its string table.
fn build_minimal_dex(strings: &[&str]) -> Vec<u8> {
    const HEADER_SIZE: usize = 0x70;
    let string_ids_off = HEADER_SIZE;
    let string_ids_size = strings.len();
    let mut data_off = string_ids_off + string_ids_size * 4;
    let mut offsets = Vec::with_capacity(string_ids_size);
    let mut data = Vec::new();

    for s in strings {
        offsets.push(data_off as u32);
        write_uleb128(&mut data, s.len());
        data.extend_from_slice(s.as_bytes());
        data.push(0);
        data_off = string_ids_off + string_ids_size * 4 + data.len();
    }

    let total_len = data_off;
    let mut buf = vec![0u8; total_len];
    buf[0..8].copy_from_slice(b"dex\n035\0");
    buf[32..36].copy_from_slice(&(total_len as u32).to_le_bytes()); // file_size
    buf[36..40].copy_from_slice(&(HEADER_SIZE as u32).to_le_bytes()); // header_size
    buf[40..44].copy_from_slice(&0x1234_5678u32.to_le_bytes()); // endian_tag
    buf[56..60].copy_from_slice(&(string_ids_size as u32).to_le_bytes());
    buf[60..64].copy_from_slice(&(string_ids_off as u32).to_le_bytes());

    for (i, off) in offsets.iter().enumerate() {
        let pos = string_ids_off + i * 4;
        buf[pos..pos + 4].copy_from_slice(&off.to_le_bytes());
    }
    let data_start = string_ids_off + string_ids_size * 4;
    buf[data_start..].copy_from_slice(&data);
    buf
}

fn build_vulnerable_fixture_apk(apk_path: &Path) {
    let file = std::fs::File::create(apk_path).expect("create fixture apk");
    let mut zip = ZipWriter::new(file);
    let opts = SimpleFileOptions::default();

    let manifest = r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.diva">
    <uses-permission android:name="android.permission.INTERNET" />
    <uses-permission android:name="android.permission.CAMERA" />
    <application android:debuggable="true" android:allowBackup="true" android:usesCleartextTraffic="true">
        <activity android:name=".ExportedActivity" android:exported="true" />
    </application>
</manifest>
"#;
    zip.start_file("AndroidManifest.xml", opts)
        .expect("start manifest");
    zip.write_all(manifest.as_bytes()).expect("write manifest");

    let java_src = r#"package com.example.diva;

import android.util.Log;
import android.webkit.WebView;
import javax.crypto.Cipher;
import javax.net.ssl.X509TrustManager;
import java.security.cert.X509Certificate;

public class VulnerableActivity {
    private static final String API_URL = "http://api.insecure.example.com/login";

    public void configureWebView(WebView webView) {
        webView.getSettings().setJavaScriptEnabled(true);
        webView.addJavascriptInterface(new Object(), "AndroidBridge");
    }

    public Cipher weakCipher() throws Exception {
        return Cipher.getInstance("DES/ECB/PKCS5Padding");
    }

    public X509TrustManager trustAll() {
        return new X509TrustManager() {
            public void checkClientTrusted(X509Certificate[] chain, String authType) {}
            public void checkServerTrusted(X509Certificate[] chain, String authType) {}
            public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
        };
    }

    public void logSecret(String password) {
        Log.d("AUTH", "password=" + password);
    }
}
"#;
    zip.start_file("src/com/example/diva/VulnerableActivity.java", opts)
        .expect("start java");
    zip.write_all(java_src.as_bytes()).expect("write java");

    let pom = "groupId=com.squareup.okhttp3\nartifactId=okhttp\nversion=4.12.0\n";
    zip.start_file(
        "META-INF/maven/com.squareup.okhttp3/okhttp/pom.properties",
        opts,
    )
    .expect("start pom");
    zip.write_all(pom.as_bytes()).expect("write pom");

    let dex = build_minimal_dex(&[
        "Landroid/webkit/WebView;",
        "setJavaScriptEnabled",
        "Landroid/util/Log;",
        "Ljava/net/URL;",
    ]);
    zip.start_file("classes.dex", opts).expect("start dex");
    zip.write_all(&dex).expect("write dex");

    zip.finish().expect("finish zip");
}

#[tokio::test]
async fn stage3b_detects_vulnerabilities_sbom_dex_and_degrades_gracefully() {
    let temp = tempfile::tempdir().expect("tempdir");
    let apk_path = temp.path().join("vulnerable-fixture.apk");
    build_vulnerable_fixture_apk(&apk_path);

    let out1 = temp.path().join("out1");
    let out2 = temp.path().join("out2");
    let fixed_ts = Utc.with_ymd_and_hms(2026, 3, 1, 12, 0, 0).unwrap();
    let root = workspace_root();

    let mut opts1 = ScanOptions::new(apk_path.clone(), out1);
    opts1.fixed_timestamp = Some(fixed_ts);
    opts1.tool_manager = Some(empty_tool_manager(temp.path()));
    opts1.config.starcy_rules_dir = Some(root.join("rules/starcy"));
    opts1.config.yara_rules_dir = Some(temp.path().join("no-yara"));
    opts1.config.sidecars_dir = Some(temp.path().join("no-sidecars"));
    opts1.config.threads = 2;

    let mut opts2 = opts1.clone();
    opts2.out_dir = out2;

    let res1 = run_stage0_stage1(&opts1).await.expect("run 1");
    let res2 = run_stage0_stage1(&opts2).await.expect("run 2");

    // 1. Deterministic JSON output across runs.
    let json1 = std::fs::read_to_string(res1.report_path.as_ref().expect("report1 path"))
        .expect("read report1");
    let json2 = std::fs::read_to_string(res2.report_path.as_ref().expect("report2 path"))
        .expect("read report2");
    assert_eq!(json1, json2, "Stage 3 report JSON must be deterministic");

    let report = &res1.report;

    // 2. Pure-Rust SBOM library fingerprint extraction from pom.properties.
    let okhttp = report
        .sbom
        .iter()
        .find(|c| c.name.contains("okhttp") && c.version.as_deref() == Some("4.12.0"));
    assert!(
        okhttp.is_some(),
        "expected okhttp 4.12.0 in report.sbom, got {:?}",
        report.sbom
    );

    // 3. Pure-Rust DEX metadata stage ran cleanly.
    let dex_health = report
        .stage_health
        .iter()
        .find(|h| h.stage == "dex_meta")
        .expect("dex_meta stage_health");
    assert_eq!(dex_health.status, StageStatus::Ok);
    assert!(
        dex_health.message.contains("1 unused permission"),
        "expected CAMERA unused permission in dex_meta message: {}",
        dex_health.message
    );

    let lib_fp_health = report
        .stage_health
        .iter()
        .find(|h| h.stage == "lib_fingerprint")
        .expect("lib_fingerprint stage_health");
    assert_eq!(lib_fp_health.status, StageStatus::Ok);

    // 4. Graceful degradation when external tools/sidecars are absent.
    for tool in [
        "semgrep",
        "syft",
        "osv-scanner",
        "androguard",
        "lief",
        "quark",
    ] {
        let h = report
            .stage_health
            .iter()
            .find(|h| h.stage == tool)
            .unwrap_or_else(|| panic!("missing stage_health entry for {tool}"));
        assert_eq!(
            h.status,
            StageStatus::Degraded,
            "expected {tool} to degrade gracefully, got {:?}",
            h
        );
    }

    // 5. Cleartext endpoint detected by native scanner.
    assert!(
        report
            .endpoints
            .iter()
            .any(|e| e.url.starts_with("http://api.insecure.example.com")),
        "expected cleartext endpoint in report.endpoints, got {:?}",
        report.endpoints
    );

    // 6. Native rules / findings check across categories.
    let starcy_health = report
        .stage_health
        .iter()
        .find(|h| h.stage == "starcy-rules")
        .expect("starcy-rules stage_health");
    if starcy_health.status == StageStatus::Ok {
        let categories: std::collections::BTreeSet<Category> =
            report.findings.iter().map(|f| f.category).collect();
        assert!(
            categories.contains(&Category::Crypto)
                || categories.contains(&Category::Network)
                || categories.contains(&Category::Components),
            "expected crypto/network/components findings, got {:?}",
            categories
        );
    }
}
