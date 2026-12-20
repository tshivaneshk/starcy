//! M8 5-APK Benchmark Suite (Acceptance #3 and #9).
//!
//! Builds a comprehensive DIVA/InsecureBankv2-style synthetic vulnerable APK and
//! scans it alongside 4 read-only MobSF workspace APKs using the real Starcy
//! pipeline in offline mode.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Instant;

use chrono::{TimeZone, Utc};
use starcy_core::{run_stage0_stage1, ScanOptions};
use starcy_model::{Severity, StageStatus};
use starcy_toolmgr::{DiscoveryConfig, ToolManager, ToolsLockfile};
use tempfile::TempDir;
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

const EM_AARCH64: u16 = 183;

const WORKSPACE_APKS: &[(&str, &str)] = &[
    (
        "JustTrustMe.apk",
        r"C:\Users\tshiv\Videos\Project\frida-test\MobSF\mobsf\DynamicAnalyzer\tools\onDevice\xposed\modules\JustTrustMe.apk",
    ),
    (
        "ClipDump.apk",
        r"C:\Users\tshiv\Videos\Project\frida-test\MobSF\mobsf\DynamicAnalyzer\tools\onDevice\xposed\ClipDump.apk",
    ),
    (
        "Droidmon.apk",
        r"C:\Users\tshiv\Videos\Project\frida-test\MobSF\mobsf\DynamicAnalyzer\tools\onDevice\xposed\modules\Droidmon.apk",
    ),
    (
        "mobi.acpm.sslunpinning_v2_37f44f.apk",
        r"C:\Users\tshiv\Videos\Project\frida-test\MobSF\mobsf\DynamicAnalyzer\tools\onDevice\xposed\modules\mobi.acpm.sslunpinning_v2_37f44f.apk",
    ),
];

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
    buf[32..36].copy_from_slice(&(total_len as u32).to_le_bytes());
    buf[36..40].copy_from_slice(&(HEADER_SIZE as u32).to_le_bytes());
    buf[40..44].copy_from_slice(&0x1234_5678u32.to_le_bytes());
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

/// Builds a minimal valid ELF64 shared object missing RELRO, NX, PIE, canary, and FORTIFY,
/// importing `system` and `popen` with `DT_RPATH` and `DT_TEXTREL`.
fn build_unhardened_elf() -> Vec<u8> {
    const EHDR_SIZE: usize = 64;
    const PHENT_SIZE: usize = 56;
    const PHNUM: usize = 4;
    const DYNSTR_OFF: usize = 0x140;
    const DYNSYM_OFF: usize = 0x1C0;
    const HASH_OFF: usize = 0x220;
    const DYNAMIC_OFF: usize = 0x240;
    const TOTAL: usize = 0x340;

    let mut buf = vec![0u8; TOTAL];

    let hash_words: [u32; 6] = [1, 3, 0, 0, 0, 0];
    for (i, w) in hash_words.iter().enumerate() {
        let off = HASH_OFF + i * 4;
        buf[off..off + 4].copy_from_slice(&w.to_le_bytes());
    }

    let mut dynstr = Vec::new();
    dynstr.push(0);
    let off_sym1 = dynstr.len() as u32;
    dynstr.extend_from_slice(b"system\0");
    let off_sym2 = dynstr.len() as u32;
    dynstr.extend_from_slice(b"popen\0");
    let off_needed = dynstr.len() as u32;
    dynstr.extend_from_slice(b"libc.so\0");
    let off_rpath = dynstr.len() as u32;
    dynstr.extend_from_slice(b"/tmp/untrusted\0");
    buf[DYNSTR_OFF..DYNSTR_OFF + dynstr.len()].copy_from_slice(&dynstr);

    let write_sym = |b: &mut [u8], idx: usize, st_name: u32| {
        let off = DYNSYM_OFF + idx * 24;
        b[off..off + 4].copy_from_slice(&st_name.to_le_bytes());
        b[off + 4] = 0x12; // STB_GLOBAL | STT_FUNC
    };
    write_sym(&mut buf, 1, off_sym1);
    write_sym(&mut buf, 2, off_sym2);

    let dyn_entries: [(i64, u64); 9] = [
        (1, off_needed as u64),    // DT_NEEDED
        (4, HASH_OFF as u64),      // DT_HASH
        (5, DYNSTR_OFF as u64),    // DT_STRTAB
        (10, dynstr.len() as u64), // DT_STRSZ
        (6, DYNSYM_OFF as u64),    // DT_SYMTAB
        (11, 24),                  // DT_SYMENT
        (15, off_rpath as u64),    // DT_RPATH
        (22, 0),                   // DT_TEXTREL
        (0, 0),                    // DT_NULL
    ];
    let dyn_size = (dyn_entries.len() * 16) as u64;
    for (i, (tag, val)) in dyn_entries.iter().enumerate() {
        let off = DYNAMIC_OFF + i * 16;
        buf[off..off + 8].copy_from_slice(&tag.to_le_bytes());
        buf[off + 8..off + 16].copy_from_slice(&val.to_le_bytes());
    }

    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2; // ELFCLASS64
    buf[5] = 1; // ELFDATA2LSB
    buf[6] = 1; // EV_CURRENT
    buf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC (non-PIE)
    buf[18..20].copy_from_slice(&EM_AARCH64.to_le_bytes());
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    buf[32..40].copy_from_slice(&(EHDR_SIZE as u64).to_le_bytes());
    buf[52..54].copy_from_slice(&(EHDR_SIZE as u16).to_le_bytes());
    buf[54..56].copy_from_slice(&(PHENT_SIZE as u16).to_le_bytes());
    buf[56..58].copy_from_slice(&(PHNUM as u16).to_le_bytes());

    let write_ph = |b: &mut [u8],
                    idx: usize,
                    p_type: u32,
                    p_flags: u32,
                    p_offset: u64,
                    p_vaddr: u64,
                    p_filesz: u64,
                    p_memsz: u64| {
        let off = EHDR_SIZE + idx * PHENT_SIZE;
        b[off..off + 4].copy_from_slice(&p_type.to_le_bytes());
        b[off + 4..off + 8].copy_from_slice(&p_flags.to_le_bytes());
        b[off + 8..off + 16].copy_from_slice(&p_offset.to_le_bytes());
        b[off + 16..off + 24].copy_from_slice(&p_vaddr.to_le_bytes());
        b[off + 24..off + 32].copy_from_slice(&p_vaddr.to_le_bytes());
        b[off + 32..off + 40].copy_from_slice(&p_filesz.to_le_bytes());
        b[off + 40..off + 48].copy_from_slice(&p_memsz.to_le_bytes());
        b[off + 48..off + 56].copy_from_slice(&16u64.to_le_bytes());
    };

    write_ph(&mut buf, 0, 1, 5, 0, 0, TOTAL as u64, TOTAL as u64); // PT_LOAD
    write_ph(
        &mut buf,
        1,
        2,
        6,
        DYNAMIC_OFF as u64,
        DYNAMIC_OFF as u64,
        dyn_size,
        dyn_size,
    ); // PT_DYNAMIC
    write_ph(&mut buf, 2, 0x6474_e551, 7, 0, 0, 0, 0); // PT_GNU_STACK (RWX -> NX disabled)
    write_ph(&mut buf, 3, 0, 0, 0, 0, 0, 0); // PT_NULL (no PT_GNU_RELRO)

    buf
}

fn build_comprehensive_vuln_apk(apk_path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let file = std::fs::File::create(apk_path)?;
    let mut zip = ZipWriter::new(file);
    let opts = SimpleFileOptions::default();

    // 1. Manifest vulnerabilities: debuggable, allowBackup, usesCleartextTraffic, exported activity.
    let manifest = r#"<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.starcy.bench.vulnapp"
    android:versionCode="1"
    android:versionName="1.0.0">
    <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="33" />
    <uses-permission android:name="android.permission.INTERNET" />
    <uses-permission android:name="android.permission.WRITE_EXTERNAL_STORAGE" />
    <application
        android:label="StarcyVulnBench"
        android:debuggable="true"
        android:allowBackup="true"
        android:usesCleartextTraffic="true">
        <activity
            android:name="com.starcy.bench.vulnapp.MainActivity"
            android:exported="true" />
        <provider
            android:name="com.starcy.bench.vulnapp.VulnProvider"
            android:authorities="com.starcy.bench.vulnapp.provider"
            android:exported="true" />
    </application>
</manifest>
"#;
    zip.start_file("AndroidManifest.xml", opts)?;
    zip.write_all(manifest.as_bytes())?;

    // 2. Comprehensive Java sources modeled after DIVA/InsecureBankv2 covering WebView,
    //    weak crypto, TLS bypass, storage, SQLi, path traversal, intent redirection,
    //    mutable PendingIntent, and sensitive logging.
    let webview_java = r#"package com.starcy.bench.vulnapp;

import android.net.http.SslError;
import android.webkit.SslErrorHandler;
import android.webkit.WebView;
import android.webkit.WebViewClient;

public class WebViewActivity {
    public void setupWebView(WebView webView) {
        webView.getSettings().setJavaScriptEnabled(true);
        webView.getSettings().setAllowFileAccessFromFileURLs(true);
        webView.addJavascriptInterface(new Object(), "NativeBridge");
        webView.setWebViewClient(new WebViewClient() {
            @Override
            public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {
                handler.proceed();
            }
        });
    }
}
"#;
    zip.start_file("src/com/starcy/bench/vulnapp/WebViewActivity.java", opts)?;
    zip.write_all(webview_java.as_bytes())?;

    let crypto_java = r#"package com.starcy.bench.vulnapp;

import android.util.Log;
import java.security.MessageDigest;
import java.util.Random;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public class CryptoHelper {
    public void weakCryptoExamples(byte[] data) throws Exception {
        Cipher ecb = Cipher.getInstance("AES/ECB/PKCS5Padding");
        Cipher des = Cipher.getInstance("DES/CBC/PKCS5Padding");
        MessageDigest md5 = MessageDigest.getInstance("MD5");
        IvParameterSpec ivSpec = new IvParameterSpec("1234567890123456".getBytes());
        SecretKeySpec keySpec = new SecretKeySpec("supersecretkey12".getBytes(), "AES");
        Random rng = new Random();
        int token = rng.nextInt();
        ecb.init(Cipher.ENCRYPT_MODE, keySpec, ivSpec);
        des.doFinal(md5.digest(data));
        Log.d("CRYPTO", "token=" + token);
    }
}
"#;
    zip.start_file("src/com/starcy/bench/vulnapp/CryptoHelper.java", opts)?;
    zip.write_all(crypto_java.as_bytes())?;

    let java_src = r#"package com.starcy.bench.vulnapp;

import android.app.Activity;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.net.Uri;
import android.os.Environment;
import android.os.ParcelFileDescriptor;
import android.util.Log;
import java.io.File;
import java.security.cert.X509Certificate;
import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.SSLSession;
import javax.net.ssl.X509TrustManager;

public class MainActivity extends Activity {
    private static final String API_URL = "http://api.insecure.example.com/v1/auth";

    public X509TrustManager trustAllManager() {
        return new X509TrustManager() {
            public void checkClientTrusted(X509Certificate[] chain, String authType) {}
            public void checkServerTrusted(X509Certificate[] chain, String authType) {}
            public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
        };
    }

    public HostnameVerifier allowAllHostnameVerifier() {
        return new HostnameVerifier() {
            public boolean verify(String hostname, SSLSession session) {
                return true;
            }
        };
    }

    public void insecureStorage(Context ctx) {
        ctx.getSharedPreferences("prefs", Context.MODE_WORLD_READABLE);
        File ext = Environment.getExternalStorageDirectory();
        Log.i("STORAGE", ext.getAbsolutePath());
    }

    public Cursor queryNotes(SQLiteDatabase db, String userInput) {
        return db.rawQuery("SELECT * FROM notes WHERE title = '" + userInput + "'", null);
    }

    public ParcelFileDescriptor openUserFile(Uri uri) throws Exception {
        File f = new File("/data/data/com.starcy.bench.vulnapp/files", uri.getLastPathSegment());
        return ParcelFileDescriptor.open(f, ParcelFileDescriptor.MODE_READ_ONLY);
    }

    public void redirectIntent() {
        Intent nested = getIntent().getParcelableExtra("next_intent");
        startActivity(nested);
    }

    public PendingIntent makePendingIntent(Context ctx) {
        Intent i = new Intent(ctx, MainActivity.class);
        return PendingIntent.getActivity(ctx, 0, i, PendingIntent.FLAG_MUTABLE);
    }

    public void logSensitive(String password) {
        Log.d("AUTH", "password=" + password);
    }
}
"#;
    zip.start_file("src/com/starcy/bench/vulnapp/MainActivity.java", opts)?;
    zip.write_all(java_src.as_bytes())?;

    // 3. Unhardened ELF shared library.
    zip.start_file("lib/arm64-v8a/libvuln.so", opts)?;
    zip.write_all(&build_unhardened_elf())?;

    // 4. Synthetic PEM private key secret (fake non-operational test fixture).
    let fake_pem = concat!(
        "-----BEGIN ",
        "RSA PRIVATE KEY-----\n",
        "MIIEowIBAAKCAQEAtEstFaKeKeyForStarcyBenchmarkSuite0000000000000\n",
        "0000000000000000000000000000000000000000000000000000000000000000\n",
        "-----END ",
        "RSA PRIVATE KEY-----\n"
    );
    zip.start_file("assets/dev_key.pem", opts)?;
    zip.write_all(fake_pem.as_bytes())?;

    // 5. Cleartext HTTP endpoint config.
    let cfg = "endpoint=http://api.insecure.example.com/v1/auth\n";
    zip.start_file("assets/config.properties", opts)?;
    zip.write_all(cfg.as_bytes())?;

    // 6. Maven pom.properties for pure-Rust SBOM library fingerprinting.
    let pom = "groupId=com.squareup.okhttp3\nartifactId=okhttp\nversion=4.12.0\n";
    zip.start_file(
        "META-INF/maven/com.squareup.okhttp3/okhttp/pom.properties",
        opts,
    )?;
    zip.write_all(pom.as_bytes())?;

    // 7. Minimal valid DEX.
    let dex = build_minimal_dex(&[
        "Landroid/webkit/WebView;",
        "setJavaScriptEnabled",
        "Landroid/util/Log;",
        "Ljava/net/URL;",
        "Ljavax/crypto/Cipher;",
    ]);
    zip.start_file("classes.dex", opts)?;
    zip.write_all(&dex)?;

    zip.finish()?;
    Ok(())
}

#[tokio::test]
async fn benchmark_suite_five_apks() -> Result<(), Box<dyn std::error::Error>> {
    let temp = TempDir::new()?;
    let root = workspace_root();
    let fixed_ts = Utc
        .with_ymd_and_hms(2026, 6, 1, 0, 0, 0)
        .single()
        .ok_or("invalid fixed timestamp")?;

    // APK 1: Comprehensive DIVA/InsecureBankv2-style synthetic vulnerable APK.
    let vuln_apk = temp.path().join("starcy_vuln_bench.apk");
    build_comprehensive_vuln_apk(&vuln_apk)?;

    let out_vuln_a = temp.path().join("out_vuln_a");
    let out_vuln_b = temp.path().join("out_vuln_b");
    let mut opts_a = ScanOptions::new(vuln_apk.clone(), out_vuln_a);
    opts_a.offline = true;
    opts_a.fixed_timestamp = Some(fixed_ts);
    opts_a.tool_manager = Some(empty_tool_manager(temp.path()));
    opts_a.config.starcy_rules_dir = Some(root.join("rules/starcy"));
    opts_a.config.yara_rules_dir = Some(root.join("rules/yara"));
    opts_a.config.sidecars_dir = Some(temp.path().join("no-sidecars"));
    opts_a.config.intel_db_path = Some(temp.path().join("intel.db"));
    opts_a.config.threads = 2;

    let mut opts_b = opts_a.clone();
    opts_b.out_dir = out_vuln_b;

    let t0 = Instant::now();
    let res_a = run_stage0_stage1(&opts_a).await?;
    let vuln_ms = t0.elapsed().as_millis();
    let res_b = run_stage0_stage1(&opts_b).await?;

    // Determinism check on comprehensive vulnerable APK.
    let json_a = std::fs::read_to_string(res_a.report_path.as_ref().ok_or("missing report a")?)?;
    let json_b = std::fs::read_to_string(res_b.report_path.as_ref().ok_or("missing report b")?)?;
    assert_eq!(
        json_a, json_b,
        "comprehensive vulnerable APK report JSON must be deterministic"
    );

    let r = &res_a.report;
    let rule_ids: Vec<&str> = r.findings.iter().map(|f| f.rule_id.as_str()).collect();
    let has_rule = |needle: &str| rule_ids.iter().any(|id| id.contains(needle));

    // Verify core vulnerability categories detected (Acceptance #3).
    assert!(
        has_rule("debuggable"),
        "expected debuggable finding, got: {rule_ids:?}"
    );
    assert!(
        has_rule("allow_backup") || has_rule("allow-backup"),
        "expected allowBackup finding, got: {rule_ids:?}"
    );
    assert!(
        has_rule("cleartext"),
        "expected cleartext finding, got: {rule_ids:?}"
    );
    assert!(
        has_rule("exported"),
        "expected exported component finding, got: {rule_ids:?}"
    );
    assert!(
        has_rule("webview-javascript-enabled") || has_rule("webview-add-javascript-interface"),
        "expected WebView JS/bridge finding, got: {rule_ids:?}"
    );
    assert!(
        has_rule("webview-ssl-error-proceed"),
        "expected WebView SSL proceed finding, got: {rule_ids:?}"
    );
    assert!(
        has_rule("crypto-aes-ecb") || has_rule("weak-crypto-cipher"),
        "expected weak cipher/ECB finding, got: {rule_ids:?}"
    );
    assert!(
        has_rule("weak-crypto-hash"),
        "expected weak hash finding, got: {rule_ids:?}"
    );
    assert!(
        has_rule("crypto-static-iv") || has_rule("crypto-hardcoded-key"),
        "expected static IV/hardcoded key finding, got: {rule_ids:?}"
    );
    assert!(
        has_rule("insecure-random"),
        "expected insecure random finding, got: {rule_ids:?}"
    );
    assert!(
        has_rule("trust-all-trustmanager") || has_rule("disabled-hostname-verifier"),
        "expected TLS bypass finding, got: {rule_ids:?}"
    );
    assert!(
        has_rule("storage-world-readable"),
        "expected world-readable storage finding, got: {rule_ids:?}"
    );
    assert!(
        has_rule("sqli") || has_rule("path-traversal"),
        "expected SQLi/path-traversal finding, got: {rule_ids:?}"
    );
    assert!(
        has_rule("intent-redirection"),
        "expected intent redirection finding, got: {rule_ids:?}"
    );
    assert!(
        has_rule("pending-intent-mutable"),
        "expected mutable PendingIntent finding, got: {rule_ids:?}"
    );
    assert!(
        has_rule("sensitive-logging"),
        "expected sensitive logging finding, got: {rule_ids:?}"
    );
    assert!(
        r.findings.iter().any(|f| {
            f.evidence
                .iter()
                .any(|e| e.file.ends_with(".java") && e.line_range.is_some() && !e.snippet.is_empty())
        }),
        "expected code findings with file, line_range, and snippet evidence (input to JADX deep links)"
    );
    assert!(
        r.native_libs.iter().any(|l| l.path.contains("libvuln.so")),
        "expected libvuln.so checksec entry"
    );
    assert!(
        !r.secrets.is_empty() || has_rule("secret") || has_rule("pem"),
        "expected synthetic PEM secret detection"
    );
    assert!(
        r.endpoints.iter().any(|e| e.url.starts_with("http://")) || has_rule("cleartext-http-url"),
        "expected cleartext HTTP endpoint detection"
    );
    assert!(
        r.sbom
            .iter()
            .any(|c| c.name.contains("okhttp") && c.version.as_deref() == Some("4.12.0")),
        "expected okhttp 4.12.0 SBOM entry from pom.properties"
    );

    let count_sev = |sev: Severity| r.findings.iter().filter(|f| f.severity == sev).count();
    let jadx_links = r
        .findings
        .iter()
        .filter(|f| f.evidence.iter().any(|e| e.jadx_link.is_some()))
        .count();

    println!(
        "BENCH | starcy_vuln_bench.apk | ms={} | score={:.1} ({}) | findings={} (C={} H={} M={} L={} I={}) | jadx_links={} | sbom={} | secrets={} | endpoints={} | native_libs={}",
        vuln_ms,
        r.score.score,
        r.score.grade,
        r.findings.len(),
        count_sev(Severity::Critical),
        count_sev(Severity::High),
        count_sev(Severity::Medium),
        count_sev(Severity::Low),
        count_sev(Severity::Info),
        jadx_links,
        r.sbom.len(),
        r.secrets.len(),
        r.endpoints.len(),
        r.native_libs.len()
    );
    println!(
        "BENCH_RULES | starcy_vuln_bench.apk | {}",
        rule_ids.join(", ")
    );

    // APKs 2–5: Read-only MobSF workspace APKs.
    for (name, raw_path) in WORKSPACE_APKS {
        let apk_path = Path::new(raw_path);
        if !apk_path.exists() {
            println!("BENCH | {name} | SKIPPED (not present on this host)");
            continue;
        }
        let out_dir = temp.path().join(format!("out_{name}"));
        let mut opts = ScanOptions::new(apk_path.to_path_buf(), out_dir);
        opts.offline = true;
        opts.fixed_timestamp = Some(fixed_ts);
        opts.tool_manager = Some(empty_tool_manager(temp.path()));
        opts.config.starcy_rules_dir = Some(root.join("rules/starcy"));
        opts.config.yara_rules_dir = Some(root.join("rules/yara"));
        opts.config.sidecars_dir = Some(temp.path().join("no-sidecars"));
        opts.config.intel_db_path = Some(temp.path().join("intel.db"));
        opts.config.threads = 2;

        let t = Instant::now();
        let res = run_stage0_stage1(&opts).await?;
        let ms = t.elapsed().as_millis();
        let rep = &res.report;

        assert!(
            rep.stage_health
                .iter()
                .any(|h| h.stage == "stage0.intake" && h.status == StageStatus::Ok),
            "{name}: stage0.intake must succeed"
        );
        assert!(
            rep.stage_health
                .iter()
                .any(|h| h.stage == "stage1.manifest" && h.status == StageStatus::Ok),
            "{name}: stage1.manifest must succeed"
        );

        let sev = |s: Severity| rep.findings.iter().filter(|f| f.severity == s).count();
        let ids: Vec<&str> = rep.findings.iter().map(|f| f.rule_id.as_str()).collect();
        println!(
            "BENCH | {name} | ms={ms} | score={:.1} ({}) | findings={} (C={} H={} M={} L={} I={}) | sbom={} | secrets={} | endpoints={} | native_libs={}",
            rep.score.score,
            rep.score.grade,
            rep.findings.len(),
            sev(Severity::Critical),
            sev(Severity::High),
            sev(Severity::Medium),
            sev(Severity::Low),
            sev(Severity::Info),
            rep.sbom.len(),
            rep.secrets.len(),
            rep.endpoints.len(),
            rep.native_libs.len()
        );
        println!("BENCH_RULES | {name} | {}", ids.join(", "));
    }

    Ok(())
}
