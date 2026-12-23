use std::io::Write;
use std::path::{Path, PathBuf};

use chrono::{TimeZone, Utc};
use starcy_core::{run_stage0_stage1, ScanOptions};
use starcy_model::StageStatus;
use starcy_toolmgr::{DiscoveryConfig, ToolManager, ToolsLockfile};
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

const EM_AARCH64: u16 = 183;

/// Builds a minimal valid ELF64 shared object missing RELRO, NX, PIE, canary, and FORTIFY,
/// and importing `system` / `popen` with `DT_RPATH` and `DT_TEXTREL`.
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

    // Minimal SysV DT_HASH table: nbucket=1, nchain=3
    let hash_words: [u32; 6] = [1, 3, 0, 0, 0, 0];
    for (i, w) in hash_words.iter().enumerate() {
        let off = HASH_OFF + i * 4;
        buf[off..off + 4].copy_from_slice(&w.to_le_bytes());
    }

    // .dynstr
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

    // .dynsym (NULL + 2 imported functions)
    let write_sym = |b: &mut [u8], idx: usize, st_name: u32| {
        let off = DYNSYM_OFF + idx * 24;
        b[off..off + 4].copy_from_slice(&st_name.to_le_bytes());
        b[off + 4] = 0x12; // STB_GLOBAL | STT_FUNC
    };
    write_sym(&mut buf, 1, off_sym1);
    write_sym(&mut buf, 2, off_sym2);

    // .dynamic
    let dyn_entries: [(i64, u64); 9] = [
        (1 /* DT_NEEDED */, off_needed as u64),
        (4 /* DT_HASH */, HASH_OFF as u64),
        (5 /* DT_STRTAB */, DYNSTR_OFF as u64),
        (10 /* DT_STRSZ */, dynstr.len() as u64),
        (6 /* DT_SYMTAB */, DYNSYM_OFF as u64),
        (11 /* DT_SYMENT */, 24),
        (15 /* DT_RPATH */, off_rpath as u64),
        (22 /* DT_TEXTREL */, 0),
        (0 /* DT_NULL */, 0),
    ];
    let dyn_size = (dyn_entries.len() * 16) as u64;
    for (i, (tag, val)) in dyn_entries.iter().enumerate() {
        let off = DYNAMIC_OFF + i * 16;
        buf[off..off + 8].copy_from_slice(&tag.to_le_bytes());
        buf[off + 8..off + 16].copy_from_slice(&val.to_le_bytes());
    }

    // ELF64 header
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

    // 0: PT_LOAD
    write_ph(&mut buf, 0, 1, 5, 0, 0, TOTAL as u64, TOTAL as u64);
    // 1: PT_DYNAMIC
    write_ph(
        &mut buf,
        1,
        2,
        6,
        DYNAMIC_OFF as u64,
        DYNAMIC_OFF as u64,
        dyn_size,
        dyn_size,
    );
    // 2: PT_GNU_STACK (RWX -> NX disabled)
    write_ph(&mut buf, 2, 0x6474_e551, 7, 0, 0, 0, 0);
    // 3: PT_NULL (no PT_GNU_RELRO)
    write_ph(&mut buf, 3, 0, 0, 0, 0, 0, 0);

    buf
}

fn build_m2_fixture_apk(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let manifest_xml = r#"<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.m2"
    android:versionCode="1"
    android:versionName="1.0.0">
    <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="34" />
    <application android:label="M2Fixture" android:debuggable="false">
        <activity android:name=".MainActivity" android:exported="true" />
    </application>
</manifest>
"#;

    let assets_cfg = concat!(
        "api_base=http://api.insecure.example/v1/login\n",
        "su_check_1=/system/bin/su\n",
        "su_check_2=/system/xbin/su\n",
    );

    let pem_key = concat!(
        "-----BEGIN PRIVATE KEY-----\n",
        "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCtestSECRET9876\n",
        "-----END PRIVATE KEY-----\n",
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

    zip.start_file("lib/arm64-v8a/libunhardened.so", opts)?;
    zip.write_all(&build_unhardened_elf())?;

    zip.start_file("assets/config.properties", opts)?;
    zip.write_all(assets_cfg.as_bytes())?;

    zip.start_file("assets/debug_key.pem", opts)?;
    zip.write_all(pem_key.as_bytes())?;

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

fn repo_yara_rules_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("rules")
        .join("yara")
}

#[tokio::test]
async fn stage2_and_stage3a_end_to_end_deterministic() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let apk_path = tmp.path().join("m2-fixture.apk");
    let empty_tools = tmp.path().join("no-tools");
    std::fs::create_dir_all(&empty_tools)?;
    build_m2_fixture_apk(&apk_path)?;

    let rules_dir = repo_yara_rules_dir();
    assert!(
        rules_dir.is_dir(),
        "expected repo rules/yara directory at {}",
        rules_dir.display()
    );

    let fixed_ts = Utc
        .with_ymd_and_hms(2026, 2, 1, 0, 0, 0)
        .single()
        .ok_or("invalid fixed timestamp")?;

    let tm = empty_tool_manager(&empty_tools)?;

    let mut opts1 = ScanOptions::new(apk_path.clone(), tmp.path().join("run1"));
    opts1.fixed_timestamp = Some(fixed_ts);
    opts1.offline = true;
    opts1.tool_manager = Some(tm.clone());
    opts1.config.yara_rules_dir = Some(rules_dir.clone());
    opts1.config.intel_db_path = Some(tmp.path().join("intel1.db"));

    let mut opts2 = ScanOptions::new(apk_path.clone(), tmp.path().join("run2"));
    opts2.fixed_timestamp = Some(fixed_ts);
    opts2.offline = true;
    opts2.tool_manager = Some(tm);
    opts2.config.yara_rules_dir = Some(rules_dir);
    opts2.config.intel_db_path = Some(tmp.path().join("intel2.db"));

    let res1 = run_stage0_stage1(&opts1).await?;
    let res2 = run_stage0_stage1(&opts2).await?;

    let json1 = std::fs::read_to_string(res1.report_path.ok_or("missing report1 path")?)?;
    let json2 = std::fs::read_to_string(res2.report_path.ok_or("missing report2 path")?)?;
    assert_eq!(json1, json2, "M2 report JSON must be byte-identical");

    let report = &res1.report;

    // 1. Checksec pure-Rust ELF analysis
    let lib = report
        .native_libs
        .iter()
        .find(|l| l.name == "libunhardened.so")
        .ok_or("missing libunhardened.so in report.native_libs")?;
    assert_eq!(lib.abi, "arm64-v8a");
    let cs = lib.checksec.as_ref().ok_or("missing checksec result")?;
    assert!(!cs.nx);
    assert!(!cs.pie);
    assert!(!cs.stack_canary);
    assert!(report
        .findings
        .iter()
        .any(|f| f.sources.iter().any(|s| s == "checksec")));

    let checksec_health = report
        .stage_health
        .iter()
        .find(|h| h.stage == "checksec")
        .ok_or("missing checksec stage_health")?;
    assert_eq!(checksec_health.status, StageStatus::Ok);

    // 2. In-process yara-x matches
    let yara_health = report
        .stage_health
        .iter()
        .find(|h| h.stage == "yara-x")
        .ok_or("missing yara-x stage_health")?;
    assert_eq!(yara_health.status, StageStatus::Ok);

    let yara_titles: String = report
        .findings
        .iter()
        .filter(|f| f.sources.iter().any(|s| s == "yara-x"))
        .map(|f| f.title.clone())
        .collect::<Vec<_>>()
        .join(" | ");
    assert!(
        yara_titles.contains("Hardcoded_PEM_Private_Key"),
        "expected PEM key YARA match in: {yara_titles}"
    );
    assert!(
        yara_titles.contains("Android_Root_Detection_Indicators"),
        "expected root detection YARA match in: {yara_titles}"
    );

    // 3. Masked secret finding (raw key material must never appear unmasked)
    assert!(
        !report.secrets.is_empty(),
        "expected at least one masked secret finding"
    );
    for secret in &report.secrets {
        assert!(
            !secret.redacted_match.contains("testSECRET9876"),
            "raw secret value leaked in redacted_match: {}",
            secret.redacted_match
        );
    }

    // 4. Endpoint extraction
    let ep = report
        .endpoints
        .iter()
        .find(|e| e.url.contains("api.insecure.example"))
        .ok_or("expected extracted HTTP endpoint api.insecure.example")?;
    assert!(ep.cleartext);

    // 5. Graceful degradation for missing external tools
    for tool_id in ["jadx", "apktool", "gitleaks", "apkleaks"] {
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
async fn missing_yara_rules_dir_degrades_gracefully() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let apk_path = tmp.path().join("m2-missing-rules.apk");
    let empty_tools = tmp.path().join("no-tools");
    std::fs::create_dir_all(&empty_tools)?;
    build_m2_fixture_apk(&apk_path)?;

    let mut opts = ScanOptions::new(apk_path, tmp.path().join("out"));
    opts.tool_manager = Some(empty_tool_manager(&empty_tools)?);
    opts.config.yara_rules_dir = Some(tmp.path().join("does-not-exist"));
    opts.write_report = false;

    let res = run_stage0_stage1(&opts).await?;
    let yara_health = res
        .report
        .stage_health
        .iter()
        .find(|h| h.stage == "yara-x")
        .ok_or("missing yara-x stage_health")?;
    assert_eq!(yara_health.status, StageStatus::Degraded);
    assert!(yara_health.fix_command.is_some());
    Ok(())
}
