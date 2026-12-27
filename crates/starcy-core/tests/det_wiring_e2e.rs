use std::io::Write;
use std::path::Path;

use starcy_core::{run_stage0_stage1, ScanOptions};
use starcy_toolmgr::{DiscoveryConfig, ToolManager, ToolsLockfile};
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

const EM_AARCH64: u16 = 183;

fn build_elf_with_jni_and_unsafe_libc() -> Vec<u8> {
    const EHDR_SIZE: usize = 64;
    const PHENT_SIZE: usize = 56;
    const PHNUM: usize = 3;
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
    dynstr.extend_from_slice(b"strcpy\0");
    let off_sym2 = dynstr.len() as u32;
    dynstr.extend_from_slice(b"Java_com_example_det_Bridge_decrypt\0");
    let off_needed = dynstr.len() as u32;
    dynstr.extend_from_slice(b"libc.so\0");
    buf[DYNSTR_OFF..DYNSTR_OFF + dynstr.len()].copy_from_slice(&dynstr);

    // sym 1: undefined import strcpy (st_shndx = 0)
    let off1 = DYNSYM_OFF + 24;
    buf[off1..off1 + 4].copy_from_slice(&off_sym1.to_le_bytes());
    buf[off1 + 4] = 0x12; // STB_GLOBAL | STT_FUNC

    // sym 2: defined export Java_com_example_det_Bridge_decrypt (st_shndx = 1)
    let off2 = DYNSYM_OFF + 48;
    buf[off2..off2 + 4].copy_from_slice(&off_sym2.to_le_bytes());
    buf[off2 + 4] = 0x12; // STB_GLOBAL | STT_FUNC
    buf[off2 + 6..off2 + 8].copy_from_slice(&1u16.to_le_bytes());

    let dyn_entries: [(i64, u64); 7] = [
        (1, off_needed as u64),
        (4, HASH_OFF as u64),
        (5, DYNSTR_OFF as u64),
        (10, dynstr.len() as u64),
        (6, DYNSYM_OFF as u64),
        (11, 24),
        (0, 0),
    ];
    let dyn_size = (dyn_entries.len() * 16) as u64;
    for (i, (tag, val)) in dyn_entries.iter().enumerate() {
        let off = DYNAMIC_OFF + i * 16;
        buf[off..off + 8].copy_from_slice(&tag.to_le_bytes());
        buf[off + 8..off + 16].copy_from_slice(&val.to_le_bytes());
    }

    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2;
    buf[5] = 1;
    buf[6] = 1;
    buf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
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
    write_ph(&mut buf, 0, 1, 5, 0, 0, TOTAL as u64, TOTAL as u64);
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
    write_ph(&mut buf, 2, 0x6474_e551, 6, 0, 0, 0, 0);
    buf
}

fn build_det_fixture_apk(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let manifest_xml = r#"<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.det"
    android:versionCode="1"
    android:versionName="1.0.0">
    <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="35" />
    <uses-permission android:name="android.permission.READ_MEDIA_IMAGES" />
    <uses-permission android:name="android.permission.FOREGROUND_SERVICE" />
    <application android:label="DetFixture">
        <activity android:name=".MainActivity" android:exported="true" />
    </application>
</manifest>
"#;
    let java_src = r#"package com.example.det;
import android.app.PendingIntent;
public class MainActivity {
    void f() {
        PendingIntent.getActivity(this, 0, intent, PendingIntent.FLAG_MUTABLE);
        this.registerReceiver(r, filter);
    }
}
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
    zip.start_file("lib/arm64-v8a/libdet.so", opts)?;
    zip.write_all(&build_elf_with_jni_and_unsafe_libc())?;
    zip.start_file("assets/MainActivity.java", opts)?;
    zip.write_all(java_src.as_bytes())?;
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
async fn real_pipeline_runs_det05_and_det06_checks() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let apk_path = tmp.path().join("det-fixture.apk");
    let empty_tools = tmp.path().join("no-tools");
    std::fs::create_dir_all(&empty_tools)?;
    build_det_fixture_apk(&apk_path)?;

    let mut opts = ScanOptions::new(apk_path, tmp.path().join("out"));
    opts.offline = true;
    opts.tool_manager = Some(empty_tool_manager(&empty_tools)?);
    opts.write_report = false;

    let res = run_stage0_stage1(&opts).await?;
    let rule_ids: Vec<&str> = res
        .report
        .findings
        .iter()
        .map(|f| f.rule_id.as_str())
        .collect();

    assert!(
        rule_ids.contains(&"android.api34.partial_media_missing"),
        "expected DET-05 partial_media_missing in {rule_ids:?}"
    );
    assert!(
        rule_ids.contains(&"android.api34.fgs_missing_type"),
        "expected DET-05 fgs_missing_type in {rule_ids:?}"
    );
    assert!(
        rule_ids.contains(&"android.api34.pending_intent_mutable"),
        "expected DET-05 pending_intent_mutable in {rule_ids:?}"
    );
    assert!(
        rule_ids.contains(&"android.api34.receiver_flag_missing"),
        "expected DET-05 receiver_flag_missing in {rule_ids:?}"
    );
    assert!(
        rule_ids.contains(&"android.native.unsafe_libc"),
        "expected DET-06 unsafe_libc finding in {rule_ids:?}"
    );
    let unsafe_f = res
        .report
        .findings
        .iter()
        .find(|f| f.rule_id == "android.native.unsafe_libc")
        .ok_or("missing unsafe_libc finding")?;
    assert!(
        unsafe_f.summary.contains("strcpy"),
        "expected strcpy in summary: {}",
        unsafe_f.summary
    );
    assert!(
        unsafe_f.summary.contains("com.example.det.Bridge"),
        "expected demangled JNI class in summary: {}",
        unsafe_f.summary
    );
    Ok(())
}
