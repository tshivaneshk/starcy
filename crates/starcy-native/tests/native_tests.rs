//! Unit and property tests for `starcy-native`.
#![allow(clippy::expect_used)]

use std::io::Write;
use std::path::Component;

use proptest::prelude::*;
use tempfile::TempDir;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use starcy_model::{ComponentKind, FileInventoryEntry, FrameworkKind, InputFormat, Severity};
use starcy_native::{
    compute_hashes, detect_abis, detect_frameworks, detect_input_format, detect_packers,
    extract_archive, is_axml, parse_manifest_bytes, run_intake, sanitize_zip_entry_path,
    IntakeLimits, NativeError, HERMES_BYTECODE_MAGIC,
};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn make_zip(path: &std::path::Path, entries: &[(&str, &[u8], Option<u32>, CompressionMethod)]) {
    let file = std::fs::File::create(path).expect("create zip");
    let mut writer = ZipWriter::new(file);
    for (name, data, unix_mode, method) in entries {
        let mut opts = SimpleFileOptions::default().compression_method(*method);
        if let Some(mode) = unix_mode {
            opts = opts.unix_permissions(*mode);
        }
        writer.start_file(*name, opts).expect("start_file");
        writer.write_all(data).expect("write_all");
    }
    writer.finish().expect("finish zip");
}

fn inv(path: &str) -> FileInventoryEntry {
    FileInventoryEntry {
        path: path.to_string(),
        size_bytes: 128,
        compressed_size_bytes: 64,
        is_dir: false,
        sha256: None,
        split: None,
    }
}

/// Builds a minimal valid Android binary XML (AXML) buffer for testing.
struct AxmlBuilder {
    strings: Vec<String>,
    chunks: Vec<Vec<u8>>,
}

impl AxmlBuilder {
    fn new() -> Self {
        Self {
            strings: Vec::new(),
            chunks: Vec::new(),
        }
    }

    fn intern(&mut self, s: &str) -> u32 {
        if let Some(pos) = self.strings.iter().position(|existing| existing == s) {
            return pos as u32;
        }
        let idx = self.strings.len() as u32;
        self.strings.push(s.to_string());
        idx
    }

    /// Adds a start element with `(attr_name, data_type, raw_str_idx, data_val)`.
    fn start_elem(&mut self, name: &str, line: u32, attrs: &[(&str, AttrVal)]) {
        let name_idx = self.intern(name);
        let mut encoded_attrs = Vec::new();
        for (attr_name, val) in attrs {
            let attr_name_idx = self.intern(attr_name);
            let (raw_idx, data_type, data_val) = match val {
                AttrVal::Str(s) => {
                    let i = self.intern(s);
                    (i, 0x03u8, i)
                }
                AttrVal::Bool(b) => (u32::MAX, 0x12u8, if *b { u32::MAX } else { 0 }),
                AttrVal::Int(n) => (u32::MAX, 0x10u8, *n as u32),
            };
            // namespace (u32), name (u32), rawValue (u32), size (u16=8), res0 (u8=0), type (u8), data (u32)
            encoded_attrs.extend_from_slice(&u32::MAX.to_le_bytes());
            encoded_attrs.extend_from_slice(&attr_name_idx.to_le_bytes());
            encoded_attrs.extend_from_slice(&raw_idx.to_le_bytes());
            encoded_attrs.extend_from_slice(&8u16.to_le_bytes());
            encoded_attrs.push(0);
            encoded_attrs.push(data_type);
            encoded_attrs.extend_from_slice(&data_val.to_le_bytes());
        }

        let header_size: u16 = 16;
        let attr_start: u16 = 20;
        let attr_size: u16 = 20;
        let attr_count = attrs.len() as u16;
        let chunk_size = (header_size as usize + 20 + encoded_attrs.len()) as u32;

        let mut c = Vec::with_capacity(chunk_size as usize);
        c.extend_from_slice(&0x0102u16.to_le_bytes()); // RES_XML_START_ELEMENT_TYPE
        c.extend_from_slice(&header_size.to_le_bytes());
        c.extend_from_slice(&chunk_size.to_le_bytes());
        c.extend_from_slice(&line.to_le_bytes());
        c.extend_from_slice(&u32::MAX.to_le_bytes()); // comment
        c.extend_from_slice(&u32::MAX.to_le_bytes()); // ns
        c.extend_from_slice(&name_idx.to_le_bytes());
        c.extend_from_slice(&attr_start.to_le_bytes());
        c.extend_from_slice(&attr_size.to_le_bytes());
        c.extend_from_slice(&attr_count.to_le_bytes());
        c.extend_from_slice(&0u16.to_le_bytes()); // idIndex
        c.extend_from_slice(&0u16.to_le_bytes()); // classIndex
        c.extend_from_slice(&0u16.to_le_bytes()); // styleIndex
        c.extend_from_slice(&encoded_attrs);
        self.chunks.push(c);
    }

    fn end_elem(&mut self, name: &str, line: u32) {
        let name_idx = self.intern(name);
        let mut c = Vec::with_capacity(24);
        c.extend_from_slice(&0x0103u16.to_le_bytes()); // RES_XML_END_ELEMENT_TYPE
        c.extend_from_slice(&16u16.to_le_bytes());
        c.extend_from_slice(&24u32.to_le_bytes());
        c.extend_from_slice(&line.to_le_bytes());
        c.extend_from_slice(&u32::MAX.to_le_bytes()); // comment
        c.extend_from_slice(&u32::MAX.to_le_bytes()); // ns
        c.extend_from_slice(&name_idx.to_le_bytes());
        self.chunks.push(c);
    }

    fn build(self) -> Vec<u8> {
        let mut offsets = Vec::with_capacity(self.strings.len());
        let mut str_data = Vec::new();
        for s in &self.strings {
            offsets.push(str_data.len() as u32);
            let utf16: Vec<u16> = s.encode_utf16().collect();
            str_data.extend_from_slice(&(utf16.len() as u16).to_le_bytes());
            for u in utf16 {
                str_data.extend_from_slice(&u.to_le_bytes());
            }
            str_data.extend_from_slice(&0u16.to_le_bytes());
        }
        while str_data.len() % 4 != 0 {
            str_data.push(0);
        }

        let header_size = 28u32;
        let strings_start = header_size + (self.strings.len() as u32) * 4;
        let pool_size = strings_start + str_data.len() as u32;

        let mut pool = Vec::with_capacity(pool_size as usize);
        pool.extend_from_slice(&0x0001u16.to_le_bytes()); // RES_STRING_POOL_TYPE
        pool.extend_from_slice(&(header_size as u16).to_le_bytes());
        pool.extend_from_slice(&pool_size.to_le_bytes());
        pool.extend_from_slice(&(self.strings.len() as u32).to_le_bytes());
        pool.extend_from_slice(&0u32.to_le_bytes()); // styleCount
        pool.extend_from_slice(&0u32.to_le_bytes()); // flags (UTF-16)
        pool.extend_from_slice(&strings_start.to_le_bytes());
        pool.extend_from_slice(&0u32.to_le_bytes()); // stylesStart
        for off in offsets {
            pool.extend_from_slice(&off.to_le_bytes());
        }
        pool.extend_from_slice(&str_data);

        let body_len: usize = pool.len() + self.chunks.iter().map(Vec::len).sum::<usize>();
        let total_size = 8 + body_len;

        let mut out = Vec::with_capacity(total_size);
        out.extend_from_slice(&0x0003u16.to_le_bytes()); // RES_XML_TYPE
        out.extend_from_slice(&8u16.to_le_bytes());
        out.extend_from_slice(&(total_size as u32).to_le_bytes());
        out.extend_from_slice(&pool);
        for chunk in self.chunks {
            out.extend_from_slice(&chunk);
        }
        out
    }
}

enum AttrVal<'a> {
    Str(&'a str),
    Bool(bool),
    Int(i32),
}

// ---------------------------------------------------------------------------
// Stage 0: Hashing & Intake tests
// ---------------------------------------------------------------------------

#[test]
fn streaming_hashes_match_known_vectors() {
    let dir = TempDir::new().expect("tempdir");
    let file = dir.path().join("sample.bin");
    std::fs::write(&file, b"abc").expect("write");

    let h = compute_hashes(&file).expect("compute_hashes");
    assert_eq!(h.size_bytes, 3);
    assert_eq!(
        h.sha256,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(h.sha1, "a9993e364706816aba3e25717850c26c9cd0d89d");
    assert_eq!(h.md5, "900150983cd24fb0d6963f7d28e17f72");
}

#[test]
fn intake_extracts_valid_apk_and_handles_dex() {
    let dir = TempDir::new().expect("tempdir");
    let apk_path = dir.path().join("app.apk");
    make_zip(
        &apk_path,
        &[
            (
                "AndroidManifest.xml",
                b"<manifest/>",
                None,
                CompressionMethod::Deflated,
            ),
            (
                "classes.dex",
                b"dex\n035\x00",
                None,
                CompressionMethod::Stored,
            ),
        ],
    );

    let out_apk = dir.path().join("out_apk");
    let res = run_intake(&apk_path, &out_apk, &IntakeLimits::default()).expect("intake apk");
    assert_eq!(res.format, InputFormat::Apk);
    assert_eq!(res.inventory.len(), 2);
    assert_eq!(res.inventory[0].path, "AndroidManifest.xml");
    assert!(res.inventory[0].sha256.is_some());

    let dex_path = dir.path().join("standalone.dex");
    std::fs::write(&dex_path, b"dex\n035\x00payload").expect("write dex");
    let out_dex = dir.path().join("out_dex");
    let dex_res = run_intake(&dex_path, &out_dex, &IntakeLimits::default()).expect("intake dex");
    assert_eq!(dex_res.format, InputFormat::Dex);
    assert_eq!(dex_res.inventory.len(), 1);
    assert_eq!(dex_res.inventory[0].path, "standalone.dex");
    assert_eq!(detect_input_format(&dex_path), InputFormat::Dex);
}

#[test]
fn zip_slip_paths_are_rejected() {
    let malicious = [
        "",
        "../evil.txt",
        "foo/../../evil.txt",
        "..\\evil.txt",
        "foo\\..\\..\\evil.txt",
        "/etc/passwd",
        "\\windows\\system32\\cmd.exe",
        "C:\\temp\\evil.exe",
        "C:evil.txt",
        "dir/file:stream",
        "null\0byte.txt",
    ];
    for raw in malicious {
        assert!(
            matches!(sanitize_zip_entry_path(raw), Err(NativeError::ZipSlip(_))),
            "expected ZipSlip for {raw:?}"
        );
    }

    let dir = TempDir::new().expect("tempdir");
    let apk = dir.path().join("slip.apk");
    make_zip(
        &apk,
        &[("../escape.txt", b"boom", None, CompressionMethod::Stored)],
    );
    let out = dir.path().join("out");
    let err = extract_archive(&apk, &out, &IntakeLimits::default()).expect_err("should fail");
    assert!(matches!(err, NativeError::ZipSlip(_)));
}

#[test]
fn symlink_and_duplicate_entries_are_rejected() {
    let dir = TempDir::new().expect("tempdir");

    let sym_apk = dir.path().join("sym.apk");
    {
        let file = std::fs::File::create(&sym_apk).expect("create sym zip");
        let mut writer = ZipWriter::new(file);
        writer
            .add_symlink("link.txt", "/etc/passwd", SimpleFileOptions::default())
            .expect("add_symlink");
        writer.finish().expect("finish sym zip");
    }
    let err = extract_archive(&sym_apk, &dir.path().join("o1"), &IntakeLimits::default())
        .expect_err("symlink should fail");
    assert!(matches!(err, NativeError::SymlinkEntry(_)));

    let dup_apk = dir.path().join("dup.apk");
    make_zip(
        &dup_apk,
        &[
            ("res/a.xml", b"1", None, CompressionMethod::Stored),
            ("res\\a.xml", b"2", None, CompressionMethod::Stored),
        ],
    );
    let (_inv, dups) = starcy_native::extract_archive_with_duplicates(
        &dup_apk,
        &dir.path().join("o2"),
        &IntakeLimits::default(),
    )
    .expect("duplicate entries should be recorded instead of aborting");
    assert_eq!(dups, vec!["res/a.xml".to_string()]);
}

#[test]
fn zip_bomb_limits_are_enforced() {
    let dir = TempDir::new().expect("tempdir");

    // Entry too large
    let big_apk = dir.path().join("big.apk");
    let data = vec![b'A'; 4096];
    make_zip(
        &big_apk,
        &[("big.bin", &data, None, CompressionMethod::Deflated)],
    );
    let limits = IntakeLimits {
        max_entry_bytes: 1024,
        ..IntakeLimits::default()
    };
    let err = extract_archive(&big_apk, &dir.path().join("o1"), &limits).expect_err("entry cap");
    assert!(matches!(err, NativeError::EntryTooLarge { .. }));

    // Archive total too large
    let total_apk = dir.path().join("total.apk");
    make_zip(
        &total_apk,
        &[
            ("a.bin", &vec![b'A'; 600], None, CompressionMethod::Stored),
            ("b.bin", &vec![b'B'; 600], None, CompressionMethod::Stored),
        ],
    );
    let limits = IntakeLimits {
        max_total_bytes: 1000,
        ..IntakeLimits::default()
    };
    let err = extract_archive(&total_apk, &dir.path().join("o2"), &limits).expect_err("total cap");
    assert!(matches!(err, NativeError::ArchiveTooLarge { .. }));

    // Too many entries
    let limits = IntakeLimits {
        max_file_count: 1,
        ..IntakeLimits::default()
    };
    let err = extract_archive(&total_apk, &dir.path().join("o3"), &limits).expect_err("count cap");
    assert!(matches!(err, NativeError::TooManyEntries { .. }));

    // Compression ratio exceeded
    let ratio_apk = dir.path().join("ratio.apk");
    let zeroes = vec![0u8; 256 * 1024];
    make_zip(
        &ratio_apk,
        &[("zero.bin", &zeroes, None, CompressionMethod::Deflated)],
    );
    let limits = IntakeLimits {
        max_compression_ratio: 10.0,
        ratio_check_min_bytes: 1024,
        ..IntakeLimits::default()
    };
    let err = extract_archive(&ratio_apk, &dir.path().join("o4"), &limits).expect_err("ratio cap");
    assert!(matches!(err, NativeError::CompressionRatioExceeded { .. }));
}

// ---------------------------------------------------------------------------
// Stage 1: Manifest parser tests (plain XML & binary AXML)
// ---------------------------------------------------------------------------

#[test]
fn plain_xml_manifest_extracts_metadata_and_findings() {
    let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.vuln"
    android:versionName="2.1.0"
    android:versionCode="42">
    <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="33" />
    <uses-permission android:name="android.permission.INTERNET" />
    <permission android:name="com.example.vuln.PERM_ADMIN" android:protectionLevel="dangerous" />
    <application
        android:name=".App"
        android:debuggable="true"
        android:allowBackup="true"
        android:usesCleartextTraffic="true">
        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
        <activity android:name=".DeepLinkActivity">
            <intent-filter android:autoVerify="true">
                <action android:name="android.intent.action.VIEW" />
                <category android:name="android.intent.category.DEFAULT" />
                <data android:scheme="https" android:host="app.example.com" android:pathPrefix="/open" />
            </intent-filter>
        </activity>
        <provider
            android:name=".SecretProvider"
            android:exported="true"
            android:authorities="com.example.vuln.secrets" />
        <service
            android:name=".ProtectedService"
            android:exported="true"
            android:permission="com.example.vuln.SIG_PERM" />
    </application>
</manifest>"#;

    let parsed = parse_manifest_bytes(xml.as_bytes()).expect("parse xml");
    let m = &parsed.metadata;
    assert_eq!(m.package_name, "com.example.vuln");
    assert_eq!(m.version_name.as_deref(), Some("2.1.0"));
    assert_eq!(m.version_code, Some(42));
    assert_eq!(m.min_sdk, Some(21));
    assert_eq!(m.target_sdk, Some(33));
    assert!(m.debuggable);
    assert_eq!(m.allow_backup, Some(true));
    assert_eq!(m.uses_cleartext_traffic, Some(true));
    assert_eq!(m.permissions.len(), 2);

    let deeplink_act = m
        .components
        .iter()
        .find(|c| c.name == "com.example.vuln.DeepLinkActivity")
        .expect("deeplink activity");
    assert!(deeplink_act.exported);
    assert!(!deeplink_act.exported_explicit);
    assert_eq!(deeplink_act.deep_links.len(), 1);
    assert_eq!(deeplink_act.deep_links[0].scheme, "https");
    assert_eq!(
        deeplink_act.deep_links[0].host.as_deref(),
        Some("app.example.com")
    );
    assert_eq!(deeplink_act.deep_links[0].path.as_deref(), Some("/open"));
    assert!(deeplink_act.deep_links[0].auto_verify);

    let provider = m
        .components
        .iter()
        .find(|c| c.kind == ComponentKind::Provider)
        .expect("provider");
    assert_eq!(provider.authorities, vec!["com.example.vuln.secrets"]);

    let rules: Vec<&str> = parsed.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(rules.contains(&"manifest.debuggable"));
    assert!(rules.contains(&"manifest.allow_backup"));
    assert!(rules.contains(&"manifest.cleartext_traffic"));
    assert!(rules.contains(&"manifest.dangerous_custom_permission"));
    // DeepLinkActivity and SecretProvider flagged; MainActivity (launcher-only) and ProtectedService skipped.
    assert!(parsed
        .findings
        .iter()
        .any(|f| f.title.contains("SecretProvider") && f.severity == Severity::High));
    assert!(parsed
        .findings
        .iter()
        .any(|f| f.title.contains("DeepLinkActivity")));
    assert!(!parsed
        .findings
        .iter()
        .any(|f| f.title.contains("MainActivity")));
    assert!(!parsed
        .findings
        .iter()
        .any(|f| f.title.contains("ProtectedService")));
}

#[test]
fn binary_axml_manifest_parses_identically() {
    let mut b = AxmlBuilder::new();
    b.start_elem(
        "manifest",
        1,
        &[
            ("package", AttrVal::Str("com.example.bin")),
            ("versionName", AttrVal::Str("1.0.3")),
            ("versionCode", AttrVal::Int(103)),
        ],
    );
    b.start_elem(
        "uses-sdk",
        2,
        &[
            ("minSdkVersion", AttrVal::Int(23)),
            ("targetSdkVersion", AttrVal::Int(34)),
        ],
    );
    b.end_elem("uses-sdk", 2);
    b.start_elem(
        "application",
        3,
        &[
            ("debuggable", AttrVal::Bool(true)),
            ("allowBackup", AttrVal::Bool(false)),
            ("usesCleartextTraffic", AttrVal::Bool(true)),
        ],
    );
    b.start_elem(
        "receiver",
        4,
        &[
            ("name", AttrVal::Str(".SyncReceiver")),
            ("exported", AttrVal::Bool(true)),
        ],
    );
    b.end_elem("receiver", 4);
    b.end_elem("application", 5);
    b.end_elem("manifest", 6);

    let bytes = b.build();
    assert!(is_axml(&bytes));

    let parsed = parse_manifest_bytes(&bytes).expect("parse axml");
    assert_eq!(parsed.metadata.package_name, "com.example.bin");
    assert_eq!(parsed.metadata.version_name.as_deref(), Some("1.0.3"));
    assert_eq!(parsed.metadata.version_code, Some(103));
    assert_eq!(parsed.metadata.min_sdk, Some(23));
    assert_eq!(parsed.metadata.target_sdk, Some(34));
    assert!(parsed.metadata.debuggable);
    assert_eq!(parsed.metadata.allow_backup, Some(false));
    assert_eq!(parsed.metadata.uses_cleartext_traffic, Some(true));
    assert_eq!(parsed.metadata.components.len(), 1);
    assert_eq!(
        parsed.metadata.components[0].name,
        "com.example.bin.SyncReceiver"
    );

    let rules: Vec<&str> = parsed.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(rules.contains(&"manifest.debuggable"));
    assert!(rules.contains(&"manifest.cleartext_traffic"));
    assert!(rules.contains(&"manifest.exported_component_no_permission"));
    assert!(!rules.contains(&"manifest.allow_backup"));
}

// ---------------------------------------------------------------------------
// Stage 1: Framework, packer & ABI detection tests
// ---------------------------------------------------------------------------

#[test]
fn detects_frameworks_packers_and_abis() {
    assert_eq!(
        detect_frameworks(&[inv("classes.dex")], None),
        vec![FrameworkKind::JavaKotlin]
    );
    assert_eq!(
        detect_frameworks(&[inv("lib/arm64-v8a/libflutter.so")], None),
        vec![FrameworkKind::Flutter]
    );
    assert_eq!(
        detect_frameworks(&[inv("lib/arm64-v8a/libil2cpp.so")], None),
        vec![FrameworkKind::UnityIl2Cpp]
    );
    assert_eq!(
        detect_frameworks(&[inv("assets/bin/Data/Managed/Assembly-CSharp.dll")], None),
        vec![FrameworkKind::UnityMono]
    );
    assert_eq!(
        detect_frameworks(&[inv("lib/arm64-v8a/libmonodroid.so")], None),
        vec![FrameworkKind::Xamarin]
    );
    assert_eq!(
        detect_frameworks(&[inv("assets/capacitor.config.json")], None),
        vec![FrameworkKind::Capacitor]
    );

    // Hermes magic byte inspection
    let dir = TempDir::new().expect("tempdir");
    let bundle = dir.path().join("assets").join("index.android.bundle");
    std::fs::create_dir_all(bundle.parent().expect("parent")).expect("mkdir");
    let mut payload = HERMES_BYTECODE_MAGIC.to_vec();
    payload.extend_from_slice(&[0x00, 0x00, 0x00, 0x54]);
    std::fs::write(&bundle, &payload).expect("write bundle");
    assert_eq!(
        detect_frameworks(&[inv("assets/index.android.bundle")], Some(dir.path())),
        vec![FrameworkKind::ReactNativeHermes]
    );

    // Packers & ABIs
    let inventory = vec![
        inv("lib/arm64-v8a/libjiagu.so"),
        inv("lib/armeabi-v7a/libpairipcore.so"),
    ];
    let packers = detect_packers(&inventory, None);
    assert_eq!(packers.len(), 2);
    assert_eq!(
        detect_abis(&inventory),
        vec!["arm64-v8a".to_string(), "armeabi-v7a".to_string()]
    );
}

// ---------------------------------------------------------------------------
// Property tests
// ---------------------------------------------------------------------------

proptest! {
    #[test]
    fn sanitize_zip_entry_path_never_escapes_root(raw in ".*") {
        if let Ok(clean) = sanitize_zip_entry_path(&raw) {
            prop_assert!(!clean.as_os_str().is_empty());
            for comp in clean.components() {
                prop_assert!(matches!(comp, Component::Normal(_)));
            }
        }
    }

    #[test]
    fn axml_parser_never_panics_on_arbitrary_bytes(data in proptest::collection::vec(any::<u8>(), 0..512)) {
        // Test raw bytes and bytes prefixed with the AXML root magic header.
        let _ = parse_manifest_bytes(&data);
        let mut with_magic = vec![0x03, 0x00, 0x08, 0x00];
        with_magic.extend_from_slice(&data);
        let _ = parse_manifest_bytes(&with_magic);
    }
}
