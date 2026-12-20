use starcy_toolmgr::{
    android_sdk_bin_dirs, discover_tool, parse_java_version, parse_python_version, sha256_file,
    verify_sha256, DiscoveryConfig, DiscoverySource, InstallAction, ToolError, ToolManager,
    ToolStatus, ToolsLockfile,
};
use std::fs;
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn parse_java_versions() {
    let cases = [
        (
            "openjdk version \"17.0.10\" 2024-01-16\r\nOpenJDK Runtime Environment",
            Some((17, 0, "17.0.10")),
        ),
        (
            "openjdk version \"21.0.2\" 2024-01-16 LTS\nOpenJDK 64-Bit Server VM",
            Some((21, 0, "21.0.2")),
        ),
        (
            "openjdk version \"25\" 2025-09-16\nOpenJDK Runtime Environment",
            Some((25, 0, "25")),
        ),
        (
            "openjdk version \"25.0.1\" 2025-10-21",
            Some((25, 0, "25.0.1")),
        ),
        ("openjdk 25-ea 2025-06-17", Some((25, 0, "25-ea"))),
        (
            "java version \"1.8.0_401\"\r\nJava(TM) SE Runtime Environment",
            Some((8, 0, "1.8.0_401")),
        ),
        ("not a java output", None),
    ];

    for (input, expected) in cases {
        let got = parse_java_version(input);
        let expected = expected.map(|(maj, min, ver)| (maj, min, ver.to_string()));
        assert_eq!(got, expected, "input: {input}");
    }
}

#[test]
fn parse_python_versions() {
    let cases = [
        ("Python 3.10.12\r\n", Some((3, 10, "3.10.12"))),
        ("Python 3.13.1\n", Some((3, 13, "3.13.1"))),
        ("Python 3.9.18", Some((3, 9, "3.9.18"))),
        ("Python 3.12.0b1", Some((3, 12, "3.12.0b1"))),
        ("Python 2.7.18", Some((2, 7, "2.7.18"))),
        ("no python here", None),
    ];

    for (input, expected) in cases {
        let got = parse_python_version(input);
        let expected = expected.map(|(maj, min, ver)| (maj, min, ver.to_string()));
        assert_eq!(got, expected, "input: {input}");
    }
}

#[test]
fn default_lockfile_parses_all_required_tools() -> TestResult {
    let lock = ToolsLockfile::default_lockfile()?;
    let required = [
        "jadx",
        "apktool",
        "aapt2",
        "apksigner",
        "apkid",
        "gitleaks",
        "apkleaks",
        "semgrep",
        "syft",
        "osv-scanner",
        "quark",
        "androguard",
        "lief",
        "dot",
        "blutter",
        "hermes",
        "flowdroid",
        "ghidra",
        "rizin",
        "baksmali",
        "dex2jar",
    ];
    for id in required {
        assert!(lock.tools.contains_key(id), "missing tool entry: {id}");
        let spec = &lock.tools[id];
        assert!(
            !spec.pinned,
            "tool {id} should not be falsely marked pinned without verified hashes"
        );
        assert!(
            spec.url.is_none() && spec.sha256.is_none(),
            "tool {id} should not contain placeholder/fake url or sha256"
        );
    }
    Ok(())
}

#[test]
fn lockfile_validation_rejects_invalid_entries() {
    let bad_schema = r#"
schema_version = 99
"#;
    assert!(matches!(
        ToolsLockfile::from_toml_str(bad_schema),
        Err(ToolError::LockfileInvalid(_))
    ));

    let pinned_missing_sha = r#"
schema_version = 1
[tools.demo]
kind = "binary"
version = "1.0.0"
pinned = true
url = "https://example.invalid/demo.zip"
"#;
    assert!(matches!(
        ToolsLockfile::from_toml_str(pinned_missing_sha),
        Err(ToolError::LockfileInvalid(_))
    ));

    let bad_sha = r#"
schema_version = 1
[tools.demo]
kind = "binary"
version = "1.0.0"
sha256 = "not-a-valid-sha256"
"#;
    assert!(matches!(
        ToolsLockfile::from_toml_str(bad_sha),
        Err(ToolError::LockfileInvalid(_))
    ));
}

#[test]
fn sha256_verify_pass_and_mismatch() -> TestResult {
    let tmp = TempDir::new()?;
    let file_path = tmp.path().join("sample with spaces.bin");
    fs::write(&file_path, b"starcy")?;

    let digest = sha256_file(&file_path)?;
    assert_eq!(digest.len(), 64);

    // Case-insensitive match passes.
    verify_sha256(&file_path, &digest.to_ascii_uppercase())?;

    // Wrong digest fails with ChecksumMismatch.
    let wrong = "0".repeat(64);
    let err = verify_sha256(&file_path, &wrong);
    assert!(matches!(err, Err(ToolError::ChecksumMismatch { .. })));

    // Invalid format fails cleanly.
    let fmt_err = verify_sha256(&file_path, "abc");
    assert!(matches!(fmt_err, Err(ToolError::InvalidSha256Format(_))));
    Ok(())
}

#[test]
fn discovery_prefers_local_tools_with_spaces_and_sorts_sdk_build_tools() -> TestResult {
    let tmp = TempDir::new()?;
    let tools_dir = tmp.path().join("my tools dir");
    let jadx_bin = tools_dir.join("jadx").join("bin");
    fs::create_dir_all(&jadx_bin)?;
    let exe_name = if cfg!(windows) { "jadx.bat" } else { "jadx" };
    let jadx_file = jadx_bin.join(exe_name);
    fs::write(&jadx_file, b"echo jadx")?;

    let mut cfg = DiscoveryConfig::with_tools_dir(&tools_dir);
    cfg.include_android_sdk = false;
    cfg.include_path_env = false;

    let found = discover_tool("jadx", &["jadx".to_string()], &cfg)
        .ok_or("expected jadx to be discovered")?;
    assert_eq!(found.source, DiscoverySource::LocalTools);
    assert_eq!(found.path, jadx_file);

    // Android SDK build-tools numeric descending sort.
    let sdk = tmp.path().join("sdk");
    fs::create_dir_all(sdk.join("build-tools").join("9.0.0"))?;
    fs::create_dir_all(sdk.join("build-tools").join("34.0.0"))?;
    fs::create_dir_all(sdk.join("build-tools").join("35.0.0"))?;
    let dirs = android_sdk_bin_dirs(&sdk);
    assert!(dirs[0].ends_with("35.0.0"));
    assert!(dirs[1].ends_with("34.0.0"));
    assert!(dirs[2].ends_with("9.0.0"));
    Ok(())
}

#[test]
fn manager_refuses_unpinned_install_and_flags_bad_checksum_on_locate() -> TestResult {
    let tmp = TempDir::new()?;
    let tools_dir = tmp.path().join("tools");
    let bin_dir = tools_dir.join("demo");
    fs::create_dir_all(&bin_dir)?;
    let exe_name = if cfg!(windows) { "demo.exe" } else { "demo" };
    let demo_path = bin_dir.join(exe_name);
    fs::write(&demo_path, b"good-binary")?;
    let good_sha = sha256_file(&demo_path)?;

    // 1. Matching pinned hash passes locate().
    let toml_ok = format!(
        r#"
schema_version = 1
[tools.demo]
kind = "binary"
version = "1.0.0"
pinned = true
url = "https://example.invalid/demo.exe"
sha256 = "{good_sha}"
executables = ["demo"]
install_hint = "install demo"

[tools.unpinned_tool]
kind = "binary"
version = "1.0.0"
pinned = false
executables = ["unpinned_tool"]
install_hint = "manual install unpinned_tool"
"#
    );
    let lock_ok = ToolsLockfile::from_toml_str(&toml_ok)?;
    let mut cfg = DiscoveryConfig::with_tools_dir(&tools_dir);
    cfg.include_android_sdk = false;
    cfg.include_path_env = false;

    let mgr = ToolManager::new(lock_ok, cfg);
    assert_eq!(mgr.locate("demo")?, demo_path);

    let install = mgr.install(&["unpinned_tool".to_string()]);
    assert_eq!(install.items.len(), 1);
    assert_eq!(install.items[0].action, InstallAction::SkippedUnpinned);
    assert!(install.items[0].fix_command.is_some());

    // 2. Tampered file fails locate() and shows VerificationFailed in doctor().
    fs::write(&demo_path, b"tampered-binary")?;
    assert!(matches!(
        mgr.locate("demo"),
        Err(ToolError::ChecksumMismatch { .. })
    ));

    let report = mgr.doctor();
    let demo_report = report
        .tools
        .iter()
        .find(|t| t.id == "demo")
        .ok_or("demo not in doctor report")?;
    assert_eq!(demo_report.status, ToolStatus::VerificationFailed);
    assert_eq!(report.summary.verification_failed, 1);

    // 3. Local verified install succeeds with right hash and fails with wrong hash.
    let incoming = tmp.path().join("incoming.bin");
    fs::write(&incoming, b"verified-payload")?;
    let incoming_sha = sha256_file(&incoming)?;
    let installed = mgr.install_local_verified("unpinned_tool", &incoming, Some(&incoming_sha))?;
    assert!(installed.is_file());
    assert!(matches!(
        mgr.install_local_verified("unpinned_tool", &incoming, Some(&"f".repeat(64))),
        Err(ToolError::ChecksumMismatch { .. })
    ));
    Ok(())
}
