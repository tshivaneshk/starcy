use starcy_toolmgr::{
    android_sdk_bin_dirs, discover_tool, parse_java_version, parse_python_version, sha256_file,
    verify_sha256, DiscoveryConfig, DiscoverySource, InstallAction, ToolError, ToolManager,
    ToolStatus, ToolsLockfile,
};
use std::collections::BTreeMap;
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
        "il2cppdumper",
    ];
    for id in required {
        assert!(lock.tools.contains_key(id), "missing tool entry: {id}");
        let spec = &lock.tools[id];
        if spec.pinned {
            assert!(
                spec.url
                    .as_deref()
                    .is_some_and(|u| u.starts_with("https://")),
                "pinned tool {id} must have an https:// url"
            );
            assert!(
                spec.sha256.is_some()
                    || spec.archive_sha256.is_some()
                    || !spec.allowed_sha256s.is_empty(),
                "pinned tool {id} must specify a verified SHA-256 digest"
            );
        }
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

#[test]
fn discovery_finds_stub_on_path_without_tools_dir_and_respects_priority() -> TestResult {
    let tmp = TempDir::new()?;
    let path_dir = tmp.path().join("fake_path_bin");
    fs::create_dir_all(&path_dir)?;

    let (stub_name, stub_body) = if cfg!(windows) {
        ("stubtool.cmd", "@echo off\r\necho stubtool 1.2.3\r\n")
    } else {
        ("stubtool", "#!/bin/sh\necho stubtool 1.2.3\n")
    };
    let path_stub = path_dir.join(stub_name);
    fs::write(&path_stub, stub_body)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&path_stub)?.permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&path_stub, perms)?;
    }

    // 1. No tools/ folder exists at all -> PATH resolves it.
    let nonexistent_tools = tmp.path().join("does_not_exist_tools");
    let mut cfg = DiscoveryConfig::with_tools_dir(&nonexistent_tools);
    cfg.include_android_sdk = false;
    cfg.include_path_env = true;
    cfg.path_env_override = Some(std::env::join_paths([&path_dir])?);

    let found = discover_tool("stubtool", &["stubtool".to_string()], &cfg)
        .ok_or("expected stubtool to be discovered on PATH")?;
    assert_eq!(found.source, DiscoverySource::PathEnv);
    assert_eq!(found.path, path_stub);

    // 2. LocalTools present -> bundled tools/ beats PathEnv.
    let local_tools = tmp.path().join("tools");
    let local_bin_dir = local_tools.join("stubtool");
    fs::create_dir_all(&local_bin_dir)?;
    let local_stub = local_bin_dir.join(stub_name);
    fs::write(&local_stub, stub_body)?;

    cfg.tools_dir = local_tools.clone();
    let found_local_over_path = discover_tool("stubtool", &["stubtool".to_string()], &cfg)
        .ok_or("expected stubtool to be discovered")?;
    assert_eq!(found_local_over_path.source, DiscoverySource::LocalTools);
    assert_eq!(found_local_over_path.path, local_stub);

    // 3. CliOverride beats PathEnv (and LocalTools).
    let override_dir = tmp.path().join("cli_override");
    fs::create_dir_all(&override_dir)?;
    let override_stub = override_dir.join(stub_name);
    fs::write(&override_stub, stub_body)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&override_stub)?.permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&override_stub, perms)?;
    }

    let mut overrides = BTreeMap::new();
    overrides.insert("stubtool".to_string(), override_stub.clone());
    cfg.overrides = overrides;

    let found_override = discover_tool("stubtool", &["stubtool".to_string()], &cfg)
        .ok_or("expected stubtool to be discovered via CliOverride")?;
    assert_eq!(found_override.source, DiscoverySource::CliOverride);
    assert_eq!(found_override.path, override_stub);

    // 4. Doctor runs execution probe on discovered stub and marks it usable.
    let toml = r#"
schema_version = 1
[tools.stubtool]
kind = "binary"
version = "1.2.3"
pinned = false
executables = ["stubtool", "st"]
version_args = ["--version"]
"#;
    let lock = ToolsLockfile::from_toml_str(toml)?;
    let mgr = ToolManager::new(lock, cfg);
    let report = mgr.doctor_for_profile(None);
    let tool = report
        .tools
        .iter()
        .find(|t| t.id == "stubtool")
        .ok_or("stubtool missing from doctor report")?;
    assert_eq!(tool.status, ToolStatus::Found);
    assert_eq!(tool.resolution_tier, Some(DiscoverySource::CliOverride));
    assert_eq!(tool.aliases_checked, vec!["stubtool", "st"]);
    assert!(tool.usable, "expected stubtool probe to succeed: {tool:?}");
    assert!(
        tool.probe_output
            .as_deref()
            .is_some_and(|s| s.contains("stubtool 1.2.3")),
        "unexpected probe_output: {:?}",
        tool.probe_output
    );
    Ok(())
}

#[test]
fn lockfile_includes_rizin_ghidra_blutter_aliases() -> TestResult {
    let lock = ToolsLockfile::default_lockfile()?;
    assert_eq!(
        lock.tools["rizin"].executables,
        vec!["rizin", "rz", "rz-bin"]
    );
    assert_eq!(
        lock.tools["ghidra"].executables,
        vec![
            "analyzeHeadless",
            "analyzeHeadless.bat",
            "ghidraRun",
            "ghidraRun.bat"
        ]
    );
    assert_eq!(
        lock.tools["blutter"].executables,
        vec!["blutter", "blutter.py"]
    );
    Ok(())
}
