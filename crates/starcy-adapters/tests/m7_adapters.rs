use std::path::PathBuf;
use std::sync::Arc;

use starcy_adapters::{
    analyze_capacitor_config, analyze_cordova_config_xml, inspect_hermes_bundle, normalize_blutter,
    normalize_flowdroid, normalize_ghidra, normalize_hermes, normalize_rizin, normalize_unity,
    parse_blutter_output, parse_flowdroid_output, parse_ghidra_json, parse_hermes_output,
    parse_rizin_json, parse_unity_output, BlutterAdapter, FlowdroidAdapter, GhidraAdapter,
    HermesAdapter, RizinAdapter, ToolAdapter, UnityAdapter, HERMES_BYTECODE_MAGIC,
};
use starcy_model::{
    AppContext, AppMetadata, Category, FileInventoryEntry, FrameworkKind, Hashes, InputFormat,
    Severity,
};
use tempfile::tempdir;
use tokio::sync::Semaphore;

fn base_ctx(inventory: Vec<&str>, frameworks: Vec<FrameworkKind>) -> AppContext {
    AppContext {
        input_path: PathBuf::from("sample.apk"),
        format: InputFormat::Apk,
        hashes: Hashes {
            sha256: "deadbeef".into(),
            sha1: "cafe".into(),
            md5: "babe".into(),
            size_bytes: 1024,
        },
        workdir: PathBuf::from("work"),
        extracted_dir: None,
        apktool_dir: None,
        jadx_dir: None,
        inventory: inventory
            .into_iter()
            .map(|p| FileInventoryEntry {
                path: p.to_string(),
                size_bytes: 128,
                compressed_size_bytes: 64,
                is_dir: false,
                sha256: None,
                split: None,
            })
            .collect(),
        metadata: AppMetadata {
            package_name: "com.example.app".into(),
            frameworks,
            ..AppMetadata::default()
        },
        splits: Vec::new(),
        split_paths: Vec::new(),
    }
}

fn sem() -> Arc<Semaphore> {
    Arc::new(Semaphore::new(4))
}

#[test]
fn blutter_applies_only_for_flutter() {
    let adapter = BlutterAdapter::new(sem(), None);

    let plain = base_ctx(
        vec!["classes.dex", "lib/arm64-v8a/libnative.so"],
        vec![FrameworkKind::JavaKotlin],
    );
    assert!(!adapter.applies(&plain));

    let by_framework = base_ctx(vec!["classes.dex"], vec![FrameworkKind::Flutter]);
    assert!(adapter.applies(&by_framework));

    let by_libapp = base_ctx(vec!["lib/arm64-v8a/libapp.so"], vec![]);
    assert!(adapter.applies(&by_libapp));

    let hermes_ctx = base_ctx(
        vec!["assets/index.android.bundle"],
        vec![FrameworkKind::ReactNativeHermes],
    );
    assert!(!adapter.applies(&hermes_ctx));
}

#[test]
fn hermes_applies_only_for_hermes_signatures() -> Result<(), Box<dyn std::error::Error>> {
    let adapter = HermesAdapter::new(sem(), None);

    let plain = base_ctx(
        vec!["classes.dex", "assets/config.json"],
        vec![FrameworkKind::JavaKotlin],
    );
    assert!(!adapter.applies(&plain));

    let by_framework = base_ctx(vec!["classes.dex"], vec![FrameworkKind::ReactNativeHermes]);
    assert!(adapter.applies(&by_framework));

    let by_hbc = base_ctx(vec!["assets/app.hbc"], vec![]);
    assert!(adapter.applies(&by_hbc));

    // Magic-byte inspection on extracted bundle.
    let dir = tempdir()?;
    let assets = dir.path().join("assets");
    std::fs::create_dir_all(&assets)?;
    let mut bytes = vec![0u8; 64];
    bytes[..8].copy_from_slice(&HERMES_BYTECODE_MAGIC);
    std::fs::write(assets.join("index.android.bundle"), &bytes)?;

    let mut magic_ctx = base_ctx(vec!["assets/index.android.bundle"], vec![]);
    magic_ctx.extracted_dir = Some(dir.path().to_path_buf());
    assert!(adapter.applies(&magic_ctx));

    // Non-Hermes JS bundle must NOT trigger.
    std::fs::write(
        assets.join("index.android.bundle"),
        b"console.log('plain jsc');",
    )?;
    assert!(!adapter.applies(&magic_ctx));
    Ok(())
}

#[test]
fn unity_applies_only_for_unity_artifacts() {
    let adapter = UnityAdapter::new(sem(), None);

    let plain = base_ctx(
        vec!["classes.dex", "lib/arm64-v8a/libfoo.so"],
        vec![FrameworkKind::JavaKotlin],
    );
    assert!(!adapter.applies(&plain));

    assert!(adapter.applies(&base_ctx(vec![], vec![FrameworkKind::UnityIl2Cpp])));
    assert!(adapter.applies(&base_ctx(vec![], vec![FrameworkKind::UnityMono])));
    assert!(adapter.applies(&base_ctx(vec!["lib/arm64-v8a/libil2cpp.so"], vec![])));
    assert!(adapter.applies(&base_ctx(
        vec!["assets/bin/Data/Managed/Metadata/global-metadata.dat"],
        vec![],
    )));
    assert!(adapter.applies(&base_ctx(
        vec!["assets/bin/Data/Managed/Assembly-CSharp.dll"],
        vec![],
    )));
}

#[test]
fn deep_adapters_strictly_gated_on_deep_mode() {
    let ctx_with_so = base_ctx(
        vec!["classes.dex", "lib/arm64-v8a/libcrypto_app.so"],
        vec![],
    );
    let ctx_no_so = base_ctx(vec!["classes.dex"], vec![]);

    let fd_default = FlowdroidAdapter::new(sem(), None);
    let fd_deep = FlowdroidAdapter::deep(sem(), None);
    assert!(!fd_default.applies(&ctx_with_so));
    assert!(fd_deep.applies(&ctx_with_so));
    assert!(!FlowdroidAdapter::applies_deep(&ctx_with_so, false));
    assert!(FlowdroidAdapter::applies_deep(&ctx_with_so, true));

    let gh_default = GhidraAdapter::new(sem(), None);
    let gh_deep = GhidraAdapter::deep(sem(), None)
        .with_flagged_libs(vec!["lib/arm64-v8a/libcrypto_app.so".into()]);
    assert!(!gh_default.applies(&ctx_with_so));
    assert!(gh_deep.applies(&ctx_with_so));
    assert!(!GhidraAdapter::applies_deep(&ctx_no_so, true, &[]));

    let rz_default = RizinAdapter::new(sem(), None);
    let rz_deep = RizinAdapter::deep(sem(), None);
    assert!(!rz_default.applies(&ctx_with_so));
    assert!(rz_deep.applies(&ctx_with_so));
    assert!(!RizinAdapter::applies_deep(&ctx_no_so, true, &[]));
}

#[test]
fn blutter_fixture_normalizes_urls_hints_and_version() {
    let pp = r#"
Dart version: 3.3.1
[pp+0x10] "http://insecure.example.com/api/v1/login"
[pp+0x18] "https://secure.example.com/health"
[pp+0x20] "package:myapp/services/auth_service.dart"
"#;
    let objs = "[Obj] AuthController\nclass PaymentClient\n";
    let summary = parse_blutter_output(pp, objs);

    assert_eq!(summary.dart_version.as_deref(), Some("3.3.1"));
    assert!(summary
        .class_hints
        .iter()
        .any(|h| h == "package:myapp/services/auth_service.dart"));
    assert!(summary.class_hints.iter().any(|h| h == "AuthController"));
    assert_eq!(summary.urls.len(), 2);

    let findings = normalize_blutter(&summary);
    assert!(findings
        .iter()
        .any(|f| f.category == Category::Network
            && f.summary.contains("http://insecure.example.com")));
    assert!(findings
        .iter()
        .any(|f| f.rule_id == "blutter.dart_aot_inventory"));
}

#[test]
fn hermes_pure_rust_inspector_and_disasm_normalizer() {
    let mut bundle = vec![0u8; 64];
    bundle[..8].copy_from_slice(&HERMES_BYTECODE_MAGIC);
    bundle[8..12].copy_from_slice(&94u32.to_le_bytes()); // bytecode version 94
    bundle[32..36].copy_from_slice(&2048u32.to_le_bytes()); // file length
    bundle[40..44].copy_from_slice(&12u32.to_le_bytes()); // function count
    bundle[52..56].copy_from_slice(&45u32.to_le_bytes()); // string count
    bundle.extend_from_slice(
        b"\x00http://api.insecure.local/token\x00AIzaSyD-1234567890123456789012345678901\x00",
    );

    let info = inspect_hermes_bundle(&bundle);
    assert!(info.is_hermes);
    assert_eq!(info.bytecode_version, Some(94));
    assert_eq!(info.file_length, Some(2048));
    assert_eq!(info.function_count, Some(12));
    assert_eq!(info.string_count, Some(45));
    assert!(info
        .endpoints
        .iter()
        .any(|e| e.cleartext && e.url.contains("api.insecure.local")));
    assert!(!info.secrets.is_empty());
    // Secret must be masked (never raw).
    assert!(!info.secrets[0]
        .redacted_match
        .contains("12345678901234567890"));

    let disasm = "Function<submitLogin>(r0)\nconst url = 'http://legacy.example.org/auth';\n";
    let parsed = parse_hermes_output(disasm);
    assert!(parsed.function_hints.contains(&"submitLogin".to_string()));
    let findings = normalize_hermes(&parsed);
    assert!(findings.iter().any(|f| f.category == Category::Network));
}

#[test]
fn unity_and_hybrid_config_helpers_normalize_findings() {
    let dump = "Il2Cpp dump\npublic class PlayerWallet\nhttp://game-api.example.com/score\n";
    let summary = parse_unity_output(dump);
    assert_eq!(summary.backend, "il2cpp");
    assert!(summary.type_hints.contains(&"PlayerWallet".to_string()));
    let findings = normalize_unity(&summary);
    assert!(findings
        .iter()
        .any(|f| f.rule_id == "unity.runtime_inventory"));
    assert!(findings.iter().any(|f| f.category == Category::Network));

    let cap_json = r#"{
        "server": {
            "cleartext": true,
            "url": "http://dev.example.com",
            "allowNavigation": ["*"]
        },
        "android": {
            "allowMixedContent": true,
            "webContentsDebuggingEnabled": true
        }
    }"#;
    let cap_findings = analyze_capacitor_config(cap_json, "assets/capacitor.config.json");
    assert_eq!(cap_findings.len(), 5);

    let cordova_xml = r#"<widget>
        <access origin="*" />
        <allow-navigation href="http://cdn.example.com/*" />
        <preference name="android-usesCleartextTraffic" value="true" />
    </widget>"#;
    let cord_findings = analyze_cordova_config_xml(cordova_xml, "res/xml/config.xml");
    assert_eq!(cord_findings.len(), 3);
}

#[test]
fn flowdroid_xml_and_json_parse_and_normalize() -> Result<(), Box<dyn std::error::Error>> {
    let xml = r#"<DataFlowResults>
      <Results>
        <Result>
          <Sink Statement="android.util.Log.d(&quot;TAG&quot;, r1)" Method="com.example.Net.send" />
          <Sources>
            <Source Statement="getDeviceId()" Method="com.example.Id.read">
              <TaintPath>
                <PathElement Statement="r0 = getDeviceId()" Method="com.example.Id.read" />
                <PathElement Statement="r1 = r0" Method="com.example.Bridge.wrap" />
              </TaintPath>
            </Source>
          </Sources>
        </Result>
      </Results>
    </DataFlowResults>"#;

    let paths = parse_flowdroid_output(xml)?;
    assert_eq!(paths.len(), 1);
    assert_eq!(paths[0].steps.len(), 2);

    let findings = normalize_flowdroid(&paths);
    assert_eq!(findings.len(), 1);
    assert!(findings[0].summary.contains("getDeviceId()"));
    assert!(findings[0].summary.contains("android.util.Log.d"));
    assert_eq!(findings[0].reachability.example_path.len(), 4);

    let json = r#"{"results":[{"source":"getImei()","sink":"HttpClient.execute()","source_location":"A.read","sink_location":"B.post","steps":["String s = imei"]}]}"#;
    let jpaths = parse_flowdroid_output(json)?;
    assert_eq!(jpaths.len(), 1);
    let jfindings = normalize_flowdroid(&jpaths);
    assert_eq!(jfindings[0].severity, Severity::High);
    Ok(())
}

#[test]
fn ghidra_and_rizin_fixtures_normalize_expected_findings() -> Result<(), Box<dyn std::error::Error>>
{
    let ghidra_json = r#"{
        "binary": "lib/arm64-v8a/libnative.so",
        "arch": "AARCH64:LE:64:v8A",
        "functions": [
            {"name": "FUN_00101234", "address": "0x101234", "suspicious": true, "reason": "xor string loop", "calls": ["strcmp"]}
        ],
        "jni_exports": ["Java_com_example_Native_run"],
        "crypto_calls": ["DES_ecb_encrypt"],
        "exec_calls": ["system"]
    }"#;
    let gh_report = parse_ghidra_json(ghidra_json)?;
    let gh_findings = normalize_ghidra(&gh_report);
    assert_eq!(gh_findings.len(), 4);
    assert!(gh_findings
        .iter()
        .any(|f| f.rule_id == "ghidra.native_exec_call" && f.severity == Severity::High));
    assert!(gh_findings
        .iter()
        .any(|f| f.rule_id == "ghidra.native_crypto_call"));
    assert!(gh_findings
        .iter()
        .any(|f| f.rule_id == "ghidra.suspicious_function"));
    assert!(gh_findings
        .iter()
        .any(|f| f.rule_id == "ghidra.jni_exports"));

    let rizin_json = r#"{
        "bin": {"arch": "arm", "bits": 64, "os": "android", "pic": true, "nx": true},
        "imports": [
            {"name": "system", "vaddr": 4096, "type": "FUNC", "bind": "GLOBAL"},
            {"name": "MD5_Init", "vaddr": 4128, "type": "FUNC", "bind": "GLOBAL"}
        ],
        "exports": [
            {"name": "JNI_OnLoad", "vaddr": 8192, "type": "FUNC", "bind": "GLOBAL"}
        ],
        "strings": [
            {"string": "http://native-fallback.example.com/ping", "vaddr": 12288, "section": ".rodata"}
        ]
    }"#;
    let rz_report = parse_rizin_json(rizin_json)?;
    let rz_findings = normalize_rizin(&rz_report, "lib/arm64-v8a/libnative.so");
    assert_eq!(rz_findings.len(), 4);
    assert!(rz_findings
        .iter()
        .any(|f| f.rule_id == "rizin.dangerous_import" && f.severity == Severity::High));
    assert!(rz_findings
        .iter()
        .any(|f| f.rule_id == "rizin.weak_crypto_import"));
    assert!(rz_findings.iter().any(|f| f.rule_id == "rizin.jni_exports"));
    assert!(rz_findings.iter().any(|f| f.category == Category::Network));
    Ok(())
}
