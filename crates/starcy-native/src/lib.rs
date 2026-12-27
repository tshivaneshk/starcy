//! Pure-Rust Stage 0 intake, Stage 1 manifest parsing, framework detection,
//! Stage 3a ELF `checksec`, in-process YARA-X scanning, native YAML rule
//! engine, library fingerprinting, and DEX metadata inspection.

pub mod api34_checks;
pub mod apksig;
pub mod checksec;
pub mod dex_meta;
pub mod error;
pub mod framework;
pub mod intake;
pub mod jni_surface;
pub mod lib_fingerprint;
pub mod manifest;
pub mod nsc;
pub mod rules_engine;
pub mod yara_scan;

pub use api34_checks::{check_api34_manifest, check_api34_source};
pub use apksig::inspect_apk_signing_native;
pub use jni_surface::{
    analyze_native_surface_bytes, build_surface_from_symbols, demangle_jni_export, JniExport,
    NativeAttackSurface, UNSAFE_LIBC_SYMBOLS,
};

pub use checksec::{
    analyze_elf_bytes, analyze_elf_file, build_framework_aware_native_findings,
    check_apk_so_zip_alignment_16k, compute_checksec, extract_embedded_versions,
    resolve_native_lib_role, ElfAnalysis, EmbeddedLibVersion, CHECKSEC_TOOL_NAME, PAGE_SIZE_16K,
};
pub use dex_meta::{
    compute_unused_permissions, descriptor_to_dotted, is_dex_magic, is_ignored_library_permission,
    is_normal_permission, parse_dex_bytes, parse_dex_dir, parse_dex_file,
    reconcile_unused_permissions, DexMetadata,
};
pub use error::NativeError;
pub use framework::{
    detect_abis, detect_frameworks, detect_packers, is_hermes_bytecode_header,
    HERMES_BYTECODE_MAGIC,
};
pub use intake::{
    build_inventory_from_dir, compute_hashes, detect_input_format, extract_archive,
    extract_archive_with_duplicates, run_intake, run_intake_multi, sanitize_zip_entry_path,
    IntakeLimits, IntakeResult, DEFAULT_MAX_COMPRESSION_RATIO, DEFAULT_MAX_ENTRY_BYTES,
    DEFAULT_MAX_FILE_COUNT, DEFAULT_MAX_TOTAL_BYTES, STREAM_BUFFER_SIZE,
};
pub use lib_fingerprint::{
    detect_outdated_or_prerelease_components, fingerprint_apk_zip, fingerprint_dir,
    fingerprint_metadata_entry, fingerprint_package_prefixes, is_valid_version, merge_components,
};
pub use manifest::{
    decode_android_xml_bytes, is_axml, parse_manifest_bytes, parse_manifest_file,
    read_android_xml_file, scan_fileprovider_paths, ParsedManifest,
};
pub use nsc::{parse_network_security_config_xml, parse_nsc_from_dir, parse_nsc_from_dirs};
pub use rules_engine::{
    detect_language_from_path, mask_snippet_secrets, scan_dir_with_native_rules,
    test_rules_fixtures, FixtureReport, FixtureResult, RuleSummary, RulesEngine, StarcyRule,
    DEFAULT_MAX_RULE_FILE_BYTES, STARCY_RULES_TOOL_NAME,
};
pub use yara_scan::{
    scan_dir_with_rules, YaraMatch, YaraScanner, DEFAULT_MAX_SCAN_FILE_BYTES, YARA_TOOL_NAME,
};
