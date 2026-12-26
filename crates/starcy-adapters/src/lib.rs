//! External tool adapter trait, hardened async subprocess runner, Stage 1
//! adapters (`aapt2`, `apksigner`, `apkid`), Stage 2/3a adapters (`jadx`,
//! `dex2jar`, `apktool`, `baksmali`, `gitleaks`, `apkleaks`, `secrets_native`),
//! and Stage 3 M3 adapters (`semgrep`, `syft`, `osv_scanner`, `androguard`,
//! `lief`, `quark`), and M7 conditional/deep-mode adapters (`blutter`,
//! `hermes`, `unity`, `flowdroid`, `ghidra`, `rizin`) for Starcy.

pub mod aapt2;
pub mod adapter;
pub mod androguard;
pub mod apkid;
pub mod apkleaks;
pub mod apksigner;
pub mod apktool;
pub mod blutter;
pub mod flowdroid;
pub mod ghidra;
pub mod gitleaks;
pub mod hermes;
pub mod jadx;
pub mod lief;
pub mod mobsf;
pub mod osv_scanner;
pub mod quark;
pub mod rizin;
pub mod runner;
pub mod secrets_native;
pub mod semgrep;
pub mod syft;
pub mod unity;

pub use aapt2::{normalize_badging, parse_badging, Aapt2Adapter, Aapt2Badging};
pub use adapter::{AdapterError, ToolAdapter};
pub use androguard::{
    androguard_health, normalize_androguard, parse_androguard, AndroguardAdapter, AndroguardData,
    AndroguardResult,
};
pub use apkid::{normalize_apkid, parse_apkid, ApkidAdapter};
pub use apkleaks::{normalize_apkleaks, parse_apkleaks, ApkleaksAdapter, ApkleaksResult};
pub use apksigner::{normalize_signing, parse_apksigner, ApksignerAdapter};
pub use apktool::{
    normalize_apktool, parse_apktool_output, ApktoolAdapter, ApktoolSummary, BaksmaliAdapter,
};
pub use blutter::{
    is_flutter_libapp, normalize_blutter, parse_blutter_output, BlutterAdapter, BlutterSummary,
};
pub use flowdroid::{
    normalize_flowdroid, parse_flowdroid_output, FlowdroidAdapter, DEEP_SEMAPHORE_WEIGHT,
};
pub use ghidra::{
    normalize_ghidra, parse_ghidra_json, GhidraAdapter, GhidraFunction, GhidraReport,
};
pub use gitleaks::{normalize_gitleaks, parse_gitleaks, GitleaksAdapter};
pub use hermes::{
    has_hermes_magic, inspect_hermes_bundle, normalize_hermes, parse_hermes_output, HermesAdapter,
    HermesBundleInfo, HermesSummary, HERMES_BYTECODE_MAGIC, HERMES_MAGIC_PREFIX,
};
pub use jadx::{normalize_jadx, parse_jadx_output, Dex2JarAdapter, JadxAdapter, JadxSummary};
pub use lief::{
    lief_health, lief_to_native_lib_info, normalize_lief, parse_lief, LiefAdapter, LiefDexMetadata,
    LiefMetadata, LiefResult, LiefSection, LiefSecurityFlags,
};
pub use mobsf::{
    map_mobsf_severity, normalize_mobsf_report, validate_mobsf_url, MobsfClient, MobsfConfig,
    MobsfScanOutput, DEFAULT_MOBSF_URL, PINNED_MOBSF_IMAGE,
};
pub use osv_scanner::{
    advisory_to_cve_ref, normalize_osv_scanner, parse_osv_scanner, OsvAdvisory, OsvScannerAdapter,
};
pub use quark::{
    classify_capability, infer_stages_from_confidence, normalize_quark,
    normalize_quark_with_suppressed, parse_quark, quark_health, QuarkAdapter, QuarkCorroboration,
    QuarkNormalizedOutput, QuarkResult,
};
pub use rizin::{
    normalize_rizin, parse_rizin_json, RizinAdapter, RizinBinInfo, RizinReport, RizinString,
    RizinSymbol,
};
pub use runner::{
    degraded_health, health_from_result, ok_health, run_command, run_command_capturing_file,
    CacheKey, DiskCache, RunRequest,
};
pub use secrets_native::{
    cleartext_endpoint_to_finding, dedup_endpoints_across_abis, ignored_endpoint_reason,
    mask_secret, normalize_native_secrets, normalize_native_secrets_with_suppressed,
    parse_endpoint_url, scan_directory, scan_text, secret_to_finding, shannon_entropy_x100,
    NativeScanResult, DEFAULT_MAX_FILES, DEFAULT_MAX_FILE_BYTES,
};
pub use semgrep::{normalize_semgrep, parse_semgrep, SemgrepAdapter, SemgrepResult};
pub use syft::{parse_syft_cyclonedx, SyftAdapter};
pub use unity::{
    analyze_capacitor_config, analyze_cordova_config_xml, is_unity_artifact, normalize_unity,
    parse_unity_output, UnityAdapter, UnitySummary,
};
