//! External tool adapter trait, hardened async subprocess runner, Stage 1
//! adapters (`aapt2`, `apksigner`, `apkid`), Stage 2/3a adapters (`jadx`,
//! `dex2jar`, `apktool`, `baksmali`, `gitleaks`, `apkleaks`, `secrets_native`),
//! and Stage 3 M3 adapters (`semgrep`, `syft`, `osv_scanner`, `androguard`,
//! `lief`, `quark`) for Starcy.

pub mod aapt2;
pub mod adapter;
pub mod androguard;
pub mod apkid;
pub mod apkleaks;
pub mod apksigner;
pub mod apktool;
pub mod gitleaks;
pub mod jadx;
pub mod lief;
pub mod osv_scanner;
pub mod quark;
pub mod runner;
pub mod secrets_native;
pub mod semgrep;
pub mod syft;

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
pub use gitleaks::{normalize_gitleaks, parse_gitleaks, GitleaksAdapter};
pub use jadx::{normalize_jadx, parse_jadx_output, Dex2JarAdapter, JadxAdapter, JadxSummary};
pub use lief::{
    lief_health, lief_to_native_lib_info, normalize_lief, parse_lief, LiefAdapter, LiefDexMetadata,
    LiefMetadata, LiefResult, LiefSection, LiefSecurityFlags,
};
pub use osv_scanner::{
    advisory_to_cve_ref, normalize_osv_scanner, parse_osv_scanner, OsvAdvisory, OsvScannerAdapter,
};
pub use quark::{normalize_quark, parse_quark, quark_health, QuarkAdapter, QuarkResult};
pub use runner::{
    degraded_health, health_from_result, ok_health, run_command, CacheKey, DiskCache, RunRequest,
};
pub use secrets_native::{
    cleartext_endpoint_to_finding, mask_secret, normalize_native_secrets, parse_endpoint_url,
    scan_directory, scan_text, secret_to_finding, shannon_entropy_x100, NativeScanResult,
    DEFAULT_MAX_FILES, DEFAULT_MAX_FILE_BYTES,
};
pub use semgrep::{normalize_semgrep, parse_semgrep, SemgrepAdapter, SemgrepResult};
pub use syft::{parse_syft_cyclonedx, SyftAdapter};
