//! External tool adapter trait, hardened async subprocess runner, and Stage 1
//! adapters (`aapt2`, `apksigner`, `apkid`) for Starcy.

pub mod aapt2;
pub mod adapter;
pub mod apkid;
pub mod apksigner;
pub mod runner;

pub use aapt2::{normalize_badging, parse_badging, Aapt2Adapter, Aapt2Badging};
pub use adapter::{AdapterError, ToolAdapter};
pub use apkid::{normalize_apkid, parse_apkid, ApkidAdapter};
pub use apksigner::{normalize_signing, parse_apksigner, ApksignerAdapter};
pub use runner::{
    degraded_health, health_from_result, ok_health, run_command, CacheKey, DiskCache, RunRequest,
};
