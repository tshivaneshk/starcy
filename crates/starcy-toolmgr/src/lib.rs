//! `starcy-toolmgr` — tool discovery, `tools.lock.toml` schema, SHA-256 verification,
//! runtime environment checks, and `list|doctor|install|update` APIs.

pub mod discover;
pub mod env;
pub mod error;
pub mod lockfile;
pub mod manager;
pub mod report;
pub mod verify;

pub use discover::{
    android_sdk_bin_dirs, discover_tool, find_android_sdk_roots, DiscoveredTool, DiscoveryConfig,
    DiscoverySource,
};
pub use env::{
    check_java, check_python, check_python_module, parse_java_version, parse_python_version,
    RuntimeCheck,
};
pub use error::ToolError;
pub use lockfile::{ToolKind, ToolSpec, ToolsLockfile, SUPPORTED_SCHEMA_VERSION};
pub use manager::{ToolManager, MIN_JAVA_MAJOR, MIN_PYTHON_MAJOR, MIN_PYTHON_MINOR};
pub use report::{
    DoctorReport, DoctorSummary, InstallAction, InstallItemReport, InstallReport, ToolReport,
    ToolStatus,
};
pub use verify::{
    normalize_sha256, sha256_file, verify_before_exec, verify_sha256, VerificationStatus,
};
