//! Pure-Rust Stage 0 intake, Stage 1 manifest parsing, framework detection,
//! Stage 3a ELF `checksec`, and in-process YARA-X scanning.

pub mod checksec;
pub mod error;
pub mod framework;
pub mod intake;
pub mod manifest;
pub mod yara_scan;

pub use checksec::{
    analyze_elf_bytes, analyze_elf_file, compute_checksec, extract_embedded_versions, ElfAnalysis,
    EmbeddedLibVersion, CHECKSEC_TOOL_NAME,
};
pub use error::NativeError;
pub use framework::{
    detect_abis, detect_frameworks, detect_packers, is_hermes_bytecode_header,
    HERMES_BYTECODE_MAGIC,
};
pub use intake::{
    build_inventory_from_dir, compute_hashes, detect_input_format, extract_archive, run_intake,
    sanitize_zip_entry_path, IntakeLimits, IntakeResult, DEFAULT_MAX_COMPRESSION_RATIO,
    DEFAULT_MAX_ENTRY_BYTES, DEFAULT_MAX_FILE_COUNT, DEFAULT_MAX_TOTAL_BYTES, STREAM_BUFFER_SIZE,
};
pub use manifest::{is_axml, parse_manifest_bytes, parse_manifest_file, ParsedManifest};
pub use yara_scan::{
    scan_dir_with_rules, YaraMatch, YaraScanner, DEFAULT_MAX_SCAN_FILE_BYTES, YARA_TOOL_NAME,
};
