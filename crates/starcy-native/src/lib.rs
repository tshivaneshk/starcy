//! Pure-Rust Stage 0 intake, Stage 1 manifest parsing, and framework detection.

pub mod error;
pub mod framework;
pub mod intake;
pub mod manifest;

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
