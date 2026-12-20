//! Error types for `starcy-native`.

use std::path::PathBuf;

use thiserror::Error;

/// Errors produced by Stage 0 intake, manifest parsing, and framework detection.
#[derive(Debug, Error)]
pub enum NativeError {
    /// Underlying filesystem or I/O error.
    #[error("I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    /// Generic I/O error not tied to a single path.
    #[error("I/O error: {0}")]
    IoPlain(#[from] std::io::Error),

    /// ZIP archive parsing or decompression failure.
    #[error("ZIP error: {0}")]
    Zip(#[from] zip::result::ZipError),

    /// Archive entry path attempted to escape the extraction root (zip-slip).
    #[error("unsafe archive entry path rejected (zip-slip): {0}")]
    ZipSlip(String),

    /// Archive entry is a symbolic link, which is rejected for safety.
    #[error("symbolic link entry rejected in archive: {0}")]
    SymlinkEntry(String),

    /// Duplicate normalized entry path encountered in archive.
    #[error("duplicate archive entry rejected: {0}")]
    DuplicateEntry(String),

    /// Single archive entry exceeded the configured decompressed size cap.
    #[error("archive entry '{entry}' exceeded max size limit ({actual} > {limit} bytes)")]
    EntryTooLarge {
        entry: String,
        actual: u64,
        limit: u64,
    },

    /// Total extracted bytes exceeded the configured archive cap.
    #[error("archive total extracted size exceeded limit ({actual} > {limit} bytes)")]
    ArchiveTooLarge { actual: u64, limit: u64 },

    /// Number of entries exceeded the configured file-count cap.
    #[error("archive entry count exceeded limit ({actual} > {limit})")]
    TooManyEntries { actual: usize, limit: usize },

    /// Entry compression ratio exceeded the configured zip-bomb threshold.
    #[error(
        "archive entry '{entry}' exceeded compression ratio limit ({ratio:.1}x > {limit:.1}x)"
    )]
    CompressionRatioExceeded {
        entry: String,
        ratio: f64,
        limit: f64,
    },

    /// Unsupported or unrecognized input format for extraction.
    #[error("unsupported input format for intake: {0}")]
    UnsupportedFormat(String),

    /// Binary XML (AXML) structural or decoding error.
    #[error("invalid binary AndroidManifest (AXML): {0}")]
    InvalidAxml(String),

    /// Plain XML manifest parsing error.
    #[error("invalid XML manifest: {0}")]
    InvalidXml(String),

    /// Directory traversal failure.
    #[error("directory walk error: {0}")]
    WalkDir(#[from] walkdir::Error),

    /// ELF binary parsing failure via `goblin`.
    #[error("ELF parse error at {path}: {message}")]
    ElfParse { path: PathBuf, message: String },

    /// YARA rule compilation failure.
    #[error("YARA compile error at {path}: {message}")]
    YaraCompile { path: PathBuf, message: String },

    /// YARA scan failure.
    #[error("YARA scan error at {path}: {message}")]
    YaraScan { path: PathBuf, message: String },

    /// Native YAML rule parsing failure.
    #[error("rule parse error at {path}: {message}")]
    RuleParse { path: PathBuf, message: String },

    /// Native rule regex compilation failure.
    #[error("invalid regex in rule '{rule_id}' ({pattern}): {message}")]
    RuleRegex {
        rule_id: String,
        pattern: String,
        message: String,
    },

    /// Pure-Rust DEX header or table parsing failure.
    #[error("invalid DEX binary: {0}")]
    DexParse(String),
}
