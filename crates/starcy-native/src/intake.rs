//! Stage 0 intake: streaming hashing, hardened zip-safe extraction, and file inventory.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, BufReader, Read, Write};
use std::path::{Component, Path, PathBuf};

use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use tracing::{debug, warn};
use walkdir::WalkDir;
use zip::ZipArchive;

use starcy_model::{FileInventoryEntry, Hashes, InputFormat};

use crate::error::NativeError;

/// Streaming I/O buffer size (64 KiB) for hashing and extraction.
pub const STREAM_BUFFER_SIZE: usize = 64 * 1024;

/// Default maximum decompressed size for a single archive entry (512 MiB).
pub const DEFAULT_MAX_ENTRY_BYTES: u64 = 512 * 1024 * 1024;

/// Default maximum total decompressed bytes across an archive (2 GiB).
pub const DEFAULT_MAX_TOTAL_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Default maximum number of archive entries (50,000 files).
pub const DEFAULT_MAX_FILE_COUNT: usize = 50_000;

/// Default maximum compression ratio before flagging a zip bomb (100x).
pub const DEFAULT_MAX_COMPRESSION_RATIO: f64 = 100.0;

/// Minimum decompressed size before enforcing compression ratio checks (1 MiB).
/// Small highly-compressible text/XML files legitimately exceed 100x.
const RATIO_CHECK_MIN_BYTES: u64 = 1024 * 1024;

/// Configurable safety limits for Stage 0 archive extraction.
#[derive(Debug, Clone, PartialEq)]
pub struct IntakeLimits {
    /// Maximum allowed decompressed size of any single entry in bytes.
    pub max_entry_bytes: u64,
    /// Maximum allowed total decompressed size across all entries in bytes.
    pub max_total_bytes: u64,
    /// Maximum allowed number of entries in an archive.
    pub max_file_count: usize,
    /// Maximum allowed compression ratio (`decompressed / compressed`) for entries >= 1 MiB.
    pub max_compression_ratio: f64,
    /// Minimum entry size in bytes before compression ratio checks trigger.
    pub ratio_check_min_bytes: u64,
}

impl Default for IntakeLimits {
    fn default() -> Self {
        Self {
            max_entry_bytes: DEFAULT_MAX_ENTRY_BYTES,
            max_total_bytes: DEFAULT_MAX_TOTAL_BYTES,
            max_file_count: DEFAULT_MAX_FILE_COUNT,
            max_compression_ratio: DEFAULT_MAX_COMPRESSION_RATIO,
            ratio_check_min_bytes: RATIO_CHECK_MIN_BYTES,
        }
    }
}

/// Output produced by Stage 0 intake.
#[derive(Debug, Clone)]
pub struct IntakeResult {
    /// Detected input artifact format.
    pub format: InputFormat,
    /// Streaming SHA-256, SHA-1, MD5 digests and byte length of the input file.
    pub hashes: Hashes,
    /// Directory where archive contents (or direct `.dex`) were placed.
    pub extracted_dir: PathBuf,
    /// Deterministic sorted inventory of extracted files.
    pub inventory: Vec<FileInventoryEntry>,
}

/// Detects the input format using file extension with magic-byte fallback.
pub fn detect_input_format(path: &Path) -> InputFormat {
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        match ext.to_ascii_lowercase().as_str() {
            "apk" => return InputFormat::Apk,
            "aab" => return InputFormat::Aab,
            "xapk" => return InputFormat::Xapk,
            "apks" => return InputFormat::Apks,
            "dex" => return InputFormat::Dex,
            "jar" => return InputFormat::Jar,
            _ => {}
        }
    }

    if let Ok(mut file) = File::open(path) {
        let mut magic = [0u8; 4];
        if let Ok(n) = file.read(&mut magic) {
            if n == 4 {
                if magic == *b"dex\n" {
                    return InputFormat::Dex;
                }
                if magic[0] == 0x50 && magic[1] == 0x4B {
                    return InputFormat::Apk;
                }
            }
        }
    }

    InputFormat::Unknown
}

/// Computes SHA-256, SHA-1, MD5, and total byte size using a 64 KiB streaming buffer.
pub fn compute_hashes(path: &Path) -> Result<Hashes, NativeError> {
    let file = File::open(path).map_err(|source| NativeError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut reader = BufReader::with_capacity(STREAM_BUFFER_SIZE, file);
    let mut buf = vec![0u8; STREAM_BUFFER_SIZE];

    let mut sha256 = Sha256::new();
    let mut sha1 = Sha1::new();
    let mut md5 = Md5::new();
    let mut size_bytes = 0u64;

    loop {
        let n = reader.read(&mut buf).map_err(|source| NativeError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        if n == 0 {
            break;
        }
        let chunk = &buf[..n];
        sha256.update(chunk);
        sha1.update(chunk);
        md5.update(chunk);
        size_bytes = size_bytes.saturating_add(n as u64);
    }

    Ok(Hashes {
        sha256: hex::encode(sha256.finalize()),
        sha1: hex::encode(sha1.finalize()),
        md5: hex::encode(md5.finalize()),
        size_bytes,
    })
}

/// Validates and normalizes a raw ZIP entry path to prevent zip-slip attacks.
///
/// Rejects:
/// - empty paths or paths containing NUL bytes
/// - leading `/` or `\` (absolute/root paths)
/// - Windows drive prefixes (e.g., `C:foo`, `C:\foo`) or NTFS ADS colons (`:`)
/// - any `..` parent-directory traversal component (even via backslashes)
/// - paths that normalize to empty
pub fn sanitize_zip_entry_path(raw: &str) -> Result<PathBuf, NativeError> {
    if raw.is_empty() || raw.contains('\0') {
        return Err(NativeError::ZipSlip(raw.to_string()));
    }

    // Reject leading slashes/backslashes (absolute or UNC paths).
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(NativeError::ZipSlip(raw.to_string()));
    }

    // Reject Windows drive prefixes (e.g., "C:..." or "c:...").
    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(NativeError::ZipSlip(raw.to_string()));
    }

    // Normalize backslashes to forward slashes so Windows/POSIX traversal checks agree.
    let normalized = raw.replace('\\', "/");
    let mut clean = PathBuf::new();

    for segment in normalized.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            return Err(NativeError::ZipSlip(raw.to_string()));
        }
        // Reject colons inside segments (Windows drive letters / NTFS alternate data streams).
        if segment.contains(':') {
            return Err(NativeError::ZipSlip(raw.to_string()));
        }
        clean.push(segment);
    }

    // Double-check using std::path::Component rules as defense in depth.
    if clean.as_os_str().is_empty() {
        return Err(NativeError::ZipSlip(raw.to_string()));
    }
    for comp in clean.components() {
        match comp {
            Component::Normal(_) => {}
            Component::Prefix(_)
            | Component::RootDir
            | Component::ParentDir
            | Component::CurDir => {
                return Err(NativeError::ZipSlip(raw.to_string()));
            }
        }
    }

    Ok(clean)
}

/// Converts a sanitized relative `Path` to a forward-slash normalized `String`.
fn normalized_rel_string(path: &Path) -> String {
    path.components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// Returns true if the ZIP entry's Unix external attributes mark it as a symbolic link.
fn is_symlink_entry(unix_mode: Option<u32>) -> bool {
    match unix_mode {
        Some(mode) => (mode & 0o170000) == 0o120000,
        None => false,
    }
}

/// Checks every existing path component beneath `canonical_dest` for symbolic links.
fn ensure_no_symlink_components(
    canonical_dest: &Path,
    safe_rel: &Path,
    raw_name: &str,
) -> Result<(), NativeError> {
    let mut current = canonical_dest.to_path_buf();
    for comp in safe_rel.components() {
        current.push(comp);
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(NativeError::SymlinkEntry(raw_name.to_string()));
            }
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => break,
            Err(source) => {
                return Err(NativeError::Io {
                    path: current,
                    source,
                });
            }
        }
    }
    Ok(())
}

/// Ensures `path` canonicalizes to a location inside `canonical_dest`.
fn ensure_canonical_within(
    canonical_dest: &Path,
    path: &Path,
    raw_name: &str,
) -> Result<(), NativeError> {
    let canon = path.canonicalize().map_err(|source| NativeError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !canon.starts_with(canonical_dest) {
        return Err(NativeError::ZipSlip(raw_name.to_string()));
    }
    Ok(())
}

/// Verifies compression ratio against zip-bomb threshold.
fn check_compression_ratio(
    entry_name: &str,
    compressed: u64,
    decompressed: u64,
    limits: &IntakeLimits,
) -> Result<(), NativeError> {
    if decompressed < limits.ratio_check_min_bytes {
        return Ok(());
    }
    if compressed == 0 {
        return Err(NativeError::CompressionRatioExceeded {
            entry: entry_name.to_string(),
            ratio: f64::INFINITY,
            limit: limits.max_compression_ratio,
        });
    }
    let ratio = decompressed as f64 / compressed as f64;
    if ratio > limits.max_compression_ratio {
        return Err(NativeError::CompressionRatioExceeded {
            entry: entry_name.to_string(),
            ratio,
            limit: limits.max_compression_ratio,
        });
    }
    Ok(())
}

/// Runs full Stage 0 intake: detects format, computes streaming hashes, safely extracts
/// archive contents (or copies direct `.dex`), and returns a sorted file inventory.
pub fn run_intake(
    input_path: &Path,
    dest_dir: &Path,
    limits: &IntakeLimits,
) -> Result<IntakeResult, NativeError> {
    let format = detect_input_format(input_path);
    let hashes = compute_hashes(input_path)?;

    fs::create_dir_all(dest_dir).map_err(|source| NativeError::Io {
        path: dest_dir.to_path_buf(),
        source,
    })?;

    let inventory = match format {
        InputFormat::Dex => copy_dex_input(input_path, dest_dir, limits, &hashes)?,
        InputFormat::Apk
        | InputFormat::Aab
        | InputFormat::Xapk
        | InputFormat::Apks
        | InputFormat::Jar => extract_archive(input_path, dest_dir, limits)?,
        InputFormat::Unknown => {
            return Err(NativeError::UnsupportedFormat(
                input_path.display().to_string(),
            ));
        }
    };

    Ok(IntakeResult {
        format,
        hashes,
        extracted_dir: dest_dir.to_path_buf(),
        inventory,
    })
}

/// Handles a standalone `.dex` input by streaming it into `dest_dir`.
fn copy_dex_input(
    input_path: &Path,
    dest_dir: &Path,
    limits: &IntakeLimits,
    hashes: &Hashes,
) -> Result<Vec<FileInventoryEntry>, NativeError> {
    if hashes.size_bytes > limits.max_entry_bytes {
        return Err(NativeError::EntryTooLarge {
            entry: input_path.display().to_string(),
            actual: hashes.size_bytes,
            limit: limits.max_entry_bytes,
        });
    }

    let raw_name = input_path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "classes.dex".to_string());
    let safe_rel = sanitize_zip_entry_path(&raw_name)?;
    let canonical_dest = dest_dir.canonicalize().map_err(|source| NativeError::Io {
        path: dest_dir.to_path_buf(),
        source,
    })?;
    ensure_no_symlink_components(&canonical_dest, &safe_rel, &raw_name)?;
    let out_path = canonical_dest.join(&safe_rel);
    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent).map_err(|source| NativeError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
        ensure_canonical_within(&canonical_dest, parent, &raw_name)?;
    }

    let src = File::open(input_path).map_err(|source| NativeError::Io {
        path: input_path.to_path_buf(),
        source,
    })?;
    let mut dst = File::create(&out_path).map_err(|source| NativeError::Io {
        path: out_path.clone(),
        source,
    })?;

    let mut reader = BufReader::with_capacity(STREAM_BUFFER_SIZE, src).take(limits.max_entry_bytes);
    let copied = io::copy(&mut reader, &mut dst).map_err(|source| NativeError::Io {
        path: out_path.clone(),
        source,
    })?;

    Ok(vec![FileInventoryEntry {
        path: normalized_rel_string(&safe_rel),
        size_bytes: copied,
        compressed_size_bytes: copied,
        is_dir: false,
        sha256: Some(hashes.sha256.clone()),
    }])
}

/// Hardened streaming extractor for ZIP-based Android artifacts (`.apk`, `.aab`, `.xapk`, `.apks`, `.jar`).
///
/// Enforces:
/// - zip-slip rejection (relative-only normalized paths, no `..`, no root, no drive prefix)
/// - symlink rejection via Unix mode bits
/// - duplicate file-entry rejection
/// - per-entry size cap, total extracted size cap, file-count cap, and compression-ratio cap via `Read::take`
pub fn extract_archive(
    archive_path: &Path,
    dest_dir: &Path,
    limits: &IntakeLimits,
) -> Result<Vec<FileInventoryEntry>, NativeError> {
    fs::create_dir_all(dest_dir).map_err(|source| NativeError::Io {
        path: dest_dir.to_path_buf(),
        source,
    })?;
    let canonical_dest = dest_dir.canonicalize().map_err(|source| NativeError::Io {
        path: dest_dir.to_path_buf(),
        source,
    })?;

    let file = File::open(archive_path).map_err(|source| NativeError::Io {
        path: archive_path.to_path_buf(),
        source,
    })?;
    let mut archive = ZipArchive::new(BufReader::with_capacity(STREAM_BUFFER_SIZE, file))?;

    if archive.len() > limits.max_file_count {
        return Err(NativeError::TooManyEntries {
            actual: archive.len(),
            limit: limits.max_file_count,
        });
    }

    let mut inventory = Vec::with_capacity(archive.len().min(4096));
    let mut seen_files = HashSet::new();
    let mut total_written = 0u64;
    let mut buf = vec![0u8; STREAM_BUFFER_SIZE];

    for idx in 0..archive.len() {
        let mut entry = archive.by_index(idx)?;
        let raw_name = entry.name().to_string();

        if is_symlink_entry(entry.unix_mode()) {
            warn!(entry = %raw_name, "rejecting symlink entry in archive");
            return Err(NativeError::SymlinkEntry(raw_name));
        }

        let is_dir_entry = entry.is_dir() || raw_name.ends_with('/') || raw_name.ends_with('\\');
        if is_dir_entry {
            let trimmed = raw_name.trim_end_matches(['/', '\\']);
            if trimmed.is_empty() {
                continue;
            }
            let safe_rel = sanitize_zip_entry_path(trimmed)?;
            ensure_no_symlink_components(&canonical_dest, &safe_rel, &raw_name)?;
            let out_path = canonical_dest.join(&safe_rel);
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent).map_err(|source| NativeError::Io {
                    path: parent.to_path_buf(),
                    source,
                })?;
                ensure_canonical_within(&canonical_dest, parent, &raw_name)?;
            }
            fs::create_dir_all(&out_path).map_err(|source| NativeError::Io {
                path: out_path.clone(),
                source,
            })?;
            ensure_canonical_within(&canonical_dest, &out_path, &raw_name)?;
            inventory.push(FileInventoryEntry {
                path: normalized_rel_string(&safe_rel),
                size_bytes: 0,
                compressed_size_bytes: 0,
                is_dir: true,
                sha256: None,
            });
            continue;
        }

        let safe_rel = sanitize_zip_entry_path(&raw_name)?;
        let rel_str = normalized_rel_string(&safe_rel);
        if !seen_files.insert(rel_str.clone()) {
            return Err(NativeError::DuplicateEntry(rel_str));
        }

        let declared_size = entry.size();
        let compressed_size = entry.compressed_size();
        if declared_size > limits.max_entry_bytes {
            return Err(NativeError::EntryTooLarge {
                entry: rel_str,
                actual: declared_size,
                limit: limits.max_entry_bytes,
            });
        }
        check_compression_ratio(&rel_str, compressed_size, declared_size, limits)?;

        ensure_no_symlink_components(&canonical_dest, &safe_rel, &raw_name)?;
        let out_path = canonical_dest.join(&safe_rel);
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent).map_err(|source| NativeError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
            // Defense in depth: ensure created parent resolves under canonical_dest.
            ensure_canonical_within(&canonical_dest, parent, &raw_name)?;
        }

        let remaining_total = limits.max_total_bytes.saturating_sub(total_written);
        let entry_cap = limits.max_entry_bytes.min(remaining_total);
        // Read up to entry_cap + 1 bytes so we detect overflow even when headers lie.
        let mut limited = (&mut entry).take(entry_cap.saturating_add(1));

        let mut out_file = File::create(&out_path).map_err(|source| NativeError::Io {
            path: out_path.clone(),
            source,
        })?;
        let mut hasher = Sha256::new();
        let mut entry_written = 0u64;

        loop {
            let n = limited.read(&mut buf).map_err(|source| NativeError::Io {
                path: out_path.clone(),
                source,
            })?;
            if n == 0 {
                break;
            }
            entry_written = entry_written.saturating_add(n as u64);
            if entry_written > limits.max_entry_bytes {
                let _ = fs::remove_file(&out_path);
                return Err(NativeError::EntryTooLarge {
                    entry: rel_str,
                    actual: entry_written,
                    limit: limits.max_entry_bytes,
                });
            }
            if total_written.saturating_add(entry_written) > limits.max_total_bytes {
                let _ = fs::remove_file(&out_path);
                return Err(NativeError::ArchiveTooLarge {
                    actual: total_written.saturating_add(entry_written),
                    limit: limits.max_total_bytes,
                });
            }
            hasher.update(&buf[..n]);
            out_file
                .write_all(&buf[..n])
                .map_err(|source| NativeError::Io {
                    path: out_path.clone(),
                    source,
                })?;
        }

        // Re-check compression ratio using actual decompressed bytes in case headers lied.
        if let Err(err) = check_compression_ratio(&rel_str, compressed_size, entry_written, limits)
        {
            let _ = fs::remove_file(&out_path);
            return Err(err);
        }

        total_written = total_written.saturating_add(entry_written);
        debug!(entry = %rel_str, bytes = entry_written, "extracted archive entry");

        inventory.push(FileInventoryEntry {
            path: rel_str,
            size_bytes: entry_written,
            compressed_size_bytes: compressed_size,
            is_dir: false,
            sha256: Some(hex::encode(hasher.finalize())),
        });
    }

    inventory.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.is_dir.cmp(&b.is_dir)));
    Ok(inventory)
}

/// Builds a deterministic sorted file inventory from an already-extracted directory.
pub fn build_inventory_from_dir(root: &Path) -> Result<Vec<FileInventoryEntry>, NativeError> {
    let mut entries = Vec::new();
    for entry_res in WalkDir::new(root).follow_links(false) {
        let entry = entry_res?;
        if entry.path() == root {
            continue;
        }
        let rel = match entry.path().strip_prefix(root) {
            Ok(p) => normalized_rel_string(p),
            Err(_) => continue,
        };
        let meta = entry.metadata().map_err(|e| {
            NativeError::IoPlain(
                e.into_io_error()
                    .unwrap_or_else(|| io::Error::other("metadata error")),
            )
        })?;
        entries.push(FileInventoryEntry {
            path: rel,
            size_bytes: if meta.is_file() { meta.len() } else { 0 },
            compressed_size_bytes: 0,
            is_dir: meta.is_dir(),
            sha256: None,
        });
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.is_dir.cmp(&b.is_dir)));
    Ok(entries)
}
