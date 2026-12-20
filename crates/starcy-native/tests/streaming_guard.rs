//! Memory-guard and streaming intake verification tests for 200 MiB+ artifacts
//! and synthetic zip-bomb rejection.
#![allow(clippy::expect_used)]

use std::fs::File;
use std::io::{BufWriter, Write};
use std::time::{Duration, Instant};

use tempfile::TempDir;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use starcy_native::{compute_hashes, extract_archive, IntakeLimits, NativeError};

const TARGET_LARGE_FILE_BYTES: u64 = 205 * 1024 * 1024;
const WRITE_CHUNK_BYTES: usize = 1024 * 1024;
const MAX_HASH_DURATION: Duration = Duration::from_secs(60);

fn assert_valid_hex(value: &str, expected_len: usize, label: &str) {
    assert_eq!(
        value.len(),
        expected_len,
        "{label} digest should be {expected_len} hex chars, got {}",
        value.len()
    );
    assert!(
        value
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
        "{label} digest should be lowercase hex, got '{value}'"
    );
}

/// Builds a 205 MiB file using a fixed 1 MiB reusable buffer so the test
/// never holds the entire payload in RAM.
fn write_large_chunked_file(path: &std::path::Path, total_bytes: u64) {
    let file = File::create(path).expect("create large temp file");
    let mut writer = BufWriter::with_capacity(WRITE_CHUNK_BYTES, file);
    let mut chunk = vec![0u8; WRITE_CHUNK_BYTES];
    let mut remaining = total_bytes;
    let mut block_index = 0u64;

    while remaining > 0 {
        let seed = (block_index & 0xFF) as u8;
        for (i, byte) in chunk.iter_mut().enumerate() {
            *byte = seed.wrapping_add((i % 251) as u8);
        }
        let to_write = remaining.min(WRITE_CHUNK_BYTES as u64) as usize;
        writer
            .write_all(&chunk[..to_write])
            .expect("write chunk to large temp file");
        remaining -= to_write as u64;
        block_index += 1;
    }
    writer.flush().expect("flush large temp file");
}

/// Builds a highly compressible synthetic zip entry written in 64 KiB chunks.
fn write_compressible_zip(path: &std::path::Path, entry_name: &str, expanded_bytes: u64) {
    let file = File::create(path).expect("create synthetic zip");
    let mut writer = ZipWriter::new(file);
    let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
    writer
        .start_file(entry_name, opts)
        .expect("start synthetic zip entry");

    let zeros = [0u8; 64 * 1024];
    let mut remaining = expanded_bytes;
    while remaining > 0 {
        let to_write = remaining.min(zeros.len() as u64) as usize;
        writer
            .write_all(&zeros[..to_write])
            .expect("write synthetic zip payload");
        remaining -= to_write as u64;
    }
    writer.finish().expect("finish synthetic zip");
}

#[test]
fn streaming_hash_205_mib_file_is_deterministic_and_fast() {
    let tmp = TempDir::new().expect("create tempdir");
    let sample_path = tmp.path().join("large_sample.apk");

    write_large_chunked_file(&sample_path, TARGET_LARGE_FILE_BYTES);

    let t0 = Instant::now();
    let first = compute_hashes(&sample_path).expect("first streaming hash pass");
    let elapsed_first = t0.elapsed();

    let t1 = Instant::now();
    let second = compute_hashes(&sample_path).expect("second streaming hash pass");
    let elapsed_second = t1.elapsed();

    eprintln!(
        "streaming_hash_205_mib: pass1={}ms pass2={}ms size={} bytes sha256={}",
        elapsed_first.as_millis(),
        elapsed_second.as_millis(),
        first.size_bytes,
        first.sha256
    );

    assert_eq!(first.size_bytes, TARGET_LARGE_FILE_BYTES);
    assert_valid_hex(&first.sha256, 64, "SHA-256");
    assert_valid_hex(&first.sha1, 40, "SHA-1");
    assert_valid_hex(&first.md5, 32, "MD5");

    assert_eq!(first.size_bytes, second.size_bytes);
    assert_eq!(first.sha256, second.sha256);
    assert_eq!(first.sha1, second.sha1);
    assert_eq!(first.md5, second.md5);

    assert!(
        elapsed_first < MAX_HASH_DURATION,
        "first pass exceeded sanity threshold: {elapsed_first:?}"
    );
    assert!(
        elapsed_second < MAX_HASH_DURATION,
        "second pass exceeded sanity threshold: {elapsed_second:?}"
    );
}

#[test]
fn zip_bomb_rejected_when_expanding_past_byte_cap() {
    let tmp = TempDir::new().expect("create tempdir");
    let zip_path = tmp.path().join("synthetic_bomb.zip");
    // 4 MiB of zeros compresses to a few KiB (> 1000x ratio).
    let expanded_bytes = 4 * 1024 * 1024;
    write_compressible_zip(&zip_path, "assets/bomb.bin", expanded_bytes);

    // 1. Single-entry byte cap rejection (with ratio check relaxed to isolate byte cap).
    let dest_entry = tmp.path().join("out_entry");
    let entry_limits = IntakeLimits {
        max_entry_bytes: 1024 * 1024,
        max_total_bytes: 16 * 1024 * 1024,
        max_compression_ratio: 10_000.0,
        ..IntakeLimits::default()
    };
    let err = extract_archive(&zip_path, &dest_entry, &entry_limits)
        .expect_err("entry exceeding max_entry_bytes must be rejected");
    assert!(
        matches!(err, NativeError::EntryTooLarge { .. }),
        "expected EntryTooLarge, got: {err:?}"
    );
    assert!(
        !dest_entry.join("assets/bomb.bin").exists(),
        "rejected entry should not remain on disk"
    );

    // 2. Total archive byte cap rejection (entry limit larger than total limit).
    let dest_total = tmp.path().join("out_total");
    let total_limits = IntakeLimits {
        max_entry_bytes: 16 * 1024 * 1024,
        max_total_bytes: 1024 * 1024,
        max_compression_ratio: 10_000.0,
        ..IntakeLimits::default()
    };
    let err = extract_archive(&zip_path, &dest_total, &total_limits)
        .expect_err("archive exceeding max_total_bytes must be rejected");
    assert!(
        matches!(err, NativeError::ArchiveTooLarge { .. }),
        "expected ArchiveTooLarge, got: {err:?}"
    );
    assert!(
        !dest_total.join("assets/bomb.bin").exists(),
        "rejected entry should not remain on disk"
    );

    // 3. Default compression-ratio cap rejection.
    let dest_ratio = tmp.path().join("out_ratio");
    let ratio_limits = IntakeLimits {
        max_entry_bytes: 16 * 1024 * 1024,
        max_total_bytes: 16 * 1024 * 1024,
        ..IntakeLimits::default()
    };
    let err = extract_archive(&zip_path, &dest_ratio, &ratio_limits)
        .expect_err("archive exceeding compression ratio cap must be rejected");
    assert!(
        matches!(err, NativeError::CompressionRatioExceeded { .. }),
        "expected CompressionRatioExceeded, got: {err:?}"
    );
}
