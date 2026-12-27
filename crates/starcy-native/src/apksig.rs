//! Pure-Rust APK signature inspector (APK Signing Block v2/v3/v3.1 + JAR v1 + v4 `.idsig`).
//!
//! Provides reliable signer certificate digests and scheme detection with zero dependency
//! on Android SDK Build-Tools (`apksigner`). When `apksigner` is available and succeeds,
//! its full cryptographic verdict takes precedence; otherwise this native inspector
//! prevents false `"APK signature verification failed"` findings.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use starcy_model::{CertInfo, SigningInfo, SigningVerificationStatus};
use zip::ZipArchive;

use crate::error::NativeError;

const APK_SIG_BLOCK_MAGIC: &[u8; 16] = b"APK Sig Block 42";
const APK_SIG_SCHEME_V2_ID: u32 = 0x7109_871a;
const APK_SIG_SCHEME_V3_ID: u32 = 0xf053_68c0;
const APK_SIG_SCHEME_V3_1_ID: u32 = 0x1b93_ad61;
const EOCD_SIG: u32 = 0x0605_4b50;
const MAX_BLOCK_BYTES: u64 = 16 * 1024 * 1024;
const MAX_CERT_BYTES: usize = 64 * 1024;

/// Inspects an APK's signature schemes (v1, v2, v3, v3.1, v4) and extracts certificate metadata.
pub fn inspect_apk_signing_native(apk_path: &Path) -> Result<SigningInfo, NativeError> {
    let mut info = SigningInfo::default();
    let mut file = File::open(apk_path).map_err(|source| NativeError::Io {
        path: apk_path.to_path_buf(),
        source,
    })?;

    // 1. Inspect APK Signing Block (v2 / v3 / v3.1) directly from ZIP layout.
    if let Some(block) = read_apk_signing_block(&mut file) {
        parse_signing_block_pairs(&block, &mut info);
    }

    // 2. Inspect META-INF/ entries for v1 JAR signing (and fallback cert extraction).
    let _ = file.seek(SeekFrom::Start(0));
    if let Ok(mut archive) = ZipArchive::new(file) {
        let mut has_manifest = false;
        let mut has_sf = false;
        let mut sig_files = Vec::new();
        for idx in 0..archive.len() {
            let Ok(entry) = archive.by_index(idx) else {
                continue;
            };
            let upper = entry.name().to_ascii_uppercase();
            if upper == "META-INF/MANIFEST.MF" {
                has_manifest = true;
            } else if upper.starts_with("META-INF/") && upper.ends_with(".SF") {
                has_sf = true;
            } else if upper.starts_with("META-INF/")
                && (upper.ends_with(".RSA") || upper.ends_with(".DSA") || upper.ends_with(".EC"))
            {
                sig_files.push(entry.name().to_string());
            }
        }
        if has_manifest && has_sf && !sig_files.is_empty() {
            info.v1 = true;
            if info.certificates.is_empty() {
                for name in sig_files.into_iter().take(4) {
                    if let Ok(mut entry) = archive.by_name(&name) {
                        let mut buf = Vec::new();
                        if (&mut entry)
                            .take(MAX_CERT_BYTES as u64)
                            .read_to_end(&mut buf)
                            .is_ok()
                        {
                            if let Some(cert_der) = find_first_x509_cert_in_pkcs7(&buf) {
                                info.certificates.push(cert_info_from_der(cert_der, None));
                            }
                        }
                    }
                }
            }
        }
    }

    // 3. Check detached APK Signature Scheme v4 (.idsig) sibling file.
    let mut idsig_os = apk_path.as_os_str().to_os_string();
    idsig_os.push(".idsig");
    if Path::new(&idsig_os).is_file() {
        info.v4 = true;
    }

    // Native inspector only checks signing structure, never cryptographic signatures.
    let has_structure = info.v2 || info.v3 || info.v3_1 || info.v1;
    info.verification = if has_structure {
        SigningVerificationStatus::StructureOnly
    } else {
        SigningVerificationStatus::Unsigned
    };
    if !has_structure {
        info.errors
            .push("no APK Signature Scheme v1/v2/v3 block detected".to_string());
    }
    Ok(info)
}

fn read_apk_signing_block(file: &mut File) -> Option<Vec<u8>> {
    let file_len = file.metadata().ok()?.len();
    if file_len < 22 {
        return None;
    }
    let tail_len = file_len.min(65_557);
    file.seek(SeekFrom::Start(file_len - tail_len)).ok()?;
    let mut tail = vec![0u8; tail_len as usize];
    file.read_exact(&mut tail).ok()?;

    // Scan backwards for EOCD signature.
    let mut eocd_pos = None;
    if tail.len() >= 22 {
        for i in (0..=tail.len() - 22).rev() {
            if u32::from_le_bytes([tail[i], tail[i + 1], tail[i + 2], tail[i + 3]]) == EOCD_SIG {
                eocd_pos = Some(i);
                break;
            }
        }
    }
    let eocd = eocd_pos?;
    let cd_offset = u32::from_le_bytes([
        tail[eocd + 16],
        tail[eocd + 17],
        tail[eocd + 18],
        tail[eocd + 19],
    ]) as u64;
    if cd_offset < 32 || cd_offset > file_len {
        return None;
    }

    file.seek(SeekFrom::Start(cd_offset - 24)).ok()?;
    let mut footer = [0u8; 24];
    file.read_exact(&mut footer).ok()?;
    if &footer[8..24] != APK_SIG_BLOCK_MAGIC {
        return None;
    }
    let block_size = u64::from_le_bytes([
        footer[0], footer[1], footer[2], footer[3], footer[4], footer[5], footer[6], footer[7],
    ]);
    if !(24..=MAX_BLOCK_BYTES).contains(&block_size) || block_size + 8 > cd_offset {
        return None;
    }
    let block_start = cd_offset - (block_size + 8);
    file.seek(SeekFrom::Start(block_start)).ok()?;
    let mut block = vec![0u8; (block_size + 8) as usize];
    file.read_exact(&mut block).ok()?;
    let leading_size = u64::from_le_bytes([
        block[0], block[1], block[2], block[3], block[4], block[5], block[6], block[7],
    ]);
    if leading_size != block_size {
        return None;
    }
    // Slice out ID-value pairs region between leading u64 size and trailing 24-byte footer.
    let pairs_end = block.len().checked_sub(24)?;
    if pairs_end < 8 {
        return None;
    }
    Some(block[8..pairs_end].to_vec())
}

fn parse_signing_block_pairs(pairs: &[u8], info: &mut SigningInfo) {
    let mut offset = 0usize;
    while offset.saturating_add(12) <= pairs.len() {
        let pair_len = u64::from_le_bytes([
            pairs[offset],
            pairs[offset + 1],
            pairs[offset + 2],
            pairs[offset + 3],
            pairs[offset + 4],
            pairs[offset + 5],
            pairs[offset + 6],
            pairs[offset + 7],
        ]);
        offset += 8;
        if pair_len < 4 || pair_len > (pairs.len() - offset) as u64 {
            break;
        }
        let end = offset + pair_len as usize;
        let id = u32::from_le_bytes([
            pairs[offset],
            pairs[offset + 1],
            pairs[offset + 2],
            pairs[offset + 3],
        ]);
        let value = &pairs[offset + 4..end];
        match id {
            APK_SIG_SCHEME_V2_ID => {
                info.v2 = true;
                if info.certificates.is_empty() {
                    extract_v2_v3_certs(value, info);
                }
            }
            APK_SIG_SCHEME_V3_ID => {
                info.v3 = true;
                if info.certificates.is_empty() {
                    extract_v2_v3_certs(value, info);
                }
            }
            APK_SIG_SCHEME_V3_1_ID => {
                info.v3_1 = true;
            }
            _ => {}
        }
        offset = end;
    }
}

fn read_len_prefixed<'a>(data: &'a [u8], offset: &mut usize) -> Option<&'a [u8]> {
    let slice = data.get(*offset..offset.checked_add(4)?)?;
    let len = u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]) as usize;
    *offset += 4;
    let end = offset.checked_add(len)?;
    let out = data.get(*offset..end)?;
    *offset = end;
    Some(out)
}

fn extract_v2_v3_certs(block: &[u8], info: &mut SigningInfo) {
    let mut off = 0usize;
    let Some(signers) = read_len_prefixed(block, &mut off) else {
        return;
    };
    let mut s_off = 0usize;
    while s_off < signers.len() {
        let Some(signer) = read_len_prefixed(signers, &mut s_off) else {
            break;
        };
        let mut p = 0usize;
        let Some(signed_data) = read_len_prefixed(signer, &mut p) else {
            continue;
        };
        // Read first signature algorithm ID from signer's signatures list if present.
        let mut sig_alg_name: Option<String> = None;
        if let Some(sigs) = read_len_prefixed(signer, &mut p) {
            let mut sig_off = 0usize;
            if let Some(first_sig) = read_len_prefixed(sigs, &mut sig_off) {
                if first_sig.len() >= 4 {
                    let alg_id = u32::from_le_bytes([
                        first_sig[0],
                        first_sig[1],
                        first_sig[2],
                        first_sig[3],
                    ]);
                    sig_alg_name = map_sig_alg_id(alg_id).map(str::to_string);
                }
            }
        }
        // signed_data = [digests][certificates][...]
        let mut sd = 0usize;
        let _digests = read_len_prefixed(signed_data, &mut sd);
        let Some(certs) = read_len_prefixed(signed_data, &mut sd) else {
            continue;
        };
        let mut c_off = 0usize;
        if let Some(first_cert) = read_len_prefixed(certs, &mut c_off) {
            if !first_cert.is_empty() && first_cert.len() <= MAX_CERT_BYTES {
                info.certificates
                    .push(cert_info_from_der(first_cert, sig_alg_name));
            }
        }
    }
}

fn map_sig_alg_id(id: u32) -> Option<&'static str> {
    match id {
        0x0101 => Some("SHA256withRSA/PSS"),
        0x0102 => Some("SHA512withRSA/PSS"),
        0x0103 => Some("SHA256withRSA"),
        0x0104 => Some("SHA512withRSA"),
        0x0201 => Some("SHA256withECDSA"),
        0x0202 => Some("SHA512withECDSA"),
        0x0301 => Some("SHA256withDSA"),
        _ => None,
    }
}

fn cert_info_from_der(der: &[u8], sig_alg_override: Option<String>) -> CertInfo {
    let sha256 = hex::encode(Sha256::digest(der));
    let sha1 = hex::encode(Sha1::digest(der));
    let md5 = hex::encode(Md5::digest(der));
    let debug_hit = contains_ascii_ci(der, b"Android Debug");
    let subject = extract_cn_hint(der).unwrap_or_else(|| {
        if debug_hit {
            "CN=Android Debug".to_string()
        } else {
            "CN=(X.509 certificate)".to_string()
        }
    });
    CertInfo {
        subject: subject.clone(),
        issuer: subject,
        sha256_fingerprint: sha256,
        sha1_fingerprint: Some(sha1),
        md5_fingerprint: Some(md5),
        key_algorithm: None,
        key_size: None,
        signature_algorithm: sig_alg_override,
        valid_from: None,
        valid_to: None,
        is_debug_cert: debug_hit,
    }
}

fn contains_ascii_ci(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

fn extract_cn_hint(der: &[u8]) -> Option<String> {
    // OID 2.5.4.3 (commonName) = 55 04 03
    const OID_CN: &[u8] = &[0x06, 0x03, 0x55, 0x04, 0x03];
    let pos = der.windows(OID_CN.len()).position(|w| w == OID_CN)?;
    let val_start = pos + OID_CN.len();
    let tag = *der.get(val_start)?;
    if !matches!(tag, 0x0C | 0x13 | 0x16 | 0x14) {
        return None;
    }
    let len = *der.get(val_start + 1)? as usize;
    if len == 0 || len > 128 {
        return None;
    }
    let bytes = der.get(val_start + 2..val_start + 2 + len)?;
    let text = String::from_utf8_lossy(bytes).trim().to_string();
    if text.is_empty() {
        None
    } else {
        Some(format!("CN={text}"))
    }
}

fn find_first_x509_cert_in_pkcs7(der: &[u8]) -> Option<&[u8]> {
    // Locate ASN.1 context tag [0] (0xA0) wrapping embedded X.509 Certificate SEQUENCE (0x30 0x82 ..)
    for i in 0..der.len().saturating_sub(8) {
        if der[i] == 0xA0 {
            let (hdr_len, _content_len) = parse_asn1_len(&der[i + 1..])?;
            let cert_start = i + 1 + hdr_len;
            if der.get(cert_start) == Some(&0x30) {
                let (c_hdr, c_len) = parse_asn1_len(&der[cert_start + 1..])?;
                let total = 1 + c_hdr + c_len;
                let end = cert_start.checked_add(total)?;
                if end <= der.len() && (128..=MAX_CERT_BYTES).contains(&total) {
                    return Some(&der[cert_start..end]);
                }
            }
        }
    }
    None
}

fn parse_asn1_len(bytes: &[u8]) -> Option<(usize, usize)> {
    let first = *bytes.first()?;
    if first & 0x80 == 0 {
        return Some((1, first as usize));
    }
    let num_bytes = (first & 0x7F) as usize;
    if num_bytes == 0 || num_bytes > 4 || bytes.len() < 1 + num_bytes {
        return None;
    }
    let mut len = 0usize;
    for &b in &bytes[1..1 + num_bytes] {
        len = (len << 8) | (b as usize);
    }
    Some((1 + num_bytes, len))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::TempDir;

    #[test]
    fn detects_v1_and_unsigned_apk_without_apksigner() {
        let dir = TempDir::new().expect("tempdir");
        let unsigned = dir.path().join("unsigned.apk");
        {
            let f = File::create(&unsigned).expect("create apk");
            let mut z = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default();
            z.start_file("AndroidManifest.xml", opts).expect("entry");
            z.write_all(b"<manifest/>").expect("write");
            z.finish().expect("finish");
        }
        let info = inspect_apk_signing_native(&unsigned).expect("inspect unsigned");
        assert_eq!(info.verification, SigningVerificationStatus::Unsigned);
        assert!(!info.v1 && !info.v2 && !info.v3);

        let v1_apk = dir.path().join("v1.apk");
        {
            let f = File::create(&v1_apk).expect("create apk");
            let mut z = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default();
            z.start_file("META-INF/MANIFEST.MF", opts).expect("entry");
            z.write_all(b"Manifest-Version: 1.0\r\n").expect("write");
            z.start_file("META-INF/CERT.SF", opts).expect("entry");
            z.write_all(b"Signature-Version: 1.0\r\n").expect("write");
            z.start_file("META-INF/CERT.RSA", opts).expect("entry");
            z.write_all(b"stub").expect("write");
            z.finish().expect("finish");
        }
        let info_v1 = inspect_apk_signing_native(&v1_apk).expect("inspect v1");
        assert_eq!(
            info_v1.verification,
            SigningVerificationStatus::StructureOnly
        );
        assert!(info_v1.v1);
        assert!(!info_v1.v2);
    }

    #[test]
    fn garbage_signing_entries_are_structure_only_not_verified() {
        let dir = TempDir::new().expect("tempdir");
        let fake_apk = dir.path().join("fake.apk");
        {
            let f = File::create(&fake_apk).expect("create apk");
            let mut z = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default();
            for name in [
                "AndroidManifest.xml",
                "META-INF/MANIFEST.MF",
                "META-INF/CERT.SF",
                "META-INF/CERT.RSA",
            ] {
                z.start_file(name, opts).expect("entry");
                z.write_all(b"garbage").expect("write");
            }
            z.finish().expect("finish");
        }
        let info = inspect_apk_signing_native(&fake_apk).expect("inspect fake");
        assert_eq!(info.verification, SigningVerificationStatus::StructureOnly);
        assert_ne!(info.verification, SigningVerificationStatus::CryptoVerified);
        assert!(info.certificates.is_empty());
    }
}
