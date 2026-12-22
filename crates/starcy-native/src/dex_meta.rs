//! Lightweight pure-Rust DEX header, string-table, and class-name reader.
//!
//! All reads are strictly bounds-checked and capped to avoid panics or excessive
//! memory allocation on truncated or maliciously crafted DEX binaries. Provides
//! API-reference extraction and permission-to-API mapping fallback when the
//! Androguard sidecar is unavailable.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};
use starcy_model::{
    compute_finding_id, Category, Confidence, Evidence, Finding, Origin, Reachability, Remediation,
    Severity, Standards, SuppressedFinding,
};
use walkdir::WalkDir;

use crate::error::NativeError;

/// Minimum size of a valid DEX header (`0x70` bytes).
const DEX_HEADER_MIN_LEN: usize = 112;
/// Standard little-endian DEX endian tag.
const DEX_ENDIAN_CONSTANT: u32 = 0x1234_5678;
/// Safety caps to guard against malformed DEX counts.
const MAX_STRING_IDS: usize = 250_000;
const MAX_TYPE_IDS: usize = 150_000;
const MAX_CLASS_DEFS: usize = 150_000;
const MAX_STRING_BYTES: usize = 4_096;

/// `(category, indicator_substring)` pairs used to classify API usage from DEX strings.
const API_INDICATORS: &[(&str, &str)] = &[
    ("webview", "Landroid/webkit/WebView;"),
    ("webview", "setJavaScriptEnabled"),
    ("webview", "addJavascriptInterface"),
    ("webview", "setAllowFileAccess"),
    ("crypto", "Ljavax/crypto/Cipher;"),
    ("crypto", "Ljava/security/MessageDigest;"),
    ("crypto", "Ljavax/crypto/spec/SecretKeySpec;"),
    ("crypto", "Ljava/security/KeyStore;"),
    ("crypto", "AES/ECB"),
    ("tls", "Ljavax/net/ssl/TrustManager;"),
    ("tls", "Ljavax/net/ssl/X509TrustManager;"),
    ("tls", "Ljavax/net/ssl/HostnameVerifier;"),
    ("tls", "Ljavax/net/ssl/SSLContext;"),
    ("tls", "ALLOW_ALL_HOSTNAME_VERIFIER"),
    ("sqlite", "Landroid/database/sqlite/SQLiteDatabase;"),
    ("sqlite", "rawQuery"),
    ("sqlite", "execSQL"),
    ("logging", "Landroid/util/Log;"),
    ("pending_intent", "Landroid/app/PendingIntent;"),
    ("content_provider", "Landroid/content/ContentProvider;"),
    ("content_provider", "Landroid/content/ContentResolver;"),
];

/// `(permission, api_indicators)` mapping for fallback unused-permission detection.
const PERMISSION_API_RULES: &[(&str, &[&str])] = &[
    (
        "android.permission.CAMERA",
        &[
            "Landroid/hardware/Camera;",
            "Landroid/hardware/camera2/CameraManager;",
            "androidx/camera/",
        ],
    ),
    (
        "android.permission.RECORD_AUDIO",
        &[
            "Landroid/media/AudioRecord;",
            "Landroid/media/MediaRecorder;",
        ],
    ),
    (
        "android.permission.ACCESS_FINE_LOCATION",
        &[
            "Landroid/location/LocationManager;",
            "com/google/android/gms/location/",
        ],
    ),
    (
        "android.permission.ACCESS_COARSE_LOCATION",
        &[
            "Landroid/location/LocationManager;",
            "com/google/android/gms/location/",
        ],
    ),
    (
        "android.permission.READ_CONTACTS",
        &["ContactsContract", "content://com.android.contacts"],
    ),
    (
        "android.permission.WRITE_CONTACTS",
        &["ContactsContract", "content://com.android.contacts"],
    ),
    (
        "android.permission.SEND_SMS",
        &["Landroid/telephony/SmsManager;", "sendTextMessage"],
    ),
    (
        "android.permission.READ_SMS",
        &["content://sms", "Landroid/provider/Telephony$Sms;"],
    ),
    (
        "android.permission.READ_PHONE_STATE",
        &[
            "Landroid/telephony/TelephonyManager;",
            "getDeviceId",
            "getImei",
        ],
    ),
    (
        "android.permission.BLUETOOTH",
        &["Landroid/bluetooth/BluetoothAdapter;"],
    ),
    (
        "android.permission.INTERNET",
        &[
            "Ljava/net/HttpURLConnection;",
            "Ljava/net/URL;",
            "Ljava/net/Socket;",
            "Lokhttp3/",
            "Landroid/webkit/WebView;",
        ],
    ),
];

/// Metadata extracted from one or more DEX files.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DexMetadata {
    /// DEX format version digits (e.g., `"035"`, `"037"`, `"039"`).
    pub version: String,
    /// Sorted unique class descriptors (e.g., `Lcom/example/MainActivity;`).
    pub class_names: Vec<String>,
    /// API category -> sorted matched indicator strings.
    pub api_references: BTreeMap<String, Vec<String>>,
    /// Android permission -> sorted matched API indicator strings.
    pub permission_api_map: BTreeMap<String, Vec<String>>,
    /// Declared permissions with zero matching API hits (populated by [`compute_unused_permissions`]).
    pub unused_permissions: Vec<String>,
    /// Number of strings decoded from the DEX string table(s).
    pub string_count: usize,
    /// Number of class definitions parsed.
    pub class_count: usize,
}

impl DexMetadata {
    /// Merges another [`DexMetadata`] (e.g., from `classes2.dex`) into `self`.
    pub fn merge(&mut self, other: DexMetadata) {
        if self.version.is_empty() {
            self.version = other.version;
        }
        let mut classes: BTreeSet<String> = self.class_names.drain(..).collect();
        classes.extend(other.class_names);
        self.class_names = classes.into_iter().collect();
        self.class_count = self.class_names.len();
        self.string_count = self.string_count.saturating_add(other.string_count);

        for (cat, hits) in other.api_references {
            let entry = self.api_references.entry(cat).or_default();
            let mut set: BTreeSet<String> = entry.drain(..).collect();
            set.extend(hits);
            *entry = set.into_iter().collect();
        }
        for (perm, hits) in other.permission_api_map {
            let entry = self.permission_api_map.entry(perm).or_default();
            let mut set: BTreeSet<String> = entry.drain(..).collect();
            set.extend(hits);
            *entry = set.into_iter().collect();
        }
    }
}

/// Checks whether raw bytes begin with a valid DEX magic (`dex\n0XX\0`).
pub fn is_dex_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 8
        && bytes[0..4] == *b"dex\n"
        && bytes[4].is_ascii_digit()
        && bytes[5].is_ascii_digit()
        && bytes[6].is_ascii_digit()
        && bytes[7] == 0
}

/// Parses a single DEX byte slice with strict bounds checking.
pub fn parse_dex_bytes(bytes: &[u8]) -> Result<DexMetadata, NativeError> {
    if bytes.len() < DEX_HEADER_MIN_LEN {
        return Err(NativeError::DexParse(format!(
            "buffer too short for DEX header ({} < {DEX_HEADER_MIN_LEN} bytes)",
            bytes.len()
        )));
    }
    if !is_dex_magic(bytes) {
        return Err(NativeError::DexParse(
            "invalid DEX magic header".to_string(),
        ));
    }

    let version = String::from_utf8_lossy(&bytes[4..7]).to_string();
    let header_size = read_u32_le(bytes, 36)? as usize;
    if header_size < DEX_HEADER_MIN_LEN || header_size > bytes.len() {
        return Err(NativeError::DexParse(format!(
            "invalid DEX header_size: {header_size}"
        )));
    }
    let endian_tag = read_u32_le(bytes, 40)?;
    if endian_tag != DEX_ENDIAN_CONSTANT {
        return Err(NativeError::DexParse(format!(
            "unsupported DEX endian_tag: 0x{endian_tag:08x}"
        )));
    }

    let string_ids_size = (read_u32_le(bytes, 56)? as usize).min(MAX_STRING_IDS);
    let string_ids_off = read_u32_le(bytes, 60)? as usize;
    let type_ids_size = (read_u32_le(bytes, 64)? as usize).min(MAX_TYPE_IDS);
    let type_ids_off = read_u32_le(bytes, 68)? as usize;
    let class_defs_size = (read_u32_le(bytes, 96)? as usize).min(MAX_CLASS_DEFS);
    let class_defs_off = read_u32_le(bytes, 100)? as usize;

    let strings = read_string_table(bytes, string_ids_size, string_ids_off);
    let type_descriptors = read_type_ids(bytes, type_ids_size, type_ids_off, &strings);
    let class_names = read_class_names(bytes, class_defs_size, class_defs_off, &type_descriptors);

    let (api_references, permission_api_map) = classify_strings(&strings);

    Ok(DexMetadata {
        version,
        class_count: class_names.len(),
        class_names,
        api_references,
        permission_api_map,
        unused_permissions: Vec::new(),
        string_count: strings.len(),
    })
}

/// Reads and parses a single `.dex` file on disk.
pub fn parse_dex_file(path: &Path) -> Result<DexMetadata, NativeError> {
    let bytes = std::fs::read(path).map_err(|source| NativeError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    parse_dex_bytes(&bytes)
}

/// Merges metadata from all `classes*.dex` files found in `extracted_dir`.
///
/// Corrupt individual DEX files are logged and skipped rather than aborting the scan.
pub fn parse_dex_dir(extracted_dir: &Path) -> Result<DexMetadata, NativeError> {
    if !extracted_dir.exists() || !extracted_dir.is_dir() {
        return Ok(DexMetadata::default());
    }

    let mut dex_files = Vec::new();
    for entry in WalkDir::new(extracted_dir)
        .max_depth(2)
        .follow_links(false)
        .into_iter()
    {
        let entry = entry?;
        if !entry.file_type().is_file() {
            continue;
        }
        let is_dex = entry
            .path()
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("dex"));
        if is_dex {
            dex_files.push(entry.path().to_path_buf());
        }
    }
    dex_files.sort();

    let mut merged = DexMetadata::default();
    for path in dex_files {
        match parse_dex_file(&path) {
            Ok(meta) => merged.merge(meta),
            Err(err) => {
                tracing::warn!(path = %path.display(), error = %err, "skipping unreadable DEX file");
            }
        }
    }
    Ok(merged)
}

const DEFAULT_PERMISSION_MAP_TOML: &str = include_str!("../../../rules/permission_api_map.toml");

#[derive(Debug, Default, Deserialize)]
struct PermissionApiMapDoc {
    #[serde(default)]
    normal_permissions: Vec<String>,
    #[serde(default)]
    ignore_suffixes: Vec<String>,
    #[serde(default)]
    permissions: BTreeMap<String, Vec<String>>,
}

fn load_permission_map() -> &'static PermissionApiMapDoc {
    static DOC: OnceLock<PermissionApiMapDoc> = OnceLock::new();
    DOC.get_or_init(|| toml::from_str(DEFAULT_PERMISSION_MAP_TOML).unwrap_or_default())
}

/// Returns true for library-declared custom permissions (e.g. AndroidX
/// `<pkg>.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION`) that should be ignored (WP5).
pub fn is_ignored_library_permission(perm: &str) -> bool {
    let trimmed = perm.trim();
    load_permission_map()
        .ignore_suffixes
        .iter()
        .any(|suffix| trimmed.ends_with(suffix))
}

/// Returns true for normal-protection permissions that are `Info` at most (WP5).
pub fn is_normal_permission(perm: &str) -> bool {
    let trimmed = perm.trim();
    load_permission_map()
        .normal_permissions
        .iter()
        .any(|n| n == trimmed)
}

/// Returns declared permissions that have a known API mapping but zero hits in `meta`.
///
/// Only evaluates permissions present in `rules/permission_api_map.toml` (and skips
/// library-declared custom permissions like `DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION`).
pub fn compute_unused_permissions(declared: &[String], meta: &DexMetadata) -> Vec<String> {
    let map = load_permission_map();
    let mut unused = BTreeSet::new();
    for perm in declared {
        let p = perm.trim();
        if is_ignored_library_permission(p) {
            continue;
        }
        if (map.permissions.contains_key(p) || PERMISSION_API_RULES.iter().any(|(rp, _)| *rp == p))
            && !meta.permission_api_map.contains_key(p)
        {
            unused.insert(p.to_string());
        }
    }
    unused.into_iter().collect()
}

/// Reconciles `dex_meta` (primary) and `androguard` (secondary) unused-permission lists (WP5).
///
/// - Library-declared custom permissions (e.g. `.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION`)
///   are suppressed with reason `"Library-declared custom permission (AndroidX)"`.
/// - Permissions flagged by Androguard but used per `dex_meta` are marked `Disputed` and
///   suppressed with no active finding.
/// - Truly unused normal-protection permissions emit 1 `Info` finding per permission.
/// - Truly unused dangerous/special permissions emit 1 `Low` finding per permission.
pub fn reconcile_unused_permissions(
    declared: &[String],
    dex_meta: &DexMetadata,
    androguard_unused: &[String],
) -> (Vec<Finding>, Vec<SuppressedFinding>) {
    let dex_unused: BTreeSet<String> = compute_unused_permissions(declared, dex_meta)
        .into_iter()
        .collect();
    let andro_unused: BTreeSet<String> = androguard_unused
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    let mut findings = Vec::new();
    let mut suppressed = Vec::new();
    let mut candidates = BTreeSet::new();
    candidates.extend(dex_unused.iter().cloned());
    candidates.extend(andro_unused.iter().cloned());

    for perm in candidates {
        if is_ignored_library_permission(&perm) {
            suppressed.push(SuppressedFinding {
                rule_id: "android.manifest.unused_permission".to_string(),
                title: format!("Ignored library-declared permission: {perm}"),
                original_severity: Severity::Info,
                reason: "Library-declared custom permission (AndroidX)".to_string(),
                applies_to: "android.manifest.unused_permission".to_string(),
                location: Some("AndroidManifest.xml".to_string()),
                source: Some("dex_meta".to_string()),
            });
            continue;
        }

        let in_dex_unused = dex_unused.contains(&perm);
        let in_andro_unused = andro_unused.contains(&perm);
        let used_by_dex = dex_meta.permission_api_map.contains_key(&perm);

        if in_andro_unused && used_by_dex {
            suppressed.push(SuppressedFinding {
                rule_id: "androguard.unused-permission".to_string(),
                title: format!("Disputed unused permission: {perm}"),
                original_severity: Severity::Low,
                reason: "Disputed between dex_meta and androguard (library-mediated or DEX API usage detected)".to_string(),
                applies_to: "androguard.unused-permission".to_string(),
                location: Some("AndroidManifest.xml".to_string()),
                source: Some("dex_meta".to_string()),
            });
            continue;
        }

        if !in_dex_unused && !in_andro_unused {
            continue;
        }

        let is_normal = is_normal_permission(&perm);
        let severity = if is_normal {
            Severity::Info
        } else {
            Severity::Low
        };
        let mut tags = vec!["permissions".to_string(), "manifest".to_string()];
        if is_normal {
            tags.push("normal_permission".to_string());
        }

        let rule_id = "android.manifest.unused_permission".to_string();
        let id = compute_finding_id(&rule_id, "AndroidManifest.xml", None, &perm);
        findings.push(Finding {
            id,
            rule_id,
            title: format!("Unused declared permission: {perm}"),
            category: Category::Privacy,
            severity,
            confidence: if in_dex_unused && in_andro_unused {
                Confidence::High
            } else {
                Confidence::Medium
            },
            summary: format!(
                "Permission `{perm}` is declared in AndroidManifest.xml with no matching API or library usage detected in DEX."
            ),
            impact: if is_normal {
                "Informational only: normal-protection permission poses minimal standalone risk."
                    .to_string()
            } else {
                "Declaring unused dangerous/special permissions violates least privilege and expands review surface."
                    .to_string()
            },
            evidence: vec![Evidence {
                file: "AndroidManifest.xml".to_string(),
                line_range: None,
                snippet: format!("<uses-permission android:name=\"{perm}\" />"),
                tool: "dex_meta".to_string(),
                jadx_link: None,
                symbol: Some(perm.clone()),
            }],
            remediation: Remediation {
                summary: format!("Verify whether `{perm}` is required at runtime (including native/Dart code); if unused, remove it from AndroidManifest.xml."),
                severity_justification: if is_normal {
                    "Normal-protection permission capped at Info (WP5).".to_string()
                } else {
                    "Dangerous/special permission with no observed DEX API usage.".to_string()
                },
                code_fix: None,
                effort: "low".to_string(),
                references: Vec::new(),
            },
            standards: Standards {
                masvs: vec!["MASVS-PLATFORM-1".to_string()],
                mastg: Vec::new(),
                cwe: vec!["CWE-250".to_string()],
                cvss_score: None,
                cvss_vector: None,
            },
            cves: Vec::new(),
            reachability: Reachability::default(),
            sources: vec!["dex_meta".to_string()],
            tags,
            occurrences: Vec::new(),
            origin: Origin::FirstParty,
            origin_reason: "App-level configuration file 'androidmanifest.xml'".to_string(),
        });
    }

    (findings, suppressed)
}

/// Converts a DEX class descriptor (`Lcom/example/Foo;`) into dotted form (`com.example.Foo`).
pub fn descriptor_to_dotted(descriptor: &str) -> String {
    descriptor
        .trim_start_matches('L')
        .trim_end_matches(';')
        .replace('/', ".")
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Result<u32, NativeError> {
    let slice = bytes
        .get(offset..offset.saturating_add(4))
        .ok_or_else(|| NativeError::DexParse(format!("offset 0x{offset:x} out of bounds")))?;
    let arr: [u8; 4] = slice
        .try_into()
        .map_err(|_| NativeError::DexParse("failed to read u32".to_string()))?;
    Ok(u32::from_le_bytes(arr))
}

fn read_string_table(bytes: &[u8], count: usize, off: usize) -> Vec<String> {
    let mut out = Vec::new();
    if off == 0 || count == 0 {
        return out;
    }
    for i in 0..count {
        let Some(entry_off) = i.checked_mul(4).and_then(|d| off.checked_add(d)) else {
            break;
        };
        let Ok(str_data_off) = read_u32_le(bytes, entry_off) else {
            break;
        };
        let Some(s) = read_mutf8_string(bytes, str_data_off as usize) else {
            continue;
        };
        out.push(s);
    }
    out
}

fn read_mutf8_string(bytes: &[u8], off: usize) -> Option<String> {
    if off >= bytes.len() {
        return None;
    }
    // Skip ULEB128 utf16_size (max 5 bytes)
    let mut pos = off;
    for shift in 0..5 {
        let b = *bytes.get(pos)?;
        pos = pos.checked_add(1)?;
        if (b & 0x80) == 0 {
            break;
        }
        if shift == 4 {
            return None;
        }
    }

    let start = pos;
    let limit = start.saturating_add(MAX_STRING_BYTES).min(bytes.len());
    while pos < limit {
        if *bytes.get(pos)? == 0 {
            break;
        }
        pos += 1;
    }
    let raw = bytes.get(start..pos)?;
    Some(String::from_utf8_lossy(raw).into_owned())
}

fn read_type_ids(bytes: &[u8], count: usize, off: usize, strings: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    if off == 0 || count == 0 {
        return out;
    }
    for i in 0..count {
        let Some(entry_off) = i.checked_mul(4).and_then(|d| off.checked_add(d)) else {
            break;
        };
        let Ok(desc_idx) = read_u32_le(bytes, entry_off) else {
            break;
        };
        if let Some(s) = strings.get(desc_idx as usize) {
            out.push(s.clone());
        } else {
            out.push(String::new());
        }
    }
    out
}

fn read_class_names(
    bytes: &[u8],
    count: usize,
    off: usize,
    type_descriptors: &[String],
) -> Vec<String> {
    let mut classes = BTreeSet::new();
    if off == 0 || count == 0 {
        return Vec::new();
    }
    for i in 0..count {
        let Some(entry_off) = i.checked_mul(32).and_then(|d| off.checked_add(d)) else {
            break;
        };
        let Ok(class_idx) = read_u32_le(bytes, entry_off) else {
            break;
        };
        if let Some(desc) = type_descriptors.get(class_idx as usize) {
            if !desc.is_empty() {
                classes.insert(desc.clone());
            }
        }
    }
    classes.into_iter().collect()
}

fn classify_strings(
    strings: &[String],
) -> (BTreeMap<String, Vec<String>>, BTreeMap<String, Vec<String>>) {
    let mut api_sets: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    let mut perm_sets: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();

    for s in strings {
        for &(cat, indicator) in API_INDICATORS {
            if s.contains(indicator) {
                api_sets
                    .entry(cat)
                    .or_default()
                    .insert(indicator.to_string());
            }
        }
        for &(perm, indicators) in PERMISSION_API_RULES {
            for &ind in indicators {
                if s.contains(ind) {
                    perm_sets.entry(perm).or_default().insert(ind.to_string());
                }
            }
        }
        for (perm, indicators) in &load_permission_map().permissions {
            for ind in indicators {
                if s.contains(ind.as_str()) {
                    perm_sets
                        .entry(perm.as_str())
                        .or_default()
                        .insert(ind.clone());
                }
            }
        }
    }

    let api_references = api_sets
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.into_iter().collect()))
        .collect();
    let permission_api_map = perm_sets
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.into_iter().collect()))
        .collect();

    (api_references, permission_api_map)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn write_uleb128(mut value: usize, out: &mut Vec<u8>) {
        loop {
            let mut byte = (value & 0x7f) as u8;
            value >>= 7;
            if value != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if value == 0 {
                break;
            }
        }
    }

    fn build_synthetic_dex(strings: &[&str], class_type_indices: &[u32]) -> Vec<u8> {
        let mut buf = vec![0u8; DEX_HEADER_MIN_LEN];
        buf[0..8].copy_from_slice(b"dex\n035\0");
        buf[36..40].copy_from_slice(&(DEX_HEADER_MIN_LEN as u32).to_le_bytes());
        buf[40..44].copy_from_slice(&DEX_ENDIAN_CONSTANT.to_le_bytes());

        let string_ids_off = buf.len();
        buf.resize(string_ids_off + strings.len() * 4, 0);

        let type_ids_off = buf.len();
        buf.resize(type_ids_off + strings.len() * 4, 0);

        let class_defs_off = buf.len();
        buf.resize(class_defs_off + class_type_indices.len() * 32, 0);

        for (i, s) in strings.iter().enumerate() {
            let data_off = buf.len() as u32;
            write_uleb128(s.len(), &mut buf);
            buf.extend_from_slice(s.as_bytes());
            buf.push(0);

            let id_pos = string_ids_off + i * 4;
            buf[id_pos..id_pos + 4].copy_from_slice(&data_off.to_le_bytes());

            let type_pos = type_ids_off + i * 4;
            buf[type_pos..type_pos + 4].copy_from_slice(&(i as u32).to_le_bytes());
        }

        for (i, &type_idx) in class_type_indices.iter().enumerate() {
            let def_pos = class_defs_off + i * 32;
            buf[def_pos..def_pos + 4].copy_from_slice(&type_idx.to_le_bytes());
        }

        let file_size = buf.len() as u32;
        buf[32..36].copy_from_slice(&file_size.to_le_bytes());
        buf[56..60].copy_from_slice(&(strings.len() as u32).to_le_bytes());
        buf[60..64].copy_from_slice(&(string_ids_off as u32).to_le_bytes());
        buf[64..68].copy_from_slice(&(strings.len() as u32).to_le_bytes());
        buf[68..72].copy_from_slice(&(type_ids_off as u32).to_le_bytes());
        buf[96..100].copy_from_slice(&(class_type_indices.len() as u32).to_le_bytes());
        buf[100..104].copy_from_slice(&(class_defs_off as u32).to_le_bytes());
        buf
    }

    #[test]
    fn parses_valid_dex_extracts_classes_apis_and_unused_permissions() {
        let strings = [
            "Lcom/example/App;",
            "Landroid/webkit/WebView;",
            "Ljavax/crypto/Cipher;",
            "Landroid/hardware/Camera;",
            "Landroid/util/Log;",
            "Landroid/app/PendingIntent;",
            "Landroid/database/sqlite/SQLiteDatabase;",
        ];
        let dex = build_synthetic_dex(&strings, &[0]);
        let meta = parse_dex_bytes(&dex).expect("valid synthetic dex");

        assert_eq!(meta.version, "035");
        assert_eq!(meta.class_names, vec!["Lcom/example/App;".to_string()]);
        assert_eq!(
            descriptor_to_dotted(&meta.class_names[0]),
            "com.example.App"
        );
        assert!(meta.api_references.contains_key("webview"));
        assert!(meta.api_references.contains_key("crypto"));
        assert!(meta.api_references.contains_key("logging"));
        assert!(meta.api_references.contains_key("pending_intent"));
        assert!(meta.api_references.contains_key("sqlite"));
        assert!(meta
            .permission_api_map
            .contains_key("android.permission.CAMERA"));
        assert!(meta
            .permission_api_map
            .contains_key("android.permission.INTERNET"));

        let declared = vec![
            "android.permission.CAMERA".to_string(),
            "android.permission.RECORD_AUDIO".to_string(),
            "com.example.CUSTOM_PERMISSION".to_string(),
        ];
        let unused = compute_unused_permissions(&declared, &meta);
        assert_eq!(unused, vec!["android.permission.RECORD_AUDIO".to_string()]);
    }

    #[test]
    fn rejects_truncated_and_corrupt_dex_without_panicking() {
        assert!(parse_dex_bytes(&[]).is_err());
        assert!(parse_dex_bytes(b"dex\n035\0short").is_err());

        let mut bad_magic = vec![0u8; DEX_HEADER_MIN_LEN];
        bad_magic[0..8].copy_from_slice(b"notadex!");
        assert!(parse_dex_bytes(&bad_magic).is_err());

        // Valid header with wildly out-of-bounds table offsets must not panic.
        let mut corrupt = vec![0u8; DEX_HEADER_MIN_LEN];
        corrupt[0..8].copy_from_slice(b"dex\n039\0");
        corrupt[36..40].copy_from_slice(&(DEX_HEADER_MIN_LEN as u32).to_le_bytes());
        corrupt[40..44].copy_from_slice(&DEX_ENDIAN_CONSTANT.to_le_bytes());
        corrupt[56..60].copy_from_slice(&999_999u32.to_le_bytes());
        corrupt[60..64].copy_from_slice(&0xFFFF_0000u32.to_le_bytes());
        corrupt[96..100].copy_from_slice(&500_000u32.to_le_bytes());
        corrupt[100..104].copy_from_slice(&0xFFFF_1000u32.to_le_bytes());
        let meta = parse_dex_bytes(&corrupt).expect("gracefully bounded");
        assert!(meta.class_names.is_empty());
        assert_eq!(meta.string_count, 0);
    }

    #[test]
    fn reconciles_library_mediated_disputed_normal_and_unused_permissions_wp5() {
        let strings = [
            "Landroid/net/ConnectivityManager;",
            "Landroidx/biometric/BiometricPrompt;",
        ];
        let dex = build_synthetic_dex(&strings, &[]);
        let meta = parse_dex_bytes(&dex).expect("valid dex");

        let declared = vec![
            "android.permission.ACCESS_NETWORK_STATE".to_string(),
            "android.permission.USE_BIOMETRIC".to_string(),
            "com.example.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION".to_string(),
            "com.google.android.providers.gsf.permission.READ_GSERVICES".to_string(),
            "android.permission.CAMERA".to_string(),
        ];
        let androguard_unused = vec![
            "android.permission.ACCESS_NETWORK_STATE".to_string(),
            "android.permission.USE_BIOMETRIC".to_string(),
            "com.example.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION".to_string(),
            "com.google.android.providers.gsf.permission.READ_GSERVICES".to_string(),
        ];

        let (findings, suppressed) =
            reconcile_unused_permissions(&declared, &meta, &androguard_unused);

        // Disputed (used by dex_meta) and AndroidX custom perm must be suppressed, not active.
        assert!(findings
            .iter()
            .all(|f| !f.title.contains("ACCESS_NETWORK_STATE")
                && !f.title.contains("USE_BIOMETRIC")
                && !f.title.contains("DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION")));
        assert_eq!(suppressed.len(), 3);
        assert!(suppressed
            .iter()
            .any(|s| s.title.contains("Disputed") && s.reason.contains("Disputed")));
        assert!(suppressed
            .iter()
            .any(|s| s.title.contains("DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION")));

        // Normal permission capped at Info; dangerous permission is Low; 1 evidence item each.
        let read_g = findings
            .iter()
            .find(|f| f.title.contains("READ_GSERVICES"))
            .expect("READ_GSERVICES present");
        assert_eq!(read_g.severity, Severity::Info);
        assert!(read_g.tags.iter().any(|t| t == "normal_permission"));
        assert_eq!(read_g.evidence.len(), 1);

        let cam = findings
            .iter()
            .find(|f| f.title.contains("CAMERA"))
            .expect("CAMERA present");
        assert_eq!(cam.severity, Severity::Low);
        assert_eq!(cam.evidence.len(), 1);
    }
}
