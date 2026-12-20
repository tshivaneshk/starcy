//! Pure-Rust Maven/library fingerprinter for Android APKs and extracted workspaces.
//!
//! Extracts coordinates and versions from `META-INF/*.version`,
//! `META-INF/**/pom.properties`, `META-INF/MANIFEST.MF`, and known DEX package
//! prefixes into [`SbomComponent`] records (with `pkg:maven/<group>/<artifact>@<version>`
//! purls when known). Zero hardcoded CVE IDs or version ranges.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::path::Path;

use starcy_model::SbomComponent;
use walkdir::WalkDir;
use zip::ZipArchive;

use crate::error::NativeError;

/// Maximum bytes read from any single `META-INF` metadata file (256 KiB).
const MAX_METADATA_BYTES: u64 = 256 * 1024;

/// Common Android/Java package prefix to `(groupId, artifactId)` mappings.
/// Used only as a version-less fallback when no `META-INF` metadata exists.
const PACKAGE_PREFIX_MAP: &[(&str, &str, &str)] = &[
    ("okhttp3/", "com.squareup.okhttp3", "okhttp"),
    ("retrofit2/", "com.squareup.retrofit2", "retrofit"),
    ("com/squareup/moshi/", "com.squareup.moshi", "moshi"),
    ("com/squareup/picasso/", "com.squareup.picasso", "picasso"),
    ("com/squareup/okio/", "com.squareup.okio", "okio"),
    ("com/google/gson/", "com.google.code.gson", "gson"),
    (
        "com/google/protobuf/",
        "com.google.protobuf",
        "protobuf-java",
    ),
    (
        "com/google/android/material/",
        "com.google.android.material",
        "material",
    ),
    (
        "com/google/android/gms/",
        "com.google.android.gms",
        "play-services",
    ),
    ("com/google/firebase/", "com.google.firebase", "firebase"),
    ("com/bumptech/glide/", "com.github.bumptech.glide", "glide"),
    ("io/reactivex/rxjava3/", "io.reactivex.rxjava3", "rxjava"),
    ("io/reactivex/", "io.reactivex.rxjava2", "rxjava"),
    ("io/ktor/", "io.ktor", "ktor-client-core"),
    ("org/bouncycastle/", "org.bouncycastle", "bcprov-jdk15on"),
    ("org/apache/commons/", "org.apache.commons", "commons-lang3"),
    (
        "com/fasterxml/jackson/",
        "com.fasterxml.jackson.core",
        "jackson-databind",
    ),
    ("androidx/core/", "androidx.core", "core"),
    ("androidx/appcompat/", "androidx.appcompat", "appcompat"),
    ("androidx/webkit/", "androidx.webkit", "webkit"),
    (
        "androidx/security/crypto/",
        "androidx.security",
        "security-crypto",
    ),
    ("androidx/room/", "androidx.room", "room-runtime"),
    ("androidx/work/", "androidx.work", "work-runtime"),
    (
        "androidx/navigation/",
        "androidx.navigation",
        "navigation-runtime",
    ),
    (
        "androidx/lifecycle/",
        "androidx.lifecycle",
        "lifecycle-runtime",
    ),
    (
        "kotlinx/coroutines/",
        "org.jetbrains.kotlinx",
        "kotlinx-coroutines-core",
    ),
    (
        "kotlinx/serialization/",
        "org.jetbrains.kotlinx",
        "kotlinx-serialization-core",
    ),
    ("org/json/", "org.json", "json"),
    (
        "net/sqlcipher/",
        "net.zetetic",
        "android-database-sqlcipher",
    ),
    ("io/realm/", "io.realm", "realm-android-library"),
];

/// Scans `META-INF/` inside an extracted APK directory and returns merged [`SbomComponent`]s.
pub fn fingerprint_dir(extracted_dir: &Path) -> Result<Vec<SbomComponent>, NativeError> {
    let meta_inf = extracted_dir.join("META-INF");
    if !meta_inf.exists() || !meta_inf.is_dir() {
        return Ok(Vec::new());
    }

    let mut components = Vec::new();
    let mut paths = Vec::new();
    for entry in WalkDir::new(&meta_inf).follow_links(false).into_iter() {
        let entry = entry?;
        if entry.file_type().is_file() {
            paths.push(entry.path().to_path_buf());
        }
    }
    paths.sort();

    for path in paths {
        let rel = path
            .strip_prefix(extracted_dir)
            .unwrap_or(path.as_path())
            .to_string_lossy()
            .replace('\\', "/");
        if !is_fingerprint_candidate(&rel) {
            continue;
        }
        let meta = std::fs::metadata(&path).map_err(|source| NativeError::Io {
            path: path.clone(),
            source,
        })?;
        if meta.len() > MAX_METADATA_BYTES {
            continue;
        }
        let bytes = std::fs::read(&path).map_err(|source| NativeError::Io {
            path: path.clone(),
            source,
        })?;
        let text = String::from_utf8_lossy(&bytes);
        if let Some(comp) = fingerprint_metadata_entry(&rel, &text) {
            components.push(comp);
        }
    }

    Ok(merge_components(components))
}

/// Reads `META-INF/*` entries directly from an APK/ZIP archive without full extraction.
pub fn fingerprint_apk_zip(apk_path: &Path) -> Result<Vec<SbomComponent>, NativeError> {
    let file = File::open(apk_path).map_err(|source| NativeError::Io {
        path: apk_path.to_path_buf(),
        source,
    })?;
    let mut archive = ZipArchive::new(file)?;
    let mut components = Vec::new();

    for idx in 0..archive.len() {
        let entry = archive.by_index(idx)?;
        if !entry.is_file() {
            continue;
        }
        let rel = entry.name().replace('\\', "/");
        if !is_fingerprint_candidate(&rel) || entry.size() > MAX_METADATA_BYTES {
            continue;
        }
        let mut text = String::new();
        let mut limited = entry.take(MAX_METADATA_BYTES);
        if limited.read_to_string(&mut text).is_ok() {
            if let Some(comp) = fingerprint_metadata_entry(&rel, &text) {
                components.push(comp);
            }
        }
    }

    Ok(merge_components(components))
}

/// Extracts a single [`SbomComponent`] from a known `META-INF` file path and text contents.
pub fn fingerprint_metadata_entry(rel_path: &str, content: &str) -> Option<SbomComponent> {
    let norm = rel_path.replace('\\', "/");
    let lower = norm.to_ascii_lowercase();

    if lower.starts_with("meta-inf/") && lower.ends_with(".version") {
        return parse_version_file(&norm, content);
    }
    if lower.starts_with("meta-inf/") && lower.ends_with("/pom.properties") {
        return parse_pom_properties(&norm, content);
    }
    if lower == "meta-inf/manifest.mf" {
        return parse_manifest_mf(&norm, content);
    }
    None
}

/// Maps DEX/Java class descriptors (e.g., `Lokhttp3/OkHttpClient;`) or paths to
/// version-less Maven [`SbomComponent`] entries using known package prefixes.
pub fn fingerprint_package_prefixes(class_names: &[String]) -> Vec<SbomComponent> {
    let mut found: BTreeMap<String, SbomComponent> = BTreeMap::new();
    for raw in class_names {
        let normalized = raw
            .trim()
            .trim_start_matches('L')
            .trim_end_matches(';')
            .replace('.', "/");
        for &(prefix, group, artifact) in PACKAGE_PREFIX_MAP {
            if normalized.starts_with(prefix) {
                let name = format!("{group}:{artifact}");
                found.entry(name.clone()).or_insert_with(|| SbomComponent {
                    name,
                    version: None,
                    purl: Some(build_maven_purl(group, artifact, None)),
                    ecosystem: Some("maven".to_string()),
                    location: Some("dex:package-prefix".to_string()),
                    licenses: Vec::new(),
                });
                break;
            }
        }
    }
    found.into_values().collect()
}

/// Deduplicates and deterministically sorts components, preferring entries with versions.
pub fn merge_components(components: Vec<SbomComponent>) -> Vec<SbomComponent> {
    let mut by_name: BTreeMap<String, SbomComponent> = BTreeMap::new();
    for comp in components {
        let key = comp.name.to_ascii_lowercase();
        match by_name.get(&key) {
            None => {
                by_name.insert(key, comp);
            }
            Some(existing) => {
                let existing_has_ver = existing.version.as_deref().is_some_and(|v| !v.is_empty());
                let new_has_ver = comp.version.as_deref().is_some_and(|v| !v.is_empty());
                if (!existing_has_ver && new_has_ver)
                    || (existing_has_ver == new_has_ver
                        && existing.purl.is_none()
                        && comp.purl.is_some())
                {
                    by_name.insert(key, comp);
                }
            }
        }
    }
    let mut out: Vec<SbomComponent> = by_name.into_values().collect();
    out.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.version.cmp(&b.version)));
    out
}

fn is_fingerprint_candidate(norm_rel_path: &str) -> bool {
    let lower = norm_rel_path.to_ascii_lowercase();
    lower.starts_with("meta-inf/")
        && (lower.ends_with(".version")
            || lower.ends_with("/pom.properties")
            || lower == "meta-inf/manifest.mf")
}

fn parse_version_file(norm_path: &str, content: &str) -> Option<SbomComponent> {
    let file_name = Path::new(norm_path).file_name()?.to_str()?;
    let stem = file_name.strip_suffix(".version")?;
    let version = content
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with('#'))?;

    let (group, artifact) = split_version_file_stem(stem);
    let (name, purl) = match group {
        Some(g) => (
            format!("{g}:{artifact}"),
            Some(build_maven_purl(&g, &artifact, Some(version))),
        ),
        None => (artifact.clone(), None),
    };

    Some(SbomComponent {
        name,
        version: Some(version.to_string()),
        purl,
        ecosystem: Some("maven".to_string()),
        location: Some(norm_path.to_string()),
        licenses: Vec::new(),
    })
}

fn split_version_file_stem(stem: &str) -> (Option<String>, String) {
    if let Some((group, artifact)) = stem.split_once('_') {
        if !group.is_empty() && !artifact.is_empty() {
            return (Some(group.to_string()), artifact.to_string());
        }
    }
    (None, stem.to_string())
}

fn parse_pom_properties(norm_path: &str, content: &str) -> Option<SbomComponent> {
    let mut group_id: Option<String> = None;
    let mut artifact_id: Option<String> = None;
    let mut version: Option<String> = None;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('!') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if val.is_empty() {
            continue;
        }
        match key {
            "groupId" => group_id = Some(val.to_string()),
            "artifactId" => artifact_id = Some(val.to_string()),
            "version" => version = Some(val.to_string()),
            _ => {}
        }
    }

    let artifact = artifact_id?;
    let (name, purl) = match group_id {
        Some(group) => (
            format!("{group}:{artifact}"),
            Some(build_maven_purl(&group, &artifact, version.as_deref())),
        ),
        None => (artifact, None),
    };

    Some(SbomComponent {
        name,
        version,
        purl,
        ecosystem: Some("maven".to_string()),
        location: Some(norm_path.to_string()),
        licenses: Vec::new(),
    })
}

fn parse_manifest_mf(norm_path: &str, content: &str) -> Option<SbomComponent> {
    let headers = parse_manifest_headers(content);
    let version = headers
        .get("implementation-version")
        .or_else(|| headers.get("bundle-version"))
        .cloned();
    let title = headers
        .get("implementation-title")
        .or_else(|| headers.get("bundle-symbolicname"))
        .or_else(|| headers.get("automatic-module-name"))
        .cloned();
    let vendor_id = headers.get("implementation-vendor-id").cloned();

    let raw_name = title?;
    // Strip OSGi directive suffix such as ";singleton:=true"
    let clean_name = raw_name
        .split(';')
        .next()
        .unwrap_or(&raw_name)
        .trim()
        .to_string();
    if clean_name.is_empty() {
        return None;
    }

    let (name, purl) = match vendor_id {
        Some(group) if !group.is_empty() => (
            format!("{group}:{clean_name}"),
            Some(build_maven_purl(&group, &clean_name, version.as_deref())),
        ),
        _ => (clean_name, None),
    };

    Some(SbomComponent {
        name,
        version,
        purl,
        ecosystem: Some("maven".to_string()),
        location: Some(norm_path.to_string()),
        licenses: Vec::new(),
    })
}

fn parse_manifest_headers(content: &str) -> BTreeMap<String, String> {
    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    let mut last_key: Option<String> = None;

    for raw in content.lines() {
        let line = raw.trim_end_matches('\r');
        if line.is_empty() {
            // Only inspect main section of MANIFEST.MF
            break;
        }
        if let Some(cont) = line.strip_prefix(' ') {
            if let Some(ref key) = last_key {
                if let Some(val) = headers.get_mut(key) {
                    val.push_str(cont);
                }
            }
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            headers.insert(key.clone(), v.trim().to_string());
            last_key = Some(key);
        }
    }

    headers
}

fn build_maven_purl(group: &str, artifact: &str, version: Option<&str>) -> String {
    match version.map(str::trim).filter(|v| !v.is_empty()) {
        Some(ver) => format!("pkg:maven/{group}/{artifact}@{ver}"),
        None => format!("pkg:maven/{group}/{artifact}"),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn parses_meta_inf_version_file() {
        let comp = fingerprint_metadata_entry("META-INF/androidx.core_core.version", "1.12.0\n")
            .expect("component");
        assert_eq!(comp.name, "androidx.core:core");
        assert_eq!(comp.version.as_deref(), Some("1.12.0"));
        assert_eq!(
            comp.purl.as_deref(),
            Some("pkg:maven/androidx.core/core@1.12.0")
        );
        assert_eq!(comp.ecosystem.as_deref(), Some("maven"));
    }

    #[test]
    fn parses_pom_properties_and_ignores_comments() {
        let pom = "# Generated by Maven\ngroupId=com.squareup.okhttp3\nartifactId=okhttp\nversion=4.12.0\n";
        let comp = fingerprint_metadata_entry(
            "META-INF/maven/com.squareup.okhttp3/okhttp/pom.properties",
            pom,
        )
        .expect("component");
        assert_eq!(comp.name, "com.squareup.okhttp3:okhttp");
        assert_eq!(comp.version.as_deref(), Some("4.12.0"));
        assert_eq!(
            comp.purl.as_deref(),
            Some("pkg:maven/com.squareup.okhttp3/okhttp@4.12.0")
        );
    }

    #[test]
    fn parses_manifest_mf_with_vendor_and_continuation() {
        let mf = "Manifest-Version: 1.0\r\nImplementation-Vendor-Id: com.example.lib\r\nImplementation-Title: demo-\r\n sdk\r\nImplementation-Version: 2.3.4\r\n";
        let comp = fingerprint_metadata_entry("META-INF/MANIFEST.MF", mf).expect("component");
        assert_eq!(comp.name, "com.example.lib:demo-sdk");
        assert_eq!(comp.version.as_deref(), Some("2.3.4"));
        assert_eq!(
            comp.purl.as_deref(),
            Some("pkg:maven/com.example.lib/demo-sdk@2.3.4")
        );
    }

    #[test]
    fn package_prefix_fallback_and_merge_prefers_versioned() {
        let classes = vec![
            "Lokhttp3/OkHttpClient;".to_string(),
            "Lcom/google/gson/Gson;".to_string(),
        ];
        let mut all = fingerprint_package_prefixes(&classes);
        assert_eq!(all.len(), 2);

        let versioned = fingerprint_metadata_entry(
            "META-INF/maven/com.squareup.okhttp3/okhttp/pom.properties",
            "groupId=com.squareup.okhttp3\nartifactId=okhttp\nversion=4.12.0\n",
        )
        .expect("versioned");
        all.push(versioned);

        let merged = merge_components(all);
        assert_eq!(merged.len(), 2);
        let okhttp = merged
            .iter()
            .find(|c| c.name == "com.squareup.okhttp3:okhttp")
            .expect("okhttp");
        assert_eq!(okhttp.version.as_deref(), Some("4.12.0"));
    }

    #[test]
    fn fingerprint_dir_scans_extracted_meta_inf() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let meta = tmp.path().join("META-INF");
        let pom_dir = meta.join("maven").join("org.json").join("json");
        std::fs::create_dir_all(&pom_dir).expect("mkdir");
        std::fs::write(meta.join("androidx.webkit_webkit.version"), "1.9.0\n")
            .expect("write version");
        std::fs::write(
            pom_dir.join("pom.properties"),
            "groupId=org.json\nartifactId=json\nversion=20231013\n",
        )
        .expect("write pom");

        let comps = fingerprint_dir(tmp.path()).expect("fingerprint_dir");
        assert_eq!(comps.len(), 2);
        assert_eq!(comps[0].name, "androidx.webkit:webkit");
        assert_eq!(comps[1].name, "org.json:json");
    }
}
