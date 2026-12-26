//! Pure-Rust Package URL (purl) normalization and display helpers.
//!
//! Guarantees that coordinates never carry duplicated `@version` suffixes
//! (e.g., `pkg:golang/golang.org/x/crypto@v0.38.0@v0.38.0`).

use crate::analysis::SbomComponent;

/// Strips `#subpath`, `?qualifiers`, and trailing `@version` from a purl string.
pub fn strip_purl_version_and_qualifiers(purl: &str) -> &str {
    let without_subpath = purl.split('#').next().unwrap_or(purl);
    let without_quals = without_subpath.split('?').next().unwrap_or(without_subpath);
    if !without_quals.starts_with("pkg:") {
        return without_quals;
    }
    let Some((scheme_type, rest)) = without_quals.split_once('/') else {
        return without_quals;
    };
    let is_npm = scheme_type.eq_ignore_ascii_case("pkg:npm");
    // For npm scoped packages (`pkg:npm/@scope/name@1.0.0`), ignore a leading `@`
    // in the first path segment.
    let search_start = if is_npm && rest.starts_with('@') {
        rest.find('/').map(|i| i + 1).unwrap_or(rest.len())
    } else {
        0
    };
    if let Some(rel_at) = rest[search_start..].find('@') {
        let cut = scheme_type.len() + 1 + search_start + rel_at;
        &without_quals[..cut]
    } else {
        without_quals
    }
}

/// Normalizes ecosystem strings to canonical lowercase purl types.
pub fn normalize_purl_type(ecosystem: &str) -> String {
    let trimmed = ecosystem.trim();
    let lower = trimmed.to_ascii_lowercase();
    match lower.as_str() {
        "go" | "golang" => "golang".to_string(),
        "maven" | "gradle" | "java" => "maven".to_string(),
        "npm" | "javascript" | "node" => "npm".to_string(),
        "pypi" | "pip" | "python" => "pypi".to_string(),
        "cargo" | "crates" | "crates.io" | "rust" => "cargo".to_string(),
        "nuget" | "dotnet" => "nuget".to_string(),
        "pub" | "dart" | "flutter" => "pub".to_string(),
        other if other.starts_with("pkg:") => other.trim_start_matches("pkg:").to_string(),
        _ => trimmed.to_string(),
    }
}

/// Strips duplicate `@version` fragments from a raw version token.
pub fn clean_component_version(version: &str) -> &str {
    let trimmed = version.trim();
    if let Some((first, _)) = trimmed.split_once('@') {
        first.trim()
    } else {
        trimmed
    }
}

/// Builds a canonical purl string without ever duplicating `@version`.
pub fn normalize_purl(
    ecosystem: Option<&str>,
    name: &str,
    version: Option<&str>,
    raw_purl: Option<&str>,
) -> Option<String> {
    let clean_ver = version
        .map(clean_component_version)
        .filter(|v| !v.is_empty() && *v != "*" && !v.eq_ignore_ascii_case("unknown"));

    let base = if let Some(raw) = raw_purl.map(str::trim).filter(|s| s.starts_with("pkg:")) {
        let stripped = strip_purl_version_and_qualifiers(raw);
        let mut s = stripped.to_string();
        // If raw purl carried a version and explicit `version` is None, preserve it.
        if clean_ver.is_none() {
            let without_subpath = raw.split('#').next().unwrap_or(raw);
            let without_quals = without_subpath.split('?').next().unwrap_or(without_subpath);
            if without_quals.len() > stripped.len() {
                if let Some(raw_ver) = without_quals[stripped.len()..].strip_prefix('@') {
                    let v = clean_component_version(raw_ver);
                    if !v.is_empty() && v != "*" && !v.eq_ignore_ascii_case("unknown") {
                        s.push('@');
                        s.push_str(v);
                        return Some(s);
                    }
                }
            }
        }
        s
    } else {
        let eco = ecosystem.map(normalize_purl_type)?;
        let clean_name = name.trim().trim_matches('/');
        if clean_name.is_empty() {
            return None;
        }
        match eco.as_str() {
            "maven" => {
                if let Some((group, artifact)) = clean_name.split_once(':') {
                    format!("pkg:maven/{group}/{artifact}")
                } else {
                    format!("pkg:maven/{clean_name}")
                }
            }
            "golang" => {
                let path = clean_name.replace(':', "/");
                format!("pkg:golang/{path}")
            }
            _ => format!("pkg:{eco}/{clean_name}"),
        }
    };

    if let Some(ver) = clean_ver {
        let is_go = base.starts_with("pkg:golang/");
        if is_go && !ver.starts_with('v') && ver.starts_with(|c: char| c.is_ascii_digit()) {
            Some(format!("{base}@v{ver}"))
        } else {
            Some(format!("{base}@{ver}"))
        }
    } else {
        Some(base)
    }
}

/// Returns a display string `coord@version` guaranteed never to duplicate `@version`.
pub fn display_component_coord_version(comp: &SbomComponent) -> String {
    if let Some(purl) = normalize_purl(
        comp.ecosystem.as_deref(),
        &comp.name,
        comp.version.as_deref(),
        comp.purl.as_deref(),
    ) {
        return purl;
    }
    match comp
        .version
        .as_deref()
        .map(clean_component_version)
        .filter(|v| !v.is_empty() && *v != "*" && !v.eq_ignore_ascii_case("unknown"))
    {
        Some(ver) => format!("{}@{ver}", comp.name.trim()),
        None => comp.name.trim().to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_go_maven_and_npm_purls_without_double_at() {
        assert_eq!(
            normalize_purl(
                Some("golang"),
                "golang.org/x/crypto",
                Some("v0.38.0"),
                Some("pkg:golang/golang.org/x/crypto@v0.38.0"),
            )
            .as_deref(),
            Some("pkg:golang/golang.org/x/crypto@v0.38.0")
        );
        assert_eq!(
            normalize_purl(
                Some("golang"),
                "golang.org/x/net",
                Some("0.40.0"),
                Some("pkg:golang/golang.org/x/net@v0.40.0@v0.40.0"),
            )
            .as_deref(),
            Some("pkg:golang/golang.org/x/net@v0.40.0")
        );
        assert_eq!(
            normalize_purl(
                Some("maven"),
                "com.squareup.okhttp3:okhttp",
                Some("4.9.1"),
                None,
            )
            .as_deref(),
            Some("pkg:maven/com.squareup.okhttp3/okhttp@4.9.1")
        );
        assert_eq!(
            normalize_purl(
                Some("npm"),
                "@scope/pkg",
                Some("1.2.3"),
                Some("pkg:npm/@scope/pkg@1.2.3"),
            )
            .as_deref(),
            Some("pkg:npm/@scope/pkg@1.2.3")
        );
        assert_eq!(
            normalize_purl(Some("npm"), "lodash", Some("4.17.20"), None).as_deref(),
            Some("pkg:npm/lodash@4.17.20")
        );

        let comp = SbomComponent {
            name: "golang.org/x/crypto".into(),
            version: Some("v0.38.0".into()),
            purl: Some("pkg:golang/golang.org/x/crypto@v0.38.0".into()),
            ecosystem: Some("golang".into()),
            location: None,
            licenses: Vec::new(),
            cve_status: None,
        };
        assert_eq!(
            display_component_coord_version(&comp),
            "pkg:golang/golang.org/x/crypto@v0.38.0"
        );
    }
}
