//! Origin attribution (first-party vs library vs engine vs unknown) (WP3).
//!
//! Data-driven via `rules/sdk_prefixes.toml`, manifest `package_name`,
//! `NativeLibInfo.role`, and SBOM metadata. Obfuscated single-letter packages
//! are strictly classified as [`Origin::Unknown`] (never first-party).

use std::sync::OnceLock;

use serde::Deserialize;
use starcy_model::{
    Finding, FrameworkKind, NativeLibInfo, NativeLibRole, Origin, SbomComponent, Severity,
};

const DEFAULT_SDK_PREFIXES_TOML: &str = include_str!("../../../rules/sdk_prefixes.toml");

#[derive(Debug, Default, Deserialize)]
struct SdkPrefixDoc {
    #[serde(default)]
    prefixes: Vec<SdkPrefixRule>,
}

#[derive(Debug, Clone, Deserialize)]
struct SdkPrefixRule {
    prefix: String,
    name: String,
    kind: String,
}

fn load_sdk_prefixes() -> &'static [SdkPrefixRule] {
    static RULES: OnceLock<Vec<SdkPrefixRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        toml::from_str::<SdkPrefixDoc>(DEFAULT_SDK_PREFIXES_TOML)
            .map(|d| d.prefixes)
            .unwrap_or_default()
    })
}

/// Returns directory exclude globs for bundled third-party SDKs so fast-profile SAST
/// scans (`semgrep`) focus on first-party code while inventory stages still see every SDK.
pub fn known_sdk_exclude_globs(app_package: Option<&str>) -> Vec<String> {
    let app_pkg_lc = app_package
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.replace('.', "/").to_ascii_lowercase());
    let mut globs = vec![
        "androidx/*".to_string(),
        "android/support/*".to_string(),
        "kotlin/*".to_string(),
        "kotlinx/*".to_string(),
        "com/google/android/gms/*".to_string(),
        "com/google/firebase/*".to_string(),
        "com/google/protobuf/*".to_string(),
        "okhttp3/*".to_string(),
        "okio/*".to_string(),
        "retrofit2/*".to_string(),
    ];
    if !app_pkg_lc
        .as_deref()
        .is_some_and(|p| p.starts_with("org/chromium"))
    {
        globs.push("org/chromium/*".to_string());
    }
    globs
}

/// Resolves finding origins deterministically from app metadata, native lib roles,
/// SBOM versions, and `rules/sdk_prefixes.toml`.
#[derive(Debug, Clone)]
pub struct OriginResolver {
    app_package_prefix: Option<String>,
    frameworks: Vec<FrameworkKind>,
    sbom: Vec<SbomComponent>,
    native_libs: Vec<NativeLibInfo>,
}

impl OriginResolver {
    /// Builds a new [`OriginResolver`].
    pub fn new(
        app_package: Option<&str>,
        frameworks: &[FrameworkKind],
        sbom: &[SbomComponent],
        native_libs: &[NativeLibInfo],
    ) -> Self {
        let app_package_prefix = app_package
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(|p| p.replace('.', "/").to_ascii_lowercase());
        Self {
            app_package_prefix,
            frameworks: frameworks.to_vec(),
            sbom: sbom.to_vec(),
            native_libs: native_libs.to_vec(),
        }
    }

    /// Resolves `(Origin, reason)` for a single finding.
    pub fn resolve(&self, finding: &Finding) -> (Origin, String) {
        // 1. Check native library roles by matching evidence file.
        for ev in &finding.evidence {
            let norm_file = ev.file.replace('\\', "/").to_ascii_lowercase();
            if norm_file.ends_with(".so") {
                if let Some(lib) = self.native_libs.iter().find(|l| {
                    let lp = l.path.replace('\\', "/").to_ascii_lowercase();
                    lp == norm_file || norm_file.ends_with(&l.name.to_ascii_lowercase())
                }) {
                    if let Some(role) = &lib.role {
                        match role {
                            NativeLibRole::FlutterAotSnapshot | NativeLibRole::FlutterEngine => {
                                return (
                                    Origin::Engine {
                                        framework: "Flutter".to_string(),
                                    },
                                    format!("Matched Flutter native library role for {}", lib.name),
                                );
                            }
                            NativeLibRole::UnityIl2Cpp => {
                                return (
                                    Origin::Engine {
                                        framework: "Unity".to_string(),
                                    },
                                    format!("Matched Unity native library role for {}", lib.name),
                                );
                            }
                            NativeLibRole::HermesBytecodeHost => {
                                return (
                                    Origin::Engine {
                                        framework: "React Native".to_string(),
                                    },
                                    format!(
                                        "Matched React Native native library role for {}",
                                        lib.name
                                    ),
                                );
                            }
                            NativeLibRole::ThirdPartySdk { name, version } => {
                                return (
                                    Origin::Library {
                                        name: name.clone(),
                                        version: version
                                            .clone()
                                            .or_else(|| self.lookup_sbom_version(name)),
                                    },
                                    format!("Matched third-party native SDK role for {}", lib.name),
                                );
                            }
                            NativeLibRole::FirstPartyJni => {
                                return (
                                    Origin::FirstParty,
                                    format!("Matched first-party JNI library {}", lib.name),
                                );
                            }
                            NativeLibRole::Unknown => {}
                        }
                    }
                }
            }
        }

        // 2. Inspect evidence symbols and file paths against SDK/engine prefix registry.
        let mut saw_obfuscated = false;
        let rules = load_sdk_prefixes();

        for ev in &finding.evidence {
            let candidates = [ev.symbol.as_deref(), Some(ev.file.as_str())];
            for raw in candidates.into_iter().flatten() {
                let norm = normalize_class_or_path(raw);
                if norm.is_empty() {
                    continue;
                }

                // Engine or SDK prefix match.
                if let Some(rule) = rules.iter().find(|r| {
                    let p = r.prefix.to_ascii_lowercase();
                    norm == p
                        || norm.starts_with(&format!("{p}/"))
                        || norm.contains(&format!("/{p}/"))
                }) {
                    if rule.kind.eq_ignore_ascii_case("engine") {
                        return (
                            Origin::Engine {
                                framework: rule.name.clone(),
                            },
                            format!("Matched engine prefix '{}'", rule.prefix),
                        );
                    }
                    let version = self.lookup_sbom_version(&rule.name);
                    return (
                        Origin::Library {
                            name: rule.name.clone(),
                            version,
                        },
                        format!("Matched SDK prefix '{}'", rule.prefix),
                    );
                }

                // Manifest / network security config are always first-party.
                if is_first_party_config_file(&norm) {
                    return (
                        Origin::FirstParty,
                        format!("App-level configuration file '{norm}'"),
                    );
                }

                // First-party app package prefix match.
                if let Some(pkg) = &self.app_package_prefix {
                    if norm == *pkg
                        || norm.starts_with(&format!("{pkg}/"))
                        || norm.contains(&format!("/{pkg}/"))
                    {
                        return (
                            Origin::FirstParty,
                            format!("Matched app package prefix '{pkg}'"),
                        );
                    }
                }

                if looks_obfuscated(&norm) {
                    saw_obfuscated = true;
                }
            }
        }

        if saw_obfuscated {
            return (
                Origin::Unknown,
                "Obfuscated package cannot be attributed to first-party".to_string(),
            );
        }

        // Preserve framework context check for flutter_aot_snapshot rule.
        if finding.rule_id == "native.flutter_aot_snapshot"
            && self.frameworks.contains(&FrameworkKind::Flutter)
        {
            return (
                Origin::Engine {
                    framework: "Flutter".to_string(),
                },
                "Flutter Dart AOT snapshot informational rule".to_string(),
            );
        }

        (
            Origin::Unknown,
            "No package, SDK, or engine prefix matched".to_string(),
        )
    }

    fn lookup_sbom_version(&self, sdk_name: &str) -> Option<String> {
        let target = sdk_name.to_ascii_lowercase();
        let needle = target.split_whitespace().next().unwrap_or(&target);
        self.sbom
            .iter()
            .find(|c| {
                let name = c.name.to_ascii_lowercase();
                let purl = c.purl.as_deref().unwrap_or("").to_ascii_lowercase();
                name.contains(needle) || purl.contains(needle)
            })
            .and_then(|c| c.version.clone())
    }
}

fn normalize_class_or_path(raw: &str) -> String {
    let mut s = raw.trim().replace('\\', "/");
    if let Some(stripped) = s.strip_prefix('L') {
        if let Some((cls, _)) = stripped.split_once(';') {
            s = cls.to_string();
        }
    }
    if let Some(pos) = s.find("sources/") {
        s = s[pos + "sources/".len()..].to_string();
    }
    // Strip dot-separated Java class names into slash paths, preserving file extensions.
    let s_lower = s.to_ascii_lowercase();
    if !s_lower.ends_with(".xml")
        && !s_lower.ends_with(".so")
        && !s_lower.ends_with(".dex")
        && !s_lower.contains('/')
        && s.contains('.')
    {
        return s.replace('.', "/").to_ascii_lowercase();
    }
    s_lower
}

fn is_first_party_config_file(norm: &str) -> bool {
    let file = norm.rsplit('/').next().unwrap_or(norm);
    file == "androidmanifest.xml" || file == "network_security_config.xml"
}

fn looks_obfuscated(norm: &str) -> bool {
    let trimmed = norm
        .trim_end_matches(".java")
        .trim_end_matches(".kt")
        .trim_end_matches(".smali");
    let segments: Vec<&str> = trimmed.split('/').filter(|s| !s.is_empty()).collect();
    if segments.len() < 2 {
        return false;
    }
    // Single-letter segments like `a/b/c` or R8 `p000a/b` indicate obfuscation.
    segments.iter().take(2).all(|seg| {
        seg.len() == 1
            || (seg.starts_with('p')
                && seg.len() >= 4
                && seg.chars().skip(1).take(3).all(|c| c.is_ascii_digit()))
    })
}

/// Applies origin attribution to all findings:
/// - `severity` reflects impact and is NOT capped solely because no package prefix matched.
/// - `confidence` reflects evidence strength.
/// - Quark findings with `Library` or `Engine` origin are capped at `Severity::Info` with a logged reason.
pub fn apply_origin_attribution(findings: &mut [Finding], resolver: &OriginResolver) {
    for f in findings.iter_mut() {
        let (origin, reason) = resolver.resolve(f);
        let is_quark = f.rule_id.starts_with("quark.") || f.sources.iter().any(|s| s == "quark");

        let prev_sev = f.severity;
        if is_quark
            && matches!(origin, Origin::Library { .. } | Origin::Engine { .. })
            && f.severity > Severity::Info
        {
            f.severity = Severity::Info;
        }

        if f.severity != prev_sev {
            let old_label = format!("{prev_sev:?}");
            let new_label = format!("{:?}", f.severity);
            let old_prefix = format!("{old_label} binary hardening posture finding.");
            if f.remediation.severity_justification.trim() == old_prefix {
                f.remediation.severity_justification = format!(
                    "{new_label} binary hardening posture finding (capped from {old_label}: {reason})."
                );
            } else if !f.remediation.severity_justification.is_empty() {
                f.remediation.severity_justification = format!(
                    "{} [Severity capped from {old_label} to {new_label}: {reason}]",
                    f.remediation.severity_justification
                );
            } else {
                f.remediation.severity_justification =
                    format!("Severity capped from {old_label} to {new_label}: {reason}");
            }
        }

        f.origin = origin;
        f.origin_reason = reason;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use starcy_model::{Category, Confidence, Evidence, Reachability, Remediation, Standards};

    fn make_test_finding(
        rule_id: &str,
        file: &str,
        symbol: Option<&str>,
        sev: Severity,
    ) -> Finding {
        Finding {
            id: "test-id".to_string(),
            rule_id: rule_id.to_string(),
            title: "Test finding".to_string(),
            category: Category::Crypto,
            severity: sev,
            confidence: Confidence::High,
            summary: "summary".to_string(),
            impact: "impact".to_string(),
            evidence: vec![Evidence {
                file: file.to_string(),
                line_range: None,
                snippet: "snippet".to_string(),
                tool: "semgrep".to_string(),
                jadx_link: None,
                symbol: symbol.map(str::to_string),
            }],
            remediation: Remediation {
                summary: "fix".to_string(),
                severity_justification: "just".to_string(),
                code_fix: None,
                effort: "low".to_string(),
                references: Vec::new(),
            },
            standards: Standards::default(),
            cves: Vec::new(),
            reachability: Reachability::default(),
            sources: if rule_id.starts_with("quark.") {
                vec!["quark".to_string()]
            } else {
                vec!["semgrep".to_string()]
            },
            tags: Vec::new(),
            occurrences: Vec::new(),
            origin: Origin::Unknown,
            origin_reason: String::new(),
        }
    }

    #[test]
    fn unknown_origin_does_not_cap_severity_just_for_missing_prefix() {
        let resolver = OriginResolver::new(Some("com.example.app"), &[], &[], &[]);
        let mut f = make_test_finding("checksec.no_canary", "p000a/b.java", None, Severity::Medium);
        f.remediation.severity_justification =
            "Medium binary hardening posture finding.".to_string();
        apply_origin_attribution(std::slice::from_mut(&mut f), &resolver);
        assert_eq!(f.origin, Origin::Unknown);
        assert_eq!(f.severity, Severity::Medium);
    }

    #[test]
    fn resolves_first_party_library_engine_and_obfuscated_origins() {
        let sbom = vec![SbomComponent {
            name: "firebase-auth".to_string(),
            version: Some("22.3.0".to_string()),
            purl: Some("pkg:maven/com.google.firebase/firebase-auth@22.3.0".to_string()),
            ecosystem: Some("maven".to_string()),
            location: None,
            licenses: Vec::new(),
            cve_status: None,
        }];
        let resolver = OriginResolver::new(
            Some("com.example.app"),
            &[FrameworkKind::Flutter],
            &sbom,
            &[],
        );

        let mut f_fp = make_test_finding(
            "crypto.ecb",
            "sources/com/example/app/Crypto.java",
            Some("Lcom/example/app/Crypto;->enc()V"),
            Severity::High,
        );
        let mut f_lib = make_test_finding(
            "quark.behavior-chain",
            "classes.dex",
            Some("Lcom/google/firebase/auth/FirebaseAuth;->signIn()V"),
            Severity::Medium,
        );
        let mut f_eng = make_test_finding(
            "native.info",
            "sources/io/flutter/embedding/engine/FlutterJNI.java",
            None,
            Severity::Medium,
        );
        let mut f_obf = make_test_finding(
            "crypto.ecb",
            "sources/a/b/c.java",
            Some("La/b/c;->d()V"),
            Severity::High,
        );

        let mut all = vec![f_fp.clone(), f_lib.clone(), f_eng.clone(), f_obf.clone()];
        apply_origin_attribution(&mut all, &resolver);
        f_fp = all[0].clone();
        f_lib = all[1].clone();
        f_eng = all[2].clone();
        f_obf = all[3].clone();

        assert_eq!(f_fp.origin, Origin::FirstParty);
        assert_eq!(f_fp.severity, Severity::High);

        assert_eq!(
            f_lib.origin,
            Origin::Library {
                name: "Firebase".to_string(),
                version: Some("22.3.0".to_string()),
            }
        );
        assert_eq!(
            f_lib.severity,
            Severity::Info,
            "quark library capped at Info"
        );

        assert_eq!(
            f_eng.origin,
            Origin::Engine {
                framework: "Flutter".to_string(),
            }
        );

        assert_eq!(f_obf.origin, Origin::Unknown);
        assert_eq!(
            f_obf.severity,
            Severity::High,
            "severity reflects impact; no cap for unknown origin"
        );
        assert!(f_obf.origin_reason.contains("Obfuscated"));
    }
}
