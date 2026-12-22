//! `aapt2 dump badging` parser, normalizer, and [`ToolAdapter`] implementation.

use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use regex::Regex;
use serde::{Deserialize, Serialize};
use starcy_model::{
    compute_finding_id, AppContext, AppMetadata, Category, Confidence, Evidence, Finding,
    InputFormat, PermissionDecl, RawOutput, Reachability, Remediation, Requirement, Severity,
    Standards, Workdir,
};
use tokio::sync::Semaphore;

use crate::adapter::{AdapterError, ToolAdapter};
use crate::runner::{run_command, DiskCache, RunRequest};

/// Structured output extracted from `aapt2 dump badging`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Aapt2Badging {
    pub package_name: String,
    pub version_code: Option<i64>,
    pub version_name: Option<String>,
    pub compile_sdk_version: Option<u32>,
    pub min_sdk: Option<u32>,
    pub target_sdk: Option<u32>,
    pub app_name: Option<String>,
    pub launchable_activity: Option<String>,
    pub permissions: Vec<PermissionDecl>,
    pub native_codes: Vec<String>,
    pub debuggable: bool,
}

impl Aapt2Badging {
    /// Merges parsed badging metadata into `meta` without discarding existing values.
    pub fn apply_to_metadata(&self, meta: &mut AppMetadata) {
        if meta.package_name.is_empty() && !self.package_name.is_empty() {
            meta.package_name = self.package_name.clone();
        }
        if meta.app_name.is_none() {
            meta.app_name = self.app_name.clone();
        }
        if meta.version_name.is_none() {
            meta.version_name = self.version_name.clone();
        }
        if meta.version_code.is_none() {
            meta.version_code = self.version_code;
        }
        if meta.min_sdk.is_none() {
            meta.min_sdk = self.min_sdk;
        }
        if meta.target_sdk.is_none() {
            meta.target_sdk = self.target_sdk;
        }
        if meta.compile_sdk.is_none() {
            meta.compile_sdk = self.compile_sdk_version;
        }
        if self.debuggable {
            meta.debuggable = true;
        }
        for perm in &self.permissions {
            if !meta
                .permissions
                .iter()
                .any(|p| p.name == perm.name && p.is_definition == perm.is_definition)
            {
                meta.permissions.push(perm.clone());
            }
        }
        for abi in &self.native_codes {
            if !meta.abis.contains(abi) {
                meta.abis.push(abi.clone());
            }
        }
    }
}

fn attr_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"([A-Za-z0-9_]+)\s*=\s*'([^']*)'").ok())
        .as_ref()
}

fn quoted_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"'([^']*)'").ok()).as_ref()
}

/// Parses `aapt2 dump badging` output (CRLF-tolerant).
pub fn parse_badging(output: &str) -> Aapt2Badging {
    let mut badging = Aapt2Badging::default();

    for raw_line in output.lines() {
        let line = raw_line.trim_end_matches('\r').trim();
        if line.is_empty() {
            continue;
        }

        if let Some(rest) = line.strip_prefix("package:") {
            if let Some(re) = attr_regex() {
                for cap in re.captures_iter(rest) {
                    let key = cap.get(1).map(|m| m.as_str()).unwrap_or("");
                    let val = cap.get(2).map(|m| m.as_str()).unwrap_or("");
                    match key {
                        "name" => badging.package_name = val.to_string(),
                        "versionCode" => badging.version_code = val.parse::<i64>().ok(),
                        "versionName" => {
                            if !val.is_empty() {
                                badging.version_name = Some(val.to_string());
                            }
                        }
                        "compileSdkVersion" => {
                            badging.compile_sdk_version = val.parse::<u32>().ok();
                        }
                        _ => {}
                    }
                }
            }
        } else if let Some(rest) = line
            .strip_prefix("sdkVersion:")
            .or_else(|| line.strip_prefix("minSdkVersion:"))
        {
            if let Some(val) = first_quoted(rest) {
                badging.min_sdk = val.parse::<u32>().ok();
            }
        } else if let Some(rest) = line.strip_prefix("targetSdkVersion:") {
            if let Some(val) = first_quoted(rest) {
                badging.target_sdk = val.parse::<u32>().ok();
            }
        } else if let Some(rest) = line.strip_prefix("application-label:") {
            if let Some(val) = first_quoted(rest) {
                if badging.app_name.is_none() && !val.is_empty() {
                    badging.app_name = Some(val.to_string());
                }
            }
        } else if let Some(rest) = line.strip_prefix("launchable-activity:") {
            if let Some(re) = attr_regex() {
                for cap in re.captures_iter(rest) {
                    let key = cap.get(1).map(|m| m.as_str()).unwrap_or("");
                    let val = cap.get(2).map(|m| m.as_str()).unwrap_or("");
                    if key == "name" && !val.is_empty() {
                        badging.launchable_activity = Some(val.to_string());
                    }
                }
            }
        } else if let Some(rest) = line.strip_prefix("uses-permission:") {
            let mut name = None;
            let mut max_sdk = None;
            if let Some(re) = attr_regex() {
                for cap in re.captures_iter(rest) {
                    let key = cap.get(1).map(|m| m.as_str()).unwrap_or("");
                    let val = cap.get(2).map(|m| m.as_str()).unwrap_or("");
                    match key {
                        "name" if !val.is_empty() => name = Some(val.to_string()),
                        "maxSdkVersion" => max_sdk = val.parse::<u32>().ok(),
                        _ => {}
                    }
                }
            }
            if let Some(perm_name) = name {
                if !badging
                    .permissions
                    .iter()
                    .any(|p| p.name == perm_name && !p.is_definition)
                {
                    badging.permissions.push(PermissionDecl {
                        name: perm_name,
                        is_definition: false,
                        protection_level: None,
                        max_sdk_version: max_sdk,
                    });
                }
            }
        } else if line == "application-debuggable" {
            badging.debuggable = true;
        } else if let Some(rest) = line.strip_prefix("native-code:") {
            if let Some(re) = quoted_regex() {
                for cap in re.captures_iter(rest) {
                    if let Some(m) = cap.get(1) {
                        let abi = m.as_str();
                        if !abi.is_empty() && !badging.native_codes.iter().any(|x| x == abi) {
                            badging.native_codes.push(abi.to_string());
                        }
                    }
                }
            }
        }
    }

    badging.permissions.sort_by(|a, b| a.name.cmp(&b.name));
    badging.native_codes.sort();
    badging
}

fn first_quoted(s: &str) -> Option<&str> {
    quoted_regex()
        .and_then(|re| re.captures(s))
        .and_then(|c| c.get(1))
        .map(|m| m.as_str())
}

/// Converts parsed `aapt2` badging metadata into canonical [`Finding`] records.
pub fn normalize_badging(badging: &Aapt2Badging, tool_id: &str) -> Vec<Finding> {
    let mut findings = Vec::new();

    if badging.debuggable {
        let rule_id = "android.manifest.debuggable";
        let pkg = if badging.package_name.is_empty() {
            "application"
        } else {
            &badging.package_name
        };
        let id = compute_finding_id(rule_id, "AndroidManifest.xml", None, pkg);
        findings.push(Finding {
            id,
            rule_id: rule_id.into(),
            title: format!("Application '{pkg}' is marked android:debuggable=\"true\""),
            category: Category::Manifest,
            severity: Severity::High,
            confidence: Confidence::Confirmed,
            summary: format!(
                "aapt2 reported `application-debuggable` for package `{pkg}`, indicating a debuggable build."
            ),
            impact: "An attacker with USB/ADB access or local malware can attach a debugger, inspect runtime memory, bypass client-side checks, and read private app data via run-as.".into(),
            evidence: vec![Evidence {
                file: "AndroidManifest.xml".into(),
                line_range: None,
                snippet: "application-debuggable".into(),
                tool: tool_id.into(),
                jadx_link: None,
                symbol: Some(pkg.to_string()),
            }],
            remediation: Remediation {
                summary: "Set android:debuggable=\"false\" (or omit the attribute) in release builds and enforce release build variants in Gradle.".into(),
                severity_justification: "Debuggable builds enable full runtime inspection and private data access without root.".into(),
                code_fix: None,
                effort: "low".into(),
                references: Vec::new(),
            },
            standards: Standards {
                masvs: vec!["MASVS-RESILIENCE-4".into()],
                mastg: vec!["MASTG-TEST-0039".into()],
                cwe: vec!["CWE-489".into()],
                cvss_score: None,
                cvss_vector: None,
            },
            cves: Vec::new(),
            reachability: Reachability::default(),
            sources: vec![tool_id.into()],
            tags: vec!["manifest".into(), "debuggable".into()],
            occurrences: Vec::new(),
            origin: Default::default(),
            origin_reason: String::new(),
        });
    }

    findings
}

/// Stage 1 adapter wrapping `aapt2 dump badging`.
#[derive(Debug, Clone)]
pub struct Aapt2Adapter {
    executable: PathBuf,
    tool_version: String,
    timeout: Duration,
    cache: Option<DiskCache>,
    semaphore: Option<Arc<Semaphore>>,
}

impl Aapt2Adapter {
    /// Creates an adapter pointing to `executable` with default settings.
    pub fn new(executable: PathBuf) -> Self {
        Self {
            executable,
            tool_version: "unknown".into(),
            timeout: Duration::from_secs(60),
            cache: None,
            semaphore: None,
        }
    }

    /// Configures tool version for cache keying.
    pub fn with_version(mut self, version: impl Into<String>) -> Self {
        self.tool_version = version.into();
        self
    }

    /// Configures the hard execution timeout.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Configures an optional content-addressed disk cache.
    pub fn with_cache(mut self, cache: DiskCache) -> Self {
        self.cache = Some(cache);
        self
    }

    /// Configures an optional shared concurrency semaphore.
    pub fn with_semaphore(mut self, semaphore: Arc<Semaphore>) -> Self {
        self.semaphore = Some(semaphore);
        self
    }
}

#[async_trait]
impl ToolAdapter for Aapt2Adapter {
    fn id(&self) -> &'static str {
        "aapt2"
    }

    fn requires(&self) -> Vec<Requirement> {
        vec![Requirement::Binary {
            name: "aapt2".into(),
        }]
    }

    fn applies(&self, ctx: &AppContext) -> bool {
        matches!(ctx.format, InputFormat::Apk)
    }

    async fn run(&self, ctx: &AppContext, out: &Workdir) -> Result<RawOutput, AdapterError> {
        let req = RunRequest {
            tool_id: self.id().into(),
            executable: self.executable.clone(),
            args: vec![
                OsString::from("dump"),
                OsString::from("badging"),
                ctx.input_path.as_os_str().to_os_string(),
            ],
            cwd: Some(out.root.clone()),
            timeout: self.timeout,
            tool_version: self.tool_version.clone(),
            input_sha256: ctx.hashes.sha256.clone(),
            permits: 1,
        };
        run_command(&req, self.semaphore.as_deref(), self.cache.as_ref()).await
    }

    fn normalize(&self, raw: RawOutput) -> Vec<Finding> {
        let badging = parse_badging(&raw.stdout);
        normalize_badging(&badging, self.id())
    }

    fn timeout(&self) -> Duration {
        self.timeout
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_BADGING: &str = "package: name='com.example.bank' versionCode='42' versionName='2.3.1' compileSdkVersion='34'\r\n\
sdkVersion:'23'\r\n\
targetSdkVersion:'34'\r\n\
uses-permission: name='android.permission.INTERNET'\r\n\
uses-permission: name='android.permission.WRITE_EXTERNAL_STORAGE' maxSdkVersion='28'\r\n\
application-label:'Example Bank'\r\n\
application-debuggable\r\n\
launchable-activity: name='com.example.bank.MainActivity'  label='Example Bank' icon=''\r\n\
native-code: 'arm64-v8a' 'armeabi-v7a'\r\n";

    #[test]
    fn parses_badging_fixture_with_crlf() {
        let b = parse_badging(SAMPLE_BADGING);
        assert_eq!(b.package_name, "com.example.bank");
        assert_eq!(b.version_code, Some(42));
        assert_eq!(b.version_name.as_deref(), Some("2.3.1"));
        assert_eq!(b.compile_sdk_version, Some(34));
        assert_eq!(b.min_sdk, Some(23));
        assert_eq!(b.target_sdk, Some(34));
        assert_eq!(b.app_name.as_deref(), Some("Example Bank"));
        assert_eq!(
            b.launchable_activity.as_deref(),
            Some("com.example.bank.MainActivity")
        );
        assert!(b.debuggable);
        assert_eq!(b.permissions.len(), 2);
        assert_eq!(b.permissions[0].name, "android.permission.INTERNET");
        assert_eq!(b.permissions[1].max_sdk_version, Some(28));
        assert_eq!(b.native_codes, vec!["arm64-v8a", "armeabi-v7a"]);
    }

    #[test]
    fn normalizes_debuggable_finding() {
        let b = parse_badging(SAMPLE_BADGING);
        let findings = normalize_badging(&b, "aapt2");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "android.manifest.debuggable");
        assert_eq!(findings[0].severity, Severity::High);
        assert_eq!(findings[0].confidence, Confidence::Confirmed);
        assert_eq!(findings[0].sources, vec!["aapt2"]);
        assert!(findings[0].title.contains("com.example.bank"));

        let release = parse_badging("package: name='com.example.safe' versionCode='1' versionName='1.0'\nminSdkVersion:'26'\ntargetSdkVersion:'34'\n");
        assert!(normalize_badging(&release, "aapt2").is_empty());
    }
}
