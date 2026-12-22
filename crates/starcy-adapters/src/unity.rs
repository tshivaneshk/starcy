//! Unity (IL2CPP / Mono) conditional adapter, Cordova/Capacitor config analyzer
//! helpers, parser, and normalizer.
//!
//! Strictly gated to Unity APKs containing `FrameworkKind::UnityIl2Cpp`,
//! `FrameworkKind::UnityMono`, `libil2cpp.so`, `global-metadata.dat`, or
//! `Managed/*.dll`.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use regex::Regex;
use starcy_model::{
    compute_finding_id, AppContext, Category, Confidence, Evidence, Finding, FrameworkKind,
    LineRange, NetworkEndpoint, RawOutput, Reachability, Remediation, Requirement, SecretFinding,
    Severity, Standards, Workdir,
};
use tokio::sync::Semaphore;

use crate::adapter::{AdapterError, ToolAdapter};
use crate::runner::{run_command, DiskCache, RunRequest};
use crate::secrets_native::{cleartext_endpoint_to_finding, scan_text, secret_to_finding};

/// Parsed summary extracted from Unity IL2CPP/Mono artifacts or dumper output.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnitySummary {
    /// Detected scripting backend (`il2cpp`, `mono`, or `unknown`).
    pub backend: String,
    /// Optional IL2CPP metadata version.
    pub metadata_version: Option<u32>,
    /// Managed DLL filenames discovered.
    pub dlls: Vec<String>,
    /// Notable class/namespace/type hints extracted from dump output.
    pub type_hints: Vec<String>,
    /// Network endpoints discovered inside Unity artifacts.
    pub endpoints: Vec<NetworkEndpoint>,
    /// Masked secret candidates discovered inside Unity artifacts.
    pub secrets: Vec<SecretFinding>,
}

fn unity_type_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?m)^(?:public|internal|private|sealed|abstract)\s+class\s+([A-Za-z_][A-Za-z0-9_]{2,64})\b").ok()
    })
    .as_ref()
}

fn xml_attr_re(attr: &str) -> Option<Regex> {
    Regex::new(&format!(r#"(?i)\b{attr}\s*=\s*["']([^"']*)["']"#)).ok()
}

/// Returns `true` when `path` indicates a Unity IL2CPP or Mono artifact.
pub fn is_unity_artifact(path: &str) -> bool {
    let lower = path.replace('\\', "/").to_ascii_lowercase();
    lower == "libil2cpp.so"
        || lower.ends_with("/libil2cpp.so")
        || lower == "global-metadata.dat"
        || lower.ends_with("/global-metadata.dat")
        || (lower.contains("managed/") && lower.ends_with(".dll"))
}

/// Analyzes a Capacitor `capacitor.config.json` file for cleartext, wildcard
/// navigation, mixed-content, and WebView debugging misconfigurations.
pub fn analyze_capacitor_config(json: &str, file: &str) -> Vec<Finding> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(json) else {
        return Vec::new();
    };
    let mut findings = Vec::new();

    if let Some(server) = val.get("server") {
        if server.get("cleartext").and_then(|v| v.as_bool()) == Some(true) {
            let rule_id = "capacitor.server.cleartext";
            let snippet = r#""server": { "cleartext": true }"#.to_string();
            findings.push(Finding {
                id: compute_finding_id(rule_id, file, None, &snippet),
                rule_id: rule_id.into(),
                title: format!("Capacitor server allows cleartext traffic ({file})"),
                category: Category::Network,
                severity: Severity::High,
                confidence: Confidence::Confirmed,
                summary: "Capacitor `server.cleartext` is enabled, permitting unencrypted HTTP/WS navigation.".into(),
                impact: "Network attackers can intercept or modify WebView traffic loaded over cleartext protocols.".into(),
                evidence: vec![Evidence {
                    file: file.into(),
                    line_range: Some(LineRange::single(1)),
                    snippet,
                    tool: "starcy.hybrid".into(),
                    jadx_link: None,
                    symbol: Some("server.cleartext".into()),
                }],
                remediation: Remediation {
                    summary: "Set `server.cleartext` to `false` and serve all app content over HTTPS.".into(),
                    severity_justification: "Cleartext WebView navigation exposes sessions and app code to MITM.".into(),
                    code_fix: None,
                    effort: "low".into(),
                    references: Vec::new(),
                },
                standards: Standards {
                    masvs: vec!["MASVS-NETWORK-1".into()],
                    mastg: Vec::new(),
                    cwe: vec!["CWE-319".into()],
                    cvss_score: None,
                    cvss_vector: None,
                },
                cves: Vec::new(),
                reachability: Reachability::default(),
                sources: vec!["starcy.hybrid".into()],
                tags: vec!["capacitor".into(), "cleartext".into()],
                occurrences: Vec::new(),
                origin: Default::default(),
                origin_reason: String::new(),
            });
        }

        if let Some(url) = server.get("url").and_then(|v| v.as_str()) {
            let lower = url.to_ascii_lowercase();
            if lower.starts_with("http://") || lower.starts_with("ws://") {
                let rule_id = "capacitor.server.cleartext_url";
                let snippet = format!(r#""url": "{url}""#);
                findings.push(Finding {
                    id: compute_finding_id(rule_id, file, None, &snippet),
                    rule_id: rule_id.into(),
                    title: format!("Capacitor server.url uses cleartext scheme: {url}"),
                    category: Category::Network,
                    severity: Severity::High,
                    confidence: Confidence::Confirmed,
                    summary: format!("Capacitor loads remote WebView content from cleartext URL `{url}`."),
                    impact: "Attackers on the network path can tamper with HTML/JS loaded into the privileged Capacitor bridge.".into(),
                    evidence: vec![Evidence {
                        file: file.into(),
                        line_range: Some(LineRange::single(1)),
                        snippet,
                        tool: "starcy.hybrid".into(),
                        jadx_link: None,
                        symbol: Some("server.url".into()),
                    }],
                    remediation: Remediation {
                        summary: "Remove development `server.url` from production builds or switch to `https://`.".into(),
                        severity_justification: "Remote cleartext content can invoke native Capacitor plugins.".into(),
                        code_fix: None,
                        effort: "low".into(),
                        references: Vec::new(),
                    },
                    standards: Standards {
                        masvs: vec!["MASVS-NETWORK-1".into()],
                        mastg: Vec::new(),
                        cwe: vec!["CWE-319".into()],
                        cvss_score: None,
                        cvss_vector: None,
                    },
                    cves: Vec::new(),
                    reachability: Reachability::default(),
                    sources: vec!["starcy.hybrid".into()],
                    tags: vec!["capacitor".into(), "cleartext".into()],
                    occurrences: Vec::new(),
                    origin: Default::default(),
                    origin_reason: String::new(),
                });
            }
        }

        if let Some(entries) = server.get("allowNavigation").and_then(|v| v.as_array()) {
            for entry in entries.iter().filter_map(|v| v.as_str()) {
                let trimmed = entry.trim();
                let is_wildcard = trimmed == "*";
                let is_cleartext = trimmed.to_ascii_lowercase().starts_with("http://");
                if is_wildcard || is_cleartext {
                    let rule_id = "capacitor.server.allow_navigation";
                    let snippet = format!(r#""allowNavigation": ["{trimmed}"]"#);
                    findings.push(Finding {
                        id: compute_finding_id(rule_id, file, None, &snippet),
                        rule_id: rule_id.into(),
                        title: format!("Overly permissive Capacitor allowNavigation entry: {trimmed}"),
                        category: Category::Network,
                        severity: if is_wildcard { Severity::High } else { Severity::Medium },
                        confidence: Confidence::Confirmed,
                        summary: format!("Capacitor `server.allowNavigation` permits navigation to `{trimmed}`."),
                        impact: "External or unencrypted origins may load inside the WebView with access to native plugins.".into(),
                        evidence: vec![Evidence {
                            file: file.into(),
                            line_range: Some(LineRange::single(1)),
                            snippet,
                            tool: "starcy.hybrid".into(),
                            jadx_link: None,
                            symbol: Some("server.allowNavigation".into()),
                        }],
                        remediation: Remediation {
                            summary: "Restrict `allowNavigation` to an explicit list of trusted HTTPS hostnames.".into(),
                            severity_justification: "Wildcard or HTTP navigation entries widen the WebView bridge attack surface.".into(),
                            code_fix: None,
                            effort: "low".into(),
                            references: Vec::new(),
                        },
                        standards: Standards {
                            masvs: vec!["MASVS-PLATFORM-2".into()],
                            mastg: Vec::new(),
                            cwe: vec!["CWE-942".into()],
                            cvss_score: None,
                            cvss_vector: None,
                        },
                        cves: Vec::new(),
                        reachability: Reachability::default(),
                        sources: vec!["starcy.hybrid".into()],
                        tags: vec!["capacitor".into(), "webview".into()],
                        occurrences: Vec::new(),
                        origin: Default::default(),
                        origin_reason: String::new(),
                    });
                }
            }
        }
    }

    if let Some(android) = val.get("android") {
        if android.get("allowMixedContent").and_then(|v| v.as_bool()) == Some(true) {
            let rule_id = "capacitor.android.mixed_content";
            let snippet = r#""android": { "allowMixedContent": true }"#.to_string();
            findings.push(Finding {
                id: compute_finding_id(rule_id, file, None, &snippet),
                rule_id: rule_id.into(),
                title: format!("Capacitor Android mixed content enabled ({file})"),
                category: Category::Network,
                severity: Severity::Medium,
                confidence: Confidence::Confirmed,
                summary: "`android.allowMixedContent` is set to `true`.".into(),
                impact:
                    "HTTPS pages inside the WebView may load active or passive resources over HTTP."
                        .into(),
                evidence: vec![Evidence {
                    file: file.into(),
                    line_range: Some(LineRange::single(1)),
                    snippet,
                    tool: "starcy.hybrid".into(),
                    jadx_link: None,
                    symbol: Some("android.allowMixedContent".into()),
                }],
                remediation: Remediation {
                    summary: "Set `android.allowMixedContent` to `false`.".into(),
                    severity_justification: "Mixed content weakens transport security guarantees."
                        .into(),
                    code_fix: None,
                    effort: "low".into(),
                    references: Vec::new(),
                },
                standards: Standards {
                    masvs: vec!["MASVS-NETWORK-1".into()],
                    mastg: Vec::new(),
                    cwe: vec!["CWE-319".into()],
                    cvss_score: None,
                    cvss_vector: None,
                },
                cves: Vec::new(),
                reachability: Reachability::default(),
                sources: vec!["starcy.hybrid".into()],
                tags: vec!["capacitor".into(), "mixed-content".into()],
                occurrences: Vec::new(),
                origin: Default::default(),
                origin_reason: String::new(),
            });
        }
        if android
            .get("webContentsDebuggingEnabled")
            .and_then(|v| v.as_bool())
            == Some(true)
        {
            let rule_id = "capacitor.android.webview_debugging";
            let snippet = r#""android": { "webContentsDebuggingEnabled": true }"#.to_string();
            findings.push(Finding {
                id: compute_finding_id(rule_id, file, None, &snippet),
                rule_id: rule_id.into(),
                title: format!("Capacitor Android WebView debugging enabled ({file})"),
                category: Category::CodeQuality,
                severity: Severity::Medium,
                confidence: Confidence::Confirmed,
                summary: "`android.webContentsDebuggingEnabled` is enabled in configuration.".into(),
                impact: "Any user or tool with ADB access can inspect and execute JS in the app WebView.".into(),
                evidence: vec![Evidence {
                    file: file.into(),
                    line_range: Some(LineRange::single(1)),
                    snippet,
                    tool: "starcy.hybrid".into(),
                    jadx_link: None,
                    symbol: Some("android.webContentsDebuggingEnabled".into()),
                }],
                remediation: Remediation {
                    summary: "Disable `webContentsDebuggingEnabled` in release builds.".into(),
                    severity_justification: "WebView debugging exposes DOM state, tokens, and bridge APIs.".into(),
                    code_fix: None,
                    effort: "low".into(),
                    references: Vec::new(),
                },
                standards: Standards {
                    masvs: vec!["MASVS-RESILIENCE-4".into()],
                    mastg: Vec::new(),
                    cwe: vec!["CWE-489".into()],
                    cvss_score: None,
                    cvss_vector: None,
                },
                cves: Vec::new(),
                reachability: Reachability::default(),
                sources: vec!["starcy.hybrid".into()],
                tags: vec!["capacitor".into(), "webview".into()],
                occurrences: Vec::new(),
                origin: Default::default(),
                origin_reason: String::new(),
            });
        }
    }

    findings
}

/// Analyzes a Cordova `config.xml` file for wildcard `<access>`, cleartext or
/// wildcard `<allow-navigation>`, and cleartext Android preferences.
pub fn analyze_cordova_config_xml(xml: &str, file: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let origin_re = xml_attr_re("origin");
    let href_re = xml_attr_re("href");
    let name_re = xml_attr_re("name");
    let value_re = xml_attr_re("value");

    for (idx, raw_line) in xml.lines().enumerate() {
        let line_no = (idx as u32) + 1;
        let line = raw_line.trim();
        let lower = line.to_ascii_lowercase();

        if lower.contains("<access") {
            if let Some(origin) = origin_re
                .as_ref()
                .and_then(|re| re.captures(line))
                .and_then(|c| c.get(1))
                .map(|m| m.as_str().trim())
            {
                if origin == "*" {
                    let rule_id = "cordova.access_wildcard";
                    findings.push(Finding {
                        id: compute_finding_id(rule_id, file, Some(LineRange::single(line_no)), origin),
                        rule_id: rule_id.into(),
                        title: format!("Cordova <access origin=\"*\"> allows unrestricted origins ({file})"),
                        category: Category::Network,
                        severity: Severity::Medium,
                        confidence: Confidence::Confirmed,
                        summary: "Cordova whitelist allows network requests to any origin (`*`).".into(),
                        impact: "Compromised or injected scripts can exfiltrate data to arbitrary external hosts.".into(),
                        evidence: vec![Evidence {
                            file: file.into(),
                            line_range: Some(LineRange::single(line_no)),
                            snippet: line.to_string(),
                            tool: "starcy.hybrid".into(),
                            jadx_link: None,
                            symbol: Some("access".into()),
                        }],
                        remediation: Remediation {
                            summary: "Replace `<access origin=\"*\" />` with explicit trusted HTTPS origins.".into(),
                            severity_justification: "Overly broad origin whitelist weakens WebView isolation.".into(),
                            code_fix: None,
                            effort: "low".into(),
                            references: Vec::new(),
                        },
                        standards: Standards {
                            masvs: vec!["MASVS-PLATFORM-2".into()],
                            mastg: Vec::new(),
                            cwe: vec!["CWE-942".into()],
                            cvss_score: None,
                            cvss_vector: None,
                        },
                        cves: Vec::new(),
                        reachability: Reachability::default(),
                        sources: vec!["starcy.hybrid".into()],
                        tags: vec!["cordova".into(), "whitelist".into()],
                        occurrences: Vec::new(),
                        origin: Default::default(),
                        origin_reason: String::new(),
                    });
                }
            }
        }

        if lower.contains("<allow-navigation") {
            if let Some(href) = href_re
                .as_ref()
                .and_then(|re| re.captures(line))
                .and_then(|c| c.get(1))
                .map(|m| m.as_str().trim())
            {
                let href_lower = href.to_ascii_lowercase();
                if href == "*" || href_lower.starts_with("http://") {
                    let rule_id = "cordova.allow_navigation";
                    let is_wildcard = href == "*";
                    findings.push(Finding {
                        id: compute_finding_id(rule_id, file, Some(LineRange::single(line_no)), href),
                        rule_id: rule_id.into(),
                        title: format!("Permissive Cordova <allow-navigation href=\"{href}\"> ({file})"),
                        category: Category::Network,
                        severity: if is_wildcard { Severity::High } else { Severity::Medium },
                        confidence: Confidence::Confirmed,
                        summary: format!("Cordova allows WebView navigation to `{href}`."),
                        impact: "Arbitrary or cleartext pages loaded in the WebView may gain access to Cordova native bridges.".into(),
                        evidence: vec![Evidence {
                            file: file.into(),
                            line_range: Some(LineRange::single(line_no)),
                            snippet: line.to_string(),
                            tool: "starcy.hybrid".into(),
                            jadx_link: None,
                            symbol: Some("allow-navigation".into()),
                        }],
                        remediation: Remediation {
                            summary: "Restrict `<allow-navigation>` to explicit HTTPS domains owned by your application.".into(),
                            severity_justification: "Unrestricted or HTTP navigation exposes native bridge APIs.".into(),
                            code_fix: None,
                            effort: "low".into(),
                            references: Vec::new(),
                        },
                        standards: Standards {
                            masvs: vec!["MASVS-PLATFORM-2".into()],
                            mastg: Vec::new(),
                            cwe: vec!["CWE-942".into()],
                            cvss_score: None,
                            cvss_vector: None,
                        },
                        cves: Vec::new(),
                        reachability: Reachability::default(),
                        sources: vec!["starcy.hybrid".into()],
                        tags: vec!["cordova".into(), "webview".into()],
                        occurrences: Vec::new(),
                        origin: Default::default(),
                        origin_reason: String::new(),
                    });
                }
            }
        }

        if lower.contains("<preference") {
            let name = name_re
                .as_ref()
                .and_then(|re| re.captures(line))
                .and_then(|c| c.get(1))
                .map(|m| m.as_str().trim());
            let value = value_re
                .as_ref()
                .and_then(|re| re.captures(line))
                .and_then(|c| c.get(1))
                .map(|m| m.as_str().trim());
            if let (Some(n), Some(v)) = (name, value) {
                if n.eq_ignore_ascii_case("android-usesCleartextTraffic")
                    && v.eq_ignore_ascii_case("true")
                {
                    let rule_id = "cordova.cleartext_traffic";
                    findings.push(Finding {
                        id: compute_finding_id(rule_id, file, Some(LineRange::single(line_no)), n),
                        rule_id: rule_id.into(),
                        title: format!("Cordova enables android-usesCleartextTraffic ({file})"),
                        category: Category::Network,
                        severity: Severity::High,
                        confidence: Confidence::Confirmed,
                        summary: "Cordova preference `android-usesCleartextTraffic` is set to `true`.".into(),
                        impact: "Allows unencrypted HTTP connections across the Android application.".into(),
                        evidence: vec![Evidence {
                            file: file.into(),
                            line_range: Some(LineRange::single(line_no)),
                            snippet: line.to_string(),
                            tool: "starcy.hybrid".into(),
                            jadx_link: None,
                            symbol: Some(n.into()),
                        }],
                        remediation: Remediation {
                            summary: "Set `android-usesCleartextTraffic` to `false` and enforce HTTPS.".into(),
                            severity_justification: "Cleartext traffic exposes sensitive data and enables MITM tampering.".into(),
                            code_fix: None,
                            effort: "low".into(),
                            references: Vec::new(),
                        },
                        standards: Standards {
                            masvs: vec!["MASVS-NETWORK-1".into()],
                            mastg: Vec::new(),
                            cwe: vec!["CWE-319".into()],
                            cvss_score: None,
                            cvss_vector: None,
                        },
                        cves: Vec::new(),
                        reachability: Reachability::default(),
                        sources: vec!["starcy.hybrid".into()],
                        tags: vec!["cordova".into(), "cleartext".into()],
                        occurrences: Vec::new(),
                        origin: Default::default(),
                        origin_reason: String::new(),
                    });
                }
            }
        }
    }

    findings
}

/// Parses Unity dumper / metadata text output into a [`UnitySummary`].
pub fn parse_unity_output(text: &str) -> UnitySummary {
    let mut type_hints = BTreeSet::new();
    if let Some(re) = unity_type_re() {
        for caps in re.captures_iter(text) {
            if let Some(name) = caps.get(1) {
                type_hints.insert(name.as_str().to_string());
            }
        }
    }

    let scan = scan_text(text, "unity/dump.cs", "unity");
    let backend = if text.contains("il2cpp") || text.contains("Il2Cpp") {
        "il2cpp"
    } else if text.contains("Assembly-CSharp.dll") || text.contains("Mono") {
        "mono"
    } else {
        "unknown"
    };

    UnitySummary {
        backend: backend.into(),
        metadata_version: None,
        dlls: Vec::new(),
        type_hints: type_hints.into_iter().collect(),
        endpoints: scan.endpoints,
        secrets: scan.secrets,
    }
}

/// Normalizes a [`UnitySummary`] into canonical [`Finding`] records.
pub fn normalize_unity(summary: &UnitySummary) -> Vec<Finding> {
    let mut findings = Vec::new();

    for ep in &summary.endpoints {
        if ep.cleartext {
            let mut finding = cleartext_endpoint_to_finding(ep, "unity");
            if !finding.sources.iter().any(|s| s == "unity") {
                finding.sources.push("unity".into());
            }
            if !finding.tags.iter().any(|t| t == "unity") {
                finding.tags.push("unity".into());
            }
            findings.push(finding);
        }
    }

    for secret in &summary.secrets {
        let mut finding = secret_to_finding(secret, "unity");
        if !finding.sources.iter().any(|s| s == "unity") {
            finding.sources.push("unity".into());
        }
        if !finding.tags.iter().any(|t| t == "unity") {
            finding.tags.push("unity".into());
        }
        findings.push(finding);
    }

    if !summary.type_hints.is_empty() || !summary.dlls.is_empty() || summary.backend != "unknown" {
        let rule_id = "unity.runtime_inventory";
        let file = if summary.backend == "mono" {
            "assets/bin/Data/Managed/Assembly-CSharp.dll"
        } else {
            "lib/arm64-v8a/libil2cpp.so"
        };
        let snippet = format!(
            "backend={}; dlls={}; types={}; urls={}",
            summary.backend,
            summary.dlls.len(),
            summary.type_hints.len(),
            summary.endpoints.len()
        );
        let id = compute_finding_id(rule_id, file, None, &snippet);
        findings.push(Finding {
            id,
            rule_id: rule_id.into(),
            title: format!("Unity runtime detected (backend: {})", summary.backend),
            category: Category::Native,
            severity: Severity::Info,
            confidence: Confidence::High,
            summary: format!(
                "Unity ({}) artifacts analyzed: {} DLL(s), {} type hint(s), {} endpoint(s).",
                summary.backend,
                summary.dlls.len(),
                summary.type_hints.len(),
                summary.endpoints.len()
            ),
            impact: "Informational: Unity managed assemblies or IL2CPP metadata can expose game/app logic, endpoints, and strings.".into(),
            evidence: vec![Evidence {
                file: file.into(),
                line_range: Some(LineRange::single(1)),
                snippet,
                tool: "unity".into(),
                jadx_link: None,
                symbol: summary.type_hints.first().cloned(),
            }],
            remediation: Remediation {
                summary: "Avoid storing secrets or server-authoritative checks in client-side Unity assemblies or metadata.".into(),
                severity_justification: "Informational finding produced when Unity runtime artifacts are analyzed.".into(),
                code_fix: None,
                effort: "low".into(),
                references: Vec::new(),
            },
            standards: Standards {
                masvs: vec!["MASVS-RESILIENCE-3".into()],
                mastg: Vec::new(),
                cwe: Vec::new(),
                cvss_score: None,
                cvss_vector: None,
            },
            cves: Vec::new(),
            reachability: Reachability::default(),
            sources: vec!["unity".into()],
            tags: vec!["unity".into(), summary.backend.clone()],
            occurrences: Vec::new(),
            origin: Default::default(),
            origin_reason: String::new(),
        });
    }

    findings
}

/// Conditional Unity IL2CPP / Mono adapter.
pub struct UnityAdapter {
    binary: PathBuf,
    timeout: Duration,
    semaphore: Arc<Semaphore>,
    cache: Option<DiskCache>,
}

impl UnityAdapter {
    /// Creates a new `UnityAdapter` targeting `il2cppdumper` when available.
    pub fn new(semaphore: Arc<Semaphore>, cache: Option<DiskCache>) -> Self {
        Self {
            binary: PathBuf::from("il2cppdumper"),
            timeout: Duration::from_secs(240),
            semaphore,
            cache,
        }
    }

    /// Overrides the external tool binary path.
    pub fn with_binary(mut self, binary: PathBuf) -> Self {
        self.binary = binary;
        self
    }

    /// Overrides the hard execution timeout.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

#[async_trait]
impl ToolAdapter for UnityAdapter {
    fn id(&self) -> &'static str {
        "unity"
    }

    fn requires(&self) -> Vec<Requirement> {
        vec![Requirement::Binary {
            name: "il2cppdumper".into(),
        }]
    }

    fn applies(&self, ctx: &AppContext) -> bool {
        if ctx
            .metadata
            .frameworks
            .contains(&FrameworkKind::UnityIl2Cpp)
            || ctx.metadata.frameworks.contains(&FrameworkKind::UnityMono)
        {
            return true;
        }
        ctx.inventory
            .iter()
            .any(|entry| is_unity_artifact(&entry.path))
    }

    async fn run(&self, ctx: &AppContext, out: &Workdir) -> Result<RawOutput, AdapterError> {
        let extracted = ctx.extracted_dir.as_ref().unwrap_or(&ctx.workdir);
        let so_path = ctx
            .inventory
            .iter()
            .find(|e| e.path.to_ascii_lowercase().ends_with("libil2cpp.so"))
            .map(|e| extracted.join(&e.path));
        let meta_path = ctx
            .inventory
            .iter()
            .find(|e| e.path.to_ascii_lowercase().ends_with("global-metadata.dat"))
            .map(|e| extracted.join(&e.path));

        if let (Some(so), Some(meta)) = (so_path, meta_path) {
            let out_dir = out.child("il2cpp_out");
            let req = RunRequest {
                tool_id: self.id().into(),
                executable: self.binary.clone(),
                args: vec![
                    so.into_os_string(),
                    meta.into_os_string(),
                    out_dir.clone().into_os_string(),
                ],
                cwd: Some(out.root.clone()),
                timeout: self.timeout,
                tool_version: "unknown".into(),
                input_sha256: ctx.hashes.sha256.clone(),
                permits: 1,
            };
            let mut raw = run_command(&req, Some(&self.semaphore), self.cache.as_ref()).await?;
            let dump_cs = out_dir.join("dump.cs");
            if dump_cs.is_file() {
                raw.output_files.push(dump_cs);
            }
            return Ok(raw);
        }

        // Mono or metadata-only inventory fallback.
        let dlls: Vec<String> = ctx
            .inventory
            .iter()
            .filter(|e| {
                let lower = e.path.replace('\\', "/").to_ascii_lowercase();
                lower.contains("managed/") && lower.ends_with(".dll")
            })
            .map(|e| e.path.clone())
            .collect();
        let backend = if !dlls.is_empty() { "mono" } else { "il2cpp" };
        let payload = serde_json::json!({
            "backend": backend,
            "dlls": dlls,
        });
        Ok(RawOutput {
            tool_id: self.id().into(),
            exit_code: Some(0),
            stdout: serde_json::to_string(&payload)?,
            stderr: String::new(),
            output_files: Vec::new(),
            duration_ms: 0,
            cache_hit: false,
        })
    }

    fn normalize(&self, raw: RawOutput) -> Vec<Finding> {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(raw.stdout.trim()) {
            if let Some(backend) = val.get("backend").and_then(|v| v.as_str()) {
                let dlls: Vec<String> = val
                    .get("dlls")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|i| i.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default();
                return normalize_unity(&UnitySummary {
                    backend: backend.into(),
                    metadata_version: None,
                    dlls,
                    type_hints: Vec::new(),
                    endpoints: Vec::new(),
                    secrets: Vec::new(),
                });
            }
        }

        let mut text = String::new();
        for path in &raw.output_files {
            if let Ok(content) = std::fs::read_to_string(path) {
                text.push_str(&content);
                text.push('\n');
            }
        }
        if text.is_empty() {
            text = raw.stdout;
        }
        let summary = parse_unity_output(&text);
        normalize_unity(&summary)
    }

    fn timeout(&self) -> Duration {
        self.timeout
    }
}
