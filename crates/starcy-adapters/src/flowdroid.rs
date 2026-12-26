//! FlowDroid deep-mode taint analysis adapter, XML/JSON parser, and normalizer.
//!
//! Strictly gated to `--deep` / `--profile deep` scans. In `quick` and
//! `standard` profiles, [`FlowdroidAdapter::applies`] always returns `false`.

use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use regex::Regex;
use serde::Deserialize;
use starcy_model::{
    compute_finding_id, AppContext, Category, Confidence, Evidence, Finding, InputFormat,
    LineRange, RawOutput, Reachability, ReachabilityLevel, Remediation, Requirement, Severity,
    Standards, TaintPath, Workdir,
};
use tokio::sync::Semaphore;

use crate::adapter::{AdapterError, ToolAdapter};
use crate::runner::{DiskCache, RunRequest};

/// Semaphore permit weight for heavy deep-mode analyzers (counts double).
pub const DEEP_SEMAPHORE_WEIGHT: u32 = 2;

#[derive(Debug, Deserialize)]
struct JsonEnvelope {
    #[serde(default, alias = "taint_paths")]
    results: Vec<JsonTaintPath>,
}

#[derive(Debug, Deserialize)]
struct JsonTaintPath {
    #[serde(default)]
    source: String,
    #[serde(default)]
    sink: String,
    #[serde(default, alias = "sourceLocation")]
    source_location: Option<String>,
    #[serde(default, alias = "sinkLocation")]
    sink_location: Option<String>,
    #[serde(default, alias = "path")]
    steps: Vec<String>,
}

fn xml_unescape(raw: &str) -> String {
    raw.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn extract_xml_attr(tag: &str, attr: &str) -> Option<String> {
    let re = Regex::new(&format!(r#"(?i)\b{attr}\s*=\s*"([^"]*)""#)).ok()?;
    let caps = re.captures(tag)?;
    caps.get(1).map(|m| xml_unescape(m.as_str()))
}

fn result_block_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?is)<Result\b[^>]*>(.*?)</Result>").ok())
        .as_ref()
}

fn sink_tag_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?is)<Sink\b([^>]*)>").ok())
        .as_ref()
}

fn source_block_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?is)<Source\b([^>]*?)(?:/>|>(.*?)</Source>)").ok())
        .as_ref()
}

fn path_element_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?is)<PathElement\b([^>]*)>").ok())
        .as_ref()
}

fn parse_flowdroid_xml(xml: &str) -> Vec<TaintPath> {
    let mut paths = Vec::new();
    let Some(res_re) = result_block_re() else {
        return paths;
    };

    for res_caps in res_re.captures_iter(xml) {
        let Some(body) = res_caps.get(1).map(|m| m.as_str()) else {
            continue;
        };
        let sink_attrs = sink_tag_re()
            .and_then(|re| re.captures(body))
            .and_then(|c| c.get(1))
            .map(|m| m.as_str())
            .unwrap_or("");
        let sink_stmt = extract_xml_attr(sink_attrs, "Statement")
            .or_else(|| extract_xml_attr(sink_attrs, "Method"))
            .unwrap_or_default();
        let sink_location = extract_xml_attr(sink_attrs, "Method");

        if let Some(src_re) = source_block_re() {
            for src_caps in src_re.captures_iter(body) {
                let src_attrs = src_caps.get(1).map(|m| m.as_str()).unwrap_or("");
                let src_body = src_caps.get(2).map(|m| m.as_str()).unwrap_or("");
                let source_stmt = extract_xml_attr(src_attrs, "Statement")
                    .or_else(|| extract_xml_attr(src_attrs, "Method"))
                    .unwrap_or_default();
                let source_location = extract_xml_attr(src_attrs, "Method");

                let mut steps = Vec::new();
                if let Some(pe_re) = path_element_re() {
                    for pe_caps in pe_re.captures_iter(src_body) {
                        let pe_attrs = pe_caps.get(1).map(|m| m.as_str()).unwrap_or("");
                        if let Some(step) = extract_xml_attr(pe_attrs, "Statement")
                            .or_else(|| extract_xml_attr(pe_attrs, "Method"))
                        {
                            let trimmed = step.trim();
                            if !trimmed.is_empty() {
                                steps.push(trimmed.to_string());
                            }
                        }
                    }
                }

                if !source_stmt.is_empty() && !sink_stmt.is_empty() {
                    paths.push(TaintPath {
                        source: source_stmt,
                        sink: sink_stmt.clone(),
                        source_location,
                        sink_location: sink_location.clone(),
                        steps,
                    });
                }
            }
        }
    }

    paths
}

/// Parses FlowDroid XML (`<DataFlowResults>`) or JSON output into [`TaintPath`] entries.
pub fn parse_flowdroid_output(input: &str) -> Result<Vec<TaintPath>, AdapterError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }

    if trimmed.starts_with('<') {
        return Ok(parse_flowdroid_xml(trimmed));
    }

    if trimmed.starts_with('[') {
        let items: Vec<JsonTaintPath> =
            serde_json::from_str(trimmed).map_err(|e| AdapterError::ParseError {
                tool: "flowdroid".into(),
                message: e.to_string(),
            })?;
        return Ok(items
            .into_iter()
            .filter(|p| !p.source.trim().is_empty() && !p.sink.trim().is_empty())
            .map(|p| TaintPath {
                source: p.source,
                sink: p.sink,
                source_location: p.source_location,
                sink_location: p.sink_location,
                steps: p.steps,
            })
            .collect());
    }

    if trimmed.starts_with('{') {
        let env: JsonEnvelope =
            serde_json::from_str(trimmed).map_err(|e| AdapterError::ParseError {
                tool: "flowdroid".into(),
                message: e.to_string(),
            })?;
        return Ok(env
            .results
            .into_iter()
            .filter(|p| !p.source.trim().is_empty() && !p.sink.trim().is_empty())
            .map(|p| TaintPath {
                source: p.source,
                sink: p.sink,
                source_location: p.source_location,
                sink_location: p.sink_location,
                steps: p.steps,
            })
            .collect());
    }

    Err(AdapterError::ParseError {
        tool: "flowdroid".into(),
        message: "unrecognized FlowDroid output format (expected XML or JSON)".into(),
    })
}

fn classify_sink(sink: &str) -> (Category, Severity, &'static str) {
    let lower = sink.to_ascii_lowercase();
    if lower.contains("runtime") || lower.contains("processbuilder") || lower.contains("exec(") {
        (Category::CodeQuality, Severity::Critical, "CWE-78")
    } else if lower.contains("http")
        || lower.contains("urlconnection")
        || lower.contains("okhttp")
        || lower.contains("socket")
        || lower.contains("outputstream")
    {
        (Category::Privacy, Severity::High, "CWE-200")
    } else if lower.contains("android.util.log")
        || lower.contains("log.d(")
        || lower.contains("log.i(")
    {
        (Category::Privacy, Severity::Medium, "CWE-532")
    } else if lower.contains("sqlite") || lower.contains("sharedpreferences") {
        (Category::Storage, Severity::Medium, "CWE-312")
    } else {
        (Category::Privacy, Severity::High, "CWE-200")
    }
}

/// Normalizes FlowDroid [`TaintPath`] records into canonical [`Finding`]s.
pub fn normalize_flowdroid(paths: &[TaintPath]) -> Vec<Finding> {
    let mut findings = Vec::with_capacity(paths.len());

    for path in paths {
        let mut chain = Vec::with_capacity(path.steps.len() + 2);
        chain.push(path.source.clone());
        chain.extend(path.steps.iter().cloned());
        chain.push(path.sink.clone());
        let flow_text = chain.join(" -> ");

        let file = path
            .sink_location
            .clone()
            .or_else(|| path.source_location.clone())
            .unwrap_or_else(|| "classes.dex".into());
        let rule_id = "flowdroid.taint_flow";
        let (category, severity, cwe) = classify_sink(&path.sink);
        let id = compute_finding_id(rule_id, &file, None, &flow_text);

        findings.push(Finding {
            id,
            rule_id: rule_id.into(),
            title: format!("Taint flow: {} -> {}", path.source, path.sink),
            category,
            severity,
            confidence: Confidence::High,
            summary: format!("FlowDroid detected a dataflow path: {flow_text}"),
            impact: "Sensitive data originating from a taint source may reach a dangerous or external sink without sanitization.".into(),
            evidence: vec![Evidence {
                file,
                line_range: Some(LineRange::single(1)),
                snippet: flow_text,
                tool: "flowdroid".into(),
                jadx_link: None,
                symbol: path.sink_location.clone(),
            }],
            remediation: Remediation {
                summary: "Validate, minimize, redact, or encrypt tainted data before passing it to the sink.".into(),
                severity_justification: format!("Dataflow taint path reaches sink `{}`.", path.sink),
                code_fix: None,
                effort: "medium".into(),
                references: Vec::new(),
            },
            standards: Standards {
                masvs: vec!["MASVS-STORAGE-2".into()],
                mastg: Vec::new(),
                cwe: vec![cwe.into()],
                cvss_score: None,
                cvss_vector: None,
            },
            cves: Vec::new(),
            reachability: Reachability {
                level: ReachabilityLevel::Reachable,
                example_path: chain,
                entry_permission: None,
            },
            sources: vec!["flowdroid".into()],
            tags: vec!["deep".into(), "taint-analysis".into()],
            occurrences: Vec::new(),
            origin: Default::default(),
            origin_reason: String::new(),
        });
    }

    findings
}

/// Deep-mode FlowDroid taint analysis adapter.
pub struct FlowdroidAdapter {
    jar_path: PathBuf,
    platforms_dir: Option<PathBuf>,
    deep_mode: bool,
    timeout: Duration,
    semaphore: Arc<Semaphore>,
    cache: Option<DiskCache>,
}

impl FlowdroidAdapter {
    /// Creates a new `FlowdroidAdapter` with `deep_mode = false` (skipped by default).
    pub fn new(semaphore: Arc<Semaphore>, cache: Option<DiskCache>) -> Self {
        Self {
            jar_path: PathBuf::from("flowdroid.jar"),
            platforms_dir: None,
            deep_mode: false,
            timeout: Duration::from_secs(600),
            semaphore,
            cache,
        }
    }

    /// Creates a new `FlowdroidAdapter` enabled for deep-mode scans.
    pub fn deep(semaphore: Arc<Semaphore>, cache: Option<DiskCache>) -> Self {
        Self::new(semaphore, cache).with_deep_mode(true)
    }

    /// Sets whether deep mode is active.
    pub fn with_deep_mode(mut self, is_deep: bool) -> Self {
        self.deep_mode = is_deep;
        self
    }

    /// Overrides the FlowDroid JAR path.
    pub fn with_jar_path(mut self, jar_path: PathBuf) -> Self {
        self.jar_path = jar_path;
        self
    }

    /// Sets the Android SDK `platforms` directory required by FlowDroid.
    pub fn with_platforms_dir(mut self, platforms_dir: PathBuf) -> Self {
        self.platforms_dir = Some(platforms_dir);
        self
    }

    /// Overrides the hard execution timeout.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Strictly gates FlowDroid execution on deep mode and an Android archive/bytecode format.
    pub fn applies_deep(ctx: &AppContext, is_deep: bool) -> bool {
        if !is_deep {
            return false;
        }
        matches!(
            ctx.format,
            InputFormat::Apk
                | InputFormat::Aab
                | InputFormat::Xapk
                | InputFormat::Apks
                | InputFormat::Dex
                | InputFormat::Jar
        )
    }
}

#[async_trait]
impl ToolAdapter for FlowdroidAdapter {
    fn id(&self) -> &'static str {
        "flowdroid"
    }

    fn requires(&self) -> Vec<Requirement> {
        vec![
            Requirement::Java { min_major: 17 },
            Requirement::Jar {
                name: "flowdroid.jar".into(),
            },
        ]
    }

    fn applies(&self, ctx: &AppContext) -> bool {
        Self::applies_deep(ctx, self.deep_mode)
    }

    async fn run(&self, ctx: &AppContext, out: &Workdir) -> Result<RawOutput, AdapterError> {
        let output_xml = out.child("flowdroid-results.xml");
        let mut args = vec![
            "-jar".into(),
            self.jar_path.clone().into_os_string(),
            "-a".into(),
            ctx.input_path.clone().into_os_string(),
            "-o".into(),
            output_xml.clone().into_os_string(),
        ];
        if let Some(platforms) = &self.platforms_dir {
            args.push("-p".into());
            args.push(platforms.clone().into_os_string());
        }
        let req = RunRequest {
            tool_id: self.id().into(),
            executable: PathBuf::from("java"),
            args,
            cwd: Some(out.root.clone()),
            timeout: self.timeout,
            tool_version: "unknown".into(),
            input_sha256: ctx.hashes.sha256.clone(),
            permits: DEEP_SEMAPHORE_WEIGHT.min(self.semaphore.available_permits().max(1) as u32),
        };
        let raw = crate::runner::run_command_capturing_file(
            &req,
            Some(&self.semaphore),
            self.cache.as_ref(),
            Some(&output_xml),
            false,
        )
        .await?;
        Ok(raw)
    }

    fn normalize(&self, raw: RawOutput) -> Vec<Finding> {
        let mut payload = String::new();
        for path in &raw.output_files {
            if let Ok(content) = std::fs::read_to_string(path) {
                if !content.trim().is_empty() {
                    payload = content;
                    break;
                }
            }
        }
        if payload.is_empty() {
            payload = raw.stdout;
        }
        match parse_flowdroid_output(&payload) {
            Ok(paths) => normalize_flowdroid(&paths),
            Err(_) => Vec::new(),
        }
    }

    fn timeout(&self) -> Duration {
        self.timeout
    }
}
