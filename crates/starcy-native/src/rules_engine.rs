//! Native YAML rule engine for Java, Kotlin, smali, and XML analysis.
//!
//! Loads declarative rules from `rules/starcy/*.yaml`, executes regex-based
//! matching with optional `negative_pattern` suppression, emits evidence-backed
//! [`Finding`] records with before/after remediation snippets, and provides a
//! positive/negative fixture runner for `starcy rules test`.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use regex::Regex;
use serde::{de, Deserialize, Deserializer, Serialize};
use starcy_model::{
    compute_finding_id, Category, CodeSnippetFix, Confidence, Evidence, Finding, LineRange,
    Reachability, Remediation, Severity, Standards,
};
use walkdir::WalkDir;

use crate::error::NativeError;

/// Tool identifier stored in `Finding.sources` and `Evidence.tool`.
pub const STARCY_RULES_TOOL_NAME: &str = "starcy-rules";

/// Default maximum source file size scanned (16 MiB).
pub const DEFAULT_MAX_RULE_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum length of the snippet saved in `Evidence.snippet`.
const MAX_SNIPPET_LEN: usize = 240;

/// Declarative YAML rule definition loaded from `rules/starcy/*.yaml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StarcyRule {
    /// Stable unique rule identifier (e.g., `starcy.webview.js-enabled`).
    pub id: String,
    /// Human-readable rule title.
    pub title: String,
    /// Finding category (`manifest`, `crypto`, `network`, etc.).
    #[serde(deserialize_with = "deserialize_category")]
    pub category: Category,
    /// Severity level (`info`, `low`, `medium`, `high`, `critical`).
    #[serde(deserialize_with = "deserialize_severity")]
    pub severity: Severity,
    /// Detection confidence.
    #[serde(
        default = "default_confidence",
        deserialize_with = "deserialize_confidence"
    )]
    pub confidence: Confidence,
    /// Target languages (`java`, `kotlin`, `smali`, `xml`). Empty matches all supported languages.
    #[serde(default)]
    pub languages: Vec<String>,
    /// Regular expression pattern to match (preferred when present).
    #[serde(default)]
    pub regex: Option<String>,
    /// Literal/substring hint or fallback regex pattern when `regex` is absent.
    #[serde(default)]
    pub pattern: String,
    /// Optional regex; if it matches the line span covering a hit, the hit is suppressed.
    #[serde(default)]
    pub negative_pattern: Option<String>,
    /// Concise summary describing what was detected.
    #[serde(default)]
    pub summary: String,
    /// Concrete attacker capability or risk impact.
    #[serde(default)]
    pub impact: String,
    /// OWASP MASVS v2 control IDs.
    #[serde(default, deserialize_with = "deserialize_string_or_vec")]
    pub masvs: Vec<String>,
    /// OWASP MASTG test IDs.
    #[serde(default, deserialize_with = "deserialize_string_or_vec")]
    pub mastg: Vec<String>,
    /// CWE identifiers.
    #[serde(default, deserialize_with = "deserialize_string_or_vec")]
    pub cwe: Vec<String>,
    /// Concrete remediation summary.
    #[serde(default)]
    pub remediation_summary: String,
    /// Vulnerable code example before fix.
    #[serde(default)]
    pub before: Option<String>,
    /// Remediated code example after fix.
    #[serde(default)]
    pub after: Option<String>,
    /// Estimated remediation effort (`low`, `medium`, `high`).
    #[serde(default = "default_effort")]
    pub effort: String,
    /// Reference documentation URLs.
    #[serde(default)]
    pub references: Vec<String>,
    /// Optional classification tags.
    #[serde(default)]
    pub tags: Vec<String>,
}

fn default_confidence() -> Confidence {
    Confidence::Medium
}

fn default_effort() -> String {
    "medium".to_string()
}

fn deserialize_category<'de, D>(deserializer: D) -> Result<Category, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = String::deserialize(deserializer)?;
    match raw.trim().to_ascii_lowercase().as_str() {
        "manifest" => Ok(Category::Manifest),
        "crypto" => Ok(Category::Crypto),
        "network" => Ok(Category::Network),
        "storage" => Ok(Category::Storage),
        "secrets" => Ok(Category::Secrets),
        "components" => Ok(Category::Components),
        "native" => Ok(Category::Native),
        "malware" => Ok(Category::Malware),
        "privacy" => Ok(Category::Privacy),
        "supply_chain" | "supplychain" | "supply-chain" => Ok(Category::SupplyChain),
        "code_quality" | "codequality" | "code-quality" => Ok(Category::CodeQuality),
        other => Err(de::Error::unknown_variant(
            other,
            &[
                "manifest",
                "crypto",
                "network",
                "storage",
                "secrets",
                "components",
                "native",
                "malware",
                "privacy",
                "supply_chain",
                "code_quality",
            ],
        )),
    }
}

fn deserialize_severity<'de, D>(deserializer: D) -> Result<Severity, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = String::deserialize(deserializer)?;
    match raw.trim().to_ascii_lowercase().as_str() {
        "info" | "informational" => Ok(Severity::Info),
        "low" => Ok(Severity::Low),
        "medium" => Ok(Severity::Medium),
        "high" => Ok(Severity::High),
        "critical" => Ok(Severity::Critical),
        other => Err(de::Error::unknown_variant(
            other,
            &["info", "low", "medium", "high", "critical"],
        )),
    }
}

fn deserialize_confidence<'de, D>(deserializer: D) -> Result<Confidence, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = String::deserialize(deserializer)?;
    match raw.trim().to_ascii_lowercase().as_str() {
        "low" => Ok(Confidence::Low),
        "medium" => Ok(Confidence::Medium),
        "high" => Ok(Confidence::High),
        "confirmed" => Ok(Confidence::Confirmed),
        other => Err(de::Error::unknown_variant(
            other,
            &["low", "medium", "high", "confirmed"],
        )),
    }
}

fn deserialize_string_or_vec<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum StringOrVec {
        One(String),
        Many(Vec<String>),
        Null,
    }

    match StringOrVec::deserialize(deserializer)? {
        StringOrVec::One(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Ok(Vec::new())
            } else {
                Ok(vec![trimmed.to_string()])
            }
        }
        StringOrVec::Many(items) => Ok(items
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()),
        StringOrVec::Null => Ok(Vec::new()),
    }
}

#[derive(Debug, Deserialize)]
struct FixtureIndex {
    #[serde(default)]
    fixtures: Vec<FixtureIndexEntry>,
}

#[derive(Debug, Deserialize)]
struct FixtureIndexEntry {
    rule_id: String,
    #[serde(default)]
    positive: Option<String>,
    #[serde(default)]
    negative: Option<String>,
}

/// Lightweight summary of a loaded rule for `starcy rules list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSummary {
    pub id: String,
    pub title: String,
    pub category: Category,
    pub severity: Severity,
    pub confidence: Confidence,
    pub languages: Vec<String>,
    pub file: String,
    pub has_negative_pattern: bool,
    pub cwe: Vec<String>,
    pub masvs: Vec<String>,
}

/// Outcome of a single positive or negative fixture assertion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FixtureResult {
    pub rule_id: String,
    pub fixture_path: String,
    pub expected_match: bool,
    pub actual_matches: usize,
    pub passed: bool,
    pub message: String,
}

/// Aggregate result returned by [`test_rules_fixtures`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FixtureReport {
    pub total_rules: usize,
    pub total_fixtures: usize,
    pub passed: usize,
    pub failed: usize,
    pub results: Vec<FixtureResult>,
}

impl FixtureReport {
    /// Returns `true` when zero fixture assertions failed.
    pub fn all_passed(&self) -> bool {
        self.failed == 0
    }
}

/// Compiled rule ready for fast scanning.
struct CompiledRule {
    def: StarcyRule,
    file: String,
    regex: Regex,
    negative_regex: Option<Regex>,
    languages: Vec<String>,
}

/// Compiled native YAML rules engine.
pub struct RulesEngine {
    rules: Vec<CompiledRule>,
}

impl RulesEngine {
    /// Loads all `*.yaml` / `*.yml` rules from `rules_dir` (skipping `fixtures/` subdirectories).
    ///
    /// Returns an empty engine gracefully if `rules_dir` does not exist.
    pub fn from_dir(rules_dir: &Path) -> Result<Self, NativeError> {
        if !rules_dir.exists() || !rules_dir.is_dir() {
            tracing::debug!(
                path = %rules_dir.display(),
                "native rules directory missing; returning empty RulesEngine"
            );
            return Ok(Self { rules: Vec::new() });
        }

        let mut yaml_files: Vec<PathBuf> = Vec::new();
        for entry in WalkDir::new(rules_dir).follow_links(false).into_iter() {
            let entry = entry?;
            let path = entry.path();
            if is_in_fixtures_dir(path, rules_dir) {
                continue;
            }
            if !entry.file_type().is_file() {
                continue;
            }
            let is_yaml = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|ext| {
                    ext.eq_ignore_ascii_case("yaml") || ext.eq_ignore_ascii_case("yml")
                });
            if is_yaml {
                yaml_files.push(path.to_path_buf());
            }
        }
        yaml_files.sort();

        let mut compiled = Vec::new();
        for path in yaml_files {
            let content = std::fs::read_to_string(&path).map_err(|source| NativeError::Io {
                path: path.clone(),
                source,
            })?;
            let rel = path
                .strip_prefix(rules_dir)
                .unwrap_or(path.as_path())
                .to_string_lossy()
                .replace('\\', "/");
            let defs = parse_rules_yaml(&content, &path)?;
            for def in defs {
                compiled.push(compile_rule(def, rel.clone())?);
            }
        }

        compiled.sort_by(|a, b| a.def.id.cmp(&b.def.id));
        Ok(Self { rules: compiled })
    }

    /// Compiles one or more YAML rules from an in-memory string.
    pub fn from_yaml_str(yaml: &str, origin: &str) -> Result<Self, NativeError> {
        let origin_path = PathBuf::from(origin);
        let defs = parse_rules_yaml(yaml, &origin_path)?;
        let mut compiled = Vec::with_capacity(defs.len());
        for def in defs {
            compiled.push(compile_rule(def, origin.to_string())?);
        }
        compiled.sort_by(|a, b| a.def.id.cmp(&b.def.id));
        Ok(Self { rules: compiled })
    }

    /// Number of compiled rules.
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Returns sorted summaries of all loaded rules (suitable for `starcy rules list`).
    pub fn summaries(&self) -> Vec<RuleSummary> {
        self.rules
            .iter()
            .map(|r| RuleSummary {
                id: r.def.id.clone(),
                title: r.def.title.clone(),
                category: r.def.category,
                severity: r.def.severity,
                confidence: r.def.confidence,
                languages: r.def.languages.clone(),
                file: r.file.clone(),
                has_negative_pattern: r.negative_regex.is_some(),
                cwe: r.def.cwe.clone(),
                masvs: r.def.masvs.clone(),
            })
            .collect()
    }

    /// Scans in-memory text content for a known `language` and returns evidence-backed findings.
    pub fn scan_content(&self, content: &str, rel_path: &str, language: &str) -> Vec<Finding> {
        let norm_path = rel_path.replace('\\', "/");
        let norm_lang = normalize_language(language);
        let mut findings = Vec::new();
        for rule in &self.rules {
            if !rule_matches_language(rule, &norm_lang) {
                continue;
            }
            findings.extend(scan_with_single_rule(rule, content, &norm_path, &norm_lang));
        }
        findings.sort_by(|a, b| a.id.cmp(&b.id));
        findings
    }

    /// Scans content using only a single rule identified by `rule_id`.
    pub fn scan_content_for_rule(
        &self,
        rule_id: &str,
        content: &str,
        rel_path: &str,
        language: &str,
    ) -> Vec<Finding> {
        let norm_path = rel_path.replace('\\', "/");
        let norm_lang = normalize_language(language);
        let mut findings = Vec::new();
        for rule in &self.rules {
            if rule.def.id != rule_id {
                continue;
            }
            findings.extend(scan_with_single_rule(rule, content, &norm_path, &norm_lang));
        }
        findings.sort_by(|a, b| a.id.cmp(&b.id));
        findings
    }

    /// Scans a single source/smali/XML file if its extension is supported.
    pub fn scan_file(&self, path: &Path, rel_path: &str) -> Result<Vec<Finding>, NativeError> {
        let Some(language) = detect_language_from_path(path) else {
            return Ok(Vec::new());
        };
        let meta = std::fs::metadata(path).map_err(|source| NativeError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        if meta.len() > DEFAULT_MAX_RULE_FILE_BYTES {
            tracing::debug!(
                path = %path.display(),
                size = meta.len(),
                "skipping oversized file during native rule scan"
            );
            return Ok(Vec::new());
        }
        let bytes = std::fs::read(path).map_err(|source| NativeError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let content = String::from_utf8_lossy(&bytes);
        Ok(self.scan_content(&content, rel_path, language))
    }

    /// Recursively scans supported files under `target_dir` in deterministic order.
    pub fn scan_dir(
        &self,
        target_dir: &Path,
        base_dir: &Path,
    ) -> Result<Vec<Finding>, NativeError> {
        if !target_dir.exists() || !target_dir.is_dir() || self.rules.is_empty() {
            return Ok(Vec::new());
        }

        let mut files: Vec<PathBuf> = Vec::new();
        for entry in WalkDir::new(target_dir).follow_links(false).into_iter() {
            let entry = entry?;
            if entry.file_type().is_file() && detect_language_from_path(entry.path()).is_some() {
                files.push(entry.path().to_path_buf());
            }
        }
        files.sort();

        let mut all_findings = Vec::new();
        for path in files {
            let rel = path
                .strip_prefix(base_dir)
                .unwrap_or(path.as_path())
                .to_string_lossy()
                .replace('\\', "/");
            let mut hits = self.scan_file(&path, &rel)?;
            all_findings.append(&mut hits);
        }
        all_findings.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(all_findings)
    }
}

/// Convenience helper that loads rules from `rules_dir` and scans `target_dir`.
pub fn scan_dir_with_native_rules(
    target_dir: &Path,
    rules_dir: &Path,
) -> Result<Vec<Finding>, NativeError> {
    let engine = RulesEngine::from_dir(rules_dir)?;
    engine.scan_dir(target_dir, target_dir)
}

/// Executes positive and negative fixtures under `rules_dir` and returns a structured report.
///
/// Supported fixture layouts:
/// - `<rules_dir>/fixtures/fixtures.yaml` index (`fixtures: [{ rule_id, positive, negative }]`)
/// - `<rules_dir>/fixtures/<rule_id>/positive.*` and `negative.*`
/// - `<rules_dir>/fixtures/<rule_id>/pos/*` and `neg/*`
/// - `<rules_dir>/fixtures/<rule_id>_positive.*`, `<rule_id>_negative.*`, `*.pos.*`, `*.neg.*`
/// - Sibling files `<rule_stem>.positive.*` / `<rule_stem>.negative.*`
pub fn test_rules_fixtures(rules_dir: &Path) -> Result<FixtureReport, NativeError> {
    let engine = RulesEngine::from_dir(rules_dir)?;
    let mut report = FixtureReport {
        total_rules: engine.rule_count(),
        ..FixtureReport::default()
    };

    if !rules_dir.exists() || !rules_dir.is_dir() {
        return Ok(report);
    }

    let known_ids: BTreeSet<String> = engine.rules.iter().map(|r| r.def.id.clone()).collect();
    let stem_to_ids: Vec<(String, String)> = engine
        .rules
        .iter()
        .filter_map(|r| {
            Path::new(&r.file)
                .file_stem()
                .and_then(|s| s.to_str())
                .map(|stem| (stem.to_string(), r.def.id.clone()))
        })
        .collect();

    let mut fixtures: Vec<(String, PathBuf, bool)> = Vec::new();
    let mut seen: BTreeSet<(String, PathBuf, bool)> = BTreeSet::new();

    // Load fixtures/fixtures.yaml (or .yml) index if present.
    let fixtures_dir = rules_dir.join("fixtures");
    for index_name in ["fixtures.yaml", "fixtures.yml"] {
        let index_path = fixtures_dir.join(index_name);
        if !index_path.is_file() {
            continue;
        }
        let content = std::fs::read_to_string(&index_path).map_err(|source| NativeError::Io {
            path: index_path.clone(),
            source,
        })?;
        let index: FixtureIndex =
            serde_yaml_ng::from_str(&content).map_err(|err| NativeError::RuleParse {
                path: index_path.clone(),
                message: err.to_string(),
            })?;
        for entry in index.fixtures {
            if let Some(pos) = entry.positive {
                let p = fixtures_dir.join(pos.trim());
                let key = (entry.rule_id.clone(), p.clone(), true);
                if seen.insert(key) {
                    fixtures.push((entry.rule_id.clone(), p, true));
                }
            }
            if let Some(neg) = entry.negative {
                let p = fixtures_dir.join(neg.trim());
                let key = (entry.rule_id.clone(), p.clone(), false);
                if seen.insert(key) {
                    fixtures.push((entry.rule_id, p, false));
                }
            }
        }
    }

    for entry in WalkDir::new(rules_dir).follow_links(false).into_iter() {
        let entry = entry?;
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        if detect_language_from_path(path).is_none() {
            continue;
        }
        if let Some((rule_id, expected_match)) =
            classify_fixture_path(path, rules_dir, &known_ids, &stem_to_ids)
        {
            let pb = path.to_path_buf();
            let key = (rule_id.clone(), pb.clone(), expected_match);
            if seen.insert(key) {
                fixtures.push((rule_id, pb, expected_match));
            }
        }
    }

    fixtures.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    for (rule_id, path, expected_match) in fixtures {
        let rel = path
            .strip_prefix(rules_dir)
            .unwrap_or(path.as_path())
            .to_string_lossy()
            .replace('\\', "/");
        let language = detect_language_from_path(&path).unwrap_or("java");
        let bytes = std::fs::read(&path).map_err(|source| NativeError::Io {
            path: path.clone(),
            source,
        })?;
        let content = String::from_utf8_lossy(&bytes);
        let matches = engine.scan_content_for_rule(&rule_id, &content, &rel, language);
        let actual_matches = matches.len();
        let passed = if expected_match {
            actual_matches > 0
        } else {
            actual_matches == 0
        };
        let message = if passed {
            if expected_match {
                format!("PASS: positive fixture matched {actual_matches} time(s)")
            } else {
                "PASS: negative fixture produced 0 matches".to_string()
            }
        } else if expected_match {
            format!("FAIL: expected >=1 match for '{rule_id}', got 0")
        } else {
            format!("FAIL: expected 0 matches for '{rule_id}', got {actual_matches}")
        };

        report.total_fixtures += 1;
        if passed {
            report.passed += 1;
        } else {
            report.failed += 1;
        }
        report.results.push(FixtureResult {
            rule_id,
            fixture_path: rel,
            expected_match,
            actual_matches,
            passed,
            message,
        });
    }

    Ok(report)
}

/// Detects the normalized rule language from a file extension.
pub fn detect_language_from_path(path: &Path) -> Option<&'static str> {
    let ext = path.extension()?.to_str()?;
    match ext.to_ascii_lowercase().as_str() {
        "java" => Some("java"),
        "kt" | "kts" => Some("kotlin"),
        "smali" => Some("smali"),
        "xml" => Some("xml"),
        _ => None,
    }
}

fn normalize_language(lang: &str) -> String {
    match lang.trim().to_ascii_lowercase().as_str() {
        "kt" | "kts" | "kotlin" => "kotlin".to_string(),
        "java" => "java".to_string(),
        "smali" => "smali".to_string(),
        "xml" => "xml".to_string(),
        other => other.to_string(),
    }
}

fn is_in_fixtures_dir(path: &Path, rules_dir: &Path) -> bool {
    let Ok(rel) = path.strip_prefix(rules_dir) else {
        return false;
    };
    rel.components().any(|c| {
        c.as_os_str()
            .to_str()
            .is_some_and(|s| s.eq_ignore_ascii_case("fixtures"))
    })
}

fn parse_rules_yaml(content: &str, path: &Path) -> Result<Vec<StarcyRule>, NativeError> {
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }

    let value: serde_yaml_ng::Value =
        serde_yaml_ng::from_str(trimmed).map_err(|err| NativeError::RuleParse {
            path: path.to_path_buf(),
            message: err.to_string(),
        })?;

    if value.is_sequence() {
        let rules: Vec<StarcyRule> =
            serde_yaml_ng::from_value(value).map_err(|err| NativeError::RuleParse {
                path: path.to_path_buf(),
                message: err.to_string(),
            })?;
        Ok(rules)
    } else if let Some(rules_value) = value
        .as_mapping()
        .and_then(|m| m.get(serde_yaml_ng::Value::String("rules".to_string())))
    {
        let rules: Vec<StarcyRule> =
            serde_yaml_ng::from_value(rules_value.clone()).map_err(|err| {
                NativeError::RuleParse {
                    path: path.to_path_buf(),
                    message: err.to_string(),
                }
            })?;
        Ok(rules)
    } else {
        let rule: StarcyRule =
            serde_yaml_ng::from_value(value).map_err(|err| NativeError::RuleParse {
                path: path.to_path_buf(),
                message: err.to_string(),
            })?;
        Ok(vec![rule])
    }
}

fn compile_rule(def: StarcyRule, file: String) -> Result<CompiledRule, NativeError> {
    if def.id.trim().is_empty() {
        return Err(NativeError::RuleParse {
            path: PathBuf::from(file),
            message: "rule id must not be empty".to_string(),
        });
    }
    let effective_pattern = match &def.regex {
        Some(r) if !r.trim().is_empty() => r.as_str(),
        _ if !def.pattern.trim().is_empty() => def.pattern.as_str(),
        _ => {
            return Err(NativeError::RuleParse {
                path: PathBuf::from(file),
                message: format!("rule '{}' must define 'regex' or 'pattern'", def.id),
            });
        }
    };
    let regex = Regex::new(effective_pattern).map_err(|err| NativeError::RuleRegex {
        rule_id: def.id.clone(),
        pattern: effective_pattern.to_string(),
        message: err.to_string(),
    })?;
    let negative_regex = match &def.negative_pattern {
        Some(neg) if !neg.trim().is_empty() => {
            Some(Regex::new(neg).map_err(|err| NativeError::RuleRegex {
                rule_id: def.id.clone(),
                pattern: neg.clone(),
                message: err.to_string(),
            })?)
        }
        _ => None,
    };
    let languages: Vec<String> = def
        .languages
        .iter()
        .map(|l| normalize_language(l))
        .collect();

    Ok(CompiledRule {
        def,
        file,
        regex,
        negative_regex,
        languages,
    })
}

fn strip_inline_comment(s: &str) -> &str {
    // Strip trailing `// ...` comments outside quotes (simple heuristic).
    let mut in_single = false;
    let mut in_double = false;
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            i += 2;
            continue;
        }
        if b == b'"' && !in_single {
            in_double = !in_double;
        } else if b == b'\'' && !in_double {
            in_single = !in_single;
        } else if !in_single && !in_double && b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            return &s[..i];
        }
        i += 1;
    }
    s
}

fn should_mask_rule_snippet(rule_id: &str, category: Category) -> bool {
    if category == Category::Secrets {
        return true;
    }
    let lower = rule_id.to_ascii_lowercase();
    lower.contains("hardcoded-key")
        || lower.contains("static-iv")
        || lower.contains("secret")
        || lower.contains("password")
        || lower.contains("token")
        || lower.contains("api-key")
}

/// Masks quoted secret literals and raw byte-array initializers inside code snippets
/// so raw keys/IVs never appear verbatim in JSON, SARIF, or HTML reports.
pub fn mask_snippet_secrets(snippet: &str) -> String {
    static QUOTED_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static BYTES_RE: OnceLock<Option<Regex>> = OnceLock::new();
    let after_quoted = if let Some(re) = QUOTED_RE
        .get_or_init(|| Regex::new(r#""([^"\\]{6,})""#).ok())
        .as_ref()
    {
        re.replace_all(snippet, |caps: &regex::Captures<'_>| {
            let val = &caps[1];
            // Preserve short cipher/algorithm labels like "AES/GCM/NoPadding".
            if matches!(
                val,
                "AES/GCM/NoPadding"
                    | "AES/CBC/PKCS5Padding"
                    | "AES/ECB/PKCS5Padding"
                    | "AndroidKeyStore"
                    | "PBKDF2WithHmacSHA256"
            ) {
                return format!("\"{val}\"");
            }
            let chars: Vec<char> = val.chars().collect();
            let len = chars.len();
            let prefix: String = chars.iter().take(2).collect();
            format!("\"{prefix}**** (len={len})\"")
        })
        .into_owned()
    } else {
        snippet.to_string()
    };

    if let Some(re) = BYTES_RE
        .get_or_init(|| {
            Regex::new(r#"(?s)(new\s+byte\s*\[\s*\]\s*\{|byteArrayOf\s*\()[^})]{6,}([})])"#).ok()
        })
        .as_ref()
    {
        re.replace_all(&after_quoted, |caps: &regex::Captures<'_>| {
            format!("{}/* redacted bytes */{}", &caps[1], &caps[2])
        })
        .into_owned()
    } else {
        after_quoted
    }
}

fn rule_matches_language(rule: &CompiledRule, norm_lang: &str) -> bool {
    rule.languages.is_empty() || rule.languages.iter().any(|l| l == norm_lang)
}

fn scan_with_single_rule(
    rule: &CompiledRule,
    content: &str,
    norm_path: &str,
    norm_lang: &str,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut seen_lines = BTreeSet::new();

    for m in rule.regex.find_iter(content) {
        let (start_line, end_line, span_text) = expand_to_full_lines(content, m.start(), m.end());

        // Scope negative_pattern to the matched expression (stripping trailing line comments)
        // so an unrelated comment or second statement on the same line cannot suppress a hit.
        if let Some(neg) = &rule.negative_regex {
            let line_start = content[..m.start()].rfind('\n').map(|i| i + 1).unwrap_or(0);
            let line_end = m.start()
                + content[m.start()..]
                    .find('\n')
                    .unwrap_or(content.len() - m.start());
            let expr_slice = strip_inline_comment(&content[line_start..line_end]);
            if neg.is_match(expr_slice) {
                continue;
            }
        }

        // SQL injection: require a non-literal expression concatenated into the query.
        if rule.def.id == "android-content-provider-sqli" && !sqli_has_external_concat(span_text) {
            continue;
        }

        if !seen_lines.insert(start_line) {
            continue;
        }

        // Weak random / weak hash: raise severity only when security context is nearby.
        let effective_severity =
            adjust_severity_for_context(&rule.def.id, rule.def.severity, content, start_line);

        let line_range = LineRange::new(start_line, end_line);
        let raw_snippet = truncate_snippet(span_text.trim());
        let snippet = if should_mask_rule_snippet(&rule.def.id, rule.def.category) {
            mask_snippet_secrets(&raw_snippet)
        } else {
            raw_snippet
        };
        let symbol = extract_symbol_from_path(norm_path);
        let id = compute_finding_id(&rule.def.id, norm_path, Some(line_range), &symbol);

        let code_fix = match (&rule.def.before, &rule.def.after) {
            (Some(before), Some(after)) => Some(CodeSnippetFix {
                language: norm_lang.to_string(),
                before: before.clone(),
                after: after.clone(),
            }),
            (Some(before), None) => Some(CodeSnippetFix {
                language: norm_lang.to_string(),
                before: before.clone(),
                after: String::new(),
            }),
            (None, Some(after)) => Some(CodeSnippetFix {
                language: norm_lang.to_string(),
                before: String::new(),
                after: after.clone(),
            }),
            (None, None) => None,
        };

        let mut tags = rule.def.tags.clone();
        tags.push(STARCY_RULES_TOOL_NAME.to_string());
        tags.sort();
        tags.dedup();

        let summary = if rule.def.summary.trim().is_empty() {
            format!("Rule `{}` matched in `{norm_path}`.", rule.def.id)
        } else {
            rule.def.summary.clone()
        };

        let impact = if rule.def.impact.trim().is_empty() {
            "Review matched code for potential security exposure.".to_string()
        } else {
            rule.def.impact.clone()
        };

        let remediation_summary = if rule.def.remediation_summary.trim().is_empty() {
            "Update the matched code to follow Android security best practices.".to_string()
        } else {
            rule.def.remediation_summary.clone()
        };

        findings.push(Finding {
            id,
            rule_id: rule.def.id.clone(),
            title: format!("{} ({symbol}:{start_line})", rule.def.title),
            category: rule.def.category,
            severity: effective_severity,
            confidence: rule.def.confidence,
            summary,
            impact,
            evidence: vec![Evidence {
                file: norm_path.to_string(),
                line_range: Some(line_range),
                snippet,
                tool: STARCY_RULES_TOOL_NAME.to_string(),
                jadx_link: None,
                symbol: Some(symbol),
            }],
            remediation: Remediation {
                summary: remediation_summary,
                severity_justification: format!(
                    "{:?} severity rule match from {STARCY_RULES_TOOL_NAME}.",
                    effective_severity
                ),
                code_fix,
                effort: rule.def.effort.clone(),
                references: rule.def.references.clone(),
            },
            standards: Standards {
                masvs: rule.def.masvs.clone(),
                mastg: rule.def.mastg.clone(),
                cwe: rule.def.cwe.clone(),
                cvss_score: None,
                cvss_vector: None,
            },
            cves: Vec::new(),
            reachability: Reachability::default(),
            sources: vec![STARCY_RULES_TOOL_NAME.to_string()],
            tags,
            occurrences: Vec::new(),
            origin: Default::default(),
            origin_reason: String::new(),
        });
    }

    findings
}

fn sqli_has_external_concat(span_text: &str) -> bool {
    // Reject pure literal concatenation like: rawQuery("SELECT * FROM " + "users", null)
    // Require an identifier/variable/call after `+` before the next comma/paren.
    let mut after_plus = false;
    for part in span_text.split('+').skip(1) {
        let trimmed = part.trim_start();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(first) = trimmed.chars().next() {
            if first == '"' || first == '\'' {
                continue;
            }
            if first.is_ascii_alphabetic() || first == '_' || first == '(' {
                after_plus = true;
                break;
            }
        }
    }
    after_plus
}

fn adjust_severity_for_context(
    rule_id: &str,
    default_severity: Severity,
    content: &str,
    start_line: u32,
) -> Severity {
    if rule_id != "android-insecure-random" && rule_id != "android-weak-crypto-hash" {
        return default_severity;
    }
    let idx = start_line.saturating_sub(1) as usize;
    let lo = idx.saturating_sub(3);
    let hi = idx.saturating_add(4);
    let window: String = content
        .lines()
        .skip(lo)
        .take(hi.saturating_sub(lo))
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    let has_security_ctx = [
        "auth",
        "token",
        "key",
        "password",
        "passwd",
        "secret",
        "crypto",
        "cipher",
        "session",
        "nonce",
        "salt",
        "otp",
        "sign",
        "hmac",
        "cert",
        "encrypt",
        "decrypt",
        "credential",
    ]
    .iter()
    .any(|kw| window.contains(kw));
    if has_security_ctx {
        if rule_id == "android-insecure-random" {
            Severity::High
        } else {
            Severity::Medium
        }
    } else {
        Severity::Low
    }
}

fn expand_to_full_lines(content: &str, match_start: usize, match_end: usize) -> (u32, u32, &str) {
    let safe_start = match_start.min(content.len());
    let safe_end = match_end.min(content.len());

    let line_start = content[..safe_start].rfind('\n').map_or(0, |idx| idx + 1);
    let line_end = content[safe_end..]
        .find('\n')
        .map_or(content.len(), |idx| safe_end + idx);

    let start_line = content[..line_start]
        .bytes()
        .filter(|&b| b == b'\n')
        .count() as u32
        + 1;
    let span = &content[line_start..line_end];
    let newlines_in_span = span.bytes().filter(|&b| b == b'\n').count() as u32;
    let end_line = start_line + newlines_in_span;

    (start_line, end_line, span)
}

fn truncate_snippet(text: &str) -> String {
    let single_line = text.replace('\r', "");
    if single_line.chars().count() <= MAX_SNIPPET_LEN {
        return single_line;
    }
    let truncated: String = single_line.chars().take(MAX_SNIPPET_LEN).collect();
    format!("{truncated}...")
}

fn extract_symbol_from_path(norm_path: &str) -> String {
    Path::new(norm_path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(norm_path)
        .to_string()
}

fn classify_fixture_path(
    path: &Path,
    rules_dir: &Path,
    known_ids: &BTreeSet<String>,
    stem_to_ids: &[(String, String)],
) -> Option<(String, bool)> {
    let rel = path.strip_prefix(rules_dir).ok()?;
    let components: Vec<String> = rel
        .components()
        .filter_map(|c| c.as_os_str().to_str().map(str::to_string))
        .collect();
    let file_stem = path.file_stem()?.to_str()?;

    // Case 1: fixtures/<rule_id>/pos|neg/* or fixtures/<rule_id>/positive.*|negative.*
    if let Some(pos) = components
        .iter()
        .position(|c| c.eq_ignore_ascii_case("fixtures"))
    {
        let after = &components[pos + 1..];
        if after.len() >= 2 {
            let candidate_id = &after[0];
            if known_ids.contains(candidate_id) {
                if after.len() >= 3 {
                    let kind = after[1].to_ascii_lowercase();
                    if kind == "pos" || kind == "positive" {
                        return Some((candidate_id.clone(), true));
                    }
                    if kind == "neg" || kind == "negative" {
                        return Some((candidate_id.clone(), false));
                    }
                }
                if let Some(expected) = detect_expected_from_stem(file_stem) {
                    return Some((candidate_id.clone(), expected));
                }
            }
        }
        // Case 2: fixtures/<rule_id>_positive.* or <rule_id>.negative.*
        if let Some((prefix, expected)) = split_fixture_prefix_and_kind(file_stem) {
            if known_ids.contains(prefix) {
                return Some((prefix.to_string(), expected));
            }
            if let Some((_, rule_id)) = stem_to_ids.iter().find(|(s, _)| s == prefix) {
                return Some((rule_id.clone(), expected));
            }
        }
        return None;
    }

    // Case 3: sibling fixture <rule_stem>.positive.* / <rule_stem>.negative.*
    if let Some((prefix, expected)) = split_fixture_prefix_and_kind(file_stem) {
        if known_ids.contains(prefix) {
            return Some((prefix.to_string(), expected));
        }
        if let Some((_, rule_id)) = stem_to_ids.iter().find(|(s, _)| s == prefix) {
            return Some((rule_id.clone(), expected));
        }
    }

    None
}

fn detect_expected_from_stem(stem: &str) -> Option<bool> {
    let lower = stem.to_ascii_lowercase();
    if lower == "positive"
        || lower == "pos"
        || lower.starts_with("positive_")
        || lower.starts_with("pos_")
        || lower.ends_with("_positive")
        || lower.ends_with("_pos")
        || lower.ends_with(".positive")
        || lower.ends_with(".pos")
    {
        Some(true)
    } else if lower == "negative"
        || lower == "neg"
        || lower.starts_with("negative_")
        || lower.starts_with("neg_")
        || lower.ends_with("_negative")
        || lower.ends_with("_neg")
        || lower.ends_with(".negative")
        || lower.ends_with(".neg")
    {
        Some(false)
    } else {
        None
    }
}

fn split_fixture_prefix_and_kind(stem: &str) -> Option<(&str, bool)> {
    for suffix in ["_positive", ".positive", "_pos", ".pos"] {
        if let Some(prefix) = strip_suffix_ignore_case(stem, suffix) {
            return Some((prefix, true));
        }
    }
    for suffix in ["_negative", ".negative", "_neg", ".neg"] {
        if let Some(prefix) = strip_suffix_ignore_case(stem, suffix) {
            return Some((prefix, false));
        }
    }
    None
}

fn strip_suffix_ignore_case<'a>(s: &'a str, suffix: &str) -> Option<&'a str> {
    let len = suffix.len();
    if s.len() <= len {
        return None;
    }
    let tail = s.get(s.len() - len..)?;
    if tail.eq_ignore_ascii_case(suffix) {
        s.get(..s.len() - len)
    } else {
        None
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    const SAMPLE_RULE_YAML: &str = r#"
id: starcy.pending_intent.mutable
title: Mutable PendingIntent detected
category: components
severity: high
confidence: high
languages: [java, kotlin]
pattern: 'PendingIntent\.(getActivity|getService|getBroadcast)\s*\('
negative_pattern: 'FLAG_IMMUTABLE'
summary: PendingIntent created without FLAG_IMMUTABLE.
impact: Malicious apps may mutate the underlying Intent.
masvs: [MASVS-PLATFORM-1]
mastg: [MASTG-TEST-0029]
cwe: [CWE-927]
remediation_summary: Always pass PendingIntent.FLAG_IMMUTABLE unless mutability is strictly required.
before: |
  PendingIntent.getActivity(ctx, 0, intent, PendingIntent.FLAG_UPDATE_CURRENT);
after: |
  PendingIntent.getActivity(ctx, 0, intent, PendingIntent.FLAG_IMMUTABLE);
"#;

    #[test]
    fn rule_matches_positive_and_suppresses_negative_pattern() {
        let engine = RulesEngine::from_yaml_str(SAMPLE_RULE_YAML, "pending_intent.yaml")
            .expect("rule compiles");
        assert_eq!(engine.rule_count(), 1);

        let vuln = r#"
public class MainActivity {
    void build(Context ctx, Intent intent) {
        PendingIntent pi = PendingIntent.getActivity(ctx, 0, intent, PendingIntent.FLAG_UPDATE_CURRENT);
    }
}
"#;
        let findings = engine.scan_content(vuln, "src/MainActivity.java", "java");
        assert_eq!(findings.len(), 1);
        let f = &findings[0];
        assert_eq!(f.rule_id, "starcy.pending_intent.mutable");
        assert_eq!(f.category, Category::Components);
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.evidence[0].tool, STARCY_RULES_TOOL_NAME);
        assert_eq!(f.evidence[0].file, "src/MainActivity.java");
        assert_eq!(f.evidence[0].line_range, Some(LineRange::single(4)));
        assert!(f.remediation.code_fix.is_some());
        let fix = f.remediation.code_fix.as_ref().expect("code fix");
        assert!(fix.after.contains("FLAG_IMMUTABLE"));

        let safe = r#"
public class SafeActivity {
    void build(Context ctx, Intent intent) {
        PendingIntent pi = PendingIntent.getActivity(ctx, 0, intent, PendingIntent.FLAG_IMMUTABLE);
    }
}
"#;
        let safe_findings = engine.scan_content(safe, "src/SafeActivity.java", "java");
        assert!(safe_findings.is_empty());

        // Unsupported language should not match
        let xml_findings = engine.scan_content(vuln, "AndroidManifest.xml", "xml");
        assert!(xml_findings.is_empty());
    }

    #[test]
    fn fixture_runner_handles_positive_and_negative_fixtures() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let rules_dir = tmp.path();
        std::fs::write(rules_dir.join("pending_intent.yaml"), SAMPLE_RULE_YAML)
            .expect("write rule");

        let fix_dir = rules_dir
            .join("fixtures")
            .join("starcy.pending_intent.mutable");
        std::fs::create_dir_all(&fix_dir).expect("mkdir");
        std::fs::write(
            fix_dir.join("positive.java"),
            "PendingIntent.getActivity(ctx, 0, intent, 0);\n",
        )
        .expect("write pos");
        std::fs::write(
            fix_dir.join("negative.java"),
            "PendingIntent.getActivity(ctx, 0, intent, PendingIntent.FLAG_IMMUTABLE);\n",
        )
        .expect("write neg");

        let report = test_rules_fixtures(rules_dir).expect("fixture runner");
        assert_eq!(report.total_rules, 1);
        assert_eq!(report.total_fixtures, 2);
        assert_eq!(report.passed, 2);
        assert_eq!(report.failed, 0);
        assert!(report.all_passed());
    }

    #[test]
    fn summaries_and_missing_dir() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let missing = tmp.path().join("nope");
        let empty = RulesEngine::from_dir(&missing).expect("empty engine");
        assert_eq!(empty.rule_count(), 0);
        assert!(empty.summaries().is_empty());

        let engine =
            RulesEngine::from_yaml_str(SAMPLE_RULE_YAML, "pending_intent.yaml").expect("compile");
        let summaries = engine.summaries();
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].id, "starcy.pending_intent.mutable");
        assert!(summaries[0].has_negative_pattern);
        assert_eq!(summaries[0].cwe, vec!["CWE-927".to_string()]);
    }

    #[test]
    fn android_rules_yaml_and_all_fixtures_pass() {
        let rules_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../rules/starcy");
        let report = test_rules_fixtures(&rules_dir).expect("run android rule fixtures");
        let failures: Vec<&FixtureResult> = report.results.iter().filter(|r| !r.passed).collect();
        assert_eq!(
            report.total_rules, 30,
            "expected 30 rules from android_rules.yaml"
        );
        assert_eq!(
            report.total_fixtures, 52,
            "expected 52 fixtures from fixtures/fixtures.yaml"
        );
        assert!(
            failures.is_empty(),
            "expected all fixtures to pass, got failures: {failures:#?}"
        );
        assert_eq!(report.passed, 52);
        assert_eq!(report.failed, 0);
    }
}
