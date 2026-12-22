//! In-process YARA-X scanner for native libraries, DEX, and extracted assets.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use starcy_model::{
    compute_finding_id, Category, Confidence, Evidence, Finding, Reachability, Remediation,
    Severity, Standards,
};
use walkdir::WalkDir;

use crate::error::NativeError;

/// Tool identifier stored in `Finding.sources` and `Evidence.tool`.
pub const YARA_TOOL_NAME: &str = "yara-x";

/// Default maximum file size scanned per file (64 MiB) to bound memory usage.
pub const DEFAULT_MAX_SCAN_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum length of the safe/masked snippet stored in `Evidence.snippet`.
const MAX_SNIPPET_LEN: usize = 80;

/// Metadata about a single YARA-X rule match.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct YaraMatch {
    /// Rule identifier.
    pub rule_name: String,
    /// Rule namespace (usually source filename stem).
    pub namespace: String,
    /// Relative path of the matched file.
    pub file: String,
    /// Rule tags attached in the YARA definition.
    pub tags: Vec<String>,
    /// Safe, sanitized snippet from the first matching pattern.
    pub snippet: String,
}

/// Compiled in-process YARA-X rule set.
pub struct YaraScanner {
    rules: yara_x::Rules,
    rule_count: usize,
}

impl YaraScanner {
    /// Compiles all `*.yar` / `*.yara` files found under `rules_dir`.
    ///
    /// Returns `Ok(None)` gracefully if `rules_dir` does not exist or contains no rule files.
    pub fn from_dir(rules_dir: &Path) -> Result<Option<Self>, NativeError> {
        if !rules_dir.exists() || !rules_dir.is_dir() {
            tracing::debug!(
                path = %rules_dir.display(),
                "YARA rules directory missing; skipping in-process YARA scan"
            );
            return Ok(None);
        }

        let mut rule_files: Vec<PathBuf> = Vec::new();
        for entry in WalkDir::new(rules_dir).follow_links(false).into_iter() {
            let entry = entry?;
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path();
            let is_yara = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|ext| {
                    ext.eq_ignore_ascii_case("yar") || ext.eq_ignore_ascii_case("yara")
                });
            if is_yara {
                rule_files.push(path.to_path_buf());
            }
        }

        rule_files.sort();
        if rule_files.is_empty() {
            tracing::debug!(
                path = %rules_dir.display(),
                "no .yar/.yara files found; skipping in-process YARA scan"
            );
            return Ok(None);
        }

        let mut compiler = yara_x::Compiler::new();
        for path in &rule_files {
            let source = std::fs::read_to_string(path).map_err(|source| NativeError::Io {
                path: path.clone(),
                source,
            })?;
            compiler
                .add_source(source.as_str())
                .map_err(|err| NativeError::YaraCompile {
                    path: path.clone(),
                    message: err.to_string(),
                })?;
        }

        let rules = compiler.build();
        Ok(Some(Self {
            rules,
            rule_count: rule_files.len(),
        }))
    }

    /// Compiles an inline YARA rule string (useful for tests or embedded rules).
    pub fn from_source(source: &str, origin: &str) -> Result<Self, NativeError> {
        let mut compiler = yara_x::Compiler::new();
        compiler
            .add_source(source)
            .map_err(|err| NativeError::YaraCompile {
                path: PathBuf::from(origin),
                message: err.to_string(),
            })?;
        Ok(Self {
            rules: compiler.build(),
            rule_count: 1,
        })
    }

    /// Number of rule files (or inline sources) compiled into this scanner.
    pub fn rule_count(&self) -> usize {
        self.rule_count
    }

    /// Scans raw bytes and returns matching `Finding`s.
    pub fn scan_bytes(&self, bytes: &[u8], rel_path: &str) -> Result<Vec<Finding>, NativeError> {
        let norm_path = rel_path.replace('\\', "/");
        let mut scanner = yara_x::Scanner::new(&self.rules);
        let results = scanner.scan(bytes).map_err(|err| NativeError::YaraScan {
            path: PathBuf::from(&norm_path),
            message: err.to_string(),
        })?;

        let mut findings = Vec::new();
        for rule in results.matching_rules() {
            let rule_name = rule.identifier().to_string();
            let namespace = rule.namespace().to_string();
            let tags: Vec<String> = rule.tags().map(|t| t.identifier().to_string()).collect();
            let meta_is_secret = rule.metadata().any(|(key, value)| {
                key.eq_ignore_ascii_case("category")
                    && matches!(
                        value,
                        yara_x::MetaValue::String(s) if s.eq_ignore_ascii_case("secret")
                    )
            });
            let tag_is_secret = tags.iter().any(|t| {
                let lower = t.to_ascii_lowercase();
                lower.contains("secret") || lower.contains("credential") || lower.contains("token")
            });
            let is_secret = tag_is_secret || meta_is_secret;

            let snippet = extract_safe_snippet(bytes, &rule, is_secret);
            let ymatch = YaraMatch {
                rule_name,
                namespace,
                file: norm_path.clone(),
                tags,
                snippet,
            };
            findings.push(match_to_finding(ymatch, is_secret));
        }

        findings.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(findings)
    }

    /// Scans a single file on disk (skipping files larger than [`DEFAULT_MAX_SCAN_FILE_BYTES`]).
    pub fn scan_file(&self, path: &Path, rel_path: &str) -> Result<Vec<Finding>, NativeError> {
        let meta = std::fs::metadata(path).map_err(|source| NativeError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        if meta.len() > DEFAULT_MAX_SCAN_FILE_BYTES {
            tracing::debug!(
                path = %path.display(),
                size = meta.len(),
                "skipping oversized file during YARA scan"
            );
            return Ok(Vec::new());
        }
        let bytes = std::fs::read(path).map_err(|source| NativeError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        self.scan_bytes(&bytes, rel_path)
    }

    /// Recursively scans all regular files under `target_dir` in deterministic path order.
    pub fn scan_dir(
        &self,
        target_dir: &Path,
        base_dir: &Path,
    ) -> Result<Vec<Finding>, NativeError> {
        if !target_dir.exists() || !target_dir.is_dir() {
            return Ok(Vec::new());
        }

        let mut files: Vec<PathBuf> = Vec::new();
        for entry in WalkDir::new(target_dir).follow_links(false).into_iter() {
            let entry = entry?;
            if entry.file_type().is_file() {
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
            let mut f = self.scan_file(&path, &rel)?;
            all_findings.append(&mut f);
        }
        all_findings.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(all_findings)
    }
}

/// Convenience wrapper that compiles rules from `rules_dir` and scans `target_dir`.
///
/// Returns `Ok(Vec::new())` gracefully if `rules_dir` is missing or empty.
pub fn scan_dir_with_rules(
    target_dir: &Path,
    rules_dir: &Path,
) -> Result<Vec<Finding>, NativeError> {
    let Some(scanner) = YaraScanner::from_dir(rules_dir)? else {
        return Ok(Vec::new());
    };
    scanner.scan_dir(target_dir, target_dir)
}

fn extract_safe_snippet(data: &[u8], rule: &yara_x::Rule<'_, '_>, mask_match: bool) -> String {
    for pattern in rule.patterns() {
        let pat_id = pattern.identifier().to_string();
        if let Some(m) = pattern.matches().next() {
            let range = m.range();
            let slice = data.get(range.start..range.end).unwrap_or(&[]);
            let rendered = sanitize_bytes(slice, mask_match);
            return format!("{pat_id} at offset 0x{:x}: {rendered}", range.start);
        }
    }
    format!("matched rule {}", rule.identifier())
}

fn sanitize_bytes(slice: &[u8], mask_match: bool) -> String {
    let capped = &slice[..slice.len().min(MAX_SNIPPET_LEN)];
    let printable: String = capped
        .iter()
        .map(|&b| {
            if (0x20..=0x7e).contains(&b) {
                b as char
            } else {
                '.'
            }
        })
        .collect();

    let formatted = if mask_match {
        mask_sensitive_preview(&printable)
    } else {
        printable
    };

    if slice.len() > MAX_SNIPPET_LEN {
        format!("{formatted}...")
    } else {
        formatted
    }
}

fn mask_sensitive_preview(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    if chars.len() <= 6 {
        return "***".to_string();
    }
    let head: String = chars[..3].iter().collect();
    let tail: String = chars[chars.len() - 3..].iter().collect();
    format!("{head}***{tail}")
}

fn match_to_finding(ymatch: YaraMatch, is_secret: bool) -> Finding {
    let is_anti_tamper = ymatch.tags.iter().any(|t| {
        let lower = t.to_ascii_lowercase();
        lower.contains("anti")
            || lower.contains("packer")
            || lower.contains("tamper")
            || lower.contains("frida")
            || lower.contains("root")
    });

    let (category, severity, kind_label) = if is_secret {
        (Category::Secrets, Severity::High, "Hardcoded secret")
    } else if is_anti_tamper {
        (Category::Native, Severity::Medium, "Anti-tamper / packer")
    } else {
        (Category::Malware, Severity::High, "Malware / YARA")
    };

    let rule_id = format!("yara.{}", ymatch.rule_name);
    let id = compute_finding_id(&rule_id, &ymatch.file, None, &ymatch.rule_name);
    let mut tags = vec!["yara".to_string()];
    tags.extend(ymatch.tags.iter().cloned());
    tags.sort();
    tags.dedup();

    Finding {
        id,
        rule_id,
        title: format!("{kind_label} signature match: {} in {}", ymatch.rule_name, ymatch.file),
        category,
        severity,
        confidence: Confidence::High,
        summary: format!(
            "In-process YARA-X rule `{}` matched `{}`.",
            ymatch.rule_name, ymatch.file
        ),
        impact: if is_secret {
            "Matched artifact contains potential hardcoded secrets, credentials, or tokens that could allow unauthorized access if exposed.".to_string()
        } else if is_anti_tamper {
            "Matched artifact contains anti-tampering, packing, or runtime-protection indicators that may hinder analysis or hide behavior.".to_string()
        } else {
            "Matched artifact contains byte patterns associated with potentially malicious or suspicious functionality.".to_string()
        },
        evidence: vec![Evidence {
            file: ymatch.file,
            line_range: None,
            snippet: ymatch.snippet,
            tool: YARA_TOOL_NAME.to_string(),
            jadx_link: None,
            symbol: Some(ymatch.rule_name),
        }],
        remediation: Remediation {
            summary: "Inspect the matched file and offset to confirm whether the indicator is benign (e.g., an approved SDK) or unwanted code.".to_string(),
            severity_justification: format!("{severity:?} signature match from YARA-X."),
            code_fix: None,
            effort: "medium".to_string(),
            references: Vec::new(),
        },
        standards: Standards {
            masvs: if is_secret {
                vec!["MASVS-STORAGE-1".to_string()]
            } else if is_anti_tamper {
                vec!["MASVS-RESILIENCE-1".to_string()]
            } else {
                vec!["MASVS-CODE-4".to_string()]
            },
            mastg: Vec::new(),
            cwe: if is_secret {
                vec!["CWE-798".to_string()]
            } else if is_anti_tamper {
                Vec::new()
            } else {
                vec!["CWE-506".to_string()]
            },
            cvss_score: None,
            cvss_vector: None,
        },
        cves: Vec::new(),
        reachability: Reachability::default(),
        sources: vec![YARA_TOOL_NAME.to_string()],
        tags,
        occurrences: Vec::new(),
        origin: Default::default(),
        origin_reason: String::new(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn inline_rule_positive_and_negative_matches() {
        let rule = r#"
rule TestSuspiciousPayload : malware {
    strings:
        $a = "STARCY_TEST_MARKER_99"
    condition:
        $a
}
"#;
        let scanner = YaraScanner::from_source(rule, "inline.yar").expect("valid rule");
        assert_eq!(scanner.rule_count(), 1);

        let pos = scanner
            .scan_bytes(b"prefix STARCY_TEST_MARKER_99 suffix", "assets/payload.bin")
            .expect("scan ok");
        assert_eq!(pos.len(), 1);
        assert_eq!(pos[0].rule_id, "yara.TestSuspiciousPayload");
        assert_eq!(pos[0].category, Category::Malware);
        assert_eq!(pos[0].evidence[0].file, "assets/payload.bin");
        assert!(pos[0].evidence[0].snippet.contains("STARCY_TEST_MARKER_99"));

        let neg = scanner
            .scan_bytes(b"completely benign bytes", "assets/clean.bin")
            .expect("scan ok");
        assert!(neg.is_empty());
    }

    #[test]
    fn secret_tagged_rule_masks_matched_snippet() {
        let rule = r#"
rule TestSecretLeak : secret {
    strings:
        $s = "SUPER_SECRET_TOKEN_VALUE_12345"
    condition:
        $s
}
"#;
        let scanner = YaraScanner::from_source(rule, "secret.yar").expect("valid rule");
        let findings = scanner
            .scan_bytes(b"key=SUPER_SECRET_TOKEN_VALUE_12345", "res/config.txt")
            .expect("scan ok");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].category, Category::Secrets);
        let snippet = &findings[0].evidence[0].snippet;
        assert!(!snippet.contains("SUPER_SECRET_TOKEN_VALUE_12345"));
        assert!(snippet.contains("***"));
    }

    #[test]
    fn secret_metadata_category_masks_and_categorizes_as_secrets() {
        let rule = r#"
rule TestSecretMeta {
    meta:
        category = "Secret"
    strings:
        $s = "ANOTHER_PRIVATE_KEY_987654321"
    condition:
        $s
}
"#;
        let scanner = YaraScanner::from_source(rule, "secret_meta.yar").expect("valid rule");
        let findings = scanner
            .scan_bytes(b"val=ANOTHER_PRIVATE_KEY_987654321", "assets/app.conf")
            .expect("scan ok");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].category, Category::Secrets);
        let snippet = &findings[0].evidence[0].snippet;
        assert!(!snippet.contains("ANOTHER_PRIVATE_KEY_987654321"));
        assert!(snippet.contains("***"));
    }

    #[test]
    fn anti_tamper_tag_emits_native_category() {
        let rule = r#"
rule TestAntiFrida : anti_tamper {
    strings:
        $f = "frida-agent"
    condition:
        $f
}
"#;
        let scanner = YaraScanner::from_source(rule, "anti.yar").expect("valid rule");
        let findings = scanner
            .scan_bytes(
                b"check /data/local/tmp/frida-agent",
                "lib/arm64-v8a/libguard.so",
            )
            .expect("scan ok");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].category, Category::Native);
        assert_eq!(findings[0].severity, Severity::Medium);
    }

    #[test]
    fn missing_rules_dir_skips_gracefully() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let missing = tmp.path().join("does-not-exist");
        let scanner = YaraScanner::from_dir(&missing).expect("should not error");
        assert!(scanner.is_none());

        let findings = scan_dir_with_rules(tmp.path(), &missing).expect("should not error");
        assert!(findings.is_empty());
    }

    #[test]
    fn scan_dir_loads_rules_and_scans_files() {
        let rules_dir = tempfile::tempdir().expect("rules dir");
        let target_dir = tempfile::tempdir().expect("target dir");

        std::fs::write(
            rules_dir.path().join("sample.yar"),
            r#"
rule SampleHit {
    strings:
        $m = "NEEDLE_IN_HAYSTACK"
    condition:
        $m
}
"#,
        )
        .expect("write rule");
        std::fs::write(
            target_dir.path().join("hit.bin"),
            b"abc NEEDLE_IN_HAYSTACK xyz",
        )
        .expect("write hit");
        std::fs::write(target_dir.path().join("miss.bin"), b"nothing here").expect("write miss");

        let findings = scan_dir_with_rules(target_dir.path(), rules_dir.path()).expect("scan ok");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].evidence[0].file, "hit.bin");
    }
}
