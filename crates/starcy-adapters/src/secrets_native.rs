//! Pure-Rust fallback and complement scanner for secrets and network endpoints
//! over extracted Android text, resources, assets, and decompiled sources.
//!
//! Raw secret values are always masked immediately upon detection and are never
//! stored in [`SecretFinding`], [`Finding`], or log output.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use regex::Regex;
use serde::Deserialize;
use starcy_model::{
    compute_finding_id, Category, Confidence, EndpointKind, Evidence, Finding, LineRange,
    NetworkEndpoint, Reachability, Remediation, SecretFinding, Severity, Standards,
    SuppressedFinding,
};

use crate::adapter::AdapterError;

/// Default maximum size per scanned text file (2 MiB).
pub const DEFAULT_MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;

/// Default maximum size per scanned native `.so` binary (128 MiB).
pub const DEFAULT_MAX_SO_BYTES: u64 = 128 * 1024 * 1024;

/// Default maximum number of files scanned per directory walk.
pub const DEFAULT_MAX_FILES: usize = 20_000;

/// Minimum length for extracted printable binary strings.
const DEFAULT_MIN_BINARY_STRING_LEN: usize = 6;

/// Upper bounds to prevent huge `.so` files from exhausting memory.
const MAX_EXTRACTED_STRINGS: usize = 200_000;
const MAX_EXTRACTED_BYTES: usize = 64 * 1024 * 1024;

/// Combined output produced by the native secret and endpoint scanner.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NativeScanResult {
    /// Masked secret candidates.
    pub secrets: Vec<SecretFinding>,
    /// Extracted HTTP/HTTPS/WS/WSS endpoints.
    pub endpoints: Vec<NetworkEndpoint>,
}

struct SecretRule {
    rule_id: &'static str,
    description: &'static str,
    pattern: Regex,
    /// Capture group index holding the raw secret value (0 = full match).
    value_group: usize,
}

fn secret_rules() -> &'static [SecretRule] {
    static RULES: OnceLock<Vec<SecretRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        let specs: [(&str, &str, &str, usize); 8] = [
            (
                "aws-access-key-id",
                "AWS Access Key ID",
                r"\b(AKIA[0-9A-Z]{16})\b",
                1,
            ),
            (
                "private-key-pem",
                "PEM Private Key Header",
                r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----)",
                1,
            ),
            (
                "google-api-key",
                "Google API Key",
                r"\b(AIza[0-9A-Za-z\-_]{35})\b",
                1,
            ),
            (
                "github-pat",
                "GitHub Personal Access Token",
                r"\b(gh[pousr]_[0-9A-Za-z]{36,})\b",
                1,
            ),
            (
                "slack-token",
                "Slack API Token",
                r"\b(xox[baprs]-[0-9A-Za-z\-]{10,})\b",
                1,
            ),
            (
                "jwt-token",
                "Hardcoded JSON Web Token (JWT)",
                r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b",
                1,
            ),
            (
                "stripe-live-key",
                "Stripe Live Secret Key",
                r"\b(sk_live_[0-9A-Za-z]{24,})\b",
                1,
            ),
            (
                "hardcoded-credential",
                "Hardcoded Credential Assignment",
                r#"(?i)(?:password|passwd|secret_key|api_secret|client_secret)\s*[:=]\s*["']([^"'\s]{8,})["']"#,
                1,
            ),
        ];

        specs
            .into_iter()
            .filter_map(|(rule_id, description, expr, value_group)| {
                Regex::new(expr).ok().map(|pattern| SecretRule {
                    rule_id,
                    description,
                    pattern,
                    value_group,
                })
            })
            .collect()
    })
}

fn url_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)\b((?:https?|wss?|ftp)://[^\s"'<>\\)\]]{4,})"#).ok())
        .as_ref()
}

/// Masks a raw secret value so that the full secret is never emitted into
/// findings, reports, or logs.
pub fn mask_secret(raw: &str) -> String {
    let trimmed = raw.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    let len = chars.len();
    if len <= 4 {
        "****".to_string()
    } else if len <= 10 {
        let prefix: String = chars.iter().take(2).collect();
        format!("{prefix}**** (len={len})")
    } else {
        let prefix: String = chars.iter().take(4).collect();
        let suffix: String = chars.iter().skip(len.saturating_sub(2)).copied().collect();
        format!("{prefix}****{suffix} (len={len})")
    }
}

/// Computes Shannon entropy scaled by 100 (e.g., `450` represents `4.50` bits/char).
pub fn shannon_entropy_x100(value: &str) -> u32 {
    if value.is_empty() {
        return 0;
    }
    let mut counts = std::collections::BTreeMap::<char, usize>::new();
    let mut total = 0usize;
    for ch in value.chars() {
        *counts.entry(ch).or_insert(0) += 1;
        total += 1;
    }
    let total_f = total as f64;
    let mut entropy = 0.0f64;
    for count in counts.into_values() {
        let p = (count as f64) / total_f;
        if p > 0.0 {
            entropy -= p * p.log2();
        }
    }
    (entropy * 100.0).round().max(0.0) as u32
}

/// Parses a raw URL string into a [`NetworkEndpoint`], skipping standard XML
/// schema/namespace URIs that are not runtime endpoints.
pub fn parse_endpoint_url(
    raw: &str,
    file: &str,
    line: Option<u32>,
    source: &str,
) -> Option<NetworkEndpoint> {
    let cleaned = raw
        .trim()
        .trim_end_matches(['.', ',', ';', ':', ')', ']', '}']);
    let (scheme_raw, rest) = cleaned.split_once("://")?;
    let scheme = scheme_raw.to_ascii_lowercase();
    if !matches!(scheme.as_str(), "http" | "https" | "ws" | "wss" | "ftp") {
        return None;
    }

    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority);
    let host = if host_port.starts_with('[') {
        host_port
            .split_once(']')
            .map(|(h, _)| format!("{h}]"))
            .filter(|h| !h.is_empty())
    } else {
        host_port
            .split(':')
            .next()
            .map(|h| h.to_ascii_lowercase())
            .filter(|h| !h.is_empty())
    };

    if let Some(ref h) = host {
        if is_noise_namespace_host(h) {
            return None;
        }
    } else {
        return None;
    }

    let cleartext = matches!(scheme.as_str(), "http" | "ws" | "ftp");
    let kind = if file.to_ascii_lowercase().ends_with(".so") {
        EndpointKind::EmbeddedText
    } else {
        EndpointKind::RuntimeCandidate
    };
    Some(NetworkEndpoint {
        url: cleaned.to_string(),
        scheme: Some(scheme),
        host,
        file: file.to_string(),
        line,
        source: source.to_string(),
        cleartext,
        kind: Some(kind),
        abis: Vec::new(),
    })
}

const DEFAULT_POLICY_TOML: &str = include_str!("../../../rules/starcy/policy.toml");

#[derive(Debug, Default, Deserialize)]
struct PolicyDoc {
    #[serde(default)]
    network: NetworkPolicy,
}

#[derive(Debug, Default, Deserialize)]
struct NetworkPolicy {
    #[serde(default)]
    ignore_hosts: Vec<String>,
    #[serde(default)]
    ignore_url_prefixes: Vec<String>,
    #[serde(default)]
    ignore_so_path_suffixes: Vec<String>,
}

fn load_network_policy() -> &'static NetworkPolicy {
    static POLICY: OnceLock<NetworkPolicy> = OnceLock::new();
    POLICY.get_or_init(|| {
        toml::from_str::<PolicyDoc>(DEFAULT_POLICY_TOML)
            .map(|d| d.network)
            .unwrap_or_default()
    })
}

/// Returns `Some(reason)` if the endpoint matches the data-driven network ignore policy (WP4).
pub fn ignored_endpoint_reason(ep: &NetworkEndpoint) -> Option<String> {
    let policy = load_network_policy();
    let url_lower = ep.url.to_ascii_lowercase();
    let file_lower = ep.file.to_ascii_lowercase();

    if let Some(host) = ep.host.as_deref() {
        let host_lower = host.to_ascii_lowercase();
        if policy.ignore_hosts.iter().any(|h| {
            let hl = h.to_ascii_lowercase();
            host_lower == hl || host_lower.ends_with(&format!(".{hl}"))
        }) {
            return Some(format!(
                "Ignored host per policy.toml [network.ignore_hosts]: {host}"
            ));
        }
    }

    if let Some(prefix) = policy
        .ignore_url_prefixes
        .iter()
        .find(|p| url_lower.starts_with(&p.to_ascii_lowercase()))
    {
        return Some(format!("Ignored URL prefix per policy.toml: {prefix}"));
    }

    if file_lower.ends_with(".so") {
        let path_part = url_lower.split(['?', '#']).next().unwrap_or(&url_lower);
        if let Some(suffix) = policy
            .ignore_so_path_suffixes
            .iter()
            .find(|s| path_part.ends_with(&s.to_ascii_lowercase()))
        {
            return Some(format!(
                "Embedded license/doc/HTML string inside native .so (matches '{suffix}')"
            ));
        }
    }

    None
}

/// Collapses duplicate native `.so` endpoints across ABIs into a single row with `abis` chips (WP4).
pub fn dedup_endpoints_across_abis(endpoints: Vec<NetworkEndpoint>) -> Vec<NetworkEndpoint> {
    let mut grouped: BTreeMap<(String, String), NetworkEndpoint> = BTreeMap::new();
    let mut ordered: Vec<NetworkEndpoint> = Vec::new();

    for mut ep in endpoints {
        let norm_file = ep.file.replace('\\', "/");
        if let Some((abi, name)) = split_lib_abi(&norm_file) {
            if !ep.abis.contains(&abi) {
                ep.abis.push(abi.clone());
            }
            let key = (ep.url.clone(), name);
            if let Some(existing) = grouped.get_mut(&key) {
                for a in ep.abis {
                    if !existing.abis.contains(&a) {
                        existing.abis.push(a);
                    }
                }
                existing.abis.sort();
            } else {
                ep.abis.sort();
                grouped.insert(key, ep);
            }
        } else {
            ordered.push(ep);
        }
    }

    ordered.extend(grouped.into_values());
    ordered
}

fn split_lib_abi(norm_path: &str) -> Option<(String, String)> {
    let parts: Vec<&str> = norm_path.split('/').collect();
    let idx = parts.iter().position(|p| *p == "lib")?;
    let abi = parts.get(idx + 1)?;
    let name = parts.get(idx + 2..)?;
    if name.is_empty() {
        return None;
    }
    Some(((*abi).to_string(), name.join("/")))
}

fn is_noise_namespace_host(host: &str) -> bool {
    matches!(
        host,
        "schemas.android.com"
            | "www.w3.org"
            | "ns.adobe.com"
            | "xmlpull.org"
            | "purl.org"
            | "www.apache.org"
            | "schemas.xmlsoap.org"
    )
}

fn is_candidate_text_extension(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "java"
            | "kt"
            | "xml"
            | "json"
            | "js"
            | "ts"
            | "properties"
            | "yaml"
            | "yml"
            | "txt"
            | "cfg"
            | "conf"
            | "ini"
            | "gradle"
            | "smali"
            | "html"
            | "htm"
            | "pem"
            | "key"
            | "env"
    )
}

fn is_so_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("so"))
}

fn is_scannable_binary_asset(path: &Path) -> bool {
    if is_so_extension(path) {
        return true;
    }
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    name == "resources.arsc" || (name.starts_with("classes") && name.ends_with(".dex"))
}

fn is_probably_binary(bytes: &[u8]) -> bool {
    let sample = bytes.get(..512).unwrap_or(bytes);
    sample.contains(&0)
}

/// Extracts printable ASCII (`0x20..=0x7E`) and UTF-16LE printable ASCII runs
/// from raw binary bytes, capped to avoid exhausting memory on large `.so` files.
pub fn extract_binary_strings(bytes: &[u8], min_len: usize) -> Vec<String> {
    let min_len = min_len.max(1);
    let mut out = Vec::new();
    let mut total_bytes = 0usize;

    let push_run = |run: &mut Vec<u8>, out: &mut Vec<String>, total: &mut usize| -> bool {
        if run.len() >= min_len {
            if out.len() >= MAX_EXTRACTED_STRINGS
                || total.saturating_add(run.len()) > MAX_EXTRACTED_BYTES
            {
                run.clear();
                return false;
            }
            if let Ok(s) = std::str::from_utf8(run) {
                *total = total.saturating_add(s.len());
                out.push(s.to_string());
            }
        }
        run.clear();
        true
    };

    // Pass 1: printable ASCII runs.
    let mut run = Vec::new();
    for &b in bytes {
        if (0x20..=0x7E).contains(&b) {
            run.push(b);
        } else if !run.is_empty() && !push_run(&mut run, &mut out, &mut total_bytes) {
            return out;
        }
    }
    if !run.is_empty() && !push_run(&mut run, &mut out, &mut total_bytes) {
        return out;
    }

    // Pass 2: UTF-16LE printable ASCII runs ([0x20..=0x7E, 0x00]).
    let mut i = 0usize;
    while i + 1 < bytes.len() {
        let b = bytes[i];
        let hi = bytes[i + 1];
        if (0x20..=0x7E).contains(&b) && hi == 0x00 {
            run.push(b);
            i += 2;
        } else {
            if !run.is_empty() && !push_run(&mut run, &mut out, &mut total_bytes) {
                return out;
            }
            i += 1;
        }
    }
    if !run.is_empty() {
        let _ = push_run(&mut run, &mut out, &mut total_bytes);
    }

    out
}

/// Scans raw native `.so` bytes for secrets (masked) and network endpoints by
/// applying the existing regexes to extracted ASCII and UTF-16LE strings.
pub fn scan_native_so_bytes(
    path: &str,
    bytes: &[u8],
) -> (Vec<SecretFinding>, Vec<NetworkEndpoint>) {
    let strings = extract_binary_strings(bytes, DEFAULT_MIN_BINARY_STRING_LEN);
    let mut secrets = Vec::new();
    let mut endpoints = Vec::new();
    let mut seen_secrets = BTreeSet::new();
    let mut seen_endpoints = BTreeSet::new();
    let rules = secret_rules();
    let url_re = url_regex();
    let source = "native_strings";

    for s in &strings {
        for rule in rules {
            for caps in rule.pattern.captures_iter(s) {
                let Some(m) = caps.get(rule.value_group) else {
                    continue;
                };
                let raw_value = m.as_str();
                if rule.rule_id == "hardcoded-credential" {
                    let full = caps.get(0).map(|x| x.as_str()).unwrap_or("");
                    let key = extract_assignment_key(full);
                    if is_placeholder_assignment(key, raw_value) {
                        continue;
                    }
                }
                let masked = mask_secret(raw_value);
                let dedup_key = (rule.rule_id, masked.clone());
                if !seen_secrets.insert(dedup_key) {
                    continue;
                }
                secrets.push(SecretFinding {
                    rule_id: rule.rule_id.to_string(),
                    description: rule.description.to_string(),
                    redacted_match: masked,
                    file: path.to_string(),
                    line: None,
                    source: source.to_string(),
                    entropy_x100: Some(shannon_entropy_x100(raw_value)),
                });
            }
        }

        if let Some(re) = url_re {
            for caps in re.captures_iter(s) {
                if let Some(m) = caps.get(1) {
                    if let Some(ep) = parse_endpoint_url(m.as_str(), path, None, source) {
                        if seen_endpoints.insert(ep.url.clone()) {
                            endpoints.push(ep);
                        }
                    }
                }
            }
        }
    }

    (secrets, endpoints)
}

/// Returns `true` when `value` is a known placeholder, URL, or dotted constant identifier
/// (such as `androidx.credentials.BUNDLE_KEY_PASSWORD`) rather than a real credential.
pub fn is_placeholder_credential(value: &str) -> bool {
    let trimmed = value.trim();
    let lower = trimmed.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "password" | "changeme" | "placeholder" | "example" | "your_password" | "xxxxxxxx"
    ) || lower.starts_with("http://")
        || lower.starts_with("https://")
    {
        return true;
    }
    is_dotted_identifier(trimmed)
}

/// Returns `true` when `value` matches `^[a-z]\w*(\.\w+){2,}$` (Android/Java constant keys).
fn is_dotted_identifier(value: &str) -> bool {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-z]\w*(\.\w+){2,}$").ok())
        .as_ref()
        .is_some_and(|re| re.is_match(value))
}

/// Returns `true` when an assignment `KEY = "VALUE"` is a placeholder or self-named constant
/// (e.g., `DEBUG_SECRET = "DEBUG_SECRET"`).
pub fn is_placeholder_assignment(key: &str, value: &str) -> bool {
    if is_placeholder_credential(value) {
        return true;
    }
    let key_trim = key.trim();
    let val_trim = value.trim();
    !key_trim.is_empty() && key_trim.eq_ignore_ascii_case(val_trim)
}

fn extract_assignment_key(full_match: &str) -> &str {
    let before_sep = full_match
        .split([':', '='])
        .next()
        .unwrap_or("")
        .trim();
    before_sep
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '.')
        .next_back()
        .unwrap_or("")
}

/// Scans a single text buffer for secrets (always masked) and network endpoints.
pub fn scan_text(content: &str, relative_file: &str, source: &str) -> NativeScanResult {
    let mut secrets = Vec::new();
    let mut endpoints = Vec::new();
    let mut seen_secrets = BTreeSet::new();
    let mut seen_endpoints = BTreeSet::new();
    let rules = secret_rules();
    let url_re = url_regex();

    for (idx, line) in content.lines().enumerate() {
        let line_no = (idx + 1) as u32;

        for rule in rules {
            for caps in rule.pattern.captures_iter(line) {
                let Some(m) = caps.get(rule.value_group) else {
                    continue;
                };
                let raw_value = m.as_str();
                if rule.rule_id == "hardcoded-credential" {
                    let full = caps.get(0).map(|x| x.as_str()).unwrap_or("");
                    let key = extract_assignment_key(full);
                    if is_placeholder_assignment(key, raw_value) {
                        continue;
                    }
                }
                let masked = mask_secret(raw_value);
                let dedup_key = (rule.rule_id, relative_file, line_no, masked.clone());
                if !seen_secrets.insert(dedup_key) {
                    continue;
                }
                secrets.push(SecretFinding {
                    rule_id: rule.rule_id.to_string(),
                    description: rule.description.to_string(),
                    redacted_match: masked,
                    file: relative_file.to_string(),
                    line: Some(line_no),
                    source: source.to_string(),
                    entropy_x100: Some(shannon_entropy_x100(raw_value)),
                });
            }
        }

        if let Some(re) = url_re {
            for caps in re.captures_iter(line) {
                if let Some(m) = caps.get(1) {
                    if let Some(ep) =
                        parse_endpoint_url(m.as_str(), relative_file, Some(line_no), source)
                    {
                        let dedup_key = (ep.url.clone(), ep.file.clone(), ep.line);
                        if seen_endpoints.insert(dedup_key) {
                            endpoints.push(ep);
                        }
                    }
                }
            }
        }
    }

    NativeScanResult { secrets, endpoints }
}

/// Recursively scans text files under `root` with size and file-count caps.
pub fn scan_directory(
    root: &Path,
    max_file_bytes: u64,
    max_files: usize,
) -> Result<NativeScanResult, AdapterError> {
    let mut combined = NativeScanResult::default();
    if !root.is_dir() {
        return Ok(combined);
    }

    let mut stack: Vec<PathBuf> = vec![root.to_path_buf()];
    let mut scanned = 0usize;

    while let Some(dir) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            Err(_) => continue,
        };
        let mut child_paths: Vec<PathBuf> =
            entries.filter_map(|e| e.ok().map(|x| x.path())).collect();
        child_paths.sort();

        for path in child_paths {
            if scanned >= max_files {
                break;
            }
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            if is_scannable_binary_asset(&path) {
                let Ok(meta) = std::fs::metadata(&path) else {
                    continue;
                };
                if meta.len() == 0 || meta.len() > DEFAULT_MAX_SO_BYTES {
                    continue;
                }
                let Ok(bytes) = std::fs::read(&path) else {
                    continue;
                };
                scanned += 1;
                let rel = path
                    .strip_prefix(root)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                let (so_secrets, so_endpoints) = scan_native_so_bytes(&rel, &bytes);
                combined.secrets.extend(so_secrets);
                combined.endpoints.extend(so_endpoints);
                continue;
            }
            if !is_candidate_text_extension(&path) {
                continue;
            }
            let Ok(meta) = std::fs::metadata(&path) else {
                continue;
            };
            if meta.len() == 0 || meta.len() > max_file_bytes {
                continue;
            }
            let Ok(bytes) = std::fs::read(&path) else {
                continue;
            };
            if is_probably_binary(&bytes) {
                continue;
            }
            scanned += 1;
            let text = String::from_utf8_lossy(&bytes);
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            let file_res = scan_text(&text, &rel, "secrets_native");
            combined.secrets.extend(file_res.secrets);
            combined.endpoints.extend(file_res.endpoints);
        }
    }

    combined.secrets.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.redacted_match.cmp(&b.redacted_match))
    });
    combined.endpoints.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.url.cmp(&b.url))
    });

    Ok(combined)
}

/// Normalizes masked [`SecretFinding`] and cleartext [`NetworkEndpoint`] records
/// Normalizes native secrets and cleartext runtime-candidate endpoints, returning
/// both active findings and auditable suppressed endpoint records (WP4).
pub fn normalize_native_secrets_with_suppressed(
    result: &NativeScanResult,
) -> (Vec<Finding>, Vec<SuppressedFinding>) {
    let mut findings = Vec::new();
    let mut suppressed = Vec::new();
    for secret in &result.secrets {
        findings.push(secret_to_finding(secret, &secret.source));
    }
    for ep in &result.endpoints {
        if !ep.cleartext {
            continue;
        }
        let kind = ep.kind.unwrap_or_else(|| {
            if ep.file.to_ascii_lowercase().ends_with(".so") {
                EndpointKind::EmbeddedText
            } else {
                EndpointKind::RuntimeCandidate
            }
        });
        if kind == EndpointKind::EmbeddedText {
            suppressed.push(SuppressedFinding {
                rule_id: "android.network.cleartext_endpoint".to_string(),
                title: format!(
                    "Embedded binary text URL ({})",
                    ep.host.as_deref().unwrap_or(&ep.url)
                ),
                original_severity: Severity::Medium,
                reason: "Embedded text inside native .so binary — not a runtime endpoint candidate"
                    .to_string(),
                applies_to: "android.network.cleartext_endpoint".to_string(),
                location: Some(ep.file.clone()),
                source: Some(ep.source.clone()),
            });
            continue;
        }
        if let Some(reason) = ignored_endpoint_reason(ep) {
            suppressed.push(SuppressedFinding {
                rule_id: "android.network.cleartext_endpoint".to_string(),
                title: format!(
                    "Ignored cleartext endpoint ({})",
                    ep.host.as_deref().unwrap_or(&ep.url)
                ),
                original_severity: Severity::Medium,
                reason,
                applies_to: "android.network.cleartext_endpoint".to_string(),
                location: Some(ep.file.clone()),
                source: Some(ep.source.clone()),
            });
            continue;
        }
        findings.push(cleartext_endpoint_to_finding(ep, &ep.source));
    }
    (findings, suppressed)
}

/// into canonical evidence-backed [`Finding`] values (WP4: suppresses `EmbeddedText` and ignored hosts).
pub fn normalize_native_secrets(result: &NativeScanResult) -> Vec<Finding> {
    normalize_native_secrets_with_suppressed(result).0
}

/// Converts a single masked [`SecretFinding`] into a [`Finding`].
pub fn secret_to_finding(secret: &SecretFinding, tool_id: &str) -> Finding {
    let rule_id = format!("android.secrets.{}", sanitize_rule_id(&secret.rule_id));
    let line_range = secret.line.map(LineRange::single);
    let severity = severity_for_secret(&secret.rule_id, &secret.description);
    let id = compute_finding_id(&rule_id, &secret.file, line_range, &secret.redacted_match);

    Finding {
        id,
        rule_id,
        title: format!(
            "Hardcoded secret ({}) in {}",
            secret.description, secret.file
        ),
        category: Category::Secrets,
        severity,
        confidence: Confidence::High,
        summary: format!(
            "Detected potential {} in `{}` (masked preview: `{}`).",
            secret.description, secret.file, secret.redacted_match
        ),
        impact: "Hardcoded credentials or API keys embedded in client binaries can be extracted by anyone with access to the APK and abused against backend services.".into(),
        evidence: vec![Evidence {
            file: secret.file.clone(),
            line_range,
            snippet: format!("{} = {}", secret.rule_id, secret.redacted_match),
            tool: tool_id.into(),
            jadx_link: None,
            symbol: Some(secret.rule_id.clone()),
        }],
        remediation: Remediation {
            summary: "Remove the hardcoded secret from the APK, rotate the exposed credential immediately, and fetch short-lived tokens from a trusted backend or store user secrets in Android Keystore.".into(),
            severity_justification: "Client-side secrets are effectively public once distributed inside an APK.".into(),
            code_fix: None,
            effort: "medium".into(),
            references: Vec::new(),
        },
        standards: Standards {
            masvs: vec!["MASVS-STORAGE-1".into()],
            mastg: Vec::new(),
            cwe: vec!["CWE-798".into()],
            cvss_score: None,
            cvss_vector: None,
        },
        cves: Vec::new(),
        reachability: Reachability::default(),
        sources: vec![tool_id.into()],
        tags: vec!["secrets".into(), secret.rule_id.clone()],
        occurrences: Vec::new(),
        origin: Default::default(),
        origin_reason: String::new(),
    }
}

/// Converts a cleartext [`NetworkEndpoint`] into a [`Finding`].
pub fn cleartext_endpoint_to_finding(ep: &NetworkEndpoint, tool_id: &str) -> Finding {
    let rule_id = "android.network.cleartext_endpoint".to_string();
    let line_range = ep.line.map(LineRange::single);
    let host_display = ep.host.as_deref().unwrap_or(&ep.url);
    let id = compute_finding_id(&rule_id, &ep.file, line_range, &ep.url);

    Finding {
        id,
        rule_id,
        title: format!("Cleartext endpoint ({host_display}) in {}", ep.file),
        category: Category::Network,
        severity: Severity::Medium,
        confidence: Confidence::Medium,
        summary: format!(
            "Observed cleartext `{}` endpoint `{}` in `{}`.",
            ep.scheme.as_deref().unwrap_or("http"),
            ep.url,
            ep.file
        ),
        impact: "Traffic sent over cleartext protocols can be intercepted or modified by an on-path attacker.".into(),
        evidence: vec![Evidence {
            file: ep.file.clone(),
            line_range,
            snippet: ep.url.clone(),
            tool: tool_id.into(),
            jadx_link: None,
            symbol: ep.host.clone(),
        }],
        remediation: Remediation {
            summary: "Upgrade the endpoint to HTTPS/WSS and restrict cleartext traffic via Android network_security_config.xml.".into(),
            severity_justification: "Cleartext URLs expose data in transit to eavesdropping and tampering.".into(),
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
        sources: vec![tool_id.into()],
        tags: vec!["network".into(), "cleartext".into()],
        occurrences: Vec::new(),
        origin: Default::default(),
        origin_reason: String::new(),
    }
}

fn sanitize_rule_id(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch.to_ascii_lowercase());
        } else if ch == '-' || ch == ' ' || ch == '.' {
            out.push('_');
        }
    }
    if out.is_empty() {
        "generic".into()
    } else {
        out
    }
}

fn severity_for_secret(rule_id: &str, description: &str) -> Severity {
    let combined = format!("{rule_id} {description}").to_ascii_lowercase();
    if combined.contains("private")
        || combined.contains("aws")
        || combined.contains("stripe")
        || combined.contains("github")
        || combined.contains("slack")
        || combined.contains("password")
        || combined.contains("secret_key")
        || combined.contains("client_secret")
    {
        Severity::High
    } else {
        Severity::Medium
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mask_secret_never_returns_raw_value() {
        let short = "abcd";
        assert_eq!(mask_secret(short), "****");

        let medium = "sec123456";
        let masked_med = mask_secret(medium);
        assert!(!masked_med.contains(medium));
        assert!(masked_med.starts_with("se"));
        assert!(masked_med.contains("****"));

        let long = "AKIA1234567890ABCDEF";
        let masked_long = mask_secret(long);
        assert!(!masked_long.contains(long));
        assert!(masked_long.starts_with("AKIA"));
        assert!(masked_long.contains("****"));
    }

    #[test]
    fn scans_secrets_and_endpoints_with_masking() {
        let raw_aws = "AKIA1234567890ABCDEF";
        let raw_key = "AIzaSyD-1234567890abcdefghijklmnopqrstu";
        let content = format!(
            "const val AWS = \"{raw_aws}\";\n\
             const val GOOGLE = \"{raw_key}\";\n\
             const val NS = \"http://schemas.android.com/apk/res/android\";\n\
             const val API = \"http://api.example.invalid/v1/login\";\n\
             const val SECURE = \"https://secure.example.invalid/v1/ok\";\n"
        );

        let res = scan_text(&content, "sources/com/example/Cfg.java", "secrets_native");
        assert_eq!(res.secrets.len(), 2);
        for s in &res.secrets {
            assert!(!s.redacted_match.contains(raw_aws));
            assert!(!s.redacted_match.contains(raw_key));
            assert!(s.entropy_x100.unwrap_or(0) > 0);
        }

        // XML namespace filtered out; two real endpoints remain.
        assert_eq!(res.endpoints.len(), 2);
        assert!(res
            .endpoints
            .iter()
            .any(|e| e.cleartext && e.host.as_deref() == Some("api.example.invalid")));
        assert!(res
            .endpoints
            .iter()
            .any(|e| !e.cleartext && e.host.as_deref() == Some("secure.example.invalid")));

        let findings = normalize_native_secrets(&res);
        assert_eq!(findings.len(), 3); // 2 secrets + 1 cleartext endpoint
        for f in &findings {
            assert!(!f.title.contains(raw_aws));
            assert!(!f.summary.contains(raw_aws));
            assert!(!f.title.contains(raw_key));
            assert!(!f.summary.contains(raw_key));
        }
    }

    #[test]
    fn scans_directory_respecting_extension_filter() -> Result<(), AdapterError> {
        let dir = tempfile::tempdir()?;
        std::fs::write(
            dir.path().join("config.properties"),
            "api_secret=\"supersecretvalue99\"\nbase_url=http://backend.example.invalid\n",
        )?;
        std::fs::write(dir.path().join("blob.bin"), [0u8, 1, 2, 3, 4])?;

        let res = scan_directory(dir.path(), DEFAULT_MAX_FILE_BYTES, DEFAULT_MAX_FILES)?;
        assert_eq!(res.secrets.len(), 1);
        assert!(!res.secrets[0].redacted_match.contains("supersecretvalue99"));
        assert_eq!(res.endpoints.len(), 1);
        assert_eq!(res.endpoints[0].file, "config.properties");
        Ok(())
    }

    #[test]
    fn scans_native_so_ascii_and_utf16le_endpoints() {
        let mut so_bytes = vec![0x7f, b'E', b'L', b'F', 0x00, 0x01, 0x02, 0x00];
        // ASCII endpoints
        so_bytes.extend_from_slice(b"https://api.themoviedb.org/3/movie");
        so_bytes.extend_from_slice(&[0x00, 0x00, 0xFF]);
        so_bytes.extend_from_slice(b"https://api.github.com/repos");
        so_bytes.extend_from_slice(&[0x00, 0x00]);
        // UTF-16LE endpoint
        for ch in "https://example.vercel.app/api".bytes() {
            so_bytes.push(ch);
            so_bytes.push(0x00);
        }
        so_bytes.extend_from_slice(&[0x00, 0x00]);

        let (_secrets, endpoints) = scan_native_so_bytes("lib/arm64-v8a/libapp.so", &so_bytes);
        assert!(
            endpoints
                .iter()
                .any(|e| e.url == "https://api.themoviedb.org/3/movie"
                    && e.source == "native_strings")
        );
        assert!(endpoints
            .iter()
            .any(|e| e.url == "https://api.github.com/repos" && e.source == "native_strings"));
        assert!(endpoints
            .iter()
            .any(|e| e.url == "https://example.vercel.app/api" && e.source == "native_strings"));
    }

    #[test]
    fn suppresses_embedded_unicode_and_dedups_abis_wp4() {
        let ep_so = NetworkEndpoint {
            url: "http://www.unicode.org/copyright.html".to_string(),
            scheme: Some("http".to_string()),
            host: Some("www.unicode.org".to_string()),
            file: "lib/armeabi-v7a/libflutter.so".to_string(),
            line: None,
            source: "native_strings".to_string(),
            cleartext: true,
            kind: Some(EndpointKind::EmbeddedText),
            abis: Vec::new(),
        };
        let ep_so_64 = NetworkEndpoint {
            file: "lib/arm64-v8a/libflutter.so".to_string(),
            ..ep_so.clone()
        };
        let ep_rt = NetworkEndpoint {
            url: "http://api.example-bank.internal/v1/login".to_string(),
            scheme: Some("http".to_string()),
            host: Some("api.example-bank.internal".to_string()),
            file: "sources/com/example/app/NetClient.java".to_string(),
            line: Some(42),
            source: "secrets_native".to_string(),
            cleartext: true,
            kind: Some(EndpointKind::RuntimeCandidate),
            abis: Vec::new(),
        };

        let deduped = dedup_endpoints_across_abis(vec![ep_so.clone(), ep_so_64, ep_rt.clone()]);
        assert_eq!(deduped.len(), 2);
        let Some(flutter) = deduped.iter().find(|e| e.url.contains("unicode.org")) else {
            panic!("unicode entry kept in table");
        };
        assert_eq!(flutter.abis, vec!["arm64-v8a", "armeabi-v7a"]);

        let scan = NativeScanResult {
            secrets: Vec::new(),
            endpoints: vec![ep_so, ep_rt],
        };
        let (findings, suppressed) = normalize_native_secrets_with_suppressed(&scan);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].title.contains("api.example-bank.internal"));
        assert_eq!(suppressed.len(), 1);
        assert_eq!(
            suppressed[0].applies_to,
            "android.network.cleartext_endpoint"
        );
    }

    #[test]
    fn rejects_dotted_constant_and_self_named_secret_false_positives() {
        let code = r#"
public static final String BUNDLE_KEY_PASSWORD = "androidx.credentials.BUNDLE_KEY_PASSWORD";
public static final String DEBUG_SECRET = "DEBUG_SECRET";
public static final String API_SECRET = "s3cr3t!LiveValue#2026";
"#;
        let res = scan_text(code, "Test.java", "test");
        assert_eq!(res.secrets.len(), 1, "expected only real-looking credential, got: {:?}", res.secrets);
        assert_eq!(res.secrets[0].rule_id, "hardcoded-credential");
        assert!(is_placeholder_credential("androidx.credentials.BUNDLE_KEY_PASSWORD"));
        assert!(is_placeholder_assignment("DEBUG_SECRET", "DEBUG_SECRET"));
        assert!(!is_placeholder_assignment("API_SECRET", "s3cr3t!LiveValue#2026"));
    }
}
