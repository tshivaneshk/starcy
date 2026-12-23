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
        let specs: [(&str, &str, &str, usize); 10] = [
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
                "Google API Key (verify restrictions)",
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
                r"\b(eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{4,})\b",
                1,
            ),
            (
                "basic-auth-header",
                "Hardcoded HTTP Basic Authentication Header",
                r#"(?i)\bAuthorization\s*[:=]\s*['"]?Basic\s+([A-Za-z0-9+/=]{8,})"#,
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
            (
                "generic-high-entropy-key",
                "High-Entropy Secret Key Candidate",
                r#"(?i)(?:api[_-]?key|auth[_-]?token|access[_-]?token|client[_-]?token|bearer[_-]?token|private[_-]?key|signing[_-]?key|encryption[_-]?key|master[_-]?key|secret)\s*[:=]\s*["']([^"'\s]{16,})["']"#,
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

/// Fast substring/byte pre-check to skip running expensive regexes on strings that cannot match.
#[inline]
fn rule_might_match(rule_id: &str, s: &str) -> bool {
    match rule_id {
        "aws-access-key-id" => s.len() >= 20 && s.contains("AKIA"),
        "private-key-pem" => s.len() >= 27 && s.contains("PRIVATE KEY"),
        "google-api-key" => s.len() >= 39 && s.contains("AIza"),
        "github-pat" => {
            s.len() >= 40
                && (s.contains("ghp_")
                    || s.contains("gho_")
                    || s.contains("ghu_")
                    || s.contains("ghs_")
                    || s.contains("ghr_"))
        }
        "slack-token" => s.len() >= 15 && s.contains("xox"),
        "jwt-token" => s.len() >= 24 && s.contains("eyJ") && s.contains('.'),
        "basic-auth-header" => {
            s.len() >= 24 && (s.contains("Basic ") || s.contains("basic ") || s.contains("BASIC "))
        }
        "stripe-live-key" => s.len() >= 32 && s.contains("sk_live_"),
        "hardcoded-credential" | "generic-high-entropy-key" => {
            s.len() >= 16
                && (s.contains('=') || s.contains(':'))
                && (s.contains('"') || s.contains('\''))
        }
        _ => true,
    }
}

#[inline]
fn ip_might_match(s: &str) -> bool {
    if s.len() < 9 {
        return false;
    }
    let bytes = s.as_bytes();
    let mut dots = 0u8;
    let mut has_digit = false;
    for &b in bytes {
        if b == b'.' {
            dots = dots.saturating_add(1);
            if dots >= 3 && has_digit {
                return true;
            }
        } else if b.is_ascii_digit() {
            has_digit = true;
        }
    }
    false
}

#[inline]
fn url_might_match(s: &str) -> bool {
    s.len() >= 11 && s.contains("://")
}

#[allow(clippy::too_many_arguments)]
fn scan_binary_string_slice(
    s: &str,
    path: &str,
    source: &str,
    rules: &[SecretRule],
    ip_re: Option<&Regex>,
    url_re: Option<&Regex>,
    secrets: &mut Vec<SecretFinding>,
    endpoints: &mut Vec<NetworkEndpoint>,
    seen_secrets: &mut BTreeSet<(&'static str, String)>,
    seen_endpoints: &mut BTreeSet<String>,
) {
    for rule in rules {
        if !rule_might_match(rule.rule_id, s) {
            continue;
        }
        for caps in rule.pattern.captures_iter(s) {
            let Some(m) = caps.get(rule.value_group) else {
                continue;
            };
            let raw_value = m.as_str();
            if !validate_secret_candidate(
                rule.rule_id,
                caps.get(0).map(|x| x.as_str()).unwrap_or(""),
                raw_value,
            ) {
                continue;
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

    if ip_might_match(s) {
        if let Some(re) = ip_re {
            for caps in re.captures_iter(s) {
                if let Some(m) = caps.get(1) {
                    let candidate = m.as_str();
                    if let Some(scope) = classify_ip_literal(candidate, s) {
                        let desc = format!("Hardcoded IPv4 address ({scope})");
                        let rid = rule_id_static(scope);
                        if seen_secrets.insert((rid, candidate.to_string())) {
                            secrets.push(SecretFinding {
                                rule_id: rid.to_string(),
                                description: desc,
                                redacted_match: candidate.to_string(),
                                file: path.to_string(),
                                line: None,
                                source: source.to_string(),
                                entropy_x100: None,
                            });
                        }
                    }
                }
            }
        }
    }

    if url_might_match(s) {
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
}

/// Scans raw native `.so` bytes for secrets (masked) and network endpoints by
/// streaming ASCII slices (zero per-string allocations) and reusing a single
/// buffer for UTF-16LE runs, with fast substring pre-checks before regexes.
pub fn scan_native_so_bytes(
    path: &str,
    bytes: &[u8],
) -> (Vec<SecretFinding>, Vec<NetworkEndpoint>) {
    let mut secrets = Vec::new();
    let mut endpoints = Vec::new();
    let mut seen_secrets = BTreeSet::new();
    let mut seen_endpoints = BTreeSet::new();
    let rules = secret_rules();
    let ip_re = ip_regex();
    let url_re = url_regex();
    let source = "native_strings";
    let min_len = DEFAULT_MIN_BINARY_STRING_LEN;
    let mut count = 0usize;

    // Pass 1: zero-allocation printable ASCII slices directly from `bytes`.
    let mut start: Option<usize> = None;
    for (idx, &b) in bytes.iter().enumerate() {
        if (0x20..=0x7E).contains(&b) {
            if start.is_none() {
                start = Some(idx);
            }
        } else if let Some(s_idx) = start.take() {
            if idx - s_idx >= min_len {
                if count >= MAX_EXTRACTED_STRINGS {
                    return (secrets, endpoints);
                }
                count += 1;
                if let Ok(s) = std::str::from_utf8(&bytes[s_idx..idx]) {
                    scan_binary_string_slice(
                        s,
                        path,
                        source,
                        rules,
                        ip_re,
                        url_re,
                        &mut secrets,
                        &mut endpoints,
                        &mut seen_secrets,
                        &mut seen_endpoints,
                    );
                }
            }
        }
    }
    if let Some(s_idx) = start {
        if bytes.len() - s_idx >= min_len && count < MAX_EXTRACTED_STRINGS {
            count += 1;
            if let Ok(s) = std::str::from_utf8(&bytes[s_idx..]) {
                scan_binary_string_slice(
                    s,
                    path,
                    source,
                    rules,
                    ip_re,
                    url_re,
                    &mut secrets,
                    &mut endpoints,
                    &mut seen_secrets,
                    &mut seen_endpoints,
                );
            }
        }
    }

    // Pass 2: UTF-16LE printable ASCII runs reusing a single buffer.
    let mut utf16_buf: Vec<u8> = Vec::with_capacity(256);
    let mut i = 0usize;
    while i + 1 < bytes.len() {
        let b = bytes[i];
        let hi = bytes[i + 1];
        if (0x20..=0x7E).contains(&b) && hi == 0x00 {
            utf16_buf.push(b);
            i += 2;
        } else {
            if utf16_buf.len() >= min_len {
                if count >= MAX_EXTRACTED_STRINGS {
                    return (secrets, endpoints);
                }
                count += 1;
                if let Ok(s) = std::str::from_utf8(&utf16_buf) {
                    scan_binary_string_slice(
                        s,
                        path,
                        source,
                        rules,
                        ip_re,
                        url_re,
                        &mut secrets,
                        &mut endpoints,
                        &mut seen_secrets,
                        &mut seen_endpoints,
                    );
                }
            }
            utf16_buf.clear();
            i += 1;
        }
    }
    if utf16_buf.len() >= min_len && count < MAX_EXTRACTED_STRINGS {
        if let Ok(s) = std::str::from_utf8(&utf16_buf) {
            scan_binary_string_slice(
                s,
                path,
                source,
                rules,
                ip_re,
                url_re,
                &mut secrets,
                &mut endpoints,
                &mut seen_secrets,
                &mut seen_endpoints,
            );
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
    let before_sep = full_match.split([':', '=']).next().unwrap_or("").trim();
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
            if !rule_might_match(rule.rule_id, line) {
                continue;
            }
            for caps in rule.pattern.captures_iter(line) {
                let Some(m) = caps.get(rule.value_group) else {
                    continue;
                };
                let raw_value = m.as_str();
                if !validate_secret_candidate(
                    rule.rule_id,
                    caps.get(0).map(|x| x.as_str()).unwrap_or(""),
                    raw_value,
                ) {
                    continue;
                }
                let masked = mask_secret(raw_value);
                if rule.rule_id == "generic-high-entropy-key"
                    && secrets.iter().any(|s: &SecretFinding| {
                        s.file == relative_file
                            && s.line == Some(line_no)
                            && s.redacted_match == masked
                    })
                {
                    continue;
                }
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

        if ip_might_match(line) {
            if let Some(re) = ip_regex() {
                for caps in re.captures_iter(line) {
                    if let Some(m) = caps.get(1) {
                        let candidate = m.as_str();
                        if let Some(scope) = classify_ip_literal(candidate, line) {
                            let desc = format!("Hardcoded IPv4 address ({scope})");
                            let rid = rule_id_static(scope);
                            if seen_secrets.insert((
                                rid,
                                relative_file,
                                line_no,
                                candidate.to_string(),
                            )) {
                                secrets.push(SecretFinding {
                                    rule_id: rid.to_string(),
                                    description: desc,
                                    redacted_match: candidate.to_string(),
                                    file: relative_file.to_string(),
                                    line: Some(line_no),
                                    source: source.to_string(),
                                    entropy_x100: None,
                                });
                            }
                        }
                    }
                }
            }
        }

        if url_might_match(line) {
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
    let is_public_client_key = secret.rule_id == "google-api-key";
    let is_ip = secret.rule_id.starts_with("hardcoded-ip-");
    let severity = severity_for_secret(&secret.rule_id, &secret.description);
    let id = compute_finding_id(&rule_id, &secret.file, line_range, &secret.redacted_match);

    let (title, summary, impact, rem_summary, rem_just, mut tags) = if is_public_client_key {
        (
            format!("Verify restrictions for {} in {}", secret.description, secret.file),
            format!(
                "Detected public client API key `{}` in `{}` (masked: `{}`). Verify API restrictions in cloud console rather than treating as a leaked private secret.",
                secret.description, secret.file, secret.redacted_match
            ),
            "Public client keys embedded in APKs are expected by some SDKs (e.g., Firebase/Maps), but unrestricted keys can incur quota abuse or unauthorized API calls.".into(),
            "Verify the key is restricted to this app's package name, SHA-1 signing certificate, and minimum required APIs in the provider console.".into(),
            "Public client key — manual restriction verification required.".into(),
            vec!["secrets".into(), "manual_verify".into(), secret.rule_id.clone()],
        )
    } else if is_ip {
        let scope = secret
            .rule_id
            .strip_prefix("hardcoded-ip-")
            .unwrap_or("unknown");
        (
            format!("Hardcoded {scope} IP address in {}", secret.file),
            format!(
                "Detected hardcoded {scope} IP address `{}` in `{}`.",
                secret.redacted_match, secret.file
            ),
            "Hardcoded IP addresses complicate certificate validation, environment separation, and key rotation.".into(),
            "Use DNS hostnames with TLS instead of hardcoded IP addresses, and ensure loopback/private endpoints are removed from release builds.".into(),
            "Hardcoded IP literal classified by network scope (loopback/private/public).".into(),
            vec!["network".into(), "ip".into(), scope.to_string()],
        )
    } else {
        (
            format!(
                "Hardcoded secret ({}) in {}",
                secret.description, secret.file
            ),
            format!(
                "Detected potential {} in `{}` (masked preview: `{}`).",
                secret.description, secret.file, secret.redacted_match
            ),
            "Hardcoded credentials or API keys embedded in client binaries can be extracted by anyone with access to the APK and abused against backend services.".into(),
            "Remove the hardcoded secret from the APK, rotate the exposed credential immediately, and fetch short-lived tokens from a trusted backend or store user secrets in Android Keystore.".into(),
            "Client-side secrets are effectively public once distributed inside an APK.".into(),
            vec!["secrets".into(), secret.rule_id.clone()],
        )
    };
    tags.sort();
    tags.dedup();

    Finding {
        id,
        rule_id,
        title,
        category: if is_ip {
            Category::Network
        } else {
            Category::Secrets
        },
        severity,
        confidence: if is_ip {
            Confidence::Medium
        } else {
            Confidence::High
        },
        summary,
        impact,
        evidence: vec![Evidence {
            file: secret.file.clone(),
            line_range,
            snippet: format!("{} = {}", secret.rule_id, secret.redacted_match),
            tool: tool_id.into(),
            jadx_link: None,
            symbol: Some(secret.rule_id.clone()),
        }],
        remediation: Remediation {
            summary: rem_summary,
            severity_justification: rem_just,
            code_fix: None,
            effort: "medium".into(),
            references: Vec::new(),
        },
        standards: Standards {
            masvs: vec![if is_ip {
                "MASVS-NETWORK-1".into()
            } else {
                "MASVS-STORAGE-1".into()
            }],
            mastg: Vec::new(),
            cwe: vec!["CWE-798".into()],
            cvss_score: None,
            cvss_vector: None,
        },
        cves: Vec::new(),
        reachability: Reachability::default(),
        sources: vec![tool_id.into()],
        tags,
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
    if rule_id == "google-api-key" {
        return Severity::Info;
    }
    if rule_id == "hardcoded-ip-loopback" || rule_id == "hardcoded-ip-private" {
        return Severity::Low;
    }
    if rule_id == "hardcoded-ip-public" {
        return Severity::Info;
    }
    let combined = format!("{rule_id} {description}").to_ascii_lowercase();
    if combined.contains("private")
        || combined.contains("aws")
        || combined.contains("stripe")
        || combined.contains("github")
        || combined.contains("slack")
        || combined.contains("basic auth")
        || combined.contains("password")
        || combined.contains("secret_key")
        || combined.contains("client_secret")
    {
        Severity::High
    } else {
        Severity::Medium
    }
}

fn rule_id_static(scope: &str) -> &'static str {
    match scope {
        "loopback" => "hardcoded-ip-loopback",
        "private" => "hardcoded-ip-private",
        _ => "hardcoded-ip-public",
    }
}

fn ip_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)(?:["']|://)(\d{1,3}(?:\.\d{1,3}){3})(?::\d{1,5})?(?:["'/])"#).ok()
    })
    .as_ref()
}

/// Decodes standard Base64 or Base64URL (with or without padding).
fn decode_base64_flexible(input: &str, url_safe: bool) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for b in input.bytes() {
        if b == b'=' {
            break;
        }
        let val = match b {
            b'A'..=b'Z' => (b - b'A') as u32,
            b'a'..=b'z' => (b - b'a' + 26) as u32,
            b'0'..=b'9' => (b - b'0' + 52) as u32,
            b'+' if !url_safe => 62,
            b'/' if !url_safe => 63,
            b'-' if url_safe => 62,
            b'_' if url_safe => 63,
            _ => return None,
        };
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Some(out)
}

/// Validates a JWT candidate: exactly 3 Base64URL parts and JSON header containing `"alg"`.
pub fn is_valid_jwt(token: &str) -> bool {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 || parts.iter().any(|p| p.is_empty()) {
        return false;
    }
    let Some(header_bytes) = decode_base64_flexible(parts[0], true) else {
        return false;
    };
    let Ok(header_json) = serde_json::from_slice::<serde_json::Value>(&header_bytes) else {
        return false;
    };
    header_json
        .as_object()
        .and_then(|o| o.get("alg"))
        .and_then(|v| v.as_str())
        .is_some_and(|alg| !alg.trim().is_empty())
}

/// Validates a Base64 Basic auth payload: decodes to printable `user:password`.
pub fn is_valid_basic_auth(encoded: &str) -> bool {
    let Some(decoded) = decode_base64_flexible(encoded.trim(), false) else {
        return false;
    };
    let Ok(text) = std::str::from_utf8(&decoded) else {
        return false;
    };
    let Some((user, pass)) = text.split_once(':') else {
        return false;
    };
    !user.is_empty() && !pass.is_empty() && text.chars().all(|c| c.is_ascii_graphic() || c == ' ')
}

/// Validates a generic high-entropy key candidate: requires entropy >= 3.50 bits/char
/// and rejects identifiers, class/constant names, version strings, resource keys, and placeholders.
pub fn is_valid_generic_key(key: &str, value: &str) -> bool {
    if is_placeholder_assignment(key, value) {
        return false;
    }
    let v = value.trim();
    if v.len() < 16 {
        return false;
    }
    let lower = v.to_ascii_lowercase();
    for bad in [
        "example",
        "dummy",
        "changeme",
        "your_api_key",
        "your-api-key",
        "placeholder",
        "sample",
        "replace_me",
        "xxxx",
        "todo",
        "insert_",
        "put_your",
        "enter_your",
    ] {
        if lower.contains(bad) {
            return false;
        }
    }
    // Reject Android resource keys and template expressions.
    if v.starts_with('@')
        || v.starts_with("res/")
        || v.starts_with("R.")
        || (v.starts_with('<') && v.ends_with('>'))
        || (v.starts_with("${") && v.ends_with('}'))
    {
        return false;
    }
    // Reject semver / dotted version strings.
    if is_version_string(v) {
        return false;
    }
    // Reject pure identifiers (e.g. ALL_CAPS_CONSTANT or snake_case_name without digits/symbols).
    let has_digit = v.chars().any(|c| c.is_ascii_digit());
    let has_lower = v.chars().any(|c| c.is_ascii_lowercase());
    let has_upper = v.chars().any(|c| c.is_ascii_uppercase());
    if !has_digit && !(has_lower && has_upper) {
        return false;
    }
    shannon_entropy_x100(v) >= 350
}

fn is_version_string(value: &str) -> bool {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^v?\d+(?:\.\d+){1,4}(?:[-+][A-Za-z0-9._-]+)?$").ok())
        .as_ref()
        .is_some_and(|re| re.is_match(value))
}

/// Parses an IPv4 literal, excludes version contexts, and labels it `loopback`, `private`, or `public`.
pub fn classify_ip_literal(candidate: &str, line: &str) -> Option<&'static str> {
    let addr: std::net::IpAddr = candidate.parse().ok()?;
    let lower_line = line.to_ascii_lowercase();
    for ver_hint in [
        "version",
        "ver=",
        "sdk_ver",
        "build_ver",
        "release=",
        "api_level",
    ] {
        if lower_line.contains(ver_hint) {
            return None;
        }
    }
    match addr {
        std::net::IpAddr::V4(v4) => {
            if v4.is_loopback() || v4.is_unspecified() {
                Some("loopback")
            } else if v4.is_private() || v4.is_link_local() {
                Some("private")
            } else {
                Some("public")
            }
        }
        std::net::IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() {
                Some("loopback")
            } else {
                Some("public")
            }
        }
    }
}

fn validate_secret_candidate(rule_id: &str, full_match: &str, raw_value: &str) -> bool {
    match rule_id {
        "jwt-token" => is_valid_jwt(raw_value),
        "basic-auth-header" => is_valid_basic_auth(raw_value),
        "hardcoded-credential" => {
            let key = extract_assignment_key(full_match);
            !is_placeholder_assignment(key, raw_value)
        }
        "generic-high-entropy-key" => {
            let key = extract_assignment_key(full_match);
            is_valid_generic_key(key, raw_value)
        }
        _ => true,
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
        assert_eq!(
            res.secrets.len(),
            1,
            "expected only real-looking credential, got: {:?}",
            res.secrets
        );
        assert_eq!(res.secrets[0].rule_id, "hardcoded-credential");
        assert!(is_placeholder_credential(
            "androidx.credentials.BUNDLE_KEY_PASSWORD"
        ));
        assert!(is_placeholder_assignment("DEBUG_SECRET", "DEBUG_SECRET"));
        assert!(!is_placeholder_assignment(
            "API_SECRET",
            "s3cr3t!LiveValue#2026"
        ));
    }

    #[test]
    fn validates_jwt_basic_auth_generic_keys_ips_and_public_client_keys() {
        // Valid JWT header {"alg":"HS256"} -> eyJhbGciOiJIUzI1NiJ9
        let valid_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcDEF1234";
        // Invalid JWT (header has no "alg") {"typ":"JWT"} -> eyJ0eXAiOiJKV1QifQ
        let invalid_jwt = "eyJ0eXAiOiJKV1QifQ.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcDEF1234";
        assert!(is_valid_jwt(valid_jwt));
        assert!(!is_valid_jwt(invalid_jwt));

        // Basic auth: base64("admin:s3cretPass") = "YWRtaW46czNjcmV0UGFzcw=="
        assert!(is_valid_basic_auth("YWRtaW46czNjcmV0UGFzcw=="));
        assert!(!is_valid_basic_auth("bm9jb2xvbmhlcmU=")); // "nocolonhere"

        // Generic high-entropy keys
        assert!(is_valid_generic_key("api_key", "A9fK2mP8qR4tV7xZ1bC5"));
        assert!(!is_valid_generic_key("api_key", "1.2.3.4"));
        assert!(!is_valid_generic_key("api_key", "YOUR_API_KEY_EXAMPLE_123"));
        assert!(!is_valid_generic_key("api_key", "@string/my_api_key_value"));
        assert!(!is_valid_generic_key(
            "api_key",
            "SIMPLE_CONSTANT_NAME_ONLY"
        ));

        // IP classification and version exclusion
        assert_eq!(
            classify_ip_literal("127.0.0.1", "url = \"http://127.0.0.1:8080\""),
            Some("loopback")
        );
        assert_eq!(
            classify_ip_literal("192.168.1.10", "host = \"192.168.1.10\""),
            Some("private")
        );
        assert_eq!(
            classify_ip_literal("8.8.8.8", "dns = \"8.8.8.8\""),
            Some("public")
        );
        assert_eq!(
            classify_ip_literal("1.2.3.4", "sdk_version = \"1.2.3.4\""),
            None
        );

        // Google API key classified as Info / verify restrictions
        let gkey = SecretFinding {
            rule_id: "google-api-key".to_string(),
            description: "Google API Key (verify restrictions)".to_string(),
            redacted_match: "AIza****ab (len=39)".to_string(),
            file: "res/values/strings.xml".to_string(),
            line: Some(5),
            source: "secrets_native".to_string(),
            entropy_x100: Some(480),
        };
        let f = secret_to_finding(&gkey, "secrets_native");
        assert_eq!(f.severity, Severity::Info);
        assert!(f.title.to_ascii_lowercase().contains("verify restrictions"));
        assert!(f.tags.iter().any(|t| t == "manual_verify"));
    }

    #[test]
    fn streams_large_so_bytes_quickly_and_finds_ascii_and_utf16_matches() {
        let mut buf = vec![b'A'; 2 * 1024 * 1024];
        // Break runs with NUL bytes to mimic real ELF sections.
        for i in (0..buf.len()).step_by(64) {
            buf[i] = 0;
        }
        buf.extend_from_slice(b"\0AKIA1234567890ABCDEF\0https://api.example.invalid/v2\0\0");
        for b in b"https://utf16.example.invalid/ok" {
            buf.push(*b);
            buf.push(0);
        }
        buf.extend_from_slice(&[0, 0]);
        let (secrets, endpoints) = scan_native_so_bytes("lib/arm64-v8a/libtest.so", &buf);
        assert!(secrets.iter().any(|s| s.rule_id == "aws-access-key-id"));
        assert!(endpoints
            .iter()
            .any(|e| e.url == "https://api.example.invalid/v2"));
        assert!(endpoints
            .iter()
            .any(|e| e.url == "https://utf16.example.invalid/ok"));
    }
}
