//! `apksigner verify --verbose --print-certs` parser, normalizer, and
//! [`ToolAdapter`] implementation.

use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use regex::Regex;
use starcy_model::{
    compute_finding_id, AppContext, Category, CertInfo, Confidence, Evidence, Finding, InputFormat,
    RawOutput, Reachability, Remediation, Requirement, Severity, SigningInfo, Standards, Workdir,
};
use tokio::sync::Semaphore;

use crate::adapter::{AdapterError, ToolAdapter};
use crate::runner::{run_command, DiskCache, RunRequest};

fn signer_line_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^Signer\s+#(\d+)\s+(.+?):\s*(.*)$").ok())
        .as_ref()
}

fn is_debug_subject(subject: &str) -> bool {
    let lower = subject.to_ascii_lowercase();
    lower.contains("cn=android debug")
        || lower.contains("ou=android debug")
        || (lower.contains("o=android") && lower.contains("debug"))
}

/// Parses `apksigner verify --verbose --print-certs` output (CRLF-tolerant).
pub fn parse_apksigner(output: &str) -> SigningInfo {
    let mut info = SigningInfo::default();
    let mut signers: Vec<(usize, CertInfo)> = Vec::new();

    for raw_line in output.lines() {
        let line = raw_line.trim_end_matches('\r').trim();
        if line.is_empty() {
            continue;
        }

        if line.eq_ignore_ascii_case("Verifies") {
            info.verification = starcy_model::SigningVerificationStatus::CryptoVerified;
            continue;
        }
        if line.eq_ignore_ascii_case("DOES NOT VERIFY") {
            info.verification = starcy_model::SigningVerificationStatus::Failed;
            continue;
        }

        if let Some(val) = parse_scheme_bool(line, "v1 scheme") {
            info.v1 = val;
            continue;
        }
        if let Some(val) = parse_scheme_bool(line, "v2 scheme") {
            info.v2 = val;
            continue;
        }
        if let Some(val) = parse_scheme_bool(line, "v3.1 scheme") {
            info.v3_1 = val;
            continue;
        }
        if let Some(val) = parse_scheme_bool(line, "v3 scheme") {
            info.v3 = val;
            continue;
        }
        if let Some(val) = parse_scheme_bool(line, "v4 scheme") {
            info.v4 = val;
            continue;
        }

        if let Some(rest) = line.strip_prefix("WARNING:") {
            info.warnings.push(rest.trim().to_string());
            continue;
        }
        if let Some(rest) = line.strip_prefix("ERROR:") {
            info.errors.push(rest.trim().to_string());
            continue;
        }

        if let Some(re) = signer_line_regex() {
            if let Some(cap) = re.captures(line) {
                let idx = cap
                    .get(1)
                    .and_then(|m| m.as_str().parse::<usize>().ok())
                    .unwrap_or(1);
                let field = cap.get(2).map(|m| m.as_str().trim()).unwrap_or("");
                let value = cap.get(3).map(|m| m.as_str().trim()).unwrap_or("");

                let cert = if let Some((_, existing)) = signers.iter_mut().find(|(i, _)| *i == idx)
                {
                    existing
                } else {
                    signers.push((idx, CertInfo::default()));
                    match signers.last_mut() {
                        Some((_, c)) => c,
                        None => continue,
                    }
                };

                match field {
                    "certificate DN" => {
                        cert.subject = value.to_string();
                        if cert.issuer.is_empty() {
                            cert.issuer = value.to_string();
                        }
                        cert.is_debug_cert = is_debug_subject(&cert.subject);
                    }
                    "certificate issuer" => {
                        cert.issuer = value.to_string();
                    }
                    "certificate SHA-256 digest" => {
                        cert.sha256_fingerprint = value.to_ascii_lowercase();
                    }
                    "certificate SHA-1 digest" => {
                        cert.sha1_fingerprint = Some(value.to_ascii_lowercase());
                    }
                    "certificate MD5 digest" => {
                        cert.md5_fingerprint = Some(value.to_ascii_lowercase());
                    }
                    "key algorithm" => {
                        cert.key_algorithm = Some(value.to_string());
                    }
                    "key size (bits)" => {
                        cert.key_size = value.parse::<u32>().ok();
                    }
                    "signature algorithm" => {
                        cert.signature_algorithm = Some(value.to_string());
                    }
                    _ => {}
                }
            }
        }
    }

    signers.sort_by_key(|(idx, _)| *idx);
    info.certificates = signers.into_iter().map(|(_, c)| c).collect();
    info
}

fn parse_scheme_bool(line: &str, needle: &str) -> Option<bool> {
    if !line.starts_with("Verified using ") || !line.contains(needle) {
        return None;
    }
    let (_, rhs) = line.rsplit_once(':')?;
    match rhs.trim().to_ascii_lowercase().as_str() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

/// Normalizes [`SigningInfo`] into canonical [`Finding`] records.
///
/// Emits a v1-only Janus risk finding when only JAR signing (v1) is verified
/// and `min_sdk` is strictly less than 24.
pub fn normalize_signing(info: &SigningInfo, min_sdk: Option<u32>, tool_id: &str) -> Vec<Finding> {
    let mut findings = Vec::new();

    if info.verification == starcy_model::SigningVerificationStatus::Failed
        || (info.verification == starcy_model::SigningVerificationStatus::Unsigned
            && !info.errors.is_empty())
    {
        let rule_id = "android.signing.verification_failed";
        let detail = if info.errors.is_empty() {
            "APK signature verification failed".to_string()
        } else {
            info.errors.join("; ")
        };
        let id = compute_finding_id(rule_id, "META-INF/", None, &detail);
        findings.push(Finding {
            id,
            rule_id: rule_id.into(),
            title: "APK signature verification failed".into(),
            category: Category::Manifest,
            severity: Severity::High,
            confidence: Confidence::Confirmed,
            summary: detail.clone(),
            impact: "An unverified or tampered signature indicates the APK may be unsigned, corrupted, or modified after signing.".into(),
            evidence: vec![Evidence {
                file: "META-INF/".into(),
                line_range: None,
                snippet: detail,
                tool: tool_id.into(),
                jadx_link: None,
                symbol: Some("signature_verification".into()),
            }],
            remediation: Remediation {
                summary: "Sign the APK with a valid release keystore using APK Signature Scheme v2/v3 (and v1 only if targeting API < 24).".into(),
                severity_justification: "Unverified APKs lack integrity and authenticity guarantees.".into(),
                code_fix: None,
                effort: "low".into(),
                references: Vec::new(),
            },
            standards: Standards {
                masvs: vec!["MASVS-RESILIENCE-3".into()],
                mastg: vec!["MASTG-TEST-0038".into()],
                cwe: vec!["CWE-347".into()],
                cvss_score: None,
                cvss_vector: None,
            },
            cves: Vec::new(),
            reachability: Reachability::default(),
            sources: vec![tool_id.into()],
            tags: vec!["signing".into(), "integrity".into()],
            occurrences: Vec::new(),
            origin: Default::default(),
            origin_reason: String::new(),
        });
    }

    for cert in &info.certificates {
        if cert.is_debug_cert {
            let rule_id = "android.signing.debug_certificate";
            let key = if cert.sha256_fingerprint.is_empty() {
                cert.subject.as_str()
            } else {
                cert.sha256_fingerprint.as_str()
            };
            let id = compute_finding_id(rule_id, "META-INF/", None, key);
            findings.push(Finding {
                id,
                rule_id: rule_id.into(),
                title: format!("APK is signed with a debug certificate ({})", cert.subject),
                category: Category::Manifest,
                severity: Severity::High,
                confidence: Confidence::Confirmed,
                summary: format!(
                    "Signing certificate subject `{}` matches the Android debug keystore.",
                    cert.subject
                ),
                impact: "Debug certificates use well-known credentials, allowing anyone to repackage and re-sign the application with a matching signature.".into(),
                evidence: vec![Evidence {
                    file: "META-INF/".into(),
                    line_range: None,
                    snippet: format!(
                        "DN: {}\nSHA-256: {}",
                        cert.subject, cert.sha256_fingerprint
                    ),
                    tool: tool_id.into(),
                    jadx_link: None,
                    symbol: Some(key.to_string()),
                }],
                remediation: Remediation {
                    summary: "Sign release builds with a dedicated, hardware-backed or securely stored release keystore.".into(),
                    severity_justification: "Debug-signed apps compromise update integrity and signing-based trust boundaries.".into(),
                    code_fix: None,
                    effort: "low".into(),
                    references: Vec::new(),
                },
                standards: Standards {
                    masvs: vec!["MASVS-RESILIENCE-3".into()],
                    mastg: vec!["MASTG-TEST-0038".into()],
                    cwe: vec!["CWE-295".into()],
                    cvss_score: None,
                    cvss_vector: None,
                },
                cves: Vec::new(),
                reachability: Reachability::default(),
                sources: vec![tool_id.into()],
                tags: vec!["signing".into(), "debug-cert".into()],
                occurrences: Vec::new(),
                origin: Default::default(),
                origin_reason: String::new(),
            });
        }
    }

    let v1_only = info.v1 && !info.v2 && !info.v3 && !info.v3_1 && !info.v4;
    if v1_only {
        match min_sdk {
            Some(sdk) if sdk < 24 => {
                let rule_id = "android.signing.janus_v1_only";
                let key = format!("v1_only_min_sdk_{sdk}");
                let id = compute_finding_id(rule_id, "META-INF/", None, &key);
                findings.push(Finding {
                    id,
                    rule_id: rule_id.into(),
                    title: format!(
                        "APK uses v1-only signing with minSdkVersion {sdk} (Janus tampering risk)"
                    ),
                    category: Category::Manifest,
                    severity: Severity::High,
                    confidence: Confidence::Confirmed,
                    summary: format!(
                        "Only JAR signing (v1) is enabled while minSdkVersion is {sdk} (< 24); APK Signature Schemes v2/v3/v4 are absent."
                    ),
                    impact: "On affected Android versions below API 24, an attacker can prepend a crafted DEX file to a v1-only APK without invalidating its JAR signature, achieving arbitrary code execution as the app.".into(),
                    evidence: vec![Evidence {
                        file: "META-INF/".into(),
                        line_range: None,
                        snippet: format!(
                            "v1=true, v2=false, v3=false, v3.1=false, v4=false, minSdkVersion={sdk}"
                        ),
                        tool: tool_id.into(),
                        jadx_link: None,
                        symbol: Some(key),
                    }],
                    remediation: Remediation {
                        summary: "Enable APK Signature Scheme v2 (and v3) alongside v1 when signing release builds, and raise minSdkVersion where feasible.".into(),
                        severity_justification: "v1-only signatures on minSdkVersion < 24 permit unauthenticated DEX injection via ZIP/DEX polyglots.".into(),
                        code_fix: None,
                        effort: "low".into(),
                        references: Vec::new(),
                    },
                    standards: Standards {
                        masvs: vec!["MASVS-RESILIENCE-3".into()],
                        mastg: vec!["MASTG-TEST-0038".into()],
                        cwe: vec!["CWE-347".into()],
                        cvss_score: None,
                        cvss_vector: None,
                    },
                    cves: Vec::new(),
                    reachability: Reachability::default(),
                    sources: vec![tool_id.into()],
                    tags: vec!["signing".into(), "janus".into(), "v1-only".into()],
                    occurrences: Vec::new(),
                    origin: Default::default(),
                    origin_reason: String::new(),
                });
            }
            None => {
                let rule_id = "android.signing.v1_only_unknown_min_sdk";
                let key = "v1_only_unknown_min_sdk";
                let id = compute_finding_id(rule_id, "META-INF/", None, key);
                findings.push(Finding {
                    id,
                    rule_id: rule_id.into(),
                    title: "APK uses v1-only JAR signing with unknown minSdkVersion (verify Janus risk)".into(),
                    category: Category::Manifest,
                    severity: Severity::Medium,
                    confidence: Confidence::High,
                    summary: "Only JAR signing (v1) is enabled and minSdkVersion could not be determined; APK Signature Schemes v2/v3/v4 are absent.".into(),
                    impact: "If the app supports Android API < 24, v1-only signing exposes it to Janus DEX-prepending tampering.".into(),
                    evidence: vec![Evidence {
                        file: "META-INF/".into(),
                        line_range: None,
                        snippet: "v1=true, v2=false, v3=false, v3.1=false, v4=false, minSdkVersion=unknown".into(),
                        tool: tool_id.into(),
                        jadx_link: None,
                        symbol: Some(key.into()),
                    }],
                    remediation: Remediation {
                        summary: "Enable APK Signature Scheme v2 (and v3) alongside v1 when signing release builds.".into(),
                        severity_justification: "Missing v2/v3 signatures weaken APK integrity guarantees across Android versions.".into(),
                        code_fix: None,
                        effort: "low".into(),
                        references: Vec::new(),
                    },
                    standards: Standards {
                        masvs: vec!["MASVS-RESILIENCE-3".into()],
                        mastg: vec!["MASTG-TEST-0038".into()],
                        cwe: vec!["CWE-347".into()],
                        cvss_score: None,
                        cvss_vector: None,
                    },
                    cves: Vec::new(),
                    reachability: Reachability::default(),
                    sources: vec![tool_id.into()],
                    tags: vec!["signing".into(), "janus".into(), "v1-only".into()],
                    occurrences: Vec::new(),
                    origin: Default::default(),
                    origin_reason: String::new(),
                });
            }
            _ => {}
        }
    }

    for cert in &info.certificates {
        // Weak signing key size check (RSA/DSA < 2048 bits, EC < 224 bits).
        if let Some(bits) = cert.key_size {
            let algo = cert
                .key_algorithm
                .as_deref()
                .unwrap_or("RSA")
                .to_ascii_uppercase();
            let weak_bits = ((algo.contains("RSA") || algo.contains("DSA")) && bits < 2048)
                || (algo.contains("EC") && bits < 224);
            if weak_bits {
                let rule_id = "android.signing.weak_key_size";
                let key = format!("weak_key_{algo}_{bits}");
                findings.push(Finding {
                    id: compute_finding_id(rule_id, "META-INF/", None, &key),
                    rule_id: rule_id.into(),
                    title: format!("APK signed with weak {algo} key ({bits} bits)"),
                    category: Category::Crypto,
                    severity: Severity::High,
                    confidence: Confidence::Confirmed,
                    summary: format!(
                        "Signing certificate '{}' uses a {bits}-bit {algo} key below modern minimums.",
                        cert.subject
                    ),
                    impact: "Weak signing keys increase the risk of offline key recovery and forged app updates.".into(),
                    evidence: vec![Evidence {
                        file: "META-INF/".into(),
                        line_range: None,
                        snippet: format!("DN: {}\nKey: {algo} {bits} bits", cert.subject),
                        tool: tool_id.into(),
                        jadx_link: None,
                        symbol: Some(key),
                    }],
                    remediation: Remediation {
                        summary: "Re-sign the release APK with at least RSA-2048 (or EC P-256) key material.".into(),
                        severity_justification: "Weak cryptographic signing keys undermine release authenticity.".into(),
                        code_fix: None,
                        effort: "medium".into(),
                        references: Vec::new(),
                    },
                    standards: Standards {
                        masvs: vec!["MASVS-RESILIENCE-3".into(), "MASVS-CRYPTO-1".into()],
                        mastg: vec!["MASTG-TEST-0038".into()],
                        cwe: vec!["CWE-326".into()],
                        cvss_score: None,
                        cvss_vector: None,
                    },
                    cves: Vec::new(),
                    reachability: Reachability::default(),
                    sources: vec![tool_id.into()],
                    tags: vec!["signing".into(), "crypto".into()],
                    occurrences: Vec::new(),
                    origin: Default::default(),
                    origin_reason: String::new(),
                });
            }
        }

        // Weak signature algorithm check (MD5 / SHA-1).
        if let Some(sig_alg) = cert.signature_algorithm.as_deref() {
            let upper = sig_alg.to_ascii_uppercase();
            if upper.contains("MD5") || upper.contains("SHA1") || upper.contains("SHA-1") {
                let is_md5 = upper.contains("MD5");
                let rule_id = "android.signing.weak_signature_algorithm";
                let key = format!("weak_sig_alg_{sig_alg}");
                findings.push(Finding {
                    id: compute_finding_id(rule_id, "META-INF/", None, &key),
                    rule_id: rule_id.into(),
                    title: format!("APK certificate uses weak signature algorithm ({sig_alg})"),
                    category: Category::Crypto,
                    severity: if is_md5 {
                        Severity::High
                    } else {
                        Severity::Medium
                    },
                    confidence: Confidence::Confirmed,
                    summary: format!(
                        "Signing certificate '{}' uses legacy digest algorithm {sig_alg}.",
                        cert.subject
                    ),
                    impact: "MD5 and SHA-1 signatures are vulnerable to collision attacks.".into(),
                    evidence: vec![Evidence {
                        file: "META-INF/".into(),
                        line_range: None,
                        snippet: format!("DN: {}\nSignature algorithm: {sig_alg}", cert.subject),
                        tool: tool_id.into(),
                        jadx_link: None,
                        symbol: Some(key),
                    }],
                    remediation: Remediation {
                        summary: "Sign releases with SHA256withRSA or SHA256withECDSA.".into(),
                        severity_justification:
                            "Legacy hash algorithms weaken signature collision resistance.".into(),
                        code_fix: None,
                        effort: "medium".into(),
                        references: Vec::new(),
                    },
                    standards: Standards {
                        masvs: vec!["MASVS-RESILIENCE-3".into(), "MASVS-CRYPTO-1".into()],
                        mastg: vec!["MASTG-TEST-0038".into()],
                        cwe: vec!["CWE-327".into()],
                        cvss_score: None,
                        cvss_vector: None,
                    },
                    cves: Vec::new(),
                    reachability: Reachability::default(),
                    sources: vec![tool_id.into()],
                    tags: vec!["signing".into(), "crypto".into()],
                    occurrences: Vec::new(),
                    origin: Default::default(),
                    origin_reason: String::new(),
                });
            }
        }
    }

    if info.v4 && !info.v2 && !info.v3 && !info.v3_1 {
        let rule_id = "android.signing.v4_without_v2_v3";
        findings.push(Finding {
            id: compute_finding_id(rule_id, "META-INF/", None, rule_id),
            rule_id: rule_id.into(),
            title: "APK uses v4 (.idsig) signing without v2/v3 embedded scheme".into(),
            category: Category::Manifest,
            severity: Severity::Medium,
            confidence: Confidence::High,
            summary: "Detached APK Signature Scheme v4 (.idsig) was detected without embedded v2/v3 signatures.".into(),
            impact: "Detached .idsig files can be lost or omitted outside incremental installs.".into(),
            evidence: vec![Evidence {
                file: "META-INF/".into(),
                line_range: None,
                snippet: "v4=true, v2=false, v3=false".into(),
                tool: tool_id.into(),
                jadx_link: None,
                symbol: Some("v4_without_v2_v3".into()),
            }],
            remediation: Remediation {
                summary: "Include embedded APK Signature Scheme v2/v3 alongside v4 .idsig.".into(),
                severity_justification: "v4 signatures are designed to accompany v2/v3 schemes.".into(),
                code_fix: None,
                effort: "low".into(),
                references: Vec::new(),
            },
            standards: Standards {
                masvs: vec!["MASVS-RESILIENCE-3".into()],
                mastg: vec!["MASTG-TEST-0038".into()],
                cwe: vec!["CWE-347".into()],
                cvss_score: None,
                cvss_vector: None,
            },
            cves: Vec::new(),
            reachability: Reachability::default(),
            sources: vec![tool_id.into()],
            tags: vec!["signing".into(), "v4".into()],
            occurrences: Vec::new(),
            origin: Default::default(),
            origin_reason: String::new(),
        });
    }

    findings
}

/// Stage 1 adapter wrapping `apksigner verify --verbose --print-certs`.
#[derive(Debug, Clone)]
pub struct ApksignerAdapter {
    executable: PathBuf,
    tool_version: String,
    timeout: Duration,
    cache: Option<DiskCache>,
    semaphore: Option<Arc<Semaphore>>,
    min_sdk_hint: Option<u32>,
}

impl ApksignerAdapter {
    /// Creates an adapter pointing to `executable`.
    pub fn new(executable: PathBuf) -> Self {
        Self {
            executable,
            tool_version: "unknown".into(),
            timeout: Duration::from_secs(60),
            cache: None,
            semaphore: None,
            min_sdk_hint: None,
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

    /// Supplies `minSdkVersion` for v1-only Janus risk evaluation during `normalize`.
    pub fn with_min_sdk(mut self, min_sdk: Option<u32>) -> Self {
        self.min_sdk_hint = min_sdk;
        self
    }
}

#[async_trait]
impl ToolAdapter for ApksignerAdapter {
    fn id(&self) -> &'static str {
        "apksigner"
    }

    fn requires(&self) -> Vec<Requirement> {
        vec![
            Requirement::Java { min_major: 17 },
            Requirement::Binary {
                name: "apksigner".into(),
            },
        ]
    }

    fn applies(&self, ctx: &AppContext) -> bool {
        matches!(ctx.format, InputFormat::Apk)
    }

    async fn run(&self, ctx: &AppContext, out: &Workdir) -> Result<RawOutput, AdapterError> {
        let mut args = vec![
            OsString::from("verify"),
            OsString::from("--verbose"),
            OsString::from("--print-certs"),
        ];
        // Check for detached APK Signature Scheme v4 (.idsig) sibling file.
        let mut idsig_os = ctx.input_path.as_os_str().to_os_string();
        idsig_os.push(".idsig");
        let idsig_path = PathBuf::from(&idsig_os);
        if idsig_path.is_file() {
            args.push(OsString::from("--v4-signature-file"));
            args.push(idsig_os);
        }
        args.push(ctx.input_path.as_os_str().to_os_string());

        let req = RunRequest {
            tool_id: self.id().into(),
            executable: self.executable.clone(),
            args,
            cwd: Some(out.root.clone()),
            timeout: self.timeout,
            tool_version: self.tool_version.clone(),
            input_sha256: ctx.hashes.sha256.clone(),
            permits: 1,
        };
        run_command(&req, self.semaphore.as_deref(), self.cache.as_ref()).await
    }

    fn normalize(&self, raw: RawOutput) -> Vec<Finding> {
        let combined = if raw.stderr.is_empty() {
            raw.stdout
        } else {
            format!("{}\n{}", raw.stdout, raw.stderr)
        };
        let info = parse_apksigner(&combined);
        normalize_signing(&info, self.min_sdk_hint, self.id())
    }

    fn timeout(&self) -> Duration {
        self.timeout
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const V1_ONLY_DEBUG_OUTPUT: &str = "Verifies\r\n\
Verified using v1 scheme (JAR signing): true\r\n\
Verified using v2 scheme (APK Signature Scheme v2): false\r\n\
Verified using v3 scheme (APK Signature Scheme v3): false\r\n\
Verified using v3.1 scheme (APK Signature Scheme v3.1): false\r\n\
Verified using v4 scheme (APK Signature Scheme v4): false\r\n\
Number of signers: 1\r\n\
Signer #1 certificate DN: CN=Android Debug, O=Android, C=US\r\n\
Signer #1 certificate SHA-256 digest: A1B2C3D4\r\n\
Signer #1 certificate SHA-1 digest: 11223344\r\n\
Signer #1 certificate MD5 digest: 55667788\r\n\
Signer #1 key algorithm: RSA\r\n\
Signer #1 key size (bits): 2048\r\n\
WARNING: META-INF/services/foo not protected by signature.\r\n";

    #[test]
    fn parses_apksigner_schemes_and_certs() {
        let info = parse_apksigner(V1_ONLY_DEBUG_OUTPUT);
        assert_eq!(
            info.verification,
            starcy_model::SigningVerificationStatus::CryptoVerified
        );
        assert!(info.v1);
        assert!(!info.v2);
        assert!(!info.v3);
        assert!(!info.v3_1);
        assert!(!info.v4);
        assert_eq!(info.warnings.len(), 1);
        assert_eq!(info.certificates.len(), 1);
        let cert = &info.certificates[0];
        assert_eq!(cert.subject, "CN=Android Debug, O=Android, C=US");
        assert_eq!(cert.sha256_fingerprint, "a1b2c3d4");
        assert_eq!(cert.sha1_fingerprint.as_deref(), Some("11223344"));
        assert_eq!(cert.md5_fingerprint.as_deref(), Some("55667788"));
        assert_eq!(cert.key_algorithm.as_deref(), Some("RSA"));
        assert_eq!(cert.key_size, Some(2048));
        assert!(cert.is_debug_cert);
    }

    #[test]
    fn emits_debug_cert_and_janus_only_when_min_sdk_below_24() {
        let info = parse_apksigner(V1_ONLY_DEBUG_OUTPUT);

        let low_sdk = normalize_signing(&info, Some(21), "apksigner");
        assert!(low_sdk
            .iter()
            .any(|f| f.rule_id == "android.signing.debug_certificate"));
        assert!(low_sdk
            .iter()
            .any(|f| f.rule_id == "android.signing.janus_v1_only"));

        let api_24 = normalize_signing(&info, Some(24), "apksigner");
        assert!(api_24
            .iter()
            .any(|f| f.rule_id == "android.signing.debug_certificate"));
        assert!(!api_24
            .iter()
            .any(|f| f.rule_id == "android.signing.janus_v1_only"));
    }

    #[test]
    fn handles_failed_verification_and_release_v2_cert() {
        let failed = parse_apksigner("DOES NOT VERIFY\nERROR: Missing META-INF/MANIFEST.MF\n");
        let findings = normalize_signing(&failed, Some(21), "apksigner");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "android.signing.verification_failed");

        let ok_release = "Verifies\n\
Verified using v1 scheme (JAR signing): true\n\
Verified using v2 scheme (APK Signature Scheme v2): true\n\
Verified using v3 scheme (APK Signature Scheme v3): true\n\
Signer #1 certificate DN: CN=Example Corp, O=Example, C=US\n\
Signer #1 certificate SHA-256 digest: deadbeef\n";
        let info = parse_apksigner(ok_release);
        assert_eq!(
            info.verification,
            starcy_model::SigningVerificationStatus::CryptoVerified
        );
        assert!(info.v1 && info.v2 && info.v3);
        assert!(normalize_signing(&info, Some(21), "apksigner").is_empty());
    }
}
