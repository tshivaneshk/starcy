//! Parser for Android `network_security_config.xml` (WP4).
//!
//! Extracts `<base-config>`, `<domain-config>`, `<trust-anchors>` (user CAs),
//! `<pin-set>` (including expiration date comparison), and `<debug-overrides>`.

use std::path::Path;

use chrono::Utc;
use quick_xml::events::Event;
use quick_xml::Reader;
use starcy_model::{
    compute_finding_id, Category, Confidence, Evidence, Finding, NetworkSecurityConfigSummary,
    NscDomainRule, NscPinSet, Reachability, Remediation, Severity, Standards,
};

const TOOL_ID: &str = "starcy-native";

/// Parses `network_security_config.xml` text and returns its structured summary
/// plus security findings for user CA trust anchors, cleartext domain permits,
/// and expired certificate pins.
pub fn parse_network_security_config_xml(
    xml: &str,
    rel_path: &str,
) -> (NetworkSecurityConfigSummary, Vec<Finding>) {
    let mut summary = NetworkSecurityConfigSummary {
        file: rel_path.replace('\\', "/"),
        ..Default::default()
    };
    let mut findings = Vec::new();

    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);
    let mut buf = Vec::new();

    let mut in_base = false;
    let mut in_debug = false;
    let mut in_domain_cfg = false;
    let mut in_domain_tag = false;
    let mut in_pin_set = false;
    let mut current_rule: Option<NscDomainRule> = None;
    let mut current_pin_set: Option<NscPinSet> = None;

    let today = Utc::now().format("%Y-%m-%d").to_string();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                let name = String::from_utf8_lossy(e.name().as_ref()).to_string();
                let attrs = collect_attrs(&e);
                match name.as_str() {
                    "base-config" => {
                        in_base = true;
                        summary.base_cleartext_permitted =
                            find_bool_attr(&attrs, "cleartextTrafficPermitted");
                    }
                    "debug-overrides" => {
                        in_debug = true;
                        summary.has_debug_overrides = true;
                    }
                    "domain-config" => {
                        in_domain_cfg = true;
                        current_rule = Some(NscDomainRule {
                            cleartext_permitted: find_bool_attr(
                                &attrs,
                                "cleartextTrafficPermitted",
                            ),
                            ..Default::default()
                        });
                    }
                    "domain" if in_domain_cfg => {
                        in_domain_tag = true;
                    }
                    "pin-set" => {
                        in_pin_set = true;
                        let expiration = find_attr(&attrs, "expiration");
                        let expired = expiration
                            .as_deref()
                            .is_some_and(|exp| exp.len() >= 10 && exp < today.as_str());
                        current_pin_set = Some(NscPinSet {
                            expiration,
                            pin_count: 0,
                            expired,
                        });
                    }
                    "certificates" => {
                        if let Some(src) = find_attr(&attrs, "src") {
                            if src.eq_ignore_ascii_case("user") {
                                if in_debug {
                                    summary.debug_trusts_user_ca = true;
                                } else if in_base {
                                    summary.base_trusts_user_ca = true;
                                } else if let Some(rule) = current_rule.as_mut() {
                                    rule.trusts_user_ca = true;
                                }
                            }
                        }
                    }
                    "pin" if in_pin_set => {
                        if let Some(ps) = current_pin_set.as_mut() {
                            ps.pin_count += 1;
                        }
                    }
                    _ => {}
                }
            }
            Ok(Event::Empty(e)) => {
                let name = String::from_utf8_lossy(e.name().as_ref()).to_string();
                let attrs = collect_attrs(&e);
                match name.as_str() {
                    "certificates" => {
                        if let Some(src) = find_attr(&attrs, "src") {
                            if src.eq_ignore_ascii_case("user") {
                                if in_debug {
                                    summary.debug_trusts_user_ca = true;
                                } else if in_base {
                                    summary.base_trusts_user_ca = true;
                                } else if let Some(rule) = current_rule.as_mut() {
                                    rule.trusts_user_ca = true;
                                }
                            }
                        }
                    }
                    "pin" if in_pin_set => {
                        if let Some(ps) = current_pin_set.as_mut() {
                            ps.pin_count += 1;
                        }
                    }
                    _ => {}
                }
            }
            Ok(Event::Text(t)) => {
                if in_domain_tag {
                    let domain = t.unescape().map(|s| s.to_string()).unwrap_or_default();
                    let trimmed = domain.trim();
                    if !trimmed.is_empty() {
                        if let Some(rule) = current_rule.as_mut() {
                            rule.domains.push(trimmed.to_string());
                        }
                    }
                }
            }
            Ok(Event::End(e)) => {
                let name = String::from_utf8_lossy(e.name().as_ref()).to_string();
                match name.as_str() {
                    "base-config" => in_base = false,
                    "debug-overrides" => in_debug = false,
                    "domain" => in_domain_tag = false,
                    "pin-set" => {
                        in_pin_set = false;
                        if let Some(ps) = current_pin_set.take() {
                            if let Some(rule) = current_rule.as_mut() {
                                rule.pin_set = Some(ps);
                            }
                        }
                    }
                    "domain-config" => {
                        in_domain_cfg = false;
                        if let Some(rule) = current_rule.take() {
                            summary.domain_rules.push(rule);
                        }
                    }
                    _ => {}
                }
            }
            Ok(Event::Eof) => break,
            Err(_) => break,
            _ => {}
        }
        buf.clear();
    }

    // Emit actionable findings from parsed NSC summary.
    if summary.base_cleartext_permitted == Some(true) {
        findings.push(nsc_finding(
            "manifest.nsc_cleartext_permitted",
            "Network Security Config permits cleartext HTTP traffic (base-config)",
            Severity::Medium,
            &summary.file,
            "<base-config cleartextTrafficPermitted=\"true\">",
            "Set `cleartextTrafficPermitted=\"false\"` in `<base-config>` and serve all endpoints over HTTPS.",
            "CWE-319",
        ));
    }

    if summary.base_trusts_user_ca {
        findings.push(nsc_finding(
            "manifest.nsc_user_ca",
            "Network Security Config trusts user-installed CA certificates (base-config)",
            Severity::Medium,
            &summary.file,
            "<base-config><trust-anchors><certificates src=\"user\" /></trust-anchors></base-config>",
            "Remove `<certificates src=\"user\" />` from `<base-config>` (keep it only in `<debug-overrides>`).",
            "CWE-295",
        ));
    }

    for rule in &summary.domain_rules {
        let domain_label = if rule.domains.is_empty() {
            "unspecified domain".to_string()
        } else {
            rule.domains.join(", ")
        };
        if rule.cleartext_permitted == Some(true) {
            findings.push(nsc_finding(
                "manifest.nsc_domain_cleartext_permitted",
                &format!("NSC permits cleartext HTTP traffic for {domain_label}"),
                Severity::Medium,
                &summary.file,
                &format!("domain-config ({domain_label}) cleartextTrafficPermitted=\"true\""),
                "Remove `cleartextTrafficPermitted=\"true\"` from `<domain-config>` rules and enforce HTTPS.",
                "CWE-319",
            ));
        }
        if rule.trusts_user_ca {
            findings.push(nsc_finding(
                "manifest.nsc_user_ca",
                &format!("NSC trusts user CA certificates for {domain_label}"),
                Severity::Medium,
                &summary.file,
                &format!("domain-config ({domain_label}) trusts src=\"user\""),
                "Remove `<certificates src=\"user\" />` from production `<domain-config>` rules.",
                "CWE-295",
            ));
        }
        if let Some(ps) = &rule.pin_set {
            if ps.expired {
                let exp = ps.expiration.as_deref().unwrap_or("unknown");
                findings.push(nsc_finding(
                    "manifest.nsc_expired_pin",
                    &format!("Expired certificate pin-set ({exp}) for {domain_label}"),
                    Severity::Medium,
                    &summary.file,
                    &format!("<pin-set expiration=\"{exp}\"> ({} pins)", ps.pin_count),
                    "Rotate pins and update the `expiration` date in `network_security_config.xml`.",
                    "CWE-295",
                ));
            }
        }
    }

    (summary, findings)
}

/// Attempts to locate and parse `network_security_config.xml` (or the custom `@xml/...`
/// resource referenced by the manifest) inside `extracted_dir` or an `apktool/` decode directory.
/// Supports both plain XML and compiled binary AXML.
pub fn parse_nsc_from_dir(
    extracted_dir: &Path,
) -> Option<(NetworkSecurityConfigSummary, Vec<Finding>)> {
    parse_nsc_from_dirs(&[extracted_dir], None)
}

/// Searches candidate resource roots (e.g. `apktool/`, `extracted/`, `extracted/base/`)
/// for the network security config XML, decoding binary AXML in-process when needed.
pub fn parse_nsc_from_dirs(
    roots: &[&Path],
    manifest_ref: Option<&str>,
) -> Option<(NetworkSecurityConfigSummary, Vec<Finding>)> {
    let mut names = vec!["network_security_config.xml".to_string()];
    if let Some(r) = manifest_ref {
        if let Some(stem) = r.trim().strip_prefix("@xml/") {
            let custom = format!("{stem}.xml");
            if !custom.contains('/') && !custom.contains('\\') && !custom.contains("..") {
                names.insert(0, custom);
            }
        }
    }
    for root in roots {
        for sub in ["res/xml", "base/res/xml"] {
            for name in &names {
                let candidate = root.join(sub).join(name);
                if candidate.is_file() {
                    if let Ok(xml) = crate::manifest::read_android_xml_file(&candidate) {
                        let rel = format!("res/xml/{name}");
                        return Some(parse_network_security_config_xml(&xml, &rel));
                    }
                }
            }
        }
    }
    None
}

fn collect_attrs(e: &quick_xml::events::BytesStart<'_>) -> Vec<(String, String)> {
    e.attributes()
        .flatten()
        .filter_map(|a| {
            let k = String::from_utf8_lossy(a.key.as_ref()).to_string();
            let v = a.unescape_value().ok()?.to_string();
            Some((k, v))
        })
        .collect()
}

fn find_attr(attrs: &[(String, String)], key: &str) -> Option<String> {
    attrs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.clone())
}

fn find_bool_attr(attrs: &[(String, String)], key: &str) -> Option<bool> {
    match find_attr(attrs, key)?.to_ascii_lowercase().as_str() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

fn nsc_finding(
    rule_id: &str,
    title: &str,
    severity: Severity,
    file: &str,
    snippet: &str,
    remediation: &str,
    cwe: &str,
) -> Finding {
    let id = compute_finding_id(rule_id, file, None, title);
    Finding {
        id,
        rule_id: rule_id.to_string(),
        title: title.to_string(),
        category: Category::Network,
        severity,
        confidence: Confidence::Confirmed,
        summary: title.to_string(),
        impact: "Weakens TLS certificate validation or pinning enforcement.".to_string(),
        evidence: vec![Evidence {
            file: file.to_string(),
            line_range: None,
            snippet: snippet.to_string(),
            tool: TOOL_ID.to_string(),
            jadx_link: None,
            symbol: Some(rule_id.to_string()),
        }],
        remediation: Remediation {
            summary: remediation.to_string(),
            severity_justification: "Directly parsed from network_security_config.xml.".to_string(),
            code_fix: None,
            effort: "low".to_string(),
            references: Vec::new(),
        },
        standards: Standards {
            masvs: vec!["MASVS-NETWORK-2".to_string()],
            mastg: Vec::new(),
            cwe: vec![cwe.to_string()],
            cvss_score: None,
            cvss_vector: None,
        },
        cves: Vec::new(),
        reachability: Reachability::default(),
        sources: vec![TOOL_ID.to_string()],
        tags: vec!["network".to_string(), "nsc".to_string()],
        occurrences: Vec::new(),
        origin: starcy_model::Origin::FirstParty,
        origin_reason: format!("App-level configuration file '{file}'"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_user_ca_and_expired_pin_set_wp4() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
  <base-config cleartextTrafficPermitted="false">
    <trust-anchors>
      <certificates src="system" />
      <certificates src="user" />
    </trust-anchors>
  </base-config>
  <domain-config cleartextTrafficPermitted="false">
    <domain includeSubdomains="true">api.example.com</domain>
    <pin-set expiration="2020-01-01">
      <pin digest="SHA-256">AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</pin>
    </pin-set>
  </domain-config>
  <debug-overrides>
    <trust-anchors>
      <certificates src="user" />
    </trust-anchors>
  </debug-overrides>
</network-security-config>"#;

        let (summary, findings) =
            parse_network_security_config_xml(xml, "res/xml/network_security_config.xml");
        assert_eq!(summary.base_cleartext_permitted, Some(false));
        assert!(summary.base_trusts_user_ca);
        assert!(summary.has_debug_overrides);
        assert!(summary.debug_trusts_user_ca);
        assert_eq!(summary.domain_rules.len(), 1);
        assert!(summary.domain_rules[0]
            .pin_set
            .as_ref()
            .is_some_and(|p| p.expired));
        assert!(findings.iter().any(|f| f.rule_id == "manifest.nsc_user_ca"));
        assert!(findings
            .iter()
            .any(|f| f.rule_id == "manifest.nsc_expired_pin"));
    }
}
