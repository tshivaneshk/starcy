//! `dynamic_hints.json` generator tailored for the sibling Frida analyzer (`dimic`).

use std::collections::BTreeSet;

use starcy_model::{
    Category, CodeLocationHint, DeepLink, DynamicHints, ExportedComponent, Finding, Report,
    WebViewBridgeHint,
};

use crate::error::ReportError;
use crate::json_out::{normalize_hints, sort_json_keys};

/// Builds deterministic `DynamicHints` from a `Report` for dynamic instrumentation.
pub fn build_dynamic_hints(report: &Report) -> DynamicHints {
    let mut hints = report.dynamic_hints.clone().unwrap_or_default();
    hints.schema_version = "1.0".to_string();
    if hints.package_name.is_empty() {
        hints.package_name = report.metadata.package_name.clone();
    }

    let mut seen_exported: BTreeSet<(String, String)> = hints
        .exported_components
        .iter()
        .map(|c| (format!("{:?}", c.kind), c.name.clone()))
        .collect();

    for comp in &report.metadata.components {
        if comp.exported {
            let key = (format!("{:?}", comp.kind), comp.name.clone());
            if seen_exported.insert(key) {
                let mut actions: Vec<String> = comp
                    .intent_filters
                    .iter()
                    .flat_map(|f| f.actions.iter().cloned())
                    .collect();
                actions.sort();
                actions.dedup();
                let risk_note = if comp.permission.is_none() {
                    Some("exported without guarding permission".to_string())
                } else {
                    None
                };
                hints.exported_components.push(ExportedComponent {
                    name: comp.name.clone(),
                    kind: comp.kind,
                    permission: comp.permission.clone(),
                    read_permission: comp.read_permission.clone(),
                    write_permission: comp.write_permission.clone(),
                    authorities: comp.authorities.clone(),
                    actions,
                    deep_links: comp.deep_links.clone(),
                    risk_note,
                });
            }
        }
        for dl in &comp.deep_links {
            let link: DeepLink = dl.clone();
            hints.deep_links.push(link);
        }
    }

    for lib in &report.native_libs {
        hints.native_libs.push(lib.name.clone());
    }

    if let Some(app_cls) = &report.metadata.application_class {
        if !app_cls.is_empty() {
            hints.interesting_classes.push(app_cls.clone());
        }
    }

    for finding in &report.findings {
        extract_hints_from_finding(finding, &mut hints);
    }

    normalize_hints(&mut hints);
    hints
}

/// Renders `dynamic_hints.json` as deterministic, pretty-printed JSON.
pub fn render_dynamic_hints(report: &Report) -> Result<String, ReportError> {
    let hints = build_dynamic_hints(report);
    let value = serde_json::to_value(&hints).map_err(|source| ReportError::Serialization {
        format: "dynamic_hints.json",
        source,
    })?;
    let sorted = sort_json_keys(value);
    serde_json::to_string_pretty(&sorted).map_err(|source| ReportError::Serialization {
        format: "dynamic_hints.json",
        source,
    })
}

fn extract_hints_from_finding(finding: &Finding, hints: &mut DynamicHints) {
    let haystack = format!(
        "{} {} {} {}",
        finding.rule_id,
        finding.title,
        finding.summary,
        finding.tags.join(" ")
    )
    .to_ascii_lowercase();

    let is_webview = haystack.contains("webview")
        || haystack.contains("addjavascriptinterface")
        || haystack.contains("js_bridge");
    let is_crypto = finding.category == Category::Crypto
        || haystack.contains("cipher")
        || haystack.contains("messagedigest")
        || haystack.contains("secretkeyspec");
    let is_pinning = haystack.contains("pinning")
        || haystack.contains("trustmanager")
        || haystack.contains("hostnameverifier")
        || haystack.contains("certificatepinner")
        || haystack.contains("x509trustmanager")
        || haystack.contains("networksecurity")
        || haystack.contains("network_security");
    let is_interesting = matches!(
        finding.category,
        Category::Components | Category::Malware | Category::Secrets | Category::Storage
    ) || haystack.contains("root")
        || haystack.contains("frida")
        || haystack.contains("tamper")
        || haystack.contains("debug");

    for ev in &finding.evidence {
        let class_name = class_name_from_path_or_symbol(&ev.file, ev.symbol.as_deref());
        let snippet_lower = ev.snippet.to_ascii_lowercase();

        if is_webview || snippet_lower.contains("addjavascriptinterface") {
            let iface = extract_js_interface_name(&ev.snippet)
                .unwrap_or_else(|| "unknownBridge".to_string());
            let location = ev
                .line_range
                .map(|lr| format!("{}:{}", ev.file, lr.start))
                .or_else(|| Some(ev.file.clone()));
            hints.webview_js_bridges.push(WebViewBridgeHint {
                interface_name: iface,
                class_name: class_name.clone(),
                location,
            });
        }

        if is_crypto {
            let api = ev
                .symbol
                .clone()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| finding.rule_id.clone());
            hints.crypto_call_sites.push(CodeLocationHint {
                class_name: class_name.clone(),
                method_name: None,
                api,
                file: Some(ev.file.clone()),
                line: ev.line_range.map(|lr| lr.start),
            });
        }

        let normalized_file = ev.file.replace('\\', "/").to_ascii_uppercase();
        let is_meta_inf =
            normalized_file.starts_with("META-INF/") || normalized_file.contains("/META-INF/");
        if is_pinning && !class_name.is_empty() && !is_meta_inf {
            hints.pinning_classes.push(class_name.clone());
        }

        if is_interesting && !class_name.is_empty() {
            hints.interesting_classes.push(class_name);
        }
    }
}

fn class_name_from_path_or_symbol(file: &str, symbol: Option<&str>) -> String {
    if let Some(sym) = symbol {
        let trimmed = sym.trim();
        if trimmed.contains('.') && !trimmed.contains(' ') {
            return trimmed.to_string();
        }
    }
    let normalized = file.replace('\\', "/");
    let stripped = normalized
        .trim_start_matches("sources/")
        .trim_start_matches("jadx/sources/")
        .trim_start_matches("java/")
        .trim_start_matches("smali/");
    let without_ext = stripped
        .strip_suffix(".java")
        .or_else(|| stripped.strip_suffix(".kt"))
        .or_else(|| stripped.strip_suffix(".smali"))
        .unwrap_or(stripped);
    if without_ext.contains('/') && !without_ext.ends_with(".xml") {
        without_ext.replace('/', ".")
    } else {
        without_ext.to_string()
    }
}

fn extract_js_interface_name(snippet: &str) -> Option<String> {
    let idx = snippet.find("addJavascriptInterface")?;
    let rest = &snippet[idx..];
    let comma_idx = rest.find(',')?;
    let after_comma = &rest[comma_idx + 1..];
    let first_quote = after_comma.find('"')?;
    let after_first = &after_comma[first_quote + 1..];
    let second_quote = after_first.find('"')?;
    let name = after_first[..second_quote].trim();
    if name.is_empty() {
        None
    } else {
        Some(name.to_string())
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use starcy_model::{Component, ComponentKind};

    #[test]
    fn int01_build_dynamic_hints_emits_provider_authorities_and_permissions() {
        let mut hints = DynamicHints::default();
        let comp = Component {
            name: "com.example.app.DataProvider".to_string(),
            kind: ComponentKind::Provider,
            exported: true,
            exported_explicit: true,
            permission: None,
            read_permission: Some("com.example.READ".to_string()),
            write_permission: Some("com.example.WRITE".to_string()),
            authorities: vec!["com.example.app.provider".to_string()],
            grant_uri_permissions: false,
            intent_filters: Vec::new(),
            deep_links: Vec::new(),
        };
        hints.exported_components.push(ExportedComponent {
            name: comp.name.clone(),
            kind: comp.kind,
            permission: comp.permission.clone(),
            read_permission: comp.read_permission.clone(),
            write_permission: comp.write_permission.clone(),
            authorities: comp.authorities.clone(),
            actions: Vec::new(),
            deep_links: Vec::new(),
            risk_note: None,
        });
        let json = serde_json::to_value(&hints).expect("serialize");
        let arr = json["exported_components"].as_array().expect("array");
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0]["authorities"][0], "com.example.app.provider");
        assert_eq!(arr[0]["read_permission"], "com.example.READ");
        assert_eq!(arr[0]["write_permission"], "com.example.WRITE");
    }
}
