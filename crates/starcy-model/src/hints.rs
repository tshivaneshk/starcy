//! Dynamic instrumentation hints emitted as `dynamic_hints.json` for Frida workflows.

use serde::{Deserialize, Serialize};

use crate::component::{DeepLink, ExportedComponent};

/// Hints exported by Starcy to guide dynamic analysis (sibling Frida project).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DynamicHints {
    /// Schema version of `dynamic_hints.json`.
    #[serde(default = "default_hints_schema")]
    pub schema_version: String,
    /// Target Android package name.
    pub package_name: String,
    /// Exported components worth probing dynamically.
    #[serde(default)]
    pub exported_components: Vec<ExportedComponent>,
    /// Deep links and App Links.
    #[serde(default)]
    pub deep_links: Vec<DeepLink>,
    /// WebView JavaScript bridge registrations (`addJavascriptInterface`).
    #[serde(default)]
    pub webview_js_bridges: Vec<WebViewBridgeHint>,
    /// Cryptography API call sites worth hooking.
    #[serde(default)]
    pub crypto_call_sites: Vec<CodeLocationHint>,
    /// Certificate pinning / TrustManager / HostnameVerifier classes.
    #[serde(default)]
    pub pinning_classes: Vec<String>,
    /// Native shared libraries of interest.
    #[serde(default)]
    pub native_libs: Vec<String>,
    /// Other interesting classes (auth, storage, anti-tamper, root checks).
    #[serde(default)]
    pub interesting_classes: Vec<String>,
}

fn default_hints_schema() -> String {
    "1.0".to_string()
}

/// WebView JS bridge interface hint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebViewBridgeHint {
    /// JavaScript interface name exposed on `window.<name>`.
    pub interface_name: String,
    /// Backing Java/Kotlin class name.
    pub class_name: String,
    /// File/method where `addJavascriptInterface` was called.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
}

/// Generic code location hint for dynamic hooking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeLocationHint {
    /// Fully qualified class name.
    pub class_name: String,
    /// Method name if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method_name: Option<String>,
    /// API or pattern matched.
    pub api: String,
    /// Relative source file path, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    /// Optional 1-based line number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
}
