//! Application metadata, Android components, signing, packer, and framework types.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Supported input package formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InputFormat {
    Apk,
    Aab,
    Xapk,
    Apks,
    Dex,
    Jar,
    Unknown,
}

/// Detected application framework/runtime technology.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FrameworkKind {
    JavaKotlin,
    Flutter,
    ReactNativeHermes,
    ReactNativeJsc,
    UnityMono,
    UnityIl2Cpp,
    Xamarin,
    DotNetMaui,
    Cordova,
    Ionic,
    Capacitor,
    Unknown,
}

/// Android component kind declared in `AndroidManifest.xml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComponentKind {
    Activity,
    ActivityAlias,
    Service,
    Receiver,
    Provider,
}

/// Declared Android component from manifest analysis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Component {
    /// Fully qualified class name.
    pub name: String,
    /// Component type.
    pub kind: ComponentKind,
    /// Whether the component is exported to other apps.
    pub exported: bool,
    /// Whether `exported` was explicitly set in the manifest (vs. inferred).
    #[serde(default)]
    pub exported_explicit: bool,
    /// Optional guarding permission (`android:permission`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permission: Option<String>,
    /// Optional read permission (content providers).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_permission: Option<String>,
    /// Optional write permission (content providers).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write_permission: Option<String>,
    /// Content provider authorities, if applicable.
    #[serde(default)]
    pub authorities: Vec<String>,
    /// Whether `grantUriPermissions` is enabled (content providers).
    #[serde(default)]
    pub grant_uri_permissions: bool,
    /// Declared intent filters.
    #[serde(default)]
    pub intent_filters: Vec<IntentFilter>,
    /// Associated deep links extracted from intent filters.
    #[serde(default)]
    pub deep_links: Vec<DeepLink>,
}

/// Summarized exported component entry for attack-surface maps and hints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedComponent {
    /// Fully qualified component class name.
    pub name: String,
    /// Component type.
    pub kind: ComponentKind,
    /// Optional guarding permission.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permission: Option<String>,
    /// Optional read permission (content providers).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_permission: Option<String>,
    /// Optional write permission (content providers).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write_permission: Option<String>,
    /// Provider authorities declared on exported content providers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub authorities: Vec<String>,
    /// Actions handled by the component's intent filters.
    #[serde(default)]
    pub actions: Vec<String>,
    /// Deep links routing to this component.
    #[serde(default)]
    pub deep_links: Vec<DeepLink>,
    /// Risk reason explaining why this exported component is notable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_note: Option<String>,
}

/// Intent filter attached to an Android component.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct IntentFilter {
    #[serde(default)]
    pub actions: Vec<String>,
    #[serde(default)]
    pub categories: Vec<String>,
    #[serde(default)]
    pub data_schemes: Vec<String>,
    #[serde(default)]
    pub data_hosts: Vec<String>,
    #[serde(default)]
    pub data_paths: Vec<String>,
    #[serde(default)]
    pub data_mime_types: Vec<String>,
    #[serde(default)]
    pub auto_verify: bool,
}

/// Deep link / App Link entry derived from an intent filter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeepLink {
    /// URI scheme (e.g., `https`, `myapp`).
    pub scheme: String,
    /// Optional host pattern.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// Optional path / pathPrefix / pathPattern.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Target component name.
    pub component: String,
    /// Whether `android:autoVerify="true"` is declared.
    #[serde(default)]
    pub auto_verify: bool,
}

/// Declared or requested Android permission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionDecl {
    /// Permission name (e.g., `android.permission.CAMERA`).
    pub name: String,
    /// Whether it is a `<uses-permission>` request or `<permission>` definition.
    #[serde(default)]
    pub is_definition: bool,
    /// Protection level for defined permissions (e.g., `signature`, `dangerous`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protection_level: Option<String>,
    /// Optional `maxSdkVersion` attribute.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_sdk_version: Option<u32>,
}

/// Core metadata extracted from manifest and badging tools.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AppMetadata {
    /// Android package name / applicationId.
    #[serde(default)]
    pub package_name: String,
    /// User-visible application label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_name: Option<String>,
    /// `versionName`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_name: Option<String>,
    /// `versionCode`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_code: Option<i64>,
    /// `minSdkVersion`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_sdk: Option<u32>,
    /// `targetSdkVersion`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_sdk: Option<u32>,
    /// `compileSdkVersion`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compile_sdk: Option<u32>,
    /// `android:debuggable`.
    #[serde(default)]
    pub debuggable: bool,
    /// `android:allowBackup`.
    #[serde(default)]
    pub allow_backup: Option<bool>,
    /// `android:usesCleartextTraffic`.
    #[serde(default)]
    pub uses_cleartext_traffic: Option<bool>,
    /// `android:networkSecurityConfig` resource reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_security_config: Option<String>,
    /// `android:extractNativeLibs`.
    #[serde(default)]
    pub extract_native_libs: Option<bool>,
    /// `application` class name, if specified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application_class: Option<String>,
    /// Detected framework(s).
    #[serde(default)]
    pub frameworks: Vec<FrameworkKind>,
    /// Supported ABIs discovered in `lib/<abi>/`.
    #[serde(default)]
    pub abis: Vec<String>,
    /// Requested and defined permissions.
    #[serde(default)]
    pub permissions: Vec<PermissionDecl>,
    /// Declared components.
    #[serde(default)]
    pub components: Vec<Component>,
    /// Parsed `network_security_config.xml` summary, if present (WP4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nsc_summary: Option<crate::analysis::NetworkSecurityConfigSummary>,
}

/// Cryptographic verification state of an APK's signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SigningVerificationStatus {
    /// Cryptographically verified by a full verifier (e.g., `apksigner`).
    CryptoVerified,
    /// Cryptographic verification explicitly failed.
    Failed,
    /// Signature block/JAR entries are structurally present, but not cryptographically verified.
    StructureOnly,
    /// No signing structure detected (or not yet inspected).
    #[default]
    Unsigned,
}

/// APK signing verification result from `apksigner` or native structure inspection.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SigningInfo {
    /// Overall signature verification status.
    #[serde(default)]
    pub verification: SigningVerificationStatus,
    /// JAR signing (v1) present and valid.
    #[serde(default)]
    pub v1: bool,
    /// APK Signature Scheme v2 present and valid.
    #[serde(default)]
    pub v2: bool,
    /// APK Signature Scheme v3 present and valid.
    #[serde(default)]
    pub v3: bool,
    /// APK Signature Scheme v3.1 present and valid.
    #[serde(default)]
    pub v3_1: bool,
    /// APK Signature Scheme v4 present and valid.
    #[serde(default)]
    pub v4: bool,
    /// Signer certificates.
    #[serde(default)]
    pub certificates: Vec<CertInfo>,
    /// Warnings emitted by the verifier.
    #[serde(default)]
    pub warnings: Vec<String>,
    /// Errors emitted by the verifier.
    #[serde(default)]
    pub errors: Vec<String>,
}

/// X.509 signing certificate summary.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CertInfo {
    /// Certificate subject distinguished name.
    pub subject: String,
    /// Certificate issuer distinguished name.
    pub issuer: String,
    /// SHA-256 fingerprint (lowercase hex).
    pub sha256_fingerprint: String,
    /// SHA-1 fingerprint (lowercase hex), if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha1_fingerprint: Option<String>,
    /// MD5 fingerprint (lowercase hex), if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub md5_fingerprint: Option<String>,
    /// Public key algorithm (e.g., `RSA`, `EC`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_algorithm: Option<String>,
    /// Public key size in bits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_size: Option<u32>,
    /// Signature algorithm (e.g., `SHA256withRSA`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_algorithm: Option<String>,
    /// Validity start timestamp, if parsed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_from: Option<DateTime<Utc>>,
    /// Validity end timestamp, if parsed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_to: Option<DateTime<Utc>>,
    /// True if certificate appears to be a debug/test signing cert.
    #[serde(default)]
    pub is_debug_cert: bool,
}

/// Packer, protector, obfuscator, or compiler detection from APKiD or YARA.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackerDetection {
    /// File inspected (e.g., `classes.dex`).
    pub file: String,
    /// Classification kind (`packer`, `protector`, `obfuscator`, `compiler`, `anti_vm`, etc.).
    pub kind: String,
    /// Detected name/signature.
    pub name: String,
    /// Source tool that emitted this detection.
    pub source: String,
}
