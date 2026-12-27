//! Shared domain model for the Starcy Android static-analysis engine.

pub mod analysis;
pub mod component;
pub mod context;
pub mod error;
pub mod finding;
pub mod hints;
pub mod id;
pub mod purl;
pub mod report;

pub use analysis::{
    BehaviorChain, CallEdge, CallGraphIndex, CallGraphMeta, ChecksecResult, CveCheckStatus,
    EndpointKind, NativeLibInfo, NativeLibRole, NetworkEndpoint, NetworkSecurityConfigSummary,
    NscDomainRule, NscPinSet, SbomComponent, SecretFinding, StageHealth, StageStatus, TaintPath,
};
pub use component::{
    AppMetadata, CertInfo, Component, ComponentKind, DeepLink, ExportedComponent, FrameworkKind,
    InputFormat, IntentFilter, PackerDetection, PermissionDecl, SigningInfo,
    SigningVerificationStatus,
};
pub use context::{
    AppContext, FileInventoryEntry, Hashes, RawOutput, Requirement, SplitArtifact, Workdir,
};
pub use error::ModelError;
pub use finding::{
    Category, CodeSnippetFix, Confidence, CveRef, Evidence, Finding, LineRange, Origin,
    Reachability, ReachabilityLevel, Remediation, Severity, Standards,
};
pub use hints::{CodeLocationHint, DynamicHints, WebViewBridgeHint};
pub use id::{
    compute_finding_id, finding_id_from_primary, sort_components, sort_cves, sort_findings,
    sort_stage_health,
};
pub use purl::{
    clean_component_version, display_component_coord_version, normalize_purl, normalize_purl_type,
    strip_purl_version_and_qualifiers,
};
pub use report::{
    CacheMode, CoverageSummary, DiffReport, MasvsControlResult, MasvsStatus, Report,
    ScoreBreakdown, ScoreDeduction, SuppressedFinding,
};
