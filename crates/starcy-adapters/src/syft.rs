//! `syft` CycloneDX JSON SBOM parser and [`ToolAdapter`] implementation.

use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde::Deserialize;
use starcy_model::{
    normalize_purl, AppContext, Finding, RawOutput, Requirement, SbomComponent, Workdir,
};
use tokio::sync::Semaphore;

use crate::adapter::{AdapterError, ToolAdapter};
use crate::runner::{run_command, DiskCache, RunRequest};

#[derive(Debug, Deserialize)]
struct CycloneDxBom {
    #[serde(default)]
    components: Vec<CycloneDxComponent>,
}

#[derive(Debug, Deserialize)]
struct CycloneDxComponent {
    #[serde(default)]
    name: String,
    #[serde(default)]
    group: Option<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    purl: Option<String>,
    #[serde(rename = "bom-ref", default)]
    bom_ref: Option<String>,
    #[serde(default)]
    licenses: Vec<CycloneDxLicenseEntry>,
    #[serde(default)]
    properties: Vec<CycloneDxProperty>,
}

#[derive(Debug, Deserialize)]
struct CycloneDxLicenseEntry {
    #[serde(default)]
    expression: Option<String>,
    #[serde(default)]
    license: Option<CycloneDxLicense>,
}

#[derive(Debug, Deserialize)]
struct CycloneDxLicense {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CycloneDxProperty {
    #[serde(default)]
    name: String,
    #[serde(default)]
    value: String,
}

fn ecosystem_from_purl(purl: &str) -> Option<String> {
    let rest = purl.strip_prefix("pkg:")?;
    let eco = rest.split('/').next()?.trim();
    if eco.is_empty() {
        None
    } else {
        Some(eco.to_ascii_lowercase())
    }
}

/// Parses `syft --output cyclonedx-json` output into sorted [`SbomComponent`] records.
///
/// Empty stdout or `"null"` is treated as an empty component list.
pub fn parse_syft_cyclonedx(json_output: &str) -> Result<Vec<SbomComponent>, AdapterError> {
    let trimmed = json_output.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(Vec::new());
    }

    let bom: CycloneDxBom =
        serde_json::from_str(trimmed).map_err(|e| AdapterError::ParseError {
            tool: "syft".into(),
            message: e.to_string(),
        })?;

    let mut components: Vec<SbomComponent> = bom
        .components
        .into_iter()
        .filter_map(|comp| {
            let raw_name = comp.name.trim();
            if raw_name.is_empty() {
                return None;
            }
            let raw_purl = comp
                .purl
                .as_deref()
                .map(str::trim)
                .filter(|p| !p.is_empty());
            let ecosystem = raw_purl.and_then(ecosystem_from_purl);
            let group = comp
                .group
                .as_deref()
                .map(str::trim)
                .filter(|g| !g.is_empty());
            let name = match (ecosystem.as_deref(), group) {
                (Some("maven" | "gradle" | "java"), Some(g)) | (None, Some(g)) => {
                    if raw_name.starts_with(g) && raw_name.contains(':') {
                        raw_name.to_string()
                    } else {
                        format!("{g}:{raw_name}")
                    }
                }
                (Some(_), Some(g)) => {
                    if raw_name.starts_with(g) {
                        raw_name.to_string()
                    } else {
                        format!("{g}/{raw_name}")
                    }
                }
                (_, None) => raw_name.to_string(),
            };
            let version = comp
                .version
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(ToOwned::to_owned);
            let purl = normalize_purl(ecosystem.as_deref(), &name, version.as_deref(), raw_purl);
            let location = comp
                .properties
                .iter()
                .find(|p| p.name.contains("location") && p.name.ends_with("path"))
                .map(|p| p.value.trim().replace('\\', "/"))
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    comp.bom_ref
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned)
                });

            let mut licenses = Vec::new();
            for entry in comp.licenses {
                if let Some(expr) = entry.expression.filter(|e| !e.trim().is_empty()) {
                    licenses.push(expr.trim().to_string());
                } else if let Some(lic) = entry.license {
                    if let Some(id) = lic.id.filter(|i| !i.trim().is_empty()) {
                        licenses.push(id.trim().to_string());
                    } else if let Some(lname) = lic.name.filter(|n| !n.trim().is_empty()) {
                        licenses.push(lname.trim().to_string());
                    }
                }
            }
            licenses.sort();
            licenses.dedup();

            Some(SbomComponent {
                name,
                version,
                purl,
                ecosystem,
                location,
                licenses,
                cve_status: None,
            })
        })
        .collect();

    components.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| a.version.cmp(&b.version))
            .then_with(|| a.purl.cmp(&b.purl))
    });
    Ok(components)
}

/// Stage 3 adapter wrapping `syft <target> --output cyclonedx-json`.
#[derive(Debug, Clone)]
pub struct SyftAdapter {
    executable: PathBuf,
    tool_version: String,
    timeout: Duration,
    cache: Option<DiskCache>,
    semaphore: Option<Arc<Semaphore>>,
}

impl SyftAdapter {
    /// Creates an adapter pointing to `executable`.
    pub fn new(executable: PathBuf) -> Self {
        Self {
            executable,
            tool_version: "unknown".into(),
            timeout: Duration::from_secs(180),
            cache: None,
            semaphore: None,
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

    fn scan_target(ctx: &AppContext) -> PathBuf {
        ctx.extracted_dir
            .clone()
            .unwrap_or_else(|| ctx.input_path.clone())
    }
}

#[async_trait]
impl ToolAdapter for SyftAdapter {
    fn id(&self) -> &'static str {
        "syft"
    }

    fn requires(&self) -> Vec<Requirement> {
        vec![Requirement::Binary {
            name: "syft".into(),
        }]
    }

    fn applies(&self, _ctx: &AppContext) -> bool {
        true
    }

    async fn run(&self, ctx: &AppContext, out: &Workdir) -> Result<RawOutput, AdapterError> {
        std::fs::create_dir_all(&out.root)?;
        let target = Self::scan_target(ctx);
        let source_arg = if target.is_dir() {
            let mut s = OsString::from("dir:");
            s.push(target.as_os_str());
            s
        } else {
            target.as_os_str().to_os_string()
        };
        let req = RunRequest {
            tool_id: self.id().into(),
            executable: self.executable.clone(),
            args: vec![
                OsString::from("scan"),
                source_arg,
                OsString::from("-o"),
                OsString::from("cyclonedx-json"),
            ],
            cwd: Some(out.root.clone()),
            timeout: self.timeout,
            tool_version: self.tool_version.clone(),
            input_sha256: ctx.hashes.sha256.clone(),
            permits: 1,
        };

        run_command(&req, self.semaphore.as_deref(), self.cache.as_ref()).await
    }

    fn normalize(&self, _raw: RawOutput) -> Vec<Finding> {
        Vec::new()
    }

    fn timeout(&self) -> Duration {
        self.timeout
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_CYCLONEDX: &str = r#"{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "components": [
    {
      "bom-ref": "pkg:maven/com.squareup.okhttp3/okhttp@4.9.1",
      "type": "library",
      "group": "com.squareup.okhttp3",
      "name": "okhttp",
      "version": "4.9.1",
      "purl": "pkg:maven/com.squareup.okhttp3/okhttp@4.9.1",
      "licenses": [
        { "license": { "id": "Apache-2.0" } }
      ],
      "properties": [
        { "name": "syft:location:0:path", "value": "META-INF/maven/com.squareup.okhttp3/okhttp/pom.properties" }
      ]
    },
    {
      "type": "library",
      "name": "lodash",
      "version": "4.17.20",
      "purl": "pkg:npm/lodash@4.17.20",
      "licenses": [
        { "expression": "MIT" }
      ]
    }
  ]
}"#;

    #[test]
    fn parses_cyclonedx_components_and_licenses() -> Result<(), AdapterError> {
        let components = parse_syft_cyclonedx(SAMPLE_CYCLONEDX)?;
        assert_eq!(components.len(), 2);

        assert_eq!(components[0].name, "com.squareup.okhttp3:okhttp");
        assert_eq!(components[0].version.as_deref(), Some("4.9.1"));
        assert_eq!(components[0].ecosystem.as_deref(), Some("maven"));
        assert_eq!(
            components[0].location.as_deref(),
            Some("META-INF/maven/com.squareup.okhttp3/okhttp/pom.properties")
        );
        assert_eq!(components[0].licenses, vec!["Apache-2.0"]);

        assert_eq!(components[1].name, "lodash");
        assert_eq!(components[1].ecosystem.as_deref(), Some("npm"));
        assert_eq!(components[1].licenses, vec!["MIT"]);
        Ok(())
    }

    #[test]
    fn handles_empty_and_null_syft_output() -> Result<(), AdapterError> {
        assert!(parse_syft_cyclonedx("")?.is_empty());
        assert!(parse_syft_cyclonedx("null")?.is_empty());
        assert!(parse_syft_cyclonedx(r#"{"components":[]}"#)?.is_empty());
        Ok(())
    }
}
