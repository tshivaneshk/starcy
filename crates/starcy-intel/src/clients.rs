//! Live vulnerability intelligence HTTP clients with backoff, batching, and parsers.

use std::collections::{BTreeSet, HashMap};
use std::time::Duration;

use chrono::{DateTime, Utc};
use reqwest::{header, Client, Method, RequestBuilder, Response, StatusCode};
use serde_json::{json, Value};
use starcy_model::{clean_component_version, normalize_purl, CveRef, SbomComponent};
use std::sync::Arc;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tracing::{debug, warn};

use crate::cache::{EpssScore, KevEntry};
use crate::error::IntelError;

const DEFAULT_OSV_BASE_URL: &str = "https://api.osv.dev";
const DEFAULT_NVD_BASE_URL: &str = "https://services.nvd.nist.gov";
const DEFAULT_GHSA_BASE_URL: &str = "https://api.github.com";
const DEFAULT_KEV_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const DEFAULT_EPSS_BASE_URL: &str = "https://api.first.org";

const OSV_BATCH_SIZE: usize = 100;
const OSV_MAX_CONCURRENT_DETAIL_FETCHES: usize = 8;
const EPSS_BATCH_SIZE: usize = 100;

/// Builds a schema-valid OSV `/v1/querybatch` entry for `comp`, returning `None`
/// when the component lacks a concrete version or supported ecosystem.
pub fn build_osv_query(comp: &SbomComponent) -> Option<Value> {
    let raw_ver = comp
        .version
        .as_deref()
        .map(clean_component_version)
        .filter(|v| !v.is_empty() && *v != "*" && !v.eq_ignore_ascii_case("unknown"))?;

    if let Some(osv_eco) = comp.ecosystem.as_deref().and_then(map_osv_ecosystem) {
        let norm_ver = if osv_eco == "Go" {
            raw_ver.trim_start_matches('v')
        } else {
            raw_ver
        };
        let norm_name = comp.name.trim();
        if norm_name.is_empty() {
            return None;
        }
        return Some(json!({
            "package": {
                "name": norm_name,
                "ecosystem": osv_eco,
            },
            "version": norm_ver,
        }));
    }

    // Fall back to versioned purl ONLY when its ecosystem is recognized by OSV
    // and NEVER combine `package.purl@ver` with a top-level `version` field.
    let purl = normalize_purl(
        comp.ecosystem.as_deref(),
        &comp.name,
        Some(raw_ver),
        comp.purl.as_deref(),
    )?;
    let eco = purl
        .strip_prefix("pkg:")
        .and_then(|s| s.split('/').next())?;
    map_osv_ecosystem(eco)?;
    Some(json!({ "package": { "purl": purl } }))
}

fn normalize_semver_str(raw: &str) -> &str {
    raw.trim()
        .trim_start_matches('v')
        .trim_start_matches('V')
        .trim()
}

#[derive(Debug, PartialEq, Eq)]
struct SimpleSemver {
    parts: Vec<u64>,
    prerelease: Option<String>,
}

fn parse_simple_semver(raw: &str) -> Option<SimpleSemver> {
    let cleaned = normalize_semver_str(raw);
    if cleaned.is_empty() {
        return None;
    }
    let no_build = cleaned.split('+').next().unwrap_or(cleaned);
    let (core, pre) = match no_build.split_once('-') {
        Some((c, p)) => (c, Some(p.to_ascii_lowercase())),
        None => (no_build, None),
    };
    let mut parts = Vec::new();
    for seg in core.split('.') {
        if seg.is_empty() {
            return None;
        }
        parts.push(seg.parse::<u64>().ok()?);
    }
    if parts.is_empty() {
        return None;
    }
    Some(SimpleSemver {
        parts,
        prerelease: pre,
    })
}

fn cmp_simple_semver(a: &SimpleSemver, b: &SimpleSemver) -> std::cmp::Ordering {
    let len = a.parts.len().max(b.parts.len());
    for i in 0..len {
        let av = a.parts.get(i).copied().unwrap_or(0);
        let bv = b.parts.get(i).copied().unwrap_or(0);
        match av.cmp(&bv) {
            std::cmp::Ordering::Equal => {}
            other => return other,
        }
    }
    match (&a.prerelease, &b.prerelease) {
        (None, None) => std::cmp::Ordering::Equal,
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (Some(pa), Some(pb)) => pa.cmp(pb),
    }
}

/// Evaluates whether `version` falls inside a GHSA `vulnerable_version_range` string
/// (e.g. `">= 0.1.0, < 0.35.0"` or `"<= 1.2.3"`).
pub fn version_in_range(version: &str, range_expr: &str) -> bool {
    let Some(cur) = parse_simple_semver(version) else {
        return false;
    };
    let trimmed = range_expr.trim();
    if trimmed.is_empty() {
        return false;
    }
    let mut saw_clause = false;
    for clause in trimmed.split(',') {
        let c = clause.trim();
        if c.is_empty() {
            continue;
        }
        saw_clause = true;
        let (op, target_raw) = if let Some(rest) = c.strip_prefix(">=") {
            (">=", rest)
        } else if let Some(rest) = c.strip_prefix("<=") {
            ("<=", rest)
        } else if let Some(rest) = c.strip_prefix("==") {
            ("=", rest)
        } else if let Some(rest) = c.strip_prefix('>') {
            (">", rest)
        } else if let Some(rest) = c.strip_prefix('<') {
            ("<", rest)
        } else if let Some(rest) = c.strip_prefix('=') {
            ("=", rest)
        } else {
            ("=", c)
        };
        let Some(target) = parse_simple_semver(target_raw) else {
            return false;
        };
        let ord = cmp_simple_semver(&cur, &target);
        let ok = match op {
            ">=" => ord.is_ge(),
            "<=" => ord.is_le(),
            ">" => ord.is_gt(),
            "<" => ord.is_lt(),
            "=" => ord.is_eq(),
            _ => false,
        };
        if !ok {
            return false;
        }
    }
    saw_clause
}

fn version_matches_ghsa_item(item: &Value, package: Option<&str>, version: &str) -> bool {
    let Some(vulns) = item.get("vulnerabilities").and_then(Value::as_array) else {
        return false;
    };
    let pkg_lc = package.map(|p| p.trim().to_ascii_lowercase());
    let cur_semver = parse_simple_semver(version);

    for v in vulns {
        if let Some(target_pkg) = pkg_lc.as_deref() {
            if let Some(vp) = v
                .get("package")
                .and_then(|p| p.get("name"))
                .and_then(Value::as_str)
            {
                let vp_lc = vp.trim().to_ascii_lowercase();
                if vp_lc != target_pkg
                    && !target_pkg.ends_with(&vp_lc)
                    && !vp_lc.ends_with(target_pkg)
                {
                    continue;
                }
            }
        }
        let range = v
            .get("vulnerable_version_range")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let patched = v
            .get("first_patched_version")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();

        let in_range = if !range.is_empty() {
            version_in_range(version, range)
        } else if let (Some(cur), Some(fix)) = (cur_semver.as_ref(), parse_simple_semver(patched)) {
            cmp_simple_semver(cur, &fix).is_lt()
        } else {
            false
        };
        if !in_range {
            continue;
        }
        if !patched.is_empty() {
            if let (Some(cur), Some(fix)) = (cur_semver.as_ref(), parse_simple_semver(patched)) {
                if cmp_simple_semver(cur, &fix).is_ge() {
                    continue;
                }
            }
        }
        return true;
    }
    false
}

/// Configurable endpoints and retry parameters for all upstream intelligence feeds.
#[derive(Debug, Clone)]
pub struct IntelEndpoints {
    pub osv_base_url: String,
    pub nvd_base_url: String,
    pub ghsa_base_url: String,
    pub kev_url: String,
    pub epss_base_url: String,
    pub nvd_api_key: Option<String>,
    pub github_token: Option<String>,
    pub max_retries: u32,
    pub base_backoff_ms: u64,
    pub request_timeout_secs: u64,
}

impl Default for IntelEndpoints {
    fn default() -> Self {
        Self {
            osv_base_url: DEFAULT_OSV_BASE_URL.to_string(),
            nvd_base_url: DEFAULT_NVD_BASE_URL.to_string(),
            ghsa_base_url: DEFAULT_GHSA_BASE_URL.to_string(),
            kev_url: DEFAULT_KEV_URL.to_string(),
            epss_base_url: DEFAULT_EPSS_BASE_URL.to_string(),
            nvd_api_key: std::env::var("NVD_API_KEY")
                .ok()
                .filter(|s| !s.trim().is_empty()),
            github_token: std::env::var("GITHUB_TOKEN")
                .ok()
                .filter(|s| !s.trim().is_empty()),
            max_retries: 3,
            base_backoff_ms: 250,
            request_timeout_secs: 20,
        }
    }
}

/// Async HTTP client bundle for OSV.dev, NVD 2.0, GHSA, CISA KEV, and FIRST EPSS.
#[derive(Debug, Clone)]
pub struct IntelClients {
    http: Client,
    endpoints: IntelEndpoints,
}

impl IntelEndpoints {
    /// Overrides `github_token` when a non-empty token is provided; otherwise keeps the
    /// existing value (such as `GITHUB_TOKEN` from the environment).
    pub fn with_github_token(mut self, github_token: Option<String>) -> Self {
        if let Some(token) = github_token.filter(|s| !s.trim().is_empty()) {
            self.github_token = Some(token);
        }
        self
    }
}

impl IntelClients {
    /// Builds clients from the provided endpoint configuration.
    pub fn new(endpoints: IntelEndpoints) -> Result<Self, IntelError> {
        let http = Client::builder()
            .user_agent("starcy-intel/0.1")
            .timeout(Duration::from_secs(endpoints.request_timeout_secs))
            .build()?;
        Ok(Self { http, endpoints })
    }

    /// Builds clients using default public endpoints and environment API keys.
    pub fn from_env() -> Result<Self, IntelError> {
        Self::from_env_with_github_token(None)
    }

    /// Builds clients using default public endpoints, optional explicit GitHub token
    /// (falling back to `GITHUB_TOKEN` env var when `None`), and environment API keys.
    pub fn from_env_with_github_token(github_token: Option<String>) -> Result<Self, IntelError> {
        Self::new(IntelEndpoints::default().with_github_token(github_token))
    }

    /// Returns the configured GitHub token, if any.
    pub fn github_token(&self) -> Option<&str> {
        self.endpoints.github_token.as_deref()
    }

    /// Fetches a single OSV.dev vulnerability record by ID after validating the path segment.
    pub async fn fetch_osv_vuln(&self, id: &str) -> Result<Value, IntelError> {
        if !is_valid_vuln_id(id) {
            return Err(IntelError::Parse {
                source_name: "osv".to_string(),
                message: format!("invalid vulnerability ID rejected: '{id}'"),
            });
        }
        let base = trim_trailing_slash(&self.endpoints.osv_base_url);
        let url = format!("{base}/v1/vulns/{id}");
        self.send_with_retry("osv", || self.http.request(Method::GET, &url))
            .await
    }
    /// Fetches the CISA Known Exploited Vulnerabilities (KEV) JSON catalog.
    pub async fn fetch_kev(&self) -> Result<Vec<KevEntry>, IntelError> {
        let url = self.endpoints.kev_url.clone();
        let body = self
            .send_with_retry("kev", || self.http.request(Method::GET, &url))
            .await?;
        parse_kev_response(&body)
    }

    /// Fetches FIRST EPSS probability scores in batches of up to 100 CVE IDs.
    pub async fn fetch_epss_batch(&self, cve_ids: &[String]) -> Result<Vec<EpssScore>, IntelError> {
        let mut results = Vec::new();
        let mut unique: Vec<String> = Vec::new();
        let mut seen = BTreeSet::new();
        for id in cve_ids {
            let upper = id.trim().to_ascii_uppercase();
            if upper.starts_with("CVE-") && seen.insert(upper.clone()) {
                unique.push(upper);
            }
        }
        if unique.is_empty() {
            return Ok(results);
        }

        let base = trim_trailing_slash(&self.endpoints.epss_base_url);
        for chunk in unique.chunks(EPSS_BATCH_SIZE) {
            let joined = chunk.join(",");
            let url = format!("{base}/data/v1/epss");
            let body = self
                .send_with_retry("epss", || {
                    self.http
                        .request(Method::GET, &url)
                        .query(&[("cve", joined.as_str())])
                })
                .await?;
            results.extend(parse_epss_response(&body)?);
        }
        Ok(results)
    }

    /// Queries OSV.dev using `/v1/querybatch` with HTTP 400 bisection and concurrent
    /// `/v1/vulns/<id>` detail fetches.
    ///
    /// Returns a list of `(component_key, Vec<CveRef>)` aligned with the queried components.
    pub async fn query_osv_batch(
        &self,
        components: &[SbomComponent],
    ) -> Result<Vec<(String, Vec<CveRef>)>, IntelError> {
        if components.is_empty() {
            return Ok(Vec::new());
        }

        let now = Utc::now();
        let mut per_component_ids: Vec<(String, String, Vec<String>)> =
            Vec::with_capacity(components.len());
        let mut all_vuln_ids = BTreeSet::new();

        for chunk in components.chunks(OSV_BATCH_SIZE) {
            let mut valid_indices = Vec::new();
            let mut valid_queries = Vec::new();
            for (idx, comp) in chunk.iter().enumerate() {
                if let Some(q) = build_osv_query(comp) {
                    valid_indices.push(idx);
                    valid_queries.push(q);
                }
            }

            let mut chunk_ids: Vec<Vec<String>> = vec![Vec::new(); chunk.len()];
            if !valid_queries.is_empty() {
                let resolved = self.query_osv_queries_resilient(&valid_queries).await?;
                for (orig_idx, ids) in valid_indices.into_iter().zip(resolved) {
                    for id in &ids {
                        all_vuln_ids.insert(id.clone());
                    }
                    chunk_ids[orig_idx] = ids;
                }
            }

            for (comp, ids) in chunk.iter().zip(chunk_ids) {
                per_component_ids.push((component_cache_key(comp), comp.name.clone(), ids));
            }
        }

        let mut vuln_details: HashMap<String, Value> = HashMap::new();
        let sem = Arc::new(Semaphore::new(OSV_MAX_CONCURRENT_DETAIL_FETCHES));
        let mut join_set = JoinSet::new();
        for id in all_vuln_ids {
            let client = self.clone();
            let permit_sem = Arc::clone(&sem);
            join_set.spawn(async move {
                let _permit = permit_sem.acquire().await.ok();
                let res = client.fetch_osv_vuln(&id).await;
                (id, res)
            });
        }
        while let Some(joined) = join_set.join_next().await {
            if let Ok((id, res)) = joined {
                match res {
                    Ok(detail) => {
                        vuln_details.insert(id, detail);
                    }
                    Err(err) => {
                        warn!(vuln_id = %id, error = %err, "failed to fetch OSV vuln detail");
                    }
                }
            }
        }

        let mut output = Vec::with_capacity(per_component_ids.len());
        for (cache_key, pkg_name, ids) in per_component_ids {
            let mut refs = Vec::new();
            for id in ids {
                if !is_valid_vuln_id(&id) {
                    warn!(vuln_id = %id, "skipping invalid upstream OSV vulnerability ID");
                    continue;
                }
                if let Some(detail) = vuln_details.get(&id) {
                    if let Some(cref) = parse_osv_vuln(detail, Some(&pkg_name), now) {
                        refs.push(cref);
                    }
                } else {
                    refs.push(CveRef {
                        id,
                        cvss: None,
                        epss: None,
                        kev: false,
                        fixed_in: None,
                        urls: Vec::new(),
                        fetched_at: now,
                        source: "osv".to_string(),
                        package: Some(pkg_name.clone()),
                    });
                }
            }
            output.push((cache_key, refs));
        }

        Ok(output)
    }

    async fn query_osv_queries_resilient(
        &self,
        queries: &[Value],
    ) -> Result<Vec<Vec<String>>, IntelError> {
        if queries.is_empty() {
            return Ok(Vec::new());
        }
        let base = trim_trailing_slash(&self.endpoints.osv_base_url);
        let batch_url = format!("{base}/v1/querybatch");

        let mut stack: Vec<(usize, usize)> = vec![(0, queries.len())];
        let mut results: Vec<Vec<String>> = vec![Vec::new(); queries.len()];
        while let Some((start, end)) = stack.pop() {
            let slice = &queries[start..end];
            let payload = json!({ "queries": slice });
            match self
                .send_with_retry("osv", || {
                    self.http.request(Method::POST, &batch_url).json(&payload)
                })
                .await
            {
                Ok(body) => {
                    let results_arr =
                        body.get("results")
                            .and_then(Value::as_array)
                            .ok_or_else(|| IntelError::Parse {
                                source_name: "osv".to_string(),
                                message: "missing 'results' array in querybatch response"
                                    .to_string(),
                            })?;
                    for (offset, item) in results_arr.iter().enumerate() {
                        if start + offset >= end {
                            break;
                        }
                        let ids: Vec<String> = item
                            .get("vulns")
                            .and_then(Value::as_array)
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(|v| v.get("id").and_then(Value::as_str))
                                    .map(str::to_string)
                                    .collect()
                            })
                            .unwrap_or_default();
                        results[start + offset] = ids;
                    }
                }
                Err(IntelError::UpstreamStatus { status: 400, .. }) => {
                    if slice.len() == 1 {
                        warn!(
                            query = %slice[0],
                            "skipping single malformed OSV query rejected with HTTP 400"
                        );
                        results[start] = Vec::new();
                    } else {
                        let mid = start + slice.len() / 2;
                        stack.push((mid, end));
                        stack.push((start, mid));
                    }
                }
                Err(err) => return Err(err),
            }
        }
        Ok(results)
    }

    /// Queries NVD API 2.0 (`/rest/json/cves/2.0`) by keyword search.
    pub async fn query_nvd_keyword(
        &self,
        keyword: &str,
        version: Option<&str>,
    ) -> Result<Vec<CveRef>, IntelError> {
        let base = trim_trailing_slash(&self.endpoints.nvd_base_url);
        let url = format!("{base}/rest/json/cves/2.0");
        let query_str = match version.filter(|v| !v.trim().is_empty()) {
            Some(v) => format!("{keyword} {v}"),
            None => keyword.to_string(),
        };
        let api_key = self.endpoints.nvd_api_key.clone();

        let body = self
            .send_with_retry("nvd", || {
                let mut req = self
                    .http
                    .request(Method::GET, &url)
                    .query(&[("keywordSearch", query_str.as_str())]);
                if let Some(key) = api_key.as_deref() {
                    req = req.header("apiKey", key);
                }
                req
            })
            .await?;

        Ok(parse_nvd_response(&body, Some(keyword), Utc::now()))
    }

    /// Queries GitHub Security Advisory DB (`/advisories`) for a given ecosystem, package,
    /// and concrete version (returning empty when no concrete version is available).
    pub async fn query_ghsa_package(
        &self,
        ecosystem: &str,
        package_name: &str,
        version: Option<&str>,
    ) -> Result<Vec<CveRef>, IntelError> {
        let Some(ver) = version
            .map(clean_component_version)
            .filter(|v| !v.is_empty() && *v != "*" && !v.eq_ignore_ascii_case("unknown"))
        else {
            return Ok(Vec::new());
        };
        let norm_ver = normalize_semver_str(ver);
        let affects = format!("{package_name}@{norm_ver}");

        let base = trim_trailing_slash(&self.endpoints.ghsa_base_url);
        let url = format!("{base}/advisories");
        let token = self.endpoints.github_token.clone();
        let gh_eco = map_ghsa_ecosystem(ecosystem);

        let body = self
            .send_with_retry("ghsa", || {
                let mut req = self
                    .http
                    .request(Method::GET, &url)
                    .header(header::ACCEPT, "application/vnd.github+json")
                    .query(&[("ecosystem", gh_eco), ("affects", affects.as_str())]);
                if let Some(tok) = token.as_deref() {
                    req = req.bearer_auth(tok);
                }
                req
            })
            .await?;

        Ok(parse_ghsa_response_for_version(
            &body,
            Some(package_name),
            Some(norm_ver),
            Utc::now(),
        ))
    }

    async fn send_with_retry<F>(
        &self,
        source_name: &str,
        make_request: F,
    ) -> Result<Value, IntelError>
    where
        F: Fn() -> RequestBuilder,
    {
        let max_attempts = self.endpoints.max_retries.saturating_add(1);
        let mut last_err: Option<IntelError> = None;

        for attempt in 0..max_attempts {
            let result = make_request().send().await;
            match result {
                Ok(resp) => {
                    let status = resp.status();
                    if status.is_success() {
                        let json = resp.json::<Value>().await?;
                        return Ok(json);
                    }
                    if should_retry_status(status) && attempt + 1 < max_attempts {
                        let delay = retry_delay(&resp, self.endpoints.base_backoff_ms, attempt);
                        debug!(
                            source = source_name,
                            status = status.as_u16(),
                            attempt,
                            delay_ms = delay.as_millis() as u64,
                            "retrying transient upstream response"
                        );
                        tokio::time::sleep(delay).await;
                        continue;
                    }
                    let msg = resp.text().await.unwrap_or_default();
                    return Err(IntelError::UpstreamStatus {
                        source_name: source_name.to_string(),
                        status: status.as_u16(),
                        message: truncate_str(&msg, 240),
                    });
                }
                Err(err) => {
                    last_err = Some(IntelError::Http(err));
                    if attempt + 1 < max_attempts {
                        let delay = backoff_duration(self.endpoints.base_backoff_ms, attempt);
                        debug!(
                            source = source_name,
                            attempt,
                            delay_ms = delay.as_millis() as u64,
                            "retrying after HTTP transport error"
                        );
                        tokio::time::sleep(delay).await;
                    }
                }
            }
        }

        Err(last_err.unwrap_or_else(|| IntelError::UpstreamStatus {
            source_name: source_name.to_string(),
            status: 0,
            message: "exhausted retry attempts".to_string(),
        }))
    }
}

/// Stable cache key for an SBOM component.
pub fn component_cache_key(comp: &SbomComponent) -> String {
    let eco = comp.ecosystem.as_deref().unwrap_or("unknown");
    let ver = comp.version.as_deref().unwrap_or("*");
    format!("{eco}:{}@{ver}", comp.name)
}

/// Parses a CISA KEV JSON payload into `KevEntry` records.
pub fn parse_kev_response(json: &Value) -> Result<Vec<KevEntry>, IntelError> {
    let vulns = json
        .get("vulnerabilities")
        .and_then(Value::as_array)
        .ok_or_else(|| IntelError::Parse {
            source_name: "kev".to_string(),
            message: "missing 'vulnerabilities' array".to_string(),
        })?;

    let mut entries = Vec::with_capacity(vulns.len());
    for item in vulns {
        let Some(cve_id) = item.get("cveID").and_then(Value::as_str) else {
            continue;
        };
        if cve_id.trim().is_empty() {
            continue;
        }
        entries.push(KevEntry {
            cve_id: cve_id.trim().to_ascii_uppercase(),
            vendor_project: str_field(item, "vendorProject"),
            product: str_field(item, "product"),
            vulnerability_name: str_field(item, "vulnerabilityName"),
            date_added: str_field(item, "dateAdded"),
            due_date: str_field(item, "dueDate"),
            known_ransomware_campaign_use: str_field(item, "knownRansomwareCampaignUse"),
        });
    }
    Ok(entries)
}

/// Parses a FIRST EPSS API JSON payload into `EpssScore` records.
pub fn parse_epss_response(json: &Value) -> Result<Vec<EpssScore>, IntelError> {
    let data = json
        .get("data")
        .and_then(Value::as_array)
        .ok_or_else(|| IntelError::Parse {
            source_name: "epss".to_string(),
            message: "missing 'data' array".to_string(),
        })?;

    let mut scores = Vec::with_capacity(data.len());
    for item in data {
        let Some(cve_id) = item.get("cve").and_then(Value::as_str) else {
            continue;
        };
        let Some(score) = parse_f32_field(item.get("epss")) else {
            continue;
        };
        let percentile = parse_f32_field(item.get("percentile"));
        scores.push(EpssScore {
            cve_id: cve_id.trim().to_ascii_uppercase(),
            score,
            percentile,
            date: str_field(item, "date"),
        });
    }
    Ok(scores)
}

/// Parses a single OSV.dev vulnerability JSON document into a `CveRef`.
pub fn parse_osv_vuln(
    json: &Value,
    package: Option<&str>,
    fetched_at: DateTime<Utc>,
) -> Option<CveRef> {
    let raw_id = json.get("id").and_then(Value::as_str)?.trim();
    if raw_id.is_empty() {
        return None;
    }

    // Prefer CVE alias if present so EPSS/KEV enrichment matches cleanly.
    let cve_alias = json
        .get("aliases")
        .and_then(Value::as_array)
        .and_then(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .find(|a| a.starts_with("CVE-"))
        });
    let id = cve_alias.unwrap_or(raw_id).to_string();

    let cvss = parse_osv_cvss(json, &id);

    let fixed_in = json
        .get("affected")
        .and_then(Value::as_array)
        .and_then(|affected| {
            affected.iter().find_map(|a| {
                a.get("ranges")
                    .and_then(Value::as_array)
                    .and_then(|ranges| {
                        ranges.iter().find_map(|r| {
                            r.get("events")
                                .and_then(Value::as_array)
                                .and_then(|events| {
                                    events.iter().find_map(|ev| {
                                        ev.get("fixed").and_then(Value::as_str).map(str::to_string)
                                    })
                                })
                        })
                    })
            })
        });

    let urls: Vec<String> = json
        .get("references")
        .and_then(Value::as_array)
        .map(|refs| {
            refs.iter()
                .filter_map(|r| r.get("url").and_then(Value::as_str))
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();

    Some(CveRef {
        id,
        cvss,
        epss: None,
        kev: false,
        fixed_in,
        urls,
        fetched_at,
        source: "osv".to_string(),
        package: package.map(str::to_string),
    })
}

/// Parses an NVD API 2.0 JSON response into `CveRef` records.
pub fn parse_nvd_response(
    json: &Value,
    package: Option<&str>,
    fetched_at: DateTime<Utc>,
) -> Vec<CveRef> {
    let Some(vulns) = json.get("vulnerabilities").and_then(Value::as_array) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for item in vulns {
        let Some(cve) = item.get("cve") else {
            continue;
        };
        let Some(id) = cve.get("id").and_then(Value::as_str) else {
            continue;
        };
        if id.trim().is_empty() {
            continue;
        }

        let cvss = extract_nvd_cvss(cve.get("metrics"));
        let urls: Vec<String> = cve
            .get("references")
            .and_then(Value::as_array)
            .map(|refs| {
                refs.iter()
                    .filter_map(|r| r.get("url").and_then(Value::as_str))
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();

        out.push(CveRef {
            id: id.trim().to_string(),
            cvss,
            epss: None,
            kev: false,
            fixed_in: None,
            urls,
            fetched_at,
            source: "nvd".to_string(),
            package: package.map(str::to_string),
        });
    }
    out
}

/// Parses a GitHub Security Advisory DB (GHSA) JSON array into `CveRef` records.
pub fn parse_ghsa_response(
    json: &Value,
    package: Option<&str>,
    fetched_at: DateTime<Utc>,
) -> Vec<CveRef> {
    parse_ghsa_response_for_version(json, package, None, fetched_at)
}

/// Parses a GHSA JSON array and enforces mandatory version-range matching when
/// `version` is provided so out-of-range historical CVEs are dropped.
pub fn parse_ghsa_response_for_version(
    json: &Value,
    package: Option<&str>,
    version: Option<&str>,
    fetched_at: DateTime<Utc>,
) -> Vec<CveRef> {
    let Some(items) = json.as_array() else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for item in items {
        if let Some(ver) = version.filter(|v| !v.trim().is_empty()) {
            if !version_matches_ghsa_item(item, package, ver) {
                continue;
            }
        }
        let id = item
            .get("cve_id")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                item.get("ghsa_id")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
            });
        let Some(id) = id else {
            continue;
        };

        let cvss = item
            .get("cvss")
            .and_then(|c| c.get("score"))
            .and_then(Value::as_f64)
            .map(|v| v as f32)
            .or_else(|| {
                item.get("cvss_severities")
                    .and_then(|c| c.get("cvss_v4").or_else(|| c.get("cvss_v3")))
                    .and_then(|v| v.get("score"))
                    .and_then(Value::as_f64)
                    .map(|v| v as f32)
            });

        let fixed_in = item
            .get("vulnerabilities")
            .and_then(Value::as_array)
            .and_then(|vulns| {
                vulns.iter().find_map(|v| {
                    v.get("first_patched_version")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                })
            });

        let mut urls = Vec::new();
        if let Some(html_url) = item.get("html_url").and_then(Value::as_str) {
            urls.push(html_url.to_string());
        }
        if let Some(refs) = item.get("references").and_then(Value::as_array) {
            for r in refs {
                if let Some(u) = r.as_str() {
                    if !urls.iter().any(|existing| existing == u) {
                        urls.push(u.to_string());
                    }
                }
            }
        }

        out.push(CveRef {
            id: id.trim().to_string(),
            cvss,
            epss: None,
            kev: false,
            fixed_in,
            urls,
            fetched_at,
            source: "ghsa".to_string(),
            package: package.map(str::to_string),
        });
    }
    out
}

fn extract_nvd_cvss(metrics: Option<&Value>) -> Option<f32> {
    let m = metrics?;
    for key in [
        "cvssMetricV40",
        "cvssMetricV31",
        "cvssMetricV30",
        "cvssMetricV2",
    ] {
        if let Some(score) = m
            .get(key)
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(|entry| entry.get("cvssData"))
            .and_then(|d| d.get("baseScore"))
            .and_then(Value::as_f64)
        {
            return Some(score as f32);
        }
    }
    None
}

fn should_retry_status(status: StatusCode) -> bool {
    status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error()
}

fn retry_delay(resp: &Response, base_ms: u64, attempt: u32) -> Duration {
    if let Some(val) = resp
        .headers()
        .get(header::RETRY_AFTER)
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
    {
        return Duration::from_secs(val.min(60));
    }
    backoff_duration(base_ms, attempt)
}

fn backoff_duration(base_ms: u64, attempt: u32) -> Duration {
    let shift = attempt.min(6);
    let ms = base_ms.saturating_mul(1u64 << shift);
    Duration::from_millis(ms.min(15_000))
}

fn map_osv_ecosystem(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "maven" | "gradle" | "java" => Some("Maven"),
        "npm" | "javascript" | "node" => Some("npm"),
        "nuget" | "dotnet" => Some("NuGet"),
        "pub" | "dart" | "flutter" => Some("Pub"),
        "pypi" | "python" => Some("PyPI"),
        "cargo" | "crates" | "rust" => Some("crates.io"),
        "go" | "golang" => Some("Go"),
        _ => None,
    }
}

fn map_ghsa_ecosystem(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "maven" | "gradle" | "java" => "maven",
        "npm" | "javascript" | "node" => "npm",
        "nuget" | "dotnet" => "nuget",
        "pub" | "dart" | "flutter" => "pub",
        "pypi" | "python" => "pip",
        "cargo" | "crates" | "rust" => "rust",
        "go" | "golang" => "go",
        _ => "maven",
    }
}

fn trim_trailing_slash(s: &str) -> &str {
    s.trim_end_matches('/')
}

fn str_field(obj: &Value, key: &str) -> String {
    obj.get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

fn parse_f32_field(val: Option<&Value>) -> Option<f32> {
    match val? {
        Value::Number(n) => n.as_f64().map(|v| v as f32),
        Value::String(s) => s.trim().parse::<f32>().ok(),
        _ => None,
    }
}

fn is_valid_vuln_id(id: &str) -> bool {
    !id.is_empty()
        && !id.contains("..")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn parse_osv_cvss(json: &Value, vuln_id: &str) -> Option<f32> {
    if let Some(arr) = json.get("severity").and_then(Value::as_array) {
        for entry in arr {
            let Some(score_val) = entry.get("score") else {
                continue;
            };
            match score_val {
                Value::Number(n) => {
                    if let Some(v) = n.as_f64() {
                        return Some(v as f32);
                    }
                }
                Value::String(s) => {
                    let trimmed = s.trim();
                    if let Ok(v) = trimmed.parse::<f32>() {
                        return Some(v);
                    }
                    if let Some(v) = parse_cvss_v3_vector_score(trimmed) {
                        return Some(v);
                    }
                    if !trimmed.is_empty() {
                        debug!(
                            vuln_id = %vuln_id,
                            score = %trimmed,
                            "unparsed OSV severity score string"
                        );
                    }
                }
                _ => {}
            }
        }
    }

    parse_f32_field(
        json.get("database_specific")
            .and_then(|db| db.get("cvss_score")),
    )
}

/// Computes a CVSS v3.0 / v3.1 base score from a canonical vector string.
fn parse_cvss_v3_vector_score(vector: &str) -> Option<f32> {
    let rest = vector
        .strip_prefix("CVSS:3.1/")
        .or_else(|| vector.strip_prefix("CVSS:3.0/"))?;

    let mut av: Option<f64> = None;
    let mut ac: Option<f64> = None;
    let mut pr_key: Option<&str> = None;
    let mut ui: Option<f64> = None;
    let mut scope_changed: Option<bool> = None;
    let mut c: Option<f64> = None;
    let mut i: Option<f64> = None;
    let mut a: Option<f64> = None;

    for part in rest.split('/') {
        let (k, v) = part.split_once(':')?;
        match k {
            "AV" => {
                av = match v {
                    "N" => Some(0.85),
                    "A" => Some(0.62),
                    "L" => Some(0.55),
                    "P" => Some(0.20),
                    _ => return None,
                };
            }
            "AC" => {
                ac = match v {
                    "L" => Some(0.77),
                    "H" => Some(0.44),
                    _ => return None,
                };
            }
            "PR" => pr_key = Some(v),
            "UI" => {
                ui = match v {
                    "N" => Some(0.85),
                    "R" => Some(0.62),
                    _ => return None,
                };
            }
            "S" => {
                scope_changed = match v {
                    "U" => Some(false),
                    "C" => Some(true),
                    _ => return None,
                };
            }
            "C" => c = parse_cia_metric(v),
            "I" => i = parse_cia_metric(v),
            "A" => a = parse_cia_metric(v),
            _ => {}
        }
    }

    let (av, ac, pr_key, ui, changed, c, i, a) =
        (av?, ac?, pr_key?, ui?, scope_changed?, c?, i?, a?);
    let pr = match (changed, pr_key) {
        (false, "N") => 0.85,
        (false, "L") => 0.62,
        (false, "H") => 0.27,
        (true, "N") => 0.85,
        (true, "L") => 0.68,
        (true, "H") => 0.50,
        _ => return None,
    };

    let iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a));
    let impact = if changed {
        7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powi(15)
    } else {
        6.42 * iss
    };
    if impact <= 0.0 {
        return Some(0.0);
    }

    let exploitability = 8.22 * av * ac * pr * ui;
    let raw = if changed {
        (1.08 * (impact + exploitability)).min(10.0)
    } else {
        (impact + exploitability).min(10.0)
    };
    Some(cvss_round_up(raw) as f32)
}

fn parse_cia_metric(v: &str) -> Option<f64> {
    match v {
        "N" => Some(0.0),
        "L" => Some(0.22),
        "H" => Some(0.56),
        _ => None,
    }
}

fn cvss_round_up(value: f64) -> f64 {
    let int_input = (value * 100_000.0).round() as i64;
    if int_input % 10_000 == 0 {
        int_input as f64 / 100_000.0
    } else {
        ((int_input / 10_000) + 1) as f64 / 10.0
    }
}

fn truncate_str(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let collected: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{collected}...")
    } else {
        collected
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn vuln_id_validation_rejects_traversal_and_special_chars() {
        assert!(is_valid_vuln_id("GHSA-1234-abcd-5678"));
        assert!(is_valid_vuln_id("RUSTSEC-2024-0001"));
        assert!(is_valid_vuln_id("OSV.2024_1-a"));

        assert!(!is_valid_vuln_id(""));
        assert!(!is_valid_vuln_id("../secret"));
        assert!(!is_valid_vuln_id("a..b"));
        assert!(!is_valid_vuln_id("a/b"));
        assert!(!is_valid_vuln_id("a%2fb"));
        assert!(!is_valid_vuln_id("a b"));
        assert!(!is_valid_vuln_id("a\nb"));
        assert!(!is_valid_vuln_id("id?foo=bar"));
    }

    #[tokio::test]
    async fn fetch_osv_vuln_rejects_invalid_id_before_request() {
        let clients = IntelClients::new(IntelEndpoints {
            osv_base_url: "http://127.0.0.1:9".to_string(),
            max_retries: 0,
            ..IntelEndpoints::default()
        })
        .expect("build clients");

        for bad in ["../etc/passwd", "a/b", "a%20b", "bad id", ""] {
            let err = clients
                .fetch_osv_vuln(bad)
                .await
                .expect_err("must reject bad vuln id");
            assert!(matches!(err, IntelError::Parse { .. }));
        }
    }

    #[test]
    fn parse_osv_vuln_handles_numeric_and_cvss_vector_scores() {
        let now = Utc::now();

        let numeric = serde_json::json!({
            "id": "TEST-OSV-NUM",
            "severity": [{ "type": "CVSS_V3", "score": 7.5 }]
        });
        assert_eq!(
            parse_osv_vuln(&numeric, Some("pkg"), now).and_then(|r| r.cvss),
            Some(7.5)
        );

        let vector = serde_json::json!({
            "id": "TEST-OSV-VEC",
            "severity": [{ "type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }]
        });
        assert_eq!(
            parse_osv_vuln(&vector, Some("pkg"), now).and_then(|r| r.cvss),
            Some(9.8)
        );

        let vector_changed = serde_json::json!({
            "id": "TEST-OSV-VEC-C",
            "severity": [{ "type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H" }]
        });
        assert_eq!(
            parse_osv_vuln(&vector_changed, Some("pkg"), now).and_then(|r| r.cvss),
            Some(10.0)
        );

        let db_specific = serde_json::json!({
            "id": "TEST-OSV-DB",
            "database_specific": { "cvss_score": 6.2 }
        });
        assert_eq!(
            parse_osv_vuln(&db_specific, Some("pkg"), now).and_then(|r| r.cvss),
            Some(6.2)
        );

        let db_specific_str = serde_json::json!({
            "id": "TEST-OSV-DB-STR",
            "database_specific": { "cvss_score": "5.4" }
        });
        assert_eq!(
            parse_osv_vuln(&db_specific_str, Some("pkg"), now).and_then(|r| r.cvss),
            Some(5.4)
        );
    }

    #[test]
    fn ghsa_version_range_filters_out_of_range_advisories() {
        let now = Utc::now();
        let payload = json!([
            {
                "cve_id": "CVE-2019-11840",
                "cvss": { "score": 5.9 },
                "vulnerabilities": [{
                    "package": { "name": "golang.org/x/crypto" },
                    "vulnerable_version_range": "< 0.0.0-20190320",
                    "first_patched_version": "0.1.0"
                }]
            },
            {
                "cve_id": "CVE-2024-45337",
                "cvss": { "score": 9.1 },
                "vulnerabilities": [{
                    "package": { "name": "golang.org/x/crypto" },
                    "vulnerable_version_range": "< 0.31.0",
                    "first_patched_version": "0.31.0"
                }]
            },
            {
                "cve_id": "CVE-2026-99999",
                "cvss": { "score": 7.5 },
                "vulnerabilities": [{
                    "package": { "name": "golang.org/x/crypto" },
                    "vulnerable_version_range": ">= 0.30.0, < 0.40.0",
                    "first_patched_version": "0.40.0"
                }]
            }
        ]);

        let matched = parse_ghsa_response_for_version(
            &payload,
            Some("golang.org/x/crypto"),
            Some("v0.38.0"),
            now,
        );
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].id, "CVE-2026-99999");
    }

    #[test]
    fn build_osv_query_strips_go_v_prefix_and_skips_versionless() {
        let go_comp = SbomComponent {
            name: "golang.org/x/crypto".into(),
            version: Some("v0.38.0".into()),
            purl: Some("pkg:golang/golang.org/x/crypto@v0.38.0".into()),
            ecosystem: Some("golang".into()),
            location: None,
            licenses: Vec::new(),
            cve_status: None,
        };
        let q = build_osv_query(&go_comp).expect("valid go query");
        assert_eq!(q["package"]["ecosystem"], "Go");
        assert_eq!(q["version"], "0.38.0");
        assert!(q["package"].get("purl").is_none());

        let no_ver = SbomComponent {
            version: None,
            purl: Some("pkg:maven/org.chromium/chromium".into()),
            ecosystem: Some("maven".into()),
            name: "org.chromium:chromium".into(),
            location: None,
            licenses: Vec::new(),
            cve_status: None,
        };
        assert!(build_osv_query(&no_ver).is_none());
    }
}
