#![allow(clippy::expect_used)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use axum::extract::{Path as AxumPath, Query};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{Duration, Utc};
use serde_json::json;
use starcy_intel::{
    parse_epss_response, parse_ghsa_response, parse_kev_response, parse_nvd_response,
    parse_osv_vuln, EpssScore, IntelCache, IntelClients, IntelEndpoints, IntelEngine, KevEntry,
    ADVISORY_TTL_SECS, EPSS_TTL_SECS, KEV_TTL_SECS,
};
use starcy_model::{
    Category, Confidence, CveRef, Evidence, Finding, LineRange, Reachability, Remediation,
    SbomComponent, Severity, StageStatus, Standards,
};
use std::collections::HashMap;
use tempfile::TempDir;
use tokio::net::TcpListener;

async fn spawn_mock_server(app: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral listener");
    let addr = listener.local_addr().expect("read local addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

fn make_endpoints(base: &str) -> IntelEndpoints {
    IntelEndpoints {
        osv_base_url: base.to_string(),
        nvd_base_url: base.to_string(),
        ghsa_base_url: base.to_string(),
        kev_url: format!("{base}/kev.json"),
        epss_base_url: base.to_string(),
        nvd_api_key: Some("test-nvd-key".to_string()),
        github_token: Some("test-gh-token".to_string()),
        max_retries: 2,
        base_backoff_ms: 10,
        request_timeout_secs: 5,
    }
}

fn sample_component(name: &str, version: &str) -> SbomComponent {
    SbomComponent {
        name: name.to_string(),
        version: Some(version.to_string()),
        purl: Some(format!("pkg:maven/{name}@{version}")),
        ecosystem: Some("maven".to_string()),
        location: Some("gradle.lockfile".to_string()),
        licenses: Vec::new(),
        cve_status: None,
    }
}

fn sample_finding(title: &str, cves: Vec<CveRef>) -> Finding {
    Finding {
        id: "id-1".to_string(),
        rule_id: "dep.check".to_string(),
        title: title.to_string(),
        category: Category::SupplyChain,
        severity: Severity::High,
        confidence: Confidence::High,
        summary: "Test finding".to_string(),
        impact: "Test impact".to_string(),
        evidence: vec![Evidence {
            file: "build.gradle".to_string(),
            line_range: Some(LineRange::single(10)),
            snippet: "implementation 'com.example:lib:1.0.0'".to_string(),
            tool: "test".to_string(),
            jadx_link: None,
            symbol: None,
        }],
        remediation: Remediation::default(),
        standards: Standards::default(),
        cves,
        reachability: Reachability::default(),
        sources: vec!["test".to_string()],
        tags: vec!["dependency".to_string()],
        occurrences: Vec::new(),
        origin: Default::default(),
        origin_reason: String::new(),
    }
}

#[tokio::test]
async fn osv_batch_and_vuln_detail_parser() {
    let batch_calls = Arc::new(AtomicUsize::new(0));
    let batch_calls_clone = Arc::clone(&batch_calls);

    let app = Router::new()
        .route(
            "/v1/querybatch",
            post(move || {
                let c = Arc::clone(&batch_calls_clone);
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    Json(json!({
                        "results": [
                            { "vulns": [{ "id": "TEST-ADVISORY-0001" }] }
                        ]
                    }))
                }
            }),
        )
        .route(
            "/v1/vulns/{id}",
            get(|AxumPath(id): AxumPath<String>| async move {
                Json(json!({
                    "id": id,
                    "severity": [{ "type": "CVSS_V3", "score": 8.6 }],
                    "affected": [{
                        "ranges": [{
                            "type": "ECOSYSTEM",
                            "events": [
                                { "introduced": "0" },
                                { "fixed": "9.9.9" }
                            ]
                        }]
                    }],
                    "references": [{ "url": "https://example.invalid/advisory/1" }]
                }))
            }),
        );

    let base = spawn_mock_server(app).await;
    let clients = IntelClients::new(make_endpoints(&base)).expect("build clients");
    let comps = vec![sample_component("com.example:lib", "1.0.0")];

    let results = clients.query_osv_batch(&comps).await.expect("osv query");
    assert_eq!(batch_calls.load(Ordering::SeqCst), 1);
    assert_eq!(results.len(), 1);
    let (_, refs) = &results[0];
    assert_eq!(refs.len(), 1);
    assert_eq!(refs[0].id, "TEST-ADVISORY-0001");
    assert_eq!(refs[0].cvss, Some(8.6));
    assert_eq!(refs[0].fixed_in.as_deref(), Some("9.9.9"));
    assert_eq!(refs[0].source, "osv");
    assert_eq!(
        refs[0].urls,
        vec!["https://example.invalid/advisory/1".to_string()]
    );
}

#[tokio::test]
async fn nvd_and_ghsa_clients_and_headers() {
    let saw_nvd_key = Arc::new(AtomicUsize::new(0));
    let saw_nvd_key_clone = Arc::clone(&saw_nvd_key);
    let saw_gh_auth = Arc::new(AtomicUsize::new(0));
    let saw_gh_auth_clone = Arc::clone(&saw_gh_auth);

    let app = Router::new()
        .route(
            "/rest/json/cves/2.0",
            get(move |headers: HeaderMap| {
                let flag = Arc::clone(&saw_nvd_key_clone);
                async move {
                    if headers.get("apiKey").and_then(|v| v.to_str().ok()) == Some("test-nvd-key") {
                        flag.fetch_add(1, Ordering::SeqCst);
                    }
                    Json(json!({
                        "vulnerabilities": [{
                            "cve": {
                                "id": "TEST-ADVISORY-0002",
                                "metrics": {
                                    "cvssMetricV31": [{
                                        "cvssData": { "baseScore": 7.5 }
                                    }]
                                },
                                "references": [{ "url": "https://example.invalid/nvd/2" }]
                            }
                        }]
                    }))
                }
            }),
        )
        .route(
            "/advisories",
            get(move |headers: HeaderMap| {
                let flag = Arc::clone(&saw_gh_auth_clone);
                async move {
                    if headers.get("authorization").and_then(|v| v.to_str().ok())
                        == Some("Bearer test-gh-token")
                    {
                        flag.fetch_add(1, Ordering::SeqCst);
                    }
                    Json(json!([{
                        "ghsa_id": "GHSA-test-0003-abcd",
                        "cve_id": null,
                        "cvss": { "score": 9.1 },
                        "html_url": "https://example.invalid/ghsa/3",
                        "vulnerabilities": [{ "first_patched_version": "4.2.0" }]
                    }]))
                }
            }),
        );

    let base = spawn_mock_server(app).await;
    let clients = IntelClients::new(make_endpoints(&base)).expect("build clients");

    let nvd = clients
        .query_nvd_keyword("example-lib", Some("1.0"))
        .await
        .expect("nvd query");
    assert_eq!(saw_nvd_key.load(Ordering::SeqCst), 1);
    assert_eq!(nvd.len(), 1);
    assert_eq!(nvd[0].id, "TEST-ADVISORY-0002");
    assert_eq!(nvd[0].cvss, Some(7.5));
    assert_eq!(nvd[0].source, "nvd");

    let ghsa = clients
        .query_ghsa_package("maven", "com.example:lib", Some("4.1.0"))
        .await
        .expect("ghsa query");
    assert_eq!(saw_gh_auth.load(Ordering::SeqCst), 1);
    assert_eq!(ghsa.len(), 1);
    assert_eq!(ghsa[0].id, "GHSA-test-0003-abcd");
    assert_eq!(ghsa[0].cvss, Some(9.1));
    assert_eq!(ghsa[0].fixed_in.as_deref(), Some("4.2.0"));
    assert_eq!(ghsa[0].source, "ghsa");
}

#[tokio::test]
async fn kev_and_epss_with_429_retry_backoff() {
    let epss_attempts = Arc::new(AtomicUsize::new(0));
    let epss_attempts_clone = Arc::clone(&epss_attempts);

    let app = Router::new()
        .route(
            "/kev.json",
            get(|| async {
                Json(json!({
                    "vulnerabilities": [{
                        "cveID": "TEST-ADVISORY-0004",
                        "vendorProject": "ExampleVendor",
                        "product": "ExampleProduct",
                        "vulnerabilityName": "Synthetic Test Vulnerability",
                        "dateAdded": "2026-01-01",
                        "dueDate": "2026-01-15",
                        "knownRansomwareCampaignUse": "Unknown"
                    }]
                }))
            }),
        )
        .route(
            "/data/v1/epss",
            get(move |Query(params): Query<HashMap<String, String>>| {
                let attempts = Arc::clone(&epss_attempts_clone);
                async move {
                    let n = attempts.fetch_add(1, Ordering::SeqCst);
                    if n == 0 {
                        return (StatusCode::TOO_MANY_REQUESTS, "rate limited").into_response();
                    }
                    let requested = params.get("cve").cloned().unwrap_or_default();
                    Json(json!({
                        "data": [{
                            "cve": requested,
                            "epss": "0.84210",
                            "percentile": "0.99123",
                            "date": "2026-01-02"
                        }]
                    }))
                    .into_response()
                }
            }),
        );

    let base = spawn_mock_server(app).await;
    let clients = IntelClients::new(make_endpoints(&base)).expect("build clients");

    let kev = clients.fetch_kev().await.expect("fetch kev");
    assert_eq!(kev.len(), 1);
    assert_eq!(kev[0].cve_id, "TEST-ADVISORY-0004");

    let epss = clients
        .fetch_epss_batch(&["CVE-0000-0004".to_string()])
        .await
        .expect("fetch epss after 429 retry");
    assert_eq!(epss_attempts.load(Ordering::SeqCst), 2);
    assert_eq!(epss.len(), 1);
    assert!((epss[0].score - 0.8421).abs() < 0.001);
}

#[test]
fn pure_parsers_handle_synthetic_payloads() {
    let now = Utc::now();
    let kev = parse_kev_response(&json!({
        "vulnerabilities": [{ "cveID": "TEST-ADVISORY-0010", "vendorProject": "Acme" }]
    }))
    .expect("kev parse");
    assert_eq!(kev.len(), 1);

    let epss = parse_epss_response(&json!({
        "data": [{ "cve": "TEST-ADVISORY-0010", "epss": "0.5", "percentile": "0.8" }]
    }))
    .expect("epss parse");
    assert_eq!(epss.len(), 1);

    let osv = parse_osv_vuln(
        &json!({ "id": "TEST-ADVISORY-0011", "references": [{ "url": "https://example.invalid" }] }),
        Some("pkg"),
        now,
    )
    .expect("osv parse");
    assert_eq!(osv.id, "TEST-ADVISORY-0011");

    let nvd = parse_nvd_response(
        &json!({ "vulnerabilities": [{ "cve": { "id": "TEST-ADVISORY-0012" } }] }),
        Some("pkg"),
        now,
    );
    assert_eq!(nvd.len(), 1);

    let ghsa = parse_ghsa_response(
        &json!([{ "ghsa_id": "GHSA-test-0013-wxyz" }]),
        Some("pkg"),
        now,
    );
    assert_eq!(ghsa.len(), 1);
}

#[test]
fn sqlite_cache_ttl_expiry_logic() {
    let cache = IntelCache::open_in_memory().expect("in-memory cache");
    let t0 = Utc::now() - Duration::seconds(ADVISORY_TTL_SECS + 60);

    let refs = vec![CveRef {
        id: "TEST-ADVISORY-0020".to_string(),
        cvss: Some(5.0),
        epss: None,
        kev: false,
        fixed_in: None,
        urls: Vec::new(),
        fetched_at: t0,
        source: "osv".to_string(),
        package: Some("libfoo".to_string()),
    }];
    cache
        .store_component_query("osv", "maven:libfoo@1.0", &refs, t0)
        .expect("store component");

    // Expired when allow_stale = false, returned when allow_stale = true.
    assert!(cache
        .get_component_query("osv", "maven:libfoo@1.0", Utc::now(), false)
        .expect("query fresh")
        .is_none());
    assert_eq!(
        cache
            .get_component_query("osv", "maven:libfoo@1.0", Utc::now(), true)
            .expect("query stale")
            .expect("stale hit")
            .0
            .len(),
        1
    );

    // KEV 24h TTL
    let kev_old = Utc::now() - Duration::seconds(KEV_TTL_SECS + 10);
    cache
        .store_kev_entries(
            &[KevEntry {
                cve_id: "TEST-ADVISORY-0021".to_string(),
                vendor_project: "V".to_string(),
                product: "P".to_string(),
                vulnerability_name: "N".to_string(),
                date_added: String::new(),
                due_date: String::new(),
                known_ransomware_campaign_use: String::new(),
            }],
            kev_old,
        )
        .expect("store kev");
    assert!(!cache.is_kev_fresh(Utc::now()).expect("kev freshness"));

    // EPSS 24h TTL
    let epss_old = Utc::now() - Duration::seconds(EPSS_TTL_SECS + 10);
    cache
        .store_epss_scores(
            &[EpssScore {
                cve_id: "TEST-ADVISORY-0021".to_string(),
                score: 0.42,
                percentile: Some(0.9),
                date: "2026-01-01".to_string(),
            }],
            epss_old,
        )
        .expect("store epss");
    assert!(cache
        .get_epss_score("TEST-ADVISORY-0021", Utc::now(), false)
        .expect("epss fresh")
        .is_none());
    assert!(cache
        .get_epss_score("TEST-ADVISORY-0021", Utc::now(), true)
        .expect("epss stale")
        .is_some());
}

#[tokio::test]
async fn offline_mode_and_forced_refresh() {
    let osv_calls = Arc::new(AtomicUsize::new(0));
    let osv_calls_clone = Arc::clone(&osv_calls);

    let app = Router::new()
        .route(
            "/kev.json",
            get(|| async { Json(json!({ "vulnerabilities": [] })) }),
        )
        .route(
            "/v1/querybatch",
            post(move || {
                let c = Arc::clone(&osv_calls_clone);
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    Json(json!({
                        "results": [{ "vulns": [{ "id": "TEST-ADVISORY-0030" }] }]
                    }))
                }
            }),
        )
        .route(
            "/v1/vulns/{id}",
            get(|AxumPath(id): AxumPath<String>| async move {
                Json(json!({
                    "id": id,
                    "severity": [{ "type": "CVSS_V3", "score": 6.5 }]
                }))
            }),
        );

    let base = spawn_mock_server(app).await;
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("intel.db");
    let engine = IntelEngine::with_cache_and_endpoints(&db_path, make_endpoints(&base))
        .expect("build engine");

    let mut sbom = vec![sample_component("com.example:lib", "1.0.0")];
    let mut findings = vec![sample_finding(
        "Vulnerable com.example:lib detected",
        Vec::new(),
    )];

    // First run populates cache live.
    let h1 = engine
        .enrich_sbom_and_findings(&mut sbom, &mut findings, false, false)
        .await;
    assert_eq!(h1.status, StageStatus::Ok);
    assert_eq!(osv_calls.load(Ordering::SeqCst), 1);
    assert_eq!(findings[0].cves.len(), 1);
    assert_eq!(findings[0].cves[0].id, "TEST-ADVISORY-0030");

    // Offline mode serves from cache and records cache date without calling network.
    let mut findings_offline = vec![sample_finding(
        "Vulnerable com.example:lib detected",
        Vec::new(),
    )];
    let h2 = engine
        .enrich_sbom_and_findings(&mut sbom, &mut findings_offline, true, false)
        .await;
    assert_eq!(h2.status, StageStatus::Ok);
    assert!(h2.cache_hit);
    assert!(h2.message.contains("offline mode (cache date"));
    assert_eq!(osv_calls.load(Ordering::SeqCst), 1);
    assert_eq!(findings_offline[0].cves.len(), 1);

    // Forced refresh hits upstream even with fresh cache.
    let h3 = engine
        .enrich_sbom_and_findings(&mut sbom, &mut findings_offline, false, true)
        .await;
    assert_eq!(h3.status, StageStatus::Ok);
    assert_eq!(osv_calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn network_failure_degrades_gracefully() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("intel.db");
    // Unbound localhost port guarantees connection refusal.
    let mut endpoints = make_endpoints("http://127.0.0.1:9");
    endpoints.max_retries = 0;
    let engine = IntelEngine::with_cache_and_endpoints(&db_path, endpoints).expect("build engine");

    let mut sbom = vec![sample_component("com.example:offline-lib", "2.0.0")];
    let mut findings = vec![sample_finding("com.example:offline-lib issue", Vec::new())];

    let health = engine
        .enrich_sbom_and_findings(&mut sbom, &mut findings, false, false)
        .await;
    assert_eq!(health.stage, "stage5.intel");
    assert_eq!(health.status, StageStatus::Degraded);
}

#[tokio::test]
async fn ghsa_http_403_rate_limit_degrades_with_reason() {
    let app = Router::new()
        .route(
            "/kev.json",
            get(|| async { Json(json!({ "vulnerabilities": [] })) }),
        )
        .route(
            "/v1/querybatch",
            post(|| async {
                Json(json!({
                    "results": [
                        { "vulns": [] },
                        { "vulns": [] },
                        { "vulns": [] },
                        { "vulns": [] }
                    ]
                }))
            }),
        )
        .route(
            "/advisories",
            get(|| async { (StatusCode::FORBIDDEN, "API rate limit exceeded").into_response() }),
        );

    let base = spawn_mock_server(app).await;
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("intel.db");
    let mut endpoints = make_endpoints(&base);
    endpoints.github_token = None;
    endpoints.max_retries = 0;
    let engine = IntelEngine::with_cache_and_endpoints(&db_path, endpoints).expect("build engine");

    let mut sbom = vec![
        sample_component("com.example:lib-a", "1.0.0"),
        sample_component("com.example:lib-b", "1.0.0"),
        sample_component("com.example:lib-c", "1.0.0"),
        sample_component("com.example:lib-d", "1.0.0"),
    ];
    let mut findings = Vec::new();

    let health = engine
        .enrich_sbom_and_findings(&mut sbom, &mut findings, false, false)
        .await;
    assert_eq!(health.stage, "stage5.intel");
    assert_eq!(health.status, StageStatus::Degraded);
    assert!(
        health.message.contains("enriched 0/4 components"),
        "unexpected message: {}",
        health.message
    );
    assert!(
        health.message.contains("GHSA HTTP 403 rate-limited"),
        "unexpected message: {}",
        health.message
    );
    assert!(
        health.message.contains("GITHUB_TOKEN"),
        "unexpected message: {}",
        health.message
    );
}

#[test]
fn explicit_github_token_overrides_or_falls_back() {
    let base = IntelEndpoints {
        github_token: Some("env-token".to_string()),
        ..IntelEndpoints::default()
    };
    let kept = base.clone().with_github_token(None);
    assert_eq!(kept.github_token.as_deref(), Some("env-token"));

    let overridden = base.with_github_token(Some("cli-token".to_string()));
    assert_eq!(overridden.github_token.as_deref(), Some("cli-token"));
}
