//! SQLite-backed vulnerability intelligence cache (`~/.starcy/intel.db`).

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use chrono::{DateTime, Duration, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use starcy_model::CveRef;

use crate::error::IntelError;

/// Cached component advisory list paired with the UTC timestamp when it was stored.
pub type CachedComponentQuery = (Vec<CveRef>, DateTime<Utc>);

/// Default TTL for CISA KEV entries (24 hours).
pub const KEV_TTL_SECS: i64 = 24 * 60 * 60;

/// Default TTL for FIRST EPSS scores (24 hours).
pub const EPSS_TTL_SECS: i64 = 24 * 60 * 60;

/// Default TTL for OSV/NVD/GHSA component query responses (12 hours).
pub const ADVISORY_TTL_SECS: i64 = 12 * 60 * 60;

/// Schema version for the local SQLite intel cache (`PRAGMA user_version`).
/// Bump whenever table columns change so stale caches auto-rebuild cleanly.
pub const INTEL_SCHEMA_VERSION: i32 = 2;

/// Canonical CISA Known Exploited Vulnerabilities (KEV) entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KevEntry {
    pub cve_id: String,
    #[serde(default)]
    pub vendor_project: String,
    #[serde(default)]
    pub product: String,
    #[serde(default)]
    pub vulnerability_name: String,
    #[serde(default)]
    pub date_added: String,
    #[serde(default)]
    pub due_date: String,
    #[serde(default)]
    pub known_ransomware_campaign_use: String,
}

/// Canonical FIRST EPSS score entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EpssScore {
    pub cve_id: String,
    pub score: f32,
    #[serde(default)]
    pub percentile: Option<f32>,
    #[serde(default)]
    pub date: String,
}

/// Freshness and row-count status for a single cached feed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedStatus {
    pub name: String,
    pub entry_count: u64,
    pub last_updated: Option<DateTime<Utc>>,
    pub ttl_secs: i64,
    pub fresh: bool,
}

/// Aggregate status of the local SQLite intelligence cache.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheStatus {
    pub db_path: String,
    pub kev: FeedStatus,
    pub epss: FeedStatus,
    pub osv: FeedStatus,
    pub nvd: FeedStatus,
    pub ghsa: FeedStatus,
    pub total_entries: u64,
    pub oldest_update: Option<DateTime<Utc>>,
    pub newest_update: Option<DateTime<Utc>>,
}

/// Resolves the default intel database path (`~/.starcy/intel.db`).
pub fn default_cache_path() -> Result<PathBuf, IntelError> {
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .ok_or(IntelError::NoHomeDir)?;
    Ok(home.join(".starcy").join("intel.db"))
}

/// Thread-safe SQLite cache for vulnerability intelligence feeds and component queries.
pub struct IntelCache {
    path: PathBuf,
    conn: Mutex<Connection>,
}

impl IntelCache {
    /// Opens (or creates) the SQLite cache at `path`, initializing schema if needed.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, IntelError> {
        let path_buf = path.as_ref().to_path_buf();
        if let Some(parent) = path_buf.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(&path_buf)?;
        conn.busy_timeout(std::time::Duration::from_millis(5_000))?;
        let _ = conn.pragma_update(None, "journal_mode", "WAL");
        let _ = conn.pragma_update(None, "synchronous", "NORMAL");
        Self::init_schema(&conn)?;
        Ok(Self {
            path: path_buf,
            conn: Mutex::new(conn),
        })
    }

    /// Opens the default SQLite cache at `~/.starcy/intel.db`.
    pub fn open_default() -> Result<Self, IntelError> {
        let path = default_cache_path()?;
        Self::open(path)
    }

    /// Opens an ephemeral in-memory SQLite cache (useful for tests).
    pub fn open_in_memory() -> Result<Self, IntelError> {
        let conn = Connection::open_in_memory()?;
        Self::init_schema(&conn)?;
        Ok(Self {
            path: PathBuf::from(":memory:"),
            conn: Mutex::new(conn),
        })
    }

    /// Returns the path of the backing SQLite database.
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn lock_conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        match self.conn.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn init_schema(conn: &Connection) -> Result<(), IntelError> {
        let current_version: i32 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap_or(0);

        let epss_exists: bool = conn
            .query_row(
                "SELECT COUNT(*) > 0 FROM sqlite_master WHERE type = 'table' AND name = 'epss_scores'",
                [],
                |r| r.get(0),
            )
            .unwrap_or(false);

        let epss_has_score = if epss_exists {
            let mut stmt = conn.prepare("PRAGMA table_info(epss_scores)")?;
            let cols: Vec<String> = stmt
                .query_map([], |r| r.get::<_, String>(1))?
                .filter_map(Result::ok)
                .collect();
            cols.iter().any(|c| c == "score")
                && cols.iter().any(|c| c == "percentile")
                && cols.iter().any(|c| c == "date")
                && cols.iter().any(|c| c == "fetched_at")
        } else {
            true
        };

        if current_version != INTEL_SCHEMA_VERSION || !epss_has_score {
            conn.execute_batch(
                "
                DROP TABLE IF EXISTS kev_entries;
                DROP TABLE IF EXISTS epss_scores;
                DROP TABLE IF EXISTS component_queries;
                DROP TABLE IF EXISTS feed_meta;
                ",
            )?;
        }

        conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS kev_entries (
                cve_id TEXT PRIMARY KEY,
                vendor_project TEXT NOT NULL DEFAULT '',
                product TEXT NOT NULL DEFAULT '',
                vulnerability_name TEXT NOT NULL DEFAULT '',
                date_added TEXT NOT NULL DEFAULT '',
                due_date TEXT NOT NULL DEFAULT '',
                known_ransomware_campaign_use TEXT NOT NULL DEFAULT '',
                fetched_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS epss_scores (
                cve_id TEXT PRIMARY KEY,
                score REAL NOT NULL,
                percentile REAL,
                date TEXT NOT NULL DEFAULT '',
                fetched_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS component_queries (
                cache_key TEXT PRIMARY KEY,
                source TEXT NOT NULL,
                response_json TEXT NOT NULL,
                fetched_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_component_queries_source
                ON component_queries(source);

            CREATE TABLE IF NOT EXISTS feed_meta (
                feed_name TEXT PRIMARY KEY,
                last_updated TEXT NOT NULL,
                entry_count INTEGER NOT NULL DEFAULT 0
            );
            ",
        )?;
        conn.pragma_update(None, "user_version", INTEL_SCHEMA_VERSION)?;
        Ok(())
    }

    /// Replaces the cached CISA KEV snapshot with `entries`.
    pub fn store_kev_entries(
        &self,
        entries: &[KevEntry],
        fetched_at: DateTime<Utc>,
    ) -> Result<(), IntelError> {
        let ts = fetched_at.to_rfc3339();
        let mut conn = self.lock_conn();
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM kev_entries", [])?;
        {
            let mut stmt = tx.prepare(
                "INSERT OR REPLACE INTO kev_entries (
                    cve_id, vendor_project, product, vulnerability_name,
                    date_added, due_date, known_ransomware_campaign_use, fetched_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )?;
            for entry in entries {
                stmt.execute(params![
                    entry.cve_id.to_ascii_uppercase(),
                    entry.vendor_project,
                    entry.product,
                    entry.vulnerability_name,
                    entry.date_added,
                    entry.due_date,
                    entry.known_ransomware_campaign_use,
                    ts,
                ])?;
            }
        }
        let count = entries.len() as i64;
        tx.execute(
            "INSERT OR REPLACE INTO feed_meta (feed_name, last_updated, entry_count)
             VALUES ('kev', ?1, ?2)",
            params![ts, count],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Looks up a KEV entry by CVE ID (case-insensitive).
    pub fn get_kev_entry(
        &self,
        cve_id: &str,
    ) -> Result<Option<(KevEntry, DateTime<Utc>)>, IntelError> {
        let normalized = cve_id.to_ascii_uppercase();
        let conn = self.lock_conn();
        let row = conn
            .query_row(
                "SELECT cve_id, vendor_project, product, vulnerability_name,
                        date_added, due_date, known_ransomware_campaign_use, fetched_at
                 FROM kev_entries WHERE cve_id = ?1",
                params![normalized],
                |r| {
                    Ok((
                        KevEntry {
                            cve_id: r.get(0)?,
                            vendor_project: r.get(1)?,
                            product: r.get(2)?,
                            vulnerability_name: r.get(3)?,
                            date_added: r.get(4)?,
                            due_date: r.get(5)?,
                            known_ransomware_campaign_use: r.get(6)?,
                        },
                        r.get::<_, String>(7)?,
                    ))
                },
            )
            .optional()?;
        match row {
            Some((entry, ts_str)) => Ok(Some((entry, parse_ts(&ts_str)?))),
            None => Ok(None),
        }
    }

    /// Returns true if the cached KEV feed exists and is within the 24h TTL.
    pub fn is_kev_fresh(&self, now: DateTime<Utc>) -> Result<bool, IntelError> {
        match self.feed_last_updated("kev")? {
            Some(ts) => Ok(is_within_ttl(ts, now, KEV_TTL_SECS)),
            None => Ok(false),
        }
    }

    /// Stores or updates a batch of FIRST EPSS scores.
    pub fn store_epss_scores(
        &self,
        scores: &[EpssScore],
        fetched_at: DateTime<Utc>,
    ) -> Result<(), IntelError> {
        let ts = fetched_at.to_rfc3339();
        let mut conn = self.lock_conn();
        let tx = conn.transaction()?;
        {
            let mut stmt = tx.prepare(
                "INSERT OR REPLACE INTO epss_scores (
                    cve_id, score, percentile, date, fetched_at
                ) VALUES (?1, ?2, ?3, ?4, ?5)",
            )?;
            for item in scores {
                stmt.execute(params![
                    item.cve_id.to_ascii_uppercase(),
                    f64::from(item.score),
                    item.percentile.map(f64::from),
                    item.date,
                    ts,
                ])?;
            }
        }
        let total: i64 = tx.query_row("SELECT COUNT(*) FROM epss_scores", [], |r| r.get(0))?;
        tx.execute(
            "INSERT OR REPLACE INTO feed_meta (feed_name, last_updated, entry_count)
             VALUES ('epss', ?1, ?2)",
            params![ts, total],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Retrieves a cached EPSS score, respecting the 24h TTL unless `allow_stale` is true.
    pub fn get_epss_score(
        &self,
        cve_id: &str,
        now: DateTime<Utc>,
        allow_stale: bool,
    ) -> Result<Option<(EpssScore, DateTime<Utc>)>, IntelError> {
        let normalized = cve_id.to_ascii_uppercase();
        let conn = self.lock_conn();
        let row = conn
            .query_row(
                "SELECT cve_id, score, percentile, date, fetched_at
                 FROM epss_scores WHERE cve_id = ?1",
                params![normalized],
                |r| {
                    let score_f64: f64 = r.get(1)?;
                    let pct_f64: Option<f64> = r.get(2)?;
                    Ok((
                        EpssScore {
                            cve_id: r.get(0)?,
                            score: score_f64 as f32,
                            percentile: pct_f64.map(|v| v as f32),
                            date: r.get(3)?,
                        },
                        r.get::<_, String>(4)?,
                    ))
                },
            )
            .optional()?;
        match row {
            Some((entry, ts_str)) => {
                let ts = parse_ts(&ts_str)?;
                if allow_stale || is_within_ttl(ts, now, EPSS_TTL_SECS) {
                    Ok(Some((entry, ts)))
                } else {
                    Ok(None)
                }
            }
            None => Ok(None),
        }
    }

    /// Stores a component query response for `source` (`osv`, `nvd`, or `ghsa`).
    pub fn store_component_query(
        &self,
        source: &str,
        cache_key: &str,
        refs: &[CveRef],
        fetched_at: DateTime<Utc>,
    ) -> Result<(), IntelError> {
        let ts = fetched_at.to_rfc3339();
        let full_key = format!("{source}:{cache_key}");
        let json = serde_json::to_string(refs)?;
        let mut conn = self.lock_conn();
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT OR REPLACE INTO component_queries (cache_key, source, response_json, fetched_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![full_key, source, json, ts],
        )?;
        let count: i64 = tx.query_row(
            "SELECT COUNT(*) FROM component_queries WHERE source = ?1",
            params![source],
            |r| r.get(0),
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO feed_meta (feed_name, last_updated, entry_count)
             VALUES (?1, ?2, ?3)",
            params![source, ts, count],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Retrieves cached advisory references for a component query, respecting the 12h TTL
    /// unless `allow_stale` is true.
    pub fn get_component_query(
        &self,
        source: &str,
        cache_key: &str,
        now: DateTime<Utc>,
        allow_stale: bool,
    ) -> Result<Option<CachedComponentQuery>, IntelError> {
        let full_key = format!("{source}:{cache_key}");
        let conn = self.lock_conn();
        let row = conn
            .query_row(
                "SELECT response_json, fetched_at FROM component_queries WHERE cache_key = ?1",
                params![full_key],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
            )
            .optional()?;
        match row {
            Some((json, ts_str)) => {
                let ts = parse_ts(&ts_str)?;
                if allow_stale || is_within_ttl(ts, now, ADVISORY_TTL_SECS) {
                    let refs: Vec<CveRef> = serde_json::from_str(&json)?;
                    Ok(Some((refs, ts)))
                } else {
                    Ok(None)
                }
            }
            None => Ok(None),
        }
    }

    /// Returns the last-updated timestamp for a feed if present.
    pub fn feed_last_updated(&self, feed_name: &str) -> Result<Option<DateTime<Utc>>, IntelError> {
        let conn = self.lock_conn();
        let ts_opt: Option<String> = conn
            .query_row(
                "SELECT last_updated FROM feed_meta WHERE feed_name = ?1",
                params![feed_name],
                |r| r.get(0),
            )
            .optional()?;
        match ts_opt {
            Some(ts) => Ok(Some(parse_ts(&ts)?)),
            None => Ok(None),
        }
    }

    /// Returns the status summary for all feeds in the cache.
    pub fn status(&self, now: DateTime<Utc>) -> Result<CacheStatus, IntelError> {
        let kev = self.feed_status("kev", KEV_TTL_SECS, now)?;
        let epss = self.feed_status("epss", EPSS_TTL_SECS, now)?;
        let osv = self.feed_status("osv", ADVISORY_TTL_SECS, now)?;
        let nvd = self.feed_status("nvd", ADVISORY_TTL_SECS, now)?;
        let ghsa = self.feed_status("ghsa", ADVISORY_TTL_SECS, now)?;

        let all_dates: Vec<DateTime<Utc>> = [
            kev.last_updated,
            epss.last_updated,
            osv.last_updated,
            nvd.last_updated,
            ghsa.last_updated,
        ]
        .into_iter()
        .flatten()
        .collect();

        let total_entries = kev.entry_count
            + epss.entry_count
            + osv.entry_count
            + nvd.entry_count
            + ghsa.entry_count;

        Ok(CacheStatus {
            db_path: self.path.to_string_lossy().into_owned(),
            kev,
            epss,
            osv,
            nvd,
            ghsa,
            total_entries,
            oldest_update: all_dates.iter().copied().min(),
            newest_update: all_dates.iter().copied().max(),
        })
    }

    /// Returns the oldest recorded update timestamp across all feeds (useful for offline badges).
    pub fn oldest_cache_date(&self) -> Result<Option<DateTime<Utc>>, IntelError> {
        let status = self.status(Utc::now())?;
        Ok(status.oldest_update)
    }

    fn feed_status(
        &self,
        name: &str,
        ttl_secs: i64,
        now: DateTime<Utc>,
    ) -> Result<FeedStatus, IntelError> {
        let conn = self.lock_conn();
        let row: Option<(String, i64)> = conn
            .query_row(
                "SELECT last_updated, entry_count FROM feed_meta WHERE feed_name = ?1",
                params![name],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        match row {
            Some((ts_str, count)) => {
                let ts = parse_ts(&ts_str)?;
                Ok(FeedStatus {
                    name: name.to_string(),
                    entry_count: count.max(0) as u64,
                    last_updated: Some(ts),
                    ttl_secs,
                    fresh: is_within_ttl(ts, now, ttl_secs),
                })
            }
            None => Ok(FeedStatus {
                name: name.to_string(),
                entry_count: 0,
                last_updated: None,
                ttl_secs,
                fresh: false,
            }),
        }
    }
}

fn parse_ts(value: &str) -> Result<DateTime<Utc>, IntelError> {
    DateTime::parse_from_rfc3339(value)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|e| IntelError::InvalidTimestamp {
            value: value.to_string(),
            message: e.to_string(),
        })
}

fn is_within_ttl(fetched_at: DateTime<Utc>, now: DateTime<Utc>, ttl_secs: i64) -> bool {
    let age = now.signed_duration_since(fetched_at);
    age < Duration::seconds(ttl_secs)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tempfile::TempDir;

    #[test]
    fn migrates_legacy_epss_schema_and_survives_concurrent_access() {
        let dir = TempDir::new().expect("tempdir");
        let db_path = dir.path().join("intel.db");
        {
            let conn = Connection::open(&db_path).expect("open legacy db");
            conn.execute_batch(
                "CREATE TABLE epss_scores (
                    cve_id TEXT PRIMARY KEY,
                    epss REAL NOT NULL,
                    fetched_at TEXT NOT NULL
                );",
            )
            .expect("create legacy epss table");
        }

        let cache = IntelCache::open(&db_path).expect("open migrated cache");
        let now = Utc::now();
        cache
            .store_epss_scores(
                &[EpssScore {
                    cve_id: "CVE-2024-0001".to_string(),
                    score: 0.42,
                    percentile: Some(0.91),
                    date: "2026-12-26".to_string(),
                }],
                now,
            )
            .expect("store epss after migration");
        let fetched = cache
            .get_epss_score("CVE-2024-0001", now, false)
            .expect("read epss after migration");
        assert!(fetched.is_some());

        let path = Arc::new(db_path);
        let handles: Vec<_> = (0..3)
            .map(|i| {
                let p = Arc::clone(&path);
                std::thread::spawn(move || {
                    let c = IntelCache::open(p.as_path()).expect("open thread cache");
                    let cve = format!("CVE-2025-000{i}");
                    c.store_epss_scores(
                        &[EpssScore {
                            cve_id: cve.clone(),
                            score: 0.1 * (i as f32 + 1.0),
                            percentile: None,
                            date: "2026-12-26".to_string(),
                        }],
                        Utc::now(),
                    )
                    .expect("concurrent write");
                    assert!(c
                        .get_epss_score(&cve, Utc::now(), false)
                        .expect("concurrent read")
                        .is_some());
                })
            })
            .collect();
        for h in handles {
            h.join().expect("thread join");
        }
    }
}
