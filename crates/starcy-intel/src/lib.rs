//! Live vulnerability intelligence clients and SQLite caching for Starcy (Stage 5).

pub mod cache;
pub mod clients;
pub mod enrich;
pub mod error;

pub use cache::{
    default_cache_path, CacheStatus, EpssScore, FeedStatus, IntelCache, KevEntry,
    ADVISORY_TTL_SECS, EPSS_TTL_SECS, KEV_TTL_SECS,
};
pub use clients::{
    component_cache_key, parse_epss_response, parse_ghsa_response, parse_kev_response,
    parse_nvd_response, parse_osv_vuln, IntelClients, IntelEndpoints,
};
pub use enrich::{FeedUpdateSummary, IntelEngine};
pub use error::IntelError;
