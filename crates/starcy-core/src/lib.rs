//! Pipeline orchestrator, configuration loader, and Stage 0–1 runner for Starcy.

pub mod call_graph;
pub mod config;
pub mod diff;
pub mod error;
pub mod origin;
pub mod pipeline;

pub use call_graph::{
    build_call_graph_summary, render_call_graph_dot, write_call_graph_artifacts, CallGraphSummary,
    DEFAULT_MAX_CALL_GRAPH_EDGES, TRUNCATION_STRATEGY_SECURITY_PRIORITY,
};

pub use config::{IntakeConfig, StarcyConfig, DEFAULT_TOOL_TIMEOUT_SECS};
pub use diff::{
    compute_diff, compute_diff_details, load_report_from_scan_dir, score_delta,
    write_diff_details_json, write_diff_json, ComponentDelta, ComponentVersionChange, DiffDetails,
};
pub use error::CoreError;
pub use pipeline::{
    find_starcy_root, run_stage0_stage1, write_outputs, write_report_json, ScanOptions,
    ScanProfile, Stage01Output,
};
pub use starcy_adapters::validate_mobsf_url;
pub use starcy_report::render_html_with_diff;
