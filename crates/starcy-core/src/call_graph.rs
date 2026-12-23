//! Security-prioritized call graph ranking, indexing, and DOT/SVG export.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use starcy_model::{CallEdge, CallGraphIndex, CallGraphMeta, ExportedComponent, Finding};
use tracing::{debug, warn};

use crate::error::CoreError;

/// Default maximum number of edges retained in `report.call_graph` (full graph in JSON; views filter it).
pub const DEFAULT_MAX_CALL_GRAPH_EDGES: usize = 50_000;

/// Maximum number of top security-prioritized edges passed to Graphviz `dot -Tsvg`.
/// Keeps SVG/DOT rendering sub-second while preserving the full graph in `report.json`.
pub const MAX_DOT_RENDER_EDGES: usize = 250;

/// Truncation strategy identifier stored in [`CallGraphMeta::truncation_strategy`].
pub const TRUNCATION_STRATEGY_SECURITY_PRIORITY: &str = "security_priority";

/// Result of ranking and indexing call graph edges.
#[derive(Debug, Clone)]
pub struct CallGraphSummary {
    /// Ranked (and possibly truncated) edges sorted by security priority then lexicographically.
    pub edges: Vec<CallEdge>,
    /// Metadata describing total/emitted counts and truncation strategy.
    pub meta: CallGraphMeta,
    /// Edges grouped by security sink category.
    pub index: CallGraphIndex,
}

/// Sink category classification for a call graph edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum SinkCategory {
    CommandExec,
    Reflection,
    Crypto,
    WebViewBridge,
    JniBoundary,
    IpcEntrypoint,
    FlaggedFinding,
    General,
}

impl SinkCategory {
    fn key(self) -> &'static str {
        match self {
            Self::CommandExec => "command_exec",
            Self::Reflection => "reflection",
            Self::Crypto => "crypto",
            Self::WebViewBridge => "webview_bridge",
            Self::JniBoundary => "jni_boundary",
            Self::IpcEntrypoint => "ipc_entrypoint",
            Self::FlaggedFinding => "flagged_finding",
            Self::General => "general",
        }
    }

    fn priority(self) -> u8 {
        match self {
            Self::CommandExec => 100,
            Self::Reflection => 90,
            Self::JniBoundary => 85,
            Self::WebViewBridge => 80,
            Self::Crypto => 75,
            Self::FlaggedFinding => 70,
            Self::IpcEntrypoint => 60,
            Self::General => 10,
        }
    }
}

fn classify_edge(
    edge: &CallEdge,
    exported_prefixes: &[String],
    finding_tokens: &BTreeSet<String>,
) -> SinkCategory {
    let callee_lc = edge.callee.to_ascii_lowercase();
    let caller_lc = edge.caller.to_ascii_lowercase();

    if callee_lc.contains("runtime;->exec")
        || callee_lc.contains("runtime.exec")
        || callee_lc.contains("processbuilder")
    {
        return SinkCategory::CommandExec;
    }

    if callee_lc.contains("class;->forname")
        || callee_lc.contains("class.forname")
        || callee_lc.contains("method;->invoke")
        || callee_lc.contains("method.invoke")
        || callee_lc.contains("dexclassloader")
        || callee_lc.contains("pathclassloader")
    {
        return SinkCategory::Reflection;
    }

    if callee_lc.contains("system;->loadlibrary")
        || callee_lc.contains("system.loadlibrary")
        || callee_lc.contains("system;->load(")
        || callee_lc.contains("system.load(")
        || callee_lc.contains("jni")
    {
        return SinkCategory::JniBoundary;
    }

    if callee_lc.contains("addjavascriptinterface")
        || callee_lc.contains("evaluatejavascript")
        || callee_lc.contains("webview;->loadurl")
        || callee_lc.contains("webview.loadurl")
    {
        return SinkCategory::WebViewBridge;
    }

    if callee_lc.contains("javax/crypto/")
        || callee_lc.contains("javax.crypto.")
        || callee_lc.contains("messagedigest")
        || callee_lc.contains("cipher;->")
        || callee_lc.contains("cipher.")
        || callee_lc.contains("secretkeyspec")
    {
        return SinkCategory::Crypto;
    }

    if finding_tokens
        .iter()
        .any(|tok| caller_lc.contains(tok) || callee_lc.contains(tok))
    {
        return SinkCategory::FlaggedFinding;
    }

    if exported_prefixes
        .iter()
        .any(|pref| caller_lc.contains(pref) || callee_lc.contains(pref))
    {
        return SinkCategory::IpcEntrypoint;
    }

    SinkCategory::General
}

fn collect_exported_prefixes(exported: &[ExportedComponent]) -> Vec<String> {
    let mut out = Vec::new();
    for comp in exported {
        let name = comp.name.trim();
        if name.is_empty() {
            continue;
        }
        out.push(name.to_ascii_lowercase());
        let slash_form = name.replace('.', "/").to_ascii_lowercase();
        if !out.contains(&slash_form) {
            out.push(slash_form);
        }
    }
    out
}

fn collect_finding_tokens(findings: &[Finding]) -> BTreeSet<String> {
    let mut tokens = BTreeSet::new();
    for f in findings {
        for ev in &f.evidence {
            if let Some(stem) = Path::new(&ev.file).file_stem().and_then(|s| s.to_str()) {
                if stem.len() >= 4 {
                    tokens.insert(stem.to_ascii_lowercase());
                }
            }
        }
    }
    tokens
}

/// Ranks `edges` by security sink priority, builds a [`CallGraphMeta`], and groups
/// non-general edges into a [`CallGraphIndex`].
pub fn build_call_graph_summary(
    edges: &[CallEdge],
    exported: &[ExportedComponent],
    findings: &[Finding],
    max_edges: usize,
) -> CallGraphSummary {
    let exported_prefixes = collect_exported_prefixes(exported);
    let finding_tokens = collect_finding_tokens(findings);

    let mut ranked: Vec<(u8, SinkCategory, CallEdge)> = edges
        .iter()
        .cloned()
        .map(|edge| {
            let cat = classify_edge(&edge, &exported_prefixes, &finding_tokens);
            (cat.priority(), cat, edge)
        })
        .collect();

    ranked.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| a.2.caller.cmp(&b.2.caller))
            .then_with(|| a.2.callee.cmp(&b.2.callee))
    });

    let total_edges = ranked.len();
    let mut categories: BTreeMap<String, Vec<CallEdge>> = BTreeMap::new();
    for (_, cat, edge) in &ranked {
        if *cat != SinkCategory::General {
            categories
                .entry(cat.key().to_string())
                .or_default()
                .push(edge.clone());
        }
    }

    let truncated = total_edges > max_edges;
    let emitted: Vec<CallEdge> = ranked
        .into_iter()
        .take(max_edges)
        .map(|(_, _, edge)| edge)
        .collect();

    let meta = CallGraphMeta {
        total_edges,
        emitted_edges: emitted.len(),
        truncated,
        truncation_strategy: if truncated {
            TRUNCATION_STRATEGY_SECURITY_PRIORITY.to_string()
        } else {
            "none".to_string()
        },
    };

    CallGraphSummary {
        edges: emitted,
        meta,
        index: CallGraphIndex { categories },
    }
}

fn escape_dot(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

fn node_style(node: &str, app_prefix: &str) -> (&'static str, &'static str) {
    let lower = node.to_ascii_lowercase();
    if lower.contains("runtime;->exec")
        || lower.contains("runtime.exec")
        || lower.contains("processbuilder")
        || lower.contains("class;->forname")
        || lower.contains("method;->invoke")
        || lower.contains("addjavascriptinterface")
        || lower.contains("system;->loadlibrary")
        || lower.contains("javax/crypto/")
    {
        ("diamond", "#fee2e2")
    } else if !app_prefix.is_empty() && lower.contains(app_prefix) {
        ("box", "#dbeafe")
    } else {
        ("ellipse", "#f1f5f9")
    }
}

/// Classifies an edge as `direct`, `inferred` (reflection/listener/thread/coroutine/intent/JNI),
/// or `unresolved` without inventing edges.
pub fn classify_edge_kind(edge: &CallEdge) -> &'static str {
    let callee_lc = edge.callee.to_ascii_lowercase();
    if callee_lc.contains("unresolved") || callee_lc.is_empty() {
        "unresolved"
    } else if callee_lc.contains("class;->forname")
        || callee_lc.contains("class.forname")
        || callee_lc.contains("method;->invoke")
        || callee_lc.contains("method.invoke")
        || callee_lc.contains("dexclassloader")
        || callee_lc.contains("pathclassloader")
        || callee_lc.contains("listener")
        || callee_lc.contains("runnable")
        || callee_lc.contains("thread;->start")
        || callee_lc.contains("coroutine")
        || callee_lc.contains("continuation")
        || callee_lc.contains("startactivity")
        || callee_lc.contains("sendbroadcast")
        || callee_lc.contains("startservice")
        || callee_lc.contains("system;->loadlibrary")
        || callee_lc.contains("jni")
    {
        "inferred"
    } else {
        "direct"
    }
}

/// Formats a full Smali/Java descriptor as a concise `ShortClass.method()` label.
pub fn short_node_label(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some((cls, rest)) = trimmed.split_once("->") {
        let short_cls = cls
            .trim_start_matches('L')
            .trim_end_matches(';')
            .rsplit('/')
            .next()
            .unwrap_or(cls);
        let method = rest.split('(').next().unwrap_or(rest).trim();
        return format!("{short_cls}.{method}()");
    }
    let before_paren = trimmed.split('(').next().unwrap_or(trimmed);
    if let Some((cls, method)) = before_paren.rsplit_once('.') {
        let short_cls = cls.rsplit('.').next().unwrap_or(cls);
        return format!("{short_cls}.{method}()");
    }
    before_paren.to_string()
}

/// Maximum number of visible nodes in the focused `call_graph.dot` / `call_graph.svg` view.
/// The full 50,000-edge graph is always retained in `report.json`.
pub const MAX_VISIBLE_DOT_NODES: usize = 40;

/// Returns `true` when `node` belongs to standard JDK, Android, AndroidX, Kotlin,
/// or well-known library/framework packages rather than first-party app code.
pub fn is_library_noise_node(node: &str) -> bool {
    let trimmed = node.trim();
    const NOISE_PREFIXES: &[&str] = &[
        "Ljava/",
        "Ljavax/",
        "Landroid/",
        "Landroidx/",
        "Lkotlin/",
        "Lkotlinx/",
        "Lcom/google/",
        "Lio/flutter/",
        "Ldalvik/",
        "Lorg/apache/",
        "Lcom/android/",
        "Lsun/",
        "Lorg/jetbrains/",
        "Lokhttp3/",
        "Lretrofit2/",
        "Lcom/squareup/",
        "Lorg/json/",
        "Lorg/xml/",
        "java.",
        "javax.",
        "android.",
        "androidx.",
        "kotlin.",
        "kotlinx.",
        "com.google.",
        "io.flutter.",
        "dalvik.",
        "org.apache.",
        "com.android.",
        "sun.",
        "org.jetbrains.",
        "okhttp3.",
        "retrofit2.",
        "com.squareup.",
        "org.json.",
        "org.xml.",
    ];
    NOISE_PREFIXES.iter().any(|p| trimmed.starts_with(p))
}

fn is_first_party_node(node: &str, app_prefix: &str) -> bool {
    if app_prefix.is_empty() {
        return !is_library_noise_node(node);
    }
    let lower = node.to_ascii_lowercase();
    lower.contains(app_prefix)
}

fn is_sink_node(node: &str) -> bool {
    let lower = node.to_ascii_lowercase();
    lower.contains("runtime;->exec")
        || lower.contains("runtime.exec")
        || lower.contains("processbuilder")
        || lower.contains("class;->forname")
        || lower.contains("class.forname")
        || lower.contains("method;->invoke")
        || lower.contains("method.invoke")
        || lower.contains("dexclassloader")
        || lower.contains("addjavascriptinterface")
        || lower.contains("evaluatejavascript")
        || lower.contains("webview;->loadurl")
        || lower.contains("system;->loadlibrary")
        || lower.contains("javax/crypto/")
        || lower.contains("javax.crypto.")
        || lower.contains("cipher;->")
        || lower.contains("secretkeyspec")
        || lower.contains("messagedigest")
        || lower.contains("rawquery")
        || lower.contains("execsql")
}

/// Builds a focused subset of edges for `call_graph.dot` / `call_graph.svg`:
/// 1. Always preserves `entry -> path -> sink` chains from `finding.reachability.example_path`.
/// 2. Adds first-party and non-library edges targeting security sinks (dropping pure
///    library-to-library noise like `Landroidx/... -> Method.invoke`).
/// 3. Caps visible unique nodes at `max_nodes` and returns `(selected_edges, hidden_edge_count)`.
pub fn build_focused_dot_edges(
    edges: &[CallEdge],
    findings: &[Finding],
    package_name: &str,
    max_nodes: usize,
) -> (Vec<CallEdge>, usize) {
    let app_prefix = package_name.replace('.', "/").to_ascii_lowercase();
    let mut selected: Vec<CallEdge> = Vec::new();
    let mut seen_edges: BTreeSet<(String, String)> = BTreeSet::new();
    let mut visible_nodes: BTreeSet<String> = BTreeSet::new();

    let try_add = |edge: CallEdge,
                   selected: &mut Vec<CallEdge>,
                   seen: &mut BTreeSet<(String, String)>,
                   nodes: &mut BTreeSet<String>,
                   allow_overflow: bool| {
        let key = (edge.caller.clone(), edge.callee.clone());
        if seen.contains(&key) {
            return false;
        }
        let new_nodes =
            usize::from(!nodes.contains(&edge.caller)) + usize::from(!nodes.contains(&edge.callee));
        if !allow_overflow && nodes.len() + new_nodes > max_nodes {
            return false;
        }
        seen.insert(key);
        nodes.insert(edge.caller.clone());
        nodes.insert(edge.callee.clone());
        selected.push(edge);
        true
    };

    // Priority 1: Always include finding reachability paths (never hide sinks or path nodes).
    for finding in findings {
        for pair in finding.reachability.example_path.windows(2) {
            if let [caller, callee] = pair {
                try_add(
                    CallEdge {
                        caller: caller.clone(),
                        callee: callee.clone(),
                    },
                    &mut selected,
                    &mut seen_edges,
                    &mut visible_nodes,
                    true,
                );
            }
        }
    }

    // Priority 2: First-party edges reaching a sink.
    for edge in edges {
        if is_first_party_node(&edge.caller, &app_prefix) && is_sink_node(&edge.callee) {
            try_add(
                edge.clone(),
                &mut selected,
                &mut seen_edges,
                &mut visible_nodes,
                false,
            );
        }
    }

    // Priority 3: First-party -> first-party edges.
    for edge in edges {
        if is_first_party_node(&edge.caller, &app_prefix)
            && is_first_party_node(&edge.callee, &app_prefix)
        {
            try_add(
                edge.clone(),
                &mut selected,
                &mut seen_edges,
                &mut visible_nodes,
                false,
            );
        }
    }

    // Priority 4: Non-library callers reaching a sink (excludes AndroidX/Kotlin/Google noise).
    for edge in edges {
        if !is_library_noise_node(&edge.caller) && is_sink_node(&edge.callee) {
            try_add(
                edge.clone(),
                &mut selected,
                &mut seen_edges,
                &mut visible_nodes,
                false,
            );
        }
    }

    let hidden_edges = edges.len().saturating_sub(selected.len());
    (selected, hidden_edges)
}

/// Renders a clean, readable LR Graphviz DOT graph with legend, disclaimer, and hidden count.
pub fn render_focused_call_graph_dot(
    edges: &[CallEdge],
    hidden_edges: usize,
    total_edges: usize,
    package_name: &str,
) -> String {
    let app_prefix = package_name.replace('.', "/").to_ascii_lowercase();
    let mut nodes = BTreeSet::new();
    for edge in edges {
        nodes.insert(edge.caller.as_str());
        nodes.insert(edge.callee.as_str());
    }

    let title = escape_dot(&format!(
        "Starcy Focused Call Graph ({} nodes, {} edges shown; {} of {} filtered/hidden)\\nNote: A call path is not proof of data flow. Full graph is in report.json.",
        nodes.len(),
        edges.len(),
        hidden_edges,
        total_edges
    ));

    let mut out = format!(
        "digraph starcy_call_graph {{\n  rankdir=LR;\n  splines=ortho;\n  nodesep=0.5;\n  ranksep=0.9;\n  pad=0.4;\n  labelloc=\"t\";\n  fontsize=11;\n  fontname=\"Helvetica\";\n  label=\"{title}\";\n  node [style=filled, fontname=\"Helvetica\", fontsize=10];\n  edge [fontname=\"Helvetica\", fontsize=8];\n"
    );

    if edges.is_empty() {
        let msg = escape_dot(&format!(
            "No first-party or reachable security-sink call paths found in DEX\\n({total_edges} library/general edges filtered; see report.json for full graph)"
        ));
        out.push_str(&format!(
            "  \"summary\" [label=\"{msg}\", shape=box, fillcolor=\"#f8fafc\", color=\"#94a3b8\"];\n"
        ));
    } else {
        for node in nodes {
            let (shape, fill) = node_style(node, &app_prefix);
            let label = escape_dot(&short_node_label(node));
            let escaped = escape_dot(node);
            out.push_str(&format!(
                "  \"{escaped}\" [label=\"{label}\", shape={shape}, fillcolor=\"{fill}\", tooltip=\"{escaped}\"];\n"
            ));
        }

        for edge in edges {
            let caller = escape_dot(&edge.caller);
            let callee = escape_dot(&edge.callee);
            let kind = classify_edge_kind(edge);
            let style = match kind {
                "inferred" => "dashed",
                "unresolved" => "dotted",
                _ => "solid",
            };
            out.push_str(&format!(
                "  \"{caller}\" -> \"{callee}\" [label=\"{kind}\", style={style}];\n"
            ));
        }
    }

    // Compact legend cluster.
    out.push_str(
        "  subgraph cluster_legend {\n    label=\"Legend\";\n    fontsize=9;\n    style=dashed;\n    color=\"#cbd5e1\";\n    \"_leg_app\" [label=\"First-party / Entry\", shape=box, fillcolor=\"#dbeafe\", fontsize=8];\n    \"_leg_sink\" [label=\"Security Sink\", shape=diamond, fillcolor=\"#fee2e2\", fontsize=8];\n    \"_leg_other\" [label=\"Library / Other\", shape=ellipse, fillcolor=\"#f1f5f9\", fontsize=8];\n    \"_leg_app\" -> \"_leg_sink\" [label=\"direct\", style=solid, fontsize=7];\n    \"_leg_sink\" -> \"_leg_other\" [label=\"inferred\", style=dashed, fontsize=7];\n  }\n",
    );

    out.push_str("}\n");
    out
}

/// Renders a Graphviz DOT representation of `edges` with origin-aware shapes, colors, and edge kinds.
pub fn render_call_graph_dot(edges: &[CallEdge], package_name: &str) -> String {
    render_focused_call_graph_dot(edges, 0, edges.len(), package_name)
}

/// Writes `call_graph.dot`, `call_graph_index.json`, and (if `dot` is on `PATH`) `call_graph.svg`.
pub fn write_call_graph_artifacts(
    edges: &[CallEdge],
    index: &CallGraphIndex,
    findings: &[Finding],
    package_name: &str,
    out_dir: &Path,
) -> Result<Vec<PathBuf>, CoreError> {
    if edges.is_empty() {
        return Ok(Vec::new());
    }

    std::fs::create_dir_all(out_dir).map_err(|source| CoreError::Io {
        path: out_dir.to_path_buf(),
        source,
    })?;

    let mut written = Vec::new();

    let dot_path = out_dir.join("call_graph.dot");
    let (focused_edges, hidden_edges) =
        build_focused_dot_edges(edges, findings, package_name, MAX_VISIBLE_DOT_NODES);
    let dot_content =
        render_focused_call_graph_dot(&focused_edges, hidden_edges, edges.len(), package_name);
    std::fs::write(&dot_path, &dot_content).map_err(|source| CoreError::Io {
        path: dot_path.clone(),
        source,
    })?;
    written.push(dot_path.clone());

    let index_path = out_dir.join("call_graph_index.json");
    let index_json = serde_json::to_string_pretty(index)?;
    std::fs::write(&index_path, format!("{index_json}\n")).map_err(|source| CoreError::Io {
        path: index_path.clone(),
        source,
    })?;
    written.push(index_path);

    let svg_path = out_dir.join("call_graph.svg");
    match Command::new("dot")
        .args(["-Tsvg"])
        .arg(&dot_path)
        .arg("-o")
        .arg(&svg_path)
        .output()
    {
        Ok(output) if output.status.success() && svg_path.is_file() => {
            written.push(svg_path);
        }
        Ok(output) => {
            warn!(
                status = ?output.status,
                "graphviz dot exited non-zero; skipping call_graph.svg"
            );
        }
        Err(err) => {
            debug!(error = %err, "graphviz dot not available; skipping call_graph.svg");
        }
    }

    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn edge(caller: &str, callee: &str) -> CallEdge {
        CallEdge {
            caller: caller.to_string(),
            callee: callee.to_string(),
        }
    }

    #[test]
    fn sink_prioritization_orders_dangerous_edges_first() {
        let edges = vec![
            edge("Lcom/example/A;->foo()V", "Lcom/example/B;->bar()V"),
            edge(
                "Lcom/example/A;->run()V",
                "Ljava/lang/Runtime;->exec(Ljava/lang/String;)Ljava/lang/Process;",
            ),
            edge(
                "Lcom/example/A;->load()V",
                "Ljava/lang/Class;->forName(Ljava/lang/String;)Ljava/lang/Class;",
            ),
            edge(
                "Lcom/example/A;->hash()V",
                "Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;",
            ),
        ];

        let summary = build_call_graph_summary(&edges, &[], &[], 10);
        assert_eq!(summary.meta.total_edges, 4);
        assert_eq!(summary.meta.emitted_edges, 4);
        assert!(!summary.meta.truncated);
        assert!(summary.edges[0].callee.contains("Runtime;->exec"));
        assert!(summary.edges[1].callee.contains("Class;->forName"));
        assert!(summary.edges[2].callee.contains("Cipher;->getInstance"));
        assert!(summary.index.categories.contains_key("command_exec"));
        assert!(summary.index.categories.contains_key("reflection"));
        assert!(summary.index.categories.contains_key("crypto"));
    }

    #[test]
    fn truncation_metadata_records_strategy_and_keeps_sinks() {
        let edges = vec![
            edge("Lcom/example/A;->a()V", "Lcom/example/B;->b()V"),
            edge("Lcom/example/A;->c()V", "Lcom/example/B;->d()V"),
            edge(
                "Lcom/example/A;->exec()V",
                "Ljava/lang/Runtime;->exec(Ljava/lang/String;)Ljava/lang/Process;",
            ),
        ];

        let summary = build_call_graph_summary(&edges, &[], &[], 1);
        assert_eq!(summary.meta.total_edges, 3);
        assert_eq!(summary.meta.emitted_edges, 1);
        assert!(summary.meta.truncated);
        assert_eq!(
            summary.meta.truncation_strategy,
            TRUNCATION_STRATEGY_SECURITY_PRIORITY
        );
        assert!(summary.edges[0].callee.contains("Runtime;->exec"));
    }

    #[test]
    fn dot_generation_includes_edges_and_shapes() {
        let edges = vec![edge(
            "Lcom/example/app/Main;->go()V",
            "Ljava/lang/Runtime;->exec(Ljava/lang/String;)Ljava/lang/Process;",
        )];
        let dot = render_call_graph_dot(&edges, "com.example.app");
        assert!(dot.starts_with("digraph starcy_call_graph"));
        assert!(dot.contains("shape=diamond"));
        assert!(dot.contains("shape=box"));
        assert!(dot.contains("->"));
        assert!(dot.contains("Main.go()"));
        assert!(dot.contains("Runtime.exec()"));
    }

    #[test]
    fn short_node_label_and_edge_kind_classification() {
        assert_eq!(
            short_node_label("Lcom/example/app/MainActivity;->onCreate(Landroid/os/Bundle;)V"),
            "MainActivity.onCreate()"
        );
        let direct = edge("Lcom/a/B;->foo()V", "Lcom/a/C;->bar()V");
        let refl = edge(
            "Lcom/a/B;->foo()V",
            "Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;",
        );
        let jni = edge(
            "Lcom/a/B;->init()V",
            "Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V",
        );
        assert_eq!(classify_edge_kind(&direct), "direct");
        assert_eq!(classify_edge_kind(&refl), "inferred");
        assert_eq!(classify_edge_kind(&jni), "inferred");
    }

    #[test]
    fn focused_dot_filters_library_noise_and_caps_nodes() {
        let mut edges = vec![
            edge(
                "Landroidx/credentials/CredentialProvider;->get()V",
                "Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;",
            ),
            edge(
                "Lcom/example/app/MainActivity;->onCreate()V",
                "Ljava/lang/Runtime;->exec(Ljava/lang/String;)Ljava/lang/Process;",
            ),
        ];
        for i in 0..60 {
            edges.push(edge(
                &format!("Lcom/example/app/Helper{i};->a()V"),
                &format!("Lcom/example/app/Target{i};->b()V"),
            ));
        }
        let (focused, hidden) =
            build_focused_dot_edges(&edges, &[], "com.example.app", MAX_VISIBLE_DOT_NODES);
        assert!(hidden > 0);
        assert!(focused
            .iter()
            .any(|e| e.caller.contains("MainActivity") && e.callee.contains("Runtime;->exec")));
        assert!(!focused.iter().any(|e| e.caller.starts_with("Landroidx/")));
        let mut nodes = BTreeSet::new();
        for e in &focused {
            nodes.insert(&e.caller);
            nodes.insert(&e.callee);
        }
        assert!(nodes.len() <= MAX_VISIBLE_DOT_NODES);

        let dot = render_focused_call_graph_dot(&focused, hidden, edges.len(), "com.example.app");
        assert!(dot.contains("cluster_legend"));
        assert!(dot.contains("not proof of data flow"));
        assert!(dot.contains("splines=ortho"));
    }
}
