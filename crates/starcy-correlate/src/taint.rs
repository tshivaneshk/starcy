//! DET-02: Inter-procedural call-graph taint tracing from exported Android
//! entry points to sensitive sinks:
//! - WebView `loadUrl`
//! - Intent redirection (`startActivity` / `startService` / `sendBroadcast`)
//! - File path traversal (`File` / `openFileInput`)
//! - SQL injection (`rawQuery` / `execSQL`)
//! - `PendingIntent` creation (`PendingIntent.getActivity` / `getBroadcast` / `getService`)
//! - Dynamic code loading (`DexClassLoader` / `PathClassLoader` / `System.load`)

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use starcy_model::{CallEdge, ExportedComponent, TaintPath};

/// Classifies a method signature as one of the tracked sensitive taint sinks.
pub fn classify_taint_sink(callee: &str) -> Option<&'static str> {
    let lc = callee.to_ascii_lowercase();
    if lc.contains("webview") && lc.contains("->loadurl(") {
        Some("webview_load_url")
    } else if lc.contains("->startactivity(")
        || lc.contains("->startservice(")
        || lc.contains("->sendbroadcast(")
    {
        Some("intent_redirection")
    } else if lc.contains("java/io/file;-><init>(") || lc.contains("->openfileinput(") {
        Some("file_path_traversal")
    } else if lc.contains("->rawquery(") || lc.contains("->execsql(") {
        Some("sql_injection")
    } else if lc.contains("pendingintent;->getactivity(")
        || lc.contains("pendingintent;->getbroadcast(")
        || lc.contains("pendingintent;->getservice(")
    {
        Some("pending_intent")
    } else if lc.contains("dexclassloader;-><init>(")
        || lc.contains("pathclassloader;-><init>(")
        || lc.contains("java/lang/system;->load(")
    {
        Some("dynamic_code_loading")
    } else {
        None
    }
}

/// Returns `true` if the node name represents a known sanitizer method that
/// terminates taint propagation along that branch.
fn is_sanitizer(node: &str) -> bool {
    let lc = node.to_ascii_lowercase();
    lc.contains("sanitize")
        || lc.contains("canonicalize")
        || lc.contains("validateurl")
        || lc.contains("escape")
}

/// Traces shortest inter-procedural paths from exported component entry points
/// to sensitive sinks using BFS over `call_graph`.
pub fn trace_exported_taint_paths(
    exported_components: &[ExportedComponent],
    call_graph: &[CallEdge],
    max_depth: usize,
) -> Vec<TaintPath> {
    let mut adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for edge in call_graph {
        adj.entry(edge.caller.as_str())
            .or_default()
            .push(edge.callee.as_str());
    }

    let mut entry_nodes: Vec<String> = Vec::new();
    for comp in exported_components {
        let smali_prefix = format!("L{};", comp.name.replace('.', "/"));
        for edge in call_graph {
            if edge.caller.starts_with(&smali_prefix) && !entry_nodes.contains(&edge.caller) {
                entry_nodes.push(edge.caller.clone());
            }
        }
    }

    let mut paths = Vec::new();
    let mut seen_pairs: BTreeSet<(String, String)> = BTreeSet::new();

    for source in &entry_nodes {
        let mut queue: VecDeque<Vec<String>> = VecDeque::new();
        let mut visited: BTreeSet<String> = BTreeSet::new();
        queue.push_back(vec![source.clone()]);
        visited.insert(source.clone());

        while let Some(chain) = queue.pop_front() {
            if chain.len() > max_depth + 1 {
                continue;
            }
            let current = match chain.last() {
                Some(n) => n.as_str(),
                None => continue,
            };
            if let Some(sink_kind) = classify_taint_sink(current) {
                let key = (source.clone(), current.to_string());
                if seen_pairs.insert(key) {
                    paths.push(TaintPath {
                        source: source.clone(),
                        sink: format!("{sink_kind}: {current}"),
                        source_location: None,
                        sink_location: None,
                        steps: chain.clone(),
                    });
                }
                continue;
            }
            if let Some(nexts) = adj.get(current) {
                for &next in nexts {
                    if is_sanitizer(next) {
                        continue;
                    }
                    if visited.insert(next.to_string()) {
                        let mut next_chain = chain.clone();
                        next_chain.push(next.to_string());
                        queue.push_back(next_chain);
                    }
                }
            }
        }
    }

    paths
}

#[cfg(test)]
mod tests {
    use super::*;
    use starcy_model::ComponentKind;

    fn exported_main() -> Vec<ExportedComponent> {
        vec![ExportedComponent {
            name: "com.app.MainActivity".to_string(),
            kind: ComponentKind::Activity,
            permission: None,
            read_permission: None,
            write_permission: None,
            authorities: Vec::new(),
            actions: Vec::new(),
            deep_links: Vec::new(),
            risk_note: None,
        }]
    }

    #[test]
    fn traces_all_six_sink_categories_and_blocks_sanitized_or_internal_paths() {
        let sinks = [
            (
                "webview_load_url",
                "Landroid/webkit/WebView;->loadUrl(Ljava/lang/String;)V",
            ),
            (
                "intent_redirection",
                "Landroid/content/Context;->startActivity(Landroid/content/Intent;)V",
            ),
            (
                "file_path_traversal",
                "Ljava/io/File;-><init>(Ljava/lang/String;)V",
            ),
            (
                "sql_injection",
                "Landroid/database/sqlite/SQLiteDatabase;->rawQuery(Ljava/lang/String;[Ljava/lang/String;)Landroid/database/Cursor;",
            ),
            (
                "pending_intent",
                "Landroid/app/PendingIntent;->getActivity(Landroid/content/Context;ILandroid/content/Intent;I)Landroid/app/PendingIntent;",
            ),
            (
                "dynamic_code_loading",
                "Ldalvik/system/DexClassLoader;-><init>(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/ClassLoader;)V",
            ),
        ];

        for (expected_kind, sink) in sinks {
            // Vulnerable fixture: exported -> helper -> sink
            let vuln_edges = vec![
                CallEdge {
                    caller: "Lcom/app/MainActivity;->onCreate()V".to_string(),
                    callee: "Lcom/app/Helper;->handle(Ljava/lang/String;)V".to_string(),
                },
                CallEdge {
                    caller: "Lcom/app/Helper;->handle(Ljava/lang/String;)V".to_string(),
                    callee: sink.to_string(),
                },
            ];
            let found = trace_exported_taint_paths(&exported_main(), &vuln_edges, 6);
            assert_eq!(found.len(), 1, "expected hit for {expected_kind}");
            assert!(found[0].sink.starts_with(expected_kind));
            assert_eq!(found[0].steps.len(), 3);

            // Safe fixture: sanitized hop breaks propagation
            let safe_edges = vec![
                CallEdge {
                    caller: "Lcom/app/MainActivity;->onCreate()V".to_string(),
                    callee:
                        "Lcom/app/Security;->sanitizeInput(Ljava/lang/String;)Ljava/lang/String;"
                            .to_string(),
                },
                CallEdge {
                    caller:
                        "Lcom/app/Security;->sanitizeInput(Ljava/lang/String;)Ljava/lang/String;"
                            .to_string(),
                    callee: sink.to_string(),
                },
            ];
            assert!(
                trace_exported_taint_paths(&exported_main(), &safe_edges, 6).is_empty(),
                "sanitized path must not be reported for {expected_kind}"
            );

            // Safe fixture: non-exported caller is ignored
            let internal_edges = vec![CallEdge {
                caller: "Lcom/app/InternalOnly;->run()V".to_string(),
                callee: sink.to_string(),
            }];
            assert!(
                trace_exported_taint_paths(&exported_main(), &internal_edges, 6).is_empty(),
                "non-exported path must not be reported for {expected_kind}"
            );
        }
    }
}
