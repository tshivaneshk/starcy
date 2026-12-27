//! Call-graph reachability analysis from exported Android components.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use starcy_model::{
    CallEdge, ExportedComponent, Finding, Reachability, ReachabilityLevel, SbomComponent,
};

/// Standard Android component lifecycle and IPC entrypoint method names.
const LIFECYCLE_METHODS: &[&str] = &[
    "onCreate",
    "onStart",
    "onResume",
    "onNewIntent",
    "onReceive",
    "onStartCommand",
    "onBind",
    "onHandleIntent",
    "onHandleWork",
    "query",
    "insert",
    "update",
    "delete",
    "openFile",
    "call",
    "<init>",
    "<clinit>",
];

/// Directed call graph built from Androguard / DEX call edges.
#[derive(Debug, Clone, Default)]
pub struct CallGraph {
    /// Sorted adjacency list: caller descriptor -> sorted unique callee descriptors.
    adj: BTreeMap<String, Vec<String>>,
    /// Reverse adjacency list for finding non-exported callers.
    rev_adj: BTreeMap<String, Vec<String>>,
    /// All known nodes appearing as either caller or callee.
    nodes: BTreeSet<String>,
    /// Index from normalized class name -> sorted list of node descriptors.
    class_to_nodes: BTreeMap<String, Vec<String>>,
}

impl CallGraph {
    /// Builds a deterministic directed [`CallGraph`] from raw call edges.
    pub fn from_edges(edges: &[CallEdge]) -> Self {
        let mut adj_sets: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut rev_sets: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut nodes: BTreeSet<String> = BTreeSet::new();
        let mut class_sets: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

        for edge in edges {
            let caller = edge.caller.trim().to_string();
            let callee = edge.callee.trim().to_string();
            if caller.is_empty() || callee.is_empty() {
                continue;
            }
            adj_sets
                .entry(caller.clone())
                .or_default()
                .insert(callee.clone());
            rev_sets
                .entry(callee.clone())
                .or_default()
                .insert(caller.clone());

            for node in [caller, callee] {
                let class_name = extract_class_name(&node);
                if !class_name.is_empty() {
                    class_sets
                        .entry(class_name)
                        .or_default()
                        .insert(node.clone());
                }
                nodes.insert(node);
            }
        }

        let adj = adj_sets
            .into_iter()
            .map(|(k, v)| (k, v.into_iter().collect()))
            .collect();
        let rev_adj = rev_sets
            .into_iter()
            .map(|(k, v)| (k, v.into_iter().collect()))
            .collect();
        let class_to_nodes = class_sets
            .into_iter()
            .map(|(k, v)| (k, v.into_iter().collect()))
            .collect();

        Self {
            adj,
            rev_adj,
            nodes,
            class_to_nodes,
        }
    }

    /// Returns `true` when the call graph has no nodes/edges.
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Computes reachability from exported components across the graph.
    pub fn compute_exported_reachability(
        &self,
        exported_components: &[ExportedComponent],
    ) -> ReachabilityIndex {
        let mut index = ReachabilityIndex {
            graph_empty: self.is_empty(),
            ..ReachabilityIndex::default()
        };
        if self.is_empty() {
            return index;
        }

        // Collect exported entrypoint nodes deterministically.
        let mut entry_permissions: BTreeMap<String, Option<String>> = BTreeMap::new();
        let mut exported_classes: BTreeSet<String> = BTreeSet::new();
        for comp in exported_components {
            let class_name = normalize_class_name(&comp.name);
            if class_name.is_empty() {
                continue;
            }
            exported_classes.insert(class_name.clone());

            if let Some(class_nodes) = self.class_to_nodes.get(&class_name) {
                let lifecycle_nodes: Vec<&String> = class_nodes
                    .iter()
                    .filter(|n| {
                        extract_method_name(n)
                            .map(|m| LIFECYCLE_METHODS.contains(&m.as_str()))
                            .unwrap_or(false)
                    })
                    .collect();

                let chosen: Vec<&String> = if !lifecycle_nodes.is_empty() {
                    lifecycle_nodes
                } else {
                    class_nodes.iter().collect()
                };

                for node in chosen {
                    entry_permissions
                        .entry(node.clone())
                        .or_insert_with(|| comp.permission.clone());
                }
            }
        }

        // Multi-source BFS from all exported entrypoints (sorted for determinism).
        let mut queue: VecDeque<String> = VecDeque::new();
        let mut parent: BTreeMap<String, Option<String>> = BTreeMap::new();
        let mut origin: BTreeMap<String, String> = BTreeMap::new();

        for entry in entry_permissions.keys() {
            parent.insert(entry.clone(), None);
            origin.insert(entry.clone(), entry.clone());
            queue.push_back(entry.clone());
        }

        while let Some(curr) = queue.pop_front() {
            let Some(curr_origin) = origin.get(&curr).cloned() else {
                continue;
            };
            if let Some(neighbors) = self.adj.get(&curr) {
                for next in neighbors {
                    if !parent.contains_key(next) {
                        parent.insert(next.clone(), Some(curr.clone()));
                        origin.insert(next.clone(), curr_origin.clone());
                        queue.push_back(next.clone());
                    }
                }
            }
        }

        // Materialize deterministic shortest paths for every reachable node.
        for node in parent.keys() {
            let path = reconstruct_path(node, &parent);
            let perm = origin
                .get(node)
                .and_then(|o| entry_permissions.get(o))
                .cloned()
                .flatten();

            let entry = (path.clone(), perm.clone());
            let class_name = extract_class_name(node);
            if !class_name.is_empty() {
                index
                    .reachable_by_class
                    .entry(class_name)
                    .and_modify(|existing| {
                        if path.len() < existing.0.len()
                            || (path.len() == existing.0.len() && path < existing.0)
                        {
                            *existing = entry.clone();
                        }
                    })
                    .or_insert(entry.clone());
            }
            index.reachable_by_node.insert(node.clone(), entry);
        }

        // Build non-exported caller index for PotentiallyReachable classification.
        // Only treat a node as PotentiallyReachable when it has a caller that is itself
        // reachable from an exported entrypoint or indicates dynamic/reflection dispatch.
        // A node called only by unreachable/dead helper code remains Unreachable.
        for node in &self.nodes {
            if index.reachable_by_node.contains_key(node) {
                continue;
            }
            if let Some(callers) = self.rev_adj.get(node) {
                if let Some(caller) = callers.iter().find(|c| {
                    !exported_classes.contains(&extract_class_name(c))
                        && (index.reachable_by_node.contains_key(*c)
                            || is_dynamic_or_reflection_hint(c))
                }) {
                    index
                        .non_exported_caller_path
                        .insert(node.clone(), vec![caller.clone(), node.clone()]);
                }
            }
        }

        index.all_nodes = self.nodes.clone();
        index.all_classes = self.class_to_nodes.keys().cloned().collect();
        index
    }
}

/// Precomputed reachability results from exported component entrypoints.
#[derive(Debug, Clone, Default)]
pub struct ReachabilityIndex {
    graph_empty: bool,
    reachable_by_node: BTreeMap<String, (Vec<String>, Option<String>)>,
    reachable_by_class: BTreeMap<String, (Vec<String>, Option<String>)>,
    non_exported_caller_path: BTreeMap<String, Vec<String>>,
    all_nodes: BTreeSet<String>,
    all_classes: BTreeSet<String>,
}

impl ReachabilityIndex {
    /// Classifies reachability for a single [`Finding`], optionally using SBOM packages.
    pub fn classify_finding(&self, finding: &Finding, sbom: &[SbomComponent]) -> Reachability {
        if self.graph_empty {
            return Reachability {
                level: ReachabilityLevel::Unknown,
                example_path: Vec::new(),
                entry_permission: None,
            };
        }

        let mut exact_nodes: Vec<String> = Vec::new();
        let mut class_candidates: Vec<String> = Vec::new();
        let mut package_prefixes: Vec<String> = Vec::new();

        for ev in &finding.evidence {
            if let Some(sym) = ev.symbol.as_deref() {
                let trimmed = sym.trim();
                if !trimmed.is_empty() {
                    exact_nodes.push(trimmed.to_string());
                    let cls = extract_class_name(trimmed);
                    if !cls.is_empty() {
                        class_candidates.push(cls);
                    }
                }
            }
            let file_cls = extract_class_name(&ev.file);
            if !file_cls.is_empty() {
                class_candidates.push(file_cls);
            }
        }

        // Map CVE/finding package names to SBOM package prefixes when available.
        for cve in &finding.cves {
            if let Some(pkg) = cve.package.as_deref() {
                collect_package_prefixes(pkg, &mut package_prefixes);
            }
        }
        for comp in sbom {
            let matches_cve = finding.cves.iter().any(|cve| {
                cve.package
                    .as_deref()
                    .map(|p| packages_correlate(p, comp))
                    .unwrap_or(false)
            });
            if matches_cve {
                collect_package_prefixes(&comp.name, &mut package_prefixes);
                if let Some(purl) = comp.purl.as_deref() {
                    collect_package_prefixes(purl, &mut package_prefixes);
                }
            }
        }

        // Deduplicate deterministically while preserving search priority.
        exact_nodes.sort();
        exact_nodes.dedup();
        class_candidates.sort();
        class_candidates.dedup();
        package_prefixes.sort();
        package_prefixes.dedup();

        // 1. Direct exact node match from exported entrypoint.
        for node in &exact_nodes {
            if let Some((path, perm)) = self.reachable_by_node.get(node) {
                return Reachability {
                    level: ReachabilityLevel::Reachable,
                    example_path: path.clone(),
                    entry_permission: perm.clone(),
                };
            }
            // Also check normalized descriptor matching (dot vs smali).
            let norm_target = normalize_method_key(node);
            if !norm_target.is_empty() {
                if let Some((_n, (path, perm))) = self
                    .reachable_by_node
                    .iter()
                    .find(|(k, _)| normalize_method_key(k) == norm_target)
                {
                    return Reachability {
                        level: ReachabilityLevel::Reachable,
                        example_path: path.clone(),
                        entry_permission: perm.clone(),
                    };
                }
            }
        }

        // 2. Direct class match from exported entrypoint.
        for cls in &class_candidates {
            if let Some((path, perm)) = self.reachable_by_class.get(cls) {
                return Reachability {
                    level: ReachabilityLevel::Reachable,
                    example_path: path.clone(),
                    entry_permission: perm.clone(),
                };
            }
        }

        // 3. Direct or deep package prefix match from SBOM / CVE package.
        for prefix in &package_prefixes {
            if let Some((_cls, (path, perm))) = self
                .reachable_by_class
                .iter()
                .find(|(cls, _)| class_matches_package(cls, prefix))
            {
                return Reachability {
                    level: ReachabilityLevel::Reachable,
                    example_path: path.clone(),
                    entry_permission: perm.clone(),
                };
            }
        }

        // 4. PotentiallyReachable: caller path from non-exported app class.
        for node in &exact_nodes {
            if let Some(path) = self.non_exported_caller_path.get(node) {
                return Reachability {
                    level: ReachabilityLevel::PotentiallyReachable,
                    example_path: path.clone(),
                    entry_permission: None,
                };
            }
        }
        for cls in &class_candidates {
            if let Some((_n, path)) = self
                .non_exported_caller_path
                .iter()
                .find(|(node, _)| extract_class_name(node) == *cls)
            {
                return Reachability {
                    level: ReachabilityLevel::PotentiallyReachable,
                    example_path: path.clone(),
                    entry_permission: None,
                };
            }
        }
        for prefix in &package_prefixes {
            if let Some((_n, path)) = self
                .non_exported_caller_path
                .iter()
                .find(|(node, _)| class_matches_package(&extract_class_name(node), prefix))
            {
                return Reachability {
                    level: ReachabilityLevel::PotentiallyReachable,
                    example_path: path.clone(),
                    entry_permission: None,
                };
            }
        }

        // 5. Unreachable: symbol, class, or library package exists in graph with no path from exported entrypoint.
        let present_in_graph = exact_nodes.iter().any(|n| {
            self.all_nodes.contains(n)
                || self
                    .all_nodes
                    .iter()
                    .any(|g| normalize_method_key(g) == normalize_method_key(n))
        }) || class_candidates
            .iter()
            .any(|c| self.all_classes.contains(c))
            || package_prefixes
                .iter()
                .any(|p| self.all_classes.iter().any(|c| class_matches_package(c, p)));

        if present_in_graph {
            return Reachability {
                level: ReachabilityLevel::Unreachable,
                example_path: Vec::new(),
                entry_permission: None,
            };
        }

        Reachability {
            level: ReachabilityLevel::Unknown,
            example_path: Vec::new(),
            entry_permission: None,
        }
    }

    /// Classifies reachability for each [`SbomComponent`] keyed by component name.
    pub fn classify_sbom(&self, sbom: &[SbomComponent]) -> BTreeMap<String, Reachability> {
        let mut results = BTreeMap::new();
        for comp in sbom {
            if self.graph_empty {
                results.insert(comp.name.clone(), Reachability::default());
                continue;
            }
            let mut prefixes = Vec::new();
            collect_package_prefixes(&comp.name, &mut prefixes);
            if let Some(purl) = comp.purl.as_deref() {
                collect_package_prefixes(purl, &mut prefixes);
            }
            prefixes.sort();
            prefixes.dedup();

            let reachability = if let Some((_, (path, perm))) = prefixes.iter().find_map(|p| {
                self.reachable_by_class
                    .iter()
                    .find(|(cls, _)| class_matches_package(cls, p))
            }) {
                Reachability {
                    level: ReachabilityLevel::Reachable,
                    example_path: path.clone(),
                    entry_permission: perm.clone(),
                }
            } else if let Some((_, path)) = prefixes.iter().find_map(|p| {
                self.non_exported_caller_path
                    .iter()
                    .find(|(node, _)| class_matches_package(&extract_class_name(node), p))
            }) {
                Reachability {
                    level: ReachabilityLevel::PotentiallyReachable,
                    example_path: path.clone(),
                    entry_permission: None,
                }
            } else if prefixes
                .iter()
                .any(|p| self.all_classes.iter().any(|c| class_matches_package(c, p)))
            {
                Reachability {
                    level: ReachabilityLevel::Unreachable,
                    example_path: Vec::new(),
                    entry_permission: None,
                }
            } else {
                Reachability {
                    level: ReachabilityLevel::Unknown,
                    example_path: Vec::new(),
                    entry_permission: None,
                }
            };
            results.insert(comp.name.clone(), reachability);
        }
        results
    }
}

/// Enriches all findings in place with call-graph reachability analysis.
pub fn enrich_reachability(
    findings: &mut [Finding],
    sbom: &[SbomComponent],
    exported_components: &[ExportedComponent],
    call_graph: &[CallEdge],
) {
    let graph = CallGraph::from_edges(call_graph);
    let index = graph.compute_exported_reachability(exported_components);
    for finding in findings.iter_mut() {
        let computed = index.classify_finding(finding, sbom);
        if computed.level != ReachabilityLevel::Unknown
            || finding.reachability.level == ReachabilityLevel::Unknown
        {
            finding.reachability = computed;
        }
    }
}

fn reconstruct_path(target: &str, parent: &BTreeMap<String, Option<String>>) -> Vec<String> {
    let mut path = Vec::new();
    let mut current = Some(target.to_string());
    let mut guard = 0usize;
    while let Some(node) = current {
        path.push(node.clone());
        current = parent.get(&node).cloned().flatten();
        guard += 1;
        if guard > parent.len() + 1 {
            break;
        }
    }
    path.reverse();
    path
}

/// Extracts a normalized dotted class name from a Smali descriptor, dot notation,
/// or source file path.
pub fn extract_class_name(raw: &str) -> String {
    let mut s = raw.trim().replace('\\', "/");
    if s.is_empty() {
        return String::new();
    }

    // Strip method suffix for Smali / arrow notation.
    if let Some((cls, _)) = s.split_once("->") {
        s = cls.to_string();
    } else if let Some((cls, _)) = s.split_once(':') {
        if !s.contains("://") {
            s = cls.to_string();
        }
    }

    // Strip source directory prefixes and known extensions.
    for prefix in &["sources/", "src/main/java/", "src/main/kotlin/", "smali/"] {
        if let Some(stripped) = s.strip_prefix(prefix) {
            s = stripped.to_string();
            break;
        }
    }
    for ext in &[".java", ".kt", ".smali"] {
        if let Some(stripped) = s.strip_suffix(ext) {
            s = stripped.to_string();
            break;
        }
    }

    // Handle parameter list on dot-notation method descriptor: com.example.Foo.bar(int)
    if let Some((before_paren, _)) = s.split_once('(') {
        if let Some((cls, _method)) = before_paren.rsplit_once('.') {
            s = cls.to_string();
        } else {
            s = before_paren.to_string();
        }
    }

    normalize_class_name(&s)
}

/// Normalizes a class descriptor (e.g. `Lcom/example/Foo;` -> `com.example.Foo`).
pub fn normalize_class_name(raw: &str) -> String {
    let mut s = raw.trim();
    if let Some(stripped) = s.strip_prefix('L') {
        if stripped.contains('/') || s.ends_with(';') {
            s = stripped;
        }
    }
    if let Some(stripped) = s.strip_suffix(';') {
        s = stripped;
    }
    s.replace('/', ".").trim_matches('.').to_string()
}

/// Extracts a method name from a Smali or dot-notation descriptor.
pub fn extract_method_name(raw: &str) -> Option<String> {
    let s = raw.trim();
    if let Some((_, rest)) = s.split_once("->") {
        let method = rest.split('(').next()?.trim();
        if !method.is_empty() {
            return Some(method.to_string());
        }
    }
    if let Some((_, rest)) = s.split_once(':') {
        let method = rest.split('(').next()?.trim();
        if !method.is_empty() {
            return Some(method.to_string());
        }
    }
    let before_paren = s.split('(').next().unwrap_or(s);
    if let Some((_, last)) = before_paren.rsplit_once('.') {
        let trimmed = last.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    None
}

fn normalize_method_key(raw: &str) -> String {
    let cls = extract_class_name(raw);
    match extract_method_name(raw) {
        Some(m) if !cls.is_empty() => format!("{cls}.{m}"),
        _ => cls,
    }
}

fn is_dynamic_or_reflection_hint(node: &str) -> bool {
    let lower = node.to_ascii_lowercase();
    lower.contains("java/lang/reflect/")
        || lower.contains("java.lang.reflect.")
        || lower.contains("dalvik/system/dexclassloader")
        || lower.contains("dalvik.system.dexclassloader")
        || lower.contains("classloader;->loadclass")
        || lower.contains("classloader.loadclass")
        || lower.contains("class;->forname")
        || lower.contains("class.forname")
        || lower.contains("proxy;->newproxyinstance")
        || lower.contains("proxy.newproxyinstance")
}

fn collect_package_prefixes(raw: &str, out: &mut Vec<String>) {
    let s = raw.trim();
    if s.is_empty() {
        return;
    }
    // Handle purl form (e.g. pkg:maven/com.squareup.okhttp3/okhttp@4.9.0).
    if let Some(after_scheme) = s.strip_prefix("pkg:") {
        let without_ver = after_scheme.split('@').next().unwrap_or(after_scheme);
        let without_qual = without_ver.split('?').next().unwrap_or(without_ver);
        let parts: Vec<&str> = without_qual.split('/').collect();
        if parts.len() >= 2 {
            let group = parts[1].trim();
            if group.contains('.') {
                out.push(group.to_ascii_lowercase());
            }
            if parts.len() >= 3 {
                let artifact = parts[2].trim();
                if !group.is_empty() && !artifact.is_empty() {
                    let combined = format!("{group}.{artifact}").to_ascii_lowercase();
                    if combined.contains('.') {
                        out.push(combined);
                    }
                }
            }
        }
        return;
    }
    // Handle Maven coordinate form (group:artifact[:version]) or qualified package name.
    // Never push bare unqualified artifact names (e.g. "lib") that match unrelated app classes.
    let coords: Vec<&str> = s.split(':').collect();
    let group = coords[0].trim();
    if group.contains('.') {
        out.push(group.to_ascii_lowercase());
    }
    if coords.len() >= 2 {
        let artifact = coords[1].trim();
        if !group.is_empty() && !artifact.is_empty() {
            out.push(format!("{group}.{artifact}").to_ascii_lowercase());
        }
    }
}

fn packages_correlate(cve_pkg: &str, comp: &SbomComponent) -> bool {
    let needle = cve_pkg.trim().to_ascii_lowercase();
    if needle.is_empty() {
        return false;
    }
    let name = comp.name.trim().to_ascii_lowercase();
    if name == needle || name.contains(&needle) || needle.contains(&name) {
        return true;
    }
    if let Some(purl) = comp.purl.as_deref() {
        let p = purl.trim().to_ascii_lowercase();
        if p.contains(&needle) {
            return true;
        }
    }
    false
}

fn class_matches_package(class_name: &str, pkg_prefix: &str) -> bool {
    let cls = class_name.to_ascii_lowercase();
    let pkg = pkg_prefix.to_ascii_lowercase();
    if pkg.is_empty() {
        return false;
    }
    cls == pkg
        || cls.starts_with(&format!("{pkg}."))
        || cls.starts_with(&format!("{pkg}$"))
        || cls.contains(&format!(".{pkg}."))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use starcy_model::{
        Category, ComponentKind, Confidence, CveRef, Evidence, LineRange, Remediation, Severity,
        Standards,
    };

    fn dummy_finding(rule_id: &str, symbol: Option<&str>, package: Option<&str>) -> Finding {
        Finding {
            id: String::new(),
            rule_id: rule_id.to_string(),
            title: rule_id.to_string(),
            category: Category::SupplyChain,
            severity: Severity::High,
            confidence: Confidence::High,
            summary: String::new(),
            impact: String::new(),
            evidence: vec![Evidence {
                file: "build.gradle".to_string(),
                line_range: Some(LineRange::single(1)),
                snippet: String::new(),
                tool: "osv".to_string(),
                jadx_link: None,
                symbol: symbol.map(ToString::to_string),
            }],
            remediation: Remediation {
                summary: String::new(),
                ..Remediation::default()
            },
            standards: Standards::default(),
            cves: package
                .map(|pkg| {
                    vec![CveRef {
                        id: "GHSA-test-0000".to_string(),
                        cvss: Some(7.0),
                        epss: None,
                        kev: false,
                        fixed_in: None,
                        urls: Vec::new(),
                        fetched_at: Utc::now(),
                        source: "osv".to_string(),
                        package: Some(pkg.to_string()),
                    }]
                })
                .unwrap_or_default(),
            reachability: Reachability::default(),
            sources: vec!["osv".to_string()],
            tags: Vec::new(),
            occurrences: Vec::new(),
            origin: Default::default(),
            origin_reason: String::new(),
        }
    }

    #[test]
    fn dead_helper_caller_is_unreachable() {
        let exported = vec![ExportedComponent {
            name: "com.example.MainActivity".to_string(),
            kind: ComponentKind::Activity,
            permission: None,
            read_permission: None,
            write_permission: None,
            authorities: Vec::new(),
            actions: Vec::new(),
            deep_links: Vec::new(),
            risk_note: None,
        }];
        let edges = vec![
            CallEdge {
                caller: "Lcom/example/MainActivity;->onCreate()V".to_string(),
                callee: "Lcom/example/Active;->run()V".to_string(),
            },
            CallEdge {
                caller: "Lcom/example/UnusedHelper;->run()V".to_string(),
                callee: "Lorg/example/dead/DeadLib;->legacy()V".to_string(),
            },
        ];
        let graph = CallGraph::from_edges(&edges);
        let index = graph.compute_exported_reachability(&exported);

        let finding = dummy_finding(
            "osv.dead",
            Some("Lorg/example/dead/DeadLib;->legacy()V"),
            None,
        );
        let res = index.classify_finding(&finding, &[]);
        assert_eq!(res.level, ReachabilityLevel::Unreachable);
        assert!(res.example_path.is_empty());

        let sbom = vec![SbomComponent {
            name: "org.example.dead:deadlib".to_string(),
            version: Some("1.0.0".to_string()),
            purl: Some("pkg:maven/org.example.dead/deadlib@1.0.0".to_string()),
            ecosystem: Some("maven".to_string()),
            location: None,
            licenses: Vec::new(),
            cve_status: None,
        }];
        let sbom_res = index.classify_sbom(&sbom);
        assert_eq!(
            sbom_res.get("org.example.dead:deadlib").map(|r| r.level),
            Some(ReachabilityLevel::Unreachable)
        );
    }

    #[test]
    fn reflection_caller_remains_potentially_reachable() {
        let exported = vec![ExportedComponent {
            name: "com.example.MainActivity".to_string(),
            kind: ComponentKind::Activity,
            permission: None,
            read_permission: None,
            write_permission: None,
            authorities: Vec::new(),
            actions: Vec::new(),
            deep_links: Vec::new(),
            risk_note: None,
        }];
        let edges = vec![CallEdge {
            caller: "Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;".to_string(),
            callee: "Lorg/example/dyn/Target;->run()V".to_string(),
        }];
        let graph = CallGraph::from_edges(&edges);
        let index = graph.compute_exported_reachability(&exported);

        let finding = dummy_finding("osv.dyn", Some("Lorg/example/dyn/Target;->run()V"), None);
        let res = index.classify_finding(&finding, &[]);
        assert_eq!(res.level, ReachabilityLevel::PotentiallyReachable);
    }

    #[test]
    fn bare_artifact_name_lib_does_not_false_match_app_class() {
        let mut prefixes = Vec::new();
        collect_package_prefixes("lib", &mut prefixes);
        collect_package_prefixes("pkg:pypi/lib@1.0.0", &mut prefixes);
        assert!(prefixes.is_empty());

        collect_package_prefixes("org.example.active:lib:1.0.0", &mut prefixes);
        collect_package_prefixes("pkg:maven/org.example.active/lib@1.0.0", &mut prefixes);
        prefixes.sort();
        prefixes.dedup();
        assert_eq!(
            prefixes,
            vec!["org.example.active", "org.example.active.lib"]
        );

        let exported = vec![ExportedComponent {
            name: "com.example.MainActivity".to_string(),
            kind: ComponentKind::Activity,
            permission: None,
            read_permission: None,
            write_permission: None,
            authorities: Vec::new(),
            actions: Vec::new(),
            deep_links: Vec::new(),
            risk_note: None,
        }];
        let edges = vec![CallEdge {
            caller: "Lcom/example/MainActivity;->onCreate()V".to_string(),
            callee: "Lcom/app/lib/AppHelper;->doWork()V".to_string(),
        }];
        let sbom = vec![SbomComponent {
            name: "org.example.active:lib".to_string(),
            version: Some("1.0.0".to_string()),
            purl: Some("pkg:maven/org.example.active/lib@1.0.0".to_string()),
            ecosystem: Some("maven".to_string()),
            location: None,
            licenses: Vec::new(),
            cve_status: None,
        }];
        let graph = CallGraph::from_edges(&edges);
        let index = graph.compute_exported_reachability(&exported);

        let finding = dummy_finding("osv.lib", None, Some("org.example.active:lib"));
        let res = index.classify_finding(&finding, &sbom);
        assert_eq!(res.level, ReachabilityLevel::Unknown);

        let bare_finding = dummy_finding("osv.bare-lib", None, Some("lib"));
        let bare_res = index.classify_finding(&bare_finding, &[]);
        assert_eq!(bare_res.level, ReachabilityLevel::Unknown);
    }
}
