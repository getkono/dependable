//! Dependency-tree rendering: cargo-tree-style ASCII, a JSON graph, and DOT.
//!
//! The pure [`DependencyGraph`] does the traversal; this module only turns the
//! resulting `Tree`/graph into text. Color is TTY-aware via `owo-colors`.

use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;
use std::path::{Component, Path, PathBuf};

use dependable_fetch::{DependencyGraph, NodeKind, Placement, TreeNode, TreeOptions};
use owo_colors::Style;

use super::{inert_json, paint, printable, write_stdout};
use serde::Serialize;

use crate::cli::TreeFormat;

/// Render `graph` in the requested `format` using `opts` for the tree shape.
///
/// `nested` is [`dependable_fetch::WorkspaceGraph::nested_roots`]: the workspace
/// nodes a nested root governs rather than the scanned one, which every format
/// marks so they do not read as members of the workspace being shown.
///
/// # Errors
/// Propagates serialization errors from the JSON renderer, and a failure to write stdout.
pub fn render(
    graph: &DependencyGraph,
    nested: &BTreeMap<usize, PathBuf>,
    format: TreeFormat,
    opts: &TreeOptions,
) -> anyhow::Result<()> {
    let mut text = match format {
        TreeFormat::Tree => ascii(graph, nested, opts),
        TreeFormat::Json => inert_json(&json(graph, nested, opts)?),
        TreeFormat::Dot => dot(graph, nested, opts),
    };
    if !text.ends_with('\n') {
        text.push('\n');
    }
    write_stdout(format_args!("{text}"))?;
    Ok(())
}

/// A nested root's directory as every format spells it: its components joined by
/// `/`, so the same tree prints the same text — and the same JSON — on Windows.
fn root_text(dir: &Path) -> String {
    let parts: Vec<String> = dir
        .components()
        .filter_map(|part| match part {
            Component::Normal(name) => Some(name.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    if parts.is_empty() {
        // Only reachable for a root the scan could not express relative to itself;
        // `.` is still truthful where an empty string would read as no root at all.
        ".".to_owned()
    } else {
        parts.join("/")
    }
}

/// cargo-tree-style ASCII, a forest with one tree per root.
fn ascii(graph: &DependencyGraph, nested: &BTreeMap<usize, PathBuf>, opts: &TreeOptions) -> String {
    let tree = graph.tree(opts);
    if tree.roots.is_empty() {
        return "(no crates to show)\n".to_owned();
    }
    let mut out = String::new();
    for (i, root) in tree.roots.iter().enumerate() {
        if i > 0 {
            out.push('\n');
        }
        write_node(&mut out, graph, nested, root, "", true, true);
    }
    // A tree that ran out of budget is a prefix, and a prefix that does not say so reads
    // as the whole graph. `--no-dedupe` on a large lockfile is how a reader gets here.
    if tree.truncated {
        out.push_str(
            "\n(tree truncated: too many paths to draw — narrow it with --depth, or drop --no-dedupe)\n",
        );
    }
    out
}

fn write_node(
    out: &mut String,
    graph: &DependencyGraph,
    nested: &BTreeMap<usize, PathBuf>,
    node: &TreeNode,
    prefix: &str,
    is_last: bool,
    is_root: bool,
) {
    let connector = if is_root {
        ""
    } else if is_last {
        "└── "
    } else {
        "├── "
    };
    let _ = writeln!(out, "{prefix}{connector}{}", label(graph, nested, node));

    let child_prefix = if is_root {
        String::new()
    } else if is_last {
        format!("{prefix}    ")
    } else {
        format!("{prefix}│   ")
    };
    let count = node.children.len();
    for (i, child) in node.children.iter().enumerate() {
        write_node(
            out,
            graph,
            nested,
            child,
            &child_prefix,
            i + 1 == count,
            false,
        );
    }
}

/// A node's display label: `name vX.Y.Z`, a kind tag, and a collapse marker —
/// `(*)` for a repeat, `(see root)` for a crate with a tree of its own further
/// down the forest. Colored by kind (workspace bold cyan, git magenta, path
/// yellow, registry plain) and dimmed wherever it is collapsed.
///
/// A crate a nested workspace governs is tagged `(workspace: DIR)` rather than
/// `(workspace)`, naming the root its version was resolved against. Only those
/// crates carry the longer tag, so a tree with no nested root reads exactly as it
/// always has.
fn label(graph: &DependencyGraph, nested: &BTreeMap<usize, PathBuf>, node: &TreeNode) -> String {
    let n = &graph.nodes()[node.node];
    let mut text = match n.version.as_deref() {
        Some(version) => format!("{} v{}", n.name, version),
        None => n.name.clone(),
    };
    match n.kind {
        NodeKind::Workspace => match nested.get(&node.node) {
            Some(dir) => {
                let _ = write!(text, " (workspace: {})", root_text(dir));
            }
            None => text.push_str(" (workspace)"),
        },
        NodeKind::Git => text.push_str(" (git)"),
        NodeKind::Path => text.push_str(" (path)"),
        _ => {}
    }
    match node.placement {
        Placement::Root { .. } => text.push_str(" (see root)"),
        _ if node.deduped() => text.push_str(" (*)"),
        _ => {}
    }
    let mut style = match n.kind {
        NodeKind::Workspace => Style::new().cyan().bold(),
        NodeKind::Git => Style::new().magenta(),
        NodeKind::Path => Style::new().yellow(),
        _ => Style::new(),
    };
    if collapsed(node) {
        style = style.dimmed();
    }
    paint(&printable(&text), style)
}

/// Whether a node's dependencies are shown somewhere other than beneath it.
fn collapsed(node: &TreeNode) -> bool {
    node.deduped() || matches!(node.placement, Placement::Root { .. })
}

/// A flat graph (nodes + edges) derived from the expanded tree, so `--depth` and
/// `--no-dedupe` shape the JSON/DOT the same way they shape the ASCII tree.
struct FlatGraph {
    /// Original node indices, in first-seen order; position = compact id.
    order: Vec<usize>,
    /// Edges as (compact-from, compact-to).
    edges: Vec<(usize, usize)>,
    /// Compact ids of the roots.
    roots: Vec<usize>,
    /// Whether the walk ran out of budget, so this graph is a prefix of the real one.
    ///
    /// The ASCII renderer prints a notice for this; JSON and DOT have to carry it too,
    /// and they are the formats whose consumer cannot eyeball the difference. A
    /// truncated machine-readable graph that does not say so is byte-indistinguishable
    /// from a complete one.
    truncated: bool,
}

fn flatten(graph: &DependencyGraph, opts: &TreeOptions) -> FlatGraph {
    let tree = graph.tree(opts);
    let mut order: Vec<usize> = Vec::new();
    let mut seen: HashSet<usize> = HashSet::new();
    let mut edge_set: HashSet<(usize, usize)> = HashSet::new();

    fn walk(
        node: &TreeNode,
        order: &mut Vec<usize>,
        seen: &mut HashSet<usize>,
        edge_set: &mut HashSet<(usize, usize)>,
    ) {
        if seen.insert(node.node) {
            order.push(node.node);
        }
        for child in &node.children {
            edge_set.insert((node.node, child.node));
            walk(child, order, seen, edge_set);
        }
    }
    for root in &tree.roots {
        walk(root, &mut order, &mut seen, &mut edge_set);
    }

    let compact = |orig: usize| order.iter().position(|&o| o == orig).unwrap();
    let mut edges: Vec<(usize, usize)> = edge_set
        .into_iter()
        .map(|(a, b)| (compact(a), compact(b)))
        .collect();
    edges.sort_unstable();
    let roots = tree.roots.iter().map(|r| compact(r.node)).collect();
    FlatGraph {
        order,
        edges,
        roots,
        truncated: tree.truncated,
    }
}

fn kind_str(kind: NodeKind) -> &'static str {
    match kind {
        NodeKind::Workspace => "workspace",
        NodeKind::Registry => "registry",
        NodeKind::Git => "git",
        NodeKind::Path => "path",
        _ => "unknown",
    }
}

#[derive(Serialize)]
struct GraphDto<'a> {
    roots: Vec<usize>,
    nodes: Vec<NodeDto<'a>>,
    edges: Vec<EdgeDto>,
    /// Additive: `true` when the walk ran out of budget and this graph is a prefix of
    /// the real one. Always present, so a consumer can require it rather than infer
    /// completeness from its absence.
    truncated: bool,
}

#[derive(Serialize)]
struct NodeDto<'a> {
    id: usize,
    name: &'a str,
    /// `null` when no version was ever read for this node — a graph built from
    /// manifests alone resolves a dependency's version only where its constraint
    /// names exactly one release, though a workspace member still reports the
    /// version its manifest declares. Emitted rather than omitted so every node
    /// has the same shape and a consumer never has to tell an absent key from an
    /// absent version.
    version: Option<&'a str>,
    kind: &'static str,
    /// Additive: the directory, relative to the scanned root and `/`-separated, of
    /// the nested workspace root that governs this node — a `fuzz/` tree with a
    /// `[workspace]` of its own — or `null` for every node that root does not
    /// govern. Only a `"workspace"` node can carry one, and its version, where it
    /// has one, was resolved against that root rather than the scanned one.
    /// Emitted as `null` rather than omitted, for the same reason as `version`.
    nested_root: Option<String>,
}

#[derive(Serialize)]
struct EdgeDto {
    from: usize,
    to: usize,
}

fn json(
    graph: &DependencyGraph,
    nested: &BTreeMap<usize, PathBuf>,
    opts: &TreeOptions,
) -> anyhow::Result<String> {
    let flat = flatten(graph, opts);
    let nodes = flat
        .order
        .iter()
        .enumerate()
        .map(|(id, &orig)| {
            let n = &graph.nodes()[orig];
            NodeDto {
                id,
                name: &n.name,
                version: n.version.as_deref(),
                kind: kind_str(n.kind),
                nested_root: nested.get(&orig).map(|dir| root_text(dir)),
            }
        })
        .collect();
    let edges = flat
        .edges
        .iter()
        .map(|&(from, to)| EdgeDto { from, to })
        .collect();
    let dto = GraphDto {
        roots: flat.roots,
        nodes,
        edges,
        truncated: flat.truncated,
    };
    Ok(serde_json::to_string_pretty(&dto)?)
}

/// Graphviz DOT: workspace nodes filled, git/path tinted, registry plain. A crate
/// a nested workspace governs carries `(workspace: DIR)` in its label, as it does
/// in the ASCII tree, since the fill alone cannot tell it from a member.
fn dot(graph: &DependencyGraph, nested: &BTreeMap<usize, PathBuf>, opts: &TreeOptions) -> String {
    let flat = flatten(graph, opts);
    let mut out = String::from(
        "digraph dependencies {\n  rankdir=LR;\n  node [shape=box, fontname=\"monospace\"];\n",
    );
    // A graph attribute rather than only a comment, so a tool reading the DOT — and not
    // just a person reading the file — can see that this is a prefix of the real graph.
    if flat.truncated {
        out.push_str(
            "  // tree truncated: too many paths to draw — narrow it with --depth, or drop --no-dedupe\n  dependable_truncated=true;\n",
        );
    }
    for (id, &orig) in flat.order.iter().enumerate() {
        let n = &graph.nodes()[orig];
        let mut label = match n.version.as_deref() {
            Some(version) => format!("{} v{}", n.name, version),
            None => n.name.clone(),
        };
        if let Some(dir) = nested.get(&orig) {
            let _ = write!(label, " (workspace: {})", root_text(dir));
        }
        // Backslashes too, or one at the end of a name would take the closing quote.
        let escaped = printable(&label).replace('\\', "\\\\").replace('"', "\\\"");
        let attrs = match n.kind {
            NodeKind::Workspace => ", style=filled, fillcolor=\"#a6d8ff\"",
            NodeKind::Git => ", style=filled, fillcolor=\"#e6ccff\"",
            NodeKind::Path => ", style=filled, fillcolor=\"#fff0b3\"",
            _ => "",
        };
        let _ = writeln!(out, "  n{id} [label=\"{escaped}\"{attrs}];");
    }
    for (from, to) in &flat.edges {
        let _ = writeln!(out, "  n{from} -> n{to};");
    }
    out.push_str("}\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use dependable_fetch::DependencyGraph;
    use dependable_fetch::core::{LockedPackage, ResolvedLockfile, parse_cargo_lock};

    /// A scan with no nested workspace root, which is every graph but the one
    /// [`nested_crates_are_marked_in_every_format`] builds.
    const NO_NESTING: &BTreeMap<usize, PathBuf> = &BTreeMap::new();

    /// app (workspace) -> serde (registry) -> serde_derive; and app -> serde too,
    /// so serde is deduped on its second appearance.
    fn sample() -> DependencyGraph {
        let lock = r#"
[[package]]
name = "app"
version = "0.1.0"
dependencies = ["serde", "serde_derive"]

[[package]]
name = "serde"
version = "1.0.0"
source = "registry+https://x"
dependencies = ["serde_derive"]

[[package]]
name = "serde_derive"
version = "1.0.0"
source = "registry+https://x"
"#;
        let resolved = parse_cargo_lock(lock).unwrap();
        let names = ["app".to_owned()].into_iter().collect();
        DependencyGraph::from_resolved(&resolved, &names, &["app".to_owned()])
    }

    /// `raw` with any terminal styling removed.
    ///
    /// [`label`] colours through [`paint`], which asks the ambient
    /// environment whether stdout can take ANSI — and `FORCE_COLOR`, which a
    /// terminal multiplexer or a task runner may well export, answers yes even
    /// under a captured test harness. These tests assert on the shape of the
    /// tree, never on its colour, so a styled run must not fail them; stripping
    /// here is what states that, rather than leaving it to whatever the process
    /// happened to inherit.
    ///
    /// The contract is two escape forms, which is what `owo-colors` emits:
    ///
    /// - a CSI sequence, `ESC [` then parameter and intermediate bytes then a
    ///   final byte in `@..=~` — dropped whole, final byte included;
    /// - any other escape, treated as the two-character form `ESC` + one byte
    ///   and dropped whole.
    ///
    /// A string escape (OSC, DCS, APC …) carries a payload terminated by BEL or
    /// `ESC \\` rather than a single byte, so it is *not* in the contract: this
    /// would drop its introducer and leave the payload as text. Nothing here
    /// emits one; a styling path that starts to (a hyperlink, say) has to teach
    /// this function about it.
    fn strip_ansi(raw: &str) -> String {
        let mut out = String::with_capacity(raw.len());
        let mut chars = raw.chars();
        while let Some(c) = chars.next() {
            if c != '\u{1b}' {
                out.push(c);
                continue;
            }
            if chars.next() != Some('[') {
                continue;
            }
            for c in chars.by_ref() {
                if matches!(c, '@'..='~') {
                    break;
                }
            }
        }
        out
    }

    #[test]
    fn strip_ansi_drops_a_csi_sequence_whole() {
        assert_eq!(
            strip_ansi("\u{1b}[36;1mserde\u{1b}[0m v1.0.0"),
            "serde v1.0.0"
        );
    }

    /// A CSI whose final byte is not `m`: still terminated by the first byte in
    /// `@..=~`, because parameter (`0x30..=0x3F`) and intermediate (`0x20..=0x2F`)
    /// bytes all sort below that range.
    #[test]
    fn strip_ansi_ends_a_csi_at_a_final_byte_other_than_m() {
        assert_eq!(strip_ansi("a\u{1b}[2Kb\u{1b}[1;31Hc"), "abc");
    }

    /// A two-character escape — `ESC c` (RIS) — loses both characters.
    #[test]
    fn strip_ansi_drops_a_two_character_escape() {
        assert_eq!(strip_ansi("a\u{1b}cb"), "ab");
    }

    /// A lone trailing `ESC` has nothing after it: the iterator ends and the
    /// escape is dropped rather than emitted as text.
    #[test]
    fn strip_ansi_drops_a_lone_trailing_escape() {
        assert_eq!(strip_ansi("serde\u{1b}"), "serde");
    }

    #[test]
    fn strip_ansi_leaves_unstyled_text_alone() {
        assert_eq!(strip_ansi("├── serde v1.0.0 (*)"), "├── serde v1.0.0 (*)");
    }

    #[test]
    fn ascii_marks_workspace_and_dedupe() {
        let out = strip_ansi(&ascii(&sample(), NO_NESTING, &TreeOptions::default()));
        assert!(out.contains("app v0.1.0 (workspace)"));
        assert!(out.contains("├── serde v1.0.0"));
        assert!(out.contains("└── ")); // last-child connector
        assert!(out.contains("(*)")); // serde_derive (or serde) deduped once
    }

    /// Two workspace members, `app` -> `lib`, so `lib` has a tree of its own.
    fn workspace() -> DependencyGraph {
        let lock = r#"
[[package]]
name = "app"
version = "0.1.0"
dependencies = ["lib"]

[[package]]
name = "lib"
version = "0.1.0"
dependencies = ["serde"]

[[package]]
name = "serde"
version = "1.0.0"
source = "registry+https://x"
"#;
        let resolved = parse_cargo_lock(lock).unwrap();
        let names = ["app".to_owned(), "lib".to_owned()].into_iter().collect();
        DependencyGraph::from_resolved(&resolved, &names, &["app".to_owned(), "lib".to_owned()])
    }

    #[test]
    fn ascii_points_a_member_at_its_own_tree() {
        let out = strip_ansi(&ascii(&workspace(), NO_NESTING, &TreeOptions::default()));
        assert!(
            out.contains("└── lib v0.1.0 (workspace) (see root)"),
            "under `app`, `lib` is a pointer rather than a copy; {out}"
        );
        assert!(
            !out.contains("(*)"),
            "a pointer is not the repeat marker; {out}"
        );
        // The tree it points at is the one that carries the subtree.
        assert!(
            out.contains("lib v0.1.0 (workspace)\n└── serde v1.0.0"),
            "`lib`'s own entry expands; {out}"
        );
    }

    #[test]
    fn no_dedupe_expands_a_member_in_place() {
        let opts = TreeOptions {
            dedupe: false,
            collapse_roots: false,
            ..TreeOptions::default()
        };
        let out = strip_ansi(&ascii(&workspace(), NO_NESTING, &opts));
        assert!(!out.contains("(see root)"), "{out}");
        assert_eq!(out.matches("serde v1.0.0").count(), 2, "{out}");
    }

    #[test]
    fn depth_zero_shows_roots_only() {
        let opts = TreeOptions {
            max_depth: Some(0),
            dedupe: true,
            ..TreeOptions::default()
        };
        let out = strip_ansi(&ascii(&sample(), NO_NESTING, &opts));
        assert!(out.contains("app v0.1.0 (workspace)"));
        assert!(!out.contains("serde"));
    }

    /// A chain longer than the walk's hard recursion ceiling, so every renderer sees a
    /// tree that stopped short.
    fn deep_chain() -> DependencyGraph {
        const DEPTH: usize = 600;
        let mut lock = String::new();
        for n in 0..DEPTH {
            lock.push_str("[[package]]\n");
            let _ = writeln!(lock, "name = \"c{n}\"");
            lock.push_str("version = \"1.0.0\"\n");
            if n > 0 {
                lock.push_str("source = \"registry+https://x\"\n");
            }
            if n + 1 < DEPTH {
                let _ = writeln!(lock, "dependencies = [\"c{}\"]", n + 1);
            }
            lock.push('\n');
        }
        let resolved = parse_cargo_lock(&lock).unwrap();
        let names = ["c0".to_owned()].into_iter().collect();
        DependencyGraph::from_resolved(&resolved, &names, &["c0".to_owned()])
    }

    /// The ASCII renderer says a truncated walk is truncated. So must the machine
    /// formats — they are the ones whose consumer cannot see the difference, and a JSON
    /// graph that stopped short used to be byte-indistinguishable from a complete one.
    #[test]
    fn every_format_reports_a_truncated_walk() {
        let graph = deep_chain();
        let opts = TreeOptions::default();
        assert!(
            flatten(&graph, &opts).truncated,
            "the fixture must actually truncate, or the assertions below prove nothing"
        );

        let ascii = ascii(&graph, NO_NESTING, &opts);
        assert!(ascii.contains("(tree truncated"), "{ascii}");

        let json = json(&graph, NO_NESTING, &opts).unwrap();
        assert!(json.contains("\"truncated\": true"), "{json}");

        let dot = dot(&graph, NO_NESTING, &opts);
        assert!(dot.contains("dependable_truncated=true;"), "{dot}");
        assert!(dot.contains("// tree truncated"), "{dot}");
    }

    /// And a complete walk says so too, rather than leaving the key out — a consumer
    /// must be able to require the flag, not infer completeness from its absence.
    #[test]
    fn a_complete_walk_reports_itself_complete() {
        let json = json(&sample(), NO_NESTING, &TreeOptions::default()).unwrap();
        assert!(json.contains("\"truncated\": false"), "{json}");

        let dot = dot(&sample(), NO_NESTING, &TreeOptions::default());
        assert!(!dot.contains("dependable_truncated"), "{dot}");
    }

    #[test]
    fn json_has_nodes_edges_and_roots() {
        let out = json(&sample(), NO_NESTING, &TreeOptions::default()).unwrap();
        assert!(out.contains("\"roots\""));
        assert!(out.contains("\"kind\": \"workspace\""));
        assert!(out.contains("\"kind\": \"registry\""));
        assert!(out.contains("\"from\""));
        assert!(out.contains("\"version\": \"1.0.0\""));
    }

    /// A graph built from manifests alone resolves no versions. Emitting `""`
    /// there tells a consumer the package is at the empty version; `null` tells
    /// it the truth, which is that nobody read one.
    #[test]
    fn json_reports_an_unread_version_as_null() {
        let packages = vec![
            LockedPackage::new("app".to_owned(), None, None, vec!["serde".to_owned()]),
            LockedPackage::new(
                "serde".to_owned(),
                None,
                Some("registry+".to_owned()),
                Vec::new(),
            ),
        ];
        let resolved = ResolvedLockfile::from_packages(packages);
        let names = ["app".to_owned()].into_iter().collect();
        let graph = DependencyGraph::from_resolved(&resolved, &names, &["app".to_owned()]);

        let out = json(&graph, NO_NESTING, &TreeOptions::default()).unwrap();
        assert!(out.contains("\"version\": null"), "{out}");
        assert!(!out.contains("\"version\": \"\""), "{out}");
    }

    /// A hand-edited or generator-produced lockfile can carry `version = ""`.
    /// That is not a version, and no renderer may print it as one: the label
    /// `serde v` claims a version whose text happens to be empty. The empty
    /// string is normalized away when the entry is built, so every renderer sees
    /// the same absence a manifest-only graph produces.
    #[test]
    fn an_empty_version_in_a_lockfile_is_never_rendered_as_a_version() {
        let graph = {
            let lock = parse_cargo_lock(
                r#"
[[package]]
name = "app"
version = "0.1.0"
dependencies = ["serde"]

[[package]]
name = "serde"
version = ""
source = "registry+https://example.com"
"#,
            )
            .unwrap();
            let names = ["app".to_owned()].into_iter().collect();
            DependencyGraph::from_resolved(&lock, &names, &["app".to_owned()])
        };
        let opts = TreeOptions::default();

        let text = ascii(&graph, NO_NESTING, &opts);
        assert!(text.contains("\u{2514}\u{2500}\u{2500} serde\n"), "{text}");
        assert!(!text.contains("serde v"), "no trailing `v`: {text}");

        let out = dot(&graph, NO_NESTING, &opts);
        assert!(out.contains("[label=\"serde\"]"), "{out}");

        let out = json(&graph, NO_NESTING, &opts).unwrap();
        assert!(out.contains("\"version\": null"), "{out}");
        assert!(!out.contains("\"version\": \"\""), "{out}");
    }

    #[test]
    fn dot_is_a_digraph_with_styled_workspace() {
        let out = dot(&sample(), NO_NESTING, &TreeOptions::default());
        assert!(out.starts_with("digraph dependencies {"));
        assert!(out.contains("label=\"app v0.1.0\", style=filled"));
        assert!(out.contains(" -> "));
        assert!(out.trim_end().ends_with('}'));
    }

    /// `app` and `lib` are both workspace nodes, but a nested root at `fuzz/deep`
    /// governs `lib`. Every format must tell them apart, and must say which root.
    #[test]
    fn nested_crates_are_marked_in_every_format() {
        let graph = workspace();
        let lib = graph.nodes().iter().position(|n| n.name == "lib").unwrap();
        let nested: BTreeMap<usize, PathBuf> =
            std::iter::once((lib, Path::new("fuzz").join("deep"))).collect();
        let opts = TreeOptions::default();

        let text = strip_ansi(&ascii(&graph, &nested, &opts));
        assert!(text.contains("app v0.1.0 (workspace)\n"), "{text}");
        assert!(
            text.contains("lib v0.1.0 (workspace: fuzz/deep)\n"),
            "the nested crate names its root, `/`-separated on every platform; {text}"
        );
        assert!(
            text.contains("└── lib v0.1.0 (workspace: fuzz/deep) (see root)"),
            "the marker survives on a pointer row too; {text}"
        );

        let out = json(&graph, &nested, &opts).unwrap();
        let value: serde_json::Value = serde_json::from_str(&out).unwrap();
        let root_of = |name: &str| {
            value["nodes"]
                .as_array()
                .unwrap()
                .iter()
                .find(|n| n["name"] == name)
                .unwrap()["nested_root"]
                .clone()
        };
        assert_eq!(root_of("lib"), serde_json::json!("fuzz/deep"), "{out}");
        assert_eq!(root_of("app"), serde_json::Value::Null, "{out}");
        assert_eq!(root_of("serde"), serde_json::Value::Null, "{out}");

        let out = dot(&graph, &nested, &opts);
        assert!(
            out.contains("label=\"lib v0.1.0 (workspace: fuzz/deep)\""),
            "{out}"
        );
        assert!(out.contains("label=\"app v0.1.0\""), "{out}");
    }

    /// With no nested root, every node still carries the key, as `null`, so a
    /// consumer can require it rather than read its absence.
    #[test]
    fn json_emits_nested_root_as_null_without_a_nested_workspace() {
        let out = json(&sample(), NO_NESTING, &TreeOptions::default()).unwrap();
        assert_eq!(out.matches("\"nested_root\": null").count(), 3, "{out}");
    }
}
