//! Hermetic tests for the ecosystem-aware project graph builder (no network).
//!
//! These cover the non-Cargo ecosystems: npm, Composer, and Mix get a full resolved
//! transitive graph, while ecosystems whose lockfile cannot express edges fall back
//! to the project's direct dependencies and say so.

use std::fs;
use std::path::{Path, PathBuf};

use dependable_fetch::{
    Checker, DependencyGraph, Ecosystem, GraphSource, NodeKind, TreeOptions, WorkspaceGraphOptions,
    build_project_graph,
};
use tempfile::TempDir;

fn write(path: &Path, content: &str) {
    fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
    fs::write(path, content).expect("write");
}

/// Depth-first flatten of the rendered tree into `name` order, following edges.
fn flatten(graph: &DependencyGraph) -> Vec<String> {
    fn walk(graph: &DependencyGraph, node: &dependable_fetch::TreeNode, out: &mut Vec<String>) {
        out.push(graph.nodes()[node.node].name.clone());
        for child in &node.children {
            walk(graph, child, out);
        }
    }
    let tree = graph.tree(&TreeOptions::default());
    let mut out = Vec::new();
    for root in &tree.roots {
        walk(graph, root, &mut out);
    }
    out
}

/// The committed fixtures, shared with the CLI's integration tests.
fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../dependable/tests/fixtures")
        .join(name)
}

#[test]
fn npm_graph_is_transitive() {
    let dir = TempDir::new().expect("tempdir");
    write(
        &dir.path().join("package.json"),
        r#"{ "name": "app", "version": "1.0.0", "dependencies": { "a": "^1.0.0" } }"#,
    );
    write(
        &dir.path().join("package-lock.json"),
        r#"{
  "lockfileVersion": 3,
  "packages": {
    "": { "name": "app", "version": "1.0.0", "dependencies": { "a": "^1.0.0" } },
    "node_modules/a": { "version": "1.0.0", "dependencies": { "b": "^2.0.0" } },
    "node_modules/b": { "version": "2.0.0" }
  }
}"#,
    );

    let built = build_project_graph(
        &dir.path().join("package.json"),
        &WorkspaceGraphOptions::default(),
    )
    .expect("graph");

    assert_eq!(built.source, GraphSource::Lockfile);
    assert_eq!(
        flatten(&built.graph),
        vec!["app", "a", "b"],
        "the graph must reach the transitive dependency"
    );
}

#[test]
fn a_lockfile_root_without_edges_falls_back_to_the_manifest() {
    // npm names the project in its `""` entry but does not always record what it
    // depends on there; the manifest still does, and a root with no edges would
    // render as a project with no dependencies at all.
    let dir = TempDir::new().expect("tempdir");
    write(
        &dir.path().join("package.json"),
        r#"{ "name": "app", "version": "1.0.0",
             "dependencies": { "react": "^18.0.0" },
             "devDependencies": { "typescript": "^5.0.0" } }"#,
    );
    write(
        &dir.path().join("package-lock.json"),
        r#"{ "lockfileVersion": 3, "packages": {
    "": { "name": "app", "version": "1.0.0" },
    "node_modules/react": { "version": "18.2.0" },
    "node_modules/typescript": { "version": "5.4.2" } } }"#,
    );

    let built = build_project_graph(
        &dir.path().join("package.json"),
        &WorkspaceGraphOptions::default(),
    )
    .expect("graph");

    let mut names = flatten(&built.graph);
    names.sort();
    assert_eq!(names, vec!["app", "react", "typescript"]);
}

#[test]
fn npm_root_is_local_and_installed_packages_are_external() {
    let dir = TempDir::new().expect("tempdir");
    write(
        &dir.path().join("package.json"),
        r#"{ "name": "app", "version": "1.0.0", "dependencies": { "a": "^1.0.0" } }"#,
    );
    write(
        &dir.path().join("package-lock.json"),
        r#"{ "packages": {
    "": { "name": "app", "version": "1.0.0", "dependencies": { "a": "^1.0.0" } },
    "node_modules/a": { "version": "1.0.0" } } }"#,
    );

    let built = build_project_graph(
        &dir.path().join("package.json"),
        &WorkspaceGraphOptions::default(),
    )
    .expect("graph");

    let kind = |name: &str| {
        built
            .graph
            .nodes()
            .iter()
            .find(|n| n.name == name)
            .map(|n| n.kind)
    };
    assert_eq!(kind("app"), Some(NodeKind::Workspace));
    assert_eq!(kind("a"), Some(NodeKind::Registry));
}

#[test]
fn composer_graph_synthesizes_the_root_and_follows_requires() {
    let dir = TempDir::new().expect("tempdir");
    write(
        &dir.path().join("composer.json"),
        r#"{ "name": "vendor/app", "require": { "php": ">=8.1", "monolog/monolog": "^2.0" } }"#,
    );
    write(
        &dir.path().join("composer.lock"),
        r#"{
  "packages": [
    { "name": "monolog/monolog", "version": "2.1.0",
      "require": { "php": ">=7.2", "psr/log": "^1.0" } },
    { "name": "psr/log", "version": "1.1.4" }
  ]
}"#,
    );

    let built = build_project_graph(
        &dir.path().join("composer.json"),
        &WorkspaceGraphOptions::default(),
    )
    .expect("graph");

    assert_eq!(built.source, GraphSource::Lockfile);
    assert_eq!(
        flatten(&built.graph),
        vec!["vendor/app", "monolog/monolog", "psr/log"],
        "composer.lock has no root entry, so it must be synthesized"
    );
    assert!(
        !built.graph.nodes().iter().any(|n| n.name == "php"),
        "a platform requirement is not a package"
    );
}

#[test]
fn mix_graph_follows_the_dependency_element() {
    let dir = TempDir::new().expect("tempdir");
    write(
        &dir.path().join("mix.exs"),
        "defmodule App.MixProject do\n  use Mix.Project\n  def project do\n    [app: :app, version: \"0.1.0\", deps: deps()]\n  end\n  defp deps do\n    [{:ecto, \"~> 3.10\"}]\n  end\nend\n",
    );
    write(
        &dir.path().join("mix.lock"),
        concat!(
            "%{\n",
            r#"  "ecto": {:hex, :ecto, "3.10.3", "a", [:mix], [{:decimal, "~> 2.0", [hex: :decimal, repo: "hexpm", optional: false]}], "hexpm", "b"},"#,
            "\n",
            r#"  "decimal": {:hex, :decimal, "2.1.1", "c", [:mix], [], "hexpm", "d"},"#,
            "\n}\n",
        ),
    );

    let built = build_project_graph(
        &dir.path().join("mix.exs"),
        &WorkspaceGraphOptions::default(),
    )
    .expect("graph");

    assert_eq!(built.source, GraphSource::Lockfile);
    assert_eq!(flatten(&built.graph), vec!["app", "ecto", "decimal"]);
}

#[test]
fn an_ecosystem_without_edge_data_reports_unsupported() {
    // `pubspec.lock` records resolved versions but never which package required
    // which, so the builder must say so rather than imply a flat dependency set.
    let built = build_project_graph(
        &fixture("sample-dart").join("pubspec.yaml"),
        &WorkspaceGraphOptions::default(),
    )
    .expect("graph");

    assert_eq!(built.source, GraphSource::Unsupported);
    let names = flatten(&built.graph);
    assert!(names.len() > 1, "the direct dependencies are still shown");
}

/// Every version in the graph, by node name, so a change to any one of them has
/// to be stated rather than absorbed.
fn versions(graph: &DependencyGraph) -> Vec<(&str, Option<&str>)> {
    graph
        .nodes()
        .iter()
        .map(|n| (n.name.as_str(), n.version.as_deref()))
        .collect()
}

/// The version of one node, panicking if there is no such node — so an assertion
/// about a node cannot silently pass because the node is missing.
fn version_of<'g>(graph: &'g DependencyGraph, name: &str) -> Option<&'g str> {
    graph
        .nodes()
        .iter()
        .find(|n| n.name == name)
        .unwrap_or_else(|| panic!("a node for {name}"))
        .version
        .as_deref()
}

/// A manifest names its dependencies and usually only constrains them — but a
/// Gradle catalog states a version outright, and a constraint that admits exactly
/// one release has already resolved it. Reporting `unknown` for these understated
/// what the file plainly said.
///
/// Asserted per node, with the exact spelling of each, because the two facts worth
/// protecting are both about *which* string comes back:
///
/// - `guava` must be `32.1.3-jre`, the variant Maven Central actually publishes
///   alongside `32.1.3-android`. Truncating it to `32.1.3` would name no artifact
///   at all, so the declared spelling is what a node carries.
/// - `kotlin-stdlib` and `kotlin-reflect` share one `[versions]` alias, which
///   reaches them as a *resolved* `Inherited` item. Those are checkable and so
///   report the alias's version; an alias no `[versions]` entry defines would not.
#[test]
fn a_manifest_only_graph_reports_the_versions_the_manifest_settled() {
    let built = build_project_graph(
        &fixture("sample-kotlin").join("gradle/libs.versions.toml"),
        &WorkspaceGraphOptions::default(),
    )
    .expect("graph");

    assert_eq!(
        versions(&built.graph),
        vec![
            // The catalog declares no project of its own; the root is its directory.
            ("gradle", None),
            ("org.jetbrains.kotlin:kotlin-stdlib", Some("1.9.24")),
            ("org.jetbrains.kotlin:kotlin-reflect", Some("1.9.24")),
            ("com.squareup.okhttp3:okhttp", Some("4.12.0")),
            ("org.junit.jupiter:junit-jupiter", Some("5.10.2")),
            // The declared spelling, not `maven_to_semver`'s `32.1.3`.
            ("com.google.guava:guava", Some("32.1.3-jre")),
            ("org.apache.commons:commons-lang3", Some("3.14.0")),
            // Neither has a version in the catalog, and neither is left out for it.
            ("com.fasterxml.jackson.core:jackson-databind", None),
            ("org.yaml:snakeyaml", None),
        ],
    );
    assert!(
        built
            .graph
            .nodes()
            .iter()
            .all(|n| n.version.as_deref() != Some("")),
        "an unknown version is `None`, never an empty string"
    );
}

/// A Maven version does not have to have three segments, and a two-segment one is
/// exact: `junit:junit` is published as `4.12` and there is no `4.12.0`. It still
/// resolves nothing, because a `Node::version` is read as written by everything
/// downstream of it — the renderers, the JSON and DOT emitters, the OSV query, and
/// the TUI's lookup — and `Version::parse("4.12")` fails. `check_version` treats a
/// current version it cannot parse as *no* current version, falls back to the
/// newest release, and answers `UpToDate`, which is a green `ok` for a dependency
/// three releases behind. That is #96's failure verbatim, so the string never
/// enters the graph.
///
/// The three-segment entry beside it is the control: same file, same code path,
/// and it does resolve.
#[test]
fn a_two_segment_catalog_version_is_exact_and_still_resolves_nothing() {
    let dir = TempDir::new().expect("tempdir");
    write(
        &dir.path().join("gradle/libs.versions.toml"),
        r#"
[versions]
junit = "4.12"
okhttp = "4.12.0"

[libraries]
junit = { module = "junit:junit", version.ref = "junit" }
okhttp = { module = "com.squareup.okhttp3:okhttp", version.ref = "okhttp" }
"#,
    );

    let built = build_project_graph(
        &dir.path().join("gradle/libs.versions.toml"),
        &WorkspaceGraphOptions::default(),
    )
    .expect("graph");

    assert_eq!(version_of(&built.graph, "junit:junit"), None);
    assert_eq!(
        version_of(&built.graph, "com.squareup.okhttp3:okhttp"),
        Some("4.12.0")
    );
}

/// NuGet's single-version interval is the one spelling in that ecosystem which
/// names exactly one release, and until now nothing above `pin.rs` exercised it —
/// the committed C# fixture has no `[x.y.z]` reference at all, so the whole accept
/// path was untested at graph level while the reject path was not.
///
/// `[1.0]` beside it is exact under NuGet's own reading and still resolves
/// nothing, for the same reason a two-segment Maven version does.
#[test]
fn a_nuget_single_version_interval_resolves_and_a_two_segment_one_does_not() {
    let dir = TempDir::new().expect("tempdir");
    write(
        &dir.path().join("App.csproj"),
        r#"<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="Pinned" Version="[1.2.3]" />
    <PackageReference Include="PinnedShort" Version="[1.0]" />
    <PackageReference Include="Ranged" Version="[1.0,2.0)" />
  </ItemGroup>
</Project>"#,
    );

    let built = build_project_graph(
        &dir.path().join("App.csproj"),
        &WorkspaceGraphOptions::default(),
    )
    .expect("graph");

    assert_eq!(version_of(&built.graph, "Pinned"), Some("1.2.3"));
    assert_eq!(version_of(&built.graph, "PinnedShort"), None);
    assert_eq!(version_of(&built.graph, "Ranged"), None);
}

/// The case #107 opened with. `nuget_constraint_to_semver` reads a bare `Version`
/// as exact (`=13.0.1`, #113) — the release restore resolves to — so `tree` and
/// `check` agree that `Newtonsoft.Json` is at `13.0.1`.
#[test]
fn a_bare_nuget_version_is_exact_and_so_resolves() {
    let built = build_project_graph(
        &fixture("sample-csharp").join("App.csproj"),
        &WorkspaceGraphOptions::default(),
    )
    .expect("graph");

    assert_eq!(version_of(&built.graph, "Newtonsoft.Json"), Some("13.0.1"));
    // An interval spanning two majors names a set by anyone's reading.
    assert_eq!(version_of(&built.graph, "Serilog"), None);
    // A reference whose version is an unexpanded MSBuild property, and one with no
    // `Version` at all, state nothing to resolve — the parser drops both, so they
    // are absent from the graph rather than present with a version of `None`.
    for absent in ["FromProperty", "Microsoft.Extensions.Hosting"] {
        assert!(
            !built.graph.nodes().iter().any(|n| n.name == absent),
            "{absent} states no version and is not a dependency this file resolved"
        );
    }
}

/// npm reads a bare `1.3.0` as exactly that release and spells the caret range
/// `^1.3.0` (#155), so a `package.json`'s bare version is one the manifest settled
/// and `tree` reports it, as it does an explicit `=`, while a `^` range stays
/// unknown.
#[test]
fn a_bare_npm_version_is_exact_and_so_resolves() {
    let dir = TempDir::new().expect("tempdir");
    write(
        &dir.path().join("package.json"),
        r#"{ "name": "app", "version": "1.0.0",
             "dependencies": { "react": "^18.0.0", "left-pad": "1.3.0", "pinned": "=4.17.21" } }"#,
    );

    let built = build_project_graph(
        &dir.path().join("package.json"),
        &WorkspaceGraphOptions::default(),
    )
    .expect("graph");

    assert_eq!(built.source, GraphSource::Manifests);
    assert_eq!(version_of(&built.graph, "react"), None);
    assert_eq!(version_of(&built.graph, "left-pad"), Some("1.3.0"));
    assert_eq!(version_of(&built.graph, "pinned"), Some("4.17.21"));
}

/// pub reads a bare `6.0.5` as exactly that release and spells the caret range
/// `^6.0.5` (#149), so a pubspec's bare version is one the manifest settled and
/// `tree` reports it, while a `^` constraint, a `>=` bound, and `any` stay unknown.
#[test]
fn a_bare_pubspec_version_is_exact_and_so_resolves() {
    let dir = TempDir::new().expect("tempdir");
    write(
        &dir.path().join("pubspec.yaml"),
        "name: app\nversion: 1.0.0\ndependencies:\n  provider: \"6.0.5\"\n  http: ^1.1.0\n  \
         meta: any\n  collection: \">=1.0.0\"\n",
    );

    let built = build_project_graph(
        &dir.path().join("pubspec.yaml"),
        &WorkspaceGraphOptions::default(),
    )
    .expect("graph");

    assert_eq!(version_of(&built.graph, "provider"), Some("6.0.5"));
    assert_eq!(version_of(&built.graph, "http"), None);
    assert_eq!(version_of(&built.graph, "meta"), None);
    assert_eq!(version_of(&built.graph, "collection"), None);
}

/// Candidacy is `Item::is_checkable()`, the existing predicate for "there is a
/// version string here worth asking a registry about". A git or link spec fails it
/// however much of a version the spec has written into it, so no second rule is
/// needed to keep those unknown — and no such rule can drift from the first.
#[test]
fn a_git_or_local_dependency_stays_unknown_however_it_is_spelled() {
    let dir = TempDir::new().expect("tempdir");
    write(
        &dir.path().join("package.json"),
        r#"{ "name": "app", "version": "1.0.0",
             "dependencies": {
               "fromgit": "git+https://example.com/x.git#1.2.3",
               "linked": "link:../linked" } }"#,
    );

    let built = build_project_graph(
        &dir.path().join("package.json"),
        &WorkspaceGraphOptions::default(),
    )
    .expect("graph");

    assert_eq!(version_of(&built.graph, "fromgit"), None);
    assert_eq!(version_of(&built.graph, "linked"), None);
}

/// Two declarations of one name collapse into one node, so a version may only be
/// carried when they agree on it. Taking the first would make the graph depend on
/// the order the sections happen to be listed in — which is not a resolution of
/// anything, and would report a version half the file contradicts.
#[test]
fn two_declarations_that_disagree_resolve_to_nothing() {
    let dir = TempDir::new().expect("tempdir");
    write(
        &dir.path().join("package.json"),
        r#"{ "name": "app", "version": "1.0.0",
             "dependencies": { "split": "=1.0.0", "agreed": "=2.0.0" },
             "peerDependencies": { "split": "=2.0.0", "agreed": "=2.0.0" } }"#,
    );

    let built = build_project_graph(
        &dir.path().join("package.json"),
        &WorkspaceGraphOptions::default(),
    )
    .expect("graph");

    assert_eq!(version_of(&built.graph, "split"), None);
    // Agreement is not ambiguity: two declarations naming the same release still
    // name it.
    assert_eq!(version_of(&built.graph, "agreed"), Some("2.0.0"));
}

#[test]
fn a_missing_lockfile_falls_back_to_direct_dependencies() {
    let dir = TempDir::new().expect("tempdir");
    write(
        &dir.path().join("package.json"),
        r#"{ "name": "app", "version": "1.0.0", "dependencies": { "react": "^18.0.0" } }"#,
    );

    let built = build_project_graph(
        &dir.path().join("package.json"),
        &WorkspaceGraphOptions::default(),
    )
    .expect("graph");

    assert_eq!(
        built.source,
        GraphSource::Manifests,
        "a lockfile would have helped and simply was not there"
    );
    assert_eq!(flatten(&built.graph), vec!["app", "react"]);
}

/// npm 5 and 6 wrote `lockfileVersion` 1, which keeps its graph under a top-level
/// `dependencies` tree and has no `packages` map.
#[test]
fn a_v1_package_lock_is_read_as_a_graph() {
    let dir = TempDir::new().expect("tempdir");
    write(
        &dir.path().join("package.json"),
        r#"{ "name": "app", "version": "1.0.0", "dependencies": { "react": "^18.0.0" } }"#,
    );
    let v1 = r#"{
  "name": "app",
  "version": "1.0.0",
  "lockfileVersion": 1,
  "requires": true,
  "dependencies": {
    "loose-envify": { "version": "1.4.0", "requires": { "js-tokens": "^4.0.0" } },
    "js-tokens": { "version": "4.0.0" },
    "react": { "version": "18.2.0", "requires": { "loose-envify": "^1.1.0" } }
  }
}"#;
    write(&dir.path().join("package-lock.json"), v1);
    let graph = || {
        build_project_graph(
            &dir.path().join("package.json"),
            &WorkspaceGraphOptions::default(),
        )
        .expect("graph")
    };
    let built = graph();
    assert_eq!(
        flatten(&built.graph),
        vec!["app", "react", "loose-envify", "js-tokens"]
    );

    // A format newer than this tool falls back to the declared dependencies, and says
    // that a lockfile is there and went unread.
    let newer = v1.replace("\"lockfileVersion\": 1", "\"lockfileVersion\": 9");
    write(&dir.path().join("package-lock.json"), &newer);
    let built = graph();
    assert_eq!(built.source, GraphSource::UnreadableLockfile);
    assert_eq!(flatten(&built.graph), vec!["app", "react"]);
}

/// An `overrides`/`resolutions`/`pnpm.overrides` entry forces a version somewhere in
/// the tree; it is not a dependency of the root, so the fallback graph must not draw
/// it as one.
#[test]
fn the_fallback_graph_does_not_draw_overrides_as_direct_dependencies() {
    let dir = TempDir::new().expect("tempdir");
    write(
        &dir.path().join("package.json"),
        r#"{
  "name": "app",
  "version": "1.0.0",
  "dependencies": { "react": "^18.0.0" },
  "overrides": { "semver": "7.5.4" },
  "resolutions": { "lodash": "4.17.21" },
  "pnpm": { "overrides": { "minimist": "1.2.8" } }
}"#,
    );

    let built = build_project_graph(
        &dir.path().join("package.json"),
        &WorkspaceGraphOptions::default(),
    )
    .expect("graph");

    assert_eq!(built.source, GraphSource::Manifests);
    assert_eq!(flatten(&built.graph), vec!["app", "react"]);
}

#[test]
fn builds_the_committed_fixtures_end_to_end() {
    for (dir, manifest, root) in [
        ("sample-npm", "package.json", "sample-app"),
        ("sample-php", "composer.json", "vendor/app"),
        ("sample-elixir", "mix.exs", "sample"),
    ] {
        let built = build_project_graph(
            &fixture(dir).join(manifest),
            &WorkspaceGraphOptions::default(),
        )
        .unwrap_or_else(|e| panic!("{dir}: {e}"));

        assert_eq!(built.source, GraphSource::Lockfile, "{dir}");
        let names = flatten(&built.graph);
        assert_eq!(
            names.first().map(String::as_str),
            Some(root),
            "{dir}: {names:?}"
        );
    }
}

#[test]
fn a_cargo_manifest_is_delegated_to_the_workspace_builder() {
    let built = build_project_graph(
        &fixture("sample-workspace").join("Cargo.toml"),
        &WorkspaceGraphOptions::default(),
    )
    .expect("graph");

    assert_eq!(built.source, GraphSource::Lockfile);
    assert!(
        built
            .graph
            .nodes()
            .iter()
            .any(|n| n.kind == NodeKind::Workspace),
        "the Cargo path must still classify workspace members"
    );
}

#[test]
fn an_unrecognized_file_is_not_a_manifest() {
    let dir = TempDir::new().expect("tempdir");
    write(&dir.path().join("notes.txt"), "hello");
    assert!(
        build_project_graph(
            &dir.path().join("notes.txt"),
            &WorkspaceGraphOptions::default()
        )
        .is_err()
    );
}

/// npm can publish a package under the same name, and a lookup goes by this source.
#[test]
fn a_jsr_dependency_is_not_a_package_from_npm() {
    let dir = TempDir::new().expect("tempdir");
    let manifest = dir.path().join("deno.json");
    write(
        &manifest,
        r#"{ "imports": { "a": "jsr:@acme/pkg@1.0.0", "b": "npm:chalk@5.0.0" } }"#,
    );
    let built = build_project_graph(&manifest, &WorkspaceGraphOptions::default()).expect("graph");
    let source = |name| {
        let node = built.graph.nodes().iter().find(|n| n.name == name);
        node.and_then(|n| n.source.clone())
    };
    assert_eq!(
        source("@acme/pkg").as_deref(),
        Some("registry+https://jsr.io")
    );
    assert_eq!(
        source("chalk").as_deref(),
        Some("registry+https://registry.npmjs.org")
    );
}

/// One node carries the name, so it is not looked up on npm whichever is declared first.
#[test]
fn a_name_declared_from_npm_and_then_jsr_is_from_jsr() {
    let dir = TempDir::new().expect("tempdir");
    let manifest = dir.path().join("deno.json");
    for imports in [
        r#"{ "a": "npm:@acme/pkg@1.0.0", "b": "jsr:@acme/pkg@1.0.0" }"#,
        r#"{ "a": "jsr:@acme/pkg@1.0.0", "b": "npm:@acme/pkg@1.0.0" }"#,
    ] {
        write(&manifest, &format!(r#"{{ "imports": {imports} }}"#));
        let built =
            build_project_graph(&manifest, &WorkspaceGraphOptions::default()).expect("graph");
        let nodes = built.graph.nodes().iter();
        let sources: Vec<_> = nodes
            .filter(|n| n.name == "@acme/pkg")
            .map(|n| n.source.as_deref())
            .collect();
        assert_eq!(sources, [Some("registry+https://jsr.io")], "{imports}");
    }
}

/// A lookup under the app's name could publish a private one.
#[test]
fn a_dependency_the_manifest_does_not_identify_is_withheld_from_lookups() {
    let dir = TempDir::new().expect("tempdir");
    let manifest = dir.path().join("mix.exs");
    write(
        &manifest,
        r#"[{:secret, "1.0.0", organization: @org}, {:open, "1.0.0"}]"#,
    );
    let built = build_project_graph(&manifest, &WorkspaceGraphOptions::default()).expect("graph");
    let checker = Checker::new().expect("checker");
    let withheld = |name| {
        let node = built.graph.nodes().iter().find(|n| n.name == name);
        let source = node.expect("a node").source.as_deref();
        checker
            .withheld_source(Ecosystem::Elixir, name, source)
            .is_some()
    };
    assert!(withheld("secret"));
    assert!(!withheld("open"));
}
