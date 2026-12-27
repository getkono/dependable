//! Parser for `Cargo.toml`.
//!
//! Uses `toml_edit`'s span-preserving immutable document so we can record the
//! exact byte range of every version value for in-place `fix` editing.

use std::collections::BTreeMap;
use std::ops::Range;

use toml_edit::{Document, Item as TomlItem, TableLike};

use super::Parser;
use super::position::{line_starts, offset_to_line_col};
use crate::error::ParseError;
use crate::item::{DependencyKind, Item, PackageSource};
use crate::manifest::{AlternateRegistryDecl, ManifestKind, ParsedManifest};

/// Parses `Cargo.toml`, recording version positions for in-place fixes.
pub struct CargoTomlParser;

const DEP_SECTIONS: &[(&str, DependencyKind)] = &[
    ("dependencies", DependencyKind::Normal),
    ("dev-dependencies", DependencyKind::Dev),
    ("build-dependencies", DependencyKind::Build),
    // Cargo still accepts the older spellings.
    ("dev_dependencies", DependencyKind::Dev),
    ("build_dependencies", DependencyKind::Build),
];

impl Parser for CargoTomlParser {
    fn parse(&self, content: &str) -> Result<ParsedManifest, ParseError> {
        let doc = Document::parse(content.to_owned())?;
        let root = doc.as_table();
        let starts = line_starts(content);
        let mut items = Vec::new();

        // [dependencies], [dev-dependencies], [build-dependencies]
        for &(section, kind) in DEP_SECTIONS {
            if let Some(table) = root.get(section).and_then(|i| i.as_table_like()) {
                collect_dependencies(table, kind, &starts, &mut items);
            }
        }

        // [target.<predicate>.dependencies] and its dev/build siblings.
        //
        // A cfg-gated table is an ordinary dependency table that Cargo only applies to
        // some targets; the crates in it are fetched, resolved, and vulnerable exactly
        // like any other. Skipping them reported a manifest whose only dependency sits
        // under `[target.'cfg(unix)'.dependencies]` as having none at all — silence that
        // reads as a clean bill of health.
        if let Some(targets) = root.get("target").and_then(|i| i.as_table_like()) {
            for (_predicate, entry) in targets.iter() {
                let Some(entry) = entry.as_table_like() else {
                    continue;
                };
                for &(section, kind) in DEP_SECTIONS {
                    if let Some(table) = entry.get(section).and_then(|i| i.as_table_like()) {
                        collect_dependencies(table, kind, &starts, &mut items);
                    }
                }
            }
        }

        // [workspace.dependencies]
        if let Some(deps) = root
            .get("workspace")
            .and_then(|i| i.as_table_like())
            .and_then(|ws| ws.get("dependencies"))
            .and_then(|i| i.as_table_like())
        {
            // A `[workspace.dependencies]` entry is a version declaration members opt
            // into by name, not a dependency of the manifest that declares it.
            collect_dependencies(deps, DependencyKind::Workspace, &starts, &mut items);
        }

        patched(root, &mut items);

        // [registries.*] — alternate registry index URLs
        let mut alternate_registries = Vec::new();
        if let Some(regs) = root.get("registries").and_then(|i| i.as_table_like()) {
            for (name, item) in regs.iter() {
                let index_url = item
                    .as_table_like()
                    .and_then(|t| t.get("index"))
                    .and_then(TomlItem::as_str)
                    .map(str::to_owned);
                alternate_registries.push(AlternateRegistryDecl {
                    name: name.to_owned(),
                    index_url,
                    auth_token: None,
                });
            }
        }

        Ok(ParsedManifest {
            kind: ManifestKind::CargoToml,
            items,
            alternate_registries,
            notices: Vec::new(),
            gaps: Vec::new(),
            includes: Vec::new(),
            constraints: Vec::new(),
            requires_python: None,
        })
    }
}

/// Mark each crate a `[patch]` or `[replace]` puts other code in place of. That code is
/// what gets built, whatever version is asked for.
fn patched(root: &dyn TableLike, items: &mut [Item]) {
    let patches = root
        .get("patch")
        .and_then(TomlItem::as_table_like)
        .into_iter()
        .flat_map(|registries| registries.iter())
        .map(|(_, registry)| registry);
    for table in patches.chain(root.get("replace")) {
        for (key, code) in table.as_table_like().into_iter().flat_map(|t| t.iter()) {
            let Some(code) = code.as_table_like() else {
                continue;
            };
            let source = if code.contains_key("path") {
                PackageSource::Local
            } else if code.contains_key("git") {
                PackageSource::Git
            } else {
                continue;
            };
            let name = code.get("package").and_then(TomlItem::as_str);
            // `[replace]` keys carry a version: `foo:1.2.3`.
            let name = name.unwrap_or(key).split(':').next().unwrap_or(key);
            for item in items.iter_mut().filter(|item| item.name == name) {
                if item.source == PackageSource::Registry {
                    item.source = source;
                }
            }
        }
    }
}

/// Parse Cargo's `$CARGO_HOME/config.toml` and optional `credentials.toml` into
/// alternate-registry declarations, keyed by alias (the name used by a
/// dependency's `registry = "..."`).
///
/// `[registries.<name>]` tables contribute the sparse `index` URL (normally from
/// `config`) and the auth `token` (normally from `credentials`, which wins over
/// any token declared inline in `config`). IO-free: the caller reads the two
/// files and passes their contents; a missing `credentials` file is `None`.
///
/// Malformed input yields no declarations rather than an error, and registries
/// without an `index` are still returned (with `index_url: None`) so the caller
/// can skip them gracefully.
#[must_use]
pub fn parse_cargo_config(config: &str, credentials: Option<&str>) -> Vec<AlternateRegistryDecl> {
    let mut decls: BTreeMap<String, AlternateRegistryDecl> = BTreeMap::new();

    // `config.toml` supplies index URLs (and, rarely, inline tokens).
    for (name, index, token) in registries_in(config) {
        let decl = decls
            .entry(name.clone())
            .or_insert_with(|| empty_registry(name));
        if index.is_some() {
            decl.index_url = index;
        }
        if token.is_some() {
            decl.auth_token = token;
        }
    }

    // `credentials.toml` supplies tokens, taking precedence over inline ones.
    if let Some(credentials) = credentials {
        for (name, _index, token) in registries_in(credentials) {
            if token.is_none() {
                continue;
            }
            decls
                .entry(name.clone())
                .or_insert_with(|| empty_registry(name))
                .auth_token = token;
        }
    }

    decls.into_values().collect()
}

/// An [`AlternateRegistryDecl`] with only its alias set.
fn empty_registry(name: String) -> AlternateRegistryDecl {
    AlternateRegistryDecl {
        name,
        index_url: None,
        auth_token: None,
    }
}

/// Extract `(name, index, token)` from every `[registries.<name>]` table in a
/// Cargo `config`/`credentials` TOML document. Unparseable input yields nothing.
fn registries_in(content: &str) -> Vec<(String, Option<String>, Option<String>)> {
    let Ok(doc) = Document::parse(content.to_owned()) else {
        return Vec::new();
    };
    let Some(regs) = doc
        .as_table()
        .get("registries")
        .and_then(TomlItem::as_table_like)
    else {
        return Vec::new();
    };
    regs.iter()
        .filter_map(|(name, item)| {
            let table = item.as_table_like()?;
            let str_field = |key| table.get(key).and_then(TomlItem::as_str).map(str::to_owned);
            Some((name.to_owned(), str_field("index"), str_field("token")))
        })
        .collect()
}

/// Parse every dependency in one dependency table into `items`.
///
/// Shared with [`cargo_package`](super::cargo_package), so a `cfg`-gated table under
/// `[target.…]` yields exactly the same [`Item`]s — version positions included — as a
/// top-level `[dependencies]` table.
pub(super) fn collect_dependencies(
    table: &dyn TableLike,
    kind: DependencyKind,
    starts: &[usize],
    items: &mut Vec<Item>,
) {
    for (key, item) in table.iter() {
        if let Some(mut parsed) = parse_dependency(key, item, kind, starts) {
            // `key = { package = "published" }` is a crate used under another name.
            let published = item
                .as_table_like()
                .and_then(|t| t.get("package"))
                .and_then(TomlItem::as_str)
                .filter(|published| *published != key);
            if let Some(published) = published {
                parsed.alias = Some(key.to_owned());
                published.clone_into(&mut parsed.name);
            }
            items.push(parsed);
        }
    }
}

fn parse_dependency(
    name: &str,
    item: &TomlItem,
    kind: DependencyKind,
    starts: &[usize],
) -> Option<Item> {
    // String form: `serde = "1.0"`
    if let Some(value) = item.as_value()
        && let Some(version) = value.as_str()
    {
        let span = value.span()?;
        return Some(make_item(
            name,
            version,
            span,
            PackageSource::Registry,
            None,
            kind,
            starts,
        ));
    }

    // Table-like form: inline `{ version = "1.0", ... }` or `[dependencies.serde]`
    if let Some(table) = item.as_table_like() {
        // `workspace = true` says the version lives in the root's
        // `[workspace.dependencies]`, which this reader cannot see. Recording that as
        // its own source — rather than folding it into `path` as a generic "local" —
        // is what lets a caller with the root in hand resolve exactly these entries and
        // leave a genuine `path` override alone.
        if table.get("workspace").and_then(TomlItem::as_bool) == Some(true) {
            return Some(skip_item(name, PackageSource::Inherited, kind));
        }
        if table.contains_key("path") {
            return Some(skip_item(name, PackageSource::Local, kind));
        }
        if table.contains_key("git") {
            return Some(skip_item(name, PackageSource::Git, kind));
        }
        let registry = table
            .get("registry")
            .or_else(|| table.get("registry-index"))
            .and_then(TomlItem::as_str)
            .map(str::to_owned);
        if let Some(version_item) = table.get("version")
            && let Some(version) = version_item.as_str()
        {
            let span = version_item.span()?;
            return Some(make_item(
                name,
                version,
                span,
                PackageSource::Registry,
                registry,
                kind,
                starts,
            ));
        }
        // Cargo reads an entry that states no version as any version.
        return Some(Item {
            registry,
            ..skip_item(name, PackageSource::Registry, kind)
        });
    }
    None
}

fn make_item(
    name: &str,
    version: &str,
    span: Range<usize>,
    source: PackageSource,
    registry: Option<String>,
    kind: DependencyKind,
    starts: &[usize],
) -> Item {
    // `span` covers the quoted string; strip the surrounding quotes.
    let inner_start = span.start + 1;
    let inner_end = span.end.saturating_sub(1);
    let (line, col_start) = offset_to_line_col(starts, inner_start);
    let col_end = col_start + inner_end.saturating_sub(inner_start);
    Item {
        name: name.to_owned(),
        version_constraint: version.to_owned(),
        source,
        version_line: line,
        version_col_start: col_start,
        version_col_end: col_end,
        registry,
        alias: None,
        locked_version: None,
        kind,
    }
}

fn skip_item(name: &str, source: PackageSource, kind: DependencyKind) -> Item {
    Item {
        name: name.to_owned(),
        version_constraint: String::new(),
        source,
        version_line: 0,
        version_col_start: 0,
        version_col_end: 0,
        registry: None,
        alias: None,
        locked_version: None,
        kind,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(content: &str) -> ParsedManifest {
        CargoTomlParser.parse(content).unwrap()
    }

    /// The recorded position should slice back to exactly the version value.
    fn sliced<'a>(content: &'a str, item: &Item) -> &'a str {
        let line = content.lines().nth(item.version_line).unwrap();
        &line[item.version_col_start..item.version_col_end]
    }

    fn find<'a>(m: &'a ParsedManifest, name: &str) -> &'a Item {
        m.items.iter().find(|i| i.name == name).unwrap()
    }

    #[test]
    fn string_dependency_records_position() {
        let content = "[dependencies]\nserde = \"1.0\"\n";
        let m = parse(content);
        let it = find(&m, "serde");
        assert_eq!(it.version_constraint, "1.0");
        assert_eq!(it.source, PackageSource::Registry);
        assert_eq!(sliced(content, it), "1.0");
    }

    #[test]
    fn inline_table_with_features() {
        let content = "[dependencies]\ntokio = { version = \"1.35\", features = [\"full\"] }\n";
        let m = parse(content);
        let it = find(&m, "tokio");
        assert_eq!(it.version_constraint, "1.35");
        assert_eq!(sliced(content, it), "1.35");
    }

    /// TOML 1.1, which Cargo reads too.
    #[test]
    fn an_inline_table_over_several_lines_records_its_position() {
        let content = "[dependencies]\ntokio = {\n  version = \"1.35\",\n  features = [\"full\"],\n}\nserde = \"1.0\"\n";
        let m = parse(content);
        for (name, version) in [("tokio", "1.35"), ("serde", "1.0")] {
            let it = find(&m, name);
            assert_eq!(it.version_constraint, version);
            assert_eq!(sliced(content, it), version);
        }
        assert_eq!(find(&m, "tokio").version_line, 2);
    }

    #[test]
    fn expanded_table_form() {
        let content = "[dependencies.reqwest]\nversion = \"0.12\"\nfeatures = [\"json\"]\n";
        let m = parse(content);
        let it = find(&m, "reqwest");
        assert_eq!(it.version_constraint, "0.12");
        assert_eq!(sliced(content, it), "0.12");
    }

    /// `workspace = true` is a reading of the manifest, not a claim that a root exists,
    /// so it gets its own source here — and stays distinguishable from the `path` entry
    /// it would otherwise be indistinguishable from.
    #[test]
    fn path_git_and_workspace_are_each_classified_separately() {
        let content = "[dependencies]\nlocal = { path = \"../local\" }\nfromgit = { git = \"https://example.com/x\" }\nshared = { workspace = true }\n";
        let m = parse(content);
        assert_eq!(find(&m, "local").source, PackageSource::Local);
        assert_eq!(find(&m, "fromgit").source, PackageSource::Git);
        assert_eq!(find(&m, "shared").source, PackageSource::Inherited);
        // Nothing is known about the version until a root is read.
        assert!(find(&m, "shared").version_constraint.is_empty());
        assert!(!find(&m, "shared").is_checkable());
    }

    /// Cargo lets a member add `features`, `optional`, and `default-features` alongside
    /// `workspace = true`. None of them is a version, and none makes the entry local.
    #[test]
    fn workspace_inheritance_survives_the_options_cargo_allows_beside_it() {
        let content = "[dependencies]\nserde = { workspace = true, features = [\"derive\"], optional = true }\n\n[dev-dependencies]\ntokio.workspace = true\n";
        let m = parse(content);
        let serde = find(&m, "serde");
        assert_eq!(serde.source, PackageSource::Inherited);
        assert_eq!(serde.kind, DependencyKind::Normal);
        assert_eq!(
            (
                serde.version_line,
                serde.version_col_start,
                serde.version_col_end
            ),
            (0, 0, 0)
        );
        // The dotted form is the same entry written differently, and keeps its section.
        let tokio = find(&m, "tokio");
        assert_eq!(tokio.source, PackageSource::Inherited);
        assert_eq!(tokio.kind, DependencyKind::Dev);
    }

    #[test]
    fn section_determines_dependency_kind() {
        let content = "[dependencies]\nserde = \"1\"\n\n[dev-dependencies]\ncriterion = \"0.5\"\n\n[build-dependencies]\ncc = \"1\"\n";
        let m = parse(content);
        assert_eq!(find(&m, "serde").kind, DependencyKind::Normal);
        assert_eq!(find(&m, "criterion").kind, DependencyKind::Dev);
        assert_eq!(find(&m, "cc").kind, DependencyKind::Build);
    }

    /// A `[workspace.dependencies]` entry declares a version members may opt into; the
    /// manifest declaring it does not itself depend on the crate.
    #[test]
    fn workspace_dependencies_are_declarations_not_dependencies() {
        let content = "[workspace.dependencies]\nserde = \"1\"\n";
        let m = parse(content);
        let it = find(&m, "serde");
        assert_eq!(it.kind, DependencyKind::Workspace);
        assert!(!it.kind.is_direct());
    }

    #[test]
    fn dev_and_build_sections_and_registry() {
        let content = "[dev-dependencies]\ncriterion = \"0.5\"\n\n[build-dependencies]\ncc = \"1\"\n\n[dependencies]\nprivate = { version = \"2.0\", registry = \"my-registry\" }\n";
        let m = parse(content);
        assert_eq!(find(&m, "criterion").version_constraint, "0.5");
        assert_eq!(find(&m, "cc").version_constraint, "1");
        assert_eq!(find(&m, "private").registry.as_deref(), Some("my-registry"));
    }

    #[test]
    fn parses_alternate_registry_decl() {
        let content = "[registries.my-registry]\nindex = \"https://example.com/index\"\n";
        let m = parse(content);
        assert_eq!(m.alternate_registries.len(), 1);
        assert_eq!(m.alternate_registries[0].name, "my-registry");
        assert_eq!(
            m.alternate_registries[0].index_url.as_deref(),
            Some("https://example.com/index")
        );
    }

    #[test]
    fn cargo_config_merges_index_from_config_and_token_from_credentials() {
        let config = "[registries.corp]\nindex = \"sparse+https://corp.example/index/\"\n";
        let credentials = "[registries.corp]\ntoken = \"Bearer sekret\"\n";
        let decls = parse_cargo_config(config, Some(credentials));
        assert_eq!(decls.len(), 1);
        assert_eq!(decls[0].name, "corp");
        assert_eq!(
            decls[0].index_url.as_deref(),
            Some("sparse+https://corp.example/index/")
        );
        assert_eq!(decls[0].auth_token.as_deref(), Some("Bearer sekret"));
    }

    #[test]
    fn cargo_config_credentials_token_overrides_inline_config_token() {
        let config = "[registries.corp]\nindex = \"https://corp.example/i\"\ntoken = \"inline\"\n";
        let credentials = "[registries.corp]\ntoken = \"from-credentials\"\n";
        let decls = parse_cargo_config(config, Some(credentials));
        assert_eq!(decls[0].auth_token.as_deref(), Some("from-credentials"));
    }

    #[test]
    fn cargo_config_without_credentials_has_index_but_no_token() {
        let config = "[registries.corp]\nindex = \"https://corp.example/i\"\n";
        let decls = parse_cargo_config(config, None);
        assert_eq!(decls.len(), 1);
        assert_eq!(
            decls[0].index_url.as_deref(),
            Some("https://corp.example/i")
        );
        assert_eq!(decls[0].auth_token, None);
    }

    #[test]
    fn cargo_config_ignores_malformed_and_unrelated_input() {
        // Missing closing bracket -> unparseable -> no declarations, not a panic.
        assert!(parse_cargo_config("[registries.corp\nindex = \"x\"", None).is_empty());
        // No `[registries]` table at all.
        assert!(parse_cargo_config("[net]\nretry = 2\n", None).is_empty());
    }

    /// A cfg-gated table is a real dependency table. The manifest below used to parse to
    /// zero items, so `check` printed "nothing to check" for a project with dependencies.
    #[test]
    fn target_gated_dependency_tables_are_collected() {
        let content = concat!(
            "[dependencies]\n",
            "serde = \"1\"\n\n",
            "[target.'cfg(unix)'.dependencies]\n",
            "nix = \"0.29\"\n\n",
            "[target.'cfg(windows)'.dependencies]\n",
            "windows-sys = \"0.59\"\n\n",
            "[target.x86_64-pc-windows-msvc.dev-dependencies]\n",
            "winapi = \"0.3\"\n\n",
            "[target.'cfg(target_os = \"linux\")'.build-dependencies]\n",
            "cc = \"1\"\n",
        );
        let m = CargoTomlParser.parse(content).expect("valid TOML");

        for name in ["serde", "nix", "windows-sys", "winapi", "cc"] {
            let it = find(&m, name);
            assert_eq!(it.name, name);
        }
        assert_eq!(find(&m, "winapi").kind, DependencyKind::Dev);
        assert_eq!(find(&m, "cc").kind, DependencyKind::Build);
        assert_eq!(find(&m, "nix").kind, DependencyKind::Normal);
    }

    /// The recorded span has to point at the cfg-gated line, not at a top-level one, or
    /// `fix` would rewrite the wrong dependency.
    #[test]
    fn a_target_gated_version_records_its_own_position() {
        let content =
            "[dependencies]\nserde = \"1\"\n\n[target.'cfg(unix)'.dependencies]\nnix = \"0.29\"\n";
        let m = CargoTomlParser.parse(content).expect("valid TOML");
        let nix = find(&m, "nix");
        assert!(nix.is_rewritable());
        let line = content.lines().nth(nix.version_line).unwrap();
        assert_eq!(&line[nix.version_col_start..nix.version_col_end], "0.29");
    }

    #[test]
    fn patched_crates_are_not_the_published_ones() {
        let m = parse(
            "[dependencies]\na = \"=1.0.0\"\nb = \"=1.0.0\"\nc = \"=1.0.0\"\nd = \"=1.0.0\"\n[patch.crates-io]\na = { path = \"../a\" }\nfork = { git = \"https://x.example/b\", package = \"b\" }\nd = { version = \"1.0.1\" }\n[replace]\n\"c:1.0.0\" = { git = \"https://x.example/c\" }\n",
        );
        assert_eq!(find(&m, "a").source, PackageSource::Local);
        assert_eq!(find(&m, "b").source, PackageSource::Git);
        assert_eq!(find(&m, "c").source, PackageSource::Git);
        assert_eq!(find(&m, "d").source, PackageSource::Registry);
    }

    #[test]
    fn an_entry_without_a_version_is_still_a_dependency() {
        let m = parse(
            "[dependencies]\na = { features = [\"x\"] }\nb = { version = \"1\", registry-index = \"https://x.example/index\" }\n",
        );
        assert!(find(&m, "a").is_checkable());
        assert_eq!(
            find(&m, "b").registry.as_deref(),
            Some("https://x.example/index")
        );
    }
}
