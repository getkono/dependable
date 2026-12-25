//! Parser for npm `package.json`.
//!
//! Uses the JSON scanner ([`super::json_scan`]) for structure *and* exact value
//! positions, then resolves npm version aliases. Only the version portion of an
//! alias is recorded for `--fix` (so `npm:left-pad@1.3.0` rewrites just `1.3.0`).

use std::collections::HashMap;

use super::Parser;
use super::json_scan::{JsonStringValue, manifest_strings};
use super::position::{line_starts, offset_to_line_col};
use crate::error::ParseError;
use crate::item::{DependencyKind, Item, PackageSource};
use crate::manifest::{ManifestKind, ParsedManifest};

/// Object keys whose entries are `name → version-spec` dependency maps, paired with
/// the kind an entry under each one gets.
const DEP_SECTIONS: &[(&str, DependencyKind)] = &[
    ("dependencies", DependencyKind::Normal),
    ("devDependencies", DependencyKind::Dev),
    ("peerDependencies", DependencyKind::Peer),
    ("optionalDependencies", DependencyKind::Optional),
];

/// Parses `package.json`.
pub struct PackageJsonParser;

impl Parser for PackageJsonParser {
    fn parse(&self, content: &str) -> Result<ParsedManifest, ParseError> {
        parse_with_catalogs(content, &Catalogs::default())
    }
}

/// Parse a `package.json` whose `catalog:` entries are declared in `catalogs`, or in the
/// file itself.
///
/// # Errors
/// [`ParseError::Structural`] when it is not one whole JSON object.
pub fn parse_with_catalogs(
    content: &str,
    catalogs: &Catalogs,
) -> Result<ParsedManifest, ParseError> {
    let entries = manifest_strings(content)?;
    let own = Catalogs::of(&entries);
    let catalogs = if own.is_empty() { catalogs } else { &own };
    let items = items(content, &entries, catalogs);
    Ok(ParsedManifest::new(ManifestKind::PackageJson, items))
}

/// The dependencies among the strings of a `package.json` or `pnpm-workspace.yaml`.
pub(super) fn items(content: &str, entries: &[JsonStringValue], catalogs: &Catalogs) -> Vec<Item> {
    let starts = line_starts(content);
    let declared = direct_dependencies(entries);
    entries
        .iter()
        .filter_map(|entry| {
            let (key, kind) = dependency_key(&entry.path)?;
            if let Some(catalog) = entry.value.strip_prefix("catalog:") {
                return Some(from_catalog(key, kind, catalogs.get(catalog, key)));
            }
            Some(build_item(key, kind, entry, &starts, &declared))
        })
        .collect()
}

/// The versions a workspace declares once, for its packages to take with `catalog:`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Catalogs(HashMap<(String, String), String>);

impl Catalogs {
    /// The catalogs of a workspace root: pnpm's `pnpm-workspace.yaml`, or Bun's
    /// `package.json`.
    ///
    /// # Errors
    /// [`ParseError::Structural`] when the file is malformed.
    pub fn parse(kind: ManifestKind, content: &str) -> Result<Self, ParseError> {
        Ok(Self::of(&match kind {
            ManifestKind::PnpmWorkspaceYaml => crate::yaml::strings(content)?,
            _ => manifest_strings(content)?,
        }))
    }

    /// Whether nothing is declared.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn of(entries: &[JsonStringValue]) -> Self {
        let entries = entries.iter().filter_map(|entry| {
            let (catalog, dep) = catalog_entry(&entry.path)?;
            Some(((catalog.to_owned(), dep.to_owned()), entry.value.clone()))
        });
        Self(entries.collect())
    }

    fn get(&self, catalog: &str, dep: &str) -> Option<&str> {
        let catalog = match catalog.trim() {
            "" => "default",
            named => named,
        };
        let key = (catalog.to_owned(), dep.to_owned());
        self.0.get(&key).map(String::as_str)
    }
}

/// The catalog and dependency a path declares. Bun also takes them inside `workspaces`.
fn catalog_entry(path: &[String]) -> Option<(&str, &str)> {
    let path = match path {
        [outer, rest @ ..] if outer == "workspaces" => rest,
        _ => path,
    };
    match path {
        [section, dep] if section == "catalog" => Some(("default", dep)),
        [section, catalog, dep] if section == "catalogs" => Some((catalog, dep)),
        _ => None,
    }
}

/// A dependency whose version a catalog states: nothing here to rewrite, and undetermined
/// when no catalog has it.
fn from_catalog(key: &str, kind: DependencyKind, declared: Option<&str>) -> Item {
    match declared.map(|value| resolve(key, value)) {
        Some(Resolved::Dep {
            name, constraint, ..
        }) => Item {
            alias: (name != key).then(|| key.to_owned()),
            version_constraint: constraint,
            ..skip_item(&name, PackageSource::Inherited, kind)
        },
        Some(Resolved::Skip(source)) => skip_item(key, source, kind),
        None => skip_item(key, PackageSource::Inherited, kind),
    }
}

/// The constraint each `*dependencies` section declares, by package name.
///
/// The lookup table an npm `"$name"` override value is resolved against; a later
/// section wins, which is the order npm itself reads them in.
fn direct_dependencies(entries: &[JsonStringValue]) -> HashMap<&str, &str> {
    entries
        .iter()
        .filter_map(|entry| match entry.path.as_slice() {
            [section, dep] if DEP_SECTIONS.iter().any(|(name, _)| name == section) => {
                Some((dep.as_str(), entry.value.as_str()))
            }
            _ => None,
        })
        .collect()
}

/// Return the dependency name and its kind if `path` points at a dependency entry: a
/// member of a `*dependencies`/`catalog` map, or a `catalogs.<name>.<dep>` entry.
///
/// A catalog entry is a version declaration workspace packages opt into by name, so it
/// is [`DependencyKind::Workspace`] rather than a dependency of this manifest.
fn dependency_key(path: &[String]) -> Option<(&str, DependencyKind)> {
    if let Some((_, dep)) = catalog_entry(path) {
        return Some((dep, DependencyKind::Workspace));
    }
    match path {
        [section, dep] => DEP_SECTIONS
            .iter()
            .find(|(name, _)| name == section)
            .map(|(_, kind)| (dep.as_str(), *kind))
            .or_else(|| {
                is_override_section(section)
                    .then(|| override_name(dep))
                    .flatten()
                    .map(|name| (name, DependencyKind::Override))
            }),
        // `pnpm.overrides`, and npm's nested form where an override is scoped to the
        // parents that pull the package in, to any depth: `overrides.parent.child`.
        [outer, inner, dep] if outer == "pnpm" && inner == "overrides" => {
            override_name(dep).map(|name| (name, DependencyKind::Override))
        }
        // Inside that nested form, `"."` is the parent's *own* pin:
        // `{"foo": {".": "1.2.3", "bar": "^2"}}` forces `foo` to `1.2.3`. It names the
        // parent, so it resolves through the parent's key, and a parent key that names no
        // package (`"*"`, `"."`) drops it rather than inventing one.
        [section, .., parent, dep] if is_override_section(section) => {
            let key = if dep == "." { parent } else { dep };
            override_name(key).map(|name| (name, DependencyKind::Override))
        }
        _ => None,
    }
}

/// Whether `section` is one of the maps that force a version onto the resolved tree.
fn is_override_section(section: &str) -> bool {
    matches!(section, "overrides" | "resolutions")
}

/// The package an override key names.
///
/// Yarn `resolutions` keys carry a path (`parent/child`, `**/lodash`). npm's nested form
/// uses `"."` to mean "the parent entry itself"; on its own the key names nothing, so
/// this declines it, and [`dependency_key`] resolves a nested `"."` through the parent's
/// key instead.
///
/// pnpm scopes an override to the parent that pulls the package in by joining the two
/// with `>`: `"foo@2>bar"` forces a version onto **bar**, not onto `foo`. The overridden
/// package is therefore the *last* `>`-separated segment; reading the first named an
/// unrelated package, which `--fix` then rewrote the pin to that package's latest
/// version.
///
/// Both pnpm and Yarn also allow a **range** in the key, and a range can contain `>`
/// (`"lodash@>=1.0.0"`). Splitting on every `>` read that comparator as a parent
/// separator and renamed the package to a fragment of its own range — `=1.0.0` — so the
/// split is bounded by [`is_parent_separator`].
fn override_name(key: &str) -> Option<&str> {
    if key == "." {
        return None;
    }
    let key = key.trim();
    // The parent selectors in front of the last *separating* `>` scope the override;
    // only the segment after it names the package being overridden.
    let key = match key
        .char_indices()
        .rfind(|&(at, c)| c == '>' && is_parent_separator(key, at))
    {
        Some((at, _)) => key[at + 1..].trim(),
        None => key,
    };
    // Segment first, then strip the version. Doing it the other way round cut `**/@scope/pkg`
    // at the scope's own `@`, because that `@` is not at the start of the *key*.
    //
    // The package is the last segment — or the last *two* when the one before it is a
    // scope, because `@scope/pkg` is one name that happens to contain a slash.
    let mut start = key.rfind('/').map_or(0, |slash| slash + 1);
    if start > 0 {
        let head = &key[..start - 1];
        if let Some(prev) = head.rfind('/') {
            if key[prev + 1..].starts_with('@') {
                start = prev + 1;
            }
        } else if head.starts_with('@') {
            start = 0;
        }
    }
    let name = &key[start..];
    // A trailing `@version` selects a range, not part of the name. A *leading* `@` is the
    // scope, so the offset has to be past the start.
    let name = match name.rfind('@') {
        Some(at) if at > 0 => &name[..at],
        _ => name,
    };
    (!name.is_empty() && name != "*" && name != "**").then_some(name)
}

/// Whether the `>` at byte offset `at` joins a parent selector to the package it scopes,
/// rather than being a comparator inside a version range.
///
/// A comparator **opens** a clause, so it follows what can open one: the `@` that
/// introduces the range, a clause delimiter, or another operator character (`>=`, `||>`).
/// A separator follows the end of a name or of a version, which none of those can be.
/// That is the whole distinction between `"lodash@>=1.0.0"` (one package, a range) and
/// `"quux@1>bar"` (a parent and the package it scopes).
fn is_parent_separator(key: &str, at: usize) -> bool {
    let Some(prev) = key[..at].chars().next_back() else {
        // A leading `>` opens a range that names no parent at all.
        return false;
    };
    !prev.is_whitespace()
        && !matches!(
            prev,
            '@' | ',' | '|' | '(' | '[' | '<' | '>' | '=' | '!' | '~' | '^'
        )
}

/// An npm override value that references one of this manifest's own direct
/// dependencies rather than stating a range.
///
/// `{"dependencies": {"semver": "^7.5.0"}, "overrides": {"semver": "$semver"}}` is
/// npm's documented way to say "force the version I already depend on". It is not a
/// constraint, and handing it to the version checker produced
/// `unparseable constraint: unexpected character '$'` on a perfectly valid manifest —
/// the same shape `csproj.rs` already declines to read as a version in `$(MSBuildProp)`.
///
/// Returns the referenced package name, or `None` when the value is a reference that
/// names nothing usable — a bare `"$"`, or `"$a b"`. Those are still references and are
/// still not constraints: handing them to the checker produced the same
/// `unparseable constraint: unexpected character '$'` hard failure, so
/// [`build_item`] routes every `$`-prefixed override value that does not resolve to
/// [`PackageSource::Unresolved`], exactly as a `$name` naming an undeclared dependency
/// already was.
fn override_reference(value: &str) -> Option<&str> {
    let name = value.strip_prefix('$')?;
    (!name.is_empty() && !name.contains(char::is_whitespace)).then_some(name)
}

/// Build an [`Item`] for one dependency entry, resolving aliases and recording the
/// version sub-span for `--fix`.
fn build_item(
    key: &str,
    kind: DependencyKind,
    entry: &JsonStringValue,
    starts: &[usize],
    declared: &HashMap<&str, &str>,
) -> Item {
    // Every `$`-prefixed override value is a reference, including the ones that name
    // nothing (`"$"`, `"$a b"`). Guarding on a *well-formed* reference let those two fall
    // through to the checker as literal constraints and hard-fail on the `$`.
    if kind == DependencyKind::Override && entry.value.starts_with('$') {
        // Resolved, the reference *is* the referenced dependency's constraint, so the
        // entry is checked against exactly the version the manifest forces. Unresolved,
        // the manifest names a dependency it does not declare: real package, unreadable
        // version, and nothing to ask a registry for.
        return match override_reference(&entry.value).and_then(|r| declared.get(r)) {
            // `declared` holds the referenced entry's *raw* manifest value, which is the
            // whole of what `package.json` allows a dependency to be — an `npm:`/`jsr:`
            // alias, a `workspace:`/`file:`/`catalog:` spec, a git or tarball URL — and
            // not merely a registry range. Reading it as one hardcoded
            // `PackageSource::Registry` constraint sent `"my-lib": "workspace:*"` to npm
            // as the literal range `workspace:*`; resolving it here is the same
            // resolution the referenced entry itself gets, so the two agree.
            Some(constraint) => match resolve(key, constraint) {
                Resolved::Skip(source) => skip_item(key, source, kind),
                Resolved::Dep {
                    name,
                    constraint,
                    source,
                    ..
                } => {
                    let (line, col) = offset_to_line_col(starts, entry.content_start);
                    Item {
                        alias: (name != key).then(|| key.to_owned()),
                        name,
                        version_constraint: constraint,
                        source,
                        // The span holds `$semver`, not the constraint being checked, so
                        // it reports its position and declines its width — the same way
                        // an escaped value does — and no rewriter can splice a version
                        // over the reference. `version_offset` is deliberately dropped
                        // with it: it indexes the *referent's* value, which is not the
                        // text at this position at all.
                        version_line: line,
                        version_col_start: col,
                        version_col_end: col,
                        registry: None,
                        locked_version: None,
                        kind,
                    }
                }
            },
            None => skip_item(key, PackageSource::Unresolved, kind),
        };
    }
    let value = &entry.value;
    match resolve(key, value) {
        Resolved::Skip(source) => skip_item(key, source, kind),
        Resolved::Dep {
            name,
            constraint,
            source,
            version_offset,
        } => {
            // `version_offset` indexes the *decoded* value. That only lands on the right
            // source byte while the two are identical. An escaped string is anchored at
            // its own first content byte instead — a source offset, so always a
            // character boundary a consumer can slice at — and declines the span rather
            // than handing `--fix` a drifted offset, or a consumer one mid-UTF-8.
            let (line, col_start, col_end) = if entry.escaped {
                let (line, col) = offset_to_line_col(starts, entry.content_start);
                (line, col, col)
            } else {
                let global_start = entry.content_start + version_offset;
                let (line, col) = offset_to_line_col(starts, global_start);
                (
                    line,
                    col,
                    col + entry.content_end.saturating_sub(global_start),
                )
            };
            Item {
                alias: (name != key).then(|| key.to_owned()),
                name,
                version_constraint: constraint,
                source,
                version_line: line,
                version_col_start: col_start,
                version_col_end: col_end,
                registry: None,
                locked_version: None,
                kind,
            }
        }
    }
}

/// The outcome of resolving a `package.json` version spec.
enum Resolved {
    /// A checkable dependency. `version_offset` is the byte offset of the version
    /// within the *value* (non-zero for `npm:`/`jsr:` aliases).
    Dep {
        name: String,
        constraint: String,
        source: PackageSource,
        version_offset: usize,
    },
    /// A non-registry spec (path/link/workspace/catalog/git/url): skipped.
    Skip(PackageSource),
}

/// Local/workspace spec prefixes that are not version-checked.
///
/// Yarn's `patch:` protocol — which `yarn patch-commit` writes into `resolutions` —
/// and its `exec:` protocol name a package built from files in the repository, and
/// npm reads a value that opens like a path (`./sub`, `../lib`, `/abs`, `~/pkg`) as a
/// folder dependency.
const LOCAL_PREFIXES: &[&str] = &[
    "file:",
    "link:",
    "workspace:",
    "portal:",
    "patch:",
    "exec:",
    "./",
    "../",
    "/",
    "~/",
];
/// Git/URL spec prefixes that are not version-checked.
const GIT_PREFIXES: &[&str] = &[
    "git+",
    "git:",
    "github:",
    "gitlab:",
    "bitbucket:",
    "gist:",
    "http://",
    "https://",
];

/// npm's GitHub shorthand, `user/repo` optionally followed by `#ref`.
///
/// No semver range contains a `/`, and a value cannot start with a scope's `@`, so a
/// slash in the part before any `#` is a repository path rather than a range.
fn is_github_shorthand(value: &str) -> bool {
    let repo = value.split('#').next().unwrap_or(value);
    !value.starts_with('@')
        && !repo.contains(char::is_whitespace)
        && repo
            .split_once('/')
            .is_some_and(|(user, name)| !user.is_empty() && !name.is_empty())
}

/// Resolve a `package.json` dependency `value` (`convertAliasToPackageName`).
fn resolve(key: &str, value: &str) -> Resolved {
    if let Some(rest) = value.strip_prefix("npm:") {
        let (name, constraint, offset) = split_alias(key, rest, "npm:".len());
        return Resolved::Dep {
            name,
            constraint,
            source: PackageSource::Registry,
            version_offset: offset,
        };
    }
    if let Some(rest) = value.strip_prefix("jsr:") {
        let (name, constraint, offset) = split_alias(key, rest, "jsr:".len());
        return Resolved::Dep {
            name,
            constraint,
            source: PackageSource::Jsr,
            version_offset: offset,
        };
    }
    if LOCAL_PREFIXES.iter().any(|p| value.starts_with(p)) {
        return Resolved::Skip(PackageSource::Local);
    }
    if GIT_PREFIXES.iter().any(|p| value.starts_with(p)) || is_github_shorthand(value) {
        return Resolved::Skip(PackageSource::Git);
    }
    // pnpm's `"-"` override value removes the package from the tree. It forces no
    // version, so there is no range to check; it is reported, not evaluated.
    if value.trim() == "-" {
        return Resolved::Skip(PackageSource::Unresolved);
    }
    Resolved::Dep {
        name: key.to_string(),
        constraint: value.to_string(),
        source: PackageSource::Registry,
        version_offset: 0,
    }
}

/// Split an aliased spec `name@version` (after the `npm:`/`jsr:` prefix), where
/// `name` may be scoped (`@scope/name`). Returns the name, the version, and the
/// version's byte offset within the *full* value (`prefix_len` accounts for the
/// stripped `npm:`/`jsr:`).
///
/// pnpm also takes a range alone, `npm:^1.2.3`, for the package `key` already names.
fn split_alias(key: &str, rest: &str, prefix_len: usize) -> (String, String, usize) {
    if crate::semver::npm::Range::parse(rest).is_some() {
        return (key.to_owned(), rest.to_owned(), prefix_len);
    }
    match rest.rfind('@') {
        Some(at) if at > 0 => (
            rest[..at].to_string(),
            rest[at + 1..].to_string(),
            prefix_len + at + 1,
        ),
        _ => (rest.to_string(), String::new(), prefix_len + rest.len()),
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
        PackageJsonParser.parse(content).unwrap()
    }

    fn find<'a>(m: &'a ParsedManifest, name: &str) -> &'a Item {
        m.items
            .iter()
            .find(|i| i.name == name)
            .unwrap_or_else(|| panic!("missing {name}"))
    }

    fn sliced<'a>(content: &'a str, item: &Item) -> &'a str {
        let line = content.lines().nth(item.version_line).unwrap();
        &line[item.version_col_start..item.version_col_end]
    }

    #[test]
    fn parses_sections_and_records_positions() {
        let content = r#"{
  "dependencies": {
    "react": "^18.2.0",
    "lodash": "4.17.21"
  },
  "devDependencies": {
    "typescript": "~5.4.0"
  }
}"#;
        let m = parse(content);
        let react = find(&m, "react");
        assert_eq!(react.version_constraint, "^18.2.0");
        assert_eq!(sliced(content, react), "^18.2.0");
        assert_eq!(react.source, PackageSource::Registry);
        assert_eq!(sliced(content, find(&m, "typescript")), "~5.4.0");
    }

    #[test]
    fn resolves_npm_and_jsr_aliases_with_version_span() {
        let content = r#"{
  "dependencies": {
    "my-left-pad": "npm:left-pad@1.3.0",
    "path": "jsr:@std/path@^1.0.0"
  }
}"#;
        let m = parse(content);
        let lp = find(&m, "left-pad");
        assert_eq!(lp.version_constraint, "1.3.0");
        assert_eq!(lp.source, PackageSource::Registry);
        assert_eq!(sliced(content, lp), "1.3.0"); // only the version, not the alias

        let p = find(&m, "@std/path");
        assert_eq!(p.version_constraint, "^1.0.0");
        assert_eq!(p.source, PackageSource::Jsr);
        assert_eq!(sliced(content, p), "^1.0.0");
    }

    #[test]
    fn classifies_local_and_git_specs() {
        let content = r#"{
  "dependencies": {
    "linked": "link:../linked",
    "wsdep": "workspace:*",
    "fromgit": "git+https://example.com/x.git",
    "catdep": "catalog:"
  }
}"#;
        let m = parse(content);
        assert_eq!(find(&m, "linked").source, PackageSource::Local);
        assert_eq!(find(&m, "wsdep").source, PackageSource::Local);
        assert_eq!(find(&m, "fromgit").source, PackageSource::Git);
        assert_eq!(find(&m, "catdep").source, PackageSource::Inherited);
        assert!(!find(&m, "linked").is_checkable());
    }

    /// Values `package.json` accepts that are not registry ranges: a Yarn `patch:`
    /// resolution (what `yarn patch-commit` writes), npm's GitHub shorthand, a folder
    /// path, and pnpm's `"-"` removal. Each reached the checker as a constraint and
    /// failed the run as an unparseable one.
    #[test]
    fn non_registry_values_are_never_handed_to_the_checker_as_ranges() {
        let content = r#"{
  "dependencies": {
    "gh": "expressjs/express#v4.18.2",
    "ghbare": "user/repo",
    "folder": "./packages/sub"
  },
  "resolutions": {
    "lodash": "patch:lodash@npm%3A4.17.21#./.yarn/patches/lodash.patch"
  },
  "pnpm": {
    "overrides": {
      "removed": "-"
    }
  }
}"#;
        let m = parse(content);
        assert_eq!(find(&m, "gh").source, PackageSource::Git);
        assert_eq!(find(&m, "ghbare").source, PackageSource::Git);
        assert_eq!(find(&m, "folder").source, PackageSource::Local);
        assert_eq!(find(&m, "lodash").source, PackageSource::Local);
        assert_eq!(find(&m, "removed").source, PackageSource::Unresolved);
        for item in &m.items {
            assert!(!item.is_checkable(), "{} is checkable", item.name);
            assert!(item.version_constraint.is_empty(), "{}", item.name);
        }
        // A scoped name is not a shorthand, and a range never contains a slash.
        assert!(!is_github_shorthand("@scope/pkg"));
        assert!(!is_github_shorthand("^1.2.3 || ~2.0"));
    }

    #[test]
    fn section_determines_dependency_kind() {
        let content = r#"{
  "dependencies": { "react": "^18.0.0" },
  "devDependencies": { "vitest": "^1.0.0" },
  "peerDependencies": { "react-dom": "^18.0.0" },
  "optionalDependencies": { "fsevents": "^2.3.0" },
  "catalog": { "lodash": "^4.17.21" }
}"#;
        let m = parse(content);
        assert_eq!(find(&m, "react").kind, DependencyKind::Normal);
        assert_eq!(find(&m, "vitest").kind, DependencyKind::Dev);
        assert_eq!(find(&m, "react-dom").kind, DependencyKind::Peer);
        assert_eq!(find(&m, "fsevents").kind, DependencyKind::Optional);
        assert_eq!(find(&m, "lodash").kind, DependencyKind::Workspace);
    }

    #[test]
    fn parses_pnpm_catalogs_in_package_json() {
        let content = r#"{
  "catalog": { "react": "^18.0.0" },
  "catalogs": { "legacy": { "react": "^17.0.0" } }
}"#;
        let m = parse(content);
        // Both catalog and catalogs.legacy define `react`.
        let reacts: Vec<&str> = m
            .items
            .iter()
            .filter(|i| i.name == "react")
            .map(|i| i.version_constraint.as_str())
            .collect();
        assert!(reacts.contains(&"^18.0.0"));
        assert!(reacts.contains(&"^17.0.0"));
    }

    /// `overrides` and `resolutions` are how a vulnerable transitive dependency is
    /// pinned to a patched version. Not reading them meant the pin was invisible, so a
    /// stale one could never be reported.
    #[test]
    fn overrides_and_resolutions_are_collected() {
        let content = r#"{
          "dependencies": { "express": "^4.0.0" },
          "overrides": { "minimist": "1.2.6" },
          "resolutions": { "lodash": "4.17.21", "parent/debug": "4.3.4" },
          "pnpm": { "overrides": { "glob-parent": ">=5.1.2" } }
        }"#;
        let m = PackageJsonParser.parse(content).expect("valid JSON");
        let by_name = |n: &str| m.items.iter().find(|i| i.name == n).cloned();

        for name in ["minimist", "lodash", "debug", "glob-parent"] {
            let it = by_name(name).unwrap_or_else(|| panic!("{name} missing"));
            assert_eq!(it.kind, DependencyKind::Override, "{name}");
        }
        assert_eq!(by_name("minimist").unwrap().version_constraint, "1.2.6");
        assert_eq!(by_name("express").unwrap().kind, DependencyKind::Normal);
    }

    /// npm's nested form scopes an override to the parent that pulls the package in, and
    /// spells "the parent itself" as `"."` — a pin on the parent, which is reported under
    /// the parent's name rather than dropped.
    #[test]
    fn nested_override_keys_resolve_to_the_package_they_name() {
        let content = r#"{"overrides":{"foo":{".":"1.2.3","bar":"^2"}}}"#;
        let m = PackageJsonParser.parse(content).expect("valid JSON");
        let names: Vec<&str> = m.items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names.len(), 2, "got {names:?}");
        assert!(!names.contains(&"."), "got {names:?}");
        let foo = find(&m, "foo");
        assert_eq!(foo.kind, DependencyKind::Override);
        assert_eq!(foo.version_constraint, "1.2.3");
        let bar = find(&m, "bar");
        assert_eq!(bar.kind, DependencyKind::Override);
        assert_eq!(bar.version_constraint, "^2");
    }

    /// A nested `"."` takes its name from the parent key, so a parent spelled with a
    /// version selector resolves to the bare package, and a parent that names no package
    /// drops the pin instead of reporting a nameless item.
    #[test]
    fn a_nested_dot_resolves_through_its_parent_key() {
        let content = r#"{"overrides":{"foo@^1":{".":"1.2.3"},"*":{".":"9.9.9"}}}"#;
        let m = PackageJsonParser.parse(content).expect("valid JSON");
        let names: Vec<&str> = m.items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, ["foo"]);
        assert_eq!(find(&m, "foo").version_constraint, "1.2.3");
    }

    #[test]
    fn resolution_key_paths_and_globs_name_the_last_segment() {
        assert_eq!(override_name("parent/child"), Some("child"));
        assert_eq!(override_name("**/lodash"), Some("lodash"));
        assert_eq!(override_name("@scope/pkg"), Some("@scope/pkg"));
        assert_eq!(override_name("lodash@^4"), Some("lodash"));
        assert_eq!(override_name("**/@scope/pkg"), Some("@scope/pkg"));
        assert_eq!(override_name("parent/@scope/pkg"), Some("@scope/pkg"));
        assert_eq!(override_name("@scope/pkg@^1"), Some("@scope/pkg"));
        assert_eq!(override_name("."), None);
    }

    /// npm's documented `$name` override value means "use the version of my own direct
    /// dependency", not a version range. It reached the version checker verbatim and
    /// came back `unparseable constraint: unexpected character '$'` — a hard error on a
    /// valid manifest.
    #[test]
    fn a_dollar_override_resolves_to_the_dependency_it_names() {
        let content = r#"{
  "dependencies": { "semver": "^7.5.0" },
  "overrides": { "semver": "$semver" }
}"#;
        let m = parse(content);
        let overridden = m
            .items
            .iter()
            .find(|i| i.kind == DependencyKind::Override)
            .expect("an override item");
        assert_eq!(overridden.name, "semver");
        assert_eq!(overridden.version_constraint, "^7.5.0");
        assert_eq!(overridden.source, PackageSource::Registry);
        // The recorded span holds `$semver`, not the constraint, so it must not be
        // offered to `--fix` as a place to write a version.
        assert!(!overridden.is_rewritable());
    }

    /// A referent is whatever `package.json` lets a dependency be, not necessarily a
    /// registry range.
    ///
    /// The reference resolved to the referent's **raw** manifest value under a hardcoded
    /// `PackageSource::Registry`, so an ordinary pnpm/npm workspace shape —
    /// `{"dependencies":{"my-lib":"workspace:*"},"overrides":{"my-lib":"$my-lib"}}` —
    /// produced a checkable dependency whose constraint was the literal string
    /// `workspace:*`, which npm was asked about and `VersionReq` could not read. An
    /// aliased referent was checked under the wrong name, and a `jsr:` referent was
    /// fetched from the wrong registry.
    #[test]
    fn a_dollar_override_resolves_its_referent_the_same_way_the_referent_is_resolved() {
        let content = r#"{
  "dependencies": {
    "my-lib": "workspace:*",
    "local": "file:../local",
    "forked": "github:org/repo#v1",
    "lodash": "npm:lodash-es@^4.17.21",
    "path": "jsr:@std/path@^1.0.0"
  },
  "overrides": {
    "my-lib": "$my-lib",
    "local": "$local",
    "forked": "$forked",
    "lodash": "$lodash",
    "path": "$path"
  }
}"#;
        let m = parse(content);
        let overrides: Vec<&Item> = m
            .items
            .iter()
            .filter(|i| i.kind == DependencyKind::Override)
            .collect();
        assert_eq!(overrides.len(), 5);
        let by_source = |source: PackageSource| -> Vec<&Item> {
            overrides
                .iter()
                .copied()
                .filter(|i| i.source == source)
                .collect()
        };
        // A workspace, file, or git referent is not a registry dependency at either
        // spelling, so the override is skipped exactly as the referent is.
        assert_eq!(by_source(PackageSource::Local).len(), 2);
        assert_eq!(by_source(PackageSource::Git).len(), 1);
        for item in by_source(PackageSource::Local)
            .into_iter()
            .chain(by_source(PackageSource::Git))
        {
            assert!(!item.is_checkable(), "{} was sent to a registry", item.name);
        }
        // An alias names the package actually published, under the registry that
        // publishes it.
        let aliased = by_source(PackageSource::Registry);
        assert_eq!(aliased.len(), 1);
        assert_eq!(aliased[0].name, "lodash-es");
        assert_eq!(aliased[0].version_constraint, "^4.17.21");
        let jsr = by_source(PackageSource::Jsr);
        assert_eq!(jsr.len(), 1);
        assert_eq!(jsr[0].name, "@std/path");
        assert_eq!(jsr[0].version_constraint, "^1.0.0");
        // Whatever it resolved to, the span still holds `$name` and declines its width.
        for item in &overrides {
            assert!(!item.is_rewritable(), "{}", item.name);
        }
    }

    /// A reference to something the manifest never declares is unresolvable, not a
    /// parse error: the package is real, its intended version simply cannot be read.
    #[test]
    fn a_dollar_override_naming_nothing_declared_is_unresolvable() {
        let content = r#"{ "overrides": { "semver": "$semver" } }"#;
        let m = parse(content);
        let overridden = m.items.first().expect("an override item");
        assert_eq!(overridden.name, "semver");
        assert_eq!(overridden.source, PackageSource::Unresolved);
        assert!(!overridden.is_checkable());
    }

    /// The reference form is npm's, and only inside an override map. A `$` elsewhere is
    /// left exactly as it was read.
    #[test]
    fn a_dollar_is_only_a_reference_inside_an_override() {
        assert_eq!(override_reference("$semver"), Some("semver"));
        assert_eq!(override_reference("$@scope/pkg"), Some("@scope/pkg"));
        assert_eq!(override_reference("$"), None);
        assert_eq!(override_reference("^7.5.0"), None);

        let content = r#"{ "dependencies": { "weird": "$semver" } }"#;
        let m = parse(content);
        assert_eq!(find(&m, "weird").version_constraint, "$semver");
    }

    /// A reference that names nothing usable is still a reference. `"$"` and `"$a b"`
    /// failed the well-formedness guard and fell through to the checker as literal
    /// constraints, which hard-failed on the `$` — the exact failure the reference form
    /// exists to prevent.
    #[test]
    fn a_reference_naming_nothing_is_unresolved_rather_than_a_constraint() {
        let content = r#"{ "overrides": { "minimist": "$", "foo": "$a b", "bar": "$nope" } }"#;
        let m = parse(content);
        for name in ["minimist", "foo", "bar"] {
            let item = find(&m, name);
            assert_eq!(item.source, PackageSource::Unresolved, "{name}");
            assert!(
                item.version_constraint.is_empty(),
                "{name} kept `{}` as a constraint",
                item.version_constraint
            );
            assert!(!item.is_checkable(), "{name} was sent to a registry");
        }
    }

    /// A pnpm override key scoped to a parent (`foo@2>bar`) pins **bar**. Reading the
    /// first segment named `foo`, so the entry was checked against an unrelated
    /// package's version list — and `fix --all` would then have rewritten a pin on `bar`
    /// to whatever `foo`'s newest release happened to be.
    #[test]
    fn a_scoped_override_key_names_the_package_after_the_last_arrow() {
        assert_eq!(override_name("foo@2>bar"), Some("bar"));
        assert_eq!(override_name("foo>bar"), Some("bar"));
        assert_eq!(override_name("a>b>c"), Some("c"));
        assert_eq!(
            override_name("@scope/pkg@1>@scope/other"),
            Some("@scope/other")
        );
        assert_eq!(override_name("foo"), Some("foo"));
    }

    /// The same key read end to end through the parser, so the defect is falsified where
    /// it was observed rather than only at the helper.
    #[test]
    fn a_scoped_pnpm_override_is_checked_as_the_package_it_pins() {
        let content = r#"{ "pnpm": { "overrides": { "foo@2>bar": "3.0.0" } } }"#;
        let m = parse(content);
        let names: Vec<&str> = m.items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, vec!["bar"], "got {names:?}");
        assert_eq!(find(&m, "bar").kind, DependencyKind::Override);
    }

    /// pnpm and Yarn both allow a range in the override key, and a range contains `>`.
    /// Splitting on every `>` cut the key inside its own range: `lodash@>=1.0.0` was
    /// read as a package called `=1.0.0`, which no registry has, so the entry reported
    /// as a 404 — and once a 404 stopped failing the gate, silently.
    #[test]
    fn a_range_in_an_override_key_is_not_a_parent_separator() {
        assert_eq!(override_name("lodash@>=1.0.0"), Some("lodash"));
        assert_eq!(override_name("foo>bar@>=1"), Some("bar"));
        assert_eq!(override_name("foo@>1.0.0"), Some("foo"));
        assert_eq!(override_name("a@>b"), Some("a"));
        assert_eq!(override_name("lodash@>=1.0.0,>=1.1"), Some("lodash"));
        assert_eq!(override_name("@scope/pkg@>=1.0.0"), Some("@scope/pkg"));
        assert_eq!(override_name("**/lodash@>=1.0.0"), Some("lodash"));
        // A separator still separates when a range sits on either side of it.
        assert_eq!(override_name("quux@1>bar@^2.1.0"), Some("bar"));
        assert_eq!(override_name("foo@>=1.0.0>bar"), Some("bar"));
        assert_eq!(
            override_name("@scope/pkg@1>@scope/other"),
            Some("@scope/other")
        );
    }

    /// The whole reported key list, read through the parser: every one of these named a
    /// fragment of its own range before, so the manifest was checked against four
    /// packages that do not exist.
    #[test]
    fn override_keys_carrying_ranges_name_their_own_packages() {
        let content = r#"{ "overrides": {
            "lodash@>=1.0.0": "4.17.21",
            "foo>bar@>=1": "2.0.0",
            "foo@>1.0.0": "1.0.0",
            "a@>b": "1.0.0",
            "quux@1>baz@^2.1.0": "2.0.0"
        } }"#;
        let m = parse(content);
        let names: Vec<&str> = m.items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(
            names,
            vec!["lodash", "bar", "foo", "a", "baz"],
            "got {names:?}"
        );
    }

    /// An escaped value's version offset indexes the decoded text, so it used to land
    /// on a source byte that was not where the version is — here the second byte of
    /// `é`, where slicing the line panics. It is anchored at the value's own first
    /// source byte instead, with the span withheld.
    #[test]
    fn an_escaped_values_span_is_a_sliceable_source_position() {
        // `A` arrives as a six-byte escape, built at run time so nothing decodes it
        // ahead of the scanner. Decoded, `^1` sits at byte 11 of the value, and byte 11
        // of the raw source is the middle of `é`.
        let content = format!(
            r#"{{"dependencies": {{"x": "npm:{}u0041ébcd@^1"}}}}"#,
            char::from(92u8)
        );
        let m = parse(&content);
        let item = find(&m, "Aébcd");
        assert_eq!(item.version_constraint, "^1");
        assert_eq!(item.version_col_start, item.version_col_end);
        assert!(!item.is_rewritable());
        assert_eq!(sliced(&content, item), "");
        let line = content.lines().nth(item.version_line).unwrap();
        assert!(line[item.version_col_start..].starts_with("npm:"));
    }

    #[test]
    fn half_a_file_is_an_error_and_a_byte_order_mark_is_not() {
        for content in [
            "",
            "[]",
            "{\"dependencies\":{\"a\":\"1\"}",
            "{\"dependencies\":{\"a\":\"1\"}} }",
            "{\"dependencies\":{<<<<<<< HEAD\n\"a\":\"1\"}}",
            "{\"dependencies\":{\"a\":\"1\"}} /* never closed",
        ] {
            assert!(PackageJsonParser.parse(content).is_err(), "{content}");
        }
        let content = "\u{feff}{\"dependencies\":{\"a\":\"1.2.3\"}}";
        let item = &parse(content).items[0];
        assert_eq!(
            &content[item.version_col_start..item.version_col_end],
            "1.2.3"
        );
    }

    #[test]
    fn an_alias_may_leave_the_name_out() {
        let m = parse(
            r#"{"dependencies":{"a":"npm:^1.2.0","@s/b":"jsr:2","c":"npm:d@1","e":"npm:f"}}"#,
        );
        let read: Vec<_> = m
            .items
            .iter()
            .map(|i| (i.name.as_str(), i.version_constraint.as_str(), i.source))
            .collect();
        assert_eq!(
            read,
            [
                ("a", "^1.2.0", PackageSource::Registry),
                ("@s/b", "2", PackageSource::Jsr),
                ("d", "1", PackageSource::Registry),
                ("f", "", PackageSource::Registry),
            ]
        );
    }

    #[test]
    fn an_override_is_found_at_any_depth() {
        let m = parse(r#"{"overrides":{"a":{"b":{"c":"1.0.0",".":"2.0.0"}}}}"#);
        let names: Vec<_> = m.items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, ["c", "b"]);
    }

    #[test]
    fn a_catalog_states_the_version_its_packages_take() {
        let root = "{\"workspaces\":{\"catalog\":{\"react\":\"^18.0.0\"},\"catalogs\":{\"old\":{\"vue\":\"npm:@vue/compat@^3.0.0\"}}}}";
        assert_eq!(parse(root).items.len(), 2);
        let catalogs = Catalogs::parse(ManifestKind::PackageJson, root).unwrap();
        let member =
            r#"{"dependencies":{"react":"catalog:","vue":"catalog:old","lost":"catalog:old"}}"#;
        let m = parse_with_catalogs(member, &catalogs).unwrap();
        let read: Vec<_> = m
            .items
            .iter()
            .map(|i| {
                (
                    i.name.as_str(),
                    i.version_constraint.as_str(),
                    i.is_checkable(),
                )
            })
            .collect();
        assert_eq!(
            read,
            [
                ("react", "^18.0.0", true),
                ("@vue/compat", "^3.0.0", true),
                ("lost", "", false),
            ]
        );
        assert!(m.items.iter().all(|i| !i.is_rewritable()));
    }
}
