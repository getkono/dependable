//! Parser for a Gradle version catalog (`gradle/libs.versions.toml`).
//!
//! A catalog is the one part of a Gradle build that is data rather than program: it
//! is TOML with explicit version literals, so it parses without executing anything
//! and every version has a byte span to rewrite. The build scripts that consume it
//! are out of reach by construction — see [`ManifestKind::unreadable_manifests`],
//! which is how a project whose dependencies live in `build.gradle.kts` is told that
//! they were not read rather than reported as none.
//!
//! Only `[versions]` and `[libraries]` become dependencies. `[bundles]` names groups
//! of libraries already declared here, and `[plugins]` resolves against the Gradle
//! Plugin Portal rather than a Maven repository — but a plugin's `version.ref` is
//! still *counted*, because it is one more thing a `[versions]` line governs and so
//! one more reason that line is not any single library's to rewrite.
//!
//! A `[libraries]` entry is reported as a [`DependencyKind::Normal`] dependency and
//! not as a central [`DependencyKind::Workspace`] declaration, which is what its
//! shape would otherwise suggest — a build script opts into it by alias, the way a
//! `csproj` opts into a `Directory.Packages.props` version. The difference is that
//! the opting-in half is readable there and unreadable here, so treating a catalog
//! entry as a declaration nothing has been shown to depend on would report every
//! Gradle project as depending on nothing at all.
//!
//! The exception is a `strictly` rich version, which is reported as
//! [`DependencyKind::Override`]: Gradle forces it onto the whole resolved graph, so
//! it is a forced version in the same sense as an npm `overrides` entry, and `fix`
//! leaves it alone unless `--overrides` asks for it. So is a version string carrying
//! Gradle's `!!` strict shorthand (`"5.10.0!!"`), which means the same thing.
//! `require` and `prefer` are not forced and stay `Normal`.
//!
//! # `version.ref`
//!
//! A library may name a version instead of stating one:
//!
//! ```toml
//! [versions]
//! kotlin = "1.9.24"
//!
//! [libraries]
//! kotlin-stdlib = { module = "org.jetbrains.kotlin:kotlin-stdlib", version.ref = "kotlin" }
//! ```
//!
//! That is structurally a Cargo member's `serde.workspace = true`, but it resolves
//! **within this file**, so it is resolved here rather than by
//! [`resolve_workspace_inheritance`](crate::resolve_workspace_inheritance) — which
//! matches a member to a root declaration *by name*, and an alias (`kotlin`) is not
//! the name of a package (`org.jetbrains.kotlin:kotlin-stdlib`).
//!
//! Because the `[versions]` literal is in this same file, a library that is the
//! **only** user of its alias also carries that literal's span, so `--fix` rewrites
//! the `[versions]` line — the line that governs it. An alias used more than once —
//! by another library, or by a plugin — carries no span on any of them: one line
//! cannot be rewritten to two different versions, and the same reasoning is why a
//! Cargo member is never rewritten in place either. Such a library is
//! [`PackageSource::Inherited`]: checked and scanned for advisories, never written
//! to.

use std::collections::HashMap;
use std::ops::Range;

use toml_edit::{ImDocument, Item as TomlItem, TableLike};

use super::Parser;
use super::position::{line_starts, offset_to_line_col};
use crate::error::ParseError;
use crate::item::{DependencyKind, Item, PackageSource};
use crate::manifest::{ManifestKind, ParsedManifest};

/// Parses `gradle/libs.versions.toml`.
pub struct GradleCatalogParser;

/// A version literal and where it is written, before it is known whether the
/// library that uses it may rewrite it.
struct Located {
    value: String,
    span: Range<usize>,
    /// What the literal's key or spelling makes it: [`DependencyKind::Override`]
    /// for a `strictly` version or its `!!` shorthand, [`DependencyKind::Normal`]
    /// for everything else.
    kind: DependencyKind,
}

/// One library entry, read but not yet resolved.
struct Declared {
    /// The Maven coordinate, `groupId:artifactId`.
    name: String,
    /// The version stated here, with its own span.
    version: Option<Located>,
    /// The `[versions]` alias this entry defers to.
    reference: Option<String>,
}

impl Parser for GradleCatalogParser {
    fn parse(&self, content: &str) -> Result<ParsedManifest, ParseError> {
        let doc = ImDocument::parse(content.to_owned())?;
        let root = doc.as_table();
        let starts = line_starts(content);

        let versions = read_versions(root);
        let declared = read_libraries(root);

        // An alias used by exactly one thing in the whole document is that one
        // thing's own line to fix. Counted over the document and not over
        // `declared`, because `[plugins]` reference `[versions]` too and are not
        // in it — see `count_version_refs`.
        let mut uses: HashMap<String, usize> = HashMap::new();
        count_version_refs(root, &mut uses);

        let mut items = Vec::new();
        for entry in &declared {
            let item = match (&entry.version, &entry.reference) {
                (Some(version), _) => positioned(&entry.name, version, &starts),
                (None, Some(alias)) => {
                    let Some(target) = versions.get(alias.as_str()) else {
                        // The alias names nothing: the catalog states no version, so
                        // there is nothing to ask a registry for.
                        continue;
                    };
                    if uses.get(alias.as_str()).copied() == Some(1) {
                        positioned(&entry.name, target, &starts)
                    } else {
                        inherited(&entry.name, target)
                    }
                }
                // A version supplied by a platform/BOM rather than by the catalog.
                (None, None) => continue,
            };
            items.push(item);
        }

        Ok(ParsedManifest {
            kind: ManifestKind::GradleVersionCatalog,
            items,
            alternate_registries: Vec::new(),
            notices: Vec::new(),
        })
    }
}

/// Read `[versions]` into alias → literal.
fn read_versions(root: &dyn TableLike) -> HashMap<String, Located> {
    let mut out = HashMap::new();
    let Some(table) = root.get("versions").and_then(TomlItem::as_table_like) else {
        return out;
    };
    for (alias, item) in table.iter() {
        if let Some(located) = version_literal(item) {
            out.insert(alias.to_owned(), located);
        }
    }
    out
}

/// Count every `version.ref` in the document, by the alias it names.
///
/// The whole document, because sole ownership of a `[versions]` line is a fact
/// about that line and not about `[libraries]`. The most ordinary Gradle catalog
/// there is shares one `kotlin` alias between the `kotlin-stdlib` library and the
/// `kotlin-jvm` plugin; counting only libraries makes the library the sole user, so
/// `--fix` rewrites the `[versions]` line and silently moves the **Kotlin Gradle
/// plugin** with it — a different artifact, resolved against a different repository,
/// never checked here, and not named in the fix record.
///
/// `[bundles]` needs no counting: a bundle is an array of *library* aliases and
/// names no version alias at all.
fn count_version_refs(table: &dyn TableLike, uses: &mut HashMap<String, usize>) {
    for (key, item) in table.iter() {
        if key == "version"
            && let Some(alias) = item
                .as_table_like()
                .and_then(|version| version.get("ref"))
                .and_then(TomlItem::as_str)
        {
            *uses.entry(alias.to_owned()).or_default() += 1;
            continue;
        }
        if let Some(inner) = item.as_table_like() {
            count_version_refs(inner, uses);
        }
    }
}

/// Read `[libraries]` into one record per entry, in source order.
fn read_libraries(root: &dyn TableLike) -> Vec<Declared> {
    let mut out = Vec::new();
    let Some(table) = root.get("libraries").and_then(TomlItem::as_table_like) else {
        return out;
    };
    for (_alias, item) in table.iter() {
        // The shorthand: `commons = "org.apache.commons:commons-lang3:3.14.0"`.
        if let Some(value) = item.as_value()
            && let Some(text) = value.as_str()
        {
            if let Some(declared) = shorthand(text, value.span()) {
                out.push(declared);
            }
            continue;
        }
        let Some(entry) = item.as_table_like() else {
            continue;
        };
        let Some(name) = coordinate(entry) else {
            continue;
        };
        let version = entry.get("version");
        out.push(Declared {
            name,
            version: version.and_then(version_literal),
            reference: version
                .and_then(TomlItem::as_table_like)
                .and_then(|v| v.get("ref"))
                .and_then(TomlItem::as_str)
                .map(str::to_owned),
        });
    }
    out
}

/// `groupId:artifactId` from `module`, else from the `group`/`name` pair.
///
/// One string either way, because that is what a registry lookup takes.
fn coordinate(entry: &dyn TableLike) -> Option<String> {
    if let Some(module) = entry.get("module").and_then(TomlItem::as_str) {
        return (!module.is_empty()).then(|| module.to_owned());
    }
    let group = entry.get("group").and_then(TomlItem::as_str)?;
    let name = entry.get("name").and_then(TomlItem::as_str)?;
    Some(format!("{group}:{name}"))
}

/// The version string an entry states, whether written plainly or as one of
/// Gradle's rich-version keys.
///
/// `prefer` is read last: where a rich version carries both, `strictly`/`require`
/// is the bound that actually holds and `prefer` only picks within it.
///
/// The key is kept, not just its value. `strictly` is Gradle's forced version — it
/// holds the whole resolved graph to that version, which is how a JVM security pin
/// on a transitive dependency is written — so it is tagged
/// [`DependencyKind::Override`], the tag `fix` refuses to rewrite without
/// `--overrides`. `require` is a floor conflict resolution may raise, and `prefer`
/// a soft preference, so both stay [`DependencyKind::Normal`] with the plain form.
fn version_literal(item: &TomlItem) -> Option<Located> {
    if let Some(value) = item.as_value()
        && let Some(text) = value.as_str()
    {
        return Some(plain(text, unquoted(value.span()?)));
    }
    let table = item.as_table_like()?;
    for (key, kind) in [
        ("strictly", DependencyKind::Override),
        ("require", DependencyKind::Normal),
        ("prefer", DependencyKind::Normal),
    ] {
        if let Some(inner) = table.get(key)
            && let Some(value) = inner.as_value()
            && let Some(text) = value.as_str()
        {
            return Some(Located {
                value: text.to_owned(),
                span: unquoted(value.span()?),
                kind,
            });
        }
    }
    None
}

/// Narrow a quoted string's span to the text inside the quotes, which is what a
/// rewrite has to replace.
fn unquoted(span: Range<usize>) -> Range<usize> {
    (span.start + 1)..span.end.saturating_sub(1)
}

/// The `"group:artifact:version"` shorthand, whose version span is an offset into
/// the quoted string.
fn shorthand(text: &str, span: Option<Range<usize>>) -> Option<Declared> {
    let span = span?;
    let (coordinate, version) = text.rsplit_once(':')?;
    if coordinate.is_empty() || !coordinate.contains(':') || version.is_empty() {
        return None;
    }
    // `span` covers the quoted string; +1 skips the opening quote.
    let start = span.start + 1 + coordinate.len() + 1;
    Some(Declared {
        name: coordinate.to_owned(),
        version: Some(plain(version, start..start + version.len())),
        reference: None,
    })
}

/// A version written as a plain string, whose `span` covers exactly `text`.
///
/// Gradle reads a `!!` in a version string as its strict shorthand: `"5.10.0!!"` is
/// `{ strictly = "5.10.0" }`, and `"[5.9,6.0)!!5.10.0"` is a `strictly` range with a
/// `prefer`. Either is forced, so it is tagged [`DependencyKind::Override`] like the
/// table form. A bare `!!` suffix is left out of the value and the span, so the
/// version reads as the version it pins and a `fix --overrides` rewrite keeps the
/// suffix — and with it the pin's strictness. Any other `!!` form is kept whole.
fn plain(text: &str, span: Range<usize>) -> Located {
    match text.strip_suffix("!!") {
        Some(version) if !version.is_empty() && !version.contains("!!") => Located {
            value: version.to_owned(),
            span: span.start..span.start + version.len(),
            kind: DependencyKind::Override,
        },
        _ => Located {
            value: text.to_owned(),
            span,
            kind: if text.contains("!!") {
                DependencyKind::Override
            } else {
                DependencyKind::Normal
            },
        },
    }
}

/// An item pointing at the version literal that governs it, wherever in this file
/// that literal is written.
fn positioned(name: &str, version: &Located, starts: &[usize]) -> Item {
    let (line, col_start) = offset_to_line_col(starts, version.span.start);
    Item {
        name: name.to_owned(),
        version_constraint: version.value.clone(),
        source: PackageSource::Registry,
        version_line: line,
        version_col_start: col_start,
        version_col_end: col_start + version.span.len(),
        registry: None,
        alias: None,
        locked_version: None,
        kind: version.kind,
    }
}

/// An item whose version is resolved but whose line belongs to other libraries too.
///
/// It keeps the kind its literal was read as: a shared `strictly` alias forces every
/// library that names it, whether or not any one of them may rewrite it.
fn inherited(name: &str, version: &Located) -> Item {
    Item {
        name: name.to_owned(),
        version_constraint: version.value.clone(),
        source: PackageSource::Inherited,
        version_line: 0,
        version_col_start: 0,
        version_col_end: 0,
        registry: None,
        alias: None,
        locked_version: None,
        kind: version.kind,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CATALOG: &str = r#"
[versions]
kotlin = "1.9.24"
junit = { require = "5.10.0" }
guava = "33.0.0-jre"

[libraries]
kotlin-stdlib = { module = "org.jetbrains.kotlin:kotlin-stdlib", version.ref = "kotlin" }
kotlin-reflect = { module = "org.jetbrains.kotlin:kotlin-reflect", version.ref = "kotlin" }
junit-jupiter = { module = "org.junit.jupiter:junit-jupiter", version.ref = "junit" }
okhttp = { module = "com.squareup.okhttp3:okhttp", version = "4.12.0" }
guava = { group = "com.google.guava", name = "guava", version = "32.1.3-jre" }
commons = "org.apache.commons:commons-lang3:3.14.0"

[plugins]
kotlin-jvm = { id = "org.jetbrains.kotlin.jvm", version.ref = "kotlin" }

[bundles]
testing = ["junit-jupiter"]
"#;

    fn items(content: &str) -> Vec<Item> {
        GradleCatalogParser.parse(content).expect("parses").items
    }

    fn find<'a>(items: &'a [Item], name: &str) -> &'a Item {
        items
            .iter()
            .find(|item| item.name == name)
            .unwrap_or_else(|| panic!("no item {name}"))
    }

    /// The span has to point at the version text and nothing else, or `--fix`
    /// splices a version into the middle of a coordinate.
    fn slice<'a>(content: &'a str, item: &Item) -> &'a str {
        let line = content.lines().nth(item.version_line).expect("line");
        &line[item.version_col_start..item.version_col_end]
    }

    #[test]
    fn a_coordinate_is_one_name_however_it_is_spelled() {
        let parsed = items(CATALOG);
        let names: Vec<&str> = parsed.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "org.jetbrains.kotlin:kotlin-stdlib",
                "org.jetbrains.kotlin:kotlin-reflect",
                "org.junit.jupiter:junit-jupiter",
                "com.squareup.okhttp3:okhttp",
                "com.google.guava:guava",
                "org.apache.commons:commons-lang3",
            ],
            "`module`, `group`+`name`, and the shorthand all name one package; \
             `[plugins]` and `[bundles]` name none, and source order is kept"
        );
    }

    #[test]
    fn a_stated_version_is_rewritable_where_it_is_written() {
        let parsed = items(CATALOG);
        let okhttp = find(&parsed, "com.squareup.okhttp3:okhttp");
        assert_eq!(okhttp.version_constraint, "4.12.0");
        assert_eq!(slice(CATALOG, okhttp), "4.12.0");
        assert!(okhttp.is_rewritable());

        let guava = find(&parsed, "com.google.guava:guava");
        assert_eq!(guava.version_constraint, "32.1.3-jre");
        assert_eq!(slice(CATALOG, guava), "32.1.3-jre");

        let commons = find(&parsed, "org.apache.commons:commons-lang3");
        assert_eq!(commons.version_constraint, "3.14.0");
        assert_eq!(
            slice(CATALOG, commons),
            "3.14.0",
            "the shorthand's span is the version, not the whole coordinate"
        );
    }

    /// The sole user of an alias may rewrite the `[versions]` line, because that
    /// line governs it and nothing else.
    #[test]
    fn a_reference_used_once_points_at_the_versions_line() {
        let parsed = items(CATALOG);
        let junit = find(&parsed, "org.junit.jupiter:junit-jupiter");
        assert_eq!(junit.version_constraint, "5.10.0");
        assert_eq!(slice(CATALOG, junit), "5.10.0");
        assert_eq!(
            CATALOG.lines().nth(junit.version_line),
            Some("junit = { require = \"5.10.0\" }"),
            "the rich-version form states the literal too"
        );
        assert!(junit.is_rewritable());
    }

    /// A shared alias is one line that two libraries would rewrite to two
    /// different versions, so neither writes it — the rule a Cargo member follows.
    #[test]
    fn a_shared_reference_is_resolved_but_never_rewritten() {
        let parsed = items(CATALOG);
        for name in [
            "org.jetbrains.kotlin:kotlin-stdlib",
            "org.jetbrains.kotlin:kotlin-reflect",
        ] {
            let item = find(&parsed, name);
            assert_eq!(item.source, PackageSource::Inherited);
            assert_eq!(item.version_constraint, "1.9.24", "still checked");
            assert!(item.is_checkable(), "{name}");
            assert!(!item.is_rewritable(), "{name}");
            assert!(!item.has_position(), "{name}");
        }
    }

    #[test]
    fn an_entry_stating_no_version_states_nothing_to_check() {
        // A BOM supplies the version at build time; a dangling ref supplies none.
        let parsed = items(
            "[libraries]\n\
             bom = { module = \"org.example:managed\" }\n\
             dangling = { module = \"org.example:other\", version.ref = \"absent\" }\n",
        );
        assert!(parsed.is_empty());
    }

    /// The most ordinary Gradle catalog there is: one alias, one library, one
    /// plugin. Counting only `[libraries]` made the library the alias's sole user,
    /// so `--fix` rewrote the `[versions]` line — and silently moved the **Kotlin
    /// Gradle plugin** with it. A different artifact, resolved against the Plugin
    /// Portal, never checked here, and not named in the fix record.
    #[test]
    fn an_alias_shared_with_a_plugin_belongs_to_neither() {
        let parsed = items(
            "[versions]\n\
             kotlin = \"1.9.24\"\n\
             \n\
             [libraries]\n\
             kotlin-stdlib = { module = \"org.jetbrains.kotlin:kotlin-stdlib\", version.ref = \"kotlin\" }\n\
             \n\
             [plugins]\n\
             kotlin-jvm = { id = \"org.jetbrains.kotlin.jvm\", version.ref = \"kotlin\" }\n",
        );
        let stdlib = find(&parsed, "org.jetbrains.kotlin:kotlin-stdlib");
        assert_eq!(stdlib.version_constraint, "1.9.24", "still checked");
        assert!(stdlib.is_checkable());
        assert_eq!(stdlib.source, PackageSource::Inherited);
        assert!(
            !stdlib.is_rewritable(),
            "rewriting this line would move the Gradle plugin too"
        );
        assert!(!stdlib.has_position());
    }

    /// The rule is sole ownership, not "no plugin anywhere": an alias no plugin
    /// touches is still its one library's line to fix.
    #[test]
    fn a_plugins_own_alias_does_not_freeze_an_unrelated_library() {
        let content = "[versions]\n\
                       ktlint = \"1.2.1\"\n\
                       okhttp = \"4.12.0\"\n\
                       \n\
                       [libraries]\n\
                       okhttp = { module = \"com.squareup.okhttp3:okhttp\", version.ref = \"okhttp\" }\n\
                       \n\
                       [plugins]\n\
                       ktlint = { id = \"org.jlleitschuh.gradle.ktlint\", version.ref = \"ktlint\" }\n";
        let parsed = items(content);
        let okhttp = find(&parsed, "com.squareup.okhttp3:okhttp");
        assert!(okhttp.is_rewritable());
        assert_eq!(slice(content, okhttp), "4.12.0");
    }

    /// `strictly` is Gradle's forced version and is tagged as one, so `fix` leaves it
    /// alone by default; `require` (a floor) and `prefer` (a soft preference) are
    /// not forced and stay `Normal`. All three keep their rewritable span.
    #[test]
    fn a_strictly_version_is_an_override_and_require_and_prefer_are_not() {
        let content = "[versions]\n\
                       junit = { strictly = \"5.10.0\" }\n\
                       okhttp = { require = \"4.12.0\" }\n\
                       guava = { prefer = \"33.0.0-jre\" }\n\
                       \n\
                       [libraries]\n\
                       junit = { module = \"org.junit.jupiter:junit-jupiter\", version.ref = \"junit\" }\n\
                       okhttp = { module = \"com.squareup.okhttp3:okhttp\", version.ref = \"okhttp\" }\n\
                       guava = { module = \"com.google.guava:guava\", version.ref = \"guava\" }\n\
                       slf4j = { module = \"org.slf4j:slf4j-api\", version = { strictly = \"2.0.13\" } }\n\
                       commons = { module = \"org.apache.commons:commons-lang3\", version = { prefer = \"3.14.0\" } }\n";
        let parsed = items(content);
        for (name, kind, literal) in [
            (
                "org.junit.jupiter:junit-jupiter",
                DependencyKind::Override,
                "5.10.0",
            ),
            ("org.slf4j:slf4j-api", DependencyKind::Override, "2.0.13"),
            (
                "com.squareup.okhttp3:okhttp",
                DependencyKind::Normal,
                "4.12.0",
            ),
            (
                "com.google.guava:guava",
                DependencyKind::Normal,
                "33.0.0-jre",
            ),
            (
                "org.apache.commons:commons-lang3",
                DependencyKind::Normal,
                "3.14.0",
            ),
        ] {
            let item = find(&parsed, name);
            assert_eq!(item.kind, kind, "{name}");
            assert_eq!(slice(content, item), literal, "{name}");
            assert!(item.is_rewritable(), "{name}");
        }
    }

    /// Where a rich version carries both, `strictly` is the bound that holds, so it
    /// is the literal read and the entry is forced.
    #[test]
    fn strictly_wins_over_prefer_and_makes_the_entry_forced() {
        let content = "[libraries]\n\
                       junit = { module = \"org.junit.jupiter:junit-jupiter\", version = { strictly = \"[5.9,6.0)\", prefer = \"5.10.0\" } }\n";
        let parsed = items(content);
        let junit = find(&parsed, "org.junit.jupiter:junit-jupiter");
        assert_eq!(junit.version_constraint, "[5.9,6.0)");
        assert_eq!(junit.kind, DependencyKind::Override);
    }

    /// Gradle's `!!` shorthand is `strictly` spelled in the string, so it is forced
    /// too — in `[versions]`, in an inline `version`, and in the `g:a:v` shorthand.
    /// A bare suffix stays outside the span, so a rewrite keeps the pin strict.
    #[test]
    fn the_strict_shorthand_is_an_override_and_its_suffix_survives_a_rewrite() {
        let content = "[versions]\n\
                       junit = \"5.10.0!!\"\n\
                       \n\
                       [libraries]\n\
                       junit = { module = \"org.junit.jupiter:junit-jupiter\", version.ref = \"junit\" }\n\
                       slf4j = { module = \"org.slf4j:slf4j-api\", version = \"2.0.13!!\" }\n\
                       commons = \"org.apache.commons:commons-lang3:3.14.0!!\"\n\
                       guava = { module = \"com.google.guava:guava\", version = \"[32.0,34.0)!!33.0.0-jre\" }\n\
                       okhttp = { module = \"com.squareup.okhttp3:okhttp\", version = \"4.12.0\" }\n";
        let parsed = items(content);
        for (name, literal) in [
            ("org.junit.jupiter:junit-jupiter", "5.10.0"),
            ("org.slf4j:slf4j-api", "2.0.13"),
            ("org.apache.commons:commons-lang3", "3.14.0"),
            ("com.google.guava:guava", "[32.0,34.0)!!33.0.0-jre"),
        ] {
            let item = find(&parsed, name);
            assert_eq!(item.kind, DependencyKind::Override, "{name}");
            assert_eq!(item.version_constraint, literal, "{name}");
            assert_eq!(slice(content, item), literal, "{name}");
            assert!(item.is_rewritable(), "{name}");
        }
        let junit = find(&parsed, "org.junit.jupiter:junit-jupiter");
        let line = content.lines().nth(junit.version_line).unwrap();
        assert_eq!(
            &line[junit.version_col_end..],
            "!!\"",
            "the suffix is not rewritten"
        );
        assert_eq!(
            find(&parsed, "com.squareup.okhttp3:okhttp").kind,
            DependencyKind::Normal
        );
    }

    /// A shared `strictly` alias rewrites nothing, but it still forces every library
    /// that names it, and says so.
    #[test]
    fn a_shared_strictly_alias_is_still_forced() {
        let parsed = items(
            "[versions]\n\
             jackson = { strictly = \"2.17.1\" }\n\
             \n\
             [libraries]\n\
             core = { module = \"com.fasterxml.jackson.core:jackson-core\", version.ref = \"jackson\" }\n\
             databind = { module = \"com.fasterxml.jackson.core:jackson-databind\", version.ref = \"jackson\" }\n",
        );
        for name in [
            "com.fasterxml.jackson.core:jackson-core",
            "com.fasterxml.jackson.core:jackson-databind",
        ] {
            let item = find(&parsed, name);
            assert_eq!(item.source, PackageSource::Inherited, "{name}");
            assert_eq!(item.kind, DependencyKind::Override, "{name}");
        }
    }

    #[test]
    fn a_catalog_that_is_not_toml_is_an_error_not_an_empty_project() {
        assert!(GradleCatalogParser.parse("[versions").is_err());
    }
}
