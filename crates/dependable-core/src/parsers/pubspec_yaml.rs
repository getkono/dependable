//! Parser for Dart / Flutter `pubspec.yaml`.
//!
//! Reads `dependencies`, `dev_dependencies` and `dependency_overrides`. Every entry gives an
//! item: one from the Flutter SDK or a path is [`PackageSource::Local`], one from git is
//! [`PackageSource::Git`], and one hosted anywhere but pub.dev names that server in
//! [`Item::registry`], so its name is not looked up. What `environment` asks of the SDK is
//! not a dependency.

use std::collections::HashMap;

use serde_json::Value;

use super::Parser;
use super::json_scan::JsonStringValue;
use super::position::{line_starts, offset_to_line_col};
use crate::error::ParseError;
use crate::item::{DependencyKind, Item, PackageSource};
use crate::manifest::{ManifestKind, ParsedManifest};
use crate::yaml::{documents, strings};

/// Parses `pubspec.yaml`.
pub struct PubspecYamlParser;

const SECTIONS: [(&str, DependencyKind); 3] = [
    ("dependencies", DependencyKind::Normal),
    ("dev_dependencies", DependencyKind::Dev),
    ("dependency_overrides", DependencyKind::Override),
];

impl Parser for PubspecYamlParser {
    fn parse(&self, content: &str) -> Result<ParsedManifest, ParseError> {
        let documents = documents(content)?;
        let nothing = Value::Null;
        let root = match &documents[..] {
            [] => &nothing,
            [root] if root.is_object() || is_blank(root) => root,
            _ => return Err(malformed("it is not one map".to_owned())),
        };
        // Where each entry starts, and where its version is. Only `documents` shows a map with
        // nothing in it.
        let texts = strings(content)?;
        let mut places: HashMap<(&str, &str), (&JsonStringValue, bool)> = HashMap::new();
        for text in &texts {
            let [section, name, rest @ ..] = &text.path[..] else {
                continue;
            };
            let is_version = rest.is_empty() || (rest.len() == 1 && rest[0] == "version");
            let place = places.entry((section, name)).or_insert((text, is_version));
            if is_version {
                *place = (text, true);
            }
        }
        let starts = line_starts(content);
        let mut items = Vec::new();
        for (section, kind) in SECTIONS {
            let entries = match root.get(section) {
                None => continue,
                Some(blank) if is_blank(blank) => continue,
                Some(Value::Object(entries)) => entries,
                Some(_) => return Err(malformed(format!("`{section}` is not a map"))),
            };
            for (name, entry) in entries {
                let mut item = item(name, entry)?;
                item.kind = kind;
                if let Some((place, is_version)) = places.get(&(section, name.as_str())) {
                    let (line, start) = offset_to_line_col(&starts, place.content_start);
                    let length = place.content_end - place.content_start;
                    item.version_line = line;
                    item.version_col_start = start;
                    item.version_col_end = start + if *is_version { length } else { 0 };
                }
                items.push(item);
            }
        }
        // In the order of the file, which the maps do not keep.
        items.sort_by_key(|item| (item.version_line, item.version_col_start));
        Ok(ParsedManifest::new(ManifestKind::PubspecYaml, items))
    }
}

fn malformed(why: String) -> ParseError {
    ParseError::Structural(format!("pubspec.yaml: {why}"))
}

/// Whether nothing is written where a value belongs.
fn is_blank(value: &Value) -> bool {
    value.is_null() || value.as_str() == Some("")
}

/// The dependency `name: entry` declares, without its place in the file.
fn item(name: &str, entry: &Value) -> Result<Item, ParseError> {
    let unreadable = || malformed(format!("`{name}` is not a dependency this tool can read"));
    let mut item = Item::locked(name, None);
    item.source = PackageSource::Registry;
    let settings = match entry {
        Value::String(version) => {
            item.version_constraint.clone_from(version);
            return Ok(item);
        }
        Value::Object(settings) => settings,
        _ => return Err(unreadable()),
    };
    if let Some(version) = settings.get("version") {
        item.version_constraint = version.as_str().ok_or_else(unreadable)?.to_owned();
    }
    let has = |key: &str| settings.contains_key(key);
    if has("sdk") || has("path") {
        item.source = PackageSource::Local;
    } else if has("git") {
        item.source = PackageSource::Git;
    } else if let Some(hosted) = settings.get("hosted") {
        let (published, url) = match hosted {
            // One word is a package on pub.dev, and anything else is a server.
            Value::String(word) if is_package_name(word) => (Some(word.as_str()), None),
            Value::String(url) => (None, Some(url.as_str())),
            Value::Object(hosted) => {
                let field = |key: &str| {
                    let field = hosted.get(key).map(|v| v.as_str().ok_or_else(unreadable));
                    field.transpose()
                };
                (field("name")?, field("url")?)
            }
            _ => return Err(unreadable()),
        };
        if let Some(published) = published.filter(|published| *published != name) {
            item.name = published.to_owned();
            item.alias = Some(name.to_owned());
        }
        item.registry = url.and_then(private_server);
    } else if settings.keys().any(|key| key != "version") {
        item.source = PackageSource::Unidentified;
    }
    Ok(item)
}

fn is_package_name(word: &str) -> bool {
    !word.is_empty() && word.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// The host of `url` when that is not pub.dev, without any credential in it.
fn private_server(url: &str) -> Option<String> {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = authority.rsplit('@').next().unwrap_or_default();
    match host.to_ascii_lowercase().as_str() {
        "pub.dev" | "pub.dartlang.org" => None,
        "" => Some("an unknown server".to_owned()),
        host => Some(host.to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(content: &str) -> ParsedManifest {
        PubspecYamlParser.parse(content).unwrap()
    }

    fn sliced<'a>(content: &'a str, item: &Item) -> &'a str {
        let line = content.lines().nth(item.version_line).unwrap();
        &line[item.version_col_start..item.version_col_end]
    }

    #[test]
    fn parses_dependencies_and_dev_dependencies() {
        let content = "name: my_app\nversion: 1.0.0\n\nenvironment:\n  sdk: \">=2.12.0 <3.0.0\"\n\ndependencies:\n  flutter:\n    sdk: flutter\n  http: ^1.1.0\n  provider: \"6.0.5\"\n\ndev_dependencies:\n  flutter_test:\n    sdk: flutter\n  test: ^1.24.0\n";
        let m = parse(content);

        let names: Vec<&str> = m.items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(
            names,
            ["flutter", "http", "provider", "flutter_test", "test"]
        );
        assert_eq!(m.items[0].source, PackageSource::Local); // the SDK has it

        let http = m.items.iter().find(|i| i.name == "http").unwrap();
        assert_eq!(http.version_constraint, "^1.1.0");
        assert_eq!(sliced(content, http), "^1.1.0");
        assert_eq!(http.source, PackageSource::Registry);

        let provider = m.items.iter().find(|i| i.name == "provider").unwrap();
        assert_eq!(provider.version_constraint, "6.0.5");
        assert_eq!(sliced(content, provider), "6.0.5"); // quotes excluded
    }

    #[test]
    fn dev_dependencies_are_distinguished() {
        let content = "dependencies:\n  http: ^1.1.0\n\ndev_dependencies:\n  test: ^1.24.0\n";
        let m = parse(content);
        let find = |name: &str| m.items.iter().find(|i| i.name == name).unwrap();
        assert_eq!(find("http").kind, DependencyKind::Normal);
        assert_eq!(find("test").kind, DependencyKind::Dev);
    }

    /// Each of these used to be left out without a word.
    #[test]
    fn every_form_of_entry_gives_an_item() {
        let content = r#"
dependencies:
    ranged: ">=0.13.0 <2.0.0"
    exact: 1.0.0
    blank:
    empty: {}
    local: {path: ../local}
    forked:
        git:
            url: https://example.com/pkg.git
            ref: main
    short: {git: "git@example.com:a/b.git", version: ^1.0.0}
    corp:
        hosted: https://u:p@pub.corp.example/dart/
        version: ^2.0.0
    old:
        hosted: {name: real, url: "https://pub.corp.example"}
        version: 3.0.0
    renamed: {hosted: published, version: ^4.0.0}
    public: {hosted: {name: public, url: "https://pub.dev"}, version: ^5.0.0}
    odd: {svn: "https://example.com"}
dependency_overrides:
    ranged: 1.5.0
"#;
        let m = parse(content);
        let read: Vec<_> = m
            .items
            .iter()
            .map(|i| {
                (
                    i.declared_name(),
                    i.name.as_str(),
                    i.version_constraint.as_str(),
                    i.source,
                    i.registry.as_deref(),
                )
            })
            .collect();
        let corp = Some("pub.corp.example");
        for expected in [
            (
                "ranged",
                "ranged",
                ">=0.13.0 <2.0.0",
                PackageSource::Registry,
                None,
            ),
            ("exact", "exact", "1.0.0", PackageSource::Registry, None),
            ("blank", "blank", "", PackageSource::Registry, None),
            ("empty", "empty", "", PackageSource::Registry, None),
            ("local", "local", "", PackageSource::Local, None),
            ("forked", "forked", "", PackageSource::Git, None),
            ("short", "short", "^1.0.0", PackageSource::Git, None),
            ("corp", "corp", "^2.0.0", PackageSource::Registry, corp),
            ("old", "real", "3.0.0", PackageSource::Registry, corp),
            (
                "renamed",
                "published",
                "^4.0.0",
                PackageSource::Registry,
                None,
            ),
            ("public", "public", "^5.0.0", PackageSource::Registry, None),
            ("odd", "odd", "", PackageSource::Unidentified, None),
            ("ranged", "ranged", "1.5.0", PackageSource::Registry, None),
        ] {
            assert!(read.contains(&expected), "{expected:?} is not in {read:#?}");
        }
        assert_eq!(read.len(), 13);
        assert_eq!(m.items.last().unwrap().kind, DependencyKind::Override);
        for item in m.items.iter().filter(|i| i.is_checkable()) {
            assert_eq!(sliced(content, item), item.version_constraint);
        }
    }

    #[test]
    fn what_is_not_a_pubspec_is_an_error() {
        for bad in [
            "dependencies:\n  http: ^1.0.0\n bad: indent\n",
            "dependencies:\n  http: \"^1.0.0\n",
            "dependencies:\n  http: ^1.0.0\n  http: ^2.0.0\n",
            "dependencies: [http]\n",
            "dependencies: http\n",
            "dependencies:\n  http: [^1.0.0]\n",
            "dependencies:\n  http: {version: [1]}\n",
            "dependencies:\n  http: {hosted: [a]}\n",
            "- http\n",
            "name: a\n---\nname: b\n",
        ] {
            assert!(PubspecYamlParser.parse(bad).is_err(), "accepted {bad:?}");
        }
        for nothing in [
            "",
            "# only a comment\n",
            "name: a\ndependencies:\n",
            "name: a\ndependencies: {}\n",
        ] {
            assert!(parse(nothing).items.is_empty(), "{nothing:?}");
        }
    }

    #[test]
    fn a_version_with_an_escape_in_it_has_no_span_to_rewrite() {
        let m = parse("dependencies:\n  http: \"^1\\x2e1.0\"\n");
        assert_eq!(m.items[0].version_constraint, "^1.1.0");
        assert!(!m.items[0].is_rewritable());
    }

    #[test]
    fn accepts_any_and_ignores_comments() {
        let content = "dependencies:\n  meta: any  # provided transitively\n  http: ^1.1.0\n";
        let m = parse(content);
        let meta = m.items.iter().find(|i| i.name == "meta").unwrap();
        assert_eq!(meta.version_constraint, "any");
        assert_eq!(sliced(content, meta), "any");
    }

    #[test]
    fn ignores_non_dependency_sections() {
        let content = "name: my_app\ndescription: demo\nflutter:\n  uses-material-design: true\n";
        let m = parse(content);
        assert!(m.items.is_empty());
    }
}
