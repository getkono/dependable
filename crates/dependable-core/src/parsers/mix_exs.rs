//! Parser for Elixir `mix.exs`.
//!
//! `mix.exs` is Elixir source, so a full parse is out of scope; instead a compiled
//! regex extracts the registry dependency tuples `{:name, "requirement"}` from the
//! `deps` list. A tuple whose second element is a keyword rather than a string
//! (`{:name, path: ...}` / `git:` / `github:` / `in_umbrella:`) has no version
//! string immediately after the comma and so is naturally skipped. The version
//! string's byte range (quotes excluded) is recorded for `fix`.
//!
//! Of the options after the version, `hex:` gives the published name where it differs from
//! the app's, and `organization:` or `repo:` a repository other than the public one. Where
//! the value of one is not a literal (`organization: @org`), which package it is cannot be
//! read, so the dependency is [`PackageSource::Unidentified`] and its name is not looked up.

use std::sync::OnceLock;

use regex::Regex;

use super::Parser;
use super::position::{line_starts, offset_to_line_col};
use crate::error::ParseError;
use crate::item::{DependencyKind, Item, PackageSource};
use crate::lockfiles::mix_lock::balanced;
use crate::manifest::{ManifestKind, ParsedManifest};

/// Parses `mix.exs`.
pub struct MixExsParser;

/// Matches `{:dep, "requirement"` — capturing the atom name and the (unquoted)
/// version string. Keyword-form deps (`{:dep, git: ...}`) lack the quoted string
/// after the comma and don't match. The `regex` crate has no backreferences, so
/// only double-quoted requirements (the universal form for version reqs) match.
fn dep_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"\{\s*:(\w+)\s*,\s*"([^"]+)""#).expect("valid dep regex"))
}

/// Matches an option that says which package a dependency is, with its value where that is
/// one whole literal: not `@org`, `"a" <> b` or an interpolated string.
fn option_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r##"\b(hex|organization|repo):\s+(?:(?::(\w+)|:?"([^"#\\]+)")\s*(?:[,\]}#]|$))?"##,
        )
        .expect("valid option regex")
    })
}

/// What the options of one dependency say about which package it is.
#[derive(Default)]
struct Identity {
    /// The name it is published under, where that is not the app's.
    name: Option<String>,
    /// The repository it comes from, where that is not the public one.
    repository: Option<String>,
    /// One of them has a value that cannot be read, so the package is not known.
    unread: bool,
}

fn identity(options: &str) -> Identity {
    let mut identity = Identity::default();
    for caps in option_re().captures_iter(options) {
        let Some(value) = caps.get(2).or_else(|| caps.get(3)) else {
            identity.unread = true;
            continue;
        };
        let value = value.as_str();
        match &caps[1] {
            "hex" => identity.name = Some(value.to_owned()),
            // As `mix.lock` spells an organization's repository.
            "organization" => identity.repository = Some(format!("hexpm:{value}")),
            _ if value == "hexpm" => {}
            _ => identity.repository = Some(value.to_owned()),
        }
    }
    identity
}

impl Parser for MixExsParser {
    fn parse(&self, content: &str) -> Result<ParsedManifest, ParseError> {
        let starts = line_starts(content);
        let mut items = Vec::new();
        for caps in dep_re().captures_iter(content) {
            let app = caps.get(1).expect("group 1").as_str().to_string();
            let version = caps.get(2).expect("group 2");
            let (version_line, version_col_start) = offset_to_line_col(&starts, version.start());
            let text = version.as_str();
            let tuple = balanced(
                content,
                caps.get(0).expect("group 0").start() + 1,
                b'{',
                b'}',
            );
            let end = tuple.map_or(version.end(), |tuple| {
                caps.get(0).expect("group 0").start() + 1 + tuple.len()
            });
            let Identity {
                name: published,
                repository: registry,
                unread,
            } = identity(content.get(version.end()..end).unwrap_or(""));
            let alias = published
                .as_ref()
                .filter(|name| **name != app)
                .map(|_| app.clone());
            items.push(Item {
                name: published.unwrap_or(app),
                version_constraint: text.to_string(),
                source: if unread {
                    PackageSource::Unidentified
                } else {
                    PackageSource::Registry
                },
                version_line,
                version_col_start,
                version_col_end: version_col_start + text.len(),
                registry,
                alias,
                locked_version: None,
                // `only: :dev` / `only: :test` options live outside the matched tuple
                // prefix, so the regex cannot tell a dev dependency from a runtime one.
                kind: DependencyKind::Normal,
            });
        }
        Ok(ParsedManifest::new(ManifestKind::MixExs, items))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(content: &str) -> ParsedManifest {
        MixExsParser.parse(content).unwrap()
    }

    fn sliced<'a>(content: &'a str, item: &Item) -> &'a str {
        let line = content.lines().nth(item.version_line).unwrap();
        &line[item.version_col_start..item.version_col_end]
    }

    #[test]
    fn parses_registry_deps_and_positions() {
        let content = "  defp deps do\n    [\n      {:phoenix, \"~> 1.7.10\"},\n      {:ecto_sql, \"~> 3.10\", only: :test},\n      {:jason, \">= 1.0.0\"}\n    ]\n  end\n";
        let m = parse(content);
        let names: Vec<&str> = m.items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, vec!["phoenix", "ecto_sql", "jason"]);

        let phoenix = m.items.iter().find(|i| i.name == "phoenix").unwrap();
        assert_eq!(phoenix.version_constraint, "~> 1.7.10");
        assert_eq!(sliced(content, phoenix), "~> 1.7.10"); // quotes excluded
        assert_eq!(phoenix.source, PackageSource::Registry);
    }

    #[test]
    fn options_say_which_package_and_which_repository() {
        let m = parse(
            r#"[
  {:my_ecto, "~> 3.0", only: [:dev, :test], hex: :ecto},
  {:quoted, "~> 1.0", [hex: "published"]},
  {:secret, "1.0.0",
    organization: "acme"},
  {:own, "1.0.0", repo: "acme"},
  {:plain, "1.0.0", repo: "hexpm", hex: :plain},
  {:last, "1.0.0"}
]
"#,
        );
        let read: Vec<_> = m
            .items
            .iter()
            .map(|i| (i.name.as_str(), i.alias.as_deref(), i.registry.as_deref()))
            .collect();
        assert_eq!(
            read,
            [
                ("ecto", Some("my_ecto"), None),
                ("published", Some("quoted"), None),
                ("secret", None, Some("hexpm:acme")),
                ("own", None, Some("acme")),
                ("plain", None, None),
                ("last", None, None),
            ]
        );
    }

    #[test]
    fn an_option_that_cannot_be_read_leaves_the_package_unidentified() {
        for option in [
            "organization: @org",
            "repo: repo()",
            "hex: @name",
            "[only: :dev, organization: @org]",
            r##"hex: "#{@prefix}_secret""##,
            r#"hex: "acme_" <> @name"#,
            "organization:\n      @org",
        ] {
            let m = parse(&format!(
                r#"[{{:secret, "1.0.0", {option}}}, {{:open, "1.0.0"}}]"#
            ));
            let read: Vec<_> = m
                .items
                .iter()
                .map(|i| (i.name.as_str(), i.source, i.is_checkable()))
                .collect();
            assert_eq!(
                read,
                [
                    ("secret", PackageSource::Unidentified, false),
                    ("open", PackageSource::Registry, true),
                ],
                "{option}"
            );
        }
    }

    #[test]
    fn skips_path_git_and_umbrella_deps() {
        let content = "[\n  {:phoenix, \"~> 1.7\"},\n  {:local, path: \"../local\"},\n  {:remote, git: \"https://example.com/r.git\"},\n  {:forked, github: \"org/repo\"},\n  {:sibling, in_umbrella: true}\n]\n";
        let m = parse(content);
        let names: Vec<&str> = m.items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, vec!["phoenix"]);
    }
}
