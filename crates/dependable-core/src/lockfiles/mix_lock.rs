//! Parser for Elixir `mix.lock`.
//!
//! `mix.lock` is an Elixir map literal whose values are tuples:
//!
//! ```text
//! "phoenix": {:hex, :phoenix, "1.7.10", "sha", [:mix], [{:telemetry, "~> 1.0", […]}], "hexpm", "sha"},
//! ```
//!
//! The key is the app's name. Element 1 is the name the package is published under, which
//! `hex:` in `mix.exs` can make a different one. Element 2 is the resolved version, element 5
//! the dependency list, and element 6 the repository it came from. Because
//! those elements nest braces and brackets, they are found by splitting the tuple at
//! its top level rather than by a regex over the whole entry.

use std::collections::HashMap;
use std::sync::OnceLock;

use regex::Regex;

use crate::error::ParseError;
use crate::lockfiles::resolved::{LockedPackage, ResolvedLockfile};

/// Index of the published name within a `:hex` tuple.
const NAME_ELEMENT: usize = 1;
/// Index of the resolved version within a `:hex` tuple.
const VERSION_ELEMENT: usize = 2;
/// Index of the dependency list within a `:hex` tuple.
const DEPS_ELEMENT: usize = 5;

/// Index of the repository within a `:hex` tuple.
const REPO_ELEMENT: usize = 6;

/// The name Mix gives the public repository.
const PUBLIC_REPO: &str = "hexpm";
/// The registry source recorded for packages from the public repository.
const HEX_SOURCE: &str = "registry+https://hex.pm";

/// Matches `"name": {` — the start of one lockfile entry.
fn entry_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#""([^"]+)":\s*\{"#).expect("valid mix.lock entry regex"))
}

/// Matches a dependency atom at the head of a `{:name, "req", […]}` tuple.
fn dep_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\{\s*:(\w+)\s*,").expect("valid mix.lock dep regex"))
}

/// Parse `mix.lock` into a [`ResolvedLockfile`], preserving edges.
///
/// A package is named as it is published. Edges are written with app names, and are
/// translated. An entry that is not from Hex has no published version, and is kept with its
/// app's name and its source. One from another Hex repository, such as an organization's
/// `hexpm:acme`, has that repository as its source.
///
/// # Errors
/// When it is not the `%{…}` map Mix writes, or an entry in it does not read.
pub fn parse_mix_lock(content: &str) -> Result<ResolvedLockfile, ParseError> {
    let mut packages = Vec::new();
    // Each app's package, as an edge spells it.
    let mut apps: HashMap<String, String> = HashMap::new();
    let map = content.trim();
    if !(map.starts_with("%{") && map.ends_with('}')) {
        return Err(ParseError::Structural(
            "mix.lock is not an Elixir map".to_owned(),
        ));
    }

    for caps in entry_re().captures_iter(content) {
        let app = caps.get(1).expect("group 1").as_str().to_owned();
        let open = caps.get(0).expect("group 0").end();
        let malformed =
            || ParseError::Structural(format!("mix.lock: the entry for `{app}` does not read"));
        let body = balanced(content, open, b'{', b'}').ok_or_else(malformed)?;
        let elements = split_top_level(body);
        if elements.first().map(|e| e.trim()) != Some(":hex") {
            let at = elements.get(1).and_then(|e| unquote(e)).unwrap_or_default();
            packages.push(LockedPackage::new(
                app,
                None,
                Some(format!("git+{at}")),
                Vec::new(),
            ));
            continue;
        }
        let name = elements
            .get(NAME_ELEMENT)
            .and_then(|e| atom(e))
            .ok_or_else(malformed)?;
        // Lockfiles older than private repositories do not name one.
        let repo = match elements.get(REPO_ELEMENT).map(|e| e.trim()) {
            None | Some("") => PUBLIC_REPO.to_owned(),
            Some(repo) => unquote(repo).ok_or_else(malformed)?,
        };
        let source = match repo.as_str() {
            PUBLIC_REPO => HEX_SOURCE.to_owned(),
            repo => format!("registry+{repo}"),
        };
        let version = elements
            .get(VERSION_ELEMENT)
            .and_then(|e| unquote(e))
            .ok_or_else(malformed)?;
        let dependencies = elements
            .get(DEPS_ELEMENT)
            .map(|list| {
                dep_re()
                    .captures_iter(list)
                    .map(|c| c.get(1).expect("group 1").as_str().to_owned())
                    .collect()
            })
            .unwrap_or_default();

        let package = LockedPackage::new(name, Some(version), Some(source), dependencies);
        apps.insert(app, package.label());
        packages.push(package);
    }
    for dependency in packages.iter_mut().flat_map(|p| &mut p.dependencies) {
        if let Some(package) = apps.get(dependency) {
            dependency.clone_from(package);
        }
    }

    Ok(ResolvedLockfile::from_packages(packages))
}

/// The slice enclosed by a bracket pair, given the offset just past the opener.
///
/// Quoted strings are skipped so a brace inside a string never closes the group.
pub(crate) fn balanced(src: &str, start: usize, open: u8, close: u8) -> Option<&str> {
    let bytes = src.as_bytes();
    let mut depth = 1usize;
    let mut i = start;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                i += 1;
                while i < bytes.len() && bytes[i] != b'"' {
                    // A backslash escapes the next byte, including a quote.
                    i += usize::from(bytes[i] == b'\\') + 1;
                }
            }
            b if b == open => depth += 1,
            b if b == close => {
                depth -= 1;
                if depth == 0 {
                    return src.get(start..i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Split a tuple body on the commas that sit at its top level, ignoring commas
/// nested inside brackets, braces, or strings.
fn split_top_level(body: &str) -> Vec<&str> {
    let bytes = body.as_bytes();
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                i += 1;
                while i < bytes.len() && bytes[i] != b'"' {
                    i += usize::from(bytes[i] == b'\\') + 1;
                }
            }
            b'{' | b'[' | b'(' => depth += 1,
            b'}' | b']' | b')' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                parts.push(&body[start..i]);
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    parts.push(&body[start..]);
    parts
}

/// The name of an atom element, `:name` or `:"name"`.
fn atom(element: &str) -> Option<String> {
    let name = element.trim().strip_prefix(':')?;
    let name = unquote(name).unwrap_or_else(|| name.to_owned());
    (!name.is_empty()).then_some(name)
}

/// The content of a quoted element, or `None` when it is not a string.
fn unquote(element: &str) -> Option<String> {
    let trimmed = element.trim();
    trimmed
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCK: &str = concat!(
        "%{\n",
        r#"  "ecto": {:hex, :ecto, "3.10.3", "aaa", [:mix], [{:telemetry, "~> 0.4 or ~> 1.0", [hex: :telemetry, repo: "hexpm", optional: false]}, {:decimal, "~> 2.0", [hex: :decimal, repo: "hexpm", optional: false]}], "hexpm", "bbb"},"#,
        "\n",
        r#"  "decimal": {:hex, :decimal, "2.1.1", "ccc", [:mix], [], "hexpm", "ddd"},"#,
        "\n",
        r#"  "telemetry": {:hex, :telemetry, "1.2.1", "iii", [:rebar3], [], "hexpm", "jjj"},"#,
        "\n",
        r#"  "forked": {:git, "https://example.com/forked.git", "a1b2", []},"#,
        "\n}\n",
    );

    fn deps_of<'a>(lock: &'a ResolvedLockfile, name: &str) -> Vec<&'a str> {
        let pkg = lock
            .packages
            .iter()
            .find(|p| p.name == name)
            .expect("package present");
        let mut deps: Vec<&str> = pkg
            .dependencies
            .iter()
            .filter_map(|d| lock.resolve(d))
            .map(|i| lock.packages[i].name.as_str())
            .collect();
        deps.sort_unstable();
        deps
    }

    #[test]
    fn reads_hex_packages_and_their_versions() {
        let resolved = parse_mix_lock(LOCK).unwrap();
        let mut found: Vec<(&str, &str)> = resolved
            .packages
            .iter()
            .filter_map(|p| Some((p.name.as_str(), p.version.as_deref()?)))
            .collect();
        found.sort_unstable();
        assert_eq!(
            found,
            vec![
                ("decimal", "2.1.1"),
                ("ecto", "3.10.3"),
                ("telemetry", "1.2.1"),
            ],
            "the git-sourced entry has no resolved version"
        );
    }

    #[test]
    fn reads_edges_from_the_dependency_element() {
        let resolved = parse_mix_lock(LOCK).unwrap();
        assert_eq!(deps_of(&resolved, "ecto"), vec!["decimal", "telemetry"]);
        assert!(deps_of(&resolved, "telemetry").is_empty(), "empty dep list");
    }

    #[test]
    fn does_not_mistake_the_build_tools_element_for_dependencies() {
        // Element 4 is `[:mix]` / `[:rebar3]`; only element 5 holds dependencies.
        let resolved = parse_mix_lock(LOCK).unwrap();
        for pkg in &resolved.packages {
            assert!(
                !pkg.dependencies.iter().any(|d| d == "mix" || d == "rebar3"),
                "{} picked up a build tool as a dependency: {:?}",
                pkg.name,
                pkg.dependencies
            );
        }
    }

    #[test]
    fn splits_only_at_the_top_level() {
        let parts = split_top_level(r#":hex, :a, "1.0", [{:b, "~> 1, 2"}], "x""#);
        assert_eq!(parts.len(), 5, "the nested comma must not split: {parts:?}");
        assert_eq!(parts[3].trim(), r#"[{:b, "~> 1, 2"}]"#);
    }

    #[test]
    fn a_brace_inside_a_string_does_not_close_the_entry() {
        let lock = r#"%{
  "weird": {:hex, :weird, "1.0.0", "a}b", [:mix], [{:dep, "~> 1.0", []}], "hexpm", "c"},
  "dep": {:hex, :dep, "2.0.0", "x", [:mix], [], "hexpm", "y"},
}
"#;
        let resolved = parse_mix_lock(lock).unwrap();
        assert_eq!(resolved.packages.len(), 2);
        assert_eq!(deps_of(&resolved, "weird"), vec!["dep"]);
    }

    #[test]
    fn an_aliased_entry_is_named_as_published_and_edges_still_reach_it() {
        let lock = r#"%{
  "app_a": {:hex, :a, "1.0.0", "x", [:mix], [{:my_ecto, "~> 3.0", [hex: :ecto, repo: "hexpm", optional: false]}], "hexpm", "y"},
  "my_ecto": {:hex, :ecto, "3.10.3", "x", [:mix], [], "hexpm", "y"},
}
"#;
        let resolved = parse_mix_lock(lock).unwrap();
        let names: Vec<&str> = resolved.packages.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["a", "ecto"]);
        assert_eq!(resolved.chains().to(&resolved, 1), ["a 1.0.0"]);
    }

    #[test]
    fn an_entry_keeps_the_repository_it_came_from() {
        let lock = r#"%{
  "old": {:hex, :old, "1.0.0", "x", [:mix], []},
  "org": {:hex, :org, "1.0.0", "x", [:mix], [], "hexpm:acme", "y"},
  "own": {:hex, :own, "1.0.0", "x", [:mix], [], "acme", "y"},
  "pub": {:hex, :pub, "1.0.0", "x", [:mix], [], "hexpm", "y"},
}
"#;
        let resolved = parse_mix_lock(lock).unwrap();
        let sources: Vec<_> = resolved
            .packages
            .iter()
            .filter_map(|p| p.source.as_deref())
            .collect();
        assert_eq!(
            sources,
            [
                HEX_SOURCE,
                "registry+hexpm:acme",
                "registry+acme",
                HEX_SOURCE
            ]
        );
        assert!(parse_mix_lock(r#"%{"a": {:hex, :a, "1.0.0", "x", [:mix], [], nope}}"#).is_err());
    }

    #[test]
    fn survives_an_empty_lockfile() {
        let resolved = parse_mix_lock("%{}\n").unwrap();
        assert!(resolved.packages.is_empty());
    }
}
