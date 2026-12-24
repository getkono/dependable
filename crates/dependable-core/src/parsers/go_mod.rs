//! Go's `go.mod` and `go.work` files.
//!
//! The parser is strict, as Go's is: a line it does not understand is an error, since
//! skipping it could drop a dependency.

use std::cmp::Ordering;

use super::Parser;
use crate::coverage::{Gap, GapKind};
use crate::ecosystem::Ecosystem;
use crate::error::ParseError;
use crate::item::{DependencyKind, Item, PackageSource};
use crate::manifest::{ManifestKind, ParsedManifest};
use crate::semver::{compare_versions, normalize_version};

/// The name advisories file Go's standard library under.
pub const STDLIB: &str = "stdlib";

/// Parses `go.mod`.
pub struct GoModParser;

/// Everything a `go.mod` or `go.work` states that decides which code is built.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct GoMod {
    /// The module's own path.
    pub module: Option<String>,
    /// The `// Deprecated:` note on the `module` line.
    pub deprecated: Option<String>,
    /// The `go` line: the lowest Go version that may build it.
    pub go: Option<String>,
    /// The `toolchain` line, without its `go` prefix.
    pub toolchain: Option<String>,
    /// The `require` lines.
    pub requires: Vec<Require>,
    /// The `replace` lines.
    pub replaces: Vec<Replace>,
    /// The `retract` lines.
    pub retracts: Vec<Retract>,
    /// The `use` directories of a `go.work`.
    pub uses: Vec<String>,
}

/// One `require` line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Require {
    /// The module path.
    pub path: String,
    /// The version, as written.
    pub version: String,
    /// Whether it is marked `// indirect`.
    pub indirect: bool,
    line: usize,
    start: usize,
    end: usize,
}

/// One `replace` line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Replace {
    /// The module replaced.
    pub path: String,
    /// The one version replaced, or `None` for all of them.
    pub version: Option<String>,
    /// The replacement: a module path, or a directory when there is no version.
    pub with: String,
    /// The replacement's version.
    pub with_version: Option<String>,
}

/// One `retract` entry: the versions from `low` to `high`, both included.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Retract {
    /// The first version retracted.
    pub low: String,
    /// The last version retracted.
    pub high: String,
    /// The author's reason, from the comment.
    pub why: String,
}

impl Retract {
    /// Whether `version` was retracted.
    #[must_use]
    pub fn covers(&self, version: &str) -> bool {
        let order = |a: &str, b: &str| compare_versions(Ecosystem::Go, a, b);
        order(version, &self.low).is_some_and(Ordering::is_ge)
            && order(version, &self.high).is_some_and(Ordering::is_le)
    }
}

/// One word of a line, unquoted, with the span it was written in.
struct Word {
    text: String,
    start: usize,
    end: usize,
}

impl GoMod {
    /// Parse a `go.mod` or `go.work`.
    ///
    /// # Errors
    /// [`ParseError::Structural`] naming the first line that is not valid.
    pub fn parse(content: &str) -> Result<Self, ParseError> {
        let content = content.strip_prefix('\u{feff}').unwrap_or(content);
        let mut out = Self::default();
        let mut block: Option<String> = None;
        // The comment lines directly above, which is where a reason is usually given.
        let mut above: Vec<&str> = Vec::new();
        for (number, line) in content.lines().enumerate() {
            let bad = |why: &str| ParseError::Structural(format!("line {}: {why}", number + 1));
            let (mut words, comment) = words(line).ok_or_else(|| bad("an unclosed quote"))?;
            if words.is_empty() {
                match comment {
                    Some(comment) => above.push(comment),
                    None => above.clear(),
                }
                continue;
            }
            let notes = [above.join(" "), comment.unwrap_or_default().to_owned()];
            let notes = notes.join(" ").trim().to_owned();
            above.clear();
            let verb = if let Some(verb) = &block {
                if words[0].text == ")" {
                    if words.len() > 1 {
                        return Err(bad("something follows `)`"));
                    }
                    block = None;
                    continue;
                }
                verb.clone()
            } else {
                let verb = words.remove(0).text;
                match words.iter().map(|w| w.text.as_str()).collect::<Vec<_>>()[..] {
                    ["("] => {
                        block = Some(verb);
                        continue;
                    }
                    ["(", ")"] => continue,
                    _ => verb,
                }
            };
            out.line(&verb, &words, &notes, comment.unwrap_or_default(), number)
                .ok_or_else(|| bad(&format!("not a valid `{verb}`")))?;
        }
        if block.is_some() {
            return Err(ParseError::Structural("a `(` is never closed".to_owned()));
        }
        Ok(out)
    }

    fn line(
        &mut self,
        verb: &str,
        words: &[Word],
        notes: &str,
        comment: &str,
        number: usize,
    ) -> Option<()> {
        let texts: Vec<&str> = words.iter().map(|w| w.text.as_str()).collect();
        match (verb, &texts[..]) {
            ("module", [path]) => {
                self.module = Some((*path).to_owned());
                self.deprecated = notes
                    .split_once("Deprecated:")
                    .map(|(_, why)| why.trim().to_owned());
            }
            ("go", [version]) => self.go = Some((*version).to_owned()),
            ("toolchain", [name]) => {
                self.toolchain = name.strip_prefix("go").map(str::to_owned);
            }
            ("require", [path, version]) => self.requires.push(Require {
                path: (*path).to_owned(),
                version: (*version).to_owned(),
                indirect: comment.split([';', ' ']).any(|word| word == "indirect"),
                line: number,
                start: words[1].start,
                end: words[1].end,
            }),
            ("replace", [path, rest @ ..]) => {
                let (version, target) = match rest {
                    ["=>", target @ ..] => (None, target),
                    [version, "=>", target @ ..] => (Some((*version).to_owned()), target),
                    _ => return None,
                };
                let (with, with_version) = match target {
                    [with] => (with, None),
                    [with, version] => (with, Some((*version).to_owned())),
                    _ => return None,
                };
                self.replaces.push(Replace {
                    path: (*path).to_owned(),
                    version,
                    with: (*with).to_owned(),
                    with_version,
                });
            }
            ("retract", entry) => {
                let (low, high) = match entry {
                    ["[", low, ",", high, "]"] => (low, high),
                    [one] => (one, one),
                    _ => return None,
                };
                self.retracts.push(Retract {
                    low: (*low).to_owned(),
                    high: (*high).to_owned(),
                    why: notes.to_owned(),
                });
            }
            ("use", [dir]) => self.uses.push((*dir).to_owned()),
            // Nothing here chooses what is built.
            ("exclude", [_, _]) | ("godebug" | "tool" | "ignore", [_, ..]) => {}
            _ => return None,
        }
        Some(())
    }

    /// The replacement in force for `path` at `version`, one naming the version first.
    #[must_use]
    pub fn replacement(&self, path: &str, version: &str) -> Option<&Replace> {
        let of = |wanted: Option<&str>| {
            self.replaces
                .iter()
                .rfind(|r| r.path == path && r.version.as_deref() == wanted)
        };
        of(Some(version)).or_else(|| of(None))
    }

    /// The lowest standard library version that can be built with, as advisories spell
    /// it (`1.21rc2` is `1.21.0-rc.2`), and the text it came from.
    #[must_use]
    pub fn stdlib(&self) -> Option<(String, &str)> {
        [&self.go, &self.toolchain]
            .into_iter()
            .flatten()
            .filter_map(|text| Some((go_release(text)?, text.as_str())))
            .max_by(|(a, _), (b, _)| {
                compare_versions(Ecosystem::Go, a, b).unwrap_or(Ordering::Equal)
            })
    }

    /// Whether the file lists every module the build uses: since Go 1.17 it does.
    fn is_complete(&self) -> bool {
        self.requires.is_empty()
            || self.go.as_deref().and_then(go_release).is_some_and(|go| {
                compare_versions(Ecosystem::Go, &go, "1.17.0-0").is_some_and(Ordering::is_ge)
            })
    }
}

/// A Go release (`1.21`, `1.21.3`, `1.21rc2`, `1.21.3-custom`) as semver.
#[must_use]
pub fn go_release(text: &str) -> Option<String> {
    let text = text.split_once('-').map_or(text, |(release, _)| release);
    let end = text
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(text.len());
    let (numbers, pre) = text.split_at(end);
    let mut parts: Vec<u64> = Vec::new();
    for part in numbers.split('.') {
        parts.push(part.parse().ok()?);
    }
    if !(2..=3).contains(&parts.len()) {
        return None;
    }
    parts.resize(3, 0);
    let release = format!("{}.{}.{}", parts[0], parts[1], parts[2]);
    if pre.is_empty() {
        return Some(release);
    }
    let digits = pre.find(|c: char| c.is_ascii_digit())?;
    let (kind, number) = pre.split_at(digits);
    let number: u64 = number.parse().ok()?;
    matches!(kind, "rc" | "beta").then(|| format!("{release}-{kind}.{number}"))
}

/// Split a line into words and its comment. `None` when a quote is not closed.
fn words(line: &str) -> Option<(Vec<Word>, Option<&str>)> {
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(c) = line[at..].chars().next() {
        let rest = &line[at..];
        if c.is_whitespace() {
            at += c.len_utf8();
        } else if let Some(comment) = rest.strip_prefix("//") {
            return Some((out, Some(comment.trim())));
        } else {
            let (text, len) = if matches!(c, '"' | '`') {
                let close = rest[1..].find(c)?;
                (&rest[1..=close], close + 2)
            } else if matches!(c, '(' | ')' | '[' | ']' | ',') {
                (&rest[..1], 1)
            } else {
                let end = rest
                    .find(|c: char| c.is_whitespace() || "()[],".contains(c))
                    .unwrap_or(rest.len());
                let end = rest[..end].find("//").unwrap_or(end);
                (&rest[..end], end)
            };
            out.push(Word {
                text: text.to_owned(),
                start: at,
                end: at + len,
            });
            at += len;
        }
    }
    Some((out, None))
}

impl Parser for GoModParser {
    fn parse(&self, content: &str) -> Result<ParsedManifest, ParseError> {
        let file = GoMod::parse(content)?;
        let mut items: Vec<Item> = file.requires.iter().map(required).collect();
        apply_replacements(&mut items, &file);
        if let Some((version, _)) = file.stdlib() {
            let mut item = Item::locked(STDLIB, Some(version));
            item.kind = DependencyKind::Normal;
            items.push(item);
        }
        let mut parsed = ParsedManifest::new(ManifestKind::GoMod, items);
        if !file.is_complete() {
            parsed.gaps.push(Gap::new(
                GapKind::PartialTree,
                "",
                "before `go 1.17` this file names only part of what is built; raise its `go` \
                 line and run `go mod tidy` to list the rest",
            ));
        }
        Ok(parsed)
    }
}

/// A `go.mod` version is the *resolved* version (Go's minimum-version selection), so it
/// is both the constraint, as written, and the locked version.
fn required(require: &Require) -> Item {
    // Anything else is a branch or commit `go mod tidy` has yet to resolve.
    let resolved = require.version.starts_with('v')
        && ::semver::Version::parse(&normalize_version(&require.version)).is_ok();
    Item {
        name: require.path.clone(),
        version_constraint: require.version.clone(),
        source: PackageSource::Registry,
        version_line: require.line,
        version_col_start: require.start,
        version_col_end: require.end,
        registry: None,
        alias: None,
        locked_version: resolved.then(|| normalize_version(&require.version)),
        kind: if require.indirect {
            DependencyKind::Indirect
        } else {
            DependencyKind::Normal
        },
    }
}

/// Put the code that is really built in place of each module `file` replaces.
pub fn apply_replacements(items: &mut [Item], file: &GoMod) {
    for item in items {
        // A `go.work` replacement goes by the module's own name, like the first one did.
        let declared = item.declared_name().to_owned();
        let version = item.version_constraint.clone();
        let Some(replace) = file.replacement(&declared, &version) else {
            continue;
        };
        // The line that decides is the `replace`, so there is nothing to rewrite here.
        item.version_col_end = item.version_col_start;
        match &replace.with_version {
            None => item.source = PackageSource::Local,
            Some(with) => {
                item.source = PackageSource::Registry;
                item.alias = (replace.with != declared).then_some(declared);
                item.name.clone_from(&replace.with);
                item.version_constraint.clone_from(with);
                item.locked_version = Some(normalize_version(with));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(content: &str) -> ParsedManifest {
        GoModParser.parse(content).unwrap()
    }

    fn find<'a>(m: &'a ParsedManifest, name: &str) -> &'a Item {
        m.items.iter().find(|i| i.name == name).unwrap()
    }

    fn sliced<'a>(content: &'a str, item: &Item) -> &'a str {
        let line = content.lines().nth(item.version_line).unwrap();
        &line[item.version_col_start..item.version_col_end]
    }

    /// `go mod tidy` marks requirements no package imports directly as `// indirect`;
    /// those are transitive, not direct dependencies of the module.
    #[test]
    fn indirect_requirements_are_marked() {
        let content = "module example.com/m\n\nrequire (\n\tgithub.com/foo/bar v1.2.3\n\tgolang.org/x/sync v0.7.0 // indirect\n)\n";
        let m = parse(content);
        assert_eq!(find(&m, "github.com/foo/bar").kind, DependencyKind::Normal);
        let indirect = find(&m, "golang.org/x/sync");
        assert_eq!(indirect.kind, DependencyKind::Indirect);
        assert!(!indirect.kind.is_direct());
    }

    #[test]
    fn parses_block_and_single_require() {
        let content = "module example.com/m\n\ngo 1.21\n\nrequire github.com/foo/bar v1.2.3\n\nrequire (\n\tgithub.com/baz/qux v0.4.5\n\tgolang.org/x/sync v0.7.0 // indirect\n)\n";
        let m = parse(content);
        assert_eq!(m.items.len(), 4, "with the standard library");
        assert_eq!(find(&m, "github.com/foo/bar").version_constraint, "v1.2.3");
        assert_eq!(find(&m, "github.com/baz/qux").version_constraint, "v0.4.5");
        assert_eq!(find(&m, "golang.org/x/sync").version_constraint, "v0.7.0");
        assert_eq!(
            find(&m, "github.com/foo/bar").source,
            PackageSource::Registry
        );
    }

    #[test]
    fn records_version_positions() {
        let content = "require (\n\tgithub.com/foo/bar/v2 v2.3.4\n)\n";
        let m = parse(content);
        let it = find(&m, "github.com/foo/bar/v2");
        assert_eq!(it.version_constraint, "v2.3.4");
        assert_eq!(sliced(content, it), "v2.3.4");
    }

    #[test]
    fn records_resolved_version_as_locked() {
        let content = "require github.com/foo/bar v1.2.3\n";
        let m = parse(content);
        // Keeps the `v` for display/fix, but records normalized semver as locked.
        assert_eq!(find(&m, "github.com/foo/bar").version_constraint, "v1.2.3");
        assert_eq!(
            find(&m, "github.com/foo/bar").locked_version.as_deref(),
            Some("1.2.3")
        );
    }

    #[test]
    fn a_replacement_is_what_gets_built() {
        let content = "require (\n\ta.com/x v1.0.0\n\tb.com/y v1.1.0\n\tc.com/z v1.2.0\n\td.com/w v1.3.0\n)\n\nreplace a.com/x => ../local\nreplace (\n\tb.com/y => fork.com/y v1.9.0\n\tc.com/z v1.2.0 => c.com/z v1.2.5\n\td.com/w v9.9.9 => ./elsewhere\n)\nexclude a.com/x v0.1.0\n";
        let m = parse(content);
        assert_eq!(find(&m, "a.com/x").source, PackageSource::Local);
        let fork = find(&m, "fork.com/y");
        assert_eq!(fork.locked_version.as_deref(), Some("1.9.0"));
        assert_eq!(fork.alias.as_deref(), Some("b.com/y"));
        assert!(!fork.is_rewritable());
        assert_eq!(find(&m, "c.com/z").locked_version.as_deref(), Some("1.2.5"));
        // For another version, so it changes nothing.
        assert_eq!(find(&m, "d.com/w").source, PackageSource::Registry);
    }

    #[test]
    fn the_standard_library_is_the_newer_of_go_and_toolchain() {
        for (content, expected) in [
            ("go 1.21\n", "1.21.0"),
            ("go 1.21rc2\n", "1.21.0-rc.2"),
            ("go 1.21.0\ntoolchain go1.22.3\n", "1.22.3"),
            ("go 1.23.1\ntoolchain go1.22.3-custom\n", "1.23.1"),
            ("go 1.21.0\ntoolchain default\n", "1.21.0"),
        ] {
            let m = parse(content);
            let stdlib = find(&m, STDLIB);
            assert_eq!(
                stdlib.locked_version.as_deref(),
                Some(expected),
                "{content}"
            );
            assert!(!stdlib.is_rewritable());
        }
    }

    #[test]
    fn a_list_from_before_go_1_17_is_known_to_be_partial() {
        for (content, partial) in [
            ("require a.com/x v1.0.0\n", true),
            ("go 1.16\nrequire a.com/x v1.0.0\n", true),
            ("go 1.17\nrequire a.com/x v1.0.0\n", false),
            ("go 1.12\n", false),
        ] {
            assert_eq!(!parse(content).gaps.is_empty(), partial, "{content}");
        }
    }

    #[test]
    fn quoting_and_empty_blocks_are_read_as_go_reads_them() {
        let content = "\u{feff}module \"example.com/m\" // Deprecated: use m2\nrequire ()\nrequire `a.com/x` \"v1.2.3\"// indirect; pinned\nretract [v1.0.0, v1.0.5] // broken\n// leaked a key\nretract v1.1.0\n";
        let file = GoMod::parse(content).unwrap();
        assert_eq!(file.module.as_deref(), Some("example.com/m"));
        assert_eq!(file.deprecated.as_deref(), Some("use m2"));
        assert_eq!(file.requires[0].path, "a.com/x");
        assert!(file.requires[0].indirect);
        assert!(file.retracts[0].covers("1.0.3") && !file.retracts[0].covers("1.0.6"));
        assert_eq!(file.retracts[1].why, "leaked a key");
    }

    #[test]
    fn a_line_go_would_reject_is_an_error() {
        for content in [
            "require a.com/x\n",
            "require (\n\ta.com/x v1.0.0\n",
            "require \"a.com/x v1.0.0\n",
            "requires a.com/x v1.0.0\n",
            "replace a.com/x b.com/y\n",
            "<<<<<<< HEAD\n",
        ] {
            assert!(GoModParser.parse(content).is_err(), "{content}");
        }
    }

    /// `go mod tidy` replaces a branch name with a version. Until then there is none.
    #[test]
    fn a_branch_is_not_a_version() {
        let m = parse("go 1.21\nrequire a.com/x master\n");
        assert_eq!(find(&m, "a.com/x").locked_version, None);
    }
}
