//! Parser for Deno `deno.json` / `deno.jsonc`.
//!
//! Reads the `imports` and `scopes` maps via the JSON(C) scanner (which skips
//! comments). A `jsr:` or `npm:` specifier names a package. An `http(s)` import is kept as
//! [`PackageSource::Unidentified`]: it is code from elsewhere, and nothing says which
//! published package it is. Relative, `node:`, `file:` and `data:` imports bring in
//! nothing and are dropped. An `importMap` is another file, which is not read, so it is
//! recorded as a [`Gap`].

use super::Parser;
use super::json_scan::{JsonStringValue, manifest_strings};
use super::position::{line_starts, offset_to_line_col};
use crate::coverage::{Gap, GapKind};
use crate::error::ParseError;
use crate::item::{DependencyKind, Item, PackageSource};
use crate::manifest::{ManifestKind, ParsedManifest};

/// Parses `deno.json` and `deno.jsonc`.
pub struct DenoJsonParser;

impl Parser for DenoJsonParser {
    fn parse(&self, content: &str) -> Result<ParsedManifest, ParseError> {
        let starts = line_starts(content);
        let mut items = Vec::new();
        let mut gaps = Vec::new();
        for entry in manifest_strings(content)? {
            if is_import_entry(&entry.path)
                && let Some(item) = build_item(&entry, &starts)
            {
                items.push(item);
            } else if matches!(entry.path.as_slice(), [key] if key == "importMap") {
                gaps.push(Gap::new(
                    GapKind::PartialTree,
                    "",
                    format!(
                        "takes imports from the import map `{}`, which is not read; move them \
                         to `imports` here to have them checked",
                        entry.value
                    ),
                ));
            }
        }
        let mut parsed = ParsedManifest::new(ManifestKind::DenoJson, items);
        parsed.gaps = gaps;
        Ok(parsed)
    }
}

/// Whether `path` points at an `imports.<key>` or `scopes.<scope>.<key>` entry.
fn is_import_entry(path: &[String]) -> bool {
    matches!(path, [s, _] if s == "imports")
        || matches!(path, [s, ..] if s == "scopes" && path.len() == 3)
}

/// Build an [`Item`] from an import spec, or `None` for one that brings in no package
/// (a relative path, `node:`, `file:`, `data:`, …).
fn build_item(entry: &JsonStringValue, starts: &[usize]) -> Option<Item> {
    let value = &entry.value;
    let (name, constraint, source, version_offset) = if let Some(rest) = value.strip_prefix("jsr:")
    {
        let (n, c, off) = split_alias(rest, "jsr:".len());
        (n, c, PackageSource::Jsr, off)
    } else if is_url(value) {
        // Named as the project imports it, which stays the same when the URL changes.
        let name = entry.path.last().cloned().unwrap_or_default();
        (name, value.clone(), PackageSource::Unidentified, 0)
    } else {
        let rest = value.strip_prefix("npm:")?;
        let (n, c, off) = split_alias(rest, "npm:".len());
        (n, c, PackageSource::Registry, off)
    };

    // See `package_json::build_item`: an escaped value's decoded offsets do not map onto
    // the source span, so it is anchored at its first source content byte, the span is
    // withheld, and the import is reported but not fixed.
    let (line, col_start, col_end) = if entry.escaped {
        let (line, col) = offset_to_line_col(starts, entry.content_start);
        (line, col, col)
    } else {
        let global_start = entry.content_start + version_offset;
        let (line, col) = offset_to_line_col(starts, global_start);
        (line, col, col + constraint.len())
    };
    Some(Item {
        name,
        version_constraint: constraint,
        source,
        version_line: line,
        version_col_start: col_start,
        version_col_end: col_end,
        registry: None,
        alias: None,
        locked_version: None,
        // `imports`/`scopes` are one flat map with no dev/build distinction to read.
        kind: DependencyKind::Normal,
    })
}

/// Whether `value` is code fetched from a web server.
fn is_url(value: &str) -> bool {
    value.split_once("://").is_some_and(|(scheme, _)| {
        ["http", "https"]
            .iter()
            .any(|s| scheme.eq_ignore_ascii_case(s))
    })
}

/// Split an aliased spec `name@version` (after the `jsr:`/`npm:` prefix), where
/// `name` may be scoped. Returns the name, version, and the version's byte offset
/// within the full value.
///
/// A path into the package may follow either, as in `npm:@scope/name@1/sub`.
fn split_alias(rest: &str, prefix_len: usize) -> (String, String, usize) {
    let scope = if rest.starts_with('@') {
        rest.find('/').map_or(0, |slash| slash + 1)
    } else {
        0
    };
    let end = rest[scope..].find('/').map_or(rest.len(), |at| scope + at);
    let rest = &rest[..end];
    match rest.rfind('@') {
        Some(at) if at > 0 => (
            rest[..at].to_string(),
            rest[at + 1..].to_string(),
            prefix_len + at + 1,
        ),
        _ => (rest.to_string(), String::new(), prefix_len + rest.len()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(content: &str) -> ParsedManifest {
        DenoJsonParser.parse(content).unwrap()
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
    fn every_import_from_elsewhere_is_kept() {
        let content = r#"{
  // import map
  "imports": {
    "@std/path": "jsr:@std/path@^1.0.0",
    "chalk": "npm:chalk@5.3.0",
    "local": "./local.ts",
    "fs": "node:fs",
    "file": "file:///srv/mod.ts",
    "remote": "https://deno.land/x/foo@1.0.0/mod.ts"
  },
  "scopes": { "./old/": { "lodash": "HTTP://esm.sh/lodash@4.17.15" } }
}"#;
        let m = parse(content);
        assert_eq!(m.items.len(), 4);
        assert!(m.gaps.is_empty());
        let path = find(&m, "@std/path");
        assert_eq!(path.source, PackageSource::Jsr);
        assert_eq!(path.version_constraint, "^1.0.0");
        assert_eq!(sliced(content, path), "^1.0.0");
        let chalk = find(&m, "chalk");
        assert_eq!(chalk.source, PackageSource::Registry);
        assert_eq!(sliced(content, chalk), "5.3.0");
        for (name, url) in [
            ("remote", "https://deno.land/x/foo@1.0.0/mod.ts"),
            ("lodash", "HTTP://esm.sh/lodash@4.17.15"),
        ] {
            let item = find(&m, name);
            assert_eq!(item.source, PackageSource::Unidentified);
            assert_eq!(item.version_constraint, url);
            assert!(!item.is_checkable());
        }
    }

    #[test]
    fn an_import_map_in_another_file_is_a_gap_naming_it() {
        let m = parse(r#"{ "importMap": "./import_map.json" }"#);
        assert!(m.items.is_empty());
        assert_eq!(m.gaps.len(), 1);
        assert_eq!(m.gaps[0].kind, GapKind::PartialTree);
        assert!(m.gaps[0].detail.contains("`./import_map.json`"));
        // Only the top-level setting is one.
        assert!(
            parse(r#"{ "tasks": { "importMap": "x" } }"#)
                .gaps
                .is_empty()
        );
    }

    #[test]
    fn parses_scopes() {
        let content = r#"{
  "scopes": {
    "https://example.com/": {
      "@std/assert": "jsr:@std/assert@^1.0.0"
    }
  }
}"#;
        let m = parse(content);
        assert_eq!(find(&m, "@std/assert").source, PackageSource::Jsr);
        assert_eq!(find(&m, "@std/assert").version_constraint, "^1.0.0");
    }

    /// See `package_json`'s test of the same name: the decoded version offset lands
    /// mid-`é` in the source, so an escaped import is anchored at its first source
    /// byte with the span withheld.
    #[test]
    fn an_escaped_values_span_is_a_sliceable_source_position() {
        let content = format!(
            r#"{{"imports": {{"x": "npm:{}u0041ébcd@^1"}}}}"#,
            char::from(92u8)
        );
        let m = parse(&content);
        let item = find(&m, "Aébcd");
        assert_eq!(item.version_constraint, "^1");
        assert_eq!(item.version_col_start, item.version_col_end);
        assert_eq!(sliced(&content, item), "");
        let line = content.lines().nth(item.version_line).unwrap();
        assert!(line[item.version_col_start..].starts_with("npm:"));
    }

    #[test]
    fn a_path_into_a_package_is_not_part_of_its_name() {
        let content = r#"{"imports":{"a":"npm:@s/a/sub","b":"npm:b@^1.2.0/x/y","c":"jsr:@s/c@2"}}"#;
        let m = parse(content);
        let read: Vec<_> = m
            .items
            .iter()
            .map(|i| {
                (
                    i.name.as_str(),
                    &content[i.version_col_start..i.version_col_end],
                )
            })
            .collect();
        assert_eq!(read, [("@s/a", ""), ("b", "^1.2.0"), ("@s/c", "2")]);
    }
}
