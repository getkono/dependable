//! Parser for Deno `deno.json` / `deno.jsonc`.
//!
//! Reads the `imports` and `scopes` maps via the JSON(C) scanner (which skips
//! comments), keeping only `jsr:` and `npm:` specifiers. URL/relative/`node:`/
//! `file:` imports are not registry dependencies and are dropped.

use super::Parser;
use super::json_scan::{JsonStringValue, manifest_strings};
use super::position::{line_starts, offset_to_line_col};
use crate::error::ParseError;
use crate::item::{DependencyKind, Item, PackageSource};
use crate::manifest::{ManifestKind, ParsedManifest};

/// Parses `deno.json` and `deno.jsonc`.
pub struct DenoJsonParser;

impl Parser for DenoJsonParser {
    fn parse(&self, content: &str) -> Result<ParsedManifest, ParseError> {
        let starts = line_starts(content);
        let mut items = Vec::new();
        for entry in manifest_strings(content)? {
            if is_import_entry(&entry.path)
                && let Some(item) = build_item(&entry, &starts)
            {
                items.push(item);
            }
        }
        Ok(ParsedManifest::new(ManifestKind::DenoJson, items))
    }
}

/// Whether `path` points at an `imports.<key>` or `scopes.<scope>.<key>` entry.
fn is_import_entry(path: &[String]) -> bool {
    matches!(path, [s, _] if s == "imports")
        || matches!(path, [s, ..] if s == "scopes" && path.len() == 3)
}

/// Build an [`Item`] from an import spec, or `None` for non-registry specifiers
/// (URLs, relative paths, `node:`, `file:`, `data:`, …).
fn build_item(entry: &JsonStringValue, starts: &[usize]) -> Option<Item> {
    let value = &entry.value;
    let (name, constraint, source, version_offset) = if let Some(rest) = value.strip_prefix("jsr:")
    {
        let (n, c, off) = split_alias(rest, "jsr:".len());
        (n, c, PackageSource::Jsr, off)
    } else {
        // Anything that is not a `jsr:` or `npm:` specifier is a URL, a relative path,
        // or a `node:`/`file:`/`data:` scheme — none of which name a registry package.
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
    fn parses_imports_keeping_only_jsr_and_npm() {
        let content = r#"{
  // import map
  "imports": {
    "@std/path": "jsr:@std/path@^1.0.0",
    "chalk": "npm:chalk@5.3.0",
    "local": "./local.ts",
    "remote": "https://deno.land/x/foo@1.0.0/mod.ts"
  }
}"#;
        let m = parse(content);
        assert_eq!(m.items.len(), 2);
        let path = find(&m, "@std/path");
        assert_eq!(path.source, PackageSource::Jsr);
        assert_eq!(path.version_constraint, "^1.0.0");
        assert_eq!(sliced(content, path), "^1.0.0");
        let chalk = find(&m, "chalk");
        assert_eq!(chalk.source, PackageSource::Registry);
        assert_eq!(sliced(content, chalk), "5.3.0");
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
