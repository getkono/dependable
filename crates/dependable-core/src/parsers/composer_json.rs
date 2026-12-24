//! Parser for PHP `composer.json`.
//!
//! Reads `require` and `require-dev` via the JSON scanner. Platform packages
//! (`php`, `ext-*`, `lib-*`, `composer-*`) have no `vendor/name` form and are
//! skipped — only real Packagist packages are version-checked.

use super::Parser;
use super::json_scan::scan_strings;
use super::position::{line_starts, offset_to_line_col};
use crate::error::ParseError;
use crate::item::{DependencyKind, Item, PackageSource};
use crate::manifest::{ManifestKind, ParsedManifest};

const DEP_SECTIONS: &[(&str, DependencyKind)] = &[
    ("require", DependencyKind::Normal),
    ("require-dev", DependencyKind::Dev),
];

/// Parses `composer.json`.
pub struct ComposerJsonParser;

impl Parser for ComposerJsonParser {
    fn parse(&self, content: &str) -> Result<ParsedManifest, ParseError> {
        let starts = line_starts(content);
        let mut items = Vec::new();
        for entry in scan_strings(content) {
            if let [section, name] = entry.path.as_slice()
                && let Some((_, kind)) = DEP_SECTIONS.iter().find(|(key, _)| key == section)
                && is_packagist_package(name)
            {
                let (line, col_start) = offset_to_line_col(&starts, entry.content_start);
                // The span covers the raw, still-escaped text, which is not the
                // constraint recorded beside it. Withhold it, as the other JSON parsers
                // do, so `--fix` never splices a decoded version over escaped source.
                let col_end = if entry.escaped {
                    col_start
                } else {
                    col_start + entry.content_end.saturating_sub(entry.content_start)
                };
                items.push(Item {
                    name: name.clone(),
                    version_constraint: entry.value.clone(),
                    source: PackageSource::Registry,
                    version_line: line,
                    version_col_start: col_start,
                    version_col_end: col_end,
                    registry: None,
                    alias: None,
                    locked_version: None,
                    kind: *kind,
                });
            }
        }
        Ok(ParsedManifest {
            kind: ManifestKind::ComposerJson,
            items,
            alternate_registries: Vec::new(),
            notices: Vec::new(),
        })
    }
}

/// Whether `name` is a real Packagist package (`vendor/name`) rather than a
/// platform requirement (`php`, `ext-mbstring`, `composer-runtime-api`, …).
fn is_packagist_package(name: &str) -> bool {
    name.contains('/')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(content: &str) -> ParsedManifest {
        ComposerJsonParser.parse(content).unwrap()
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
    fn require_dev_is_a_dev_dependency() {
        let content = r#"{
  "require": { "monolog/monolog": "^3.0" },
  "require-dev": { "phpunit/phpunit": "^10.0" }
}"#;
        let m = parse(content);
        let find = |name: &str| m.items.iter().find(|i| i.name == name).unwrap();
        assert_eq!(find("monolog/monolog").kind, DependencyKind::Normal);
        assert_eq!(find("phpunit/phpunit").kind, DependencyKind::Dev);
    }

    #[test]
    fn parses_require_and_skips_platform_packages() {
        let content = r#"{
  "require": {
    "php": ">=8.1",
    "monolog/monolog": "^2.0",
    "ext-mbstring": "*"
  },
  "require-dev": {
    "phpunit/phpunit": "^9.5"
  }
}"#;
        let m = parse(content);
        assert_eq!(m.items.len(), 2);
        let monolog = find(&m, "monolog/monolog");
        assert_eq!(monolog.version_constraint, "^2.0");
        assert_eq!(sliced(content, monolog), "^2.0");
        assert_eq!(find(&m, "phpunit/phpunit").version_constraint, "^9.5");
    }

    /// An escaped constraint's span covers the raw escapes, which are not the
    /// constraint recorded beside it, so the span is withheld rather than offered to
    /// `--fix` as though slicing it gave the constraint back.
    #[test]
    fn an_escaped_constraint_withholds_its_span() {
        let bar = format!("{}u007c", char::from(92u8));
        let content = format!(r#"{{"require": {{"vendor/pkg": "^1.0 {bar}{bar} ^2.0"}}}}"#);
        let m = parse(&content);
        let item = find(&m, "vendor/pkg");
        assert_eq!(item.version_constraint, "^1.0 || ^2.0");
        assert_eq!(item.version_col_start, item.version_col_end);
        assert!(!item.is_rewritable());
        let line = content.lines().nth(item.version_line).unwrap();
        assert!(line[item.version_col_start..].starts_with("^1.0 "));
    }
}
