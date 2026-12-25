//! Parser for `pnpm-workspace.yaml`: its catalogs and overrides.

use super::Parser;
use super::package_json::{Catalogs, items};
use crate::error::ParseError;
use crate::manifest::{ManifestKind, ParsedManifest};
use crate::yaml::strings;

/// Parses `pnpm-workspace.yaml`.
pub struct PnpmWorkspaceParser;

impl Parser for PnpmWorkspaceParser {
    fn parse(&self, content: &str) -> Result<ParsedManifest, ParseError> {
        let entries = strings(content)?;
        let items = items(content, &entries, &Catalogs::default());
        Ok(ParsedManifest::new(ManifestKind::PnpmWorkspaceYaml, items))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::item::{DependencyKind, Item, PackageSource};

    fn parse(content: &str) -> ParsedManifest {
        PnpmWorkspaceParser.parse(content).unwrap()
    }

    fn sliced<'a>(content: &'a str, item: &Item) -> &'a str {
        let line = content.lines().nth(item.version_line).unwrap();
        &line[item.version_col_start..item.version_col_end]
    }

    #[test]
    fn catalog_entries_are_declarations() {
        let content = "catalog:\n  react: ^18.0.0\n";
        let m = parse(content);
        assert_eq!(m.items[0].kind, DependencyKind::Workspace);
    }

    #[test]
    fn parses_default_catalog_and_named_catalogs() {
        let content = "packages:\n  - 'pkgs/*'\n\ncatalog:\n  react: ^18.2.0\n  lodash: \"4.17.21\"  # pinned\n\ncatalogs:\n  legacy:\n    react: ^17.0.0\n";
        let m = parse(content);

        let react: Vec<&str> = m
            .items
            .iter()
            .filter(|i| i.name == "react")
            .map(|i| i.version_constraint.as_str())
            .collect();
        assert!(react.contains(&"^18.2.0"));
        assert!(react.contains(&"^17.0.0"));

        let lodash = m.items.iter().find(|i| i.name == "lodash").unwrap();
        assert_eq!(lodash.version_constraint, "4.17.21");
        assert_eq!(sliced(content, lodash), "4.17.21"); // quotes excluded
        assert_eq!(lodash.source, PackageSource::Registry);
    }

    #[test]
    fn records_unquoted_value_position() {
        let content = "catalog:\n  react: ^18.2.0\n";
        let m = parse(content);
        let react = m.items.iter().find(|i| i.name == "react").unwrap();
        assert_eq!(sliced(content, react), "^18.2.0");
    }

    #[test]
    fn ignores_non_catalog_sections() {
        let content = "packages:\n  - 'pkgs/*'\nonlyBuiltDependencies:\n  - esbuild\n";
        let m = parse(content);
        assert!(m.items.is_empty());
    }

    #[test]
    fn flow_style_quoted_keys_and_overrides_are_read() {
        let content = "catalog: { react: ^18.2.0, \"@types/node\": '^20.0.0' }\ncatalogs:\n  'old':\n    \"vue\" : npm:@vue/compat@^3.0.0\noverrides:\n  \"foo@2>bar\": 1.2.3\n";
        let m = parse(content);
        let read: Vec<_> = m
            .items
            .iter()
            .map(|i| (i.name.as_str(), sliced(content, i), i.kind))
            .collect();
        assert_eq!(
            read,
            [
                ("react", "^18.2.0", DependencyKind::Workspace),
                ("@types/node", "^20.0.0", DependencyKind::Workspace),
                ("@vue/compat", "^3.0.0", DependencyKind::Workspace),
                ("bar", "1.2.3", DependencyKind::Override),
            ]
        );
    }

    #[test]
    fn a_column_is_counted_in_bytes() {
        let content = "catalog: { \"é\": ^1.0.0 }\n";
        assert_eq!(sliced(content, &parse(content).items[0]), "^1.0.0");
    }

    #[test]
    fn a_malformed_file_is_an_error() {
        assert!(
            PnpmWorkspaceParser
                .parse("catalog: { react: ^18\n")
                .is_err()
        );
    }
}
