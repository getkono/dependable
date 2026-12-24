//! Parser for Dart and Flutter's `pubspec.lock`. It records no edges.

use crate::error::ParseError;
use crate::lockfiles::json::{entries, text};
use crate::lockfiles::resolved::{LockedPackage, ResolvedLockfile};
use crate::yaml::documents;

/// Parse `pubspec.lock`.
///
/// # Errors
/// When it is not YAML, or does not hold a `packages` map.
pub fn parse_dart_pubspec_lock(content: &str) -> Result<ResolvedLockfile, ParseError> {
    let documents = documents(content)?;
    let Some(root) = documents.first().filter(|d| d.get("packages").is_some()) else {
        return Err(ParseError::Structural(
            "pubspec.lock has no packages".to_owned(),
        ));
    };
    let packages = entries(root, "packages")
        .map(|(name, entry)| {
            let source = match text(entry, "source") {
                Some("hosted") | None => Some("registry+https://pub.dev".to_owned()),
                // Part of the Flutter or Dart SDK, or of this repository.
                Some("sdk" | "path") => None,
                Some(other) => Some(format!("{other}+")),
            };
            let version = text(entry, "version").map(str::to_owned);
            LockedPackage::new(name.clone(), version, source, Vec::new())
        })
        .collect();
    Ok(ResolvedLockfile::from_packages(packages))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packages_are_read_with_where_they_came_from() {
        let lock = parse_dart_pubspec_lock(
            "packages:
  flutter: {dependency: \"direct main\", source: sdk, version: \"0.0.0\"}
  http:
    description: {name: http, url: \"https://pub.dev\"}
    source: hosted
    version: \"1.1.0\"
  forked: {source: git, version: \"1.0.0\"}
sdks:
  dart: \">=2.12.0 <3.0.0\"
",
        )
        .unwrap();
        let read: Vec<_> = lock
            .packages
            .iter()
            .map(|p| (p.label(), p.source.as_deref()))
            .collect();
        assert_eq!(
            read,
            [
                ("flutter 0.0.0".to_owned(), None),
                ("forked 1.0.0".to_owned(), Some("git+")),
                ("http 1.1.0".to_owned(), Some("registry+https://pub.dev")),
            ]
        );
        assert!(parse_dart_pubspec_lock("").is_err());
    }
}
