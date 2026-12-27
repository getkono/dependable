//! Parser for Dart and Flutter's `pubspec.lock`. It records no edges.

use crate::error::ParseError;
use crate::lockfiles::json::{entries, text, web_address};
use crate::lockfiles::resolved::{LockedPackage, ResolvedLockfile};
use crate::yaml::documents;

/// The registry source recorded for packages from pub.dev.
const PUB_SOURCE: &str = "registry+https://pub.dev";

/// Where a hosted package came from. pub.dev's address before its rename is still in older
/// lockfiles, and so are entries that give a bare name, which is always a package there.
fn hosted_source(entry: &serde_json::Value) -> String {
    let url = entry.get("description").and_then(|d| text(d, "url"));
    match url.map(|url| (url, web_address(url))) {
        None | Some((_, Some((_, "pub.dev" | "pub.dartlang.org", _)))) => PUB_SOURCE.to_owned(),
        Some((_, Some((scheme, host, path)))) => format!("registry+{scheme}://{host}{path}"),
        Some((url, None)) => format!("registry+{url}"),
    }
}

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
    let packages = entries(root, "packages")?
        .map(|(name, entry)| {
            let source = match text(entry, "source") {
                Some("hosted") | None => Some(hosted_source(entry)),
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
        for bad in ["", "packages: [http]\n", "packages: none\n", "- packages\n"] {
            assert!(parse_dart_pubspec_lock(bad).is_err(), "{bad:?}");
        }
        let empty = parse_dart_pubspec_lock("packages: {}\n").unwrap();
        assert!(empty.packages.is_empty());
    }

    #[test]
    fn a_hosted_package_keeps_the_server_it_is_hosted_on() {
        let lock = parse_dart_pubspec_lock(
            "packages:
  bare: {description: bare, source: hosted, version: \"1.0.0\"}
  internal:
    description: {name: internal, url: \"https://u:p@pub.corp.example/dart/\"}
    source: hosted
    version: \"1.0.0\"
  renamed:
    description: {name: renamed, url: \"https://pub.dartlang.org\"}
    source: hosted
    version: \"1.0.0\"
",
        )
        .unwrap();
        let sources: Vec<_> = lock.packages.iter().map(|p| p.source.as_deref()).collect();
        assert_eq!(
            sources,
            [
                Some(PUB_SOURCE),
                Some("registry+https://pub.corp.example/dart/"),
                Some(PUB_SOURCE),
            ]
        );
    }
}
