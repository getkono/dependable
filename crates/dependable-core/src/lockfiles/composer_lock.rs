//! Parser for PHP `composer.lock`.
//!
//! Composer resolves one version per package, so a bare name is an unambiguous
//! edge reference. Platform requirements (`php`, `ext-*`, …) are constraints on the
//! runtime rather than packages, and are not part of the graph.

use serde_json::Value;

use crate::error::ParseError;
use crate::lockfiles::json::{names, object, text, web_address};
use crate::lockfiles::resolved::{LockedPackage, ResolvedLockfile};

/// The lockfile arrays holding resolved packages.
const SECTIONS: &[&str] = &["packages", "packages-dev"];

/// The registry source recorded for packages from Packagist.
const COMPOSER_SOURCE: &str = "registry+https://repo.packagist.org";

/// Where a package came from, as [`LockedPackage::source`] spells it.
///
/// The files of a Packagist package are on a git forge, where those of a private one can
/// be too. What tells them apart is the notification address, which Composer writes for
/// every package Packagist lists and for none from a bare repository.
fn origin(entry: &Value) -> Option<String> {
    let of = |table: &str, field| entry.get(table).and_then(|table| text(table, field));
    if of("dist", "type") == Some("path") {
        return None;
    }
    let listed_by = text(entry, "notification-url").and_then(web_address);
    if let Some((_, "packagist.org" | "repo.packagist.org", _)) = listed_by {
        return Some(COMPOSER_SOURCE.to_owned());
    }
    let served_by = of("dist", "url").and_then(web_address);
    if let Some((scheme, host, path)) = listed_by.or(served_by) {
        return Some(format!("registry+{scheme}://{host}{path}"));
    }
    Some(match of("source", "url") {
        Some(url) => format!("{}+{url}", of("source", "type").unwrap_or("git")),
        None => "an unknown source".to_owned(),
    })
}

/// Parse `composer.lock` into a [`ResolvedLockfile`], preserving edges.
///
/// Reads the `packages` and `packages-dev` arrays. Names are given in lowercase, since
/// Composer does not tell case apart, and the leading `v` of a version tag is stripped so it
/// parses as semver.
///
/// # Errors
/// When it is not JSON, has no `packages`, a list in it is not one, or a package has no name.
pub fn parse_composer_lock(content: &str) -> Result<ResolvedLockfile, ParseError> {
    let malformed = |why: String| ParseError::Structural(format!("composer.lock: {why}"));
    let root = object(content, "composer.lock")?;
    let mut packages = Vec::new();
    for section in SECTIONS {
        let list = match root.get(*section) {
            Some(Value::Array(list)) => list,
            // Written before the first development dependency is.
            None | Some(Value::Null) if *section == "packages-dev" => continue,
            _ => return Err(malformed(format!("`{section}` is not a list"))),
        };
        for (at, entry) in list.iter().enumerate() {
            let name = text(entry, "name")
                .filter(|name| !name.is_empty())
                .ok_or_else(|| malformed(format!("entry {at} of `{section}` has no name")))?;
            let requires = match entry.get("require") {
                // PHP writes a map with nothing in it as a list.
                Some(Value::Array(none)) if none.is_empty() => Vec::new(),
                _ => names(entry, &["require"])?,
            };
            packages.push(LockedPackage::new(
                name.to_ascii_lowercase(),
                text(entry, "version").map(strip_v),
                origin(entry),
                requires
                    .into_iter()
                    .filter(|name| !is_platform_requirement(name))
                    .map(|name| name.to_ascii_lowercase())
                    .collect(),
            ));
        }
    }
    Ok(ResolvedLockfile::from_packages(packages))
}

/// Whether a `require` key names the runtime rather than a package.
///
/// Composer treats `php`, `hhvm`, itself with its two APIs, and the `ext-`/`lib-` families
/// as **platform** requirements: they are satisfied by the environment and never appear as
/// resolved packages, so they are not graph nodes. Every package has a vendor in its name,
/// as `php-http/client` and `composer/semver` do, and none of these does.
fn is_platform_requirement(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    !lower.contains('/')
        && (matches!(
            lower.as_str(),
            "php" | "hhvm" | "composer" | "composer-plugin-api" | "composer-runtime-api"
        ) || lower.starts_with("php-")
            || lower.starts_with("ext-")
            || lower.starts_with("lib-"))
}

/// Strip a single leading `v` from a composer version tag (`v2.1.0` → `2.1.0`).
fn strip_v(version: &str) -> String {
    version.strip_prefix('v').unwrap_or(version).to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ecosystem::Ecosystem;
    use crate::item::Item;

    const LOCK: &str = r#"{
  "packages": [
    { "name": "monolog/monolog", "version": "2.1.0",
      "require": { "php": ">=7.2", "psr/log": "^1.0", "ext-json": "*" } },
    { "name": "psr/log", "version": "v1.1.4", "require": { "php": ">=5.3.0" } }
  ],
  "packages-dev": [
    { "name": "phpunit/phpunit", "version": "9.5.0",
      "require": { "monolog/monolog": "^2.0" } }
  ]
}"#;

    fn deps_of<'a>(lock: &'a ResolvedLockfile, name: &str) -> Vec<&'a str> {
        let pkg = lock
            .packages
            .iter()
            .find(|p| p.name == name)
            .expect("package present");
        pkg.dependencies
            .iter()
            .filter_map(|d| lock.resolve(d))
            .map(|i| lock.packages[i].name.as_str())
            .collect()
    }

    #[test]
    fn reads_packages_from_both_sections() {
        let resolved = parse_composer_lock(LOCK).unwrap();
        let mut names: Vec<&str> = resolved.packages.iter().map(|p| p.name.as_str()).collect();
        names.sort_unstable();
        assert_eq!(names, vec!["monolog/monolog", "phpunit/phpunit", "psr/log"]);
    }

    #[test]
    fn keeps_real_edges_and_drops_platform_requirements() {
        let resolved = parse_composer_lock(LOCK).unwrap();
        assert_eq!(
            deps_of(&resolved, "monolog/monolog"),
            vec!["psr/log"],
            "php and ext-json are runtime constraints, not packages"
        );
        assert!(deps_of(&resolved, "psr/log").is_empty());
    }

    #[test]
    fn edges_a_dev_package_to_the_package_it_requires() {
        let resolved = parse_composer_lock(LOCK).unwrap();
        assert_eq!(
            deps_of(&resolved, "phpunit/phpunit"),
            vec!["monolog/monolog"]
        );
    }

    #[test]
    fn strips_a_leading_v_from_the_version_tag() {
        let resolved = parse_composer_lock(LOCK).unwrap();
        let psr = resolved
            .packages
            .iter()
            .find(|p| p.name == "psr/log")
            .expect("psr/log");
        assert_eq!(psr.version.as_deref(), Some("1.1.4"));
    }

    #[test]
    fn treats_every_platform_family_as_a_non_package() {
        for name in [
            "php",
            "PHP",
            "php-64bit",
            "ext-mbstring",
            "lib-curl",
            "composer",
            "composer-plugin-api",
            "composer-runtime-api",
            "hhvm",
        ] {
            assert!(is_platform_requirement(name), "{name} should be platform");
        }
        for name in [
            "psr/log",
            "phpunit/phpunit",
            "league/flysystem",
            "composer/semver",
            "composer/composer",
            "php-http/client",
            "lib-corp/thing",
        ] {
            assert!(!is_platform_requirement(name), "{name} is a real package");
        }
    }

    #[test]
    fn only_a_package_packagist_lists_is_from_packagist() {
        let source = |fields: &str| {
            let lock =
                format!(r#"{{"packages": [{{"name": "acme/a", "version": "1.0.0", {fields}}}]}}"#);
            parse_composer_lock(&lock).unwrap().packages[0]
                .source
                .clone()
        };
        let forge = r#""source": {"type": "git", "url": "https://github.com/acme/a.git"},
            "dist": {"type": "zip", "url": "https://api.github.com/repos/acme/a/zipball/abc"}"#;
        let packagist = r#""notification-url": "https://packagist.org/downloads/""#;
        assert_eq!(
            source(&format!("{forge}, {packagist}")).as_deref(),
            Some(COMPOSER_SOURCE)
        );
        for (fields, expected) in [
            // The same package, from a `vcs` repository.
            (
                forge,
                "registry+https://api.github.com/repos/acme/a/zipball/abc",
            ),
            (
                r#""dist": {"type": "zip", "url": "https://u:p@satis.corp/dist/a.zip?t=x"}"#,
                "registry+https://satis.corp/dist/a.zip",
            ),
            (
                r#""notification-url": "https://packages.drupal.org/8/downloads""#,
                "registry+https://packages.drupal.org/8/downloads",
            ),
            (
                r#""source": {"type": "git", "url": "git@corp:a.git"}"#,
                "git+git@corp:a.git",
            ),
            (r#""type": "metapackage""#, "an unknown source"),
        ] {
            assert_eq!(source(fields).as_deref(), Some(expected), "{fields}");
        }
        let path = r#""dist": {"type": "path", "url": "../a", "reference": "abc"}"#;
        assert_eq!(source(path), None, "a path package is first-party");
    }

    #[test]
    fn survives_a_lockfile_with_no_packages() {
        for lock in [
            r#"{"packages": []}"#,
            r#"{"packages": [], "packages-dev": null}"#,
            r#"{"packages": [], "packages-dev": []}"#,
        ] {
            assert!(parse_composer_lock(lock).unwrap().packages.is_empty());
        }
    }

    #[test]
    fn what_was_not_read_in_full_is_an_error() {
        for lock in [
            "{}",
            r#"{"packages": {}}"#,
            r#"{"packages": [], "packages-dev": "none"}"#,
            r#"{"packages": [{"version": "1.0.0"}]}"#,
            r#"{"packages": [{}]}"#,
            r#"{"packages": ["psr/log"]}"#,
            r#"{"packages": [{"name": "a/b", "require": "psr/log"}]}"#,
        ] {
            assert!(parse_composer_lock(lock).is_err(), "{lock}");
        }
        let none = r#"{"packages": [{"name": "a/b", "require": []}]}"#;
        assert!(parse_composer_lock(none).is_ok());
    }

    #[test]
    fn names_that_differ_in_case_are_one_package() {
        let resolved = parse_composer_lock(
            r#"{"packages": [
                {"name": "acme/app", "version": "1.0.0",
                 "require": {"GuzzleHttp/PSR7": "^2", "composer/semver": "^3"}},
                {"name": "GuzzleHttp/psr7", "version": "2.0.0"},
                {"name": "composer/semver", "version": "3.0.0"}
            ]}"#,
        )
        .unwrap();
        assert_eq!(
            deps_of(&resolved, "acme/app"),
            ["guzzlehttp/psr7", "composer/semver"]
        );
        let item = Item::locked("GuzzleHttp/psr7", None);
        assert_eq!(resolved.locate(None, &item, Ecosystem::Php), Some(1));
    }
}
