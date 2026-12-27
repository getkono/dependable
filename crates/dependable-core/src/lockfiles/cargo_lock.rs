//! Parser for `Cargo.lock`.

use toml_edit::{ImDocument, Item as TomlItem};

use crate::error::ParseError;
use crate::lockfiles::python_lock::packages as listed;
use crate::lockfiles::resolved::{Importer, LockedPackage, ResolvedLockfile};

/// The newest `Cargo.lock` format this reads.
const NEWEST: i64 = 4;

/// Parse `Cargo.lock`. Every package without a source is a project.
///
/// # Errors
/// When it is not TOML, is a newer format, a list in it is not one, or it has an entry with no
/// name or version.
pub fn parse_cargo_lock(content: &str) -> Result<ResolvedLockfile, ParseError> {
    let doc = ImDocument::parse(content.to_owned())?;
    let root = doc.as_table();
    if let Some(version) = root.get("version") {
        let known = version.as_integer().is_some_and(|v| v <= NEWEST);
        if !known {
            return Err(ParseError::Structural(format!(
                "Cargo.lock version {} is newer than this tool reads",
                version.to_string().trim()
            )));
        }
    }
    let mut packages: Vec<LockedPackage> = Vec::new();
    for pkg in listed(root)? {
        let text = |key: &str| pkg.get(key).and_then(TomlItem::as_str).map(str::to_owned);
        let (Some(name), Some(version)) = (text("name"), text("version")) else {
            return Err(ParseError::Structural(
                "a [[package]] entry has no name or no version".to_owned(),
            ));
        };
        let malformed = || {
            ParseError::Structural(format!(
                "the dependencies of `{name}` are not a list of names"
            ))
        };
        let mut dependencies = Vec::new();
        if let Some(list) = pkg.get("dependencies") {
            for dep in list.as_array().ok_or_else(malformed)? {
                dependencies.push(dep.as_str().ok_or_else(malformed)?.to_owned());
            }
        }
        packages.push(LockedPackage::new(
            name,
            Some(version),
            text("source"),
            dependencies,
        ));
    }
    let mut lock = ResolvedLockfile::from_packages(packages);
    lock.importers = (0..lock.packages.len())
        .filter(|&i| lock.packages[i].source.is_none())
        .map(|i| Importer {
            dir: None,
            name: Some(lock.packages[i].name.clone()),
            package: Some(i),
            dependencies: lock.packages[i]
                .dependencies
                .iter()
                .filter_map(|dep| lock.resolve(dep))
                .map(|to| (lock.packages[to].name.clone(), to))
                .collect(),
        })
        .collect();
    Ok(lock)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCK: &str = r#"
version = 4

[[package]]
name = "app"
version = "0.1.0"
dependencies = [
 "serde",
 "getrandom 0.2.17",
]

[[package]]
name = "serde"
version = "1.0.200"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "abc"

[[package]]
name = "getrandom"
version = "0.2.17"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "getrandom"
version = "0.3.4"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#;

    #[test]
    fn captures_source_and_edges() {
        let lock = parse_cargo_lock(LOCK).unwrap();
        assert_eq!(lock.packages.len(), 4);

        let app = &lock.packages[0];
        assert_eq!(app.name, "app");
        assert_eq!(app.source, None); // local/workspace package: no source
        assert_eq!(app.dependencies, vec!["serde", "getrandom 0.2.17"]);

        let serde = &lock.packages[1];
        assert_eq!(
            serde.source.as_deref(),
            Some("registry+https://github.com/rust-lang/crates.io-index")
        );
        assert!(serde.dependencies.is_empty());
    }

    #[test]
    fn an_empty_version_is_recorded_as_no_version_at_all() {
        // A blank `version` is not a version, and every consumer that compares
        // versions mishandles the empty string: `Version::parse("")` fails, so a
        // freshness check falls through to "no locked version" and answers
        // "up to date" about a package nobody read a version for. Normalizing
        // here, at the single constructor every parser and every synthesized
        // entry passes through, is what makes `Some("")` unrepresentable.
        let lock = parse_cargo_lock(
            r#"
version = 4

[[package]]
name = "serde"
version = ""
source = "registry+https://github.com/rust-lang/crates.io-index"
"#,
        )
        .unwrap();
        assert_eq!(lock.packages[0].version, None);
        assert_eq!(
            LockedPackage::new("x".to_owned(), Some(String::new()), None, Vec::new()).version,
            None,
            "a synthesized entry is normalized the same way"
        );
    }

    #[test]
    fn resolves_bare_name_to_unique_package() {
        let lock = parse_cargo_lock(LOCK).unwrap();
        let idx = lock.resolve("serde").unwrap();
        assert_eq!(lock.packages[idx].name, "serde");
    }

    #[test]
    fn resolves_disambiguated_name_and_version() {
        let lock = parse_cargo_lock(LOCK).unwrap();
        let idx = lock.resolve("getrandom 0.2.17").unwrap();
        assert_eq!(lock.packages[idx].version.as_deref(), Some("0.2.17"));
        // The other version is a distinct package, resolvable on its own.
        let other = lock.resolve("getrandom 0.3.4").unwrap();
        assert_eq!(lock.packages[other].version.as_deref(), Some("0.3.4"));
    }

    #[test]
    fn resolves_three_token_source_form() {
        let lock = parse_cargo_lock(LOCK).unwrap();
        let idx = lock
            .resolve("getrandom 0.2.17 (registry+https://github.com/rust-lang/crates.io-index)")
            .unwrap();
        assert_eq!(lock.packages[idx].version.as_deref(), Some("0.2.17"));
    }

    #[test]
    fn unknown_dependency_resolves_to_none() {
        let lock = parse_cargo_lock(LOCK).unwrap();
        assert_eq!(lock.resolve("nonexistent"), None);
        assert_eq!(lock.resolve("getrandom 9.9.9"), None);
    }

    #[test]
    fn empty_lockfile_is_ok() {
        let lock = parse_cargo_lock("version = 4\n").unwrap();
        assert!(lock.packages.is_empty());
    }

    #[test]
    fn a_list_that_is_not_one_is_an_error() {
        for lock in [
            "package = \"serde\"\n",
            "[package]\nname = \"serde\"\nversion = \"1.0.0\"\n",
            "[[package]]\nname = \"a\"\nversion = \"1.0.0\"\ndependencies = \"serde\"\n",
            "[[package]]\nname = \"a\"\nversion = \"1.0.0\"\ndependencies = [1]\n",
        ] {
            assert!(parse_cargo_lock(lock).is_err(), "{lock}");
        }
    }
}
