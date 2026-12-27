//! Parser for `pnpm-lock.yaml`, lockfile versions 5 to 13.

use std::collections::HashMap;

use serde_json::Value;

use crate::error::ParseError;
use crate::lockfiles::json::{NPM_SOURCE, entries, tarball_source, text};
use crate::lockfiles::resolved::{Importer, LockedPackage, ResolvedLockfile};
use crate::yaml::documents;

/// Everything a project can ask for. The last two are pnpm's own: the package manager
/// it pins, and the packages its config is read from.
const DEP_TABLES: &[&str] = &[
    "dependencies",
    "devDependencies",
    "optionalDependencies",
    "packageManagerDependencies",
    "configDependencies",
];

/// How a format generation spells a package's key.
#[derive(Clone, Copy, PartialEq)]
enum Keys {
    /// `/name/1.0.0_peer@2.0.0`
    V5,
    /// `/name@1.0.0(peer@2.0.0)`
    V6,
    /// `name@1.0.0(peer@2.0.0)`. Versions 9 and 12, and 13 without the peers.
    V9,
}

/// Parse `pnpm-lock.yaml`. pnpm 11 writes two documents, its own dependencies and then
/// the project's; both are installed, so both are read.
///
/// # Errors
/// When it is not YAML, any document is a version this does not read, or a list in one is not
/// one.
pub fn parse_pnpm_lock(content: &str) -> Result<ResolvedLockfile, ParseError> {
    let mut read = Read::default();
    let documents = documents(content)?;
    if documents.is_empty() {
        return Err(ParseError::Structural("pnpm-lock.yaml is empty".to_owned()));
    }
    for document in &documents {
        read.document(document)?;
    }
    Ok(ResolvedLockfile::with_edges(read.packages, read.edges, read.importers).describe_edges())
}

#[derive(Default)]
struct Read {
    packages: Vec<LockedPackage>,
    edges: Vec<Vec<usize>>,
    importers: Vec<Importer>,
}

impl Read {
    fn document(&mut self, document: &Value) -> Result<(), ParseError> {
        let version = text(document, "lockfileVersion").unwrap_or("missing");
        let keys = match version.split('.').next() {
            Some("5") => Keys::V5,
            Some("6") => Keys::V6,
            Some("9" | "12" | "13") => Keys::V9,
            _ => {
                return Err(ParseError::Structural(format!(
                    "pnpm-lock.yaml lockfileVersion {version} is not one this tool reads (5, 6, 9, 12 and 13)"
                )));
            }
        };
        // v9 lists each package once, and each way its peers resolved separately. v13
        // folds the two back together.
        let split = keys == Keys::V9 && document.get("snapshots").is_some();
        let instances = if split { "snapshots" } else { "packages" };
        let mut index: HashMap<&str, usize> = HashMap::new();
        for (key, _) in entries(document, instances)? {
            let entry = match split {
                true => document
                    .get("packages")
                    .and_then(|p| p.get(without_peers(key)))
                    .ok_or_else(|| {
                        ParseError::Structural(format!("pnpm-lock.yaml does not describe `{key}`"))
                    })?,
                _ => &document["packages"][key],
            };
            index.insert(key, self.packages.len());
            self.packages.push(package(key, entry, keys));
            self.edges.push(Vec::new());
        }
        for (key, instance) in entries(document, instances)? {
            let edges = &mut self.edges[index[key.as_str()]];
            for table in ["dependencies", "optionalDependencies", "peerDependencies"] {
                edges.extend(entries(instance, table)?.filter_map(|(name, to)| {
                    let to = to.as_str().or_else(|| text(to, "version"))?;
                    find(name, to, keys, &index)
                }));
            }
        }

        // Projects come after every package, so a link between two can point either way.
        let root = [(String::from("."), document.clone())];
        let listed = ["importers", "projects"]
            .into_iter()
            .find(|key| document.get(key).is_some());
        let projects: Vec<(String, Value)> = match listed {
            Some(key) => entries(document, key)?
                .map(|(dir, project)| (dir.clone(), project.clone()))
                .collect(),
            None => root.into(),
        };
        let first = self.packages.len();
        let position: HashMap<String, usize> = projects
            .iter()
            .enumerate()
            .map(|(i, (dir, _))| (own_dir(dir), first + i))
            .collect();
        for (dir, project) in &projects {
            let dir = own_dir(dir);
            let mut dependencies = Vec::new();
            let mut asked_for = Vec::new();
            for table in DEP_TABLES {
                asked_for.extend(entries(project, table)?);
            }
            for (name, stated) in asked_for {
                // A bare version in v5 and `{specifier, version}` since, except that v13
                // leaves out a version the specifier implies.
                let to = match (text(stated, "version"), stated.as_str()) {
                    (Some(version), _) => version.to_owned(),
                    (None, stated_alone) => {
                        let specifier = stated_alone
                            .or_else(|| text(stated, "specifier"))
                            .unwrap_or_default();
                        implied(document, &dir, name, specifier)
                    }
                };
                let target = if let Some(path) = to.strip_prefix("link:") {
                    position.get(&joined(&dir, path)).copied()
                } else if to.starts_with("workspace:") {
                    // The project it links to records its name for this purpose.
                    projects
                        .iter()
                        .position(|(_, p)| text(p, "name") == Some(name))
                        .map(|i| first + i)
                } else {
                    Some(find(name, &to, keys, &index).ok_or_else(|| {
                        ParseError::Structural(format!(
                            "pnpm-lock.yaml does not describe `{name}` {to}"
                        ))
                    })?)
                };
                dependencies.extend(target.map(|target| (name.clone(), target)));
            }
            let package = self.packages.len();
            // The lockfile does not record a project's name, only where it is.
            self.packages
                .push(LockedPackage::new(dir.clone(), None, None, Vec::new()));
            self.edges
                .push(dependencies.iter().map(|(_, to)| *to).collect());
            match self
                .importers
                .iter_mut()
                .find(|importer| importer.dir.as_deref() == Some(&dir))
            {
                // The same project in a second document.
                Some(importer) => importer.dependencies.extend(dependencies),
                None => self.importers.push(Importer {
                    dir: Some(dir),
                    name: None,
                    package: Some(package),
                    dependencies,
                }),
            }
        }
        Ok(())
    }
}

/// `.` is the lockfile's own directory.
fn own_dir(dir: &str) -> String {
    if dir == "." {
        String::new()
    } else {
        dir.to_owned()
    }
}

/// `path` relative to `dir`, with `..` resolved.
fn joined(dir: &str, path: &str) -> String {
    let mut parts: Vec<&str> = dir.split('/').filter(|p| !p.is_empty()).collect();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    parts.join("/")
}

/// The version `specifier` stands for where v13 records no other: an exact version, an
/// alias of one, a path (written from the lockfile's directory), or a catalog entry.
fn implied(document: &Value, dir: &str, name: &str, specifier: &str) -> String {
    if let Some(catalog) = specifier.strip_prefix("catalog:") {
        let catalog = if catalog.is_empty() {
            "default"
        } else {
            catalog
        };
        let entry = document
            .get("settings")
            .and_then(|s| s.get("catalogs"))
            .and_then(|c| c.get(catalog))
            .and_then(|c| c.get(name))
            .unwrap_or(&Value::Null);
        let stated = text(entry, "version")
            .or_else(|| text(entry, "specifier"))
            .or_else(|| entry.as_str())
            .filter(|s| !s.starts_with("catalog:"))
            .unwrap_or_default();
        return implied(document, "", name, stated);
    }
    if let Some(path) = specifier.strip_prefix("file:") {
        return format!("file:{}", joined(dir, path));
    }
    specifier
        .strip_prefix("npm:")
        .unwrap_or(specifier)
        .to_owned()
}

/// The key without the peer versions it was resolved against.
fn without_peers(key: &str) -> &str {
    key.split('(').next().unwrap_or(key)
}

/// The package that `name: to` refers to. `to` is a version, or a whole key when the
/// dependency is an alias or did not come from the registry.
fn find(name: &str, to: &str, keys: Keys, index: &HashMap<&str, usize>) -> Option<usize> {
    let by_name = match keys {
        Keys::V5 => format!("/{name}/{to}"),
        Keys::V6 => format!("/{name}@{to}"),
        Keys::V9 => format!("{name}@{to}"),
    };
    index
        .get(by_name.as_str())
        .or_else(|| index.get(to))
        .copied()
}

/// Read one package from its key and its description.
fn package(key: &str, entry: &Value, keys: Keys) -> LockedPackage {
    let bare = without_peers(key);
    let bare = bare.strip_prefix('/').unwrap_or(bare);
    let split = match keys {
        // The peer suffix follows the version after `_`, and holds no `/`.
        Keys::V5 => bare
            .rsplit_once('/')
            .map(|(name, version)| (name, version.split('_').next().unwrap_or(version))),
        _ => bare
            .get(1..)
            .and_then(|rest| rest.find('@'))
            .map(|at| (&bare[..=at], &bare[at + 2..])),
    };
    let (key_name, key_version) = split.unwrap_or((bare, ""));
    let name = text(entry, "name").unwrap_or(key_name).to_owned();
    let resolution = entry.get("resolution").unwrap_or(&Value::Null);
    let location = text(resolution, "tarball")
        .map(tarball_source)
        .or_else(|| text(resolution, "repo").map(|repo| format!("git+{repo}")));
    let directory = text(resolution, "directory").is_some()
        || (location.is_none() && key_version.starts_with("file:"));
    let released = key_version.starts_with(|c: char| c.is_ascii_digit());
    let source = match location {
        // A directory in this repository is first-party code.
        _ if directory => None,
        Some(source) => Some(source),
        None if released => Some(NPM_SOURCE.to_owned()),
        // Keyed by a location: git, a tarball, a runtime.
        None => Some(key_version.to_owned()),
    };
    let version = text(entry, "version")
        .or(released.then_some(key_version))
        .map(str::to_owned);
    LockedPackage::new(name, version, source, Vec::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn installed(lock: &ResolvedLockfile, dir: &str, name: &str) -> String {
        let importer = lock.importer(dir, None).expect("the project");
        let (_, at) = importer
            .dependencies
            .iter()
            .find(|(declared, _)| declared == name)
            .expect("the dependency");
        lock.packages[*at].label()
    }

    #[test]
    fn a_list_that_is_not_one_is_an_error() {
        for body in [
            "packages: [a@1.0.0]",
            "snapshots: none",
            "importers: [.]",
            "importers: {.: {dependencies: [a]}}",
            "packages: {a@1.0.0: {}}\nsnapshots: {a@1.0.0: {dependencies: b}}",
        ] {
            let lock = format!("lockfileVersion: '9.0'\n{body}\n");
            assert!(parse_pnpm_lock(&lock).is_err(), "{body}");
        }
        let empty = "lockfileVersion: '9.0'\nimporters:\n  .: {}\npackages: {}\nsnapshots: {}\n";
        assert!(parse_pnpm_lock(empty).is_ok());
    }

    #[test]
    fn version_9_resolves_each_project_to_its_own_copy() {
        let lock = parse_pnpm_lock(
            "lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      react: {specifier: ^18, version: 18.3.1}
  packages/ui:
    devDependencies:
      react: {specifier: ^17, version: 17.0.2}
      dom: {specifier: ^1, version: 1.0.0(react@17.0.2)}
      old: {specifier: 'npm:react@16', version: react@16.0.0}
      app: {specifier: 'workspace:*', version: link:../..}
packages:
  react@16.0.0: {resolution: {integrity: x}}
  react@17.0.2: {resolution: {integrity: x}}
  react@18.3.1: {resolution: {integrity: x}}
  dom@1.0.0: {resolution: {integrity: x}}
snapshots:
  react@16.0.0: {}
  react@17.0.2: {}
  react@18.3.1: {}
  dom@1.0.0(react@17.0.2):
    dependencies: {react: 17.0.2}
",
        )
        .unwrap();
        assert_eq!(installed(&lock, "", "react"), "react 18.3.1");
        assert_eq!(installed(&lock, "packages/ui", "react"), "react 17.0.2");
        assert_eq!(installed(&lock, "packages/ui", "old"), "react 16.0.0");
        assert_eq!(installed(&lock, "packages/ui", "dom"), "dom 1.0.0");
        assert_eq!(installed(&lock, "packages/ui", "app"), "(root)");
        let dom = lock.packages.iter().find(|p| p.name == "dom").unwrap();
        assert_eq!(dom.dependencies, ["react 17.0.2"]);
    }

    #[test]
    fn versions_5_and_6_spell_keys_their_own_way() {
        for lock in [
            "lockfileVersion: 5.4
dependencies: {'@a/b': 1.0.0_react@17.0.2, forked: github.com/x/forked/abc}
packages:
  /@a/b/1.0.0_react@17.0.2: {resolution: {integrity: x}}
  github.com/x/forked/abc: {resolution: {tarball: 'https://codeload.github.com/x'}, name: forked, version: 2.0.0}
",
            "lockfileVersion: '6.0'
dependencies:
  '@a/b': {specifier: ^1, version: 1.0.0(react@17.0.2)}
  forked: {specifier: x/forked, version: github.com/x/forked/abc}
packages:
  /@a/b@1.0.0(react@17.0.2): {resolution: {integrity: x}}
  github.com/x/forked/abc: {resolution: {tarball: 'https://codeload.github.com/x'}, name: forked, version: 2.0.0}
",
        ] {
            let lock = parse_pnpm_lock(lock).unwrap();
            assert_eq!(installed(&lock, "", "@a/b"), "@a/b 1.0.0");
            assert_eq!(installed(&lock, "", "forked"), "forked 2.0.0");
            let forked = lock.packages.iter().find(|p| p.name == "forked").unwrap();
            assert_eq!(
                forked.source.as_deref(),
                Some("registry+https://codeload.github.com/")
            );
        }
    }

    #[test]
    fn every_document_is_read() {
        let lock = parse_pnpm_lock(
            "---
lockfileVersion: '9.0'
importers: {.: {packageManagerDependencies: {pnpm: {specifier: 11.0.0, version: 11.0.0}}}}
packages: {pnpm@11.0.0: {resolution: {integrity: x}}}
snapshots: {pnpm@11.0.0: {}}
---
lockfileVersion: '9.0'
importers: {.: {dependencies: {vue: {specifier: ^3, version: 3.0.0}}}}
packages: {vue@3.0.0: {resolution: {integrity: x}}}
snapshots: {vue@3.0.0: {}}
",
        )
        .unwrap();
        assert_eq!(installed(&lock, "", "pnpm"), "pnpm 11.0.0");
        assert_eq!(installed(&lock, "", "vue"), "vue 3.0.0");
    }

    #[test]
    fn version_13_keeps_edges_in_the_package_and_omits_what_a_specifier_implies() {
        let lock = parse_pnpm_lock(
            r#"---
{
	"lockfileVersion": "13.0",
	"settings": { "catalogs": { "default": { "zod": { "specifier": "^4", "version": "4.1.0" }, "exact": "2.0.0" } } },
	"projects": {
		".": { "dependencies": {
			"react": { "specifier": "^18", "version": "18.3.1" },
			"pinned": "1.0.0",
			"old": "npm:react@17.0.2",
			"zod": "catalog:",
			"exact": "catalog:",
			"ui": "workspace:*",
			"local": "file:./vendored/local",
		} },
		"packages/ui": { "name": "ui" },
	},
	"packages": {
		"react@18.3.1": { "integrity": "x", "dependencies": { "loose": { "specifier": "^1", "version": "1.4.0" } } },
		"react@17.0.2": { "integrity": "x" },
		"loose@1.4.0": { "integrity": "x" },
		"pinned@1.0.0": { "integrity": "x", "peerDependencies": { "react": { "specifier": "*", "version": "18.3.1" } } },
		"zod@4.1.0": { "integrity": "x" },
		"exact@2.0.0": { "integrity": "x" },
		"local@file:vendored/local": {},
		"node@runtime:26.0.0": { "resolution": { "type": "variations" } },
	},
}
"#,
        )
        .unwrap();
        for (name, expected) in [
            ("react", "react 18.3.1"),
            ("pinned", "pinned 1.0.0"),
            ("old", "react 17.0.2"),
            ("zod", "zod 4.1.0"),
            ("exact", "exact 2.0.0"),
            ("ui", "packages/ui"),
            ("local", "local"),
        ] {
            assert_eq!(installed(&lock, "", name), expected);
        }
        let named = |name: &str| lock.packages.iter().find(|p| p.name == name).unwrap();
        assert!(
            lock.packages
                .iter()
                .any(|p| p.name == "react" && p.dependencies == ["loose 1.4.0"])
        );
        assert_eq!(
            named("local").source,
            None,
            "a directory here is first-party"
        );
        assert_eq!(named("node").source.as_deref(), Some("runtime:26.0.0"));
    }

    #[test]
    fn what_it_cannot_follow_is_an_error() {
        for bad in [
            "",
            "lockfileVersion: '14.0'\n",
            "importers: {}\n",
            "lockfileVersion: '9.0'\nimporters: {.: {dependencies: {a: {version: 1.0.0}}}}\n",
        ] {
            assert!(parse_pnpm_lock(bad).is_err(), "accepted {bad:?}");
        }
    }
}
