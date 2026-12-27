//! Parser for npm's `package-lock.json` and `npm-shrinkwrap.json`, versions 1 to 3.
//!
//! npm keys packages by **install path**, because the same package may be installed at
//! several versions under different `node_modules` directories. Edges are resolved the
//! way Node resolves them: the dependent's own `node_modules`, then each enclosing one.

use std::collections::HashMap;

use serde_json::Value;

use crate::error::ParseError;
use crate::lockfiles::json::{NPM_SOURCE, entries, names, object, tarball_source, text};
use crate::lockfiles::resolved::{Importer, LockedPackage, ResolvedLockfile};

/// The tables whose union forms the graph's edges. npm installs peers too, so a peer is
/// an edge wherever something is installed to satisfy it.
const DEP_TABLES: &[&str] = &[
    "dependencies",
    "devDependencies",
    "optionalDependencies",
    "peerDependencies",
];

/// One installed package or project, keyed by its path.
struct Entry {
    path: String,
    name: String,
    version: Option<String>,
    source: Option<String>,
    /// Set for a `node_modules/<name>` stub: the project directory it points at.
    link: Option<String>,
    /// Names it asks for.
    wants: Vec<String>,
}

/// Parse an npm lockfile.
///
/// # Errors
/// When it is not JSON, is a version this does not read, or a list in it is missing or is not
/// one.
pub fn parse_package_lock(content: &str) -> Result<ResolvedLockfile, ParseError> {
    let root = object(content, "package-lock.json")?;
    let version = root.get("lockfileVersion").and_then(Value::as_i64);
    let root = Value::Object(root);
    let mut installed = Vec::new();
    match version {
        Some(2 | 3) => {
            if root.get("packages").is_none() {
                return Err(ParseError::Structural(
                    "package-lock.json has no `packages`".to_owned(),
                ));
            }
            for (path, entry) in entries(&root, "packages")? {
                installed.push(read_entry(path, entry)?);
            }
        }
        // Only npm 6 and older omit the number, along with everything else about v2.
        Some(1) | None if root.get("packages").is_none() => {
            installed.push(Entry {
                path: String::new(),
                name: text(&root, "name").unwrap_or_default().to_owned(),
                version: text(&root, "version").map(str::to_owned),
                source: None,
                link: None,
                wants: Vec::new(),
            });
            read_v1(&root, "", &mut installed)?;
            // v1 does not record what the project itself asks for, so it is taken to ask
            // for whatever nothing else does.
            let required: Vec<String> = installed.iter().flat_map(|e| e.wants.clone()).collect();
            installed[0].wants = installed
                .iter()
                .filter_map(|e| e.path.strip_prefix("node_modules/"))
                .filter(|name| !name.contains("/node_modules/"))
                .filter(|name| !required.iter().any(|r| r == name))
                .map(str::to_owned)
                .collect();
        }
        _ => {
            return Err(ParseError::Structural(format!(
                "lockfileVersion {} is not one this tool reads (1, 2 and 3)",
                root.get("lockfileVersion").unwrap_or(&Value::Null)
            )));
        }
    }
    let index: HashMap<&str, usize> = installed
        .iter()
        .enumerate()
        .map(|(i, entry)| (entry.path.as_str(), i))
        .collect();
    let find = |from: &str, dep: &str| {
        let found = resolve_install_path(from, dep, &index)?;
        // A stub declares nothing; the project it links to is the real node.
        let target = installed[found].link.as_deref();
        Some(
            target
                .and_then(|dir| index.get(dir).copied())
                .unwrap_or(found),
        )
    };
    let edges: Vec<Vec<usize>> = installed
        .iter()
        .map(|entry| {
            entry
                .wants
                .iter()
                .filter_map(|dep| find(&entry.path, dep))
                .collect()
        })
        .collect();
    let importers = installed
        .iter()
        .enumerate()
        .filter(|(_, entry)| !entry.path.contains("node_modules/"))
        .map(|(i, entry)| Importer {
            dir: Some(entry.path.clone()),
            name: (!entry.name.is_empty()).then(|| entry.name.clone()),
            package: Some(i),
            dependencies: match version {
                Some(2 | 3) => entry
                    .wants
                    .iter()
                    .filter_map(|dep| Some((dep.clone(), find(&entry.path, dep)?)))
                    .collect(),
                _ => index
                    .iter()
                    .filter_map(|(path, &i)| Some((path.strip_prefix("node_modules/")?, i)))
                    .filter(|(name, _)| !name.contains("/node_modules/"))
                    .map(|(name, i)| (name.to_owned(), i))
                    .collect(),
            },
        })
        .collect();
    let packages = installed
        .iter()
        .map(|entry| {
            LockedPackage::new(
                entry.name.clone(),
                entry.version.clone(),
                entry.source.clone(),
                Vec::new(),
            )
        })
        .collect();
    Ok(ResolvedLockfile::with_edges(packages, edges, importers).describe_edges())
}

/// Read one entry of the v2/v3 `packages` map.
fn read_entry(path: &str, entry: &Value) -> Result<Entry, ParseError> {
    let installed = path.contains("node_modules/");
    let resolved = text(entry, "resolved");
    let version = text(entry, "version");
    let is_link = entry.get("link").and_then(Value::as_bool) == Some(true)
        // Written without the flag by some npm releases: a relative location, no version.
        || (installed
            && version.is_none()
            && resolved.is_some_and(|r| !r.contains(':') && !r.is_empty()));
    let source = match resolved {
        _ if !installed || is_link => None,
        Some(resolved) => Some(tarball_source(resolved)),
        // Left out for a bundled package, and everywhere under
        // `omit-lockfile-registry-resolved`.
        None => Some(NPM_SOURCE.to_owned()),
    };
    Ok(Entry {
        path: path.to_owned(),
        // An alias is installed under one name and records the published one here.
        name: text(entry, "name")
            .map(str::to_owned)
            .or_else(|| package_name(path))
            .unwrap_or_default(),
        version: version.map(str::to_owned),
        source,
        link: is_link.then(|| {
            resolved
                .unwrap_or_default()
                .trim_start_matches("./")
                .to_owned()
        }),
        wants: names(entry, DEP_TABLES)?.into_iter().cloned().collect(),
    })
}

/// Read the nested v1 `dependencies` tree under `parent`.
fn read_v1(node: &Value, parent: &str, installed: &mut Vec<Entry>) -> Result<(), ParseError> {
    for (name, entry) in entries(node, "dependencies")? {
        let path = match parent {
            "" => format!("node_modules/{name}"),
            parent => format!("{parent}/node_modules/{name}"),
        };
        let stated = text(entry, "version").unwrap_or_default();
        let (name, version, source) = if let Some(alias) = stated.strip_prefix("npm:") {
            match alias.rsplit_once('@') {
                Some((real, version)) if !real.is_empty() => {
                    (real, Some(version), NPM_SOURCE.to_owned())
                }
                _ => (alias, None, NPM_SOURCE.to_owned()),
            }
        } else if stated.contains([':', '/']) {
            // A git or tarball dependency states its location where the version goes.
            (name.as_str(), None, tarball_source(stated))
        } else {
            let source = text(entry, "resolved").map_or(NPM_SOURCE.to_owned(), tarball_source);
            (name.as_str(), Some(stated), source)
        };
        installed.push(Entry {
            path: path.clone(),
            name: name.to_owned(),
            version: version.map(str::to_owned),
            source: Some(source),
            link: None,
            wants: names(entry, &["requires"])?.into_iter().cloned().collect(),
        });
        read_v1(entry, &path, installed)?;
    }
    Ok(())
}

/// The package name implied by a `packages` key, for entries that declare none.
fn package_name(key: &str) -> Option<String> {
    let name = match key.rsplit_once("node_modules/") {
        Some((_, name)) => name,
        None => key.rsplit('/').next()?,
    };
    (!name.is_empty()).then(|| name.to_owned())
}

/// Resolve `dep`, required by what is installed at `from`, to an install path.
fn resolve_install_path(from: &str, dep: &str, index: &HashMap<&str, usize>) -> Option<usize> {
    let mut scope = from.to_owned();
    loop {
        let candidate = if scope.is_empty() {
            format!("node_modules/{dep}")
        } else {
            format!("{scope}/node_modules/{dep}")
        };
        if let Some(&i) = index.get(candidate.as_str()) {
            return Some(i);
        }
        if scope.is_empty() {
            return None;
        }
        // Step out of the innermost `node_modules`. A project directory, which has none
        // in its path, steps straight to the top.
        match scope.rfind("node_modules/") {
            Some(pos) => {
                scope.truncate(pos);
                while scope.ends_with('/') {
                    scope.pop();
                }
            }
            None => scope.clear(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `name -> the names it depends on`, resolved through the lockfile.
    fn edges(lock: &ResolvedLockfile) -> HashMap<&str, Vec<&str>> {
        lock.packages
            .iter()
            .map(|p| {
                let mut deps: Vec<&str> = p
                    .dependencies
                    .iter()
                    .filter_map(|d| lock.resolve(d))
                    .map(|i| lock.packages[i].name.as_str())
                    .collect();
                deps.sort_unstable();
                (p.name.as_str(), deps)
            })
            .collect()
    }

    #[test]
    fn reads_the_root_project_and_its_direct_dependencies() {
        let lock = r#"{
  "lockfileVersion": 3,
  "packages": {
    "": { "name": "app", "version": "1.0.0", "dependencies": { "react": "^18.0.0" },
          "devDependencies": { "typescript": "^5.0.0" } },
    "node_modules/react": { "version": "18.2.0" },
    "node_modules/typescript": { "version": "5.4.2" }
  }
}"#;
        let resolved = parse_package_lock(lock).unwrap();
        let edges = edges(&resolved);
        assert_eq!(
            edges["app"],
            vec!["react", "typescript"],
            "dev deps included"
        );
    }

    #[test]
    fn a_list_that_is_not_one_is_an_error() {
        for lock in [
            r#"{"lockfileVersion": 3}"#,
            r#"{"lockfileVersion": 3, "packages": []}"#,
            r#"{"lockfileVersion": 3, "packages": {"node_modules/a": "1.0.0"}}"#,
            r#"{"lockfileVersion": 3, "packages": {"": {"dependencies": ["a"]}}}"#,
            r#"{"lockfileVersion": 1, "dependencies": ["a"]}"#,
            r#"{"lockfileVersion": 1, "dependencies": {"a": {"version": "1.0.0", "requires": "b"}}}"#,
        ] {
            assert!(parse_package_lock(lock).is_err(), "{lock}");
        }
        for lock in [
            r#"{"lockfileVersion": 3, "packages": {}}"#,
            r#"{"lockfileVersion": 1, "requires": true}"#,
        ] {
            assert!(parse_package_lock(lock).is_ok(), "{lock}");
        }
    }

    #[test]
    fn a_nested_copy_shadows_the_hoisted_one() {
        // `b` exists at two versions: hoisted 2.0.0, and 1.0.0 nested under `a`.
        // `a` must edge to its own nested copy, the root to the hoisted one.
        let lock = r#"{
  "lockfileVersion": 3, "packages": {
    "": { "name": "app", "version": "1.0.0",
          "dependencies": { "a": "^1.0.0", "b": "^2.0.0" } },
    "node_modules/a": { "version": "1.0.0", "dependencies": { "b": "^1.0.0" } },
    "node_modules/a/node_modules/b": { "version": "1.0.0" },
    "node_modules/b": { "version": "2.0.0" }
  }
}"#;
        let resolved = parse_package_lock(lock).unwrap();

        let a = resolved
            .packages
            .iter()
            .find(|p| p.name == "a")
            .expect("a is present");
        assert_eq!(
            a.dependencies,
            vec!["b 1.0.0"],
            "a resolves to its nested b"
        );

        let root = &resolved.packages[0];
        assert!(
            root.dependencies.contains(&"b 2.0.0".to_owned()),
            "the root resolves to the hoisted b: {:?}",
            root.dependencies
        );
    }

    #[test]
    fn walks_out_to_an_enclosing_node_modules() {
        // `b` is nested under `a` and depends on `c`, which exists only at top level.
        let lock = r#"{
  "lockfileVersion": 3, "packages": {
    "": { "name": "app", "version": "1.0.0", "dependencies": { "a": "^1.0.0" } },
    "node_modules/a": { "version": "1.0.0", "dependencies": { "b": "^1.0.0" } },
    "node_modules/a/node_modules/b": { "version": "1.0.0",
                                       "dependencies": { "c": "^1.0.0" } },
    "node_modules/c": { "version": "3.0.0" }
  }
}"#;
        let resolved = parse_package_lock(lock).unwrap();
        assert_eq!(edges(&resolved)["b"], vec!["c"]);
    }

    #[test]
    fn keeps_scoped_names_intact() {
        let lock = r#"{
  "lockfileVersion": 3, "packages": {
    "": { "name": "app", "version": "1.0.0",
          "dependencies": { "@scope/pkg": "^2.0.0" } },
    "node_modules/@scope/pkg": { "version": "2.1.0" }
  }
}"#;
        let resolved = parse_package_lock(lock).unwrap();
        assert_eq!(edges(&resolved)["app"], vec!["@scope/pkg"]);
    }

    #[test]
    fn edges_an_alias_to_the_package_it_resolves_to() {
        // `npm:` aliases install a differently-named package under the alias path.
        let lock = r#"{
  "lockfileVersion": 3, "packages": {
    "": { "name": "app", "version": "1.0.0", "dependencies": { "alias": "npm:real@^1" } },
    "node_modules/alias": { "name": "real", "version": "1.2.3" }
  }
}"#;
        let resolved = parse_package_lock(lock).unwrap();
        assert_eq!(edges(&resolved)["app"], vec!["real"]);
    }

    #[test]
    fn classifies_installed_packages_as_external_and_the_root_as_local() {
        let lock = r#"{
  "lockfileVersion": 3, "packages": {
    "": { "name": "app", "version": "1.0.0" },
    "node_modules/react": { "version": "18.2.0" }
  }
}"#;
        let resolved = parse_package_lock(lock).unwrap();
        assert_eq!(resolved.packages[0].source, None, "root is local");
        assert_eq!(
            resolved.packages[1].source.as_deref(),
            Some(NPM_SOURCE),
            "installed packages carry a registry source"
        );
    }

    #[test]
    fn records_a_git_install_as_a_git_source() {
        let lock = r#"{
  "lockfileVersion": 3, "packages": {
    "": { "name": "app", "version": "1.0.0", "dependencies": { "forked": "*" } },
    "node_modules/forked": { "version": "1.0.0",
                             "resolved": "git+https://example.com/forked.git#abc" }
  }
}"#;
        let resolved = parse_package_lock(lock).unwrap();
        assert!(
            resolved.packages[1]
                .source
                .as_deref()
                .is_some_and(|s| s.starts_with("git+")),
            "a git install must not look like a registry package"
        );
    }

    #[test]
    fn drops_a_dependency_that_was_never_installed() {
        // An unmet optional dependency has no entry; it must not become a dangling edge.
        let lock = r#"{
  "lockfileVersion": 3, "packages": {
    "": { "name": "app", "version": "1.0.0",
          "optionalDependencies": { "fsevents": "^2.0.0" } }
  }
}"#;
        let resolved = parse_package_lock(lock).unwrap();
        assert!(resolved.packages[0].dependencies.is_empty());
    }

    #[test]
    fn survives_a_lockfile_with_no_packages_map() {
        let resolved = parse_package_lock(r#"{"lockfileVersion": 1}"#).unwrap();
        assert_eq!(resolved.packages.len(), 1, "the project itself");
        assert!(parse_package_lock("{}garbage").is_err());
        assert!(parse_package_lock(r#"{"lockfileVersion": 4, "packages": {}}"#).is_err());
    }

    /// npm 6 nests what later versions key by path.
    #[test]
    fn a_v1_lockfile_reads_like_the_later_ones() {
        let lock = r#"{
  "name": "app",
  "lockfileVersion": 1,
  "dependencies": {
    "deep": { "version": "2.0.0", "resolved": "https://registry.npmjs.org/deep/-/deep-2.0.0.tgz" },
    "middle": { "version": "2.0.0", "requires": { "deep": "^1.0.0" },
      "dependencies": { "deep": { "version": "1.0.0" } } },
    "old": { "version": "npm:deep@0.9.0" },
    "forked": { "version": "git+ssh://git@example.invalid/f.git#abc" },
    "internal": { "version": "1.0.0", "resolved": "https://user:pw@npm.corp.example/internal.tgz" }
  }
}"#;
        let lock = parse_package_lock(lock).unwrap();
        let named = |label: &str| lock.packages.iter().position(|p| p.label() == label);
        let nested = named("deep 1.0.0").expect("the nested copy");
        assert_eq!(lock.chains().to(&lock, nested), ["app", "middle 2.0.0"]);
        assert!(
            named("deep 0.9.0").is_some(),
            "an alias is what it installs"
        );
        let source = |label| lock.packages[named(label).unwrap()].source.as_deref();
        assert!(source("forked").unwrap().starts_with("git+"));
        assert_eq!(
            source("internal 1.0.0"),
            Some("registry+https://npm.corp.example/")
        );
        let app = lock.importer("", None).unwrap();
        assert!(app.dependencies.iter().any(|(name, _)| name == "deep"));
    }

    /// npm writes a workspace member twice: a versionless stub under `node_modules/` and
    /// the member itself. Edges used to stop at the stub — which has no dependencies —
    /// so the member's whole subtree vanished from the graph.
    #[test]
    fn a_workspace_link_stub_resolves_to_the_member() {
        let lock = r#"{
  "lockfileVersion": 3,
  "packages": {
    "": { "name": "root", "version": "1.0.0", "dependencies": { "app": "*" } },
    "node_modules/app": { "resolved": "packages/app", "link": true },
    "node_modules/lodash": { "version": "4.17.21" },
    "packages/app": { "name": "app", "version": "2.0.0", "dependencies": { "lodash": "^4.0.0" } }
  }
}"#;
        let resolved = parse_package_lock(lock).expect("v3 lockfile");
        let root = resolved
            .packages
            .iter()
            .find(|p| p.name == "root")
            .expect("root");
        // The root's edge must reach the member at its real version, not the stub.
        assert_eq!(root.dependencies, vec!["app 2.0.0".to_string()]);

        let app = resolved
            .packages
            .iter()
            .find(|p| p.name == "app" && p.version.as_deref() == Some("2.0.0"))
            .expect("member");
        assert_eq!(app.dependencies, vec!["lodash 4.17.21".to_string()]);
    }
}
