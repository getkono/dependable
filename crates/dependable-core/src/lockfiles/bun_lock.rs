//! Parser for Bun's text lockfile, `bun.lock`.
//!
//! Bun keys its `packages` map the way npm keys install paths, without the
//! `node_modules/` segments: a package at the top level is keyed by its bare name, and
//! one installed under another is keyed `parent/name`. Projects live in a separate
//! `workspaces` object, keyed by directory.

use std::collections::HashMap;

use serde_json::Value;

use crate::error::ParseError;
use crate::lockfiles::json::{
    NPM_SOURCE, entries, names, object, strip_jsonc, tarball_source, text,
};
use crate::lockfiles::resolved::{Importer, LockedPackage, ResolvedLockfile};

/// The tables whose union forms the graph's edges.
const DEP_TABLES: &[&str] = &[
    "dependencies",
    "devDependencies",
    "optionalDependencies",
    "peerDependencies",
];

/// The newest `lockfileVersion` this reads.
const NEWEST: i64 = 1;

/// Parse `bun.lock`.
///
/// # Errors
/// When it is not JSON (comments and trailing commas aside), is a newer format, or a list in it
/// is not one.
pub fn parse_bun_lock(content: &str) -> Result<ResolvedLockfile, ParseError> {
    let root = object(&strip_jsonc(content), "bun.lock")?;
    match root.get("lockfileVersion").map(Value::as_i64) {
        None | Some(Some(0..=NEWEST)) => {}
        _ => {
            return Err(ParseError::Structural(format!(
                "bun.lock lockfileVersion {} is not one this tool reads",
                root["lockfileVersion"]
            )));
        }
    }
    let root = Value::Object(root);
    let projects: Vec<(&String, &Value)> = entries(&root, "workspaces")?.collect();
    // Installed packages, minus the links to projects.
    let mut keys: HashMap<&str, usize> = HashMap::new();
    let mut packages: Vec<LockedPackage> = projects
        .iter()
        .map(|(dir, project)| {
            LockedPackage::new(
                text(project, "name")
                    .unwrap_or_else(|| dir.rsplit('/').next().unwrap_or_default())
                    .to_owned(),
                text(project, "version").map(str::to_owned),
                None,
                Vec::new(),
            )
        })
        .collect();
    let mut wants: Vec<(&str, Vec<&String>)> = projects
        .iter()
        .enumerate()
        .map(|(i, (dir, project))| {
            // A project's own copies nest under its package name, not its directory.
            let scope = if dir.is_empty() {
                ""
            } else {
                text(projects[i].1, "name").unwrap_or_default()
            };
            Ok((scope, names(project, DEP_TABLES)?))
        })
        .collect::<Result<_, ParseError>>()?;
    for (key, entry) in entries(&root, "packages")? {
        let descriptor = entry.get(0).and_then(Value::as_str).ok_or_else(|| {
            ParseError::Structural(format!("bun.lock: `{key}` does not say what it is"))
        })?;
        let (name, location) = split_descriptor(descriptor).ok_or_else(|| {
            ParseError::Structural(format!("bun.lock: `{descriptor}` is not name@version"))
        })?;
        if let Some(dir) = location.strip_prefix("workspace:")
            && let Some(project) = projects.iter().position(|(own, _)| own.as_str() == dir)
        {
            keys.insert(key, project);
            continue;
        }
        let (version, source) = if location.contains(':') || location.contains('/') {
            (None, Some(tarball_source(location)))
        } else {
            let source = match entry.get(1).and_then(Value::as_str) {
                None | Some("") => NPM_SOURCE.to_owned(),
                Some(registry) => tarball_source(registry),
            };
            (Some(location.to_owned()), Some(source))
        };
        keys.insert(key, packages.len());
        packages.push(LockedPackage::new(
            name.to_owned(),
            version,
            source,
            Vec::new(),
        ));
        let info = entry
            .as_array()
            .into_iter()
            .flatten()
            .find(|part| part.is_object());
        let wanted = info.map(|info| names(info, DEP_TABLES)).transpose()?;
        wants.push((key, wanted.unwrap_or_default()));
    }
    let edges: Vec<Vec<usize>> = wants
        .iter()
        .map(|(from, deps)| {
            deps.iter()
                .filter_map(|d| resolve_key(from, d, &keys))
                .collect()
        })
        .collect();
    let importers = projects
        .iter()
        .enumerate()
        .map(|(i, (dir, project))| Importer {
            dir: Some((*dir).clone()),
            name: text(project, "name").map(str::to_owned),
            package: Some(i),
            dependencies: wants[i]
                .1
                .iter()
                .filter_map(|d| Some(((*d).clone(), resolve_key(wants[i].0, d, &keys)?)))
                .collect(),
        })
        .collect();
    Ok(ResolvedLockfile::with_edges(packages, edges, importers).describe_edges())
}

/// Split `name@location` at the first `@` that is not a scope's.
fn split_descriptor(mut descriptor: &str) -> Option<(&str, &str)> {
    loop {
        let at = descriptor.get(1..)?.find('@')? + 1;
        let (name, location) = (&descriptor[..at], &descriptor[at + 1..]);
        // `a@npm:real@1.0.0` is `real`, installed as `a`.
        match location.strip_prefix("npm:") {
            Some(real) => descriptor = real,
            None => return (!location.is_empty()).then_some((name, location)),
        }
    }
}

/// Find the `packages` key a dependency resolves to, innermost scope first.
fn resolve_key(from: &str, dep: &str, keys: &HashMap<&str, usize>) -> Option<usize> {
    let mut scope = from;
    while !scope.is_empty() {
        if let Some(found) = keys.get(format!("{scope}/{dep}").as_str()) {
            return Some(*found);
        }
        scope = scope.rsplit_once('/').map_or("", |(head, _)| head);
    }
    keys.get(dep).copied()
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCK: &str = r#"{
  "lockfileVersion": 1,
  "workspaces": {
    "": {
      "name": "app",
      "version": "1.0.0",
      "dependencies": { "react": "^19.0.0" },
      "devDependencies": { "typescript": "^5.0.0" },
    },
  },
  "packages": {
    "react": ["react@19.0.0", "", { "dependencies": { "scheduler": "^0.25.0" } }, "sha512-a"],
    "scheduler": ["scheduler@0.25.0", "", {}, "sha512-b"],
    "typescript": ["typescript@5.4.0", "", {}, "sha512-c"],
  },
}"#;

    /// `name@version -> [dependency names]`, for readable assertions.
    fn flatten(resolved: &ResolvedLockfile) -> Vec<(String, Vec<String>)> {
        resolved
            .packages
            .iter()
            .map(|p| {
                (
                    format!("{} {}", p.name, p.version.as_deref().unwrap_or_default())
                        .trim()
                        .to_owned(),
                    p.dependencies.clone(),
                )
            })
            .collect()
    }

    #[test]
    fn the_root_comes_from_the_workspaces_object() {
        // Bun keeps the project itself out of `packages`, so a parser that only
        // read `packages` would produce a forest with no root to render from.
        let resolved = parse_bun_lock(LOCK).unwrap();
        let root = &resolved.packages[0];
        assert_eq!(root.name, "app");
        assert_eq!(root.version.as_deref(), Some("1.0.0"));
        assert_eq!(root.source, None, "the project is local");
        assert_eq!(
            root.dependencies,
            ["react 19.0.0", "typescript 5.4.0"],
            "dev dependencies are edges too"
        );
    }

    #[test]
    fn the_graph_is_transitive() {
        let resolved = parse_bun_lock(LOCK).unwrap();
        let react = flatten(&resolved)
            .into_iter()
            .find(|(id, _)| id == "react 19.0.0")
            .expect("react");
        assert_eq!(react.1, ["scheduler 0.25.0"]);
    }

    #[test]
    fn an_installed_package_is_marked_as_external() {
        let resolved = parse_bun_lock(LOCK).unwrap();
        let react = resolved
            .packages
            .iter()
            .find(|p| p.name == "react")
            .expect("react");
        assert!(
            react
                .source
                .as_deref()
                .is_some_and(|s| s.contains("registry")),
            "an installed package came from a registry"
        );
    }

    #[test]
    fn a_nested_version_shadows_the_one_above_it() {
        // Bun nests a conflicting version under its dependent, exactly so that
        // dependent resolves to it rather than to the top-level copy.
        const NESTED: &str = r#"{
  "workspaces": { "": { "name": "app", "dependencies": { "a": "^1", "b": "^1" } } },
  "packages": {
    "a": ["a@1.0.0", "", { "dependencies": { "shared": "^2.0.0" } }, "h"],
    "a/shared": ["shared@2.0.0", "", {}, "h"],
    "b": ["b@1.0.0", "", { "dependencies": { "shared": "^1.0.0" } }, "h"],
    "shared": ["shared@1.0.0", "", {}, "h"],
  },
}"#;
        let resolved = parse_bun_lock(NESTED).unwrap();
        let by = |name: &str| {
            resolved
                .packages
                .iter()
                .find(|p| p.name == name && p.version.is_some())
                .cloned()
                .unwrap_or_else(|| panic!("missing {name}"))
        };
        assert_eq!(
            by("a").dependencies,
            ["shared 2.0.0"],
            "a resolves to the copy nested under it"
        );
        assert_eq!(
            by("b").dependencies,
            ["shared 1.0.0"],
            "b falls through to the top-level copy"
        );
    }

    #[test]
    fn a_dependency_with_no_entry_is_dropped_rather_than_invented() {
        const MISSING: &str = r#"{
  "workspaces": { "": { "name": "app", "dependencies": { "ghost": "^1" } } },
  "packages": {},
}"#;
        let resolved = parse_bun_lock(MISSING).unwrap();
        assert_eq!(resolved.packages[0].dependencies, [] as [String; 0]);
    }

    #[test]
    fn an_empty_lockfile_is_not_an_error() {
        let resolved = parse_bun_lock("{}").unwrap();
        assert!(resolved.packages.is_empty());
    }

    #[test]
    fn a_list_that_is_not_one_is_an_error() {
        for lock in [
            r#"{"packages": []}"#,
            r#"{"packages": null}"#,
            r#"{"workspaces": "app"}"#,
            r#"{"workspaces": {"": {"dependencies": ["a"]}}}"#,
            r#"{"workspaces": {"": "app"}}"#,
            r#"{"packages": {"a": ["a@1.0.0", "", {"dependencies": "b"}]}}"#,
        ] {
            assert!(parse_bun_lock(lock).is_err(), "{lock}");
        }
        assert!(parse_bun_lock(r#"{"workspaces": {"": {}}, "packages": {}}"#).is_ok());
    }

    /// Each alias used to be one more stack frame, which a crafted lockfile could exhaust.
    #[test]
    fn an_alias_of_an_alias_is_followed_without_recursion() {
        assert_eq!(
            split_descriptor("a@npm:@s/real@1.0.0"),
            Some(("@s/real", "1.0.0"))
        );
        let long = format!("{}real@1.0.0", "a@npm:".repeat(1_000_000));
        assert_eq!(split_descriptor(&long), Some(("real", "1.0.0")));
    }

    #[test]
    fn a_scoped_package_keeps_its_scope() {
        const SCOPED: &str = r#"{
  "workspaces": { "": { "name": "app", "dependencies": { "@acme/ui": "^2" } } },
  "packages": { "@acme/ui": ["@acme/ui@2.1.0", "", {}, "h"] },
}"#;
        let resolved = parse_bun_lock(SCOPED).unwrap();
        assert_eq!(resolved.packages[0].dependencies, ["@acme/ui 2.1.0"]);
    }
}
