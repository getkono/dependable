//! What a lockfile says is installed.
//!
//! Every lockfile format reduces to one shape: the packages, the edges between them,
//! and the projects (*importers*) that ask for them. The importers are what make a
//! lookup exact. A lockfile routinely holds three versions of one package, and only the
//! asking project's own edge says which of them it gets.

use std::collections::{HashMap, VecDeque};

use crate::ecosystem::Ecosystem;
use crate::item::{DependencyKind, Item};

/// A single locked package.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct LockedPackage {
    /// The name the package is published under, whatever name it is installed as.
    pub name: String,
    /// Exact resolved version, or `None` when the lockfile records none: a workspace
    /// link is a location, not a version.
    ///
    /// Never `Some("")`: [`LockedPackage::new`] turns an empty version into `None`.
    pub version: Option<String>,
    /// Where it came from: `registry+https://…`, `sparse+https://…`, `git+…`, or
    /// another URL. `None` for first-party code, though some formats record a directory of
    /// it as `file:…` or `link:…`.
    pub source: Option<String>,
    /// What it depends on, each `"name"`, `"name version"` or `"name version (source)"`.
    pub dependencies: Vec<String>,
}

impl LockedPackage {
    /// Construct a package entry. An empty `version` becomes [`None`].
    #[must_use]
    pub fn new(
        name: String,
        version: Option<String>,
        source: Option<String>,
        dependencies: Vec<String>,
    ) -> Self {
        Self {
            name,
            version: version.filter(|v| !v.is_empty()),
            source,
            dependencies,
        }
    }

    /// `name version`, or the name alone. A project with neither is `(root)`.
    #[must_use]
    pub fn label(&self) -> String {
        match (&self.version, self.name.as_str()) {
            (_, "") => "(root)".to_owned(),
            (Some(version), name) => format!("{name} {version}"),
            (None, name) => name.to_owned(),
        }
    }
}

/// A project the lockfile was written for.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Importer {
    /// Its directory relative to the lockfile, `""` for the lockfile's own. `None` for
    /// formats that identify projects by name alone (`Cargo.lock`).
    pub dir: Option<String>,
    /// Its package name, when it has one.
    pub name: Option<String>,
    /// Its own entry in [`ResolvedLockfile::packages`].
    pub package: Option<usize>,
    /// What each dependency resolves to: the name as declared, and an index into
    /// [`ResolvedLockfile::packages`]. A name repeats where a lockfile resolves it
    /// differently per platform.
    pub dependencies: Vec<(String, usize)>,
}

/// A parsed lockfile: every resolved package, its edges, and who asks for it.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct ResolvedLockfile {
    /// All packages, in lockfile order.
    pub packages: Vec<LockedPackage>,
    /// The projects it was written for. Empty for formats that do not say.
    pub importers: Vec<Importer>,
    /// Indices of each package's dependencies, parallel to `packages`.
    edges: Vec<Vec<usize>>,
    /// `name → indices into packages`.
    by_name: HashMap<String, Vec<usize>>,
}

impl ResolvedLockfile {
    /// Build from a package list alone, resolving each textual dependency.
    #[must_use]
    pub fn from_packages(packages: Vec<LockedPackage>) -> Self {
        let mut lock = Self::with_edges(packages, Vec::new(), Vec::new());
        lock.edges = lock
            .packages
            .iter()
            .map(|p| {
                p.dependencies
                    .iter()
                    .filter_map(|dep| lock.resolve(dep))
                    .collect()
            })
            .collect();
        lock
    }

    /// Build from edges the lockfile states exactly.
    #[must_use]
    pub(crate) fn with_edges(
        packages: Vec<LockedPackage>,
        edges: Vec<Vec<usize>>,
        importers: Vec<Importer>,
    ) -> Self {
        let mut by_name: HashMap<String, Vec<usize>> = HashMap::new();
        for (i, pkg) in packages.iter().enumerate() {
            by_name.entry(pkg.name.clone()).or_default().push(i);
        }
        Self {
            packages,
            importers,
            edges,
            by_name,
        }
    }

    /// Fill in every package's textual dependencies from the exact edges.
    pub(crate) fn describe_edges(mut self) -> Self {
        let described: Vec<Vec<String>> = self
            .edges
            .iter()
            .map(|targets| {
                targets
                    .iter()
                    .map(|&t| {
                        let package = &self.packages[t];
                        match &package.version {
                            Some(version) => format!("{} {version}", package.name),
                            None => package.name.clone(),
                        }
                    })
                    .collect()
            })
            .collect();
        for (package, dependencies) in self.packages.iter_mut().zip(described) {
            package.dependencies = dependencies;
        }
        self
    }

    /// Resolve a textual dependency to an index into [`Self::packages`].
    ///
    /// Cargo writes the shortest unambiguous form: `"name"` when the name is unique,
    /// `"name version"` when several versions coexist, and `"name version (source)"`
    /// when one version comes from two places.
    #[must_use]
    pub fn resolve(&self, dep: &str) -> Option<usize> {
        let mut parts = dep.splitn(3, ' ');
        let name = parts.next()?;
        let version = parts.next();
        let source = parts
            .next()
            .map(|s| s.trim_start_matches('(').trim_end_matches(')'));
        self.by_name.get(name)?.iter().copied().find(|&i| {
            let package = &self.packages[i];
            version.is_none_or(|v| package.version.as_deref() == Some(v))
                && source.is_none_or(|s| {
                    // A git source gains a `#commit` in the package entry.
                    package
                        .source
                        .as_deref()
                        .is_some_and(|p| p.split('#').next() == s.split('#').next())
                })
        })
    }

    /// The project in `dir` (relative to the lockfile), or named `name` where the format
    /// records no directories.
    #[must_use]
    pub fn importer(&self, dir: &str, name: Option<&str>) -> Option<&Importer> {
        self.importers.iter().find(|importer| match &importer.dir {
            Some(own) => own == dir,
            None => name.is_some() && importer.name.as_deref() == name,
        })
    }

    /// The package `item` resolves to for `importer`.
    ///
    /// A declaration that is not itself a dependency (a workspace table, a catalog, an
    /// override), and any lookup without an importer, is answered from the whole
    /// lockfile. Where several versions qualify, the highest that satisfies the
    /// constraint wins.
    #[must_use]
    pub fn locate(
        &self,
        importer: Option<&Importer>,
        item: &Item,
        ecosystem: Ecosystem,
    ) -> Option<usize> {
        let key = |name: &str| match ecosystem {
            Ecosystem::Python => python_name(name),
            // `composer.lock` is read with its names in lowercase.
            Ecosystem::Php => name.to_ascii_lowercase(),
            _ => name.to_owned(),
        };
        let candidates: Vec<usize> = match importer {
            Some(importer)
                if !matches!(
                    item.kind,
                    DependencyKind::Workspace | DependencyKind::Override
                ) =>
            {
                // `Cargo.lock` edges carry the published name; the others, the declared.
                let wanted = match importer.dir {
                    Some(_) => key(item.declared_name()),
                    None => key(&item.name),
                };
                importer
                    .dependencies
                    .iter()
                    .filter(|(name, _)| key(name) == wanted)
                    .map(|(_, i)| *i)
                    .collect()
            }
            _ => self
                .by_name
                .get(&key(&item.name))
                .cloned()
                .unwrap_or_default(),
        };
        if let [only] = candidates[..] {
            return Some(only);
        }
        let requirement = crate::semver::to_version_req(&item.version_constraint).ok();
        candidates.into_iter().max_by_key(|&i| {
            let version = self.packages[i].version.as_deref();
            let parsed = version.and_then(|v| ::semver::Version::parse(v).ok());
            let satisfies = match (&requirement, &parsed) {
                (Some(requirement), Some(version)) => requirement.matches(version),
                _ => false,
            };
            (satisfies, parsed, version.map(str::to_owned))
        })
    }

    /// For each package, the chain that pulls it in, from a project down to its direct
    /// parent. Shortest first found; empty for a project itself.
    #[must_use]
    pub fn chains(&self) -> Chains {
        let mut parent: Vec<Option<usize>> = vec![None; self.packages.len()];
        let mut seen = vec![false; self.packages.len()];
        let mut incoming = vec![false; self.packages.len()];
        for (from, targets) in self.edges.iter().enumerate() {
            for &to in targets.iter().filter(|&&to| to != from) {
                incoming[to] = true;
            }
        }
        // Projects first, so a chain starts at one wherever it can. Then whatever nothing
        // depends on, then the remains of any cycle nothing leads into.
        let projects = self.importers.iter().filter_map(|i| i.package);
        let first_party = (0..self.packages.len()).filter(|&i| self.packages[i].source.is_none());
        let orphans = (0..self.packages.len()).filter(|&i| !incoming[i]);
        let starts: [Vec<usize>; 4] = [
            projects.collect(),
            first_party.collect(),
            orphans.collect(),
            (0..self.packages.len()).collect(),
        ];
        for (round, starts) in starts.into_iter().enumerate() {
            // Only the last round holds nodes that lead to each other; take them one by
            // one, or each would be its own start.
            let batches: Vec<Vec<usize>> = match round {
                3 => starts.into_iter().map(|s| vec![s]).collect(),
                _ => vec![starts],
            };
            for batch in batches {
                let mut queue: VecDeque<usize> = VecDeque::new();
                for start in batch {
                    if !std::mem::replace(&mut seen[start], true) {
                        queue.push_back(start);
                    }
                }
                while let Some(at) = queue.pop_front() {
                    for &next in self.edges.get(at).into_iter().flatten() {
                        if !std::mem::replace(&mut seen[next], true) {
                            parent[next] = Some(at);
                            queue.push_back(next);
                        }
                    }
                }
            }
        }
        Chains { parent }
    }
}

/// The answer of [`ResolvedLockfile::chains`].
#[derive(Debug, Clone)]
pub struct Chains {
    parent: Vec<Option<usize>>,
}

impl Chains {
    /// The packages leading to `package`, outermost first, by [`LockedPackage::label`].
    #[must_use]
    pub fn to(&self, lock: &ResolvedLockfile, package: usize) -> Vec<String> {
        let mut chain = Vec::new();
        let mut at = package;
        while let Some(up) = self.parent[at] {
            chain.push(lock.packages[up].label());
            at = up;
        }
        chain.reverse();
        chain
    }
}

/// A Python project name in the one spelling PEP 503 gives it: `Foo._Bar` is `foo-bar`.
#[must_use]
pub fn python_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut separator = false;
    for c in name.trim().chars() {
        if matches!(c, '-' | '_' | '.') {
            separator = true;
            continue;
        }
        if std::mem::take(&mut separator) {
            out.push('-');
        }
        out.extend(c.to_lowercase());
    }
    if separator {
        out.push('-');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::item::PackageSource;
    use crate::lockfiles::{parse_bun_lock, parse_cargo_lock};

    fn item(name: &str, constraint: &str, kind: DependencyKind) -> Item {
        let mut item = Item::locked(name, None);
        item.version_constraint = constraint.to_owned();
        item.source = PackageSource::Registry;
        item.kind = kind;
        item
    }

    const CARGO: &str = r#"version = 4
[[package]]
name = "a"
version = "0.1.0"
dependencies = ["rand 0.7.0"]
[[package]]
name = "b"
version = "0.1.0"
dependencies = ["rand 0.8.0", "a"]
[[package]]
name = "rand"
version = "0.7.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
[[package]]
name = "rand"
version = "0.8.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#;

    #[test]
    fn each_project_gets_the_version_its_own_edge_names() {
        let lock = parse_cargo_lock(CARGO).unwrap();
        let found = |project: Option<&str>, item: &Item| {
            let importer = project.map(|name| lock.importer("", Some(name)).unwrap());
            lock.locate(importer, item, Ecosystem::Rust)
                .map(|i| lock.packages[i].label())
        };
        // `*` admits both; only the edge says which.
        let any = item("rand", "*", DependencyKind::Normal);
        assert_eq!(found(Some("a"), &any).unwrap(), "rand 0.7.0");
        assert_eq!(found(Some("b"), &any).unwrap(), "rand 0.8.0");
        let shared = item("rand", "0.7", DependencyKind::Workspace);
        assert_eq!(found(Some("b"), &shared).unwrap(), "rand 0.7.0");
        let absent = item("serde", "1", DependencyKind::Normal);
        assert_eq!(found(Some("a"), &absent), None);
        assert!(lock.importer("", Some("stranger")).is_none());
    }

    #[test]
    fn an_alias_is_looked_up_as_declared_and_answered_as_published() {
        let lock = parse_bun_lock(
            r#"{ "lockfileVersion": 1,
              "workspaces": { "": { "name": "app", "dependencies": { "old": "npm:react@16" } },
                "web": { "name": "@x/web", "dependencies": { "react": "17" } } },
              "packages": {
                "@x/web": ["@x/web@workspace:web"],
                "old": ["react@16.0.0", "", {}, "x"],
                "react": ["react@18.0.0", "", {}, "x"],
                "@x/web/react": ["react@17.0.0", "", {}, "x"], // its own copy
              }, }"#,
        )
        .unwrap();
        let mut old = item("react", "16", DependencyKind::Normal);
        old.alias = Some("old".to_owned());
        let at = |dir, item: &Item| {
            let i = lock.locate(lock.importer(dir, None), item, Ecosystem::Npm);
            lock.packages[i.unwrap()].label()
        };
        assert_eq!(at("", &old), "react 16.0.0");
        let own = item("react", "17", DependencyKind::Normal);
        assert_eq!(at("web", &own), "react 17.0.0");
    }

    #[test]
    fn a_chain_survives_a_cycle_nothing_leads_into() {
        let package = |name: &str, dep: &str| {
            LockedPackage::new(name.into(), None, Some("x".into()), vec![dep.into()])
        };
        let lock = ResolvedLockfile::from_packages(vec![package("a", "b"), package("b", "a")]);
        assert_eq!(lock.chains().to(&lock, 0), [""; 0]);
        assert_eq!(lock.chains().to(&lock, 1), ["a"]);
    }

    #[test]
    fn python_names_have_one_spelling() {
        for name in ["Foo._Bar", "foo-bar", "FOO__bar"] {
            assert_eq!(python_name(name), "foo-bar");
        }
    }
}
