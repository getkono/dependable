//! Which lockfile governs a manifest, and what it says that manifest gets.
//!
//! "The nearest lockfile above" is not the answer. A crate excluded from a workspace, a
//! `package.json` that is no workspace member, and a stale lockfile left in a member's
//! directory all sit under or beside one that says nothing about them.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use dependable_core::{
    Ecosystem, Gap, GapKind, Importer, Item, LockfileKind, ManifestKind, ResolvedLockfile,
    parse_lockfile, parse_project, parse_workspace, workspace_pointer,
};

use crate::discover::{label, locate_lockfile, simplified};

/// A lockfile that governs a manifest.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ProjectLock {
    /// Where it is.
    pub path: PathBuf,
    /// Its format.
    pub kind: LockfileKind,
    /// What it holds.
    pub lock: Arc<ResolvedLockfile>,
    /// The manifest's own entry, an index into [`ResolvedLockfile::importers`]. `None`
    /// where the format has none, and for a workspace root that is not itself a package.
    pub importer: Option<usize>,
}

impl ProjectLock {
    /// The manifest's own entry.
    #[must_use]
    pub fn importer(&self) -> Option<&Importer> {
        self.importer.and_then(|i| self.lock.importers.get(i))
    }

    /// Set each item's locked version, and return the package each resolved to.
    pub fn annotate(&self, items: &mut [Item], ecosystem: Ecosystem) -> Vec<Option<usize>> {
        items
            .iter_mut()
            .map(|item| {
                if !item.is_checkable() {
                    return None;
                }
                let found = self.lock.locate(self.importer(), item, ecosystem)?;
                item.locked_version = self.lock.packages[found].version.clone();
                Some(found)
            })
            .collect()
    }
}

/// Read and parse one lockfile, or say why not.
pub(crate) fn read_lock(
    path: &Path,
    kind: LockfileKind,
) -> Result<Arc<ResolvedLockfile>, Box<Gap>> {
    let gap = |kind_of_gap, why: String| {
        Box::new(
            Gap::new(kind_of_gap, label(path), why).in_ecosystem(kind.manifest_kind().ecosystem()),
        )
    };
    let content = std::fs::read_to_string(path)
        .map_err(|e| gap(GapKind::Unreadable, format!("could not be read: {e}")))?;
    parse_lockfile(kind, &content)
        .map(Arc::new)
        .map_err(|e| gap(GapKind::Malformed, format!("could not be parsed: {e}")))
}

/// How a lockfile is read; a [`Checker`](crate::Checker) passes one that remembers.
pub(crate) type Reader<'a> =
    &'a dyn Fn(&Path, LockfileKind) -> Result<Arc<ResolvedLockfile>, Box<Gap>>;

/// The lockfile governing `manifest`, whose text is `content`.
///
/// `Ok(None)` when there is none.
///
/// # Errors
/// The [`Gap`] to report when a lockfile that would govern it does not read, or exists
/// and leaves this project out.
pub fn project_lock(
    manifest: &Path,
    kind: ManifestKind,
    content: &str,
) -> Result<Option<ProjectLock>, Box<Gap>> {
    project_lock_with(manifest, kind, content, &read_lock)
}

pub(crate) fn project_lock_with(
    manifest: &Path,
    kind: ManifestKind,
    content: &str,
    read: Reader<'_>,
) -> Result<Option<ProjectLock>, Box<Gap>> {
    // `Path::parent` is lexical, so a relative path has to be made absolute before
    // anything walks up from it. The caller's own spelling is kept where the lockfile is
    // beside the manifest, which is what messages should show.
    let given = match manifest.parent() {
        Some(dir) if dir.as_os_str().is_empty() => Path::new("."),
        Some(dir) => dir,
        None => return Ok(None),
    };
    let Ok(dir) = std::fs::canonicalize(given) else {
        return Ok(None);
    };
    let search = Search {
        given,
        dir,
        kind,
        read,
    };
    match kind {
        ManifestKind::CargoToml => search.cargo(content),
        // pixi has a lockfile of its own, in a format nothing here reads.
        ManifestKind::PyprojectToml
            if manifest.file_name().is_some_and(|name| name == "pixi.toml") =>
        {
            Ok(None)
        }
        ManifestKind::PackageJson | ManifestKind::PyprojectToml => search.by_directory(),
        _ => {
            let absolute = search.dir.join(manifest.file_name().unwrap_or_default());
            let Some((path, lock_kind)) = locate_lockfile(&absolute, kind) else {
                return Ok(None);
            };
            let above = path.parent().unwrap_or(&search.dir);
            let path = search.spelled(above, lock_kind.file_name());
            let lock = read(&path, lock_kind)?;
            Ok(Some(ProjectLock {
                path,
                kind: lock_kind,
                lock,
                importer: None,
            }))
        }
    }
}

struct Search<'a> {
    /// The manifest's directory as the caller spelled it.
    given: &'a Path,
    /// The same directory, absolute and symlink-resolved.
    dir: PathBuf,
    kind: ManifestKind,
    read: Reader<'a>,
}

impl Search<'_> {
    /// The manifest's directory and each one above it, up to the repository's root.
    fn ancestors(&self) -> impl Iterator<Item = &Path> {
        let mut done = false;
        self.dir.ancestors().take_while(move |dir| {
            let go = !done;
            done = dir.join(".git").exists();
            go
        })
    }

    /// `dir/name`, under the caller's own spelling of `dir` where there is one.
    fn spelled(&self, dir: &Path, name: &str) -> PathBuf {
        if dir == self.dir {
            self.given.join(name)
        } else {
            simplified(dir.join(name))
        }
    }

    /// npm, pnpm, Bun, uv and Poetry record the directory of every project they lock.
    fn by_directory(&self) -> Result<Option<ProjectLock>, Box<Gap>> {
        for dir in self.ancestors() {
            for &kind in self.kind.lockfiles() {
                let path = self.spelled(dir, kind.file_name());
                if !path.is_file() {
                    continue;
                }
                let lock = (self.read)(&path, kind)?;
                let own = self.dir.strip_prefix(dir).map(label).unwrap_or_default();
                if let Some(importer) = position(&lock, |i| i.dir.as_deref() == Some(&own)) {
                    return Ok(Some(ProjectLock {
                        path,
                        kind,
                        lock,
                        importer: Some(importer),
                    }));
                }
                if own.is_empty() {
                    return Err(self.left_out(&path));
                }
            }
        }
        Ok(None)
    }

    /// Cargo reads one lockfile per workspace, beside the workspace's root manifest.
    fn cargo(&self, content: &str) -> Result<Option<ProjectLock>, Box<Gap>> {
        let name = parse_project(self.kind, content).name;
        let root = if parse_workspace(content).is_some() {
            Some(self.dir.clone())
        } else if let Some(pointer) = workspace_pointer(content) {
            std::fs::canonicalize(self.dir.join(pointer)).ok()
        } else {
            self.workspace_above()
        };
        let candidates: Vec<&Path> = match &root {
            Some(root) => vec![root],
            // No workspace: a lockfile of its own, or one of a crate above that depends
            // on this one by path.
            None => self.ancestors().collect(),
        };
        for dir in candidates {
            let kind = LockfileKind::CargoLock;
            let path = self.spelled(dir, kind.file_name());
            if !path.is_file() {
                continue;
            }
            let lock = (self.read)(&path, kind)?;
            let importer = position(&lock, |i| i.name.is_some() && i.name == name);
            if importer.is_some() || name.is_none() {
                return Ok(Some(ProjectLock {
                    path,
                    kind,
                    lock,
                    importer,
                }));
            }
            if root.is_some() || dir == self.dir {
                return Err(self.left_out(&path));
            }
        }
        Ok(None)
    }

    /// The nearest directory above whose manifest is a workspace that takes this one in.
    fn workspace_above(&self) -> Option<PathBuf> {
        self.ancestors()
            .skip(1)
            .find(|dir| {
                let Ok(content) = std::fs::read_to_string(dir.join("Cargo.toml")) else {
                    return false;
                };
                let Some(workspace) = parse_workspace(&content) else {
                    return false;
                };
                let own = self.dir.strip_prefix(dir).unwrap_or(&self.dir);
                !workspace.exclude.iter().any(|out| own.starts_with(out))
            })
            .map(Path::to_path_buf)
    }

    fn left_out(&self, path: &Path) -> Box<Gap> {
        Box::new(
            Gap::new(
                GapKind::Malformed,
                label(self.given),
                format!(
                    "the {} above it does not include this project, so it is out of date",
                    path.file_name().unwrap_or_default().to_string_lossy()
                ),
            )
            .in_ecosystem(self.kind.ecosystem()),
        )
    }
}

fn position(lock: &ResolvedLockfile, wanted: impl Fn(&Importer) -> bool) -> Option<usize> {
    lock.importers.iter().position(wanted)
}

/// The nearest lockfile in a format nothing here reads, and why. Looked for beside the
/// manifest only, when a lockfile that does read already governs it, and for NuGet, which
/// writes one for each project.
pub(crate) fn unsupported_lock(
    manifest: &Path,
    kind: ManifestKind,
    governed: bool,
) -> Option<(PathBuf, &'static str)> {
    let given = match manifest.parent()? {
        dir if dir.as_os_str().is_empty() => Path::new("."),
        dir => dir,
    };
    let own = std::fs::canonicalize(given).ok()?;
    for dir in own.ancestors() {
        for format in kind.unreadable_lockfiles() {
            if dir.join(format.file_name).is_file() {
                let path = if dir == own {
                    given.join(format.file_name)
                } else {
                    simplified(dir.join(format.file_name))
                };
                return Some((path, format.reason));
            }
        }
        if governed || kind == ManifestKind::Csproj || dir.join(".git").exists() {
            return None;
        }
    }
    None
}

/// The source of a graph node whose manifest does not say which published package it is.
pub(crate) const UNIDENTIFIED: &str = "unidentified";

/// Why nothing published about a package from `source` can be looked up under its name, or
/// `None` when it is what the public registry serves.
///
/// `source` is as [`LockedPackage::source`](dependable_core::LockedPackage::source) spells
/// it. A package without one is first-party code, which this has nothing to say about.
///
/// `mirror` is the registry this run was configured with, which is taken to serve the
/// public registry's packages. Another registry on the same host is not that mirror.
/// Anything else served under a public name may be different code, and its name may be
/// private, so it is neither matched nor sent anywhere.
#[must_use]
pub fn unpublished(
    source: Option<&str>,
    ecosystem: Ecosystem,
    mirror: Option<&str>,
) -> Option<String> {
    let source = source?;
    if source.starts_with("git") {
        return Some(
            "comes from a git repository, which advisories are not published against".to_owned(),
        );
    }
    if source == UNIDENTIFIED {
        return Some("is declared without saying which published package it is".to_owned());
    }
    let url = source
        .strip_prefix("registry+")
        .or_else(|| source.strip_prefix("sparse+"));
    let host = url.and_then(crate::check::authority_of);
    let public: &[&str] = match ecosystem {
        // The git index is on GitHub, whose other repositories are not crates.io.
        Ecosystem::Rust if url.is_some_and(|u| u.contains("github.com/")) => {
            match url.is_some_and(|u| {
                u.trim_end_matches('/')
                    .ends_with("/rust-lang/crates.io-index")
            }) {
                true => return None,
                false => &[],
            }
        }
        Ecosystem::Rust => &["index.crates.io"],
        Ecosystem::Npm => &["registry.npmjs.org"],
        Ecosystem::Python => &["pypi.org"],
        Ecosystem::Php => &["repo.packagist.org"],
        Ecosystem::Dart => &["pub.dev"],
        Ecosystem::Elixir => &["hex.pm"],
        _ if url.is_some() => return None,
        _ => &[],
    };
    let mirrored = url
        .zip(mirror)
        .is_some_and(|(url, mirror)| is_mirrored(url, mirror, ecosystem));
    if mirrored || host.as_deref().is_some_and(|h| public.contains(&h)) {
        return None;
    }
    Some(match host {
        Some(host) => format!(
            "comes from {host}, and advisories describe the packages of {}",
            ecosystem.osv_name()
        ),
        None => "was not installed from a package registry".to_owned(),
    })
}

/// Whether `url`, as a lockfile states it, is in the registry at `mirror`.
///
/// One host can serve several registries, so the path has to agree too.
fn is_mirrored(url: &str, mirror: &str, ecosystem: Ecosystem) -> bool {
    let host = |url| crate::check::authority_of(url).map(|host| host.to_ascii_lowercase());
    if host(url).is_none() || host(url) != host(mirror) {
        return false;
    }
    let (url, mirror) = (path_of(url), path_of(mirror));
    let inside = || {
        url.strip_prefix(mirror)
            .is_some_and(|rest| mirror.is_empty() || rest.starts_with('/'))
    };
    match ecosystem {
        // The lockfile has the index pip reads, and the mirror is the JSON API beside it.
        Ecosystem::Python => {
            let base = |path: &str, end| path.strip_suffix(end).map(str::to_owned);
            url == mirror
                || base(url, "/simple").is_some_and(|index| {
                    index == mirror || base(mirror, "/pypi").is_some_and(|api| api == index)
                })
        }
        // The lockfile has a package's file, somewhere under the repository.
        Ecosystem::Php => inside(),
        _ => url == mirror,
    }
}

/// The path of a URL, without the slashes at its end.
fn path_of(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let rest = rest.split(['?', '#']).next().unwrap_or_default();
    rest.find('/')
        .map_or("", |at| &rest[at..])
        .trim_end_matches('/')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(files: &[(&str, &str)]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(".git")).unwrap();
        for (name, content) in files {
            let path = dir.path().join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, content).unwrap();
        }
        dir
    }

    /// The governing lockfile's path relative to the tree, `-` for none, or the gap.
    fn governing(dir: &tempfile::TempDir, manifest: &str) -> String {
        let path = dir.path().join(manifest);
        let kind = ManifestKind::detect(&path).unwrap();
        let content = std::fs::read_to_string(&path).unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        match project_lock(&path, kind, &content) {
            Ok(None) => "-".to_owned(),
            Ok(Some(found)) => {
                let found = std::fs::canonicalize(found.path).unwrap();
                label(found.strip_prefix(root).unwrap())
            }
            Err(gap) => gap.detail,
        }
    }

    const LOCK: &str = "version = 4
[[package]]\nname = \"member\"\nversion = \"0.1.0\"
[[package]]\nname = \"fuzz\"\nversion = \"0.1.0\"\n";

    #[test]
    fn cargo_reads_the_workspaces_lockfile_and_no_other() {
        let dir = tree(&[
            (
                "Cargo.toml",
                "[workspace]\nmembers = [\"member\"]\nexclude = [\"fuzz\"]\n",
            ),
            ("Cargo.lock", LOCK),
            ("member/Cargo.toml", "[package]\nname = \"member\"\n"),
            // Left over from before it joined the workspace. Cargo ignores it.
            ("member/Cargo.lock", LOCK),
            ("fuzz/Cargo.toml", "[package]\nname = \"fuzz\"\n"),
            ("new/Cargo.toml", "[package]\nname = \"new\"\n"),
        ]);
        assert_eq!(governing(&dir, "Cargo.toml"), "Cargo.lock");
        assert_eq!(governing(&dir, "member/Cargo.toml"), "Cargo.lock");
        assert!(governing(&dir, "new/Cargo.toml").contains("out of date"));
        std::fs::write(dir.path().join("fuzz/Cargo.lock"), LOCK).unwrap();
        assert_eq!(governing(&dir, "fuzz/Cargo.toml"), "fuzz/Cargo.lock");
    }

    #[test]
    fn a_package_json_outside_the_workspace_does_not_borrow_its_lockfile() {
        let lock = r#"{"lockfileVersion":3,"packages":{"":{},"packages/in":{}}}"#;
        let dir = tree(&[
            ("package.json", "{}"),
            ("package-lock.json", lock),
            ("packages/in/package.json", "{}"),
            ("examples/out/package.json", "{}"),
        ]);
        assert_eq!(governing(&dir, "package.json"), "package-lock.json");
        assert_eq!(
            governing(&dir, "packages/in/package.json"),
            "package-lock.json"
        );
        assert_eq!(governing(&dir, "examples/out/package.json"), "-");
    }

    #[test]
    fn a_lockfile_above_the_repository_is_not_used() {
        let dir = tree(&[
            (
                "package-lock.json",
                r#"{"lockfileVersion":3,"packages":{"":{},"repo":{}}}"#,
            ),
            ("repo/package.json", "{}"),
        ]);
        std::fs::create_dir(dir.path().join("repo/.git")).unwrap();
        assert_eq!(governing(&dir, "repo/package.json"), "-");
    }

    #[test]
    fn a_broken_lockfile_is_a_gap_and_never_skipped() {
        let dir = tree(&[
            ("Cargo.toml", "[package]\nname = \"a\"\n"),
            ("Cargo.lock", "{{{"),
        ]);
        assert!(governing(&dir, "Cargo.toml").starts_with("could not be parsed"));
    }

    #[test]
    fn only_what_the_public_registry_serves_counts_as_published() {
        let why = |eco, source: &str, mirror| unpublished(Some(source), eco, mirror);
        use Ecosystem::{Dart, Elixir, Npm, Php, Python, Rust};
        for (eco, source) in [
            (
                Rust,
                "registry+https://github.com/rust-lang/crates.io-index",
            ),
            (Rust, "sparse+https://index.crates.io/"),
            (Npm, "registry+https://registry.npmjs.org/"),
            (Python, "registry+https://pypi.org/simple"),
            (Php, "registry+https://repo.packagist.org"),
            (Dart, "registry+https://pub.dev"),
            (Elixir, "registry+https://hex.pm"),
        ] {
            assert_eq!(why(eco, source, None), None, "{source}");
        }
        for (eco, source) in [
            (Rust, "registry+https://github.com/corp/index"),
            (Rust, "sparse+https://crates.corp.example/"),
            (Rust, "git+https://github.com/rust-lang/crates.io-index"),
            (Npm, "registry+https://npm.corp.example/"),
            (Npm, "file:x.tgz"),
            (Python, "registry+https://download.example/whl"),
            (Php, "registry+https://satis.corp.example/dist/a.zip"),
            (Dart, "registry+https://pub.corp.example"),
            (Elixir, "registry+hexpm:acme"),
            (Elixir, "registry+acme"),
        ] {
            assert!(why(eco, source, None).is_some(), "{source}");
        }
        // A credential in the URL is never repeated.
        let said = why(Python, "registry+https://u:hunter2@corp.example/s", None).unwrap();
        assert!(!said.contains("hunter2"), "{said}");
    }

    #[test]
    fn a_mirror_vouches_for_its_own_path_and_not_for_its_host() {
        use Ecosystem::{Dart, Npm, Php, Python, Rust};
        let on = |path: &str| format!("https://nexus.corp/repository/{path}");
        for (eco, mirror, same, other) in [
            (Rust, "crates", "crates/", "crates-private/"),
            (Npm, "npm", "npm/", "npm-private/"),
            (Dart, "pub", "pub", "pub-private"),
            (Php, "php", "php/a/b/1.zip", "php-private/a/b/1.zip"),
            (Python, "py/pypi", "py/simple", "py-private/simple"),
            (Python, "py", "py/simple", "py-private/simple"),
            // The mirror's last segment is its name here, and not the API's.
            (Python, "pypi", "pypi/simple", "private/simple"),
        ] {
            let mirror = on(mirror);
            let why = |path| {
                let source = format!("registry+{}", on(path));
                unpublished(Some(&source), eco, Some(&mirror))
            };
            assert_eq!(why(same), None, "{mirror} {same}");
            assert!(why(other).is_some(), "{mirror} {other}");
        }
        let root = Some("https://NPM.corp.example");
        let source = Some("registry+https://npm.corp.example/");
        assert_eq!(unpublished(source, Npm, root), None);
    }
}
