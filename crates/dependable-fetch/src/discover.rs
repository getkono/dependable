//! Depth-limited manifest discovery and lockfile location.
//!
//! Finding the manifests in a directory tree is filesystem work, so it lives here
//! rather than in the IO-free core — but it is not CLI-specific: every frontend
//! (the CLI, the TUI, an editor plugin) needs the same answer to "which manifests
//! are in this project, and which lockfile governs each one".
//!
//! Recognition is by [`ManifestKind::detect`]; manifests whose ecosystem is
//! unsupported or disabled are filtered by the caller, not here, so a frontend can
//! still tell the user that a manifest was seen and skipped.
//!
//! Locating a workspace root lives here too. It is the same upward walk as
//! [`locate_lockfile`], answering the same shape of question — "which file above this one
//! governs it" — and, like a lockfile, what it finds has to be read and parsed before it
//! is useful. Which names to look for and how to recognize one is the manifest kind's
//! answer ([`ManifestKind::workspace_roots`]), not this module's, so the walk itself is
//! ecosystem-neutral. Reading it is IO; what to *do* with the result is
//! [`dependable_core::resolve_workspace_inheritance`], which stays pure.

use std::collections::{HashSet, VecDeque};
use std::path::{Path, PathBuf};

use dependable_core::{
    DependencyKind, Ecosystem, Gap, GapKind, Item, LockfileKind, ManifestKind,
    UNREADABLE_MANIFESTS, UnreadableManifest, WorkspaceRoots, package_swift_declares_nothing,
    package_swift_remote_binary_targets, parse, parse_lockfile, setup_declares_nothing,
};

/// Directories never descended into during discovery: build output, vendored
/// dependencies, and VCS metadata. Dotted directories are skipped as well.
pub const SKIP_DIRS: &[&str] = &["target", "node_modules", ".git", "vendor"];

/// Whether `name` is a directory discovery never descends into.
#[must_use]
pub fn is_skipped_dir(name: &str) -> bool {
    SKIP_DIRS.contains(&name) || (name.starts_with('.') && !PROJECT_DIRS.contains(&name))
}

/// Dotted directories that hold code a project wrote, such as a workflow's own actions.
const PROJECT_DIRS: &[&str] = &[".github", ".devcontainer"];

/// Whether `dir` holds what a tool generated or copied there. `target` and `vendor` are
/// ordinary words too, so those need a sign of the tool.
fn is_generated(dir: &Path, name: &str) -> bool {
    let beside = |names: &[&str]| names.iter().any(|name| dir.with_file_name(name).exists());
    match name {
        "target" => {
            dir.join("CACHEDIR.TAG").exists() || beside(&["Cargo.toml", "pom.xml", "build.sbt"])
        }
        "vendor" => {
            dir.join("modules.txt").exists()
                || beside(&["Cargo.toml", "go.mod", "composer.json", "Gemfile"])
        }
        _ => is_skipped_dir(name),
    }
}

/// Find every recognized manifest under `root`, searching up to `max_depth`
/// directories deep, skipping build/vendor directories.
///
/// The result is sorted, so callers render a stable order.
///
/// A caller that also wants [`manifest_notices`] should call [`discover`] instead
/// and take both from one walk.
#[must_use]
pub fn find_manifests(root: &Path, max_depth: usize) -> Vec<PathBuf> {
    discover(root, max_depth, |_| false).manifests
}

/// What one walk of a project tree found: the manifests that can be read, and the
/// files that cannot.
///
/// The two used to be two identical recursive walks — same depth bound, same
/// skipped directories, run back to back by every caller that wanted both — which
/// is one `readdir` per directory too many in every project, Gradle or not.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Discovered {
    /// Every recognized manifest, sorted.
    pub manifests: Vec<PathBuf>,
    /// Every lockfile of a supported format, sorted.
    pub lockfiles: Vec<PathBuf>,
    /// Every recognized-but-unreadable manifest, sorted, for the enabled
    /// ecosystems only.
    pub notices: Vec<LockfileNotice>,
    /// Everything the walk could not look at, plus the [`notices`](Self::notices):
    /// a root that does not exist, a directory that cannot be listed, a manifest
    /// deeper than the limit, a symlink to a manifest or lockfile the walk does not
    /// reach. A caller that drops these cannot tell "no manifests" from "did not look".
    pub gaps: Vec<Gap>,
    /// Whether the root is a folder with nothing in it but a `.git`. That is one of the
    /// [`gaps`](Self::gaps) too. This tells it from a root that could not be opened.
    pub root_is_empty: bool,
}

/// Walk `root` once for both the manifests to read and the manifests that cannot be
/// read.
///
/// `enabled` says whether an ecosystem is switched on. It gates the notices only —
/// discovery still returns every manifest it recognizes, and narrowing that set
/// stays the caller's job (see the module docs) — because a notice is advice to
/// *enable* something, and giving it to someone who has turned that ecosystem off
/// is noise they cannot act on. A caller with no configuration to consult passes
/// `|_| true`.
#[must_use]
pub fn discover(root: &Path, max_depth: usize, enabled: impl Fn(Ecosystem) -> bool) -> Discovered {
    let mut found = Discovered::default();
    // Canonicalized once here rather than per unreadable file: it is the bound the
    // supersession walk stops at, and it is the same answer every time.
    let scan_root = std::fs::canonicalize(root).ok();
    // What a CI job without a checkout step sees, which must not read as a clean project.
    found.root_is_empty = std::fs::read_dir(root)
        .is_ok_and(|mut entries| entries.all(|e| e.is_ok_and(|e| e.file_name() == ".git")));
    if found.root_is_empty {
        found.gaps.push(Gap::new(
            GapKind::PathMissing,
            label(root),
            "this folder is empty",
        ));
    } else if scan_root.is_some() {
        walk(
            root,
            scan_root.as_deref(),
            0,
            max_depth,
            &enabled,
            &mut found,
        );
    } else {
        found.gaps.push(Gap::new(
            GapKind::PathMissing,
            label(root),
            "this path does not exist or cannot be opened",
        ));
    }
    found.manifests.sort();
    found.lockfiles.sort();
    found.notices.sort_by(|a, b| a.path.cmp(&b.path));
    for notice in &found.notices {
        found.gaps.push(Gap::new(
            GapKind::UnsupportedFormat,
            label(&notice.path),
            &notice.reason,
        ));
    }
    found
        .gaps
        .sort_by(|a, b| (&a.path, a.kind).cmp(&(&b.path, b.kind)));
    found
}

/// How deep the walk goes looking for manifests past the caller's limit. Real trees do
/// not reach it; it only stops a pathological one from exhausting the stack.
const HARD_DEPTH: usize = 128;

fn walk(
    dir: &Path,
    scan_root: Option<&Path>,
    depth: usize,
    max_depth: usize,
    enabled: &dyn Fn(Ecosystem) -> bool,
    found: &mut Discovered,
) {
    let unreadable = |error: &std::io::Error| {
        Gap::new(
            GapKind::Unreadable,
            label(dir),
            format!("this directory could not be listed: {error}"),
        )
    };
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) => {
            found.gaps.push(unreadable(&error));
            return;
        }
    };
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                found.gaps.push(unreadable(&error));
                continue;
            }
        };
        let path = entry.path();
        let is_link = entry.file_type().is_ok_and(|kind| kind.is_symlink());
        if path.is_dir() {
            if is_generated_dir(&path) {
                continue;
            }
            // Not followed. A link into the scanned tree leads somewhere the walk
            // visits anyway, and following it could loop forever.
            if is_link {
                found.gaps.extend(unread_behind(&path, scan_root, enabled));
                continue;
            }
            if depth >= HARD_DEPTH {
                found.gaps.push(Gap::new(
                    GapKind::DepthLimit,
                    label(&path),
                    format!("this directory is more than {HARD_DEPTH} levels deep"),
                ));
                continue;
            }
            walk(&path, scan_root, depth + 1, max_depth, enabled, found);
        } else if let Some(kind) = ManifestKind::detect(&path) {
            if depth <= max_depth {
                found.manifests.push(path);
            } else if enabled(kind.ecosystem()) {
                found
                    .gaps
                    .push(too_deep(&path, kind.ecosystem(), max_depth));
            }
        } else if let Some(kind) = LockfileKind::detect(&path) {
            let ecosystem = kind.manifest_kind().ecosystem();
            if depth <= max_depth {
                found.lockfiles.push(path);
            } else if enabled(ecosystem) {
                found.gaps.push(too_deep(&path, ecosystem, max_depth));
            }
        } else if let Some((ecosystem, reason)) = unreadable_lockfile(&path) {
            // Recorded however deep it is: naming it is all that would be done anyway. A
            // manifest it governs records the same gap, which the ledger keeps once.
            if enabled(ecosystem) {
                found.gaps.push(
                    Gap::new(GapKind::UnsupportedFormat, label(&path), reason)
                        .in_ecosystem(ecosystem),
                );
            }
        } else if let Some(unreadable) = unreadable_manifest(&path)
            && enabled(unreadable.ecosystem)
            && !is_superseded(dir, scan_root, unreadable)
            && !is_inert_setup(&path)
        {
            if depth <= max_depth {
                found.notices.push(LockfileNotice {
                    path,
                    reason: unreadable.reason.to_owned(),
                    kind: GapKind::UnsupportedFormat,
                    dependency_list_unread: false,
                });
            } else {
                found
                    .gaps
                    .push(too_deep(&path, unreadable.ecosystem, max_depth));
            }
        } else if let Some(gap) = unopened(&entry) {
            found.gaps.push(gap);
        }
    }
}

/// The gap for an entry that may be a directory and could not be opened: a symlink's target,
/// or anything in a directory that can be listed and not entered. A symlink that leads
/// nowhere has nothing to read.
fn unopened(entry: &std::fs::DirEntry) -> Option<Gap> {
    let path = entry.path();
    let error = std::fs::metadata(&path).err()?;
    let what = match entry.file_type() {
        Ok(kind) if kind.is_symlink() => "the target of this symlink",
        Ok(kind) if kind.is_dir() => "this directory",
        // A plain file, whose name was already looked at.
        Ok(_) => return None,
        // Not every file system says what an entry is without opening it.
        Err(_) => "this path, which may be a directory,",
    };
    (error.kind() == std::io::ErrorKind::PermissionDenied && !is_generated_dir(&path)).then(|| {
        Gap::new(
            GapKind::Unreadable,
            label(&path),
            format!("{what} could not be opened: {error}"),
        )
    })
}

/// [`is_generated`] for a path, by its own name.
fn is_generated_dir(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| is_generated(path, name))
}

/// The gap for a manifest past the caller's limit. The walk still looks past it, so the
/// limit costs a check and never the knowledge that something was left out.
fn too_deep(path: &Path, ecosystem: Ecosystem, max_depth: usize) -> Gap {
    Gap::new(
        GapKind::DepthLimit,
        label(path),
        format!("not checked: deeper than --depth {max_depth}"),
    )
    .in_ecosystem(ecosystem)
}

/// How many directories are listed behind one symlink. A link can lead to a whole file
/// system, and past this the answer is that it was not searched.
const LINK_DIRS: usize = 4096;

/// What is not read because `link`, a symlink to a directory, is not followed: at most one
/// gap, naming the nearest file the walk would have read, else a directory that could not
/// be listed.
///
/// A directory the walk visits by its own path is passed over, so a link back into the
/// tree is silent. Links behind the link are followed, each directory once.
fn unread_behind(
    link: &Path,
    scan_root: Option<&Path>,
    enabled: &dyn Fn(Ecosystem) -> bool,
) -> Option<Gap> {
    let unlisted = |path: &Path, error: &std::io::Error| {
        Gap::new(
            GapKind::Unreadable,
            label(path),
            format!("this directory, behind a symlink, could not be listed: {error}"),
        )
    };
    let target = match std::fs::canonicalize(link) {
        Ok(target) => target,
        Err(error) => return Some(unlisted(link, &error)),
    };
    let visited = |real: &Path| scan_root.is_some_and(|root| is_visited(real, root));
    if visited(&target) {
        return None;
    }
    let inside = scan_root.is_some_and(|root| target.starts_with(root));
    let mut unreadable = None;
    let mut seen = HashSet::from([target]);
    let mut queue = VecDeque::from([link.to_path_buf()]);
    let mut listed = 0;
    while let Some(dir) = queue.pop_front() {
        if listed == LINK_DIRS {
            return Some(Gap::new(
                GapKind::OutsideRoot,
                label(link),
                format!(
                    "this symlink is not followed, and its target has more than {LINK_DIRS} \
                     directories, so whether it holds a manifest is not known; scan its \
                     target separately"
                ),
            ));
        }
        listed += 1;
        let entries = std::fs::read_dir(&dir).and_then(Iterator::collect::<Result<Vec<_>, _>>);
        let mut entries = match entries {
            Ok(entries) => entries,
            Err(error) => {
                unreadable.get_or_insert_with(|| unlisted(&dir, &error));
                continue;
            }
        };
        // The nearest one, and the same one on every machine.
        entries.sort_by_key(std::fs::DirEntry::path);
        for entry in entries {
            let path = entry.path();
            if path.is_dir() {
                if is_generated_dir(&path) {
                    continue;
                }
                match std::fs::canonicalize(&path) {
                    Ok(real) if visited(&real) => {}
                    Ok(real) => {
                        if seen.insert(real) {
                            queue.push_back(path);
                        }
                    }
                    Err(error) => {
                        unreadable.get_or_insert_with(|| unlisted(&path, &error));
                    }
                }
            } else if is_unread_file(&path, enabled)
                // A link to a file the walk reads, which it knows by the file's own name.
                && !std::fs::canonicalize(&path).is_ok_and(|real| {
                    real.parent().is_some_and(visited) && is_known_name(&real, enabled)
                })
            {
                let why = if inside {
                    "this is reached through a symlink into a directory that is not scanned"
                } else {
                    "this is reached through a symlink out of the scanned directory"
                };
                return Some(Gap::new(
                    GapKind::OutsideRoot,
                    label(&path),
                    format!("{why}, which is not followed; scan its target separately"),
                ));
            } else if unreadable.is_none() {
                unreadable = unopened(&entry);
            }
        }
    }
    unreadable
}

/// Whether the walk from `root` lists `dir`. Both are canonical.
fn is_visited(dir: &Path, root: &Path) -> bool {
    dir.starts_with(root)
        && dir
            .ancestors()
            .take_while(|dir| *dir != root)
            .all(|dir| !is_generated_dir(dir))
}

/// Whether the walk would read `path`, or report it as unreadable.
fn is_unread_file(path: &Path, enabled: &dyn Fn(Ecosystem) -> bool) -> bool {
    is_known_name(path, enabled) && !is_inert_setup(path)
}

/// Whether `path` is named like a file of an enabled ecosystem, readable or not.
fn is_known_name(path: &Path, enabled: &dyn Fn(Ecosystem) -> bool) -> bool {
    let ecosystem = ManifestKind::detect(path)
        .map(ManifestKind::ecosystem)
        .or_else(|| LockfileKind::detect(path).map(|kind| kind.manifest_kind().ecosystem()))
        .or_else(|| unreadable_lockfile(path).map(|(ecosystem, _)| ecosystem))
        .or_else(|| unreadable_manifest(path).map(|unreadable| unreadable.ecosystem));
    ecosystem.is_some_and(enabled)
}

/// A path as the coverage ledger spells it: `/` separators on every platform.
pub(crate) fn label(path: &Path) -> String {
    let path = path.to_string_lossy();
    if cfg!(windows) {
        path.replace('\\', "/")
    } else {
        path.into_owned()
    }
}

/// The ecosystem of a lockfile in a format nothing here reads, and why it is not read.
fn unreadable_lockfile(path: &Path) -> Option<(Ecosystem, &'static str)> {
    let name = path.file_name()?.to_str()?;
    [
        ManifestKind::PackageJson,
        ManifestKind::PyprojectToml,
        ManifestKind::Csproj,
    ]
    .into_iter()
    .find_map(|kind| {
        let format = kind
            .unreadable_lockfiles()
            .iter()
            .find(|format| format.file_name == name)?;
        Some((kind.ecosystem(), format.reason))
    })
}

/// Whether `path` is a `setup.py` or `setup.cfg` that leaves no dependency unread. One
/// that cannot be opened is not.
fn is_inert_setup(path: &Path) -> bool {
    let name = path.file_name().and_then(|name| name.to_str());
    if !matches!(name, Some("setup.py" | "setup.cfg")) {
        return false;
    }
    let pyproject = std::fs::read_to_string(path.with_file_name("pyproject.toml")).ok();
    std::fs::read(path).is_ok_and(|bytes| {
        setup_declares_nothing(&String::from_utf8_lossy(&bytes), pyproject.as_deref())
    })
}

/// The [`UnreadableManifest`] entry `path` names, if any.
fn unreadable_manifest(path: &Path) -> Option<&'static UnreadableManifest> {
    let name = path.file_name()?.to_str()?;
    UNREADABLE_MANIFESTS
        .iter()
        .find(|unreadable| unreadable.file_name == name)
}

/// Whether the dependencies of an unreadable manifest in `dir` are declared
/// somewhere readable after all.
///
/// The search walks **up** from `dir`, because supersession is build-root scoped
/// and not directory-local: one `<root>/gradle/libs.versions.toml` serves every
/// subproject of a Gradle build, and a subproject has no `gradle/` directory.
///
/// Three bounds stop the walk, and every one of them is load-bearing:
///
/// - The first directory holding a build-root marker, having checked that
///   directory, so one build never adopts the catalog of another beside it.
/// - A `.git`, the same repository boundary [`locate_lockfile`] uses.
/// - `scan_root`, the canonicalized directory the scan was asked about — but as a
///   bound on *stepping out of the scanned tree*, not as a wall. Scanning one
///   module of a multi-module build (`dependable list <repo>/app`, or a CI matrix
///   job per module) is a normal thing to ask for, and the build root that declares
///   that module is by definition above the directory asked about: a hard stop here
///   warned that `app/build.gradle.kts` was unread and told the user to declare its
///   dependencies in the catalog they already have. So the walk may leave the
///   scanned tree, and only for a directory that declares subprojects.
///
/// That last rule bounds the walk to **one** directory above `scan_root`: every
/// `subproject_markers` file is a `build_root_markers` file too, so the ancestor the
/// walk is allowed to step onto is a build root and stops it. Without it, a checkout
/// with no `.git` (a source tarball, a `git archive`, a vendored copy) walked to `/`
/// once per unreadable file, adopting whatever it found on the way.
///
/// An ancestor's catalog counts only when that ancestor declares subprojects
/// (`subproject_markers`): a repository-root catalog with no `settings.gradle` is a
/// single-project build, and a `tools/build.gradle` under it is a separate build
/// whose dependencies really are unread. A catalog in the unreadable file's *own*
/// directory needs no such evidence.
///
/// `dir` is canonicalized first, for the reason [`nearest_workspace_root`]
/// documents: [`Path::parent`] is lexical, so walking up from a relative `.` yields
/// `""`, which every later `join` resolves against the current directory instead of
/// against an ancestor. A directory that cannot be canonicalized — or a scan whose
/// root cannot be, which leaves the walk with no bound to respect — is answered
/// from itself alone.
fn is_superseded(dir: &Path, scan_root: Option<&Path>, unreadable: &UnreadableManifest) -> bool {
    let holds = |dir: &Path| {
        unreadable
            .superseded_by
            .iter()
            .any(|relative| dir.join(relative).is_file())
    };
    let (Ok(canonical), Some(scan_root)) = (std::fs::canonicalize(dir), scan_root) else {
        return holds(dir);
    };
    let declares_subprojects = |dir: &Path| {
        unreadable
            .subproject_markers
            .iter()
            .any(|marker| dir.join(marker).is_file())
    };
    let mut cur = canonical.as_path();
    let mut own_directory = true;
    let mut leaving_scan = false;
    loop {
        let governs = own_directory || declares_subprojects(cur);
        if governs && holds(cur) {
            return true;
        }
        let at_root = unreadable
            .build_root_markers
            .iter()
            .any(|marker| cur.join(marker).is_file());
        if at_root || cur.join(".git").exists() {
            return false;
        }
        // Outside the scanned tree the walk moves only onto a directory that
        // declares subprojects — the build root the scanned module belongs to.
        leaving_scan |= cur == scan_root;
        match cur.parent() {
            Some(parent) if !leaving_scan || declares_subprojects(parent) => {
                cur = parent;
                own_directory = false;
            }
            _ => return false,
        }
    }
}

/// Whether `lockfile` may be adopted from `dir`, given the manifest sits in `own_dir`.
///
/// The upward walk is safe while a lockfile *annotates* items a manifest already
/// produced: a workspace member's `Cargo.lock` at the root pins the very crates the
/// member declared, and a pin for a crate it does not declare simply goes unused.
///
/// It is not safe when the lockfile **is** the item list. A nested SwiftPM package
/// with no `Package.resolved` of its own would adopt its ancestor's, and report the
/// ancestor's dependencies as its own — attributing advisories to a package that
/// does not have the dependency, which is a false positive on the one verdict Swift
/// can give. In a monorepo that is every not-yet-resolved package. So a dependency
/// source counts only in the manifest's own directory.
fn adoptable_from(lockfile: LockfileKind, dir: &Path, own_dir: &Path) -> bool {
    !lockfile.is_dependency_source() || dir == own_dir
}

/// Locate the lockfile governing `manifest` without reading it.
///
/// The manifest's own directory first, then each ancestor, stopping at a `.git`
/// boundary. [`project_lock`](crate::project_lock) also establishes that the lockfile
/// is about this manifest.
///
/// A lockfile that is a dependency source rather than an annotation is accepted only
/// from the manifest's own directory; see `adoptable_from`.
#[must_use]
pub fn locate_lockfile(manifest: &Path, kind: ManifestKind) -> Option<(PathBuf, LockfileKind)> {
    let candidates = kind.lockfiles();
    if candidates.is_empty() {
        return None;
    }
    let own_dir = manifest.parent()?;
    let mut dir = own_dir;
    loop {
        // A directory is searched for every candidate before moving up, so a
        // lockfile beside the manifest always beats one further away whichever
        // package manager wrote it.
        for lockfile in candidates {
            if !adoptable_from(*lockfile, dir, own_dir) {
                continue;
            }
            let candidate = dir.join(lockfile.file_name());
            if candidate.is_file() {
                return Some((candidate, *lockfile));
            }
        }
        if dir.join(".git").exists() {
            return None;
        }
        dir = dir.parent()?;
    }
}

/// The nearest manifest above `manifest` offering central dependency declarations, with
/// its path, the kind it is to be parsed as, and its content.
///
/// Which names to try in each directory, and what recognizes one as a root, come from
/// `kind` ([`ManifestKind::workspace_roots`]); a kind with no such indirection is
/// answered without touching the filesystem at all. Each directory is searched for every
/// candidate name before moving up, so a root beside the manifest always beats one
/// further away — the same precedence [`locate_lockfile`] gives lockfiles.
///
/// The returned kind is the one the *matched name* is paired with, not `kind`: a member
/// and the root governing it need not share a file format, and within one ecosystem two
/// candidate names need not share one either. It is what the root's content must be
/// parsed with, so a caller reading the returned text passes it to
/// [`workspace_declarations`] unchanged.
///
/// `manifest` itself is excluded, so a member always resolves against a root *above* it.
/// A root that is also a package declares its own values literally, and
/// [`workspace_root_of`] is what handles it inheriting from its own table. The walk stops
/// at a repository boundary (a directory holding `.git`), so inheritance never resolves
/// against a manifest belonging to an unrelated checkout above the project.
///
/// # Why the path is canonicalized first
/// [`Path::parent`] is lexical: the parent of a relative `../sibling` is `..`, and the
/// parent of *that* is `""` — which every subsequent `join` resolves against the **current
/// directory**, a sibling of the manifest rather than an ancestor of it. Walking
/// `dependable check --manifest ../other/Cargo.toml` from inside a workspace would
/// otherwise hand `../other` that workspace's `[workspace.dependencies]`, and no `.git`
/// check catches it, because the boundary is tested against the current directory too.
///
/// The returned path is therefore absolute whatever `manifest` was spelled as, and the
/// *directory* it was found in is symlink-resolved. A multi-segment candidate's own
/// segments are not: the walk joins the candidate onto an already-canonical directory
/// without resolving it again, so two members reaching one physical root through two
/// spellings of a symlinked segment would key a cache twice — a duplicate parse, not a
/// wrong answer, and no shipped candidate has more than one segment today. A manifest
/// that cannot be canonicalized (it was deleted between discovery and here) belongs to
/// no workspace.
#[must_use]
pub fn nearest_workspace_root(
    manifest: &Path,
    kind: ManifestKind,
) -> Option<(PathBuf, ManifestKind, String)> {
    nearest_root_under(manifest, kind.workspace_roots()?)
}

/// [`nearest_workspace_root`] under an explicit descriptor rather than the one `kind`
/// ships.
///
/// The whole walk lives here, so a test can drive it with a descriptor no kind ships yet
/// — one whose candidates are read by a kind other than the member's — and reach exactly
/// the code a second ecosystem's descriptor will.
fn nearest_root_under(
    manifest: &Path,
    roots: WorkspaceRoots,
) -> Option<(PathBuf, ManifestKind, String)> {
    let manifest = std::fs::canonicalize(manifest).ok()?;
    let mut dir = manifest.parent()?;
    loop {
        if let Some(found) = root_in_dir(dir, roots.root_names, &manifest) {
            return Some(found);
        }
        if dir.join(".git").exists() {
            return None;
        }
        dir = dir.parent()?;
    }
}

/// The first of `candidates` present in `dir` that its own paired kind recognizes as a
/// root, with the path, that kind, and the content.
///
/// Each candidate is recognized by **its own** kind rather than by one kind shared across
/// the list, which is what lets an ecosystem name roots of more than one file format: a
/// pnpm member roots at `pnpm-workspace.yaml`, a Bun member at the workspace root's own
/// `package.json`, and a shared kind would run the YAML parser over one or the JSON
/// parser over the other. A candidate its paired kind does not recognize is walked past,
/// not treated as the end of the search, so a name that exists but declares nothing never
/// hides a real root further down the list.
///
/// `exclude` is the manifest doing the asking: a member always resolves against a root
/// *other than* itself, and [`workspace_root_of`] is what handles the self case.
fn root_in_dir(
    dir: &Path,
    candidates: &[(&str, ManifestKind)],
    exclude: &Path,
) -> Option<(PathBuf, ManifestKind, String)> {
    for (name, root_kind) in candidates {
        let candidate = dir.join(name);
        if !same_file(&candidate, exclude)
            && let Ok(content) = std::fs::read_to_string(&candidate)
            && root_kind.declares_workspace(&content)
        {
            return Some((simplified(candidate), *root_kind, content));
        }
    }
    None
}

/// The manifest whose central declarations govern `manifest`, the kind it is to be
/// parsed as, and its text.
///
/// A manifest that declares a root itself governs **itself**, where its kind allows that
/// ([`WorkspaceRoots::self_governing`](dependable_core::WorkspaceRoots)): Cargo lets a
/// root that is also a package write `serde.workspace = true` against its own table, and
/// walking past it would leave those entries unresolved. Otherwise the nearest ancestor
/// root governs. `content` is the manifest's own text, already in the caller's hand, so
/// the self case costs no extra read.
///
/// The self case reports `kind` as the root kind, because it is `kind`'s own
/// `declares_workspace` that accepted the text — recognising a root with one parser and
/// then reading it with another is exactly the mismatch
/// [`WorkspaceRoots::self_governing`](dependable_core::WorkspaceRoots) is documented to
/// forbid, and the `debug_assert` below is what catches a descriptor that breaks it.
///
/// Separate from [`workspace_declarations`] so a caller checking many members of one
/// workspace can key a cache on the root's path and parse it only once; use
/// [`workspace_source`] when that does not matter.
///
/// Returns `None` for a kind with no central declarations — before any filesystem
/// access, since the answer is in the kind — and when no root is found.
#[must_use]
pub fn workspace_root_of(
    manifest: &Path,
    kind: ManifestKind,
    content: &str,
) -> Option<(PathBuf, ManifestKind, String)> {
    root_of_under(manifest, kind, kind.workspace_roots()?, content)
}

/// [`workspace_root_of`] under an explicit descriptor rather than the one `kind` ships,
/// for the reason [`nearest_root_under`] gives.
pub(crate) fn root_of_under(
    manifest: &Path,
    kind: ManifestKind,
    roots: WorkspaceRoots,
    content: &str,
) -> Option<(PathBuf, ManifestKind, String)> {
    debug_assert!(
        !roots.self_governing || roots.root_names.iter().any(|(_, root)| *root == kind),
        "{kind:?} governs itself but is not among its own root kinds: {:?}",
        roots.root_names
    );
    if roots.self_governing && kind.declares_workspace(content) {
        // Canonical, to match the shape [`nearest_workspace_root`] returns.
        let root = std::fs::canonicalize(manifest)
            .map(simplified)
            .unwrap_or_else(|_| manifest.to_path_buf());
        return Some((root, kind, content.to_owned()));
    }
    nearest_root_under(manifest, roots)
}

/// The governing manifest and the declarations it offers — the input
/// [`dependable_core::resolve_workspace_inheritance`] needs.
///
/// [`workspace_root_of`] followed by [`workspace_declarations`].
#[must_use]
pub fn workspace_source(
    manifest: &Path,
    kind: ManifestKind,
    content: &str,
) -> Option<(PathBuf, Vec<Item>)> {
    let (root, root_kind, root_content) = workspace_root_of(manifest, kind, content)?;
    Some((root, workspace_declarations(root_kind, &root_content)))
}

/// The central declarations offered by `content`, the text of a root of kind `root_kind`.
///
/// The kind taken is the **root's own**, not that of the member inheriting from it, since
/// an ecosystem may keep its central declarations in a different file format from the
/// manifests inheriting them. It is the kind [`workspace_root_of`] and
/// [`nearest_workspace_root`] return alongside the root, so a caller holding nothing but
/// a located root and its text can call this — which a caller taking the member's kind
/// could not.
///
/// A manifest that will not parse declares nothing, which is the same answer as a
/// manifest with no such table — neither is worth failing a whole check over.
///
/// `content` is parsed as `root_kind` unconditionally. There is no short-circuit for a
/// kind whose [`ManifestKind::workspace_roots`] is `None`: such a kind has no workspace
/// *indirection*, which is a fact about members of that kind looking upward, not about
/// whether the file in hand holds central declarations — a `package.json` carrying a
/// `catalog` block holds them and answers with them. Passing a member's kind rather than
/// the root's therefore reads the wrong file's shape instead of answering nothing, and
/// the compiler cannot tell the two apart. Take `root_kind` from [`workspace_root_of`]
/// or [`nearest_workspace_root`], which return it beside the root they located.
#[must_use]
pub fn workspace_declarations(root_kind: ManifestKind, content: &str) -> Vec<Item> {
    parse(root_kind, content)
        .map(|parsed| {
            parsed
                .items
                .into_iter()
                .filter(|item| item.kind == DependencyKind::Workspace)
                .collect()
        })
        .unwrap_or_default()
}

/// Drop Windows' `\\?\` extended-length prefix, which `std::fs::canonicalize` always
/// applies and which no user wants to read.
///
/// Only the plain-drive form is simplified: every other verbatim prefix (a UNC share, a
/// device path) has no equivalent without it, and shortening those would name a different
/// file. A no-op everywhere else, since the prefix cannot occur.
pub(crate) fn simplified(path: PathBuf) -> PathBuf {
    let text = path.as_os_str().to_string_lossy();
    if let Some(rest) = text.strip_prefix(r"\\?\")
        && rest.as_bytes().get(1) == Some(&b':')
    {
        return PathBuf::from(rest);
    }
    path
}

/// Whether two paths name the same file. Compared after canonicalization, since a
/// discovered manifest (`./Cargo.toml`) and a candidate built while walking up
/// (`Cargo.toml`) can spell one file two ways.
fn same_file(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => a == b,
    }
}

/// A file discovery found that exists but yields nothing — a lockfile it cannot
/// read, or a manifest it cannot read.
///
/// Every such case used to be a silent drop — an unreadable candidate was
/// discarded by `if let Ok(...)` and the walk carried on, so a project with a
/// lockfile it could not use was indistinguishable from one with none. That is
/// the state a user is most able to act on, and the one they were never told
/// about. The same reasoning covers a manifest that is a build script: reporting
/// a short dependency list is worse than reporting none, because only one of the
/// two looks wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct LockfileNotice {
    /// The file this is about.
    pub path: PathBuf,
    /// What is wrong with it, phrased for the person who has to fix it.
    pub reason: String,
    /// The same thing as a [`GapKind`], for the coverage ledger.
    pub kind: GapKind,
    /// Whether this file *is* the project's dependency list rather than an
    /// annotation on one, so that failing to read it leaves the dependency list
    /// itself unknown — not merely unannotated.
    ///
    /// Only SwiftPM's `Package.resolved` can set this today
    /// ([`LockfileKind::is_dependency_source`]). A caller that gates an exit code
    /// on "is everything here checked and current" has to treat it as a failure:
    /// with the list unread there is nothing to check, and reporting nothing
    /// wrong would assert exactly what was never established.
    pub dependency_list_unread: bool,
}

impl std::fmt::Display for LockfileNotice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.path.display(), self.reason)
    }
}

/// Report lockfiles beside `manifest` that exist but cannot be used.
///
/// Covers two cases: a format we recognise and deliberately do not read (Bun's
/// binary `bun.lockb`), and one we do read that will not parse. Only the
/// manifest's own directory is searched — a file further up governs a different
/// project, and blaming this one for it would be noise.
///
/// A `Package.resolved` that is absent is reported too, since it is the dependency list
/// itself, unless no manifest of the package can declare a dependency
/// ([`package_swift_declares_nothing`]): SwiftPM writes none for such a package.
/// One that is present never lists a remote binary target, so each manifest of the package
/// that seems to declare one ([`package_swift_remote_binary_targets`]) is reported as well,
/// and so is each that cannot be read.
#[must_use]
pub fn lockfile_notices(manifest: &Path, kind: ManifestKind) -> Vec<LockfileNotice> {
    let Some(dir) = manifest.parent() else {
        return Vec::new();
    };
    let mut notices = Vec::new();

    for unreadable in kind.unreadable_lockfiles() {
        let path = dir.join(unreadable.file_name);
        if path.is_file() {
            notices.push(LockfileNotice {
                path,
                reason: unreadable.reason.to_owned(),
                kind: GapKind::UnsupportedFormat,
                dependency_list_unread: false,
            });
        }
    }

    for lockfile in kind.lockfiles() {
        let source = lockfile.is_dependency_source();
        let path = dir.join(lockfile.file_name());
        if !path.is_file() {
            // A missing annotation is nothing to report — the manifest still says
            // what the project depends on. A missing *source* is: the manifest
            // beside it is a program this tool declines to read, so with the file
            // absent the dependency list is not short, it is unknown, and a run
            // that reports no findings has established nothing whatsoever. Unless that
            // program cannot declare one, when no such file would be written.
            if source && !swift_package_declares_nothing(manifest, dir) {
                notices.push(LockfileNotice {
                    reason: format!(
                        "is not here, and {} is a program rather than a list of \
                         dependencies, so no dependency of this project could be \
                         determined: a run that reports nothing has not established that \
                         there is nothing to report. `swift package resolve` writes one for a \
                         package with remote dependencies. SwiftPM writes no \
                         Package.resolved when nothing is pinned, for example when every \
                         dependency is a local path: an `[[acknowledge]]` entry covers \
                         such a package. The file never lists a remote \
                         `.binaryTarget(url:)`: neither the command nor an \
                         acknowledgement verifies what one downloads.",
                        manifest
                            .file_name()
                            .map_or_else(|| "the manifest".into(), |n| n.to_string_lossy())
                    ),
                    path,
                    kind: GapKind::PartialTree,
                    dependency_list_unread: true,
                });
            }
            continue;
        }
        // Whatever the file turns out to hold, it does not hold these.
        if *lockfile == LockfileKind::PackageResolved {
            notices.extend(swift_binary_target_notices(manifest, dir));
        }
        let (kind, reason, unread) = match std::fs::read_to_string(&path) {
            Err(error) => (
                GapKind::Unreadable,
                format!("could not be read: {error}"),
                source,
            ),
            Ok(content) => match parse_lockfile(*lockfile, &content) {
                Err(error) => (
                    GapKind::Malformed,
                    format!("could not be parsed: {error}"),
                    source,
                ),
                // The file read: it simply pins nothing with a version. The
                // dependency list is as complete as it was ever going to be, so
                // this is not the unread case even for a dependency source.
                Ok(data) if data.packages.is_empty() => (
                    GapKind::NoExactVersion,
                    "was read but records no packages".to_owned(),
                    false,
                ),
                Ok(_) => continue,
            },
        };
        notices.push(LockfileNotice {
            path,
            reason,
            kind,
            dependency_list_unread: unread,
        });
    }

    notices
}

/// Whether the Swift package of `manifest`, in `dir`, cannot declare a dependency.
///
/// Every manifest of it has to declare nothing. Whatever cannot be read may declare
/// something.
fn swift_package_declares_nothing(manifest: &Path, dir: &Path) -> bool {
    swift_manifests(manifest, dir).is_ok_and(|manifests| {
        manifests.iter().all(|path| {
            std::fs::read_to_string(path)
                .is_ok_and(|content| package_swift_declares_nothing(&content))
        })
    })
}

/// `manifest` and the version-specific manifests beside it, in `dir`.
///
/// SwiftPM reads a `Package@swift-*.swift` in place of `Package.swift` on the versions it
/// names, so any of them can be the one that counts.
fn swift_manifests(manifest: &Path, dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    // The parent of a bare file name is empty, which is not a directory to list.
    let listed = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    let mut manifests = vec![manifest.to_owned()];
    for entry in std::fs::read_dir(listed)? {
        let file_name = entry?.file_name();
        // Lowercased, for the file systems that ignore case.
        let name = file_name.to_string_lossy().to_ascii_lowercase();
        if name.starts_with("package@swift-") && name.ends_with(".swift") {
            manifests.push(dir.join(file_name));
        }
    }
    manifests[1..].sort();
    Ok(manifests)
}

/// What the manifests of a Swift package may download that its `Package.resolved` does not
/// list: a notice for each one with a remote binary target, or that cannot be read.
///
/// The dependency list itself was read, or has a notice of its own, so none of these says
/// that it was not. They are all [`GapKind::PartialTree`]: what is missing is a part of the
/// tree, whether a manifest names it or could not be asked.
fn swift_binary_target_notices(manifest: &Path, dir: &Path) -> Vec<LockfileNotice> {
    let notice = |path: PathBuf, reason: String| LockfileNotice {
        path,
        reason,
        kind: GapKind::PartialTree,
        dependency_list_unread: false,
    };
    let unread = "so whether it declares a remote `.binaryTarget(url:)`, which \
                  Package.resolved never lists, is not known";
    let manifests = match swift_manifests(manifest, dir) {
        Ok(manifests) => manifests,
        Err(error) => {
            return vec![notice(
                manifest.to_owned(),
                format!("the manifests beside it could not be listed: {error}, {unread}"),
            )];
        }
    };
    manifests
        .into_iter()
        .filter_map(|path| {
            let reason = match std::fs::read_to_string(&path) {
                Err(error) => format!("could not be read: {error}, {unread}"),
                Ok(content) => {
                    let names = package_swift_remote_binary_targets(&content)?;
                    // Escaped, since the names are whatever the file says.
                    let names: Vec<_> = names.iter().map(|name| format!("{name:?}")).collect();
                    let names = if names.is_empty() {
                        String::new()
                    } else {
                        format!(" ({})", names.join(", "))
                    };
                    format!(
                        "seems to declare a remote `.binaryTarget(url:)`{names}, which \
                         Package.resolved never lists, so what it downloads is not verified"
                    )
                }
            };
            Some(notice(path, reason))
        })
        .collect()
}

/// Report manifests under `root` that are recognised but cannot be read, for the
/// ecosystems `enabled` says are switched on.
///
/// The companion to [`lockfile_notices`], and a directory scan rather than a
/// per-manifest check for the reason the notice exists at all: a Gradle project
/// with no version catalog produces **no** manifest for discovery to hand over, so
/// there is nothing to hang the question on.
///
/// A file whose readable alternative is present is not reported: a
/// `build.gradle.kts` under a build root holding `gradle/libs.versions.toml` had
/// its dependencies read from the catalog, and warning about it would be noise.
///
/// [`discover`] answers this and [`find_manifests`] from one walk; prefer it when
/// both are wanted.
#[must_use]
pub fn manifest_notices(
    root: &Path,
    max_depth: usize,
    enabled: impl Fn(Ecosystem) -> bool,
) -> Vec<LockfileNotice> {
    discover(root, max_depth, enabled).notices
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(path: &Path, content: &str) {
        std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        std::fs::write(path, content).expect("write");
    }

    #[test]
    fn finds_manifests_sorted_and_skips_build_dirs() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        write(&root.join("Cargo.toml"), "[package]\nname = \"a\"\n");
        write(&root.join("web/package.json"), "{}");
        // Both of these live in directories discovery must never descend into.
        write(&root.join("target/debug/Cargo.toml"), "[package]\n");
        write(&root.join("node_modules/dep/package.json"), "{}");
        write(&root.join(".hidden/Cargo.toml"), "[package]\n");

        let found = find_manifests(root, 3);

        assert_eq!(
            found,
            vec![root.join("Cargo.toml"), root.join("web/package.json")],
            "expected only the two real manifests, sorted"
        );
    }

    #[test]
    fn a_manifest_past_the_depth_limit_is_a_gap_and_not_silence() {
        let dir = tempfile::tempdir().expect("tempdir");
        write(&dir.path().join("a/b/c/Cargo.toml"), "[package]\n");
        let found = discover(dir.path(), 2, |_| true);
        assert!(found.manifests.is_empty());
        assert_eq!(found.gaps.len(), 1);
        assert_eq!(found.gaps[0].kind, GapKind::DepthLimit);
        assert!(found.gaps[0].path.ends_with("a/b/c/Cargo.toml"));
        assert!(discover(dir.path(), 3, |_| true).gaps.is_empty());
    }

    #[test]
    fn a_root_that_does_not_exist_is_a_gap() {
        let dir = tempfile::tempdir().expect("tempdir");
        let found = discover(&dir.path().join("nope"), 3, |_| true);
        assert_eq!(found.gaps[0].kind, GapKind::PathMissing);
        assert!(!found.root_is_empty);
    }

    #[test]
    fn an_empty_root_is_a_gap_and_one_without_dependencies_is_not() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir(dir.path().join(".git")).unwrap();
        let found = discover(dir.path(), 3, |_| true);
        assert_eq!(found.gaps[0].kind, GapKind::PathMissing);
        assert!(found.root_is_empty);
        std::fs::write(dir.path().join("README.md"), "").unwrap();
        assert!(discover(dir.path(), 3, |_| true).gaps.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn a_directory_that_cannot_be_listed_is_a_gap() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().expect("tempdir");
        let locked = dir.path().join("locked");
        write(&locked.join("Cargo.toml"), "[package]\n");
        let mode = |bits| std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(bits));
        mode(0o000).expect("chmod");
        // Root ignores the mode bits, so there is nothing to observe under it.
        let root = std::fs::read_dir(&locked).is_ok();
        let found = discover(dir.path(), 3, |_| true);
        mode(0o755).expect("chmod");
        if !root {
            assert_eq!(found.gaps[0].kind, GapKind::Unreadable);
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_loop_terminates_and_a_link_out_of_the_tree_is_a_gap() {
        let outside = tempfile::tempdir().expect("tempdir");
        write(&outside.path().join("package.json"), "{}");
        let dir = tempfile::tempdir().expect("tempdir");
        write(&dir.path().join("a/Cargo.toml"), "[package]\n");
        std::os::unix::fs::symlink(dir.path(), dir.path().join("a/loop")).expect("link");
        std::os::unix::fs::symlink(outside.path(), dir.path().join("web")).expect("link");
        let found = discover(dir.path(), 64, |_| true);
        assert_eq!(found.manifests, [dir.path().join("a/Cargo.toml")]);
        assert_eq!(found.gaps.len(), 1, "{:?}", found.gaps);
        assert_eq!(found.gaps[0].kind, GapKind::OutsideRoot);
        assert!(found.gaps[0].path.ends_with("web/package.json"));
    }

    #[cfg(unix)]
    fn link(target: impl AsRef<Path>, link: PathBuf) {
        std::os::unix::fs::symlink(target, link).expect("link");
    }

    /// The gaps of a scan with one link, `libs`, to `target`.
    #[cfg(unix)]
    fn gaps_behind(target: &Path) -> Vec<Gap> {
        let dir = tempfile::tempdir().expect("tempdir");
        link(target, dir.path().join("libs"));
        discover(dir.path(), 64, |_| true).gaps
    }

    #[cfg(unix)]
    #[test]
    fn whatever_the_walk_would_have_read_behind_a_link_is_a_gap() {
        for file in [
            "a/Cargo.toml",
            "a/b/c/package.json",
            "Cargo.lock",
            "yarn.lock",
            "build.gradle.kts",
        ] {
            let outside = tempfile::tempdir().expect("tempdir");
            write(&outside.path().join(file), "");
            let gaps = gaps_behind(outside.path());
            assert_eq!(gaps.len(), 1, "{file}: {gaps:?}");
            assert_eq!(gaps[0].kind, GapKind::OutsideRoot);
            assert!(gaps[0].path.ends_with(&format!("libs/{file}")), "{gaps:?}");
        }
        let outside = tempfile::tempdir().expect("tempdir");
        write(&outside.path().join("docs/README.md"), "");
        write(&outside.path().join("node_modules/a/package.json"), "{}");
        assert_eq!(gaps_behind(outside.path()), []);
    }

    #[cfg(unix)]
    #[test]
    fn an_ecosystem_that_is_off_is_not_reported_behind_a_link() {
        let outside = tempfile::tempdir().expect("tempdir");
        write(&outside.path().join("package.json"), "{}");
        let dir = tempfile::tempdir().expect("tempdir");
        link(outside.path(), dir.path().join("libs"));
        let found = discover(dir.path(), 64, |ecosystem| ecosystem != Ecosystem::Npm);
        assert_eq!(found.gaps, []);
    }

    #[cfg(unix)]
    #[test]
    fn a_link_to_a_skipped_directory_is_a_gap_and_one_to_a_visited_directory_is_not() {
        let dir = tempfile::tempdir().expect("tempdir");
        write(&dir.path().join("a/b/Cargo.toml"), "[package]\n");
        write(&dir.path().join(".cache/web/package.json"), "{}");
        link("a", dir.path().join("visited"));
        link("a/b", dir.path().join("deeper"));
        assert_eq!(discover(dir.path(), 64, |_| true).gaps, []);
        link(".cache", dir.path().join("cached"));
        let gaps = discover(dir.path(), 64, |_| true).gaps;
        assert_eq!(gaps.len(), 1, "{gaps:?}");
        assert!(gaps[0].path.ends_with("cached/web/package.json"));
        assert!(gaps[0].detail.contains("not scanned"), "{gaps:?}");
    }

    /// The target holds a loop, a link to its own parent and links back into the scanned
    /// tree, by directory and by file.
    #[cfg(unix)]
    #[test]
    fn loops_behind_a_link_terminate_and_lead_back_in_silence() {
        let both = tempfile::tempdir().expect("tempdir");
        let (root, outside) = (both.path().join("root"), both.path().join("outside"));
        write(&root.join("a/Cargo.toml"), "[package]\n");
        write(&outside.join("x/y/notes.txt"), "");
        link(&outside, root.join("libs"));
        link(&outside, outside.join("x/one"));
        link(both.path(), outside.join("x/two"));
        link(root.join("a"), outside.join("x/back"));
        link(root.join("a/Cargo.toml"), outside.join("x/Cargo.toml"));
        let found = discover(&root, 64, |_| true);
        assert_eq!(found.gaps, []);
        assert_eq!(found.manifests, [root.join("a/Cargo.toml")]);

        write(&both.path().join("sibling/go.mod"), "");
        let gaps = discover(&root, 64, |_| true).gaps;
        assert_eq!(gaps.len(), 1, "{gaps:?}");
        assert!(gaps[0].path.ends_with("libs/x/two/sibling/go.mod"));
    }

    #[cfg(unix)]
    #[test]
    fn a_link_to_a_directory_that_cannot_be_listed_or_reached_is_a_gap() {
        use std::os::unix::fs::PermissionsExt as _;
        let outside = tempfile::tempdir().expect("tempdir");
        let locked = outside.path().join("locked");
        write(&locked.join("in/Cargo.toml"), "[package]\n");
        let mode = |bits| std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(bits));
        mode(0o000).expect("chmod");
        // Root ignores the mode bits, so there is nothing to observe under it.
        let root = std::fs::read_dir(&locked).is_ok();
        let nested = tempfile::tempdir().expect("tempdir");
        link(locked.join("in"), nested.path().join("more"));
        let gaps = [&locked, outside.path(), &locked.join("in"), nested.path()].map(gaps_behind);
        mode(0o755).expect("chmod");
        if !root {
            for (gaps, path) in gaps
                .iter()
                .zip(["libs", "libs/locked", "libs", "libs/more"])
            {
                assert_eq!(gaps.len(), 1, "{path}: {gaps:?}");
                assert_eq!(gaps[0].kind, GapKind::Unreadable);
                assert!(gaps[0].path.ends_with(path), "{gaps:?}");
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_manifest_behind_a_link_is_silent_only_when_the_walk_reads_its_target() {
        let both = tempfile::tempdir().expect("tempdir");
        let (root, outside) = (both.path().join("root"), both.path().join("outside"));
        write(&root.join("templates/base.json"), "{}");
        write(&root.join("web/package.json"), "{}");
        write(&outside.join("notes.txt"), "");
        link(&outside, root.join("libs"));
        link(root.join("web/package.json"), outside.join("package.json"));
        assert_eq!(discover(&root, 64, |_| true).gaps, []);

        std::fs::remove_file(outside.join("package.json")).expect("unlink");
        link(
            root.join("templates/base.json"),
            outside.join("package.json"),
        );
        let gaps = discover(&root, 64, |_| true).gaps;
        assert_eq!(gaps.len(), 1, "{gaps:?}");
        assert_eq!(gaps[0].kind, GapKind::OutsideRoot);
        assert!(gaps[0].path.ends_with("libs/package.json"), "{gaps:?}");
    }

    #[cfg(unix)]
    #[test]
    fn a_directory_that_can_be_listed_and_not_entered_is_a_gap() {
        use std::os::unix::fs::PermissionsExt as _;
        let outside = tempfile::tempdir().expect("tempdir");
        let shut = outside.path().join("shut");
        write(&shut.join("in/Cargo.toml"), "[package]\n");
        write(&shut.join("node_modules/x/package.json"), "{}");
        write(&shut.join("notes.txt"), "");
        let mode = |bits| std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(bits));
        mode(0o444).expect("chmod");
        // Root ignores the mode bits, so there is nothing to observe under it.
        let root = std::fs::metadata(shut.join("in")).is_ok();
        let behind = gaps_behind(outside.path());
        let walked = discover(outside.path(), 64, |_| true).gaps;
        mode(0o755).expect("chmod");
        if !root {
            for gaps in [behind, walked] {
                assert_eq!(gaps.len(), 1, "{gaps:?}");
                assert_eq!(gaps[0].kind, GapKind::Unreadable);
                assert!(gaps[0].path.ends_with("shut/in"), "{gaps:?}");
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_link_that_leads_nowhere_is_not_a_gap() {
        assert_eq!(gaps_behind(Path::new("/nonexistent/nope")), []);
    }

    #[cfg(unix)]
    #[test]
    fn a_target_too_large_to_search_is_a_gap() {
        let outside = tempfile::tempdir().expect("tempdir");
        for i in 0..LINK_DIRS {
            std::fs::create_dir(outside.path().join(i.to_string())).expect("mkdir");
        }
        let gaps = gaps_behind(outside.path());
        assert_eq!(gaps.len(), 1, "{gaps:?}");
        assert!(gaps[0].path.ends_with("libs"));
        assert!(gaps[0].detail.contains("not known"), "{gaps:?}");
        std::fs::remove_dir(outside.path().join("0")).expect("rmdir");
        assert_eq!(gaps_behind(outside.path()), []);
    }

    #[test]
    fn respects_the_depth_limit() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        write(
            &root.join("a/b/c/Cargo.toml"),
            "[package]\nname = \"deep\"\n",
        );

        assert!(find_manifests(root, 2).is_empty(), "3 levels down, depth 2");
        assert_eq!(find_manifests(root, 3).len(), 1, "depth 3 reaches it");
    }

    #[test]
    fn a_located_lockfile_reports_which_format_it_is() {
        // The parser is chosen from this, so locating a file without saying what
        // it is would put us back to guessing from the manifest.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("Cargo.toml"), "").unwrap();
        std::fs::write(dir.path().join("Cargo.lock"), "").unwrap();

        let (path, kind) =
            locate_lockfile(&dir.path().join("Cargo.toml"), ManifestKind::CargoToml).unwrap();
        assert_eq!(path, dir.path().join("Cargo.lock"));
        assert_eq!(kind, LockfileKind::CargoLock);
    }

    #[test]
    fn a_nearer_lockfile_wins_over_one_further_up() {
        // Every candidate is tried in a directory before moving up, so proximity
        // decides, not the order the formats are listed in.
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join(".git"), "").unwrap();
        std::fs::write(root.path().join("package-lock.json"), "{}").unwrap();

        let nested = root.path().join("packages").join("app");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(nested.join("package.json"), "{}").unwrap();
        std::fs::write(nested.join("package-lock.json"), "{}").unwrap();

        let (path, _) =
            locate_lockfile(&nested.join("package.json"), ManifestKind::PackageJson).unwrap();
        assert_eq!(path, nested.join("package-lock.json"));
    }

    /// The one lockfile that *is* the dependency list is accepted only beside its
    /// own manifest. A nested SwiftPM package that adopted the root's would report
    /// the root's dependencies as its own — and, with scanning on, the root's
    /// advisories against a package that does not have the dependency.
    #[test]
    fn a_dependency_source_lockfile_is_never_adopted_from_an_ancestor() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        std::fs::create_dir_all(root.join(".git")).expect("mkdir .git");
        let resolved = r#"{"pins":[{"identity":"vapor","kind":"remoteSourceControl",
            "location":"https://github.com/vapor/vapor.git",
            "state":{"revision":"abc","version":"4.83.0"}}],"version":2}"#;
        write(&root.join("Package.resolved"), resolved);
        write(&root.join("Package.swift"), "// swift-tools-version:5.9\n");

        let nested = root.join("Examples/Demo/Package.swift");
        write(&nested, "// swift-tools-version:5.9\n");

        assert_eq!(
            locate_lockfile(&nested, ManifestKind::PackageSwift),
            None,
            "the ancestor's pins are not this package's dependencies"
        );

        // Beside its own manifest it is read exactly as before.
        assert_eq!(
            locate_lockfile(&root.join("Package.swift"), ManifestKind::PackageSwift),
            Some((root.join("Package.resolved"), LockfileKind::PackageResolved))
        );
    }

    /// The nested package's own `Package.resolved` is missing, not merely
    /// unannotated, and that has to reach the reader — nothing else distinguishes
    /// it from a package that genuinely depends on nothing.
    #[test]
    fn a_missing_dependency_source_is_a_notice_of_its_own() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        write(&root.join("Package.swift"), "// swift-tools-version:5.9\n");

        let notices = lockfile_notices(&root.join("Package.swift"), ManifestKind::PackageSwift);
        assert_eq!(notices.len(), 1, "{notices:?}");
        assert_eq!(notices[0].path, root.join("Package.resolved"));
        assert!(notices[0].dependency_list_unread);

        // A missing *annotating* lockfile is not a notice: the manifest still says
        // what the project depends on.
        write(&root.join("Cargo.toml"), "[package]\nname = \"x\"\n");
        assert!(
            lockfile_notices(&root.join("Cargo.toml"), ManifestKind::CargoToml).is_empty(),
            "a missing Cargo.lock costs a locked version, not a dependency list"
        );
    }

    const BARE_SWIFT: &str = "// swift-tools-version:6.0\nimport PackageDescription\n\
        let package = Package(name: \"A\", targets: [.target(name: \"A\")])\n";
    const SWIFT_WITH_DEPENDENCY: &str = "// swift-tools-version:5.9\n\
        import PackageDescription\nlet package = Package(name: \"A\", dependencies: \
        [.package(url: \"https://example.com/b.git\", from: \"1.0.0\")])\n";

    /// SwiftPM writes no `Package.resolved` when it has nothing to pin, so demanding one
    /// of a package that cannot declare a dependency demands what cannot exist.
    #[test]
    fn a_swift_package_that_declares_nothing_needs_no_package_resolved() {
        let dir = tempfile::tempdir().expect("tempdir");
        let manifest = dir.path().join("Package.swift");
        write(&manifest, BARE_SWIFT);
        write(&dir.path().join("Package@swift-5.9.swift"), BARE_SWIFT);
        assert_eq!(
            lockfile_notices(&manifest, ManifestKind::PackageSwift),
            Vec::new()
        );
    }

    /// SwiftPM reads `Package@swift-*.swift` instead of `Package.swift` on the versions
    /// it names, so each of them has to declare nothing too.
    #[test]
    fn a_version_specific_swift_manifest_can_keep_the_notice() {
        for name in ["Package@swift-5.swift", "Package@swift-5.9.1.swift"] {
            for content in [SWIFT_WITH_DEPENDENCY.as_bytes(), b"\xff\xfe"] {
                let dir = tempfile::tempdir().expect("tempdir");
                let manifest = dir.path().join("Package.swift");
                write(&manifest, BARE_SWIFT);
                std::fs::write(dir.path().join(name), content).expect("write");
                let notices = lockfile_notices(&manifest, ManifestKind::PackageSwift);
                assert_eq!(notices.len(), 1, "{name}: {notices:?}");
                assert!(notices[0].dependency_list_unread);
            }
        }
    }

    #[test]
    fn a_swift_manifest_that_cannot_be_read_keeps_the_notice() {
        let dir = tempfile::tempdir().expect("tempdir");
        let manifest = dir.path().join("Package.swift");
        assert_eq!(
            lockfile_notices(&manifest, ManifestKind::PackageSwift).len(),
            1,
            "there is no manifest"
        );
        std::fs::write(&manifest, [BARE_SWIFT.as_bytes(), b"\xff"].concat()).expect("write");
        assert_eq!(
            lockfile_notices(&manifest, ManifestKind::PackageSwift).len(),
            1,
            "the manifest is not text"
        );
    }

    const PINNED: &str = r#"{"pins": [{"identity": "b", "kind": "remoteSourceControl",
        "location": "https://example.com/b.git",
        "state": {"revision": "00", "version": "1.0.0"}}], "version": 2}"#;
    const REMOTE_BINARY: &str = "import PackageDescription\nlet package = Package(name: \"A\", \
        targets: [.binaryTarget(name: \"B\", url: \"https://example.com/b.zip\", checksum: \"00\")])\n";

    /// `Package.resolved` lists no binary target, so each manifest SwiftPM may read is
    /// searched for one, whatever the file beside it holds.
    #[test]
    fn a_remote_binary_target_is_a_notice_beside_a_package_resolved() {
        for name in ["Package.swift", "Package@swift-5.9.swift"] {
            for (resolved, others) in [(PINNED, 0), (r#"{"pins": [], "version": 2}"#, 1), ("{", 1)]
            {
                let dir = tempfile::tempdir().expect("tempdir");
                let manifest = dir.path().join("Package.swift");
                write(&manifest, SWIFT_WITH_DEPENDENCY);
                write(&dir.path().join(name), REMOTE_BINARY);
                write(&dir.path().join("Package.resolved"), resolved);
                let notices = lockfile_notices(&manifest, ManifestKind::PackageSwift);
                assert_eq!(notices.len(), 1 + others, "{name}, {resolved}: {notices:?}");
                assert_eq!(notices[0].path, dir.path().join(name));
                assert_eq!(notices[0].kind, GapKind::PartialTree);
                assert!(!notices[0].dependency_list_unread);
                assert!(notices[0].reason.contains("(\"B\")"), "{notices:?}");
            }
        }
    }

    #[test]
    fn a_swift_manifest_that_cannot_be_read_is_a_notice_beside_a_package_resolved() {
        for name in ["Package.swift", "Package@swift-5.9.swift"] {
            let dir = tempfile::tempdir().expect("tempdir");
            let manifest = dir.path().join("Package.swift");
            write(&manifest, SWIFT_WITH_DEPENDENCY);
            write(&dir.path().join("Package.resolved"), PINNED);
            assert_eq!(
                lockfile_notices(&manifest, ManifestKind::PackageSwift),
                Vec::new()
            );
            std::fs::write(dir.path().join(name), b"\xff\xfe").expect("write");
            let notices = lockfile_notices(&manifest, ManifestKind::PackageSwift);
            assert_eq!(notices.len(), 1, "{name}: {notices:?}");
            assert_eq!(notices[0].path, dir.path().join(name));
            assert!(
                notices[0].reason.contains("could not be read"),
                "{notices:?}"
            );
            assert!(!notices[0].dependency_list_unread);
        }
    }

    #[test]
    fn python_files_this_tool_cannot_read_are_named_and_stubs_are_not() {
        let dir = tempfile::tempdir().unwrap();
        for (name, content) in [
            ("old/setup.py", "setup(install_requires=['flask'])"),
            ("stub/setup.py", "from setuptools import setup; setup()"),
            ("lint/setup.cfg", "[flake8]\n"),
            ("pipenv/Pipfile", "[packages]\nflask = \"*\"\n"),
            ("pipenv/Pipfile.lock", "{}"),
            ("js/yarn.lock", ""),
        ] {
            write(&dir.path().join(name), content);
        }
        let found = discover(dir.path(), 8, |_| true);
        let named: Vec<String> = found
            .gaps
            .iter()
            .map(|gap| {
                assert_eq!(gap.kind, GapKind::UnsupportedFormat);
                label(Path::new(&gap.path).strip_prefix(dir.path()).unwrap())
            })
            .collect();
        assert_eq!(
            named,
            [
                "js/yarn.lock",
                "old/setup.py",
                "pipenv/Pipfile",
                "pipenv/Pipfile.lock"
            ]
        );
        assert!(discover(dir.path(), 8, |_| false).gaps.is_empty());
    }

    #[test]
    fn a_binary_bun_lockfile_is_reported_rather_than_ignored() {
        // The state this exists for: a lockfile is right there, and the project
        // was being told none was found.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("package.json"), "{}").unwrap();
        std::fs::write(dir.path().join("bun.lockb"), [0u8, 1, 2, 3]).unwrap();

        let notices = lockfile_notices(&dir.path().join("package.json"), ManifestKind::PackageJson);
        assert_eq!(notices.len(), 1, "{notices:?}");
        assert_eq!(notices[0].path, dir.path().join("bun.lockb"));
        assert!(
            notices[0].reason.contains("--save-text-lockfile"),
            "the notice says how to fix it: {}",
            notices[0].reason
        );
    }

    #[test]
    fn a_readable_lockfile_produces_no_notice() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("package.json"), "{}").unwrap();
        std::fs::write(
            dir.path().join("bun.lock"),
            r#"{"packages":{"react":["react@19.0.0","",{},"h"]}}"#,
        )
        .unwrap();

        let notices = lockfile_notices(&dir.path().join("package.json"), ManifestKind::PackageJson);
        assert!(notices.is_empty(), "{notices:?}");
    }

    #[test]
    fn a_lockfile_that_yields_nothing_is_reported() {
        // Silently reading a file and finding no versions in it is the failure
        // mode hardest to notice, so it is called out too.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("package.json"), "{}").unwrap();
        std::fs::write(dir.path().join("bun.lock"), "{}").unwrap();

        let notices = lockfile_notices(&dir.path().join("package.json"), ManifestKind::PackageJson);
        assert_eq!(notices.len(), 1, "{notices:?}");
        assert!(notices[0].reason.contains("no packages"), "{notices:?}");
    }

    #[test]
    fn a_lockfile_further_up_is_not_this_projects_problem() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("bun.lockb"), [0u8]).unwrap();
        let nested = root.path().join("app");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(nested.join("package.json"), "{}").unwrap();

        let notices = lockfile_notices(&nested.join("package.json"), ManifestKind::PackageJson);
        assert!(notices.is_empty(), "{notices:?}");
    }

    /// Windows' canonical form is the `\\?\` extended-length one, which is correct and
    /// unreadable. Testable on every platform, since it is pure string work.
    #[test]
    fn the_windows_extended_length_prefix_is_dropped_from_a_drive_path() {
        assert_eq!(
            simplified(PathBuf::from(r"\\?\D:\repo\Cargo.toml")),
            PathBuf::from(r"D:\repo\Cargo.toml")
        );
        // A UNC share has no form without the prefix, so shortening it would name a
        // different file.
        let unc = PathBuf::from(r"\\?\UNC\server\share\Cargo.toml");
        assert_eq!(simplified(unc.clone()), unc);
        // And an ordinary POSIX path is untouched.
        assert_eq!(
            simplified(PathBuf::from("/repo/Cargo.toml")),
            PathBuf::from("/repo/Cargo.toml")
        );
    }

    #[test]
    fn a_member_resolves_against_the_root_above_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        // Canonical, because the returned root is: on macOS the system temp directory is
        // reached through a `/var` -> `/private/var` symlink, so the two spellings of the
        // same file differ as strings.
        let root = &dir.path().canonicalize().expect("canonical");
        write(
            &root.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/app\"]\n\n[workspace.dependencies]\nserde = \"1.0.200\"\n",
        );
        let member = root.join("crates/app/Cargo.toml");
        let content = "[package]\nname = \"app\"\n\n[dependencies]\nserde.workspace = true\n";
        write(&member, content);

        let (found, declarations) =
            workspace_source(&member, ManifestKind::CargoToml, content).expect("a root");

        // `simplified` on both sides: the reported root has Windows' `\\?\` prefix dropped,
        // and `canonicalize` above put it there.
        assert_eq!(found, simplified(root.join("Cargo.toml")));
        assert_eq!(declarations.len(), 1);
        assert_eq!(declarations[0].name, "serde");
        assert_eq!(declarations[0].version_constraint, "1.0.200");
    }

    /// Cargo lets a root be a package too, and lets that package write
    /// `serde.workspace = true` against its own table. Walking past itself to look for a
    /// root above would leave exactly those entries unresolved.
    #[test]
    fn a_root_that_is_also_a_package_governs_itself() {
        let dir = tempfile::tempdir().expect("tempdir");
        let manifest = dir
            .path()
            .canonicalize()
            .expect("canonical")
            .join("Cargo.toml");
        let content = "[package]\nname = \"root\"\n\n[workspace]\nmembers = []\n\n[workspace.dependencies]\nserde = \"1.0.200\"\n\n[dependencies]\nserde.workspace = true\n";
        write(&manifest, content);

        let (found, declarations) =
            workspace_source(&manifest, ManifestKind::CargoToml, content).expect("itself");

        assert_eq!(found, simplified(manifest.clone()));
        assert_eq!(declarations.len(), 1, "{declarations:?}");
        assert_eq!(declarations[0].name, "serde");
    }

    /// The trap a single `root_kind` over a whole name list sets: the paired kind, not
    /// the list's, decides which parser reads a candidate.
    ///
    /// The real case is a JavaScript member, which roots either at a
    /// `pnpm-workspace.yaml` or at the workspace root's own `package.json`. One kind
    /// across both names has to mis-read one of them. Cargo is the only kind that
    /// recognises anything today, so the heterogeneity is staged with a name whose usual
    /// kind is JSON: paired with `PackageJson` the file is not a root, paired with
    /// `CargoToml` the same bytes are.
    #[test]
    fn a_candidate_is_read_with_the_kind_it_is_paired_with() {
        let dir = tempfile::tempdir().expect("tempdir");
        let dir = dir.path().canonicalize().expect("canonical");
        let central =
            "[workspace]\nmembers = []\n\n[workspace.dependencies]\nserde = \"1.0.200\"\n";
        write(&dir.join("package.json"), central);
        let nobody = dir.join("member/Cargo.toml");

        // Paired with `PackageJson`, the candidate is not a root. No JSON parser runs to
        // decide that: `declares_workspace` inspects content for `CargoToml` alone and is
        // `false` for every other kind, so it is the pairing rather than a parse that
        // rejects this. The assertion holds for any bytes and any non-Cargo kind today,
        // and becomes load-bearing the day a second kind recognises roots of its own.
        assert!(
            root_in_dir(
                &dir,
                &[("package.json", ManifestKind::PackageJson)],
                &nobody
            )
            .is_none()
        );

        // Paired with `CargoToml`, the very same bytes are a root — and the kind reported
        // back is the pair's, so the caller parses it with the parser that recognised it.
        let (path, root_kind, content) =
            root_in_dir(&dir, &[("package.json", ManifestKind::CargoToml)], &nobody)
                .expect("a root");
        assert_eq!(path, simplified(dir.join("package.json")));
        assert_eq!(root_kind, ManifestKind::CargoToml);
        let declarations = workspace_declarations(ManifestKind::CargoToml, &content);
        assert_eq!(declarations.len(), 1, "{declarations:?}");
        assert_eq!(declarations[0].name, "serde");
    }

    /// A candidate its own kind cannot recognise is walked past, not taken as the answer:
    /// with one kind over a heterogeneous list, the unreadable name would silently hide
    /// the real root later in the list.
    #[test]
    fn an_unrecognised_candidate_does_not_hide_a_later_one() {
        let dir = tempfile::tempdir().expect("tempdir");
        let dir = dir.path().canonicalize().expect("canonical");
        write(&dir.join("package.json"), "{\"name\": \"web\"}");
        write(
            &dir.join("Cargo.toml"),
            "[workspace]\nmembers = []\n\n[workspace.dependencies]\nserde = \"1\"\n",
        );
        let nobody = dir.join("member/Cargo.toml");

        let (path, root_kind, _) = root_in_dir(
            &dir,
            &[
                ("package.json", ManifestKind::PackageJson),
                ("Cargo.toml", ManifestKind::CargoToml),
            ],
            &nobody,
        )
        .expect("the second candidate");

        assert_eq!(path, simplified(dir.join("Cargo.toml")));
        assert_eq!(root_kind, ManifestKind::CargoToml);
    }

    /// A root that governs itself is reported as its own kind, which is what
    /// `self_governing` promises: the parser that accepted the text is the parser that
    /// then reads it. Reporting the descriptor's root kind instead would, for a kind
    /// whose ancestors are a different format, hand the caller a parser that returns
    /// `Err` — and an unparseable root declares nothing, so every inherited entry comes
    /// back unresolved rather than wrong.
    #[test]
    fn a_self_governing_root_is_reported_as_its_own_kind() {
        let dir = tempfile::tempdir().expect("tempdir");
        let manifest = dir
            .path()
            .canonicalize()
            .expect("canonical")
            .join("Cargo.toml");
        let content = "[workspace]\nmembers = []\n\n[workspace.dependencies]\nserde = \"1\"\n";
        write(&manifest, content);

        let (_, root_kind, _) =
            workspace_root_of(&manifest, ManifestKind::CargoToml, content).expect("itself");
        assert_eq!(root_kind, ManifestKind::CargoToml);
    }

    /// A Cargo workspace root, the only kind of root anything recognises today.
    const CARGO_ROOT: &str =
        "[workspace]\nmembers = []\n\n[workspace.dependencies]\nserde = \"1.0.200\"\n";

    /// The shape a JavaScript descriptor will take: a member of one kind, whose roots
    /// are named by more than one file and read by kinds other than its own. Cargo is
    /// the only kind that recognises a root today, so it stands in for the root kind
    /// that does; the `pnpm-workspace.yaml` ahead of it is recognised by nothing, which
    /// is what a candidate that exists but declares nothing looks like.
    const HETEROGENEOUS: WorkspaceRoots = WorkspaceRoots::new(
        &[
            ("pnpm-workspace.yaml", ManifestKind::PnpmWorkspaceYaml),
            ("Cargo.toml", ManifestKind::CargoToml),
        ],
        false,
    );

    /// The public walk, driven by a member whose kind is not the kind of any root it
    /// names: the root is found by the paired kind, reported with the paired kind, and
    /// its declarations come out of that kind's parser. A walk that reported the
    /// member's kind would hand `workspace_declarations` a `PackageJson` parser for a
    /// TOML file, which declares nothing.
    #[test]
    fn the_walk_reports_the_root_kind_not_the_members() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().canonicalize().expect("canonical");
        write(&root.join("pnpm-workspace.yaml"), "packages: []\n");
        write(&root.join("Cargo.toml"), CARGO_ROOT);
        // A nearer directory holding only an unrecognised candidate is walked past.
        write(&root.join("apps/pnpm-workspace.yaml"), "packages: []\n");
        let member = root.join("apps/web/package.json");
        write(&member, "{\"name\": \"web\"}");

        let (path, root_kind, content) =
            nearest_root_under(&member, HETEROGENEOUS).expect("the Cargo root");

        assert_eq!(path, simplified(root.join("Cargo.toml")));
        assert_eq!(root_kind, ManifestKind::CargoToml);
        assert_ne!(root_kind, ManifestKind::PackageJson);
        let declarations = workspace_declarations(root_kind, &content);
        assert_eq!(declarations.len(), 1, "{declarations:?}");
        assert_eq!(declarations[0].name, "serde");
        assert!(
            workspace_declarations(ManifestKind::PackageJson, &content).is_empty(),
            "the member's own kind reads nothing from the root"
        );
    }

    /// A descriptor that does not govern itself sends even a manifest that declares a
    /// root of its own up the tree, however heterogeneous the list.
    #[test]
    fn a_kind_that_does_not_govern_itself_walks_past_its_own_root() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().canonicalize().expect("canonical");
        write(&root.join("Cargo.toml"), CARGO_ROOT);
        let member = root.join("crates/app/Cargo.toml");
        let own = "[workspace]\nmembers = []\n\n[workspace.dependencies]\ntokio = \"1\"\n";
        write(&member, own);

        let (path, root_kind, _) =
            root_of_under(&member, ManifestKind::CargoToml, HETEROGENEOUS, own)
                .expect("the root above");

        assert_eq!(path, simplified(root.join("Cargo.toml")));
        assert_eq!(root_kind, ManifestKind::CargoToml);
    }

    /// The self-governing branch under a heterogeneous list: the manifest is its own
    /// root, reported as its own kind, even though the first candidate the list names
    /// is read by a different kind and sits right beside it.
    #[test]
    fn a_self_governing_root_wins_over_a_heterogeneous_candidate_beside_it() {
        const SELF_FIRST: WorkspaceRoots = WorkspaceRoots::new(
            &[
                ("package.json", ManifestKind::PackageJson),
                ("Cargo.toml", ManifestKind::CargoToml),
            ],
            true,
        );
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().canonicalize().expect("canonical");
        write(&root.join("Cargo.toml"), CARGO_ROOT);
        let manifest = root.join("app/Cargo.toml");
        let own = "[package]\nname = \"app\"\n\n[workspace]\nmembers = []\n\n[workspace.dependencies]\ntokio = \"1\"\n";
        write(&manifest, own);
        write(&root.join("app/package.json"), "{\"name\": \"app\"}");

        let (path, root_kind, content) =
            root_of_under(&manifest, ManifestKind::CargoToml, SELF_FIRST, own).expect("itself");

        assert_eq!(path, simplified(manifest.clone()));
        assert_eq!(root_kind, ManifestKind::CargoToml);
        let declarations = workspace_declarations(root_kind, &content);
        assert_eq!(declarations.len(), 1, "{declarations:?}");
        assert_eq!(declarations[0].name, "tokio");
    }

    /// The invariant `self_governing` states, tripped: a kind claiming to govern itself
    /// while none of its candidates is read by its own kind. Debug builds refuse it
    /// before the walk, rather than letting one parser accept the manifest and another
    /// read it.
    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "governs itself but is not among its own root kinds")]
    fn a_self_governing_kind_missing_from_its_root_kinds_is_refused() {
        const BROKEN: WorkspaceRoots =
            WorkspaceRoots::new(&[("Cargo.toml", ManifestKind::CargoToml)], true);
        let _ = root_of_under(
            Path::new("package.json"),
            ManifestKind::PackageJson,
            BROKEN,
            "{}",
        );
    }

    /// The same boundary the lockfile search respects: an unrelated checkout above the
    /// repository must never lend its `[workspace.dependencies]`.
    #[test]
    fn the_workspace_search_stops_at_a_repository_boundary() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        write(
            &root.join("Cargo.toml"),
            "[workspace]\nmembers = [\"x\"]\n\n[workspace.dependencies]\nserde = \"1\"\n",
        );
        let member = root.join("repo/crates/app/Cargo.toml");
        let content = "[package]\nname = \"app\"\n";
        write(&member, content);
        std::fs::create_dir_all(root.join("repo/.git")).expect("mkdir .git");

        assert!(workspace_source(&member, ManifestKind::CargoToml, content).is_none());
    }

    #[test]
    fn a_standalone_crate_and_a_non_cargo_manifest_have_no_workspace() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        let solo = root.join("Cargo.toml");
        let content = "[package]\nname = \"solo\"\n";
        write(&solo, content);
        std::fs::create_dir_all(root.join(".git")).expect("mkdir .git");
        assert!(workspace_source(&solo, ManifestKind::CargoToml, content).is_none());

        // A `package.json` has no Cargo workspace whatever sits above it — and is
        // answered from its kind alone, without a walk.
        let js = root.join("web/package.json");
        write(&js, "{}");
        assert!(workspace_source(&js, ManifestKind::PackageJson, "{}").is_none());
    }

    /// Only the central declarations are on offer — a root's own `[dependencies]` are
    /// its own business.
    #[test]
    fn only_central_declarations_are_offered() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        write(
            &root.join("Cargo.toml"),
            "[workspace]\nmembers = [\"app\"]\n\n[workspace.dependencies]\nserde = \"1\"\n\n[dependencies]\ntokio = \"1\"\n",
        );
        let member = root.join("app/Cargo.toml");
        let content = "[package]\nname = \"app\"\n";
        write(&member, content);

        let (_, declarations) =
            workspace_source(&member, ManifestKind::CargoToml, content).expect("a root");

        let names: Vec<_> = declarations.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(names, ["serde"], "{declarations:?}");
    }

    #[test]
    fn reports_no_lockfile_for_kinds_that_have_none() {
        let dir = tempfile::tempdir().expect("tempdir");
        let manifest = dir.path().join("requirements.txt");
        write(&manifest, "requests==2.0.0\n");

        assert!(locate_lockfile(&manifest, ManifestKind::RequirementsTxt).is_none());
    }

    /// The failure this prevents: a Gradle project reporting nothing, or a handful
    /// of catalog entries, as though that were the whole dependency list.
    #[test]
    fn a_gradle_build_script_with_no_catalog_is_reported_unread() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        write(&root.join("app/build.gradle.kts"), "dependencies {}\n");

        let notices = manifest_notices(root, 3, |_| true);
        assert_eq!(notices.len(), 1, "{notices:?}");
        assert_eq!(notices[0].path, root.join("app/build.gradle.kts"));
        assert!(
            notices[0].reason.contains("libs.versions.toml"),
            "{}",
            notices[0].reason
        );
    }

    /// A build script beside a catalog had its dependencies read from the catalog,
    /// so there is nothing missing to report.
    #[test]
    fn a_build_script_beside_a_catalog_is_not_reported() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        write(&root.join("build.gradle.kts"), "dependencies {}\n");
        write(
            &root.join("gradle/libs.versions.toml"),
            "[versions]\nkotlin = \"1.9.24\"\n",
        );

        assert!(manifest_notices(root, 3, |_| true).is_empty());
    }

    /// A Gradle catalog is build-root scoped: one `<root>/gradle/libs.versions.toml`
    /// serves every subproject, and a subproject has no `gradle/` directory of its
    /// own. Resolving supersession in the containing directory therefore called
    /// every module of a *correctly* configured multi-module build unread, and told
    /// each of them to declare its dependencies in a catalog that already held them.
    #[test]
    fn a_multi_module_build_is_superseded_by_its_root_catalog() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        write(&root.join(".git/HEAD"), "ref: refs/heads/main\n");
        write(&root.join("settings.gradle.kts"), "include(\":app\")\n");
        write(&root.join("build.gradle.kts"), "plugins {}\n");
        write(
            &root.join("gradle/libs.versions.toml"),
            "[versions]\nkotlin = \"1.9.24\"\n",
        );
        for module in ["app", "core", "data", "ui", "cli"] {
            write(
                &root.join(module).join("build.gradle.kts"),
                "dependencies {}\n",
            );
        }

        assert!(
            manifest_notices(root, 3, |_| true).is_empty(),
            "the catalog above every module is the one they all read"
        );
    }

    /// The walk up stops at the build root, so one build's catalog never speaks for
    /// a different build beside it.
    #[test]
    fn a_neighbouring_builds_catalog_supersedes_nothing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        write(&root.join(".git/HEAD"), "ref: refs/heads/main\n");
        write(&root.join("gradle/libs.versions.toml"), "[versions]\n");
        write(&root.join("other/settings.gradle"), "\n");
        write(&root.join("other/app/build.gradle"), "dependencies {}\n");

        let notices = manifest_notices(root, 3, |_| true);
        let paths: Vec<&Path> = notices.iter().map(|n| n.path.as_path()).collect();
        assert_eq!(
            paths,
            [root.join("other/app/build.gradle").as_path()],
            "`other/` is its own build and declares no catalog"
        );
    }

    /// The walk leaves the scanned tree for the build root that declares the scanned
    /// module, and for nothing else — so it stops one directory above `scan_root`.
    ///
    /// It used to stop only at a build root, a `.git`, or `/`, so in a checkout with
    /// no `.git` (a source tarball, a `git archive`, a vendored copy) it ran to the
    /// filesystem root once per unreadable file, adopting whatever it found on the
    /// way. Here the catalog is two levels up, behind a directory that declares
    /// nothing, and the walk never reaches it.
    #[test]
    fn the_walk_out_of_the_scanned_tree_stops_at_the_first_directory_that_declares_nothing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let top = dir.path();
        write(&top.join("settings.gradle"), "include(\":app\")\n");
        write(&top.join("gradle/libs.versions.toml"), "[versions]\n");
        // `unrelated/` is neither a build root nor a declarer of subprojects.
        write(
            &top.join("unrelated/scanned/app/build.gradle"),
            "dependencies {}\n",
        );

        let scanned = top.join("unrelated/scanned");
        let notices = manifest_notices(&scanned, 3, |_| true);
        let paths: Vec<&Path> = notices.iter().map(|n| n.path.as_path()).collect();
        assert_eq!(
            paths,
            [scanned.join("app/build.gradle").as_path()],
            "the catalog is two directories above the one the user asked about"
        );
    }

    /// Scanning one module of a multi-module build — `dependable list <repo>/app`,
    /// or a CI matrix job per module — is a normal thing to ask for, and the
    /// `settings.gradle.kts` that declares the module is above the directory asked
    /// about by definition.
    ///
    /// Stopping the walk at the scanned directory therefore warned that
    /// `app/build.gradle.kts` could not be read and told the user to declare its
    /// dependencies in the catalog they already have. Scanning the repository root
    /// was silent, which is the same build answered two different ways.
    #[test]
    fn scanning_one_module_of_a_build_reads_its_root_catalog() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        write(&root.join(".git/HEAD"), "ref: refs/heads/main\n");
        write(&root.join("settings.gradle.kts"), "include(\":app\")\n");
        write(
            &root.join("gradle/libs.versions.toml"),
            "[versions]\nkotlin = \"1.9.24\"\n",
        );
        write(&root.join("app/build.gradle.kts"), "dependencies {}\n");

        assert!(
            manifest_notices(root, 3, |_| true).is_empty(),
            "scanning the repository root is quiet"
        );
        let notices = manifest_notices(&root.join("app"), 3, |_| true);
        assert!(
            notices.is_empty(),
            "and scanning the module has the same catalog to read: {notices:?}"
        );
    }

    /// A catalog is a build root, but a build root is not automatically a *parent*:
    /// a single-project build declares no subprojects, so its catalog speaks for its
    /// own directory and nothing below it.
    #[test]
    fn a_single_project_catalog_does_not_answer_for_a_build_beside_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        write(&root.join(".git/HEAD"), "ref: refs/heads/main\n");
        // No `settings.gradle`: one project, at the root, with a catalog.
        write(&root.join("gradle/libs.versions.toml"), "[versions]\n");
        write(&root.join("build.gradle"), "dependencies {}\n");
        write(&root.join("tools/build.gradle"), "dependencies {}\n");

        let notices = manifest_notices(root, 3, |_| true);
        let paths: Vec<&Path> = notices.iter().map(|n| n.path.as_path()).collect();
        assert_eq!(
            paths,
            [root.join("tools/build.gradle").as_path()],
            "`tools/` is not a subproject of anything, and its dependencies are unread"
        );
    }

    /// A warning about an unread manifest is advice to enable something. Someone who
    /// turned the ecosystem off has already answered it.
    #[test]
    fn a_disabled_ecosystem_is_not_warned_about() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        write(&root.join(".git/HEAD"), "ref: refs/heads/main\n");
        write(&root.join("build.gradle.kts"), "dependencies {}\n");

        assert_eq!(manifest_notices(root, 3, |_| true).len(), 1);
        assert!(
            manifest_notices(root, 3, |eco| eco != Ecosystem::Jvm).is_empty(),
            "`[jvm] enabled = false` is an answer, not a question"
        );
    }

    /// Discovery reads each directory once for both answers, which is what stopped
    /// the notice scan from being a second full walk beside `find_manifests`.
    #[test]
    fn one_walk_answers_both_questions() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        write(&root.join(".git/HEAD"), "ref: refs/heads/main\n");
        write(&root.join("Cargo.toml"), "[package]\nname = \"a\"\n");
        write(&root.join("app/build.gradle"), "dependencies {}\n");

        let found = discover(root, 3, |_| true);
        assert_eq!(found.manifests, vec![root.join("Cargo.toml")]);
        assert_eq!(
            found
                .notices
                .iter()
                .map(|n| n.path.clone())
                .collect::<Vec<_>>(),
            vec![root.join("app/build.gradle")]
        );
        assert_eq!(found.manifests, find_manifests(root, 3));
    }

    /// The same tree `find_manifests` sees: build output and vendored code are not
    /// somebody's project, and the depth bound is the one the user asked for.
    #[test]
    fn the_scan_skips_what_discovery_skips_and_stops_where_it_stops() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        write(&root.join("build/tmp/build.gradle"), "\n");
        write(&root.join(".git/hooks/build.gradle"), "\n");
        write(&root.join("node_modules/x/build.gradle"), "\n");
        write(&root.join("a/b/c/build.gradle"), "\n");

        // `build/` is not in SKIP_DIRS, so only the dotted and vendored ones go.
        let deep = manifest_notices(root, 9, |_| true);
        let paths: Vec<&Path> = deep.iter().map(|n| n.path.as_path()).collect();
        assert!(paths.contains(&root.join("a/b/c/build.gradle").as_path()));
        assert!(!paths.contains(&root.join(".git/hooks/build.gradle").as_path()));
        assert!(!paths.contains(&root.join("node_modules/x/build.gradle").as_path()));

        let shallow = manifest_notices(root, 2, |_| true);
        assert!(
            !shallow
                .iter()
                .any(|n| n.path == root.join("a/b/c/build.gradle")),
            "depth 2 cannot reach a/b/c"
        );
    }

    #[test]
    fn a_directory_is_skipped_for_what_it_is_and_not_for_its_name() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        for file in [
            "cmd/target/go.mod",
            "pkg/vendor/package.json",
            ".github/actions/a/package.json",
            "rust/Cargo.toml",
            "rust/target/x/Cargo.toml",
            "rust/vendor/y/Cargo.toml",
            "build/target/CACHEDIR.TAG",
            "build/target/z/Cargo.toml",
            ".venv/requirements.txt",
        ] {
            let path = root.join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, "").unwrap();
        }
        let mut found: Vec<_> = find_manifests(root, 9)
            .iter()
            .map(|p| {
                p.strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/")
            })
            .collect();
        found.sort();
        assert_eq!(
            found,
            [
                ".github/actions/a/package.json",
                "cmd/target/go.mod",
                "pkg/vendor/package.json",
                "rust/Cargo.toml",
            ]
        );
    }
}
