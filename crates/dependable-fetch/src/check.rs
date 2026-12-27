//! High-level end-to-end checker: parse → fetch → evaluate → optional OSV scan.
//!
//! This is the recommended entry point for embedding `dependable` in another tool
//! (an IDE, a bot, a service). It ties the pure [`dependable_core`] parsing and
//! version logic to the network layer in this crate, so a consumer needs only
//! `dependable-fetch`. The low-level building blocks ([`crate::CratesIoFetcher`],
//! [`crate::OsvClient`]) remain public for callers who want to compose by hand.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use dependable_core::lockfiles::python_name;
use dependable_core::parsers::go_mod::STDLIB;
use dependable_core::parsers::package_json::{Catalogs, parse_with_catalogs};
use dependable_core::semver::composer::full_version;
use dependable_core::semver::python::Constraint;
use dependable_core::semver::{Offered, evaluate, has_native_rules};
use dependable_core::{
    CheckResult, Coverage, DependencyKind, DependencyStatus, Ecosystem, ErrorOrigin, Evaluation,
    Gap, GapKind, Item, LockedPackage, LockfileKind, ManifestKind, PackageSource, ResolvedLockfile,
    UnstableFilter, WorkspaceRoots, check_version_for, declared_snapshot, exact_declared_version,
    exact_pin, lockfile_items, parse, parse_lockfile, parse_project, resolve_central_versions,
    resolve_workspace_inheritance, swift_package_name_variants,
};
use futures::future::BoxFuture;
use futures::stream::{self, StreamExt};
use semver::Version as SemverVersion;

use crate::build_client;
use crate::cache::{
    DISK_CACHE_TTL, DiskCache, MetadataCache, VersionsCache, WorkspaceCache, metadata_cache,
    versions_cache, workspace_cache,
};
use crate::discover::{label, locate_lockfile};
use crate::error::FetchError;
use moka::future::Cache;

use crate::go_work::GoWork;
use crate::lock::{ProjectLock, Reader, project_lock_with, read_lock, unpublished};
use crate::osv::{Answer, OsvClient, OsvQuery, Snapshot};
use crate::registries::go_proxy::NEXT_MAJOR;
use crate::registries::{
    CratesIoFetcher, FetchedVersions, PackageMetadata, RegistryFetcher, Repository, license_of,
};

/// Default OSV `querybatch` endpoint.
const DEFAULT_OSV_BATCH_URL: &str = "https://api.osv.dev/v1/querybatch";
/// Default number of concurrent registry fetches.
const DEFAULT_CONCURRENCY: usize = 20;

/// A boxed progress callback.
type ProgressSink = Arc<dyn Fn(ProgressEvent) + Send + Sync>;

/// Progress emitted during one manifest's fetch phase.
///
/// Each [`Checker::check_manifest`]/[`Checker::check_path`] call emits one
/// `Started` → `Advanced`* → `Finished` cycle, letting a UI manage a per-manifest
/// progress bar. `#[non_exhaustive]` so new phases can be added later.
///
/// A manifest whose ecosystem publishes no registry fetches nothing and emits no
/// cycle at all — never a `Started` without its `Finished`, so a bar is never left
/// running.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub enum ProgressEvent {
    /// Fetching has begun; `total` registry lookups will run.
    Started {
        /// The number of unique packages to fetch.
        total: usize,
    },
    /// `completed` of `total` lookups have finished.
    Advanced {
        /// Lookups completed so far.
        completed: usize,
        /// Total lookups for this manifest.
        total: usize,
    },
    /// Fetching for this manifest is complete.
    Finished,
}

/// Errors from the high-level [`Checker`].
///
/// `#[non_exhaustive]`: match with a wildcard arm so new variants are additive.
#[non_exhaustive]
#[derive(Debug, thiserror::Error)]
pub enum CheckError {
    /// The manifest content could not be parsed.
    #[error(transparent)]
    Parse(#[from] dependable_core::ParseError),
    /// No registry fetcher is registered for the manifest's ecosystem.
    #[error("no registry fetcher registered for {0:?}")]
    UnsupportedEcosystem(Ecosystem),
    /// The path's file name did not match a known manifest kind.
    #[error("unrecognized manifest: {0}")]
    UnknownManifest(PathBuf),
    /// Reading a manifest or lockfile from disk failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// A registry or OSV request failed fatally.
    #[error(transparent)]
    Fetch(#[from] FetchError),
}

/// One registry that declined to answer during a check, named by where the requests
/// were routed.
///
/// A manifest is not the routing unit. A `Cargo.toml` can name crates.io and a private
/// alternate registry; a `deno.json` routes to npm and to JSR both. A single
/// per-manifest flag could therefore say only *that* something did not answer, never
/// which — so a run against two registries could not tell the reader whether its results
/// were half unfounded or wholly unfounded.
///
/// `#[non_exhaustive]`: build one with [`UnreachableRegistry::new`]; future fields are
/// additive.
///
/// [`root`](Self::root) is the root the failed lookups actually queried
/// ([`RegistryFetcher::registry_root_for`]), so an `@scope` package `NpmFetcher` sent
/// to its `.npmrc` registry is reported under that registry, not the default one.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnreachableRegistry {
    /// The ecosystem whose lookups were routed here.
    pub ecosystem: Ecosystem,
    /// The registry root the fetcher talks to, when it names one.
    ///
    /// `None` when the fetcher opts out of [`RegistryFetcher::registry_root`], whose
    /// trait default returns nothing. The ecosystem is then the whole of what can be
    /// said, and [`label`](Self::label) says exactly that rather than an empty string.
    ///
    /// **This is the configured root, verbatim, and it may carry credentials** — an
    /// `.npmrc` `registry` line interpolates `${VAR}`, and `.dependable.toml` roots are
    /// written by hand. Never render it, whole or in part, anywhere a person or a CI job
    /// log can see: [`label`](Self::label) is the only safe rendering, and it exists so
    /// that a second consumer does not have to reimplement the redaction. Use the field
    /// for identity — comparison, keying, counting — not for display.
    pub root: Option<String>,
}

impl UnreachableRegistry {
    /// Name a registry by the ecosystem routed to it and, when known, its root.
    #[must_use]
    pub fn new(ecosystem: Ecosystem, root: Option<String>) -> Self {
        Self { ecosystem, root }
    }

    /// Whether [`root`](Self::root) is the ecosystem's own default registry — `true`
    /// also when no root is known, since nothing then distinguishes it.
    ///
    /// The same discrimination `scoped_cache_key` makes when deciding whether a cache
    /// key needs scoping: only a non-default root says anything the ecosystem name does
    /// not already say.
    #[must_use]
    pub fn is_default_root(&self) -> bool {
        match &self.root {
            Some(root) => {
                root.trim_end_matches('/')
                    == self.ecosystem.default_registry().trim_end_matches('/')
            }
            None => true,
        }
    }

    /// A short name for a message: the ecosystem, plus the root's host when that root is
    /// not the ecosystem's default one — `npm`, or `npm (jsr.io)`.
    ///
    /// The root is reduced to its authority, host and port, and never printed whole. A
    /// configured root may legitimately carry credentials — `.npmrc` interpolates
    /// `${VAR}` into its `registry` lines, and `.dependable.toml` roots are written by
    /// hand — and this string is printed on stderr, which CI captures as job output.
    ///
    /// The price of that reduction is that two registries on one host — a Nexus serving
    /// `/repository/crates-a` and `/repository/crates-b` — share a label. They stay
    /// distinct in the data; a caller counting registries must count
    /// [`ManifestCheck::unreachable_registries`], not labels.
    #[must_use]
    pub fn label(&self) -> String {
        let name = self.ecosystem.display_name();
        if self.is_default_root() {
            return name.to_owned();
        }
        match self.root.as_deref().and_then(authority_of) {
            Some(authority) => format!("{name} ({authority})"),
            None => name.to_owned(),
        }
    }
}

/// The order the unreachable registries are reported in: ecosystem name, then root.
///
/// `Ecosystem` derives `Hash` but not `Ord`, so this is an explicit key rather than a
/// `BTreeSet`. The raw root orders the key — two mirrors that reduce to the same
/// printed authority still sort deterministically.
fn unreachable_sort_key(registry: &UnreachableRegistry) -> (&str, &str) {
    (
        registry.ecosystem.display_name(),
        registry.root.as_deref().unwrap_or(""),
    )
}

/// The scheme-less authority of a URL-ish string: host and port, with userinfo, path,
/// query and fragment dropped. `None` when nothing usable is left.
///
/// Hand-rolled over `&str` rather than taken from a URL crate: this workspace depends on
/// none, and the input is not guaranteed to parse as a URL anyway — a configured root
/// may carry an unexpanded `${VAR}`, or no scheme at all.
///
/// This is a **redaction**, so it fails towards saying less. Splitting the path off first
/// and stripping userinfo second leaks a credential whenever a hand-written password
/// contains `/`, which base64 tokens routinely do:
/// `https://ci:se/cret@nexus.internal/repo` would have reduced to `ci:se`. So the
/// authority candidate is taken first, and an `@` surviving *outside* it means the string
/// cannot be split into userinfo and host with any confidence — the root is then dropped
/// rather than guessed at.
///
/// That question is asked **unconditionally**, before the candidate is split at all, and
/// not only when the candidate holds no `@` of its own. Both halves can hold one:
/// `https://ci:AbC@dEf/ghi@nexus.internal/npm` is a token containing `@` *and* a path
/// containing `@`, and splitting its candidate at the last `@` yields `dEf` — part of the
/// token, and a host the run never contacted. Whenever this returns `Some`, the whole
/// string's `@`s lie inside the authority, so what survives is a host and port and never
/// a fragment of userinfo.
pub(crate) fn authority_of(root: &str) -> Option<String> {
    let after_scheme = root.split_once("://").map_or(root, |(_, rest)| rest);
    // The authority is everything before the path, query or fragment.
    // `\` is included because WHATWG resolves it as `/` for special schemes, so
    // `http://evil.example\@real.internal/x` reaches `evil.example` — reading it as part
    // of the authority would print a host the run never contacted.
    let end = after_scheme
        .find(['/', '?', '#', '\\'])
        .unwrap_or(after_scheme.len());
    let (candidate, rest) = after_scheme.split_at(end);

    // An `@` surviving past the authority is checked *before* the split, not as a guard
    // on its `None` arm. Either it is a path containing `@`, or it is userinfo containing
    // a delimiter, and nothing here can tell them apart — so the root is dropped whether
    // or not the candidate also holds an `@`. Asking only when the candidate holds none
    // would let `https://ci:AbC@dEf/ghi@nexus.internal/npm` split at the embedded `@` and
    // print `dEf`, a fragment of the token. Say the ecosystem's name alone instead.
    if rest.contains('@') {
        return None;
    }

    let host = match candidate.rsplit_once('@') {
        // Userinfo, correctly delimited. The *last* `@` wins: a password may legally
        // contain one, and only the tail is the host — but only once the check above has
        // established that the authority holds every `@` in the string.
        Some((_, host)) => host,
        None => candidate,
    };
    let host = host.trim();
    (!host.is_empty()).then(|| host.to_owned())
}

/// A package a lockfile installs.
///
/// `#[non_exhaustive]`: build one with [`InstalledPackage::new`]; future fields are
/// additive.
#[non_exhaustive]
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct InstalledPackage {
    /// The name it is published under.
    pub name: String,
    /// Its version, unless the lockfile records none.
    pub version: Option<String>,
    /// Where it came from, as [`LockedPackage::source`] spells it. `None` for a crate that
    /// a `[patch]` replaced with local code.
    pub source: Option<String>,
    /// The license its registry declares for this version. `None` when that is not known,
    /// which is never "unlicensed", and when licenses were not
    /// [asked for](CheckerBuilder::licenses).
    pub license: Option<String>,
}

impl InstalledPackage {
    /// A package known only by its name and version.
    #[must_use]
    pub fn new(name: impl Into<String>, version: Option<String>) -> Self {
        Self {
            name: name.into(),
            version,
            ..Self::default()
        }
    }

    /// Whether it was installed from a git repository.
    #[must_use]
    pub fn is_from_git(&self) -> bool {
        self.source.as_deref().is_some_and(|s| s.starts_with("git"))
    }

    /// Whether it is a directory on this machine, which makes it first-party code. An
    /// archive at a local path is not: someone published what is in it.
    #[must_use]
    pub fn is_from_directory(&self) -> bool {
        let source = self.source.as_deref().unwrap_or_default();
        source.starts_with("link:")
            || source.strip_prefix("file:").is_some_and(|path| {
                let path = path.to_ascii_lowercase();
                ![".tgz", ".tar", ".tar.gz", ".tar.bz2", ".zip", ".whl"]
                    .iter()
                    .any(|archive| path.ends_with(archive))
            })
    }
}

/// The outcome of checking one manifest.
///
/// `#[non_exhaustive]`: future fields are additive.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct ManifestCheck {
    /// The manifest kind that was parsed.
    pub kind: ManifestKind,
    /// The ecosystem the manifest belongs to (`kind.ecosystem()`).
    pub ecosystem: Ecosystem,
    /// One result per declared dependency, in manifest order.
    pub results: Vec<CheckResult>,
    /// Non-fatal degradations (e.g. an OSV outage that skipped vulnerability data).
    pub warnings: Vec<String>,
    /// Whether the vulnerability scan was requested but did not complete.
    ///
    /// Separate from [`warnings`](Self::warnings), and typed, because a caller has to be
    /// able to *act* on it rather than parse prose: an empty advisory list means "nothing
    /// was found" and "nothing was looked for" alike, and a `--fail-on vulnerable` gate
    /// reading the first when the second is true reports a clean build it never checked.
    pub vulnerability_scan_failed: bool,
    /// Whether any registry lookup failed for a reason other than the package not
    /// existing.
    ///
    /// The difference a gate turns on. A 404 is a per-dependency fact — a private or
    /// internal package, one served by a registry this run does not route to, a deleted
    /// package — and it says nothing about the dependencies that *were* resolved. A
    /// timeout, a refused connection, a 5xx, or an undecodable response is the registry
    /// declining to answer, and a `--fail-on` promise cannot be kept from answers that
    /// were never given.
    ///
    /// Exactly `!`[`unreachable_registries`](Self::unreachable_registries)`.is_empty()`,
    /// derived at construction from that one collection so the two cannot disagree.
    /// Prefer the collection: it says *which* registry, which a caller reporting the
    /// failure needs and this cannot supply.
    pub registry_unreachable: bool,
    /// Which registries declined to answer, in a stable order.
    ///
    /// Empty is the affirmative statement that **every registry this manifest routed to
    /// answered** — not "unknown". A manifest routes to more than one registry often
    /// enough that "the registry did not answer" names nothing a reader can act on: a
    /// `deno.json` reaches npm and JSR, and a `Cargo.toml` reaches crates.io and any
    /// alternate registry its dependencies name.
    ///
    /// Deduplicated per registry, not per failed lookup — twenty timeouts against one
    /// mirror are one registry that did not answer — and sorted by ecosystem name then
    /// root, because the lookups complete out of order and a message built from an
    /// arrival-ordered list would change between runs.
    ///
    /// Empty on a fully cached run even where the registry is down: a cache hit issues
    /// no request, so nothing declines to answer. That is the same reach the boolean
    /// always had.
    pub unreachable_registries: Vec<UnreachableRegistry>,
    /// Requirements files this manifest installs as well. Each is a manifest of its own,
    /// for the caller to check with [`Checker::check_path_as`].
    pub includes: Vec<PathBuf>,
    /// The manifest whose `[workspace.dependencies]` govern this one — itself, when it
    /// declares its own `[workspace]`, else the nearest ancestor that does.
    ///
    /// Set whenever such a manifest was found, whether or not anything was actually
    /// inherited from it: it names the table that *would* answer a `workspace = true`,
    /// which is what a caller needs in order to say where a constraint came from **and**
    /// where a missing one should have been. Absolute and symlink-resolved, per
    /// [`nearest_workspace_root`](crate::nearest_workspace_root).
    ///
    /// Per-manifest rather than per-result, which is what keeps [`PathBuf`] — and the
    /// filesystem it implies — out of [`Item`] and out of the IO-free core. `None` for a
    /// manifest outside a workspace, and for [`Checker::check_manifest`], which is given
    /// content with no file behind it and so has no tree to look up.
    pub workspace_root: Option<PathBuf>,
    /// The lockfile that supplied the installed versions, when one governs this
    /// manifest. [`Checker::check_lockfile`] scans everything else it holds.
    pub lockfile: Option<PathBuf>,
    /// For [`Checker::check_lockfile`], how many packages the lockfile holds. `None` for
    /// a manifest.
    pub locked_packages: Option<usize>,
    /// For a lockfile, every package it installs. One version from two sources is two.
    pub installed: Vec<InstalledPackage>,
    /// The feature flags of each result's package, by index into
    /// [`results`](Self::results), where its registry lists any (crates.io).
    pub features: BTreeMap<usize, Vec<String>>,
    /// What this check verified against advisory data, and what it could not.
    ///
    /// The one place completeness is recorded. An empty [`results`](Self::results), or a
    /// list with no vulnerability in it, means nothing until this says the check was
    /// complete. Paths are those the caller passed to [`Checker::check_path`], and empty
    /// for [`Checker::check_manifest`], which was given content and no path.
    ///
    /// With vulnerability scanning switched off nothing is verified, so
    /// [`Coverage::verified`] is zero and only the gaps in reading are listed.
    pub coverage: Coverage,
}

impl ManifestCheck {
    /// Results that represent an available upgrade (patch/update/outdated/vulnerable).
    pub fn outdated(&self) -> impl Iterator<Item = &CheckResult> {
        self.results.iter().filter(|r| r.status.has_update())
    }

    /// Results with known advisories on the current version.
    pub fn vulnerable(&self) -> impl Iterator<Item = &CheckResult> {
        self.results
            .iter()
            .filter(|r| matches!(r.status, DependencyStatus::Vulnerable))
    }

    /// Whether anything needs attention (any outdated or vulnerable dependency).
    #[must_use]
    pub fn has_issues(&self) -> bool {
        self.outdated().next().is_some()
    }
}

/// End-to-end dependency checker.
///
/// Construct via [`Checker::new`] (crates.io + OSV defaults) or
/// [`Checker::builder`]. Cheap to clone and safe to share across manifests and
/// tasks — the HTTP connection pool and caches are shared by clones, so a server
/// should build one and reuse it.
#[derive(Clone)]
pub struct Checker {
    registries: HashMap<Ecosystem, Arc<dyn RegistryFetcher>>,
    /// Alternate Rust registries keyed by alias (`registry = "<alias>"`), resolved
    /// from `$CARGO_HOME/config.toml` + `credentials.toml`. A checkable item whose
    /// `registry` alias matches one here is fetched from it (with its auth token)
    /// instead of the default crates.io index.
    rust_registries: HashMap<String, Arc<dyn RegistryFetcher>>,
    /// Fetcher for [`PackageSource::Jsr`] items (a sub-registry of the npm
    /// ecosystem), used for Deno `jsr:` dependencies.
    jsr: Option<Arc<dyn RegistryFetcher>>,
    /// Ecosystems that publish no registry and that the caller has nonetheless
    /// asked to check. `registries` is the on switch for every ecosystem that has
    /// a fetcher; this is the on switch for the ones that cannot have one.
    registryless: HashSet<Ecosystem>,
    osv: Option<Arc<OsvClient>>,
    /// Whether `check_*` runs the license-collection post-pass. Off by default:
    /// it costs one metadata request per distinct dependency.
    licenses: bool,
    vet_upgrades: bool,
    concurrency: usize,
    read_lockfiles: bool,
    unstable: UnstableFilter,
    versions_cache: VersionsCache,
    /// A lock per package being fetched, so that it is fetched once.
    flights: Cache<(String, String), Arc<tokio::sync::Mutex<()>>>,
    /// The requests that may run at once.
    slots: Arc<tokio::sync::Semaphore>,
    metadata_cache: MetadataCache,
    license_cache: LicenseCache,
    workspace_cache: WorkspaceCache,
    lock_cache: LockCache,
    /// Persistent on-disk cache, consulted below the in-process cache. `None`
    /// disables it (`--no-cache`, or no resolvable cache directory).
    disk_cache: Option<Arc<DiskCache>>,
    progress: Option<ProgressSink>,
}

/// Cache key base for JSR lookups, kept distinct from the npm ecosystem key. Used bare
/// for the public JSR registry and scoped by root for any other (`scoped_cache_key`).
const JSR_CACHE_KEY: &str = "jsr";

/// One package to fetch: its name, the fetcher to use, and its versions-cache key.
/// The key is owned because alternate registries namespace it by alias at runtime.
struct FetchTask {
    name: String,
    fetcher: Arc<dyn RegistryFetcher>,
    cache_key: String,
}

/// One license to look up: that of `version` of the package `at` names.
struct LicenseTask {
    ecosystem: Ecosystem,
    version: String,
    at: FetchTask,
}

/// What each package's registry said about the licenses of its versions, by cache key and
/// name. A version it was asked about and gave no license for is `None`.
type LicenseCache = Cache<(String, String), Arc<BTreeMap<String, Option<String>>>>;

/// How long a license is remembered. A published version does not change its own.
const LICENSE_CACHE_TTL: Duration = Duration::from_secs(600);

/// Where the content being checked came from, and the gaps found while reading it.
#[derive(Default)]
struct Origin {
    path: Option<PathBuf>,
    /// The path as printed; empty for content with no file.
    manifest: String,
    coverage: Coverage,
    /// A lockfile is there and could not be used. That one gap covers every package
    /// whose version it would have settled.
    lock_unusable: bool,
    /// A lockfile is there and was switched off, which is a gap already.
    lock_ignored: bool,
    /// The `go.work` that builds this module.
    go_work: Option<GoWork>,
    /// What this `package.json` takes with `catalog:`.
    catalogs: Catalogs,
}

/// A manifest's lockfile, with the dependency list it holds where it is the only record
/// of one.
struct LockInput {
    project: ProjectLock,
    pins: Option<Vec<Item>>,
}

/// Parsed lockfiles by path, each with the modification time and size it was read at.
type LockCache = Arc<Mutex<HashMap<PathBuf, (Option<SystemTime>, u64, Arc<ResolvedLockfile>)>>>;

/// The one version of `item` that is known to be in use: the locked one, else an exact
/// pin. `None` for a range, whose resolution this run never saw.
///
/// It is spelled as declared, which need not be semver: a Maven `1.87` is as exact as a
/// `1.87.0`. This says which release to look up, not that it can be compared. A Composer
/// pin is written out in full: `1.0` is `1.0.0` to Composer, and OSV puts it before that.
///
/// A pin counts even where the registry no longer lists it. A release pulled for being
/// malicious is exactly the one worth asking about, and it is the one that is missing.
fn exact_version(item: &Item, ecosystem: Ecosystem) -> Option<String> {
    item.locked_version.clone().or_else(|| {
        let declared = exact_declared_version(&item.version_constraint, ecosystem)?;
        match ecosystem {
            Ecosystem::Php => full_version(declared),
            _ => Some(declared.to_owned()),
        }
    })
}

/// What the lockfile and the registry configuration say about each result, by index.
#[derive(Default)]
struct Standing {
    /// Why advisories published under this name do not describe this package. Such a
    /// name may be private, so it is not sent to an advisory source either.
    unpublished: HashMap<usize, String>,
    /// The lockfile exists and has nothing for this dependency.
    not_locked: HashSet<usize>,
    /// The registry answered and does not have the version in use, in words.
    missing: HashMap<usize, String>,
    /// Asked of several repositories, and why it is not known which one has it.
    unplaced: HashMap<usize, (GapKind, String)>,
    /// May come from a private repository, though a public one has the name. A snapshot
    /// here is still compared with the public one's versions.
    maybe_private: HashSet<usize>,
    /// The lockfile's own path, for messages.
    lockfile: String,
    /// See [`Origin::lock_unusable`].
    lock_unusable: bool,
}

impl Standing {
    /// The results not to look up in advisory data. Where a private repository is listed,
    /// `private`, a name no repository is known to have may be a private one.
    fn withheld(&self, private: bool) -> HashSet<usize> {
        let unplaced = self.unplaced.keys().filter(|_| private);
        self.unpublished
            .keys()
            .chain(unplaced)
            .chain(&self.maybe_private)
            .copied()
            .collect()
    }
}

fn not_published(version: &str) -> String {
    format!("the registry has no version {version}")
}

/// What several repositories have of a package at the version a project uses.
enum Served {
    /// The first that has it.
    By {
        /// Its versions.
        listed: Arc<FetchedVersions>,
        /// It is a snapshot no public repository is known to list as such, only something as
        /// new, and a private one may have it.
        maybe_private: bool,
    },
    /// None that may be asked has it. Which one the package comes from is then not known, so
    /// none of their versions is an upgrade.
    Nowhere {
        /// What to say about that.
        why: String,
        /// The search stopped at a private repository, which may be the one that has it.
        maybe_private: bool,
    },
}

/// A result whose repository is still to be settled, given the first list for its name.
/// Owned, so that a check can be moved between threads.
struct Unsettled {
    result: usize,
    item: Item,
    fetcher: Arc<dyn RegistryFetcher>,
    cache_key: String,
    first: Arc<FetchedVersions>,
}

/// Asks only one of a fetcher's repositories, by position.
struct OneRepository {
    fetcher: Arc<dyn RegistryFetcher>,
    position: usize,
}

impl RegistryFetcher for OneRepository {
    fn fetch_versions<'a>(
        &'a self,
        name: &'a str,
    ) -> BoxFuture<'a, Result<FetchedVersions, FetchError>> {
        self.fetcher.fetch_versions_in(name, self.position)
    }
}

/// Whether a repository listing `listed` is the one `item` comes from: it lists the exact
/// version in use, or without one, something the constraint allows. A constraint that cannot
/// be read rules nothing out. A snapshot is a version too, though not an exact one: a
/// repository with that or something as new serves it.
fn serves(
    listed: &FetchedVersions,
    ecosystem: Ecosystem,
    item: &Item,
    unstable: UnstableFilter,
) -> bool {
    if let Some(version) = exact_version(item, ecosystem) {
        return listed.lists(ecosystem, &version);
    }
    let constraint = &item.version_constraint;
    let found = evaluate_versions(ecosystem, constraint, listed, None, unstable);
    if found.latest_compatible.is_some() || found.status != DependencyStatus::UpdateAvailable {
        return true;
    }
    let semver = |v: &str| SemverVersion::parse(&to_semver(v, ecosystem)?).ok();
    let newest = found.latest_available.as_deref().and_then(semver);
    listed.lists(ecosystem, constraint)
        || semver(constraint).is_some_and(|wanted| newest.is_some_and(|newest| newest >= wanted))
}

/// Where the configuration sends a name. See [`Checker::route`].
enum Route {
    /// To the public registry, or what is taken for a mirror of it.
    Public,
    /// Elsewhere, and what to say about that. The name must not be sent anywhere else.
    Private(String),
    /// To several repositories in order, so only their answers tell: see [`place`].
    ByAnswer,
}

/// Where a package asked of several repositories comes from.
enum Place {
    /// A public repository, so advisories published under the name describe it.
    Public,
    /// A private one, and what to say about that.
    Private(String),
    /// Not known, and why.
    Unknown(GapKind, String),
}

/// Which of `repositories` the package comes from, going by what asking them gave.
fn place(repositories: &[Repository], outcome: Result<&FetchedVersions, &FetchFailure>) -> Place {
    match outcome {
        Ok(fetched) => match fetched.repository.and_then(|at| repositories.get(at)) {
            Some(repository) if repository.is_public() => Place::Public,
            Some(repository) => Place::Private(from_private(&repository.host())),
            None => Place::Private(from_private("a private repository")),
        },
        Err(failure) => {
            let (kind, why) = nowhere(failure);
            Place::Unknown(kind, why)
        }
    }
}

/// What it means that asking several repositories gave no versions.
fn nowhere(failure: &FetchFailure) -> (GapKind, String) {
    if failure.origin == ErrorOrigin::NotFound {
        return (
            GapKind::NotInRegistry,
            "none of the configured repositories has this package".to_owned(),
        );
    }
    (
        GapKind::RegistryUnavailable,
        format!(
            "{}, so which repository has this package is not known",
            failure.message
        ),
    )
}

fn from_private(host: &str) -> String {
    format!("comes from {host}, and advisories describe public packages")
}

/// Whether what `repositories` do not settle may be a private name.
fn any_private(repositories: &[Repository]) -> bool {
    repositories
        .iter()
        .any(|repository| !repository.is_public())
}

/// Record every result as verified or as a gap.
fn account_for(
    results: &[CheckResult],
    ecosystem: Ecosystem,
    manifest: &str,
    scanned: bool,
    standing: &Standing,
    problems: &HashMap<usize, (GapKind, String)>,
    coverage: &mut Coverage,
) {
    let explained: HashSet<String> = coverage
        .gaps()
        .iter()
        .filter(|gap| gap.kind == GapKind::NoExactVersion && gap.path == manifest)
        .filter_map(|gap| Some(gap.package.as_ref()?.name.clone()))
        .collect();
    for (i, result) in results.iter().enumerate() {
        let item = &result.item;
        let version = exact_version(item, ecosystem);
        let mut gap = |kind, detail: String| {
            coverage.record(
                Gap::new(kind, manifest, detail)
                    .in_ecosystem(ecosystem)
                    .for_package(&item.name, version.clone()),
            );
        };
        let unidentified = match item.source {
            // First-party code: there is no published package to compare.
            PackageSource::Local => continue,
            PackageSource::Git => Some(
                "comes from a git repository, which advisories are not published against"
                    .to_owned(),
            ),
            PackageSource::Unidentified => {
                Some("this file does not say which published package this is".to_owned())
            }
            _ => standing.unpublished.get(&i).cloned(),
        };
        if let Some(why) = unidentified {
            gap(GapKind::UnidentifiedSource, why);
            continue;
        }
        if let Some((kind, why)) = standing.unplaced.get(&i) {
            gap(*kind, why.clone());
            continue;
        }
        if result.error_origin == ErrorOrigin::NotFound {
            gap(
                GapKind::NotInRegistry,
                "the registry has no such package".to_owned(),
            );
            continue;
        }
        // A workspace table, catalog or override installs nothing by itself, and a peer
        // is the consumer's to install. The lockfile not holding one is not a hole.
        let declaration = matches!(
            item.kind,
            DependencyKind::Workspace | DependencyKind::Override | DependencyKind::Peer
        );
        match &version {
            None if standing.lock_unusable => {}
            None if standing.not_locked.contains(&i) && declaration => {}
            None if standing.not_locked.contains(&i) => gap(
                GapKind::NoExactVersion,
                format!(
                    "{} does not have it, so it is out of date",
                    standing.lockfile
                ),
            ),
            // The parser said why, which is more than is known here.
            None if item.version_constraint.is_empty() && explained.contains(&item.name) => {}
            None if item.version_constraint.is_empty() => {
                let mut why = "states no version".to_owned();
                if ecosystem == Ecosystem::CSharp && item.kind != DependencyKind::Workspace {
                    why.push_str(", and no `Directory.Packages.props` above it has one");
                }
                gap(GapKind::NoExactVersion, why);
            }
            None => gap(
                GapKind::NoExactVersion,
                format!(
                    "`{}` is not an exact version and no lockfile resolves it",
                    item.version_constraint
                ),
            ),
            Some(_) if standing.missing.contains_key(&i) => {
                let mut why = standing.missing[&i].clone();
                // A bare NuGet version is a minimum, so the build does not fail: it gets
                // a release that was not looked up.
                if ecosystem == Ecosystem::CSharp && !item.version_constraint.contains('[') {
                    why.push_str(", so NuGet looks for a later one");
                }
                gap(GapKind::NotInRegistry, why);
            }
            Some(_) if problems.contains_key(&i) => {
                let (kind, why) = &problems[&i];
                gap(*kind, why.clone());
            }
            Some(version) if scanned => coverage.verify(ecosystem, &item.name, version),
            Some(_) => {}
        }
    }
}

/// What the walk for a governing workspace root found — or that no walk ran.
///
/// `Option` could not say both, and the difference is load-bearing:
/// [`Checker::check_manifest`] takes content with no file behind it and therefore
/// never walks anything, while [`Checker::check_path`] walks and may legitimately
/// come back empty. [`detached_inheritance`] asserts the second — "no root exists
/// above this file" — which is false of the first, whose caller may be an IDE
/// holding an open buffer of a member deep inside an ordinary workspace.
enum WorkspaceContext {
    /// No search was performed: there is no path to walk up from. Says nothing at
    /// all about whether a root exists on disk.
    Unsearched,
    /// The walk ran and reached the top of the tree without finding a root.
    NotFound,
    /// The walk found this root, and these are the dependencies it declares.
    Found(PathBuf, Arc<Vec<Item>>),
}

impl WorkspaceContext {
    /// The root the walk found, for [`ManifestCheck::workspace_root`] — `None`
    /// both when the walk found nothing and when no walk ran, because the field
    /// reports a located root and neither case located one.
    fn into_root(self) -> Option<PathBuf> {
        match self {
            Self::Found(root, _) => Some(root),
            Self::Unsearched | Self::NotFound => None,
        }
    }
}

/// The result of one fetch task: `(name, cache_key, versions-or-error)`.
///
/// The error is still typed here, and only stringified once
/// [`Checker::fetch_all`] has read whether it was the registry answering "no such
/// package" or the registry not answering at all.
type FetchOutcome = (String, String, Result<Arc<FetchedVersions>, FetchError>);

/// One fetch that produced no versions, with the provenance a gate turns on kept
/// beside the message.
///
/// The message alone cannot answer "did a registry say this package does not exist?",
/// and the answer is not cosmetic: a 404 is a permanent per-dependency fact that must
/// not fail a whole build, while an unanswered request leaves every dependency it
/// covered unfounded. Re-deriving either from prose is how they got merged.
#[derive(Debug, Clone)]
pub(crate) struct FetchFailure {
    /// Where the failure came from.
    pub(crate) origin: ErrorOrigin,
    /// What to show the user.
    pub(crate) message: String,
}

impl From<&FetchError> for FetchFailure {
    fn from(error: &FetchError) -> Self {
        Self {
            origin: match error {
                // A 404, and a crate whose every release is yanked: both permanent
                // answers about this one package.
                e if e.is_permanent_absence() => ErrorOrigin::NotFound,
                // Everything else is a request that produced no usable answer: a
                // timeout, a refused connection, a 5xx, an undecodable body, a document
                // listing no versions at all.
                _ => ErrorOrigin::Unanswered,
            },
            message: error.to_string(),
        }
    }
}

/// Fetched versions (or a per-package failure), keyed by `(cache_key, name)`.
///
/// Keyed by the same pair the fetch tasks are deduplicated by, and for the same reason:
/// a name alone is not unique within a manifest. A `Cargo.toml` naming one crate from
/// crates.io and another of the same name from a private registry, or a `deno.json`
/// importing both `jsr:foo` and `npm:foo`, issues two tasks — and a name-keyed map
/// collapsed them into one slot, so whichever request finished last silently answered
/// for both.
type FetchedMap = HashMap<(String, String), Result<Arc<FetchedVersions>, FetchFailure>>;

impl Checker {
    /// Start configuring a checker.
    pub fn builder() -> CheckerBuilder {
        CheckerBuilder::default()
    }

    /// A checker with default settings: the public crates.io index and OSV scanning.
    ///
    /// # Errors
    /// Returns [`CheckError::Fetch`] if the HTTP client cannot be constructed.
    pub fn new() -> Result<Self, CheckError> {
        Self::builder().build()
    }

    /// Check a manifest supplied as content (ideal for IDE buffers, including
    /// unsaved edits). `kind` selects the parser and ecosystem; `lockfile` is the
    /// resolved lockfile content, if the caller has it.
    ///
    /// Only direct registry dependencies are fetched: local/git/workspace deps are
    /// skipped, names are deduplicated, and transitive deps are never queried.
    ///
    /// # Errors
    /// [`CheckError::Parse`] on malformed content, or
    /// [`CheckError::UnsupportedEcosystem`] if no fetcher is registered for the
    /// manifest's ecosystem. Vulnerability-scan failures degrade to a warning
    /// rather than an error.
    pub async fn check_manifest(
        &self,
        kind: ManifestKind,
        manifest: &str,
        lockfile: Option<&str>,
    ) -> Result<ManifestCheck, CheckError> {
        // Content with no file behind it: the manifest's first lockfile is the
        // only thing it can be attributed to.
        let mut origin = Origin::default();
        let lockfile = lockfile.and_then(|content| {
            let lock_kind = *kind.lockfiles().first()?;
            match parse_lockfile(lock_kind, content) {
                Ok(lock) => {
                    let name = parse_project(kind, manifest).name;
                    let importer = lock.importers.iter().position(|i| match &i.dir {
                        Some(dir) => dir.is_empty(),
                        None => i.name.is_some() && i.name == name,
                    });
                    Some(LockInput {
                        project: ProjectLock {
                            path: PathBuf::from(lock_kind.file_name()),
                            kind: lock_kind,
                            lock: Arc::new(lock),
                            importer,
                        },
                        pins: lockfile_items(lock_kind, content),
                    })
                }
                Err(error) => {
                    origin.lock_unusable = true;
                    origin.coverage.record(
                        Gap::new(
                            GapKind::Malformed,
                            lock_kind.file_name(),
                            format!("could not be parsed: {error}"),
                        )
                        .in_ecosystem(kind.ecosystem()),
                    );
                    None
                }
            }
        });
        // No file, so nothing to walk upwards from: a `dep.workspace = true` here stays
        // unresolved and reports as it always has. `Unsearched` and not `NotFound` —
        // this call never looked, so it must not say what a look would have found.
        // [`Checker::check_path`] is the entry point that can answer the question.
        self.check_inner(
            kind,
            manifest,
            lockfile,
            WorkspaceContext::Unsearched,
            origin,
        )
        .await
    }

    /// Fetch what the registry lists for one package.
    ///
    /// Shares the checker's version cache with `check_*`, so a package already
    /// seen in a check costs nothing here.
    ///
    /// # Errors
    /// Returns [`CheckError::UnsupportedEcosystem`] if no fetcher is registered for
    /// `ecosystem`, or [`CheckError::Fetch`] if the request fails.
    pub async fn fetch_versions(
        &self,
        ecosystem: Ecosystem,
        name: &str,
    ) -> Result<Arc<FetchedVersions>, CheckError> {
        let fetcher = self
            .registries
            .get(&ecosystem)
            .ok_or(CheckError::UnsupportedEcosystem(ecosystem))?;
        let key = (default_cache_key(fetcher, name, ecosystem), name.to_owned());
        if let Some(hit) = self.cached(&key).await {
            return Ok(hit);
        }
        let task = FetchTask {
            name: name.to_owned(),
            fetcher: fetcher.clone(),
            cache_key: key.0,
        };
        Ok(self.fetch_one(&task).await?)
    }

    /// The advisories affecting one exact package version.
    ///
    /// `check_*` scans a whole file at once; this exists for a UI asking about the single
    /// package it is displaying. `None` when vulnerability scanning is disabled.
    ///
    /// # Errors
    /// Returns [`CheckError::Fetch`] if the lookup fails.
    pub async fn scan_package(
        &self,
        ecosystem: Ecosystem,
        name: &str,
        version: &str,
    ) -> Result<Option<Answer>, CheckError> {
        let Some(osv) = &self.osv else {
            return Ok(None);
        };
        // A private package's name is not sent anywhere.
        let withheld = |kind, why| {
            Ok(Some(Answer {
                advisories: Vec::new(),
                problem: Some((kind, why)),
            }))
        };
        let mut unplaced = None;
        match self.route(ecosystem, name) {
            Route::Public => {}
            Route::Private(why) => return withheld(GapKind::UnidentifiedSource, why),
            Route::ByAnswer => {
                let fetcher = self.registries.get(&ecosystem);
                let repositories = fetcher.map_or(&[][..], |fetcher| fetcher.repositories());
                let served = match self.fetch_versions(ecosystem, name).await {
                    Ok(first) => {
                        if let Place::Private(why) = place(repositories, Ok(&first)) {
                            return withheld(GapKind::UnidentifiedSource, why);
                        }
                        self.served_at(ecosystem, name, version, first).await
                    }
                    Err(error) => Err(error),
                };
                let placed = match served {
                    // `version` was looked for exactly, so it is not in doubt.
                    Ok(Served::By { .. }) => None,
                    Ok(Served::Nowhere {
                        why,
                        maybe_private: true,
                    }) => return withheld(GapKind::NotInRegistry, why),
                    Ok(Served::Nowhere { why, .. }) => Some((GapKind::NotInRegistry, why)),
                    Err(CheckError::Fetch(error)) => {
                        let (kind, why) = nowhere(&FetchFailure::from(&error));
                        if any_private(repositories) {
                            return withheld(kind, why);
                        }
                        Some((kind, why))
                    }
                    Err(other) => return Err(other),
                };
                unplaced = placed;
            }
        }
        let query = OsvQuery {
            ecosystem,
            name: name.to_owned(),
            version: version.to_owned(),
        };
        let answer = osv.check(&[query]).await?.pop();
        Ok(answer.map(|mut answer| {
            answer.problem = unplaced.or(answer.problem);
            answer
        }))
    }

    /// Why a package locked to `source` must not be looked up under `name`, or `None` when
    /// this checker's registry for `name` is where it came from.
    ///
    /// [`fetch_metadata`](Self::fetch_metadata), [`fetch_versions_for`](Self::fetch_versions_for)
    /// and [`scan_package`](Self::scan_package) take a name, so they cannot tell a crate
    /// from a private registry from the public one it shares a name with. A caller that
    /// knows the source ([`Node::source`](crate::Node::source)) asks this first. On a
    /// reason, it calls none of them: the name may be private, and the answers would
    /// describe another package.
    ///
    /// A source that is the configured registry is not withheld, because that registry is
    /// taken to serve the public packages. `check_*` is stricter about a
    /// dependency whose manifest names its registry: it reports that one as not verified
    /// even then.
    #[must_use]
    pub fn withheld_source(
        &self,
        ecosystem: Ecosystem,
        name: &str,
        source: Option<&str>,
    ) -> Option<String> {
        // The root asked about this name, not the default one: a package from the registry
        // its npm scope is routed to can be asked about there, and `scan_package` keeps
        // that name from the advisory source itself.
        let own = self
            .registries
            .get(&ecosystem)
            .and_then(|fetcher| fetcher.registry_root_for(name));
        unpublished(source, ecosystem, own)
    }

    /// Whether the public registry's page for `name` is about the package from `source`, so
    /// that opening it shows the right package and tells nobody a private name.
    ///
    /// Goes by the source and by where this checker's configuration sends the name. It asks
    /// nothing. Where several repositories are configured, only the one that answered tells,
    /// so `versions` is what [`fetch_versions_for`](Self::fetch_versions_for) gave, or `None`
    /// before that, when the answer is `false`. It is also `false` for an empty list where any
    /// repository is private: that one may have the version the others lack.
    #[must_use]
    pub fn has_public_page(
        &self,
        ecosystem: Ecosystem,
        name: &str,
        source: Option<&str>,
        versions: Option<&FetchedVersions>,
    ) -> bool {
        if self.withheld_source(ecosystem, name, source).is_some() {
            return false;
        }
        match self.route(ecosystem, name) {
            Route::Public => true,
            Route::Private(_) => false,
            Route::ByAnswer => {
                let fetcher = self.registries.get(&ecosystem);
                let repositories = fetcher.map_or(&[][..], |fetcher| fetcher.repositories());
                versions.is_some_and(|v| {
                    // Nobody asked has the version, so it may be a private repository's.
                    let unplaced = v.versions.is_empty() && any_private(repositories);
                    !unplaced && matches!(place(repositories, Ok(v)), Place::Public)
                })
            }
        }
    }

    /// The advisory data every check so far relied on, to print its hash or save it.
    /// `None` when vulnerability scanning is disabled.
    #[must_use]
    pub fn advisory_snapshot(&self) -> Option<Snapshot> {
        self.osv.as_ref().map(|osv| osv.snapshot())
    }

    /// Attach to each result the license its registry declares for the version in use.
    ///
    /// Each dependency is asked about where its versions come from, so one from an
    /// alternate Cargo registry, JSR or a private npm scope is never looked up on the
    /// public registry. `withheld` holds the indexes of the results that must not be looked
    /// up at all: those [`withheld_source`](Self::withheld_source) gives a reason for,
    /// which only a caller with the lockfile can tell. Pass an empty set without one.
    ///
    /// A license stays `None` when it is not known: a registry that publishes none (the Go
    /// module proxy, JSR, NuGet, pub.dev), a version it states none for, a dependency with
    /// no version in use, or a withheld one. That is "we cannot tell", not "unlicensed".
    ///
    /// Answers are cached by registry, name and version, so a second manifest naming the
    /// same packages is free. crates.io allows one request a second, so there it takes
    /// about a second for each distinct crate.
    ///
    /// [`CheckerBuilder::licenses`] runs this automatically at the end of each
    /// check. A failure is non-fatal there: the versions are still correct.
    ///
    /// # Errors
    /// Returns the first [`CheckError`] a request produced. The licenses that were found
    /// are still attached — a partial answer beats none.
    pub async fn attach_licenses(
        &self,
        ecosystem: Ecosystem,
        results: &mut [CheckResult],
        withheld: &HashSet<usize>,
    ) -> Result<(), CheckError> {
        let tasks = results
            .iter()
            .enumerate()
            .filter(|(i, _)| !withheld.contains(i))
            .filter_map(|(i, result)| {
                let version = exact_version(&result.item, ecosystem)
                    .or_else(|| result.latest_compatible.clone())?;
                Some((i, self.license_task(ecosystem, &result.item, version)?))
            })
            .collect();
        let (found, failure) = self.find_licenses(tasks).await;
        for (i, license) in found {
            results[i].license = Some(license);
        }
        failure.map_or(Ok(()), |error| Err(error.into()))
    }

    /// Where to ask for the license of `item` at `version`, or `None` when nowhere.
    fn license_task(
        &self,
        ecosystem: Ecosystem,
        item: &Item,
        version: String,
    ) -> Option<LicenseTask> {
        let default = self.registries.get(&ecosystem)?;
        if !item.is_checkable() || self.is_unasked(item, default, ecosystem) {
            return None;
        }
        let (fetcher, cache_key) = self.route_item(item, default, ecosystem);
        Some(LicenseTask {
            ecosystem,
            version,
            at: FetchTask {
                name: item.name.clone(),
                fetcher,
                cache_key,
            },
        })
    }

    /// The licenses found for `tasks`, each under the index it came with, and the first
    /// failure.
    async fn find_licenses(
        &self,
        tasks: Vec<(usize, LicenseTask)>,
    ) -> (Vec<(usize, String)>, Option<FetchError>) {
        let answers: Vec<_> = stream::iter(tasks)
            .map(|(i, task)| async move { (i, self.find_license(&task).await) })
            .buffered(self.concurrency)
            .collect()
            .await;
        let mut found = Vec::new();
        let mut failure = None;
        for (i, answer) in answers {
            match answer {
                Ok(license) => found.extend(license.map(|license| (i, license))),
                Err(error) => failure = failure.or(Some(error)),
            }
        }
        (found, failure)
    }

    /// The license of one version, from the cache or its registry.
    async fn find_license(&self, task: &LicenseTask) -> Result<Option<String>, FetchError> {
        let LicenseTask {
            ecosystem,
            version,
            at,
        } = task;
        let key = (at.cache_key.clone(), at.name.clone());
        let flight = self
            .flights
            .get_with((format!("license-{}", key.0), key.1.clone()), async {
                Arc::default()
            })
            .await;
        // One at a time for each package, since one answer may hold every version.
        let _landed = flight.lock().await;
        let known = self.license_cache.get(&key).await.unwrap_or_default();
        if let Some(license) = license_of(*ecosystem, &known, version) {
            return Ok(license.clone());
        }
        // Never closed, so this always waits its turn.
        let _slot = self.slots.acquire().await;
        let stated =
            match crate::retry::with_retry(|| at.fetcher.fetch_licenses(&at.name, version)).await {
                // The registry has no such package or version, so it states no license.
                Err(error) if error.is_permanent_absence() => BTreeMap::new(),
                answer => answer?,
            };
        let license = license_of(*ecosystem, &stated, version).cloned();
        let mut known = Arc::unwrap_or_clone(known);
        known.extend(stated.into_iter().map(|(v, license)| (v, Some(license))));
        known.insert(version.clone(), license.clone());
        self.license_cache.insert(key, Arc::new(known)).await;
        Ok(license)
    }

    /// Fetch the registry's public metadata for one package.
    ///
    /// This is deliberately **not** part of `check_*`: version checking never needs
    /// repository, license, or owner information, and fetching it for every
    /// dependency would multiply the request count for data nothing is displaying.
    /// A UI calls this for the one package it is about to show.
    ///
    /// Results — including "this registry publishes none" — are cached, so
    /// revisiting a package costs nothing.
    ///
    /// # Errors
    /// Returns [`CheckError::UnsupportedEcosystem`] if no fetcher is registered for
    /// `ecosystem`, or [`CheckError::Fetch`] if the request fails.
    pub async fn fetch_metadata(
        &self,
        ecosystem: Ecosystem,
        name: &str,
    ) -> Result<Option<PackageMetadata>, CheckError> {
        let key = (ecosystem.osv_name().to_owned(), name.to_owned());
        if let Some(hit) = self.metadata_cache.get(&key).await {
            return Ok(hit);
        }
        let fetcher = self
            .registries
            .get(&ecosystem)
            .ok_or(CheckError::UnsupportedEcosystem(ecosystem))?;
        // Never closed, so this always waits its turn.
        let _slot = self.slots.acquire().await;
        let metadata = crate::retry::with_retry(|| fetcher.fetch_metadata(name)).await?;
        self.metadata_cache.insert(key, metadata.clone()).await;
        Ok(metadata)
    }

    /// Check a manifest on disk: detect its kind, read it (and, when
    /// [`CheckerBuilder::read_lockfiles`] is set, its sibling lockfile), then check.
    /// Unlike [`Checker::check_manifest`], it has a path to walk upwards from, so it
    /// resolves inherited (`dep.workspace = true`) constraints against the
    /// workspace root above the manifest.
    ///
    /// # Errors
    /// [`CheckError::UnknownManifest`] if the file name is unrecognized,
    /// [`CheckError::Io`] if the manifest cannot be read, plus the errors of
    /// [`Checker::check_manifest`].
    pub async fn check_path(&self, path: impl AsRef<Path>) -> Result<ManifestCheck, CheckError> {
        let path = path.as_ref();
        let kind = ManifestKind::detect(path)
            .ok_or_else(|| CheckError::UnknownManifest(path.to_path_buf()))?;
        self.check_path_as(path, kind).await
    }

    /// Check a manifest on disk whose name need not say what it is: a requirements file
    /// may include one called anything. See [`ManifestCheck::includes`].
    ///
    /// # Errors
    /// Those of [`Checker::check_path`], apart from [`CheckError::UnknownManifest`].
    pub async fn check_path_as(
        &self,
        path: &Path,
        kind: ManifestKind,
    ) -> Result<ManifestCheck, CheckError> {
        let manifest = tokio::fs::read_to_string(path).await?;
        let mut coverage = Coverage::new();
        let mut lock_unusable = false;
        let lockfile = match self.read_lockfile(path, kind, &manifest) {
            Ok(lockfile) => lockfile,
            Err(gap) => {
                coverage.record(*gap);
                lock_unusable = true;
                None
            }
        };
        let ignored = self
            .ignores_lockfiles(kind)
            .then(|| {
                let read = |path: &Path, kind: LockfileKind| self.cached_lock(path, kind);
                governing_lockfile(path, kind, &manifest, &read)
            })
            .flatten();
        if let Some(ignored) = &ignored {
            let why = "this lockfile was ignored, since reading lockfiles is switched off, so \
                       what it installs was not checked";
            coverage.record(
                Gap::new(GapKind::PartialTree, label(ignored), why).in_ecosystem(kind.ecosystem()),
            );
        }
        // Unreadable and malformed lockfiles are recorded where they are read. What is
        // left is a format nothing here reads, and a dependency list that is missing.
        for notice in crate::discover::lockfile_notices(path, kind) {
            if notice.kind == GapKind::PartialTree {
                coverage.record(
                    Gap::new(notice.kind, label(&notice.path), notice.reason)
                        .in_ecosystem(kind.ecosystem()),
                );
            }
        }
        if let Some((unsupported, why)) =
            crate::lock::unsupported_lock(path, kind, lockfile.is_some())
        {
            coverage.record(
                Gap::new(GapKind::UnsupportedFormat, label(&unsupported), why)
                    .in_ecosystem(kind.ecosystem()),
            );
            lock_unusable |= lockfile.is_none();
        }
        let go_work = if kind == ManifestKind::GoMod {
            GoWork::above(path).unwrap_or_else(|gap| {
                coverage.record(gap.in_ecosystem(kind.ecosystem()));
                None
            })
        } else {
            None
        };
        let catalogs = if kind == ManifestKind::PackageJson && manifest.contains("\"catalog:") {
            catalogs_above(path).unwrap_or_else(|gap| {
                coverage.record(gap.in_ecosystem(kind.ecosystem()));
                Catalogs::default()
            })
        } else {
            Catalogs::default()
        };
        let origin = Origin {
            path: Some(path.to_owned()),
            manifest: label(path),
            coverage,
            lock_unusable,
            lock_ignored: ignored.is_some(),
            go_work,
            catalogs,
        };
        // A member's `dep.workspace = true` states no version of its own; the constraint
        // is in the root above it. Only a path can find that root, which is why this
        // resolves here and not in `check_manifest`.
        let workspace = match self.workspace_source(path, kind, &manifest).await {
            Some((root, declarations)) => WorkspaceContext::Found(root, declarations),
            // The walk ran and reached the top with nothing: that is a fact about the
            // tree, and the one `detached_inheritance` is allowed to report.
            None => WorkspaceContext::NotFound,
        };
        self.check_inner(kind, &manifest, lockfile, workspace, origin)
            .await
    }

    /// The workspace declarations governing `path`, read once per root per `Checker`.
    ///
    /// Every member of a workspace resolves against the same file, and parsing it once
    /// per member is the same waste the versions cache exists to avoid — with the
    /// difference that the answer is on local disk, so it only ever showed up as CPU. A
    /// 500-crate workspace parsed one root manifest 500 times.
    ///
    /// Locating the root is still done per manifest: it is the walk that produces the
    /// `(path, kind)` key this is cached on, and it is the cheap half.
    async fn workspace_source(
        &self,
        path: &Path,
        kind: ManifestKind,
        manifest: &str,
    ) -> Option<(PathBuf, Arc<Vec<Item>>)> {
        self.workspace_source_under(path, kind, kind.workspace_roots()?, manifest)
            .await
    }

    /// [`Checker::workspace_source`] under an explicit descriptor rather than the one
    /// `kind` ships, so a test can reach the cache with a root whose kind is not the
    /// member's.
    async fn workspace_source_under(
        &self,
        path: &Path,
        kind: ManifestKind,
        roots: WorkspaceRoots,
        manifest: &str,
    ) -> Option<(PathBuf, Arc<Vec<Item>>)> {
        let (root, root_kind, root_content) =
            crate::discover::root_of_under(path, kind, roots, manifest)?;
        // Keyed on the kind as well as the path: the same file can be a candidate root
        // for two kinds, and the declarations are whatever that kind's parser saw.
        let key = (root.clone(), root_kind);
        if let Some(hit) = self.workspace_cache.get(&key).await {
            return Some((root, hit));
        }
        let declarations = Arc::new(crate::discover::workspace_declarations(
            root_kind,
            &root_content,
        ));
        self.workspace_cache.insert(key, declarations.clone()).await;
        Some((root, declarations))
    }

    /// The lockfile governing the manifest at `path`.
    ///
    /// [`CheckerBuilder::read_lockfiles`] switches off versions a lockfile adds to a list
    /// the manifest already gives. It does not switch off a lockfile that *is* the list
    /// ([`LockfileKind::is_dependency_source`]): that would report a Swift project as
    /// depending on nothing.
    fn read_lockfile(
        &self,
        path: &Path,
        kind: ManifestKind,
        manifest: &str,
    ) -> Result<Option<LockInput>, Box<Gap>> {
        if self.ignores_lockfiles(kind) {
            return Ok(None);
        }
        let read = |path: &Path, kind: LockfileKind| self.cached_lock(path, kind);
        let Some(project) = project_lock_with(path, kind, manifest, &read)? else {
            return Ok(None);
        };
        let pins = project
            .kind
            .is_dependency_source()
            .then(|| std::fs::read_to_string(&project.path).ok())
            .flatten()
            .and_then(|content| lockfile_items(project.kind, &content));
        Ok(Some(LockInput { project, pins }))
    }

    /// Whether the lockfiles of `kind` are switched off. See
    /// [`read_lockfile`](Self::read_lockfile).
    fn ignores_lockfiles(&self, kind: ManifestKind) -> bool {
        !self.read_lockfiles && !kind.lockfiles().iter().any(|l| l.is_dependency_source())
    }

    /// Read a lockfile once for all the manifests it governs, and again if it changes.
    fn cached_lock(
        &self,
        path: &Path,
        kind: LockfileKind,
    ) -> Result<Arc<ResolvedLockfile>, Box<Gap>> {
        let stamp = std::fs::metadata(path)
            .map(|m| (m.modified().ok(), m.len()))
            .unwrap_or_default();
        let key = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let cache = || {
            self.lock_cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
        };
        if let Some((modified, len, lock)) = cache().get(&key)
            && stamp == (*modified, *len)
        {
            return Ok(lock.clone());
        }
        let lock = read_lock(path, kind)?;
        cache().insert(key, (stamp.0, stamp.1, lock.clone()));
        Ok(lock)
    }

    /// Where this checker's configuration sends `name`, before anything is fetched.
    ///
    /// The one place this is decided. Every caller has to say what it does with each
    /// answer, so none can apply half of it.
    fn route(&self, ecosystem: Ecosystem, name: &str) -> Route {
        let Some(fetcher) = self.registries.get(&ecosystem) else {
            return Route::Public;
        };
        if let Some(why) = fetcher.withheld(name) {
            return Route::Private(why);
        }
        if !fetcher.repositories().is_empty() {
            return Route::ByAnswer;
        }
        let (Some(own), Some(default)) = (fetcher.registry_root_for(name), fetcher.registry_root())
        else {
            return Route::Public;
        };
        let public = ecosystem.default_registry();
        if own != default && authority_of(own) != authority_of(public) {
            let host = authority_of(own).unwrap_or_else(|| "a private registry".to_owned());
            return Route::Private(from_private(&host));
        }
        Route::Public
    }

    /// Check every package a lockfile holds, declared or not, against known advisories.
    ///
    /// The results are the vulnerable and withdrawn ones only, each with the chain that pulls it in
    /// ([`CheckResult::via`]); [`ManifestCheck::coverage`] accounts for the rest. The
    /// registries are asked only whether a version was withdrawn or is not there. A lockfile
    /// that cannot be read is a gap and not an error.
    ///
    /// # Errors
    /// [`CheckError::UnknownManifest`] when the file name is not a supported lockfile's,
    /// and [`CheckError::UnsupportedEcosystem`] when its ecosystem is switched off.
    pub async fn check_lockfile(
        &self,
        path: impl AsRef<Path>,
    ) -> Result<ManifestCheck, CheckError> {
        let path = path.as_ref();
        let lock_kind = LockfileKind::detect(path)
            .ok_or_else(|| CheckError::UnknownManifest(path.to_path_buf()))?;
        let kind = lock_kind.manifest_kind();
        let ecosystem = kind.ecosystem();
        if !self.registries.contains_key(&ecosystem) && !self.registryless.contains(&ecosystem) {
            return Err(CheckError::UnsupportedEcosystem(ecosystem));
        }
        let mut check = ManifestCheck {
            kind,
            ecosystem,
            results: Vec::new(),
            warnings: Vec::new(),
            vulnerability_scan_failed: false,
            registry_unreachable: false,
            unreachable_registries: Vec::new(),
            includes: Vec::new(),
            workspace_root: None,
            lockfile: Some(path.to_path_buf()),
            locked_packages: Some(0),
            installed: Vec::new(),
            features: BTreeMap::new(),
            coverage: Coverage::new(),
        };
        let lock = match self.cached_lock(path, lock_kind) {
            Ok(lock) => lock,
            Err(gap) => {
                check.coverage.record(*gap);
                return Ok(check);
            }
        };
        let replaced = replaced_crates(&lock, ecosystem);
        // Without a source it is a project in this repository, unless it was put in the
        // place of a published crate.
        let packages = || {
            let all = lock.packages.iter().enumerate();
            all.filter(|(i, package)| package.source.is_some() || replaced.contains(i))
        };
        check.installed = packages()
            .map(|(_, package)| InstalledPackage {
                source: package.source.clone(),
                ..InstalledPackage::new(&package.name, package.version.clone())
            })
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if self.licenses
            && let Err(e) = self
                .license_installed(ecosystem, &mut check.installed)
                .await
        {
            let why = unread_licenses(&e);
            check.coverage.record(
                Gap::new(GapKind::RegistryUnavailable, label(path), &why).in_ecosystem(ecosystem),
            );
            check.warnings.push(why);
        }
        let Some(osv) = &self.osv else {
            check.locked_packages = Some(packages().count());
            return Ok(check);
        };
        let place = label(path);
        let mirror = self
            .registries
            .get(&ecosystem)
            .and_then(|f| f.registry_root());
        let mut seen: HashSet<(&str, Option<&str>, Option<String>)> = HashSet::new();
        let mut at: Vec<usize> = Vec::new();
        for (i, package) in packages() {
            let version = package.version.as_deref();
            // One version installed in two places is one package, unless one of the two
            // came from somewhere else.
            let why = if replaced.contains(&i) {
                Some(REPLACED.to_owned())
            } else {
                unpublished(package.source.as_deref(), ecosystem, mirror).or_else(|| {
                    match self.route(ecosystem, &package.name) {
                        Route::Public => None,
                        Route::Private(why) => Some(why),
                        // No registry is asked here, so nothing says which one it is from.
                        Route::ByAnswer => self
                            .registries
                            .get(&ecosystem)
                            .is_some_and(|fetcher| any_private(fetcher.repositories()))
                            .then(|| "may come from a private repository".to_owned()),
                    }
                })
            };
            if !seen.insert((&package.name, version, why.clone())) {
                continue;
            }
            let gap = |kind, why| {
                Gap::new(kind, place.as_str(), why)
                    .in_ecosystem(ecosystem)
                    .for_package(&package.name, package.version.clone())
            };
            match (why, version) {
                (Some(why), _) => check.coverage.record(gap(GapKind::UnidentifiedSource, why)),
                (None, None) => check.coverage.record(gap(
                    GapKind::NoExactVersion,
                    "the lockfile records no version for it".to_owned(),
                )),
                (None, Some(_)) => {
                    let mut item = Item::locked(&package.name, package.version.clone());
                    if direct(&lock, i) {
                        item.kind = DependencyKind::Normal;
                    }
                    at.push(i);
                    check
                        .results
                        .push(CheckResult::new(item, DependencyStatus::Undetermined));
                }
            }
        }
        check.locked_packages = Some(seen.len());
        let scan = scan_vulnerabilities(osv, ecosystem, &mut check.results, &HashSet::new()).await;
        let problems = match scan {
            Ok(problems) => problems,
            Err(e) => {
                check.vulnerability_scan_failed = true;
                check.results.clear();
                check.coverage.record(
                    Gap::new(
                        GapKind::AdvisoriesUnavailable,
                        place.as_str(),
                        format!("the vulnerability scan did not complete: {e}"),
                    )
                    .in_ecosystem(ecosystem),
                );
                return Ok(check);
            }
        };
        let missing = self.find_withdrawn(ecosystem, &mut check, &place).await;
        let chains = lock.chains();
        for (row, (result, &i)) in check.results.iter_mut().zip(&at).enumerate() {
            let name = &result.item.name;
            let version = result.item.locked_version.as_deref().unwrap_or_default();
            match problems.get(&row) {
                Some((kind, why)) => check.coverage.record(
                    Gap::new(*kind, place.as_str(), why)
                        .in_ecosystem(ecosystem)
                        .for_package(name, Some(version.to_owned())),
                ),
                None if missing.contains(&row) => check.coverage.record(
                    Gap::new(
                        GapKind::NotInRegistry,
                        place.as_str(),
                        not_published(version),
                    )
                    .in_ecosystem(ecosystem)
                    .for_package(name, Some(version.to_owned())),
                ),
                None => check.coverage.verify(ecosystem, name, version),
            }
            if !worth_a_row(result) {
                continue;
            }
            result.via = chains.to(&lock, i);
            let package = &lock.packages[i];
            result.license = check
                .installed
                .iter()
                .find(|own| {
                    own.name == package.name
                        && own.version == package.version
                        && own.source == package.source
                })
                .and_then(|own| own.license.clone());
            if result.status != DependencyStatus::Vulnerable {
                result.status = DependencyStatus::Notice;
            }
        }
        check.results.retain(worth_a_row);
        Ok(check)
    }

    /// Fill in the license of each package a lockfile installs.
    async fn license_installed(
        &self,
        ecosystem: Ecosystem,
        installed: &mut [InstalledPackage],
    ) -> Result<(), CheckError> {
        let tasks = installed
            .iter()
            .enumerate()
            .filter_map(|(i, package)| {
                let version = package.version.clone()?;
                // Without one it is local code, which the published crate does not describe.
                let source = package.source.as_deref()?;
                if self
                    .withheld_source(ecosystem, &package.name, Some(source))
                    .is_some()
                {
                    return None;
                }
                let item = Item::locked(&package.name, package.version.clone());
                Some((i, self.license_task(ecosystem, &item, version)?))
            })
            .collect();
        let (found, failure) = self.find_licenses(tasks).await;
        for (i, license) in found {
            installed[i].license = Some(license);
        }
        failure.map_or(Ok(()), |error| Err(error.into()))
    }

    /// Mark each locked package whose version was withdrawn, and return the rows whose
    /// version the registry does not have at all.
    async fn find_withdrawn(
        &self,
        ecosystem: Ecosystem,
        check: &mut ManifestCheck,
        place: &str,
    ) -> HashSet<usize> {
        let mut missing = HashSet::new();
        let Some(fetcher) = self.registries.get(&ecosystem) else {
            return missing;
        };
        let mut seen = HashSet::new();
        let tasks: Vec<FetchTask> = check
            .results
            .iter()
            .filter(|result| seen.insert(result.item.name.clone()))
            .map(|result| {
                let (fetcher, cache_key) = self.route_item(&result.item, fetcher, ecosystem);
                FetchTask {
                    name: result.item.name.clone(),
                    fetcher,
                    cache_key,
                }
            })
            .collect();
        let (fetched, mut unreachable) = self.fetch_all(tasks, ecosystem).await;
        for (row, result) in check.results.iter_mut().enumerate() {
            let (fetcher, cache_key) = self.route_item(&result.item, fetcher, ecosystem);
            let name = &result.item.name;
            let version = result.item.locked_version.as_deref().unwrap_or_default();
            match fetched.get(&(cache_key, name.clone())) {
                Some(Ok(listed)) => {
                    match is_missing(&fetcher, listed, ecosystem, name, version).await {
                        Ok(true) => {
                            missing.insert(row);
                        }
                        Ok(false) => {}
                        Err(_) => unreachable.push(registry_of(&fetcher, name, ecosystem)),
                    }
                    result.withdrawn = listed.withdrawal(ecosystem, version).map(str::to_owned);
                }
                Some(Err(failure)) if failure.origin == ErrorOrigin::NotFound => {
                    missing.insert(row);
                }
                // The registry did not answer, which is recorded below.
                _ => {}
            }
        }
        unreachable.sort_by(|a, b| unreachable_sort_key(a).cmp(&unreachable_sort_key(b)));
        unreachable.dedup();
        for registry in &unreachable {
            check.coverage.record(
                Gap::new(
                    GapKind::RegistryUnavailable,
                    place,
                    format!("the {} registry did not answer", registry.label()),
                )
                .in_ecosystem(ecosystem),
            );
        }
        check.registry_unreachable = !unreachable.is_empty();
        check.unreachable_registries = unreachable;
        missing
    }

    async fn check_inner(
        &self,
        kind: ManifestKind,
        manifest: &str,
        lockfile: Option<LockInput>,
        workspace: WorkspaceContext,
        origin: Origin,
    ) -> Result<ManifestCheck, CheckError> {
        let Origin {
            path,
            manifest: manifest_label,
            mut coverage,
            lock_unusable,
            lock_ignored,
            go_work,
            catalogs,
        } = origin;
        let ecosystem = kind.ecosystem();
        // An ecosystem that publishes **no registry at all** is not an unsupported
        // one: there is nothing to register, and its dependencies are still worth
        // scanning for vulnerabilities. Returning `UnsupportedEcosystem` here would
        // drop the manifest before the OSV scan ran, which is the whole feature
        // silently absent.
        //
        // Every other ecosystem keeps the contract it has always had, and that is
        // the point of asking [`Ecosystem::has_registry`] rather than merely
        // observing that no fetcher is registered: a *config-disabled* ecosystem
        // has a registry and is switched off, so it must still be skipped with
        // "is not enabled or not yet supported" rather than half-checked.
        let fetcher = match self.registries.get(&ecosystem) {
            Some(fetcher) => Some(fetcher.clone()),
            None if !ecosystem.has_registry() && self.registryless.contains(&ecosystem) => None,
            None => return Err(CheckError::UnsupportedEcosystem(ecosystem)),
        };

        let mut parsed = if kind == ManifestKind::PackageJson {
            parse_with_catalogs(manifest, &catalogs)?
        } else {
            parse(kind, manifest)?
        };
        if let Some(go_work) = &go_work {
            go_work.apply(&mut parsed.items);
        }

        // Fill in what the workspace root declares, before anything asks which items are
        // checkable — an unresolved `dep.workspace = true` states no version, so it would
        // otherwise be skipped exactly as a `path` entry is. The resolved item keeps
        // `PackageSource::Inherited`, which is what keeps `fix` off a span that means
        // nothing in this file.
        let mut warnings = Vec::new();
        warnings.extend(std::mem::take(&mut parsed.notices));
        let beside = |name: &String| path.as_ref().map(|path| path.with_file_name(name));
        let includes: Vec<PathBuf> = parsed.includes.iter().filter_map(beside).collect();
        if kind == ManifestKind::RequirementsTxt {
            let mut limits: Vec<PathBuf> = parsed.constraints.iter().filter_map(beside).collect();
            // `pip-compile` writes what `requirements.in` resolves to beside it.
            limits.extend(
                path.iter()
                    .filter(|path| path.extension().is_some_and(|e| e == "in"))
                    .map(|path| path.with_extension("txt"))
                    .filter(|path| path.is_file()),
            );
            for gap in apply_pins(&mut parsed.items, &limits) {
                coverage.record(gap.in_ecosystem(ecosystem));
            }
        }
        let python = parsed
            .requires_python
            .as_deref()
            .and_then(Constraint::parse);
        for mut gap in std::mem::take(&mut parsed.gaps) {
            // Which release a package is, or who publishes it, only matters to the scan.
            let about_the_scan = matches!(
                gap.kind,
                GapKind::NoExactVersion | GapKind::UnidentifiedSource
            );
            if about_the_scan && self.osv.is_none() {
                continue;
            }
            gap.path.clone_from(&manifest_label);
            coverage.record(gap.in_ecosystem(ecosystem));
        }
        match &workspace {
            WorkspaceContext::Found(_, declarations) if kind == ManifestKind::Csproj => {
                let _ = resolve_central_versions(&mut parsed.items, declarations);
            }
            WorkspaceContext::Found(root, declarations) => {
                // The resolved names are the caller's business; the annotated items are ours.
                let _ = resolve_workspace_inheritance(&mut parsed.items, declarations);
                warnings.extend(undeclared_inheritance(&parsed.items, root));
            }
            WorkspaceContext::NotFound => {
                warnings.extend(detached_inheritance(&parsed.items, kind));
            }
            // Nothing was walked, so nothing is known about what sits above this
            // content — least of all that there is nothing. The entry still reports
            // `Undetermined`; what it does not do is explain that with a search that
            // never ran.
            WorkspaceContext::Unsearched => {}
        }

        let mut standing = Standing {
            lock_unusable,
            ..Standing::default()
        };
        // Locked to a source that is not the default registry, which is then not asked.
        let mut elsewhere: HashSet<usize> = HashSet::new();
        // Nothing a registry says of the name is about these, so they get no license.
        let mut no_license: HashSet<usize> = HashSet::new();
        let mut lockfile_path = None;
        if let Some(LockInput { project, pins }) = lockfile {
            standing.lockfile = project
                .path
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default();
            if let Some(pins) = pins {
                // The one lockfile that *is* the dependency list: its manifest is a
                // program this crate declines to read. Appending keeps the rule that a
                // lockfile never removes what a manifest declared.
                parsed.items.extend(pins);
            } else {
                let mirror = fetcher.as_ref().and_then(|f| f.registry_root());
                let located = project.annotate(&mut parsed.items, ecosystem);
                for (i, located) in located.into_iter().enumerate() {
                    match located.map(|at| &project.lock.packages[at]) {
                        // Cargo takes a crate from a path only where the manifest says so,
                        // and this one does not: a `[patch]` put local code in its place.
                        Some(LockedPackage { source: None, .. })
                            if ecosystem == Ecosystem::Rust =>
                        {
                            no_license.insert(i);
                            standing.unpublished.insert(i, REPLACED.to_owned());
                        }
                        Some(LockedPackage { source: None, .. }) => {
                            // A sibling project, whatever the constraint looks like.
                            parsed.items[i].source = PackageSource::Local;
                        }
                        Some(package) => {
                            let source = package.source.as_deref();
                            let name = &parsed.items[i].name;
                            if self.withheld_source(ecosystem, name, source).is_some() {
                                no_license.insert(i);
                            }
                            if let Some(why) =
                                unpublished(package.source.as_deref(), ecosystem, mirror)
                            {
                                elsewhere.insert(i);
                                standing.unpublished.insert(i, why);
                            }
                        }
                        None if parsed.items[i].is_checkable() => {
                            standing.not_locked.insert(i);
                        }
                        None => {}
                    }
                }
            }
            lockfile_path = Some(project.path);
        }
        let unlisted = if lock_unusable || lock_ignored {
            None
        } else if lockfile_path.is_some() {
            unlisted_build_tree(kind, manifest, &parsed.items, &standing.lockfile)
        } else {
            unlisted_tree(kind)
                .filter(|_| installs_something(kind, &parsed.items))
                .map(str::to_owned)
        };
        // With scanning and licenses both off, nothing misses a package a manifest leaves
        // out.
        if (self.osv.is_some() || self.licenses)
            && let Some(why) = unlisted
        {
            coverage.record(
                Gap::new(GapKind::PartialTree, &manifest_label, why).in_ecosystem(ecosystem),
            );
        }
        let repositories = fetcher.as_ref().map_or(&[][..], |f| f.repositories());
        for (i, item) in parsed.items.iter().enumerate() {
            if !item.is_checkable() || standing.unpublished.contains_key(&i) {
                continue;
            }
            let why = match &item.registry {
                Some(alias) => Some(format!(
                    "comes from the registry `{alias}`, and advisories describe public packages"
                )),
                // npm can have a package of the same name, which is another one.
                None if item.source == PackageSource::Jsr => {
                    Some("comes from JSR, which advisories are not published against".to_owned())
                }
                None => match self.route(ecosystem, &item.name) {
                    Route::Private(why) => Some(why),
                    // `ByAnswer` is decided below, once they have answered.
                    Route::Public | Route::ByAnswer => None,
                },
            };
            standing.unpublished.extend(why.map(|why| (i, why)));
        }

        if let Some(warning) = deferred_versions(&parsed.items, kind) {
            warnings.push(warning);
        }
        if let Some(warning) = currency_is_unknowable(
            ecosystem,
            &parsed.items,
            self.osv.is_some(),
            fetcher.is_some(),
        ) {
            warnings.push(warning);
        }

        let mut features = BTreeMap::new();
        let (mut results, unreachable_registries): (Vec<CheckResult>, Vec<UnreachableRegistry>) =
            if let Some(fetcher) = &fetcher {
                // Build the fetch task list, routing each checkable item to a fetcher:
                // JSR-sourced items (Deno `jsr:` deps) to the JSR fetcher, items naming a
                // resolved alternate Rust registry to that registry, and everything else
                // to the ecosystem fetcher — each with a distinct cache key. Deduplicated
                // by (cache_key, name).
                let unasked: HashSet<usize> = parsed
                    .items
                    .iter()
                    .enumerate()
                    .filter(|(i, item)| {
                        self.is_unasked(item, fetcher, ecosystem)
                            || (elsewhere.contains(i) && self.asks_default(item, ecosystem))
                    })
                    .map(|(i, _)| i)
                    .collect();
                let mut seen: HashSet<(String, String)> = HashSet::new();
                let mut tasks: Vec<FetchTask> = Vec::new();
                for (_, item) in parsed
                    .items
                    .iter()
                    .enumerate()
                    .filter(|(i, item)| item.is_checkable() && !unasked.contains(i))
                {
                    let (task_fetcher, cache_key) = self.route_item(item, fetcher, ecosystem);
                    if seen.insert((cache_key.clone(), item.name.clone())) {
                        tasks.push(FetchTask {
                            name: item.name.clone(),
                            fetcher: task_fetcher,
                            cache_key,
                        });
                    }
                }

                let (mut fetched, mut unreachable_registries) =
                    self.fetch_all(tasks, ecosystem).await;
                // Of several repositories, the one that has the version in use, by result.
                // Where nobody has it, nothing of theirs is offered.
                let mut own_key: HashMap<usize, String> = HashMap::new();
                let mut nowhere: HashSet<usize> = HashSet::new();
                for (i, served) in self
                    .settle(&parsed.items, &unasked, fetcher, ecosystem, &fetched)
                    .await
                {
                    let outcome = match served {
                        Ok(Served::By {
                            listed,
                            maybe_private,
                        }) => {
                            if maybe_private {
                                standing.maybe_private.insert(i);
                            }
                            Ok(listed)
                        }
                        Ok(Served::Nowhere { why, maybe_private }) => {
                            nowhere.insert(i);
                            if maybe_private {
                                standing.maybe_private.insert(i);
                            }
                            if exact_version(&parsed.items[i], ecosystem).is_some() {
                                standing.missing.insert(i, why);
                            }
                            continue;
                        }
                        Err(error) => {
                            if let FetchError::Repository { repository, .. } = &error {
                                unreachable_registries.push(UnreachableRegistry::new(
                                    ecosystem,
                                    Some(repository.root().to_owned()),
                                ));
                            }
                            Err(FetchFailure::from(&error))
                        }
                    };
                    let key = format!("result-{i}");
                    fetched.insert((key.clone(), parsed.items[i].name.clone()), outcome);
                    own_key.insert(i, key);
                }
                for (i, item) in parsed.items.iter().enumerate() {
                    if !item.is_checkable() || unasked.contains(&i) {
                        continue;
                    }
                    let (task_fetcher, cache_key) = self.route_item(item, fetcher, ecosystem);
                    let cache_key = own_key.get(&i).cloned().unwrap_or(cache_key);
                    let Some(outcome) = fetched.get(&(cache_key, item.name.clone())) else {
                        continue;
                    };
                    let outcome = outcome.as_deref();
                    if let Ok(listed) = outcome
                        && !listed.features.is_empty()
                    {
                        features.insert(i, listed.features.clone());
                    }
                    let from = task_fetcher.repositories();
                    if !from.is_empty() {
                        match place(from, outcome) {
                            Place::Public => {}
                            Place::Private(why) => {
                                standing.unpublished.entry(i).or_insert(why);
                            }
                            Place::Unknown(kind, why) => {
                                standing.unplaced.insert(i, (kind, why));
                            }
                        }
                    }
                    if let Some(version) = exact_version(item, ecosystem)
                        && let Ok(listed) = outcome
                    {
                        match is_missing(&task_fetcher, listed, ecosystem, &item.name, &version)
                            .await
                        {
                            Ok(true) => {
                                standing.missing.insert(i, not_published(&version));
                            }
                            Ok(false) => {}
                            Err(_) => unreachable_registries.push(registry_of(
                                &task_fetcher,
                                &item.name,
                                ecosystem,
                            )),
                        }
                    }
                }
                unreachable_registries
                    .sort_by(|a, b| unreachable_sort_key(a).cmp(&unreachable_sort_key(b)));
                unreachable_registries.dedup();
                let mut results: Vec<CheckResult> = parsed
                    .items
                    .iter()
                    .enumerate()
                    .map(|(i, item)| {
                        if nowhere.contains(&i) || (item.is_checkable() && unasked.contains(&i)) {
                            return CheckResult::new(item.clone(), DependencyStatus::Undetermined);
                        }
                        let (_, cache_key) = self.route_item(item, fetcher, ecosystem);
                        let cache_key = own_key.get(&i).cloned().unwrap_or(cache_key);
                        evaluate_item(
                            item,
                            &fetched,
                            &cache_key,
                            ecosystem,
                            python.as_ref(),
                            self.unstable,
                        )
                    })
                    .collect();
                if ecosystem == Ecosystem::Python {
                    take_newest_to_build_with(&mut results);
                }
                (results, unreachable_registries)
            } else {
                // Nothing to ask, so nothing is claimed. The OSV scan below still runs:
                // it needs a package and a version, not a registry, and the lockfile
                // supplied both. No registry was asked, so none was unreachable.
                (
                    parsed.items.iter().map(without_a_registry).collect(),
                    Vec::new(),
                )
            };

        let withheld = standing.withheld(any_private(repositories));
        let mut vulnerability_scan_failed = false;
        let scan = match &self.osv {
            Some(osv) => scan_vulnerabilities(osv, ecosystem, &mut results, &withheld).await,
            None => Ok(HashMap::new()),
        };
        let problems = scan.unwrap_or_else(|e| {
            warnings.push(format!("vulnerability scan skipped: {e}"));
            vulnerability_scan_failed = true;
            coverage.record(
                Gap::new(
                    GapKind::AdvisoriesUnavailable,
                    &manifest_label,
                    format!("the vulnerability scan did not complete: {e}"),
                )
                .in_ecosystem(ecosystem),
            );
            HashMap::new()
        });
        if let Some(osv) = self.osv.as_ref().filter(|_| self.vet_upgrades)
            && let Err(e) = vet_upgrades(
                osv,
                ecosystem,
                &mut results,
                &withheld,
                &standing.maybe_private,
            )
            .await
            && !vulnerability_scan_failed
        {
            coverage.record(
                Gap::new(
                    GapKind::AdvisoriesUnavailable,
                    &manifest_label,
                    format!("the newer versions could not be checked for vulnerabilities: {e}"),
                )
                .in_ecosystem(ecosystem),
            );
        }
        for registry in &unreachable_registries {
            coverage.record(
                Gap::new(
                    GapKind::RegistryUnavailable,
                    &manifest_label,
                    format!("the {} registry did not answer", registry.label()),
                )
                .in_ecosystem(ecosystem),
            );
        }
        // With scanning switched off there is no question for a package to go
        // unanswered, so only the gaps in reading are kept.
        if self.osv.is_some() {
            let scanned = !vulnerability_scan_failed;
            account_for(
                &results,
                ecosystem,
                &manifest_label,
                scanned,
                &standing,
                &problems,
                &mut coverage,
            );
        }

        // License collection is a post-pass over the finished results, shaped
        // exactly like the vulnerability scan above: a failure is a gap rather than
        // an error, because the version data is still correct and useful without a
        // license column.
        // A registry-less ecosystem publishes no metadata endpoint either, so this
        // would fail every time and say so in a warning about a feature the user
        // never asked this ecosystem for.
        if self.licenses
            && fetcher.is_some()
            && let Err(e) = self
                .attach_licenses(ecosystem, &mut results, &no_license)
                .await
        {
            let why = unread_licenses(&e);
            coverage.record(
                Gap::new(GapKind::RegistryUnavailable, &manifest_label, &why)
                    .in_ecosystem(ecosystem),
            );
            warnings.push(why);
        }

        Ok(ManifestCheck {
            kind,
            ecosystem,
            results,
            warnings,
            vulnerability_scan_failed,
            // Derived here, in the one place both are set, so the boolean can never
            // contradict the collection it summarises.
            registry_unreachable: !unreachable_registries.is_empty(),
            unreachable_registries,
            workspace_root: workspace.into_root(),
            includes,
            lockfile: lockfile_path,
            locked_packages: None,
            installed: Vec::new(),
            features,
            coverage,
        })
    }

    /// Run [`Checker::served`] for each of `items` that several repositories were asked for
    /// and one of them has, by index.
    async fn settle(
        &self,
        items: &[Item],
        unasked: &HashSet<usize>,
        default: &Arc<dyn RegistryFetcher>,
        ecosystem: Ecosystem,
        fetched: &FetchedMap,
    ) -> Vec<(usize, Result<Served, FetchError>)> {
        let mut found = Vec::new();
        for (i, item) in items.iter().enumerate() {
            if !item.is_checkable() || unasked.contains(&i) {
                continue;
            }
            let (fetcher, key) = self.route_item(item, default, ecosystem);
            if !fetcher.repositories().is_empty()
                && let Some(Ok(first)) = fetched.get(&(key.clone(), item.name.clone()))
            {
                found.push(Unsettled {
                    result: i,
                    item: item.clone(),
                    fetcher,
                    first: first.clone(),
                    cache_key: key,
                });
            }
        }
        stream::iter(found)
            .map(|one| async move {
                let served = self
                    .served(
                        &one.fetcher,
                        &one.cache_key,
                        ecosystem,
                        &one.item,
                        one.first,
                    )
                    .await;
                (one.result, served)
            })
            .buffer_unordered(self.concurrency)
            .collect()
            .await
    }

    /// Choose the fetcher and cache namespace for one checkable item. JSR items go
    /// to the JSR fetcher; an item naming an alternate Rust registry that resolved
    /// to a fetcher goes there, with a per-alias cache key so same-named crates in
    /// different registries never collide; everything else uses `default` (the
    /// ecosystem's fetcher). The JSR and default keys are scoped by the root the
    /// fetcher queries for *this name* ([`RegistryFetcher::registry_root_for`]), so an
    /// npm `@scope` package routed to its `.npmrc` registry, or a non-default JSR
    /// registry, never shares an entry with the public registry.
    fn route_item(
        &self,
        item: &Item,
        default: &Arc<dyn RegistryFetcher>,
        ecosystem: Ecosystem,
    ) -> (Arc<dyn RegistryFetcher>, String) {
        if item.source == PackageSource::Jsr
            && let Some(jsr) = &self.jsr
        {
            let key = scoped_cache_key(
                JSR_CACHE_KEY,
                jsr.registry_root_for(&item.name),
                crate::registries::jsr::DEFAULT_REGISTRY,
            );
            return (jsr.clone(), key);
        }
        if ecosystem == Ecosystem::Rust
            && let Some(alias) = &item.registry
            && let Some(fetcher) = self.rust_registries.get(alias)
        {
            // By address, since two projects may give the same name to different registries.
            let key = scoped_cache_key(
                ecosystem.osv_name(),
                fetcher.registry_root_for(&item.name),
                ecosystem.default_registry(),
            );
            return (fetcher.clone(), key);
        }
        let key = default_cache_key(default, &item.name, ecosystem);
        (default.clone(), key)
    }

    /// Whether no registry here may be asked about `item`: it names a registry this run
    /// has no address for, JSR among them, or its name is private. Asking the default registry instead
    /// would answer for some other package, and publish the name.
    fn is_unasked(
        &self,
        item: &Item,
        default: &Arc<dyn RegistryFetcher>,
        ecosystem: Ecosystem,
    ) -> bool {
        item.registry.as_ref().is_some_and(|alias| {
            ecosystem != Ecosystem::Rust || !self.rust_registries.contains_key(alias)
        }) || match item.source {
            PackageSource::Jsr => self.jsr.is_none(),
            _ => default.withheld(&item.name).is_some(),
        }
    }

    /// Whether the ecosystem's default registry is the one asked about `item`, and not JSR,
    /// one the item names, or one its npm scope is routed to.
    fn asks_default(&self, item: &Item, ecosystem: Ecosystem) -> bool {
        item.source != PackageSource::Jsr
            && item.registry.is_none()
            && !matches!(self.route(ecosystem, &item.name), Route::Private(_))
    }

    /// Whether this checker reads and writes the on-disk registry cache.
    ///
    /// Exposed so a caller — and this crate's own tests — can assert that a checker it
    /// did not explicitly opt in has no filesystem side effects.
    #[must_use]
    pub fn uses_disk_cache(&self) -> bool {
        self.disk_cache.is_some()
    }

    /// Run every fetch task concurrently, serving and populating the in-process
    /// versions cache (keyed per registry), and emitting one progress cycle.
    ///
    /// Because the cache lives on the `Checker` rather than on the call, a
    /// caller that checks several manifests through one `Checker` pays for a
    /// shared package exactly once — which is what makes a monorepo cost one
    /// request per distinct package rather than one per declaration.
    ///
    /// Manifests may be checked at the same time: the second to want a package waits for
    /// the first to have fetched it, and no more than
    /// [`concurrency`](CheckerBuilder::concurrency) requests run at once between them.
    ///
    /// Fetch every task's version list, returning the results and the registries that
    /// declined to answer.
    ///
    /// A 404 is an answer: the package is private, internal, deleted, or served by a
    /// registry this run does not route to. Anything else — a timeout, a refused
    /// connection, a 5xx, a response that would not decode — is the registry declining
    /// to answer, and a gate cannot be honoured from answers that were never given.
    ///
    /// The registry is named per *route*, not per manifest, because a manifest is not
    /// the routing unit: `route_item` sends a `deno.json` to npm and to JSR,
    /// and a `Cargo.toml` to crates.io and to any alternate registry it names. Each
    /// route has its own cache key, so the key is what deduplicates the report.
    async fn fetch_all(
        &self,
        tasks: Vec<FetchTask>,
        ecosystem: Ecosystem,
    ) -> (FetchedMap, Vec<UnreachableRegistry>) {
        let total = tasks.len();
        self.emit(ProgressEvent::Started { total });

        // Built before the tasks are consumed: an outcome carries only
        // `(name, cache_key, result)`, and the `Arc<dyn RegistryFetcher>` that knows the
        // root is dropped when the task moves into its future.
        let routes: HashMap<String, UnreachableRegistry> = tasks
            .iter()
            .map(|task| {
                (
                    task.cache_key.clone(),
                    registry_of(&task.fetcher, &task.name, ecosystem),
                )
            })
            .collect();

        let mut out: FetchedMap = HashMap::new();
        let mut to_fetch: Vec<FetchTask> = Vec::new();
        for task in tasks {
            let key = (task.cache_key.clone(), task.name.clone());
            if let Some(versions) = self.cached(&key).await {
                out.insert(key, Ok(versions));
            } else {
                to_fetch.push(task);
            }
        }

        let counter = Arc::new(AtomicUsize::new(out.len()));
        let fetched: Vec<FetchOutcome> = stream::iter(to_fetch)
            .map(|task| {
                let progress = self.progress.clone();
                let counter = counter.clone();
                async move {
                    let result = self.fetch_one(&task).await;
                    let done = counter.fetch_add(1, Ordering::Relaxed) + 1;
                    if let Some(p) = &progress {
                        p(ProgressEvent::Advanced {
                            completed: done,
                            total,
                        });
                    }
                    (task.name, task.cache_key, result)
                }
            })
            .buffer_unordered(self.concurrency)
            .collect()
            .await;

        let mut unreachable: HashMap<(String, Option<String>), UnreachableRegistry> =
            HashMap::new();
        for (name, cache_key, result) in fetched {
            if let Err(e) = &result
                && !e.is_permanent_absence()
            {
                // Every task contributed a route, so the lookup always hits; the
                // fallback is there because losing an entry must degrade to a
                // less precise report, never to a certified run.
                let mut route = routes
                    .get(&cache_key)
                    .cloned()
                    .unwrap_or_else(|| UnreachableRegistry::new(ecosystem, None));
                // Of several repositories, the one that failed.
                if let FetchError::Repository { repository, .. } = e {
                    route.root = Some(repository.root().to_owned());
                }
                unreachable.insert((cache_key.clone(), route.root.clone()), route);
            }
            out.insert(
                (cache_key, name),
                result.map_err(|e| FetchFailure::from(&e)),
            );
        }

        self.emit(ProgressEvent::Finished);
        // `buffer_unordered` completes in arrival order, so the map's iteration order is
        // whatever the network did. Sorting here is what stops the gate's sentence
        // reordering itself between two runs of the same repository.
        let mut unreachable: Vec<UnreachableRegistry> = unreachable.into_values().collect();
        unreachable.sort_by(|a, b| unreachable_sort_key(a).cmp(&unreachable_sort_key(b)));
        // Per *registry*, which is what the field promises — the map is keyed by cache
        // key, and `route_item` gives each alternate-registry alias its own key, so two
        // aliases naming one index URL arrive here as two identical entries. Equal values
        // sort adjacently under the key above, so an adjacent dedup is total.
        unreachable.dedup();
        (out, unreachable)
    }

    /// What a cache holds for `(cache_key, name)`.
    async fn cached(&self, key: &(String, String)) -> Option<Arc<FetchedVersions>> {
        if let Some(versions) = self.versions_cache.get(key).await {
            return Some(versions);
        }
        let versions = Arc::new(self.disk_cache.as_ref()?.get(&key.0, &key.1).await?);
        // Disk hit: warm the in-process cache so sibling manifests in this
        // run hit moka instead of re-reading the file.
        self.versions_cache
            .insert(key.clone(), versions.clone())
            .await;
        Some(versions)
    }

    /// Fetch one task's versions, unless another caller just did, and cache them.
    async fn fetch_one(&self, task: &FetchTask) -> Result<Arc<FetchedVersions>, FetchError> {
        let key = (task.cache_key.clone(), task.name.clone());
        let flight = self
            .flights
            .get_with(key.clone(), async { Arc::default() })
            .await;
        let _landed = flight.lock().await;
        if let Some(versions) = self.versions_cache.get(&key).await {
            return Ok(versions);
        }
        // Never closed, so this always waits its turn.
        let _slot = self.slots.acquire().await;
        let versions =
            Arc::new(crate::retry::with_retry(|| task.fetcher.fetch_versions(&task.name)).await?);
        self.versions_cache.insert(key, versions.clone()).await;
        if let Some(disk) = &self.disk_cache {
            disk.put(&task.cache_key, &task.name, &versions).await;
        }
        Ok(versions)
    }

    /// Find the repository `item` comes from, given `first`, the list of the first that has
    /// the package at all.
    ///
    /// Public repositories hold stale copies of each other's packages, so one that lacks the
    /// version in use passes the question on. That never crosses into or out of a private
    /// one, where the same name may be another package. Each list is cached under its own
    /// position, so what one version needed says nothing about another.
    ///
    /// # Errors
    /// A repository on the way did not answer, and might have been the one.
    async fn served(
        &self,
        fetcher: &Arc<dyn RegistryFetcher>,
        cache_key: &str,
        ecosystem: Ecosystem,
        item: &Item,
        first: Arc<FetchedVersions>,
    ) -> Result<Served, FetchError> {
        let repositories = fetcher.repositories();
        let Some((at, has)) = first
            .repository
            .and_then(|at| Some((at, repositories.get(at)?)))
        else {
            return Ok(Served::By {
                listed: first,
                maybe_private: false,
            });
        };
        if serves(&first, ecosystem, item, self.unstable) {
            // One from a private repository is withheld for that alone.
            let maybe_private = has.is_public()
                && self
                    .maybe_private(fetcher, cache_key, ecosystem, item, at, &first)
                    .await;
            return Ok(Served::By {
                listed: first,
                maybe_private,
            });
        }
        let version = exact_version(item, ecosystem)
            .unwrap_or_else(|| format!("in `{}`", item.version_constraint));
        for (position, next) in repositories.iter().enumerate().skip(at + 1) {
            if !(has.is_public() && next.is_public()) {
                return Ok(Served::Nowhere {
                    maybe_private: true,
                    why: format!(
                        "{} has this package without version {version}, which is not looked for \
                     across a private repository",
                        has.host()
                    ),
                });
            }
            let listed = self
                .listed_in(fetcher, cache_key, &item.name, position)
                .await;
            match listed {
                Ok(listed) if serves(&listed, ecosystem, item, self.unstable) => {
                    let maybe_private = self
                        .maybe_private(fetcher, cache_key, ecosystem, item, position, &listed)
                        .await;
                    return Ok(Served::By {
                        listed,
                        maybe_private,
                    });
                }
                Err(error) if !error.is_permanent_absence() => return Err(error),
                _ => {}
            }
        }
        Ok(Served::Nowhere {
            maybe_private: false,
            why: format!(
                "{} has this package, and no configured repository has version {version}",
                has.host()
            ),
        })
    }

    /// The versions of `name` in the repository at `position` in `fetcher`'s list.
    async fn listed_in(
        &self,
        fetcher: &Arc<dyn RegistryFetcher>,
        cache_key: &str,
        name: &str,
        position: usize,
    ) -> Result<Arc<FetchedVersions>, FetchError> {
        let task = FetchTask {
            name: name.to_owned(),
            fetcher: Arc::new(OneRepository {
                fetcher: fetcher.clone(),
                position,
            }),
            cache_key: format!("{cache_key}-{position}"),
        };
        let key = (task.cache_key.clone(), task.name.clone());
        match self.cached(&key).await {
            Some(listed) => Ok(listed),
            None => self.fetch_one(&task).await,
        }
    }

    /// Whether `item` is a snapshot that may come from a private repository, though the
    /// public one at `at` has something as new, in `listed`.
    ///
    /// It may where a private one is listed later, and no public one before that is known to
    /// have the snapshot itself. One that does not answer is not known to.
    async fn maybe_private(
        &self,
        fetcher: &Arc<dyn RegistryFetcher>,
        cache_key: &str,
        ecosystem: Ecosystem,
        item: &Item,
        at: usize,
        listed: &FetchedVersions,
    ) -> bool {
        // A lockfile says which build it is.
        if item.locked_version.is_some() {
            return false;
        }
        let Some(version) = declared_snapshot(&item.version_constraint, ecosystem) else {
            return false;
        };
        let later = fetcher.repositories().iter().enumerate().skip(at + 1);
        let Some((private, _)) = later.into_iter().find(|(_, next)| !next.is_public()) else {
            return false;
        };
        if listed.lists(ecosystem, version) {
            return false;
        }
        for position in at + 1..private {
            let listed = self
                .listed_in(fetcher, cache_key, &item.name, position)
                .await;
            if listed.is_ok_and(|listed| listed.lists(ecosystem, version)) {
                return false;
            }
        }
        true
    }

    /// The versions of the package a project uses at `version`: where several repositories
    /// are configured, those of the one that serves that version. Elsewhere the same as
    /// [`fetch_versions`](Self::fetch_versions).
    ///
    /// The list is empty when no repository that may be asked has the version, since it is
    /// then not known whose versions would be upgrades.
    ///
    /// # Errors
    /// As [`fetch_versions`](Self::fetch_versions).
    pub async fn fetch_versions_for(
        &self,
        ecosystem: Ecosystem,
        name: &str,
        version: &str,
    ) -> Result<Arc<FetchedVersions>, CheckError> {
        let first = self.fetch_versions(ecosystem, name).await?;
        let repository = first.repository;
        match self.served_at(ecosystem, name, version, first).await? {
            Served::By { listed, .. } => Ok(listed),
            Served::Nowhere { .. } => Ok(Arc::new(FetchedVersions {
                repository,
                ..FetchedVersions::default()
            })),
        }
    }

    /// [`Checker::served`] for a package named on its own.
    async fn served_at(
        &self,
        ecosystem: Ecosystem,
        name: &str,
        version: &str,
        first: Arc<FetchedVersions>,
    ) -> Result<Served, CheckError> {
        let Some(fetcher) = self.registries.get(&ecosystem) else {
            return Ok(Served::By {
                listed: first,
                maybe_private: false,
            });
        };
        let item = Item::locked(name, Some(version.to_owned()));
        let key = default_cache_key(fetcher, name, ecosystem);
        Ok(self.served(fetcher, &key, ecosystem, &item, first).await?)
    }

    fn emit(&self, event: ProgressEvent) {
        if let Some(p) = &self.progress {
            p(event);
        }
    }
}

/// Give each Python build requirement the version a build would install now.
///
/// No lockfile records them: an installer takes the newest version that fits, each time
/// it builds.
fn take_newest_to_build_with(results: &mut [CheckResult]) {
    for result in results {
        let item = &mut result.item;
        if item.kind == DependencyKind::Build && exact_version(item, Ecosystem::Python).is_none() {
            item.locked_version.clone_from(&result.latest_compatible);
        }
    }
}

/// The lockfile that would govern the manifest at `path`, for naming one that is not read.
/// One that is broken, or leaves the project out, is still named.
fn governing_lockfile(
    path: &Path,
    kind: ManifestKind,
    manifest: &str,
    read: Reader<'_>,
) -> Option<PathBuf> {
    match project_lock_with(path, kind, manifest, read) {
        Ok(found) => found.map(|found| found.path),
        Err(_) => {
            let dir = match path.parent()? {
                dir if dir.as_os_str().is_empty() => Path::new("."),
                dir => dir,
            };
            // Absolute, since the search goes up from it.
            let absolute = std::fs::canonicalize(dir).ok()?.join(path.file_name()?);
            locate_lockfile(&absolute, kind).map(|(path, _)| path)
        }
    }
}

/// Why a manifest of this kind does not show everything that is installed where no lockfile
/// was read for it. `None` for a kind that lists it all, or whose missing lockfile is
/// reported elsewhere.
fn unlisted_tree(kind: ManifestKind) -> Option<&'static str> {
    match kind {
        ManifestKind::Csproj
        | ManifestKind::PomXml
        | ManifestKind::GradleVersionCatalog
        | ManifestKind::DenoJson => {
            Some("lists only direct dependencies, so the packages they bring in were not checked")
        }
        ManifestKind::RequirementsTxt => Some(
            "does not say whether it also lists what its packages depend on, so anything else \
             they bring in was not checked",
        ),
        ManifestKind::CargoToml
        | ManifestKind::PackageJson
        | ManifestKind::PyprojectToml
        | ManifestKind::ComposerJson
        | ManifestKind::PubspecYaml
        | ManifestKind::MixExs => Some(
            "no lockfile that is read here covers it, so the packages its dependencies bring in \
             were not checked",
        ),
        _ => None,
    }
}

/// Why `lockfile`, which was read for this manifest, does not show everything a build of it
/// installs. `None` when it does. `items` have their locked versions.
fn unlisted_build_tree(
    kind: ManifestKind,
    manifest: &str,
    items: &[Item],
    lockfile: &str,
) -> Option<String> {
    if kind != ManifestKind::PyprojectToml {
        return None;
    }
    let mut named = HashSet::new();
    let unlisted: Vec<String> = items
        .iter()
        .filter(|item| item.kind == DependencyKind::Build && item.source != PackageSource::Local)
        .filter(|item| !locked_for_the_project(manifest, items, item))
        .filter(|item| named.insert(python_name(&item.name)))
        .map(|item| format!("`{}`", item.name))
        .collect();
    (!unlisted.is_empty()).then(|| {
        format!(
            "{lockfile} does not record what these build requirements bring in, so those \
             packages were not checked: {}",
            unlisted.join(", ")
        )
    })
}

/// Whether the lockfile describes the Python build requirement `item`, because the project
/// depends on the same package and the locked version is one a build may use.
fn locked_for_the_project(manifest: &str, items: &[Item], item: &Item) -> bool {
    let Some(wanted) = extras(manifest, item) else {
        return false;
    };
    // `poetry.lock` does not say which packages the project itself asks for.
    let declared = items.iter().any(|other| {
        !matches!(
            other.kind,
            DependencyKind::Build | DependencyKind::Workspace | DependencyKind::Override
        ) && python_name(&other.name) == python_name(&item.name)
            && other.source == item.source
            && other.registry == item.registry
            && (wanted.is_empty() || extras(manifest, other) == Some(wanted))
    });
    let fits = || {
        let locked = Constraint::parse(&format!("=={}", item.locked_version.as_deref()?))?;
        let wanted = Constraint::parse(&item.version_constraint)?;
        Some(wanted.contains(locked.minimum()?))
    };
    declared && fits() == Some(true)
}

/// The extras in a requirement such as `coverage[toml]>=7`, which an [`Item`] leaves out.
/// Empty when it has none. `None` when the file does not spell the requirement as it reads,
/// as in a multi-line string or one with an escape.
fn extras<'a>(manifest: &'a str, item: &Item) -> Option<&'a str> {
    let line = manifest.lines().nth(item.version_line)?;
    let (before, _) = line.split_at_checked(item.version_col_start)?;
    let start = opening_quote(line, item.version_col_start)?;
    let rest = before[start + 1..].trim_start();
    let rest = rest.strip_prefix(item.name.as_str())?.trim_start();
    let (extras, rest) = match rest.strip_prefix('[') {
        Some(rest) => rest.split_once(']')?,
        None => ("", rest),
    };
    let rest = rest.trim_start();
    (rest.is_empty() || rest.starts_with(['(', ';', '@'])).then(|| extras.trim())
}

/// Where the TOML string that `column` is in, or closes, opens on `line`. The string must open
/// on this line. `None` when the line has an escape or a multi-line string, since a position in
/// one is not where it seems.
fn opening_quote(line: &str, column: usize) -> Option<usize> {
    if ["\\", "\"\"\"", "'''"].iter().any(|s| line.contains(s)) {
        return None;
    }
    // Without those, every quote opens a string or closes the one it matches.
    let mut at = 0;
    loop {
        let open = at + line[at..].find(['"', '\''])?;
        let quote = &line[open..=open];
        let close = open + 1 + line[open + 1..].find(quote)?;
        if column <= close {
            return (open < column).then_some(open);
        }
        at = close + 1;
    }
}

/// Whether any of `items` is a package from elsewhere that this manifest installs, and not
/// only a version for one.
fn installs_something(kind: ManifestKind, items: &[Item]) -> bool {
    items.iter().any(|item| {
        let installs = match item.kind {
            DependencyKind::Workspace => false,
            // A `strictly` version in a catalog is on a library like any other.
            DependencyKind::Override => kind == ManifestKind::GradleVersionCatalog,
            _ => true,
        };
        installs && item.source != PackageSource::Local
    })
}

/// Take the exact version of each item from the requirements files that pin it: those
/// given with `-c`, or the compiled twin of a `.in` file.
fn apply_pins(items: &mut [Item], files: &[PathBuf]) -> Vec<Gap> {
    let mut gaps = Vec::new();
    for file in files {
        // A URL is not read. Whatever it would have pinned is listed as having no version.
        if file.to_string_lossy().contains(":/") {
            continue;
        }
        let gap = |kind, detail: String| Gap::new(kind, label(file), detail);
        let text = match std::fs::read_to_string(file) {
            Ok(text) => text,
            Err(error) => {
                gaps.push(gap(GapKind::Unreadable, error.to_string()));
                continue;
            }
        };
        let pins = match parse(ManifestKind::RequirementsTxt, &text) {
            Ok(parsed) => parsed.items,
            Err(error) => {
                gaps.push(gap(GapKind::Malformed, error.to_string()));
                continue;
            }
        };
        for item in items.iter_mut() {
            let named = |pin: &&Item| python_name(&pin.name) == python_name(&item.name);
            let pin = pins.iter().find(named);
            if let Some(version) = pin.and_then(|pin| exact_version(pin, Ecosystem::Python)) {
                item.locked_version.get_or_insert(version);
            }
        }
    }
    gaps
}

/// The catalogs of the nearest workspace above `package_json` that declares any.
fn catalogs_above(package_json: &Path) -> Result<Catalogs, Box<Gap>> {
    let Ok(path) = std::path::absolute(package_json) else {
        return Ok(Catalogs::default());
    };
    for dir in path.ancestors().skip(1) {
        for (name, kind) in [
            ("pnpm-workspace.yaml", ManifestKind::PnpmWorkspaceYaml),
            ("package.json", ManifestKind::PackageJson),
        ] {
            let root = dir.join(name);
            if root == path || !root.is_file() {
                continue;
            }
            let gap = |kind, detail: String| Box::new(Gap::new(kind, label(&root), detail));
            let text = std::fs::read_to_string(&root)
                .map_err(|error| gap(GapKind::Unreadable, error.to_string()))?;
            let catalogs = Catalogs::parse(kind, &text)
                .map_err(|error| gap(GapKind::Malformed, error.to_string()))?;
            if !catalogs.is_empty() {
                return Ok(catalogs);
            }
        }
    }
    Ok(Catalogs::default())
}

/// Name every entry that says it inherits but that the governing root never declared.
///
/// Reads `PackageSource::Inherited` specifically, not "checkable without a position":
/// a `Locked` entry also lacks a position, but nothing above it ever promised to
/// declare it, so there is no root to accuse.
///
/// Cargo refuses to build such a manifest, so it is a real error and not a shrug — but it
/// is not this tool's error, and a version check that aborted on it would be less useful
/// than one that reports everything else and says what it could not resolve. The item
/// itself still reports as unchecked, exactly as it did before inheritance was resolved
/// at all; this is what stops that being silent.
fn undeclared_inheritance(items: &[Item], root: &Path) -> Vec<String> {
    let mut seen = HashSet::new();
    items
        .iter()
        .filter(|item| {
            item.source == PackageSource::Inherited && item.version_constraint.is_empty()
        })
        // A member may inherit the same crate in `[dependencies]` and
        // `[dev-dependencies]` both, which is one mistake to fix, not two to report.
        .filter(|item| seen.insert(item.name.as_str()))
        .map(|item| {
            format!(
                "`{}` is declared `workspace = true`, but {} declares no such dependency",
                item.name,
                root.display()
            )
        })
        .collect()
}

/// Name every entry that says it inherits when no governing root was found at all.
///
/// The sibling of [`undeclared_inheritance`], for the case where the walk upwards ran
/// out before it found a root rather than finding one that declares the wrong things.
/// A detached member — a `Cargo.toml` with `serde = { workspace = true }` and nothing
/// above it — reports every such entry as [`DependencyStatus::Undetermined`], which
/// `--fail-on any` treats as a failure; without this the run exits non-zero with
/// nothing on stderr to say why.
///
/// Only Cargo, because `workspace = true` is the only spelling that promises a root:
/// a POM deferring to its `<parent>` has no root to be missing and is
/// [`deferred_versions`]' story to tell.
fn detached_inheritance(items: &[Item], kind: ManifestKind) -> Vec<String> {
    if kind != ManifestKind::CargoToml {
        return Vec::new();
    }
    let mut seen = HashSet::new();
    items
        .iter()
        .filter(|item| {
            item.source == PackageSource::Inherited && item.version_constraint.is_empty()
        })
        .filter(|item| seen.insert(item.name.as_str()))
        .map(|item| {
            format!(
                "`{}` is declared `workspace = true`, but no workspace root was found above this manifest, so no version was read for it and nothing was checked",
                item.name,
            )
        })
        .collect()
}

/// Say, once per manifest, that some of its entries state no version this file can
/// resolve — and therefore that nothing was checked for them.
///
/// Without it the run is silent: those entries report as
/// [`DependencyStatus::Undetermined`] in a table a reader may not be reading, and
/// stderr says nothing at all. `undeclared_inheritance` above is the Cargo
/// equivalent and stays separate, because a Cargo member inheriting a name its root
/// never declared is a *broken* manifest, while a POM deferring to its `<parent>` is
/// an ordinary, valid, extremely common one — the same status, two different things
/// to tell the reader.
///
/// The wording names every way a POM entry reaches this state, not only the common
/// one. An empty constraint carries no record of *why* it is empty, and some of the
/// reasons are in this very file: a version composed around a property the file
/// does declare (`1.${minor}.0`), or one split across lines by a comment. Blaming
/// those on a `<parent>` would send the reader to a file that has nothing to do
/// with it.
fn deferred_versions(items: &[Item], kind: ManifestKind) -> Option<String> {
    let reasons = match kind {
        ManifestKind::PomXml => {
            "the version is left to a `<parent>` or `<dependencyManagement>`, names a property this \
             file does not declare, or is composed around a property (`1.${minor}.0`) or \
             split across lines by a comment, which this tool does not read"
        }
        _ => return None,
    };
    let mut names: Vec<&str> = items
        .iter()
        .filter(|item| {
            item.source == PackageSource::Inherited && item.version_constraint.is_empty()
        })
        .map(|item| item.name.as_str())
        .collect();
    names.sort_unstable();
    names.dedup();
    if names.is_empty() {
        return None;
    }
    let (subject, object) = if names.len() == 1 {
        ("dependency states", "it")
    } else {
        ("dependencies state", "them")
    };
    Some(format!(
        "{} {subject} no version this file resolves on its own ({reasons}), so no version was read for {object} and nothing was checked: {}",
        names.len(),
        names.join(", ")
    ))
}

/// Say, once per manifest, that this ecosystem publishes no registry — so nothing
/// here was, or could be, compared against a newer version.
///
/// Emitted for **every** manifest of such an ecosystem that was in fact checked
/// without a fetcher, including one that declares nothing. The hazard is precise: a
/// Swift run that turns up no advisories looks exactly like a clean, up-to-date one,
/// and a reader who is not told otherwise will read it that way.
/// [`DependencyStatus::Undetermined`] says so per row, in a table nobody is obliged
/// to read column by column; this says it in the same place, and as loudly as, the
/// unreadable-lockfile notices.
///
/// `has_fetcher` is the second half of the condition rather than a detail: a library
/// consumer may register a fetcher for an ecosystem this build ships no registry for
/// — an SE-0292 Swift registry is the obvious candidate — and that run produces real
/// `UpToDate` rows. Telling its reader "nothing here can be checked" would then be
/// the same kind of false statement in the other direction.
///
/// The count is of items that *exist*, and says nothing about whether the list they
/// came from was ever read. Where it is zero the wording says only that nothing was
/// found to check: "the 0 dependencies here" would turn "we could not look" into a
/// claim about the project, which is the inversion this whole notice exists to
/// prevent. The lockfile notice names the cause.
fn currency_is_unknowable(
    ecosystem: Ecosystem,
    items: &[Item],
    scanned: bool,
    has_fetcher: bool,
) -> Option<String> {
    if ecosystem.has_registry() || has_fetcher {
        return None;
    }
    let name = ecosystem.display_name();
    let count = items.iter().filter(|item| item.is_checkable()).count();
    let plural = if count == 1 { "y" } else { "ies" };
    // With scanning off there is no verdict left at all, and saying "scanned for
    // vulnerabilities only" would name a check that did not run.
    let outcome = if count == 0 {
        "no dependency with a version to check was found here at all".to_owned()
    } else if scanned {
        format!(
            "{count} dependenc{plural} scanned for known vulnerabilities only. A run that \
             reports none is not a run that found them up to date"
        )
    } else {
        format!(
            "with vulnerability scanning off, nothing was established about any of the \
             {count} dependenc{plural} here at all"
        )
    };
    Some(format!(
        "{name} publishes no package registry, so nothing here can be checked for a newer \
         version: {outcome}, and `fix` cannot apply to a {name} project."
    ))
}

/// Why a crate a `[patch]` replaced with local code is not looked up.
const REPLACED: &str = "is replaced by code in this repository, which advisories for the \
                        published version may not describe";

/// The crates a `[patch]` replaced with local code, as far as `Cargo.lock` alone tells: a
/// published crate cannot depend on a path, so one that depends on a package without a source
/// had it put there.
fn replaced_crates(lock: &ResolvedLockfile, ecosystem: Ecosystem) -> HashSet<usize> {
    if ecosystem != Ecosystem::Rust {
        return HashSet::new();
    }
    lock.packages
        .iter()
        .filter(|package| package.source.is_some())
        .flat_map(|package| &package.dependencies)
        .filter_map(|dependency| lock.resolve(dependency))
        .filter(|&i| lock.packages[i].source.is_none())
        .collect()
}

fn unread_licenses(error: &CheckError) -> String {
    format!("some licenses could not be looked up: {error}")
}

/// Whether a lockfile's package has anything to say about it.
fn worth_a_row(result: &CheckResult) -> bool {
    !result.advisories.is_empty() || result.withdrawn.is_some()
}

/// The registry `fetcher` asks about `name`, to report when it did not answer.
fn registry_of(
    fetcher: &Arc<dyn RegistryFetcher>,
    name: &str,
    ecosystem: Ecosystem,
) -> UnreachableRegistry {
    UnreachableRegistry::new(
        ecosystem,
        fetcher.registry_root_for(name).map(str::to_owned),
    )
}

/// Whether the registry that listed `listed` for `name` does not have `version`.
///
/// An error is not an answer: whether it has the version is then not known.
///
/// Asked only where two spellings of one version can be told from two versions: elsewhere
/// a different spelling would be taken for a missing release. NuGet's list has every
/// release, unlisted ones too.
async fn is_missing(
    fetcher: &Arc<dyn RegistryFetcher>,
    listed: &FetchedVersions,
    ecosystem: Ecosystem,
    name: &str,
    version: &str,
) -> Result<bool, FetchError> {
    let told_apart = has_native_rules(ecosystem) || ecosystem == Ecosystem::CSharp;
    if !told_apart || listed.lists(ecosystem, version) {
        return Ok(false);
    }
    let unlisted = crate::retry::with_retry(|| fetcher.has_unlisted(name, version)).await?;
    Ok(!unlisted)
}

/// The verdict for an item nothing was ever going to fetch.
fn unfetchable(item: &Item) -> CheckResult {
    let status = match item.source {
        PackageSource::Git => DependencyStatus::Git,
        // An entry that defers its version elsewhere and found nothing there is
        // a real package on a real registry whose version this run never read.
        // `Local` would say the opposite — that there is no registry for it —
        // which of `spring-boot-starter-web` is simply false, and is the wrong
        // token for a CI consumer to read.
        PackageSource::Inherited => DependencyStatus::Undetermined,
        // Same reasoning, different reason for the version to be missing: a lockfile
        // pin with no version recorded is still a real package on a real host, and
        // `Local` would say there is no host for it.
        PackageSource::Locked => DependencyStatus::Undetermined,
        // A coordinate this manifest could not state is the same shape of
        // ignorance reached through the name instead of the version: nothing was
        // asked, so nothing is known. `Local` would again say the wrong thing —
        // that there is no registry behind the entry, rather than that nothing in
        // this file names the package by a key its ecosystem can answer for (the
        // file never said which package it is, or stated an identity, like a Swift
        // registry pin's `scope.name`, that no query here is keyed by).
        PackageSource::Unidentified => DependencyStatus::Undetermined,
        // A real package whose declared version could not be read from the
        // manifest. Nothing to fetch, and nothing that would justify calling it
        // current.
        PackageSource::Unresolved => DependencyStatus::Undetermined,
        _ => DependencyStatus::Local,
    };
    CheckResult::new(item.clone(), status)
}

/// The verdict for one item in an ecosystem that publishes no registry.
///
/// A path or git dependency reports exactly what it always did — nothing was
/// going to be fetched for it either way. Everything else is
/// [`DependencyStatus::Undetermined`]: currency here is not merely unread but
/// *unknowable*, and both `UpToDate` and `Error` would be claims this run has no
/// basis for. `Local` would be worse still, since these are real published
/// packages that simply have no registry behind them.
fn without_a_registry(item: &Item) -> CheckResult {
    if !item.is_checkable() {
        return unfetchable(item);
    }
    CheckResult::new(item.clone(), DependencyStatus::Undetermined)
}

/// The cache key for a lookup that queried `root`: `base` alone when `root` is
/// `default_root` (or unknown), otherwise `base` scoped by a hash of `root`.
///
/// A checker pointed at a private index or a mirror answers different questions than one
/// pointed at the public registry, and the on-disk cache records only `(key, name)`. With
/// the key naming the ecosystem alone, a run against a mirror wrote entries a later
/// public run read back as its own — and the entry's name guard cannot catch it, because
/// the name matches. Only a non-default root is scoped, so existing entries stay valid.
///
/// `root` is the root queried for *this name*
/// ([`RegistryFetcher::registry_root_for`]), not the fetcher's default: an npm
/// fetcher sends an `@scope` package to the scope's `.npmrc` registry, and keying that
/// answer by the default root would let a later run without the `.npmrc` read a
/// private registry's versions back as public npm's.
fn scoped_cache_key(base: &str, root: Option<&str>, default_root: &str) -> String {
    match root {
        Some(root) if root.trim_end_matches('/') != default_root.trim_end_matches('/') => {
            let mut hasher = DefaultHasher::new();
            root.hash(&mut hasher);
            format!("{base}-{:016x}", hasher.finish())
        }
        _ => base.to_string(),
    }
}

/// The cache key for a lookup of `name` in the ecosystem's own `fetcher`. Several
/// repositories are scoped by all of them in order, since that decides which one answers.
fn default_cache_key(
    fetcher: &Arc<dyn RegistryFetcher>,
    name: &str,
    ecosystem: Ecosystem,
) -> String {
    let repositories = fetcher.repositories();
    if repositories.is_empty() {
        return scoped_cache_key(
            ecosystem.osv_name(),
            fetcher.registry_root_for(name),
            ecosystem.default_registry(),
        );
    }
    let roots: Vec<&str> = repositories.iter().map(Repository::root).collect();
    let mut hasher = DefaultHasher::new();
    roots.hash(&mut hasher);
    format!("{}-{:016x}", ecosystem.osv_name(), hasher.finish())
}

/// Evaluate one parsed item against the fetched version lists, applying the
/// configured pre-release filter before classification.
fn evaluate_item(
    item: &Item,
    fetched: &FetchedMap,
    cache_key: &str,
    ecosystem: Ecosystem,
    python: Option<&Constraint>,
    unstable: UnstableFilter,
) -> CheckResult {
    if !item.is_checkable() {
        return unfetchable(item);
    }
    match fetched.get(&(cache_key.to_owned(), item.name.clone())) {
        Some(Ok(versions)) if versions.versions.is_empty() && item.name == STDLIB => {
            CheckResult::new(item.clone(), DependencyStatus::Undetermined)
        }
        Some(Ok(versions)) => {
            let mut result = CheckResult::from_evaluation(
                item.clone(),
                evaluate_versions(
                    ecosystem,
                    &item.version_constraint,
                    &python.map_or_else(
                        || Cow::Borrowed(&**versions),
                        |python| Cow::Owned(versions.for_python(python)),
                    ),
                    item.locked_version.as_deref(),
                    unstable,
                ),
            );
            result.withdrawn = exact_version(item, ecosystem)
                .or_else(|| {
                    // A NuGet range has a withdrawn best match only where it has no other.
                    let best = result.latest_compatible.clone();
                    best.filter(|_| ecosystem == Ecosystem::CSharp)
                })
                .and_then(|version| versions.withdrawal(ecosystem, &version))
                .map(str::to_owned);
            // Go publishes a new major under a new path, which its own list never shows.
            if item.kind.is_direct()
                && let Some((_, newer)) = versions
                    .tags
                    .get(NEXT_MAJOR)
                    .and_then(|next| next.split_once(' '))
            {
                result.latest_available = Some(newer.to_owned());
                if result.status == DependencyStatus::UpToDate {
                    result.status = DependencyStatus::UpdateAvailable;
                }
            }
            result
        }
        Some(Err(failure)) => {
            CheckResult::errored(item.clone(), failure.message.clone(), failure.origin)
        }
        // No entry at all: the task was never issued, or its result never arrived. No
        // registry answered anything here.
        None => CheckResult::errored(item.clone(), "not fetched", ErrorOrigin::Local),
    }
}

/// Evaluate what a registry lists against a declared `constraint` and the version in use,
/// in the ecosystem's own version dialect. Every frontend compares through this.
///
/// `constraint` is in the manifest's own dialect; `""` (no constraint declared) asks only
/// whether `locked` is behind the newest release. `locked` is the version in use, in the
/// registry's dialect.
///
/// Rust, npm, Python and Go are compared under their own rules. The other ecosystems are
/// translated to semver and back, which is approximate at the edges of each dialect.
#[must_use]
pub fn evaluate_versions(
    ecosystem: Ecosystem,
    constraint: &str,
    fetched: &FetchedVersions,
    locked: Option<&str>,
    unstable: UnstableFilter,
) -> Evaluation {
    let versions = fetched.versions.as_slice();
    if has_native_rules(ecosystem) {
        let offered = Offered {
            versions,
            tags: Some(&fetched.tags),
        };
        return evaluate(ecosystem, constraint, offered, locked, unstable);
    }
    // The current version drives `IncludeIfCurrent` and the flavour filter: the
    // locked version if known, else the declared constraint (its pre-release
    // markers, if any, are detected by substring).
    let current = locked.or(Some(constraint));
    let filtered = unstable.filter(versions, current, ecosystem);
    let filtered = same_flavour_only(&filtered, current, ecosystem);
    let translated = to_semver_versions(&filtered, ecosystem);
    let candidates: Vec<String> = translated
        .iter()
        .map(|(semver, _)| semver.clone())
        .collect();
    // The version in use goes through the same translation as the list it is
    // compared against: `4.12` and `2.0rc1` are not semver as written, and
    // `check_version` would read either as no version at all.
    let locked = locked.map(|v| to_semver(v, ecosystem).unwrap_or_else(|| v.to_owned()));
    // Translation of the constraint happens inside `check_version_for`, which is what
    // keeps a dialect this crate could not read (`[4.0,4.9`, `LATEST`, `!=2.31.0`)
    // apart from a manifest that declared no constraint at all. The first is
    // `Undetermined`; only the second is `*`.
    let eval = check_version_for(constraint, ecosystem, &candidates, locked.as_deref());
    let eval = in_native_versions(eval, &translated, ecosystem);
    if ecosystem == Ecosystem::CSharp && locked.is_none() && eval.latest_compatible.is_none() {
        return in_use_though_withdrawn(constraint, fetched, unstable).unwrap_or(eval);
    }
    eval
}

/// Evaluate a NuGet `constraint` that only withdrawn releases satisfy, by the newest of
/// those. `None` where not even they do.
///
/// NuGet still restores such a release, and a project file has no locked version to say so.
/// Without this, one newer than everything on offer reads as behind it.
fn in_use_though_withdrawn(
    constraint: &str,
    fetched: &FetchedVersions,
    unstable: UnstableFilter,
) -> Option<Evaluation> {
    if fetched.withdrawn.is_empty() {
        return None;
    }
    let nuget = Ecosystem::CSharp;
    let withdrawn = FetchedVersions::new(fetched.withdrawn.keys().cloned().collect());
    let in_use =
        evaluate_versions(nuget, constraint, &withdrawn, None, unstable).latest_compatible?;
    let mut eval = evaluate_versions(nuget, constraint, fetched, Some(&in_use), unstable);
    eval.latest_compatible = Some(in_use);
    Some(eval)
}

/// One registry-native version in semver, or `None` when the ecosystem's
/// translation cannot read it. An ecosystem that publishes semver already is its
/// own translation.
fn to_semver(version: &str, ecosystem: Ecosystem) -> Option<String> {
    match ecosystem {
        Ecosystem::CSharp => dependable_core::semver::nuget::nuget_to_semver(version),
        Ecosystem::Jvm => dependable_core::semver::maven::maven_to_semver(version),
        _ => Some(version.to_owned()),
    }
}

/// Translate registry-native version strings into semver for comparison, keeping
/// each translation paired with the string the registry actually publishes.
///
/// Python (PEP 440), C# (NuGet), and the JVM (Maven) all spell versions in a
/// dialect semver cannot parse, so comparison needs a translation — but the
/// translation is **lossy in the direction that matters for reporting**:
/// `6.4.4.Final`, `5.3.9.RELEASE`, and `9.4.51.v20230217` translate to `6.4.4`,
/// `5.3.9`, and `9.4.51-v.20230217`, and none of those names a published artifact.
/// Reporting the translated string — or splicing it into a manifest with `fix` —
/// hands the user a version that does not exist. So the pairing is carried through
/// evaluation and [`in_native_versions`] puts the native spelling back.
///
/// The result keeps the input order, which is the registry's newest-first order
/// ([`crate::registries::FetchedVersions`]).
fn to_semver_versions(versions: &[String], ecosystem: Ecosystem) -> Vec<(String, String)> {
    versions
        .iter()
        .filter_map(|v| to_semver(v, ecosystem).map(|semver| (semver, v.clone())))
        .collect()
}

/// Restore the registry-native spelling of an evaluation's reported versions.
///
/// `check_version` compares semver and reports semver, so its `latest_compatible`
/// / `latest_available` / `latest_in_major` are translated strings. Each is matched back to the native
/// string it came from by *parsed* semver equality rather than by text, because a
/// version that round-trips through [`semver::Version`] can come back spelled
/// differently from the string that was handed in.
///
/// Several natives can translate to one semver — Maven reads `1.0` and `1.0.0` as
/// the same version, and NuGet drops a fourth segment, so `8.0.32` and `8.0.32.1`
/// are one version to compare and two artifacts to name. Which of them is reported,
/// written by `fix`, and sent to OSV is decided by comparing them, **never** by
/// their position in the list: see [`native_for`]. A translated version with no
/// surviving native (which nothing produces today) is left as it was rather than
/// dropped.
fn in_native_versions(
    mut eval: Evaluation,
    translated: &[(String, String)],
    ecosystem: Ecosystem,
) -> Evaluation {
    eval.latest_compatible = eval
        .latest_compatible
        .map(|v| native_for(&v, translated, ecosystem).unwrap_or(v));
    eval.latest_available = eval
        .latest_available
        .map(|v| native_for(&v, translated, ecosystem).unwrap_or(v));
    eval.latest_in_major = eval
        .latest_in_major
        .map(|v| native_for(&v, translated, ecosystem).unwrap_or(v));
    eval
}

/// The native string whose translation is `semver`, or `None` when none matches.
///
/// Several natives can translate alike, and this picks the newest of them by
/// **comparing** them rather than by taking the one the list happens to end with.
/// The list position carries no information to take:
///
/// - NuGet appends remote registration pages in the order their fetches complete.
///   `AWSSDK.Core` has 24 remote pages and its `4.0.7` group straddles a boundary,
///   so a positional answer reports `4.0.7.1` as the newest whenever the later page
///   lands first — the stale-revision defect this whole pairing exists to fix.
///
/// The natives in one group differ by exactly what the translation discarded, so
/// that is what decides: [`discarded_precision`] ranks a NuGet revision segment, and
/// the native string breaks what remains, so
/// the comparison is **total** and one answer comes out of any input order.
fn native_for(
    semver: &str,
    translated: &[(String, String)],
    ecosystem: Ecosystem,
) -> Option<String> {
    let wanted = SemverVersion::parse(semver).ok()?;
    translated
        .iter()
        .filter(|(candidate, _)| {
            SemverVersion::parse(candidate).is_ok_and(|parsed| parsed == wanted)
        })
        .max_by(|(_, a), (_, b)| {
            discarded_precision(a, ecosystem)
                .cmp(&discarded_precision(b, ecosystem))
                .then_with(|| a.cmp(b))
        })
        .map(|(_, native)| native.clone())
}

/// What [`to_semver_versions`]'s translation discarded from a native version, as a
/// comparison key — the only thing that separates two natives translating alike.
///
/// Maven is absent on purpose: its translation drops only its release aliases and
/// its separators, and Maven's own order reads `1.0`, `1.0.0`, and `1.0.0.Final` as
/// one and the same version, so there is nothing left to rank and the tie falls to
/// the native string. Every other ecosystem publishes semver already, so its
/// natives are their own translations and no two of them can collide.
fn discarded_precision(native: &str, ecosystem: Ecosystem) -> Vec<u64> {
    match ecosystem {
        Ecosystem::CSharp => dependable_core::semver::nuget::discarded_precision(native),
        _ => Vec::new(),
    }
}

/// Drop the candidates that are a *different build* of a release rather than a
/// different release.
///
/// A flavour is a build variant published under the same version number —
/// `com.google.guava:guava` ships `32.1.3-android` beside `32.1.3-jre` — and it is
/// not a version at all: it selects which artifact, not which release. Maven's own
/// order compares the numbers first, so `33.7.1-jre` outranks `32.1.3-android` and
/// an Android project offered "the latest version" is quietly moved onto the JRE
/// jar, which is the classic desugaring break.
///
/// Which words are flavours is
/// [`partitioning_flavours`](dependable_core::semver::maven::partitioning_flavours)'s
/// answer, read off the published list, and **not** "every trailing word that is
/// not one of Maven's qualifiers". That weaker rule hides releases rather than variants, in two ways
/// this filter must not reproduce:
///
/// - Guava is unflavoured through `23.0` and flavoured from `23.1` on. Keeping only
///   the current version's flavour reduces a project declaring `23.0` to the
///   unflavoured versions — which exist, so no fallback fires — and reports an
///   eight-year-old release as up to date.
/// - `0.7.0-incubating` is a release channel, not a variant. An Apache project
///   graduates to a plain `0.8.0`, which the same filter would hide.
///
/// So the filter runs only when the current version's own word is one the registry
/// really does publish parallel builds under, and it drops only the *competing*
/// flavours — a word that partitions nothing stays a candidate. That keeps the
/// Android project off the JRE jar without any list being narrowed to nothing.
fn same_flavour_only(
    versions: &[String],
    current: Option<&str>,
    ecosystem: Ecosystem,
) -> Vec<String> {
    if ecosystem != Ecosystem::Jvm {
        return versions.to_vec();
    }
    use dependable_core::semver::maven::{flavour, partitioning_flavours};
    // No declared flavour is no flavour to restrict to: every candidate stays.
    let Some(wanted) = current.and_then(flavour) else {
        return versions.to_vec();
    };
    let partitioning = partitioning_flavours(versions.iter().map(String::as_str));
    if !partitioning.contains(&wanted) {
        return versions.to_vec();
    }
    // `wanted` partitions the list, so at least one candidate carries it and this
    // can never filter to nothing.
    versions
        .iter()
        .filter(|v| flavour(v).is_none_or(|f| f == wanted || !partitioning.contains(&f)))
        .cloned()
        .collect()
}

/// The OSV query for one result, or `None` if there is nothing to ask about.
///
/// The version is the locked one if the lockfile resolved it, else the one the
/// manifest pins, exactly as it is spelled there, else the best version satisfying the
/// constraint — which is what an unlocked project would actually install. Shared by the
/// batch scan and the advisory-enrichment pass so the two produce identical cache keys,
/// and so the advisories describe the exact version that was flagged.
fn osv_queries_for(result: &CheckResult, ecosystem: Ecosystem) -> Vec<OsvQuery> {
    if !result.item.is_checkable() {
        return Vec::new();
    }
    // A registry failure used to exclude the dependency from the scan entirely. But OSV
    // needs no registry data — only a name and a version — and the lockfile already
    // supplied one before any fetch happened. Skipping it meant a rate-limited package
    // was not merely unresolved but *unaudited*, which is the more expensive half.
    //
    // `latest_compatible` is not a fallback here: on an errored fetch there is no version
    // list behind it, so only a locked version is trustworthy.
    //
    // A Maven snapshot is not exact, and what is known about it is still worth reporting.
    let exact = exact_version(&result.item, ecosystem)
        .or_else(|| exact_pin(&result.item.version_constraint, ecosystem).map(str::to_owned));
    let version = if matches!(result.status, DependencyStatus::Error(_)) {
        exact
    } else {
        exact.or_else(|| result.latest_compatible.clone())
    };
    let Some(version) = version else {
        return Vec::new();
    };
    let query = |name: String| OsvQuery {
        ecosystem,
        name,
        version: version.clone(),
    };
    let name = result.item.name.clone();
    // Swift is the one ecosystem whose OSV key is a repository URL rather than a
    // registry name. OSV matches those byte for byte while a git forge treats the
    // path case-insensitively, so the same repository arrives under whichever
    // spelling someone pasted into `Package.swift`, and a mismatch is silent — a
    // vulnerable package simply reports clean. Asking the all-lowercase spelling
    // too costs one batch entry, only for a name that is not already lowercase,
    // and can add only a true match: OSV answers about the package it was asked
    // about or not at all. Every other ecosystem asks exactly one question, as
    // before.
    let extra = match ecosystem {
        Ecosystem::Swift => swift_package_name_variants(&name),
        _ => Vec::new(),
    };
    std::iter::once(query(name))
        .chain(extra.into_iter().map(query))
        .collect()
}

/// Whether a project asks for `package` itself.
fn direct(lock: &ResolvedLockfile, package: usize) -> bool {
    lock.importers
        .iter()
        .any(|importer| importer.dependencies.iter().any(|(_, to)| *to == package))
}

/// Look every result up and record the advisories that apply. Returns, by index, why an
/// answer cannot be relied on.
///
/// # Errors
/// A [`FetchError`] when the lookup did not complete, in which case nothing is recorded.
async fn scan_vulnerabilities(
    osv: &OsvClient,
    ecosystem: Ecosystem,
    results: &mut [CheckResult],
    withheld: &HashSet<usize>,
) -> Result<HashMap<usize, (GapKind, String)>, FetchError> {
    let mut queries = Vec::new();
    let mut index_for = Vec::new();
    for (i, result) in results.iter().enumerate() {
        if withheld.contains(&i) {
            continue;
        }
        for query in osv_queries_for(result, ecosystem) {
            queries.push(query);
            index_for.push(i);
        }
    }
    let mut problems = HashMap::new();
    for (answer, &i) in osv.check(&queries).await?.into_iter().zip(&index_for) {
        if let Some(problem) = answer.problem {
            problems.insert(i, problem);
        }
        let result = &mut results[i];
        for advisory in answer.advisories {
            // One result may have been asked about under two spellings of its name.
            if result.advisories.iter().any(|held| held.id == advisory.id) {
                continue;
            }
            if advisory.category.is_vulnerable() {
                result.current_vulnerabilities.push(advisory.id.clone());
                result.status = DependencyStatus::Vulnerable;
                // Established from the lockfile even where the registry fetch failed.
                result.error_origin = ErrorOrigin::None;
            }
            result.advisories.push(advisory);
        }
    }
    Ok(problems)
}

/// Look up the versions each result could be upgraded to, filling in
/// [`CheckResult::upgrade_vulnerabilities`]. The upgrades of what is `maybe_private` are
/// public versions that are not asked about, so they are left out of the map: not known.
///
/// # Errors
/// A [`FetchError`] when the lookup did not complete, which leaves every map empty.
async fn vet_upgrades(
    osv: &OsvClient,
    ecosystem: Ecosystem,
    results: &mut [CheckResult],
    withheld: &HashSet<usize>,
    maybe_private: &HashSet<usize>,
) -> Result<(), FetchError> {
    let mut queries = Vec::new();
    let mut index_for = Vec::new();
    for (i, result) in results.iter_mut().enumerate() {
        let mut known = HashMap::new();
        let offered = [&result.latest_compatible, &result.latest_available];
        for version in offered.into_iter().flatten() {
            if maybe_private.contains(&i) {
                continue;
            }
            if withheld.contains(&i) {
                // No advisory describes it, and its name may be private.
                known.insert(version.clone(), Vec::new());
            } else {
                queries.push(OsvQuery {
                    ecosystem,
                    name: result.item.name.clone(),
                    version: version.clone(),
                });
                index_for.push(i);
            }
        }
        result.upgrade_vulnerabilities = Some(known);
    }
    let answers = osv.check(&queries).await?;
    for ((answer, query), &i) in answers.into_iter().zip(queries).zip(&index_for) {
        let found: Vec<String> = answer
            .advisories
            .into_iter()
            .filter(|advisory| advisory.category.is_vulnerable())
            .map(|advisory| advisory.id)
            .collect();
        if (answer.problem.is_none() || !found.is_empty())
            && let Some(known) = &mut results[i].upgrade_vulnerabilities
        {
            known.insert(query.version, found);
        }
    }
    Ok(())
}

/// Builder for [`Checker`]. Defaults target the public crates.io index with OSV
/// scanning enabled.
#[must_use]
pub struct CheckerBuilder {
    client: Option<reqwest::Client>,
    rust_registry: String,
    rust_auth: Option<String>,
    /// Alternate Rust registries: `(alias, sparse index URL, optional token)`.
    rust_alt_registries: Vec<(String, String, Option<String>)>,
    extra_registries: Vec<(Ecosystem, Arc<dyn RegistryFetcher>)>,
    jsr: Option<Arc<dyn RegistryFetcher>>,
    registryless: Vec<Ecosystem>,
    vulnerabilities: bool,
    licenses: bool,
    vet_upgrades: bool,
    osv_url: String,
    snapshot: Option<Snapshot>,
    concurrency: usize,
    read_lockfiles: bool,
    unstable: UnstableFilter,
    /// `None` until a caller says either way; see [`CheckerBuilder::disk_cache`].
    disk_cache: Option<bool>,
    disk_cache_dir: Option<PathBuf>,
    progress: Option<ProgressSink>,
}

impl Default for CheckerBuilder {
    fn default() -> Self {
        Self {
            client: None,
            rust_registry: Ecosystem::Rust.default_registry().to_string(),
            rust_auth: None,
            rust_alt_registries: Vec::new(),
            extra_registries: Vec::new(),
            jsr: None,
            registryless: Vec::new(),
            vulnerabilities: true,
            licenses: false,
            vet_upgrades: false,
            osv_url: DEFAULT_OSV_BATCH_URL.to_string(),
            snapshot: None,
            concurrency: DEFAULT_CONCURRENCY,
            read_lockfiles: true,
            unstable: UnstableFilter::default(),
            disk_cache: None,
            disk_cache_dir: None,
            progress: None,
        }
    }
}

impl CheckerBuilder {
    /// Reuse an existing HTTP client (to share a connection pool). If unset, one
    /// is built on [`CheckerBuilder::build`].
    pub fn http_client(mut self, client: reqwest::Client) -> Self {
        self.client = Some(client);
        self
    }

    /// Configure the Rust/crates.io sparse index and an optional auth token.
    /// Defaults to `https://index.crates.io` with no auth.
    pub fn rust_registry(mut self, index_url: impl Into<String>, auth: Option<String>) -> Self {
        self.rust_registry = index_url.into();
        self.rust_auth = auth;
        self
    }

    /// Register an alternate Rust registry: an `alias` (matched against a
    /// dependency's `registry = "<alias>"`), its sparse `index_url`, and an
    /// optional `auth` token sent verbatim as `Authorization: <token>`. Call once
    /// per registry; the CLI resolves these from `$CARGO_HOME/config.toml` +
    /// `credentials.toml`. A `sparse+` URL prefix is accepted and stripped.
    pub fn rust_alt_registry(
        mut self,
        alias: impl Into<String>,
        index_url: impl Into<String>,
        auth: Option<String>,
    ) -> Self {
        self.rust_alt_registries
            .push((alias.into(), index_url.into(), auth));
        self
    }

    /// Register (or override) the fetcher for an ecosystem. This is the
    /// forward-compatible extension point for npm, PyPI, Go, and others.
    pub fn registry(mut self, ecosystem: Ecosystem, fetcher: Arc<dyn RegistryFetcher>) -> Self {
        self.extra_registries.push((ecosystem, fetcher));
        self
    }

    /// Check an ecosystem that publishes no registry, and so has no fetcher to
    /// register.
    ///
    /// For every other ecosystem [`CheckerBuilder::registry`] *is* the switch: a
    /// `Checker` with no fetcher for one skips its manifests with
    /// [`CheckError::UnsupportedEcosystem`]. An ecosystem with nothing to register
    /// would otherwise have no off switch at all, and declining it has to stay
    /// possible — the answers it gives are shaped differently from every other
    /// ecosystem's, reporting *vulnerable* but never *outdated*.
    ///
    /// Off by default, exactly as every non-Rust ecosystem is. Passing an ecosystem
    /// for which [`Ecosystem::has_registry`] is `true` does nothing: that ecosystem
    /// is enabled by registering its fetcher.
    pub fn registryless(mut self, ecosystem: Ecosystem) -> Self {
        self.registryless.push(ecosystem);
        self
    }

    /// Register the JSR fetcher used for Deno `jsr:` dependencies. JSR is a
    /// sub-registry of the npm ecosystem: items with [`PackageSource::Jsr`] route
    /// here instead of to the npm fetcher.
    pub fn jsr_registry(mut self, fetcher: Arc<dyn RegistryFetcher>) -> Self {
        self.jsr = Some(fetcher);
        self
    }

    /// Enable or disable OSV vulnerability scanning (default: enabled).
    pub fn vulnerabilities(mut self, enabled: bool) -> Self {
        self.vulnerabilities = enabled;
        self
    }

    /// Answer vulnerability questions from `snapshot` instead of OSV. No advisory request
    /// is made, and a package the snapshot does not cover is a gap.
    pub fn advisory_snapshot(mut self, snapshot: Snapshot) -> Self {
        self.snapshot = Some(snapshot);
        self
    }

    /// Collect each dependency's registry-declared license (default: false).
    ///
    /// Off by default because it is not free: at least one more request for each distinct
    /// package, and [`Checker::check_lockfile`] asks about everything a lockfile installs.
    /// Turn it on when something is going to *use* the license — a
    /// `[policy] allowed_licenses` gate, or a report that shows it. See
    /// [`Checker::attach_licenses`].
    pub fn licenses(mut self, enabled: bool) -> Self {
        self.licenses = enabled;
        self
    }

    /// Also look up the versions each dependency could be upgraded to (default: false),
    /// filling in [`CheckResult::upgrade_vulnerabilities`]. For a caller that will write
    /// or recommend one of them.
    pub fn vet_upgrades(mut self, enabled: bool) -> Self {
        self.vet_upgrades = enabled;
        self
    }

    /// Override the OSV batch endpoint (default: `api.osv.dev`).
    pub fn osv_url(mut self, url: impl Into<String>) -> Self {
        self.osv_url = url.into();
        self
    }

    /// Maximum concurrent registry fetches (default: 20, clamped to at least 1).
    pub fn concurrency(mut self, n: usize) -> Self {
        self.concurrency = n.max(1);
        self
    }

    /// Whether [`Checker::check_path`] reads an **annotating** sibling lockfile
    /// (default: true).
    ///
    /// A lockfile that *is* the dependency list rather than an annotation on one —
    /// SwiftPM's `Package.resolved`, see [`LockfileKind::is_dependency_source`] —
    /// is read regardless: switching it off would report the project as depending
    /// on nothing rather than as having no locked versions.
    ///
    /// One that is not read is a [`GapKind::PartialTree`] naming it.
    pub fn read_lockfiles(mut self, enabled: bool) -> Self {
        self.read_lockfiles = enabled;
        self
    }

    /// How to treat pre-release versions (default: [`UnstableFilter::Exclude`]).
    pub fn unstable(mut self, filter: UnstableFilter) -> Self {
        self.unstable = filter;
        self
    }

    /// Turn the persistent on-disk registry cache on or off explicitly (default: off
    /// unless [`CheckerBuilder::disk_cache_dir`] names a directory). An explicit choice
    /// always wins, whatever order the builder is called in. Maps to `--no-cache`.
    ///
    /// When on, registry version lists are cached with a short TTL so repeat and CI runs
    /// avoid re-fetching — under the directory [`CheckerBuilder::disk_cache_dir`] named,
    /// or, when `true` is passed with no directory named, under the OS cache directory.
    ///
    /// Unset, the cache is on only when [`CheckerBuilder::disk_cache_dir`] named a
    /// directory. It used to default to on *with the shared OS cache directory*, so
    /// merely constructing a checker gave it write access to a location every other run
    /// on the machine reads — a side effect no library consumer asked for, and the one
    /// that let this repository's own test suite write fabricated version lists into the
    /// developer's real cache, where later runs read them back as registry truth.
    pub fn disk_cache(mut self, enabled: bool) -> Self {
        self.disk_cache = Some(enabled);
        self
    }

    /// Use `dir` as the on-disk cache directory, and — absent an explicit
    /// [`CheckerBuilder::disk_cache`] — enable the cache.
    ///
    /// Naming a directory is itself an opt-in: a caller that chose an isolated location
    /// means to use it. An explicit `disk_cache(false)` still wins.
    pub fn disk_cache_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.disk_cache_dir = Some(dir.into());
        self
    }

    /// Register a progress sink. Both check methods emit through it; external
    /// callers that don't need progress can ignore this.
    pub fn on_progress(mut self, sink: Arc<dyn Fn(ProgressEvent) + Send + Sync>) -> Self {
        self.progress = Some(sink);
        self
    }

    /// Build the checker.
    ///
    /// # Errors
    /// Returns [`CheckError::Fetch`] if an HTTP client must be constructed and TLS
    /// initialization fails.
    pub fn build(self) -> Result<Checker, CheckError> {
        let client = match self.client {
            Some(c) => c,
            None => build_client().map_err(FetchError::from)?,
        };

        let mut registries: HashMap<Ecosystem, Arc<dyn RegistryFetcher>> = HashMap::new();
        registries.insert(
            Ecosystem::Rust,
            Arc::new(CratesIoFetcher::with_registry(
                client.clone(),
                self.rust_registry,
                self.rust_auth,
            )),
        );
        for (ecosystem, fetcher) in self.extra_registries {
            registries.insert(ecosystem, fetcher);
        }

        // Alternate Rust registries, each a crates.io-protocol fetcher against its
        // own sparse index + token, keyed by the alias dependencies reference.
        let mut rust_registries: HashMap<String, Arc<dyn RegistryFetcher>> = HashMap::new();
        for (alias, index_url, auth) in self.rust_alt_registries {
            rust_registries.insert(
                alias,
                Arc::new(CratesIoFetcher::with_registry(
                    client.clone(),
                    index_url,
                    auth,
                )),
            );
        }

        // Resolve the disk cache: enabled + a usable directory (explicit override
        // or the OS default). If no directory resolves, the disk cache is simply off.
        // An explicit choice wins; otherwise the cache is on only when a directory was
        // named. Nothing falls back to the shared OS cache root without being asked.
        let enabled = self.disk_cache.unwrap_or(self.disk_cache_dir.is_some());
        let cache_dir = enabled
            .then(|| self.disk_cache_dir.or_else(DiskCache::default_root))
            .flatten();
        let osv = self.vulnerabilities.then(|| {
            Arc::new(match (self.snapshot, &cache_dir) {
                (Some(snapshot), _) => OsvClient::replay(snapshot),
                (None, None) => OsvClient::with_url(client.clone(), self.osv_url),
                (None, Some(dir)) => OsvClient::with_url(client.clone(), self.osv_url)
                    .with_disk_cache(dir.join("osv")),
            })
        });
        let disk_cache = cache_dir.map(|dir| Arc::new(DiskCache::new(dir, DISK_CACHE_TTL)));

        Ok(Checker {
            registries,
            rust_registries,
            jsr: self.jsr,
            registryless: self.registryless.into_iter().collect(),
            osv,
            licenses: self.licenses,
            vet_upgrades: self.vet_upgrades,
            concurrency: self.concurrency,
            read_lockfiles: self.read_lockfiles,
            unstable: self.unstable,
            versions_cache: versions_cache(),
            flights: Cache::new(100_000),
            slots: Arc::new(tokio::sync::Semaphore::new(self.concurrency.max(1))),
            metadata_cache: metadata_cache(),
            license_cache: Cache::builder()
                .time_to_live(LICENSE_CACHE_TTL)
                .max_capacity(100_000)
                .build(),
            workspace_cache: workspace_cache(),
            lock_cache: LockCache::default(),
            disk_cache,
            progress: self.progress,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_build_requirement_is_named_once() {
        let kind = ManifestKind::PyprojectToml;
        let manifest =
            "[build-system]\nrequires = [\"numpy<2\", \"cython\", \"NumPy>=2\", \"numpy\"]\n";
        let items = parse(kind, manifest).unwrap().items;
        let why = unlisted_build_tree(kind, manifest, &items, "uv.lock").unwrap();
        assert!(why.ends_with(": `numpy`, `cython`"), "{why}");
    }

    /// Every ecosystem's default fetcher has to scope its cache key when it is pointed
    /// somewhere other than the public registry.
    ///
    /// The on-disk cache records only `(key, name)`, so a fetcher that reports no
    /// registry root writes a mirror's version list under the public registry's key and
    /// a later default run reads it back as its own — the name guard cannot catch it,
    /// because the name matches. `MavenCentralFetcher` landed after the scoping did and
    /// was the one impl that never got `registry_root`, so a `[jvm] registry` mirror's
    /// answers were cached as Maven Central's. Driving all nine here means the tenth
    /// implementation cannot repeat it.
    #[test]
    fn every_default_fetcher_scopes_a_non_default_registry() {
        use crate::registries::{
            CratesIoFetcher, GoProxyFetcher, HexFetcher, MavenCentralFetcher, NpmFetcher,
            NuGetFetcher, PackagistFetcher, PubDevFetcher, PyPiFetcher,
        };

        const MIRROR: &str = "https://nexus.corp.example/repository/proxy";
        let client = reqwest::Client::new();
        let mirrors: Vec<(Ecosystem, Arc<dyn RegistryFetcher>)> = vec![
            (
                Ecosystem::Rust,
                Arc::new(CratesIoFetcher::with_registry(client.clone(), MIRROR, None)),
            ),
            (
                Ecosystem::Go,
                Arc::new(GoProxyFetcher::with_proxy(client.clone(), MIRROR)),
            ),
            (
                Ecosystem::Npm,
                Arc::new(NpmFetcher::with_registry(client.clone(), MIRROR)),
            ),
            (
                Ecosystem::Python,
                Arc::new(PyPiFetcher::with_registry(client.clone(), MIRROR)),
            ),
            (
                Ecosystem::Php,
                Arc::new(PackagistFetcher::with_registry(client.clone(), MIRROR)),
            ),
            (
                Ecosystem::Dart,
                Arc::new(PubDevFetcher::with_registry(client.clone(), MIRROR)),
            ),
            (
                Ecosystem::CSharp,
                Arc::new(NuGetFetcher::with_registry(client.clone(), MIRROR)),
            ),
            (
                Ecosystem::Elixir,
                Arc::new(HexFetcher::with_registry(client.clone(), MIRROR)),
            ),
            (
                Ecosystem::Jvm,
                Arc::new(MavenCentralFetcher::with_registry(client.clone(), MIRROR)),
            ),
        ];
        for (ecosystem, fetcher) in &mirrors {
            assert_ne!(
                scoped_cache_key(
                    ecosystem.osv_name(),
                    fetcher.registry_root(),
                    ecosystem.default_registry()
                ),
                ecosystem.osv_name(),
                "{ecosystem:?} caches a mirror's answers under the public registry's key"
            );
        }

        // The default registry keeps the bare key, so existing cache entries stay valid.
        let defaults: Vec<(Ecosystem, Arc<dyn RegistryFetcher>)> = vec![
            (
                Ecosystem::Rust,
                Arc::new(CratesIoFetcher::new(client.clone())),
            ),
            (Ecosystem::Go, Arc::new(GoProxyFetcher::new(client.clone()))),
            (Ecosystem::Npm, Arc::new(NpmFetcher::new(client.clone()))),
            (
                Ecosystem::Python,
                Arc::new(PyPiFetcher::new(client.clone())),
            ),
            (
                Ecosystem::Php,
                Arc::new(PackagistFetcher::new(client.clone())),
            ),
            (
                Ecosystem::Dart,
                Arc::new(PubDevFetcher::new(client.clone())),
            ),
            (
                Ecosystem::CSharp,
                Arc::new(NuGetFetcher::new(client.clone())),
            ),
            (Ecosystem::Elixir, Arc::new(HexFetcher::new(client.clone()))),
            (
                Ecosystem::Jvm,
                Arc::new(MavenCentralFetcher::new(client.clone())),
            ),
        ];
        for (ecosystem, fetcher) in &defaults {
            assert_eq!(
                scoped_cache_key(
                    ecosystem.osv_name(),
                    fetcher.registry_root(),
                    ecosystem.default_registry()
                ),
                ecosystem.osv_name(),
                "{ecosystem:?} rescoped its own default registry"
            );
        }
    }
    use dependable_core::parse;

    /// The single item declared by `manifest`. Built through the parser because
    /// `Item` is `#[non_exhaustive]` and cannot be written out from this crate.
    fn item(manifest: &str) -> Item {
        parse(ManifestKind::CargoToml, manifest)
            .expect("fixture should parse")
            .items
            .into_iter()
            .next()
            .expect("fixture should declare a dependency")
    }

    fn registry_item() -> Item {
        item("[dependencies]\ntime = \"0.2.7\"\n")
    }

    /// A `Package.resolved` v2 pin set, the only record of a Swift project's
    /// dependencies.
    const PACKAGE_RESOLVED: &str = r#"{
  "pins" : [
    {
      "identity" : "swift-nio",
      "kind" : "remoteSourceControl",
      "location" : "https://github.com/apple/swift-nio.git",
      "state" : { "revision" : "635b25", "version" : "2.65.0" }
    },
    {
      "identity" : "helpers",
      "kind" : "fileSystem",
      "location" : "/Users/me/helpers",
      "state" : { }
    }
  ],
  "version" : 2
}"#;

    /// A checker wired the way the CLI wires one when an ecosystem is switched off
    /// in config: no fetcher for it, and no network reachable if one were tried.
    fn offline_checker() -> Checker {
        Checker::builder()
            .rust_registry("http://127.0.0.1:1".to_string(), None)
            .registryless(Ecosystem::Swift)
            .vulnerabilities(false)
            .disk_cache(false)
            .build()
            .expect("a checker builds without a network")
    }

    /// The feature this whole ecosystem rests on. Before `has_registry`, a manifest
    /// whose ecosystem had no registered fetcher was dropped with
    /// `UnsupportedEcosystem` *before* the OSV scan — so a registry-less ecosystem
    /// was not degraded, it was absent.
    #[tokio::test]
    async fn an_ecosystem_with_no_registry_is_checked_rather_than_skipped() {
        let check = offline_checker()
            .check_manifest(ManifestKind::PackageSwift, "", Some(PACKAGE_RESOLVED))
            .await
            .expect("a registry-less ecosystem is not an unsupported one");

        assert_eq!(check.ecosystem, Ecosystem::Swift);
        let names: Vec<&str> = check.results.iter().map(|r| r.item.name.as_str()).collect();
        assert_eq!(
            names,
            ["github.com/apple/swift-nio", "helpers"],
            "the pin set is the dependency list; `Package.swift` supplied none"
        );

        let nio = &check.results[0];
        assert_eq!(
            nio.status,
            DependencyStatus::Undetermined,
            "no registry exists to compare against, so no currency claim is made"
        );
        assert_eq!(nio.item.locked_version.as_deref(), Some("2.65.0"));
        assert_eq!(
            nio.latest_available, None,
            "nothing was fetched, so nothing is offered as newer"
        );
        // A local package reports what it always did — nothing was going to be
        // fetched for it in any ecosystem.
        assert_eq!(check.results[1].status, DependencyStatus::Local);
    }

    /// A member whose kind is not its root's, the way a JavaScript member's will be:
    /// its candidates are read by kinds other than its own. Cargo is the only kind that
    /// recognises a root today, so it stands in for the root kind that does.
    const HETEROGENEOUS: WorkspaceRoots = WorkspaceRoots::new(
        &[
            ("pnpm-workspace.yaml", ManifestKind::PnpmWorkspaceYaml),
            ("Cargo.toml", ManifestKind::CargoToml),
        ],
        false,
    );

    #[test]
    fn one_alias_for_two_registries_is_two_cache_entries() {
        let key = |url: &str| {
            let checker = Checker::builder()
                .rust_alt_registry("internal", url, None)
                .build()
                .unwrap();
            let mut item = registry_item();
            item.registry = Some("internal".to_owned());
            let default = checker.registries[&Ecosystem::Rust].clone();
            checker.route_item(&item, &default, Ecosystem::Rust).1
        };
        assert_ne!(
            key("https://a.example/index/"),
            key("https://b.example/index/")
        );
        assert_eq!(
            key("https://a.example/index/"),
            key("https://a.example/index/")
        );
    }

    /// A workspace root with one member of each kind below it, and the paths of both.
    fn mixed_workspace(dir: &Path) -> (PathBuf, PathBuf) {
        let root = dir.canonicalize().expect("canonical");
        std::fs::write(
            root.join("Cargo.toml"),
            "[workspace]\nmembers = [\"app\"]\n\n[workspace.dependencies]\nserde = \"1.0.200\"\n",
        )
        .unwrap();
        std::fs::create_dir_all(root.join("app")).unwrap();
        std::fs::create_dir_all(root.join("web")).unwrap();
        let app = root.join("app/Cargo.toml");
        let web = root.join("web/package.json");
        std::fs::write(&app, "[package]\nname = \"app\"\n").unwrap();
        std::fs::write(&web, "{\"name\": \"web\"}").unwrap();
        (app, web)
    }

    /// The cache is keyed on the kind the root was *parsed as*, not the kind of the
    /// member that went looking: two members of different kinds governed by one root
    /// share one entry. Keying on the member's kind would parse that root once per
    /// member kind, and file each parse under a kind that never read it.
    #[tokio::test]
    async fn members_of_two_kinds_share_the_entry_for_their_root() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (app, web) = mixed_workspace(dir.path());
        let checker = offline_checker();

        let (root, from_web) = checker
            .workspace_source_under(&web, ManifestKind::PackageJson, HETEROGENEOUS, "{}")
            .await
            .expect("the web member's root");
        let (same_root, from_app) = checker
            .workspace_source(&app, ManifestKind::CargoToml, "[package]\nname = \"app\"\n")
            .await
            .expect("the app member's root");

        assert_eq!(root, same_root);
        assert_eq!(from_web.len(), 1, "{from_web:?}");
        assert_eq!(from_web[0].name, "serde");
        assert!(
            Arc::ptr_eq(&from_web, &from_app),
            "the second member was served the first's parse"
        );
        checker.workspace_cache.run_pending_tasks().await;
        assert_eq!(checker.workspace_cache.entry_count(), 1);
        assert!(
            checker
                .workspace_cache
                .contains_key(&(root.clone(), ManifestKind::CargoToml))
        );
        assert!(
            !checker
                .workspace_cache
                .contains_key(&(root, ManifestKind::PackageJson))
        );
    }

    /// The other half of the key: one path read by two kinds is two entries. Another
    /// kind's reading of the root — here one that declares nothing, which is what a
    /// `PackageJson` parse of TOML answers — must not be served to a member whose root
    /// is that path parsed as `CargoToml`. A key on the path alone would hand it back,
    /// and which answer won would depend on which member was checked first.
    #[tokio::test]
    async fn one_path_read_by_two_kinds_is_two_entries() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (app, web) = mixed_workspace(dir.path());
        let checker = offline_checker();
        // The walk's own spelling of the root, which is what the cache is keyed on.
        let (root, _, _) = crate::discover::nearest_workspace_root(&app, ManifestKind::CargoToml)
            .expect("the root");
        checker
            .workspace_cache
            .insert(
                (root.clone(), ManifestKind::PackageJson),
                Arc::new(Vec::new()),
            )
            .await;

        let (found, declarations) = checker
            .workspace_source_under(&web, ManifestKind::PackageJson, HETEROGENEOUS, "{}")
            .await
            .expect("the root");

        assert_eq!(found, root);
        assert_eq!(declarations.len(), 1, "{declarations:?}");
        assert_eq!(declarations[0].name, "serde");
    }

    /// `--no-lock-file` suppresses locked-version *annotations*. A
    /// `Package.resolved` is not one — it is the whole dependency list a Swift
    /// project has — so honouring the switch there did not withhold a column, it
    /// handed the OSV scan an empty item list and reported a project with a
    /// vulnerable pin as clean.
    #[tokio::test]
    async fn lockfiles_off_still_reads_the_lockfile_that_is_the_dependency_list() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("Package.swift"), "// a program\n").unwrap();
        std::fs::write(dir.path().join("Package.resolved"), PACKAGE_RESOLVED).unwrap();

        let checker = Checker::builder()
            .rust_registry("http://127.0.0.1:1".to_string(), None)
            .registryless(Ecosystem::Swift)
            .vulnerabilities(false)
            .disk_cache(false)
            .read_lockfiles(false)
            .build()
            .expect("a checker builds without a network");

        let check = checker
            .check_path(dir.path().join("Package.swift"))
            .await
            .expect("checked");
        let names: Vec<&str> = check.results.iter().map(|r| r.item.name.as_str()).collect();
        assert_eq!(
            names,
            ["github.com/apple/swift-nio", "helpers"],
            "with the list suppressed there is nothing to scan and nothing to report"
        );
    }

    /// The other half of the same switch: a lockfile that only *annotates* a list
    /// the manifest already produced must still be ignored. Reading a dependency
    /// source regardless must not become reading everything regardless.
    #[tokio::test]
    async fn lockfiles_off_still_suppresses_an_annotating_lockfile() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"sample\"\n\n[dependencies]\ntime = \"0.2.7\"\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("Cargo.lock"),
            "[[package]]\nname = \"sample\"\nversion = \"0.1.0\"\ndependencies = [\"time\"]\n\n[[package]]\nname = \"time\"\nversion = \"0.2.7\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
        )
        .unwrap();

        async fn locked(manifest: &std::path::Path, read_lockfiles: bool) -> Option<String> {
            let checker = Checker::builder()
                .rust_registry("http://127.0.0.1:1".to_string(), None)
                .vulnerabilities(false)
                .disk_cache(false)
                .read_lockfiles(read_lockfiles)
                .build()
                .expect("a checker builds without a network");
            checker
                .check_path(manifest)
                .await
                .expect("checked")
                .results
                .first()
                .and_then(|r| r.item.locked_version.clone())
        }

        let manifest = dir.path().join("Cargo.toml");
        assert_eq!(
            locked(&manifest, true).await.as_deref(),
            Some("0.2.7"),
            "the fixture must have an annotation to suppress"
        );
        assert_eq!(
            locked(&manifest, false).await,
            None,
            "`--no-lock-file` must still drop an annotating lockfile"
        );
    }

    /// The discriminator. `has_registry()` is true for every ecosystem but Swift,
    /// so an ecosystem the user switched off in config keeps the old path and the
    /// CLI keeps printing `skipping … is not enabled or not yet supported`.
    /// Collapsing the two would silently half-check every disabled ecosystem.
    #[tokio::test]
    async fn a_config_disabled_ecosystem_is_still_reported_unsupported() {
        for (kind, manifest, ecosystem) in [
            (
                ManifestKind::PubspecYaml,
                "dependencies:\n  http: ^1.1.0\n",
                Ecosystem::Dart,
            ),
            (
                ManifestKind::GoMod,
                "require github.com/a/b v1.0.0\n",
                Ecosystem::Go,
            ),
            (
                ManifestKind::MixExs,
                "defp deps do\n  [{:jason, \"~> 1.4\"}]\nend\n",
                Ecosystem::Elixir,
            ),
        ] {
            let outcome = offline_checker().check_manifest(kind, manifest, None).await;
            assert!(
                matches!(outcome, Err(CheckError::UnsupportedEcosystem(eco)) if eco == ecosystem),
                "{ecosystem:?} has a registry and was switched off, so it must be skipped, not checked"
            );
        }
    }

    /// Having no registry is not the same as being asked for. A caller that never
    /// opted in gets the same skip every other unregistered ecosystem gets, which
    /// is what gives `[swift] enabled = false` something to do.
    #[tokio::test]
    async fn a_registryless_ecosystem_not_asked_for_is_skipped() {
        let checker = Checker::builder()
            .rust_registry("http://127.0.0.1:1".to_string(), None)
            .vulnerabilities(false)
            .disk_cache(false)
            .build()
            .expect("a checker builds without a network");

        let outcome = checker
            .check_manifest(ManifestKind::PackageSwift, "", Some(PACKAGE_RESOLVED))
            .await;
        assert!(
            matches!(
                outcome,
                Err(CheckError::UnsupportedEcosystem(Ecosystem::Swift))
            ),
            "an ecosystem nobody asked for is off, registry or no registry"
        );
    }

    /// The issue's hard requirement: a Swift run that finds no advisories looks
    /// exactly like a clean, current one, so the manifest has to say otherwise
    /// every time — not only when there is something to report.
    #[tokio::test]
    async fn every_registryless_manifest_states_that_currency_is_unknown() {
        let with_pins = offline_checker()
            .check_manifest(ManifestKind::PackageSwift, "", Some(PACKAGE_RESOLVED))
            .await
            .expect("checked");
        let warning = with_pins
            .warnings
            .iter()
            .find(|w| w.contains("no package registry"))
            .expect("a manifest-level statement, not just a status word");
        assert!(warning.contains("1 dependency"), "{warning}");
        assert!(
            warning.contains("vulnerability scanning off"),
            "this checker has scanning off, so it must not claim a scan ran: {warning}"
        );
        assert!(warning.contains("`fix` cannot apply"), "{warning}");

        // And with nothing pinned at all, where there is no table row to carry it.
        let empty = offline_checker()
            .check_manifest(ManifestKind::PackageSwift, "", None)
            .await
            .expect("checked");
        assert!(
            empty
                .warnings
                .iter()
                .any(|w| w.contains("no package registry")),
            "{:?}",
            empty.warnings
        );

        // Never for an ecosystem that does have a registry.
        let rust = offline_checker()
            .check_manifest(
                ManifestKind::CargoToml,
                "[dependencies]\nserde = \"1\"\n",
                None,
            )
            .await
            .expect("checked");
        assert!(
            !rust
                .warnings
                .iter()
                .any(|w| w.contains("no package registry")),
            "{:?}",
            rust.warnings
        );
    }

    /// A fetcher registered for an ecosystem this build ships no registry for.
    /// SE-0292 gives SwiftPM a package registry, so a library consumer wiring one
    /// up is the plausible case, not a contrived one.
    struct StubFetcher;

    impl RegistryFetcher for StubFetcher {
        fn fetch_versions<'a>(
            &'a self,
            _name: &'a str,
        ) -> futures::future::BoxFuture<'a, Result<crate::registries::FetchedVersions, FetchError>>
        {
            use futures::FutureExt as _;
            futures::future::ready(Ok(crate::registries::FetchedVersions::new(vec![
                "2.65.0".to_string(),
            ])))
            .boxed()
        }
    }

    /// The warning is about this run, not about the ecosystem in the abstract. A
    /// caller that registered a fetcher for Swift gets real `UpToDate` rows, and
    /// telling its reader "nothing here can be checked for a newer version" would
    /// be the same false statement in the other direction — a claim about what the
    /// run did, contradicted by the table beside it.
    #[tokio::test]
    async fn a_registryless_ecosystem_with_a_fetcher_is_not_told_it_cannot_be_checked() {
        let checker = Checker::builder()
            .rust_registry("http://127.0.0.1:1".to_string(), None)
            .registry(Ecosystem::Swift, Arc::new(StubFetcher))
            .vulnerabilities(false)
            .disk_cache(false)
            .build()
            .expect("a checker builds without a network");

        let check = checker
            .check_manifest(ManifestKind::PackageSwift, "", Some(PACKAGE_RESOLVED))
            .await
            .expect("checked");
        assert!(
            !check
                .warnings
                .iter()
                .any(|w| w.contains("no package registry")),
            "a run that fetched must not say it could not: {:?}",
            check.warnings
        );
        assert!(
            check
                .results
                .iter()
                .any(|r| matches!(r.status, DependencyStatus::UpToDate)),
            "and it really did fetch: {:?}",
            check.results
        );
    }

    /// Two ways to have no fetcher, two different answers. This is the pair a
    /// reviewer should attack first.
    #[tokio::test]
    async fn having_no_registry_and_being_switched_off_are_not_the_same_state() {
        let checker = offline_checker();
        assert!(
            checker
                .check_manifest(ManifestKind::PackageSwift, "", Some(PACKAGE_RESOLVED))
                .await
                .is_ok()
        );
        assert!(
            checker
                .check_manifest(
                    ManifestKind::PubspecYaml,
                    "dependencies:\n  http: ^1.1.0\n",
                    None
                )
                .await
                .is_err()
        );
    }

    /// `apply_lockfile` never inserts, and five ecosystems depend on that. Only the
    /// one lockfile that *is* the dependency list may supply items.
    #[tokio::test]
    async fn a_lockfile_that_is_not_a_dependency_source_still_only_annotates() {
        let lock = "[[package]]\nname = \"serde\"\nversion = \"1.0.0\"\n\n\
                    [[package]]\nname = \"transitive\"\nversion = \"9.9.9\"\n";
        let check = offline_checker()
            .check_manifest(
                ManifestKind::CargoToml,
                "[dependencies]\nserde = \"1\"\n",
                Some(lock),
            )
            .await
            .expect("rust is registered");
        let names: Vec<&str> = check.results.iter().map(|r| r.item.name.as_str()).collect();
        assert_eq!(
            names,
            ["serde"],
            "a transitive lock entry is not a dependency"
        );
    }

    /// The one query every ecosystem but Swift ever asks.
    fn only_query(result: &CheckResult, ecosystem: Ecosystem) -> OsvQuery {
        let mut queries = osv_queries_for(result, ecosystem);
        assert_eq!(queries.len(), 1, "one query per result");
        queries.remove(0)
    }

    /// A Swift pin whose repository path is not lowercase is asked about under both
    /// spellings: OSV matches its `SwiftURL` keys byte for byte while a git forge
    /// does not, so the same repository circulates under either, and a miss here is
    /// silent — a vulnerable package reported clean. Every other ecosystem, and a
    /// name that is already lowercase, still asks exactly one question.
    #[test]
    fn a_mixed_case_swift_pin_is_asked_about_under_both_spellings() {
        let mut pin = registry_item();
        pin.name = "github.com/weichsel/ZIPFoundation".to_string();
        pin.locked_version = Some("0.9.16".to_string());
        let result = CheckResult::new(pin, DependencyStatus::Undetermined);

        let names: Vec<String> = osv_queries_for(&result, Ecosystem::Swift)
            .into_iter()
            .map(|query| query.name)
            .collect();
        assert_eq!(
            names,
            [
                "github.com/weichsel/ZIPFoundation",
                "github.com/weichsel/zipfoundation"
            ],
            "the written spelling first, then the lowercase one"
        );

        let mut lower = registry_item();
        lower.name = "github.com/vapor/vapor".to_string();
        lower.locked_version = Some("4.83.0".to_string());
        let lower = CheckResult::new(lower, DependencyStatus::Undetermined);
        assert_eq!(osv_queries_for(&lower, Ecosystem::Swift).len(), 1);
    }

    #[test]
    fn a_locked_version_outranks_the_best_compatible_one() {
        let mut declared = registry_item();
        declared.locked_version = Some("0.2.7".to_string());
        let mut result = CheckResult::new(declared, DependencyStatus::UpToDate);
        result.latest_compatible = Some("0.2.9".to_string());

        let query = only_query(&result, Ecosystem::Rust);
        assert_eq!(query.ecosystem, Ecosystem::Rust);
        assert_eq!(query.name, "time");
        assert_eq!(query.version, "0.2.7");
    }

    #[test]
    fn an_unlocked_dependency_is_queried_at_its_best_compatible_version() {
        let mut result = CheckResult::new(registry_item(), DependencyStatus::UpToDate);
        result.latest_compatible = Some("0.2.9".to_string());
        let query = only_query(&result, Ecosystem::Rust);
        assert_eq!(query.version, "0.2.9");
    }

    /// A bare NuGet `Version` is exact, and there is no NuGet lockfile reader, so
    /// the version OSV is asked about is the declared one — what restore installs —
    /// not the registry's newest release. A `>=` reading asked about `13.0.3` here
    /// and so could not see an advisory against the `13.0.1` actually in use.
    #[test]
    fn a_bare_nuget_version_is_audited_at_its_declared_version() {
        let declared = csharp_item("Newtonsoft.Json", "13.0.1");
        assert_eq!(declared.locked_version, None, "no NuGet lockfile is read");
        let result = evaluated(
            &declared,
            &["13.0.3", "13.0.1"],
            Ecosystem::CSharp,
            UnstableFilter::Exclude,
        );
        let query = only_query(&result, Ecosystem::CSharp);
        assert_eq!(query.ecosystem, Ecosystem::CSharp);
        assert_eq!(query.name, "Newtonsoft.Json");
        assert_eq!(query.version, "13.0.1");
    }

    #[test]
    fn nothing_is_queried_without_a_version() {
        let result = CheckResult::new(registry_item(), DependencyStatus::UpToDate);
        assert!(osv_queries_for(&result, Ecosystem::Rust).is_empty());
    }

    #[test]
    fn a_path_dependency_is_never_queried() {
        let declared = item("[dependencies]\nlocal = { path = \"../local\" }\n");
        assert!(!declared.is_checkable());
        let result = CheckResult::new(declared, DependencyStatus::Local);
        assert!(osv_queries_for(&result, Ecosystem::Rust).is_empty());
    }

    /// A registry failure used to exclude the dependency from the vulnerability scan.
    /// But the lockfile already named the version, and OSV needs nothing from the
    /// registry — so a rate-limited package was not merely unresolved, it was unaudited.
    /// The fixture is the real case: `time 0.2.7` carries RUSTSEC-2020-0071.
    #[test]
    fn an_errored_result_is_still_audited_when_the_lockfile_named_a_version() {
        let mut declared = registry_item();
        declared.locked_version = Some("0.2.7".to_string());
        let result = CheckResult::new(
            declared,
            DependencyStatus::Error("registry unreachable".to_string()),
        );
        let queries = osv_queries_for(&result, Ecosystem::Rust);
        assert_eq!(queries.len(), 1, "the locked version is known");
        assert_eq!(queries[0].version, "0.2.7");
    }

    /// Without a lockfile there is no version to ask about: `latest_compatible` is not a
    /// fallback here, because an errored fetch has no version list behind it.
    #[test]
    fn an_errored_result_with_no_locked_version_is_not_queried() {
        let result = CheckResult::new(
            registry_item(),
            DependencyStatus::Error("registry unreachable".to_string()),
        );
        assert!(osv_queries_for(&result, Ecosystem::Rust).is_empty());
    }

    /// The single item declared by `manifest`, parsed as `kind`.
    fn item_of(kind: ManifestKind, manifest: &str) -> Item {
        parse(kind, manifest)
            .expect("fixture should parse")
            .items
            .into_iter()
            .next()
            .expect("fixture should declare a dependency")
    }

    /// A Maven coordinate declared in a Gradle catalog at `version`.
    fn jvm_item(coordinate: &str, version: &str) -> Item {
        item_of(
            ManifestKind::GradleVersionCatalog,
            &format!("[libraries]\nlib = \"{coordinate}:{version}\"\n"),
        )
    }

    /// A NuGet package declared in a `.csproj` at `version`.
    fn csharp_item(package: &str, version: &str) -> Item {
        item_of(
            ManifestKind::Csproj,
            &format!(
                "<Project><ItemGroup>\
                 <PackageReference Include=\"{package}\" Version=\"{version}\" />\
                 </ItemGroup></Project>"
            ),
        )
    }

    /// A PyPI distribution pinned in a `requirements.txt` at `version`.
    fn python_item(distribution: &str, version: &str) -> Item {
        item_of(
            ManifestKind::RequirementsTxt,
            &format!("{distribution}=={version}\n"),
        )
    }

    /// Evaluate `item` against `versions` (newest-first, as a registry returns them).
    fn evaluated(
        item: &Item,
        versions: &[&str],
        ecosystem: Ecosystem,
        unstable: UnstableFilter,
    ) -> CheckResult {
        // The map is keyed by (cache_key, name); with one item under test the key
        // only has to match what `evaluate_item` is told to look up.
        const CACHE_KEY: &str = "test";
        let mut fetched: FetchedMap = HashMap::new();
        fetched.insert(
            (CACHE_KEY.to_string(), item.name.clone()),
            Ok(Arc::new(FetchedVersions::new(
                versions.iter().map(|v| (*v).to_string()).collect(),
            ))),
        );
        evaluate_item(item, &fetched, CACHE_KEY, ecosystem, None, unstable)
    }

    /// A locked version is compared in the same translation as the list it is
    /// compared against. A PEP 440 `2.0` is not semver as written, and read
    /// untranslated it was no locked version at all: the comparison fell back to the
    /// best compatible release and called a project two releases behind current.
    #[test]
    fn a_locked_version_in_its_own_dialect_is_compared_not_dropped() {
        let mut declared = item_of(ManifestKind::RequirementsTxt, "requests>=2.0\n");
        declared.locked_version = Some("2.0".to_string());
        let result = evaluated(
            &declared,
            &["2.2", "2.1", "2.0"],
            Ecosystem::Python,
            UnstableFilter::Exclude,
        );
        assert_eq!(result.status, DependencyStatus::UpdateAvailable);
        assert_eq!(result.latest_available.as_deref(), Some("2.2"));
    }

    /// A pre-release in use translates to a semver pre-release, which semver's
    /// opt-in rule keeps out of `>=2.0.0`. PEP 440 admits a pre-release already in
    /// use, so a project locked at the newest release, `2.1rc1`, is up to date, not
    /// outside its constraint.
    #[test]
    fn a_locked_pre_release_inside_the_range_is_not_outdated() {
        let mut declared = item_of(ManifestKind::RequirementsTxt, "requests>=2.0\n");
        declared.locked_version = Some("2.1rc1".to_string());
        let newest = evaluated(
            &declared,
            &["2.1rc1", "2.0"],
            Ecosystem::Python,
            UnstableFilter::IncludeIfCurrent,
        );
        assert_eq!(newest.status, DependencyStatus::UpToDate);
        assert_eq!(newest.latest_available.as_deref(), Some("2.1rc1"));

        // Behind its own final release, it is a patch behind — still not outside
        // the range.
        let behind = evaluated(
            &declared,
            &["2.1", "2.1rc1", "2.0"],
            Ecosystem::Python,
            UnstableFilter::IncludeIfCurrent,
        );
        assert_eq!(behind.status, DependencyStatus::PatchAvailable);
        assert_eq!(behind.latest_available.as_deref(), Some("2.1"));

        // A range the pre-release is ordered outside of still reads as outside it.
        let mut capped = item_of(ManifestKind::RequirementsTxt, "requests<2.0\n");
        capped.locked_version = Some("2.1rc1".to_string());
        let outside = evaluated(
            &capped,
            &["2.1rc1", "2.0", "1.9"],
            Ecosystem::Python,
            UnstableFilter::IncludeIfCurrent,
        );
        assert_eq!(outside.status, DependencyStatus::Outdated);
    }

    /// Every version this tool reports has to be one the registry publishes. The
    /// semver translation is for comparison only: `6.4.4.Final` compares as
    /// `6.4.4`, but `6.4.4` names no artifact, and `fix` splices whatever is
    /// reported straight into the manifest.
    #[test]
    fn a_reported_jvm_version_is_one_maven_central_publishes() {
        // Reproduced live against Maven Central before this was fixed: each of
        // these was reported (and written by `fix`) as its translation.
        for (coordinate, declared, available, expected_latest) in [
            (
                "org.hibernate.orm:hibernate-core",
                "6.4.4.Final",
                ["6.6.0.Final", "6.4.4.Final"],
                "6.6.0.Final",
            ),
            (
                "org.springframework:spring-core",
                "5.3.9.RELEASE",
                ["5.3.39.RELEASE", "5.3.9.RELEASE"],
                "5.3.39.RELEASE",
            ),
            (
                "org.eclipse.jetty:jetty-server",
                "9.4.51.v20230217",
                ["9.4.53.v20231009", "9.4.51.v20230217"],
                "9.4.53.v20231009",
            ),
        ] {
            let item = jvm_item(coordinate, declared);
            let result = evaluated(&item, &available, Ecosystem::Jvm, UnstableFilter::Exclude);
            assert_eq!(
                result.latest_available.as_deref(),
                Some(expected_latest),
                "{coordinate}"
            );
            // The constraint is exact, so the best compatible version is the
            // declared one — spelled the way the catalog spells it, or `fix`
            // would see a change where there is none and rewrite the line.
            assert_eq!(
                result.latest_compatible.as_deref(),
                Some(declared),
                "{coordinate}"
            );
        }
    }

    /// The same loss, in the two other ecosystems that translate: NuGet drops a
    /// fourth segment and PEP 440 respells a pre-release, so both would report a
    /// version their registry has never heard of.
    #[test]
    fn a_reported_version_keeps_its_registry_spelling_outside_the_jvm() {
        let nuget = item_of(
            ManifestKind::Csproj,
            "<Project><ItemGroup>\
             <PackageReference Include=\"Newtonsoft.Json\" Version=\"13.0.1\" />\
             </ItemGroup></Project>",
        );
        let result = evaluated(
            &nuget,
            &["13.0.3.1", "13.0.1"],
            Ecosystem::CSharp,
            UnstableFilter::Exclude,
        );
        assert_eq!(
            result.latest_available.as_deref(),
            Some("13.0.3.1"),
            "the revision segment is dropped by the translation, not by NuGet"
        );

        let python = item_of(ManifestKind::RequirementsTxt, "requests==2.31.0\n");
        let result = evaluated(
            &python,
            &["3.0.0b1", "2.31.0"],
            Ecosystem::Python,
            UnstableFilter::IncludeAlways,
        );
        assert_eq!(
            result.latest_available.as_deref(),
            Some("3.0.0b1"),
            "PEP 440 spells this `3.0.0b1`; semver spells it `3.0.0-beta.1`"
        );
    }

    /// Maven reads `1.0` and `1.0.0` as one version and NuGet folds `8.0.32.1`
    /// into `8.0.32`, so two natives can translate to one semver — and the tie has
    /// to be broken by comparing them.
    ///
    /// Taking the first told a `MySql.Data` project the newest release was `8.0.32`
    /// and had `fix --all` write it, with `8.0.32.1` published.
    #[test]
    fn the_newest_native_wins_when_two_translate_to_one_version() {
        let item = jvm_item("org.example:lib", "0.9");
        let result = evaluated(
            &item,
            &["1.0", "1.0.0", "0.9"],
            Ecosystem::Jvm,
            UnstableFilter::Exclude,
        );
        assert_eq!(result.latest_available.as_deref(), Some("1.0.0"));

        // NuGet publishes both of these; the fourth segment is dropped by the
        // translation, so they compare equal and list in publication order.
        let nuget = item_of(
            ManifestKind::Csproj,
            "<Project><ItemGroup>\
             <PackageReference Include=\"MySql.Data\" Version=\"8.0.31\" />\
             </ItemGroup></Project>",
        );
        let result = evaluated(
            &nuget,
            &["8.0.32", "8.0.32.1", "8.0.31"],
            Ecosystem::CSharp,
            UnstableFilter::Exclude,
        );
        assert_eq!(result.latest_available.as_deref(), Some("8.0.32.1"));
    }

    /// Every ordering of a candidate list has to give the same answer, because no
    /// registry this translates for supplies a dependable one.
    ///
    /// PyPI's `releases` is a JSON object read into a `HashMap`, whose iteration
    /// order is randomized per process, and the sort that follows compares
    /// translations and is stable — so `psycopg2-binary`'s `2.7.6`/`2.7.6.1` stays
    /// in whatever arbitrary order it was built in. NuGet appends remote
    /// registration pages as their fetches complete, and `AWSSDK.Core`'s `4.0.7`
    /// group straddles a page boundary. A positional tie-break made the reported
    /// version, the string `fix` writes, and the version sent to OSV differ from
    /// run to run.
    #[test]
    fn the_newest_native_of_a_group_does_not_depend_on_the_order_it_arrives_in() {
        // Every permutation, so nothing positional can pass by luck.
        fn orderings(items: &[&'static str]) -> Vec<Vec<&'static str>> {
            if items.is_empty() {
                return vec![Vec::new()];
            }
            let mut out = Vec::new();
            for i in 0..items.len() {
                let mut rest = items.to_vec();
                let head = rest.remove(i);
                for tail in orderings(&rest) {
                    let mut one = vec![head];
                    one.extend(tail);
                    out.push(one);
                }
            }
            out
        }

        let cases: [(Ecosystem, Item, &[&str], &str); 4] = [
            (
                Ecosystem::Jvm,
                jvm_item("org.example:lib", "0.9"),
                &["1.0", "1.0.0", "0.9"],
                "1.0.0",
            ),
            (
                Ecosystem::CSharp,
                csharp_item("MySql.Data", "8.0.31"),
                &["8.0.32", "8.0.32.1", "8.0.31"],
                "8.0.32.1",
            ),
            (
                // `AWSSDK.Core`, whose group straddles a registration-page boundary.
                Ecosystem::CSharp,
                csharp_item("AWSSDK.Core", "4.0.6"),
                &["4.0.7", "4.0.7.1", "4.0.7.2", "4.0.6"],
                "4.0.7.2",
            ),
            (
                Ecosystem::Python,
                python_item("psycopg2-binary", "2.7.5"),
                &["2.7.6", "2.7.6.1", "2.7.5"],
                "2.7.6.1",
            ),
        ];
        for (ecosystem, item, versions, expected) in cases {
            for order in orderings(versions) {
                let result = evaluated(&item, &order, ecosystem, UnstableFilter::Exclude);
                assert_eq!(
                    result.latest_available.as_deref(),
                    Some(expected),
                    "{ecosystem:?} {order:?}"
                );
            }
        }
    }

    /// A flavour is which artifact, not which release: moving an Android project
    /// onto the JRE jar is the classic desugaring break, and `fix --all` did it
    /// silently because Maven's order compares the numbers first.
    #[test]
    fn an_android_build_is_never_offered_the_jre_one() {
        let item = jvm_item("com.google.guava:guava", "32.1.3-android");
        let result = evaluated(
            &item,
            &[
                "33.7.1-jre",
                "33.7.1-android",
                "32.1.3-jre",
                "32.1.3-android",
            ],
            Ecosystem::Jvm,
            UnstableFilter::Exclude,
        );
        assert_eq!(result.latest_available.as_deref(), Some("33.7.1-android"));
        assert_eq!(result.latest_compatible.as_deref(), Some("32.1.3-android"));

        // And the other way round, which is the same defect mirrored.
        let jre = jvm_item("com.google.guava:guava", "32.1.3-jre");
        let result = evaluated(
            &jre,
            &[
                "33.7.1-jre",
                "33.7.1-android",
                "32.1.3-jre",
                "32.1.3-android",
            ],
            Ecosystem::Jvm,
            UnstableFilter::Exclude,
        );
        assert_eq!(result.latest_available.as_deref(), Some("33.7.1-jre"));
    }

    /// Guava's real shape, which the flavour filter has to survive: plain
    /// `10.0 … 23.0`, then `-android`/`-jre` only, from `23.1` on.
    ///
    /// A project declaring `23.0` declares no flavour, so there is no flavour to
    /// restrict to and every candidate stays. Keeping only the unflavoured ones
    /// instead — which exist, so no empty-list fallback fires — reported an
    /// eight-year-old release as up to date, with `max_major_behind` computing
    /// `behind = 0` and the policy gate passing.
    #[test]
    fn an_unflavoured_declaration_still_sees_the_releases_published_after_the_split() {
        for declared in ["23.0", "22.0", "21.0", "20.0", "19.0"] {
            let item = jvm_item("com.google.guava:guava", declared);
            let result = evaluated(&item, &GUAVA, Ecosystem::Jvm, UnstableFilter::Exclude);
            assert_ne!(
                result.status,
                DependencyStatus::UpToDate,
                "guava {declared} is years behind"
            );
            assert_eq!(result.latest_available.as_deref(), Some("33.7.1-jre"));
        }
    }

    /// And the fix must not undo the one it repairs: a project that *has* declared
    /// a flavour is still never offered the other one, even with the whole
    /// unflavoured history in the list.
    #[test]
    fn a_flavoured_declaration_is_still_never_offered_the_other_flavour() {
        for (declared, expected) in [
            ("23.1-android", "33.7.1-android"),
            ("23.1-jre", "33.7.1-jre"),
        ] {
            let item = jvm_item("com.google.guava:guava", declared);
            let result = evaluated(&item, &GUAVA, Ecosystem::Jvm, UnstableFilter::Exclude);
            assert_eq!(result.latest_available.as_deref(), Some(expected));
        }
    }

    /// A flavour that stops being published is not a reason to hide what replaced
    /// it: the filter drops the *competing* flavour, not every other spelling.
    #[test]
    fn a_line_that_stops_splitting_is_not_frozen_at_the_split() {
        let item = jvm_item("org.example:lib", "1.0-android");
        let result = evaluated(
            &item,
            &["2.0", "1.0-jre", "1.0-android"],
            Ecosystem::Jvm,
            UnstableFilter::Exclude,
        );
        assert_eq!(result.latest_available.as_deref(), Some("2.0"));
    }

    /// A flavour spelled with two words has to partition the list like any other,
    /// or the filter built on it never runs at all.
    ///
    /// `com.google.inject:guice` publishes `2.0` beside `2.0-no_aop` — one release,
    /// two builds, the second without the AOP support that pulls in cglib/ASM.
    /// Reading only the last token made the word (`aop`) and the release key
    /// (`2.0.no`) disagree, so every such variant sat alone in a group of one, no
    /// flavour was ever found to partition anything, and this filter early-returned
    /// on every list whose flavours are spelled with more than one word.
    #[test]
    fn a_flavour_spelled_with_two_words_still_partitions_the_candidates() {
        let item = jvm_item("org.example:lib", "2.0-no_aop");
        let result = evaluated(
            &item,
            &["3.0-with_aop", "3.0-no_aop", "2.0-with_aop", "2.0-no_aop"],
            Ecosystem::Jvm,
            UnstableFilter::Exclude,
        );
        assert_eq!(
            result.latest_available.as_deref(),
            Some("3.0-no_aop"),
            "the no-AOP build is not upgraded onto the AOP one"
        );
    }

    /// `-incubating` is a release channel, not a build variant: an Apache project
    /// graduates to a plain `0.8.0`, and no release is ever published under two
    /// spellings. Reading the word as a flavour hid every graduated release.
    #[test]
    fn a_release_channel_word_does_not_partition_a_version_line() {
        let item = jvm_item("org.apache.example:lib", "0.7.0-incubating");
        let available = ["0.9.0", "0.8.0", "0.7.0-incubating"];
        for unstable in [UnstableFilter::IncludeAlways, UnstableFilter::Exclude] {
            let result = evaluated(&item, &available, Ecosystem::Jvm, unstable);
            assert_eq!(
                result.latest_available.as_deref(),
                Some("0.9.0"),
                "{unstable:?} hid the graduated releases"
            );
        }
    }

    /// Guava as Maven Central lists it, newest-first: unflavoured through `23.0`,
    /// `-android`/`-jre` from `23.1` on.
    const GUAVA: [&str; 8] = [
        "33.7.1-jre",
        "33.7.1-android",
        "32.1.3-jre",
        "32.1.3-android",
        "23.1-jre",
        "23.1-android",
        "23.0",
        "22.0",
    ];

    /// A dated build stamp is not a flavour: Jetty stamps its whole 9.4 line, and
    /// reading that as a variant would hide every release above it.
    #[test]
    fn a_dated_build_stamp_does_not_partition_a_version_line() {
        let item = jvm_item("org.eclipse.jetty:jetty-server", "9.4.51.v20230217");
        let result = evaluated(
            &item,
            &["12.0.9", "9.4.53.v20231009", "9.4.51.v20230217"],
            Ecosystem::Jvm,
            UnstableFilter::Exclude,
        );
        assert_eq!(result.latest_available.as_deref(), Some("12.0.9"));
    }

    /// `latest_in_major` is reported in the registry's own spelling, like the other
    /// versions an evaluation names, so a policy gate parses what was published.
    #[test]
    fn latest_in_major_keeps_the_native_spelling() {
        let hibernate = jvm_item("org.hibernate.orm:hibernate-core", "5.4.0.Final");
        let result = evaluated(
            &hibernate,
            &["6.6.0.Final", "5.6.15.Final", "5.4.0.Final"],
            Ecosystem::Jvm,
            UnstableFilter::Exclude,
        );
        assert_eq!(result.latest_in_major.as_deref(), Some("5.6.15.Final"));
        assert_eq!(result.latest_available.as_deref(), Some("6.6.0.Final"));
    }

    /// Under the default filter — the one every user gets — a milestone or a beta
    /// is not the latest release.
    #[test]
    fn a_maven_prerelease_is_not_offered_as_the_latest_stable() {
        let hibernate = jvm_item("org.hibernate.orm:hibernate-core", "6.4.4.Final");
        let result = evaluated(
            &hibernate,
            &["8.0.0.Beta1", "6.6.0.Final", "6.4.4.Final"],
            Ecosystem::Jvm,
            UnstableFilter::Exclude,
        );
        assert_eq!(result.latest_available.as_deref(), Some("6.6.0.Final"));

        let spring = jvm_item("org.springframework:spring-core", "5.3.9.RELEASE");
        let result = evaluated(
            &spring,
            &["7.1.0.M1", "6.1.14", "5.3.9.RELEASE"],
            Ecosystem::Jvm,
            UnstableFilter::Exclude,
        );
        assert_eq!(result.latest_available.as_deref(), Some("6.1.14"));

        // Asking for them still finds them, in their published spelling.
        let result = evaluated(
            &spring,
            &["7.1.0.M1", "6.1.14", "5.3.9.RELEASE"],
            Ecosystem::Jvm,
            UnstableFilter::IncludeAlways,
        );
        assert_eq!(result.latest_available.as_deref(), Some("7.1.0.M1"));
    }

    // -----------------------------------------------------------------------
    // Naming the registry that declined to answer
    // -----------------------------------------------------------------------

    /// A fetcher that opts out of `registry_root` — the trait's default, and what any
    /// third-party implementation gets without writing a line.
    struct RootlessFetcher;

    impl RegistryFetcher for RootlessFetcher {
        fn fetch_versions<'a>(
            &'a self,
            name: &'a str,
        ) -> futures::future::BoxFuture<'a, Result<crate::registries::FetchedVersions, FetchError>>
        {
            let name = name.to_owned();
            Box::pin(async move { Err(FetchError::NotFound(name)) })
        }
    }

    /// A manifest is not the routing unit, which is the whole of #112: one `deno.json`
    /// reaches npm and JSR, and one `Cargo.toml` reaches crates.io and every alternate
    /// registry its dependencies name. Each route has to be able to name itself, or a
    /// refusal can say only that *something* declined.
    #[test]
    fn each_route_names_its_own_registry() {
        use crate::registries::{JsrFetcher, NpmFetcher};

        const NPM: &str = "https://nexus.corp.example/repository/npm";
        const JSR: &str = "https://jsr.corp.example";
        const ALT: &str = "https://alt.corp.example/index";

        let client = reqwest::Client::new();
        let checker = Checker::builder()
            .http_client(client.clone())
            .registry(
                Ecosystem::Npm,
                Arc::new(NpmFetcher::with_registry(client.clone(), NPM)),
            )
            .jsr_registry(Arc::new(JsrFetcher::with_registry(client, JSR)))
            .rust_alt_registry("internal", ALT, None)
            .vulnerabilities(false)
            .build()
            .expect("a checker");

        let deno = parse(
            ManifestKind::DenoJson,
            r#"{ "imports": { "chalk": "npm:chalk@^5.0.0", "p": "jsr:@std/path@^1.0.0" } }"#,
        )
        .expect("the deno fixture parses");
        let npm_item = deno
            .items
            .iter()
            .find(|i| i.source == PackageSource::Registry)
            .expect("an npm-sourced import");
        let jsr_item = deno
            .items
            .iter()
            .find(|i| i.source == PackageSource::Jsr)
            .expect("a jsr-sourced import");
        let alt_item =
            item("[dependencies]\nthing = { version = \"1\", registry = \"internal\" }\n");

        // Exactly what `fetch_all` records: the route's cache key, and the registry the
        // route's fetcher talks to.
        let route = |item: &Item, default: &Arc<dyn RegistryFetcher>, ecosystem| {
            let (fetcher, cache_key) = checker.route_item(item, default, ecosystem);
            (
                cache_key,
                UnreachableRegistry::new(
                    ecosystem,
                    fetcher.registry_root_for(&item.name).map(str::to_owned),
                ),
            )
        };
        let npm_default = checker
            .registries
            .get(&Ecosystem::Npm)
            .expect("the npm fetcher")
            .clone();
        let rust_default = checker
            .registries
            .get(&Ecosystem::Rust)
            .expect("the crates.io fetcher")
            .clone();

        let (npm_key, npm_registry) = route(npm_item, &npm_default, Ecosystem::Npm);
        let (jsr_key, jsr_registry) = route(jsr_item, &npm_default, Ecosystem::Npm);
        let (alt_key, alt_registry) = route(&alt_item, &rust_default, Ecosystem::Rust);

        // Three routes, three cache keys — which is what makes the key the right thing
        // to deduplicate the report by.
        assert_ne!(npm_key, jsr_key);
        assert_ne!(npm_key, alt_key);
        assert_ne!(jsr_key, alt_key);

        // Three routes, three labels. Two of them are the same ecosystem, which is the
        // granularity a per-ecosystem answer would still have collapsed.
        assert_eq!(npm_registry.label(), "npm (nexus.corp.example)");
        assert_eq!(jsr_registry.label(), "npm (jsr.corp.example)");
        assert_eq!(alt_registry.label(), "Rust (alt.corp.example)");

        // A fetcher that names no root degrades to the ecosystem, never to a blank.
        assert!(RootlessFetcher.registry_root().is_none());
        let rootless = UnreachableRegistry::new(
            Ecosystem::Go,
            RootlessFetcher.registry_root().map(str::to_owned),
        );
        assert_eq!(rootless.label(), "Go");
        assert_eq!(rootless.root, None);
    }

    /// #143: `NpmFetcher` sends an `@scope` package to the registry `.npmrc` names for
    /// that scope, so when only that registry declines, the report must name it — not
    /// the default registry, which answered every request it was given.
    #[tokio::test]
    async fn a_failing_scoped_npm_registry_is_reported_under_its_own_root() {
        use crate::ScopedRegistry;
        use crate::registries::NpmFetcher;
        use wiremock::matchers::{any, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let default = MockServer::start().await;
        let nexus = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/chalk"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(r#"{"versions":{"5.0.0":{},"5.3.0":{}}}"#),
            )
            .mount(&default)
            .await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(500))
            .mount(&nexus)
            .await;

        // What an `.npmrc` line `@acme:registry=<nexus>` builds.
        let client = crate::build_client().expect("a client");
        let scopes = HashMap::from([(
            "@acme".to_owned(),
            ScopedRegistry {
                registry: nexus.uri(),
                token: None,
            },
        )]);
        let fetcher =
            NpmFetcher::with_registry(client.clone(), default.uri()).with_auth(None, scopes);
        let checker = Checker::builder()
            .http_client(client)
            .registry(Ecosystem::Npm, Arc::new(fetcher))
            .vulnerabilities(false)
            .build()
            .expect("a checker");

        let check = checker
            .check_manifest(
                ManifestKind::PackageJson,
                r#"{ "dependencies": { "chalk": "^5.0.0", "@acme/thing": "^1.0.0" } }"#,
                None,
            )
            .await
            .expect("the check runs");

        // The default registry answered.
        let chalk = check
            .results
            .iter()
            .find(|r| r.item.name == "chalk")
            .expect("chalk");
        assert_eq!(chalk.latest_available.as_deref(), Some("5.3.0"));
        assert!(!nexus.received_requests().await.unwrap().is_empty());

        // Exactly one registry declined, and it is the scoped one.
        assert_eq!(check.unreachable_registries.len(), 1, "{check:?}");
        let declined = &check.unreachable_registries[0];
        assert_eq!(declined.ecosystem, Ecosystem::Npm);
        assert_eq!(declined.root.as_deref(), Some(nexus.uri().as_str()));

        // The label a `--fail-on` refusal prints names the scoped host, never the default.
        let label = declined.label();
        let nexus_authority = nexus.uri().trim_start_matches("http://").to_owned();
        let default_authority = default.uri().trim_start_matches("http://").to_owned();
        assert!(label.contains(&nexus_authority), "label was {label}");
        assert!(!label.contains(&default_authority), "label was {label}");
    }

    /// Only a root that is not the ecosystem's own says anything the ecosystem name does
    /// not already say — the same discrimination `scoped_cache_key` makes.
    #[test]
    fn only_a_non_default_root_is_named_beside_the_ecosystem() {
        let npm_default = Ecosystem::Npm.default_registry();
        assert_eq!(
            UnreachableRegistry::new(Ecosystem::Npm, Some(npm_default.to_owned())).label(),
            "npm"
        );
        // A trailing slash is the same registry.
        assert_eq!(
            UnreachableRegistry::new(Ecosystem::Npm, Some(format!("{npm_default}/"))).label(),
            "npm"
        );
        // JSR is not npm's default registry, and a `deno.json` reaches both.
        assert_eq!(
            UnreachableRegistry::new(Ecosystem::Npm, Some("https://jsr.io".to_owned())).label(),
            "npm (jsr.io)"
        );
        assert_eq!(
            UnreachableRegistry::new(Ecosystem::Rust, None).label(),
            "Rust"
        );
    }

    /// The security-relevant half. A registry root comes from `.dependable.toml` or
    /// `.npmrc` — where `expand_env` interpolates `${VAR}` — and the refusal built from
    /// it is printed on stderr, which CI captures as job output. Only host and port may
    /// survive.
    #[test]
    fn a_registry_root_is_reduced_to_its_authority() {
        let authority = |root| authority_of(root).unwrap_or_default();

        // Userinfo is credentials, and never reaches the message.
        assert_eq!(
            authority("https://ci:secret@nexus.internal/repo/npm"),
            "nexus.internal"
        );
        assert_eq!(authority("https://token@nexus.internal"), "nexus.internal");
        // A password may legally contain an `@`; only the tail is the host.
        assert_eq!(
            authority("https://ci:p@ss@nexus.internal/x"),
            "nexus.internal"
        );
        // Port kept; path, query and fragment dropped.
        assert_eq!(
            authority("http://127.0.0.1:8080/repository/npm?x=1#frag"),
            "127.0.0.1:8080"
        );
        // An IPv6 literal keeps its brackets, and its port.
        assert_eq!(authority("http://[::1]:8080/v1"), "[::1]:8080");
        assert_eq!(authority("https://[2001:db8::1]"), "[2001:db8::1]");
        // A root written with no scheme at all, which a hand-edited config may well be.
        assert_eq!(authority("nexus.internal:8081/repo"), "nexus.internal:8081");
        // A trailing slash is not part of the host.
        assert_eq!(
            authority("https://registry.npmjs.org/"),
            "registry.npmjs.org"
        );

        // The reduction fails towards saying less. A hand-written password containing
        // `/` — base64 tokens routinely do — cannot be told apart from a path, so the
        // root is dropped entirely rather than reduced to the credential fragment
        // `ci:se`.
        assert_eq!(authority_of("https://ci:se/cret@nexus.internal/repo"), None);
        assert_eq!(
            authority_of("https://ci:AbC/dEf+gh=@nexus.internal/npm"),
            None
        );
        assert_eq!(
            authority_of("sparse+https://ci:tok/en@nexus.internal/index"),
            None
        );
        assert_eq!(authority_of("https://a/b@c"), None);
        // `?` and `#` end the authority too, so a token containing either takes the same
        // route.
        assert_eq!(authority_of("https://ci:p?ss@nexus.internal/x"), None);
        assert_eq!(authority_of("https://ci:p#ss@nexus.internal/x"), None);
        // WHATWG resolves `\\` as `/` for special schemes, so this URL reaches
        // `evil.example`. Reading the backslash as part of the authority named
        // `real.internal` — a host the run never contacted.
        assert_eq!(authority_of("http://evil.example\\@real.internal/x"), None);

        // An `@` past the authority drops the root *whether or not* the authority holds
        // one of its own. Asked only when the authority holds none — as a guard on the
        // `None` arm of the split below — every one of these reduced to a fragment of
        // the credential instead: `ss`, `dEf`, `s`, `s`, `s`, `en`, `host.example:pw`.
        assert_eq!(
            authority_of("https://user:p@ss/word@nexus.internal/x"),
            None
        );
        assert_eq!(
            authority_of("https://ci:AbC@dEf/ghi@nexus.internal/npm"),
            None
        );
        assert_eq!(authority_of("https://ci:p@s?s@nexus.internal/x"), None);
        assert_eq!(authority_of("https://ci:p@s#s@nexus.internal/x"), None);
        assert_eq!(authority_of("https://ci:p@s\\s@nexus.internal/x"), None);
        assert_eq!(authority_of("https://ci:tok@en/@nexus.internal/npm"), None);
        // Not only a fragment: `host.example:pw` is a host the run never contacted, with
        // the password glued to it as a port.
        assert_eq!(
            authority_of("https://user@host.example:pw/x@real.internal/y"),
            None
        );
        assert_eq!(
            UnreachableRegistry::new(
                Ecosystem::Npm,
                Some("https://ci:AbC@dEf/ghi@nexus.internal/npm".to_owned())
            )
            .label(),
            "npm",
            "an `@` in both the userinfo and the path must not print `dEf`"
        );
        assert_eq!(
            UnreachableRegistry::new(
                Ecosystem::Npm,
                Some("https://ci:se/cret@nexus.internal/repo".to_owned())
            )
            .label(),
            "npm",
            "a credential fragment must never reach the message"
        );

        // Nothing to say is `None`, so the label falls back to the ecosystem rather than
        // rendering an empty pair of brackets.
        assert_eq!(authority_of(""), None);
        assert_eq!(authority_of("https://"), None);
        assert_eq!(authority_of("https:///path"), None);
        assert_eq!(
            UnreachableRegistry::new(Ecosystem::Go, Some(String::new())).label(),
            "Go"
        );
    }

    /// The ordering key itself: ecosystem name, then root, with equal entries adjacent so
    /// a plain `dedup` is total.
    ///
    /// This exercises `unreachable_sort_key`, not `fetch_all`'s use of it — the sort and
    /// the dedup are applied here, in the test's own body, over a hand-built vector. That
    /// the collection actually leaves `fetch_all` in this order is a separate claim, and
    /// `a_deno_manifest_orders_both_declining_registries_by_root` in `tests/checker.rs`
    /// is what holds it.
    #[test]
    fn unreachable_registries_sort_by_ecosystem_then_root() {
        let mut registries = vec![
            UnreachableRegistry::new(Ecosystem::Npm, Some("https://jsr.io".to_owned())),
            UnreachableRegistry::new(Ecosystem::Go, None),
            UnreachableRegistry::new(Ecosystem::Npm, None),
            // A second alternate-registry alias naming the same index: one registry,
            // two routes, two cache keys — and one entry in what is published.
            UnreachableRegistry::new(Ecosystem::Go, None),
        ];
        registries.sort_by(|a, b| unreachable_sort_key(a).cmp(&unreachable_sort_key(b)));
        registries.dedup();
        let labels: Vec<String> = registries.iter().map(UnreachableRegistry::label).collect();
        assert_eq!(labels, ["Go", "npm", "npm (jsr.io)"]);
    }
}
