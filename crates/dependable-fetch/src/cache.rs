//! Caching layers. An in-process TTL cache (moka) sits in front of a persistent
//! on-disk cache (`DiskCache`): a moka miss consults the disk before the network,
//! so repeat and CI runs avoid re-fetching registry version lists.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dependable_core::{Item, ManifestKind};
use moka::future::Cache;

use crate::registries::{FetchedVersions, PackageMetadata};
use serde::{Deserialize, Serialize};

/// Caches available versions, keyed by `(ecosystem, name)` → versions.
pub type VersionsCache = Cache<(String, String), Arc<FetchedVersions>>;

/// A fresh versions cache with a 5-minute TTL.
#[must_use]
pub fn versions_cache() -> VersionsCache {
    Cache::builder()
        .time_to_live(Duration::from_secs(300))
        .max_capacity(10_000)
        .build()
}

/// Caches package metadata, keyed by `(ecosystem, name)` → metadata.
///
/// The value is `Option` so a registry that publishes no metadata for a package is
/// cached as such, rather than re-requested on every selection.
pub type MetadataCache = Cache<(String, String), Option<PackageMetadata>>;

/// A fresh metadata cache with a 10-minute TTL.
///
/// Metadata changes far more slowly than a version list — a repository URL or
/// license is effectively static — so it is held longer than available versions.
#[must_use]
pub fn metadata_cache() -> MetadataCache {
    Cache::builder()
        .time_to_live(Duration::from_secs(600))
        .max_capacity(10_000)
        .build()
}

/// Caches a workspace root's central declarations, keyed by the root's path **and** the
/// kind it was parsed as.
///
/// A monorepo asks the same question once per member — "what does the root declare" —
/// and the answer is one file read plus a full `toml_edit` parse of bytes that have not
/// changed. Without this, a 500-crate workspace pays for both 500 times over. The `Arc`
/// is what makes a hit free rather than a clone of every declaration.
///
/// The kind is in the key because the path alone does not determine the parser: a name
/// can be a candidate root for more than one kind
/// ([`WorkspaceRoots::root_names`](dependable_core::WorkspaceRoots::root_names) pairs
/// each name with its own), and a root cached under one member's kind would then be
/// served to a member of the other. That failure is order-dependent — whichever kind was
/// checked first wins — and so shows up intermittently rather than in a test.
pub type WorkspaceCache = Cache<(PathBuf, ManifestKind), Arc<Vec<Item>>>;

/// A fresh workspace-declaration cache with a 5-minute TTL, matching the versions cache:
/// a root edited mid-run is a rare enough thing to be worth one stale answer, and a
/// process this long-lived is a server, not a CLI run.
#[must_use]
pub fn workspace_cache() -> WorkspaceCache {
    Cache::builder()
        .time_to_live(Duration::from_secs(300))
        .max_capacity(1_000)
        .build()
}

/// Default TTL for on-disk cache entries: 1 hour. Long enough to make repeat and
/// CI runs cheap, short enough that a freshly published version shows up soon.
pub(crate) const DISK_CACHE_TTL: Duration = Duration::from_secs(3600);

/// The layout of [`CacheEntry`] and what the fetchers put in it. An entry in any other
/// format is a miss.
const ENTRY_FORMAT: u32 = 3;

/// One cached registry response: what the registry listed plus the wall-clock time it was
/// fetched (for TTL) and the package name (to detect the rare hash collision).
#[derive(Serialize, Deserialize)]
struct CacheEntry {
    format: u32,
    /// Unix seconds at which the entry was written.
    fetched_at: u64,
    /// The package name the entry belongs to.
    name: String,
    fetched: FetchedVersions,
}

/// A persistent, on-disk registry-response cache.
///
/// Entries live at `<root>/<ecosystem>/<hash(name)>.json` and expire after
/// [`DISK_CACHE_TTL`]. It sits below the in-process [`VersionsCache`]: the checker
/// consults it only on a moka miss, and every read/write is best-effort — a cache
/// failure degrades to a network fetch and never fails a check.
pub(crate) struct DiskCache {
    root: PathBuf,
    ttl: Duration,
}

impl DiskCache {
    /// A disk cache rooted at `root` with the given entry TTL.
    pub(crate) fn new(root: PathBuf, ttl: Duration) -> Self {
        Self { root, ttl }
    }

    /// The default cache root, in priority order: `$XDG_CACHE_HOME/dependable` if
    /// set, else `%LOCALAPPDATA%\dependable\cache` on Windows, else
    /// `$HOME/.cache/dependable` (with `%USERPROFILE%` as the Windows home
    /// fallback). Returns `None` when none resolve, which disables the disk cache
    /// gracefully.
    #[must_use]
    pub(crate) fn default_root() -> Option<PathBuf> {
        resolve_cache_root(
            env_dir("XDG_CACHE_HOME"),
            windows_localappdata(),
            home_dir(),
        )
    }

    /// The on-disk path for one `(ecosystem, name)` entry. The name is hashed so
    /// the filename is filesystem-safe regardless of scopes/slashes; the stored
    /// name in the entry guards against collisions.
    fn path_for(&self, ecosystem: &str, name: &str) -> PathBuf {
        let mut hasher = DefaultHasher::new();
        name.hash(&mut hasher);
        self.root
            .join(ecosystem)
            .join(format!("{:016x}.json", hasher.finish()))
    }

    /// Read a fresh, non-expired entry for `(ecosystem, name)`, or `None` on a
    /// miss, an expired entry, a name mismatch, or any IO/parse error.
    #[must_use]
    pub(crate) async fn get(&self, ecosystem: &str, name: &str) -> Option<FetchedVersions> {
        let bytes = tokio::fs::read(self.path_for(ecosystem, name)).await.ok()?;
        let entry: CacheEntry = serde_json::from_slice(&bytes).ok()?;
        // An entry from the future was written under a clock that has since been set back,
        // and would otherwise never expire.
        let age = now_secs().checked_sub(entry.fetched_at)?;
        (entry.format == ENTRY_FORMAT && entry.name == name && age <= self.ttl.as_secs())
            .then_some(entry.fetched)
    }

    /// Write (or overwrite) the entry for `(ecosystem, name)`. Best-effort: parent
    /// creation or write failures are swallowed so a check never fails on the cache.
    pub(crate) async fn put(&self, ecosystem: &str, name: &str, fetched: &FetchedVersions) {
        self.put_at(ecosystem, name, fetched, now_secs()).await;
    }

    /// [`DiskCache::put`] with an explicit `fetched_at`, so tests can write an
    /// entry with a past timestamp to exercise expiry.
    async fn put_at(
        &self,
        ecosystem: &str,
        name: &str,
        fetched: &FetchedVersions,
        fetched_at: u64,
    ) {
        let path = self.path_for(ecosystem, name);
        if let Some(parent) = path.parent()
            && tokio::fs::create_dir_all(parent).await.is_err()
        {
            return;
        }
        let entry = CacheEntry {
            format: ENTRY_FORMAT,
            fetched_at,
            name: name.to_string(),
            fetched: fetched.clone(),
        };
        if let Ok(bytes) = serde_json::to_vec(&entry) {
            let _ = tokio::fs::write(&path, bytes).await;
        }
    }
}

/// Choose the disk-cache root from the resolved directories, in priority order:
/// an explicit `$XDG_CACHE_HOME`, then Windows `%LOCALAPPDATA%`, then `~/.cache`.
/// Pure (no environment access) so the priority logic is testable everywhere.
fn resolve_cache_root(
    xdg_cache_home: Option<PathBuf>,
    local_app_data: Option<PathBuf>,
    home: Option<PathBuf>,
) -> Option<PathBuf> {
    if let Some(xdg) = xdg_cache_home {
        return Some(xdg.join("dependable"));
    }
    if let Some(local) = local_app_data {
        return Some(local.join("dependable").join("cache"));
    }
    Some(home?.join(".cache").join("dependable"))
}

/// A non-empty environment variable as a [`PathBuf`].
fn env_dir(key: &str) -> Option<PathBuf> {
    std::env::var_os(key)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// `%LOCALAPPDATA%` on Windows; `None` elsewhere, so Unix falls back to
/// `~/.cache` exactly as before.
fn windows_localappdata() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        env_dir("LOCALAPPDATA")
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// The user's home directory, cross-platform: `$HOME` (all platforms), then, on
/// Windows only, `%USERPROFILE%`. `None` when unresolvable.
fn home_dir() -> Option<PathBuf> {
    if let Some(home) = env_dir("HOME") {
        return Some(home);
    }
    #[cfg(windows)]
    if let Some(profile) = env_dir("USERPROFILE") {
        return Some(profile);
    }
    None
}

/// Wall-clock Unix seconds, saturating to 0 before the epoch (never panics).
pub(crate) fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn roundtrips_a_fresh_entry() {
        let dir = tempfile::tempdir().unwrap();
        let cache = DiskCache::new(dir.path().to_path_buf(), DISK_CACHE_TTL);

        assert_eq!(cache.get("crates.io", "serde").await, None); // cold miss
        cache
            .put(
                "crates.io",
                "serde",
                &FetchedVersions::new(vec!["1.0.0".into(), "1.2.0".into()]),
            )
            .await;
        assert_eq!(
            cache.get("crates.io", "serde").await,
            Some(FetchedVersions::new(vec!["1.0.0".into(), "1.2.0".into()]))
        );
    }

    #[tokio::test]
    async fn treats_expired_entries_as_a_miss() {
        let dir = tempfile::tempdir().unwrap();
        let cache = DiskCache::new(dir.path().to_path_buf(), Duration::from_secs(3600));

        // Written just over an hour ago -> older than the TTL -> a miss.
        cache
            .put_at(
                "npm",
                "react",
                &FetchedVersions::new(vec!["18.0.0".into()]),
                now_secs() - 3601,
            )
            .await;
        assert_eq!(cache.get("npm", "react").await, None);
    }

    #[tokio::test]
    async fn distinct_names_do_not_collide() {
        let dir = tempfile::tempdir().unwrap();
        let cache = DiskCache::new(dir.path().to_path_buf(), DISK_CACHE_TTL);

        cache
            .put(
                "npm",
                "left-pad",
                &FetchedVersions::new(vec!["1.3.0".into()]),
            )
            .await;
        cache
            .put(
                "npm",
                "right-pad",
                &FetchedVersions::new(vec!["1.0.1".into()]),
            )
            .await;
        assert_eq!(
            cache.get("npm", "left-pad").await,
            Some(FetchedVersions::new(vec!["1.3.0".into()]))
        );
        assert_eq!(
            cache.get("npm", "right-pad").await,
            Some(FetchedVersions::new(vec!["1.0.1".into()]))
        );
    }

    /// A root's path does not say which parser read it: one name can be a candidate root
    /// for two kinds, and serving one kind's parse to a member of the other is a wrong
    /// answer that depends on which member was checked first. Keying on the pair is what
    /// keeps that from being possible.
    #[tokio::test]
    async fn a_root_cached_under_one_kind_is_not_served_to_another() {
        let cache = workspace_cache();
        let root = PathBuf::from("/repo/package.json");

        cache
            .insert(
                (root.clone(), ManifestKind::PackageJson),
                Arc::new(Vec::new()),
            )
            .await;

        assert!(
            cache
                .get(&(root.clone(), ManifestKind::CargoToml))
                .await
                .is_none(),
            "a different kind read the same path and must parse it itself"
        );
        assert!(
            cache
                .get(&(root, ManifestKind::PackageJson))
                .await
                .is_some(),
            "the kind that wrote the entry still hits"
        );
    }

    #[test]
    fn cache_root_prefers_xdg_then_localappdata_then_home() {
        // `$XDG_CACHE_HOME` wins outright.
        assert_eq!(
            resolve_cache_root(Some("/x".into()), Some("/l".into()), Some("/h".into())),
            Some(PathBuf::from("/x").join("dependable"))
        );
        // Without XDG, Windows `%LOCALAPPDATA%` is used (nested under `cache`).
        assert_eq!(
            resolve_cache_root(None, Some("/l".into()), Some("/h".into())),
            Some(PathBuf::from("/l").join("dependable").join("cache"))
        );
        // Otherwise fall back to `~/.cache/dependable`.
        assert_eq!(
            resolve_cache_root(None, None, Some("/h".into())),
            Some(PathBuf::from("/h").join(".cache").join("dependable"))
        );
        // Nothing resolvable -> the disk cache is disabled.
        assert_eq!(resolve_cache_root(None, None, None), None);
    }
}
