//! Registry fetchers: one [`RegistryFetcher`] per ecosystem, over a shared
//! `reqwest` client.
//!
//! The trait shape assumes a registry that identifies a package by a single
//! string and can return its complete version list. `docs/DESIGN.md` lists what else an
//! ecosystem needs.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::BTreeMap;

use ::semver::Version;
use dependable_core::Ecosystem;
use dependable_core::semver::compare_versions;
use dependable_core::semver::composer::full_version;
use dependable_core::semver::nuget::same_version as nuget_same_version;
use dependable_core::semver::python::Constraint;
use futures::FutureExt;
use futures::future::BoxFuture;
use futures::stream::StreamExt;
use reqwest::StatusCode;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::error::FetchError;
use crate::retry::retry_after;

pub mod crates_io;
pub mod go_proxy;
pub mod hex;
pub mod jsr;
pub mod maven_central;
pub mod npm;
pub mod nuget;
pub mod packagist;
pub mod pub_dev;
pub mod pypi;
mod repository;

pub use crates_io::CratesIoFetcher;
pub use go_proxy::GoProxyFetcher;
pub use hex::HexFetcher;
pub use jsr::JsrFetcher;
pub use maven_central::MavenCentralFetcher;
pub use npm::NpmFetcher;
pub use nuget::NuGetFetcher;
pub use packagist::PackagistFetcher;
pub use pub_dev::PubDevFetcher;
pub use pypi::PyPiFetcher;
pub use repository::Repository;

/// How a registry classifies an owner.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum OwnerKind {
    /// An individual account.
    #[default]
    User,
    /// A group account — a crates.io team, a GitHub organization.
    Team,
}

/// One owner, maintainer, or author of a package, as a registry describes them.
///
/// Registries disagree about what they publish: crates.io has a login and a
/// profile URL but never an email, npm has a name and an email but no profile,
/// PyPI has a single free-text author. Every field is therefore optional, and a
/// consumer should render whichever identifiers are present rather than assume
/// any particular one is.
///
/// At least one of `name`, `login`, or `email` is set on every owner a fetcher
/// produces — see [`Owner::is_anonymous`], which the fetchers filter on.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Owner {
    /// Display name, as the registry spells it ("David Tolnay").
    pub name: Option<String>,
    /// Registry username, without any sigil ("dtolnay").
    pub login: Option<String>,
    /// Contact email, where the registry publishes one.
    pub email: Option<String>,
    /// Profile or homepage URL for this owner.
    pub url: Option<String>,
    /// Whether this is an individual or a group.
    pub kind: OwnerKind,
}

impl Owner {
    /// An owner known only by a display name — what a registry that publishes a
    /// bare string, such as Hex or PyPI, gives us.
    #[must_use]
    pub fn named(name: impl Into<String>) -> Self {
        Self {
            name: Some(name.into()),
            ..Self::default()
        }
    }

    /// Whether this owner carries no identifier at all.
    ///
    /// A registry can return an owner record whose every name field is null; it
    /// tells a reader nothing, so fetchers drop it rather than render a blank.
    #[must_use]
    pub fn is_anonymous(&self) -> bool {
        self.name.is_none() && self.login.is_none() && self.email.is_none()
    }

    /// The best human-readable label available, preferring a real name over a
    /// login over a bare email.
    #[must_use]
    pub fn display_name(&self) -> Option<&str> {
        self.name
            .as_deref()
            .or(self.login.as_deref())
            .or(self.email.as_deref())
    }
}

/// The public metadata a registry publishes about a package.
///
/// Every field is optional because coverage varies by registry: crates.io exposes
/// all of it, most registries expose some of it, and a few expose none. A `None`
/// means "this registry did not tell us", never "the package has none" — a
/// distinction a UI must preserve rather than render as an empty string.
///
/// `#[non_exhaustive]`: build via [`PackageMetadata::default`] and fill in fields,
/// so later additions don't break the fetchers that produce it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct PackageMetadata {
    /// One-line summary of what the package does.
    pub description: Option<String>,
    /// Source repository URL.
    pub repository: Option<String>,
    /// Project homepage URL.
    pub homepage: Option<String>,
    /// Hosted API documentation URL.
    pub documentation: Option<String>,
    /// SPDX license expression of the *newest* version, as the registry reports it.
    ///
    /// Not whichever version a project has resolved, which may be licensed differently.
    /// Use [`PackageMetadata::licenses`] for that.
    pub license: Option<String>,
    /// License expressions keyed by version, for whichever versions this answer states one
    /// for. A missing key means "not published to us", never "unlicensed".
    pub licenses: BTreeMap<String, String>,
    /// Owners, maintainers, or authors, as the registry names them.
    pub owners: Vec<Owner>,
    /// All-time download count, where the registry publishes one.
    pub downloads: Option<u64>,
    /// When the *newest* version was published (RFC 3339).
    ///
    /// This describes the latest release, not whichever version a project has
    /// resolved. Use [`PackageMetadata::published_at`] for that.
    pub latest_published: Option<String>,
    /// Publish dates keyed by version (RFC 3339), for whichever versions the
    /// registry listed in the same response.
    ///
    /// Coverage varies and is never guaranteed to be complete: PyPI may list
    /// only the newest release, and no registry is obliged to date every one.
    /// A missing key means "not published to us", never "never published".
    pub published: BTreeMap<String, String>,
    /// Whether the newest version has been yanked / withdrawn.
    pub yanked: bool,
    /// The minimum supported Rust version, for registries that record one.
    pub msrv: Option<String>,
}

impl PackageMetadata {
    /// When a specific version was published, if the registry dated it.
    ///
    /// This is the honest answer for a resolved dependency;
    /// [`PackageMetadata::latest_published`] describes a different version and
    /// reads as wrong when shown beside one a project actually depends on.
    #[must_use]
    pub fn published_at(&self, version: &str) -> Option<&str> {
        self.published.get(version).map(String::as_str)
    }

    /// Whether the registry supplied nothing at all, so a caller can report
    /// "no metadata published" rather than rendering an empty panel.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// The versions fetched from a registry for one package.
///
/// `#[non_exhaustive]`: build via [`FetchedVersions::new`] so future fields don't
/// break the registry fetchers that produce it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct FetchedVersions {
    /// The versions a new install may choose, newest first. Withdrawn ones are only here
    /// when there is nothing else.
    pub versions: Vec<String>,
    /// Named channels: npm's dist-tags.
    pub tags: BTreeMap<String, String>,
    /// Versions their publisher withdrew or no longer maintains, and why: `yanked`,
    /// `retracted: …`, `deprecated: …`, `abandoned: …`.
    pub withdrawn: BTreeMap<String, String>,
    /// Why the package as a whole was withdrawn, where that holds for versions that are not
    /// listed too, such as the branches of a Composer package.
    #[serde(default)]
    pub package_withdrawn: Option<String>,
    /// The Python versions each release says it needs, where it says so.
    pub requires_python: BTreeMap<String, String>,
    /// Available feature-flag names for the newest version, where the registry
    /// exposes them (crates.io). Empty otherwise; surfaced by `list --features`.
    pub features: Vec<String>,
    /// Which of [`RegistryFetcher::repositories`] answered, by position. `None` for a
    /// fetcher that asks one registry.
    #[serde(default)]
    pub repository: Option<usize>,
}

impl FetchedVersions {
    /// A result from a `versions` list, newest first.
    #[must_use]
    pub fn new(versions: Vec<String>) -> Self {
        Self {
            versions,
            ..Self::default()
        }
    }

    /// Take the `withdrawn` versions out of the choosable ones, unless that leaves none.
    #[must_use]
    pub fn withdrawing(mut self, withdrawn: BTreeMap<String, String>) -> Self {
        if self.versions.iter().any(|v| !withdrawn.contains_key(v)) {
            self.versions.retain(|v| !withdrawn.contains_key(v));
        }
        self.withdrawn = withdrawn;
        self
    }

    /// This, unless it is empty: see [`FetchError::EmptyVersionList`].
    fn unless_empty(self, package: &str) -> Result<Self, FetchError> {
        if self.versions.is_empty() {
            return Err(FetchError::EmptyVersionList {
                package: package.to_owned(),
            });
        }
        Ok(self)
    }

    /// Attach the available feature-flag names (crates.io sparse index).
    #[must_use]
    pub fn with_features(mut self, features: Vec<String>) -> Self {
        self.features = features;
        self
    }

    /// Say which of [`RegistryFetcher::repositories`] answered.
    #[must_use]
    pub fn from_repository(mut self, position: usize) -> Self {
        self.repository = Some(position);
        self
    }

    /// Name the version a channel points at.
    #[must_use]
    pub fn with_tag(mut self, name: impl Into<String>, version: impl Into<String>) -> Self {
        self.tags.insert(name.into(), version.into());
        self
    }

    /// Only what the oldest Python `project` supports can install, unless that is nothing.
    #[must_use]
    pub fn for_python(&self, project: &Constraint) -> Self {
        let mut fetched = self.clone();
        let Some(oldest) = project.minimum() else {
            return fetched;
        };
        let runs = |version: &String| {
            let needs = self.requires_python.get(version);
            needs
                .and_then(|needs| Constraint::parse(needs))
                .is_none_or(|needs| needs.contains(oldest))
        };
        if self.versions.iter().any(runs) {
            fetched.versions.retain(runs);
        }
        fetched
    }

    /// Why `version` was withdrawn, if it was, by itself or with its whole package.
    #[must_use]
    pub fn withdrawal(&self, ecosystem: Ecosystem, version: &str) -> Option<&str> {
        self.listed_withdrawal(ecosystem, version)
            .or(self.package_withdrawn.as_deref())
    }

    /// Why `version` was withdrawn, where the registry says so of that version.
    fn listed_withdrawal(&self, ecosystem: Ecosystem, version: &str) -> Option<&str> {
        self.withdrawn.get(version).map(String::as_str).or_else(|| {
            self.withdrawn
                .iter()
                .find(|(held, _)| same_version(ecosystem, held, version))
                .map(|(_, why)| why.as_str())
        })
    }

    /// Whether the registry lists `version`, withdrawn or not.
    #[must_use]
    pub fn lists(&self, ecosystem: Ecosystem, version: &str) -> bool {
        self.listed_withdrawal(ecosystem, version).is_some()
            || self
                .versions
                .iter()
                .any(|held| held == version || same_version(ecosystem, held, version))
    }
}

/// The longest body that is read. npm stops a package's document at 100 MB, and nothing
/// else comes near that.
const MAX_BODY: usize = 128 * 1024 * 1024;

/// Read the whole body of `response`, or `None` where it is longer than [`MAX_BODY`].
///
/// One that breaks off is a transport failure, which is worth asking again about. Whether
/// what arrived makes sense is for the caller to say.
pub(crate) async fn read_body(response: reqwest::Response) -> Result<Option<Vec<u8>>, FetchError> {
    read_up_to(response, MAX_BODY).await
}

/// The limit is on what the body unpacks to, so a small answer cannot become a huge one.
async fn read_up_to(
    mut response: reqwest::Response,
    limit: usize,
) -> Result<Option<Vec<u8>>, FetchError> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if body.len() + chunk.len() > limit {
            return Ok(None);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Some(body))
}

/// `body` as text, without a byte order mark.
pub(crate) fn text(body: &[u8]) -> Cow<'_, str> {
    String::from_utf8_lossy(body.strip_prefix(b"\xef\xbb\xbf").unwrap_or(body))
}

/// The body of a registry's answer about `package`. A status that `is_absent` is the
/// registry saying that it does not have it.
async fn body(
    response: reqwest::Response,
    package: &str,
    is_absent: fn(StatusCode) -> bool,
) -> Result<Vec<u8>, FetchError> {
    let status = response.status();
    if is_absent(status) {
        return Err(FetchError::NotFound(package.to_owned()));
    }
    if !status.is_success() {
        return Err(FetchError::Status {
            code: status.as_u16(),
            package: package.to_owned(),
            retry_after: retry_after(response.headers()),
        });
    }
    read_body(response)
        .await?
        .ok_or_else(|| FetchError::Decode {
            package: package.to_owned(),
            detail: format!("it is longer than {} MiB", MAX_BODY / (1024 * 1024)),
        })
}

/// The JSON document in a registry's answer about `package`. See [`body`].
async fn document<T: DeserializeOwned>(
    response: reqwest::Response,
    package: &str,
    is_absent: fn(StatusCode) -> bool,
) -> Result<T, FetchError> {
    let body = body(response, package, is_absent).await?;
    serde_json::from_slice(&body).map_err(|e| FetchError::Decode {
        package: package.to_owned(),
        detail: e.to_string(),
    })
}

/// The one status most registries say "no such package" with.
fn not_found(status: StatusCode) -> bool {
    status == StatusCode::NOT_FOUND
}

/// Leave out the versions that are not semver, unless that leaves none: a registry that
/// lists only those still has the package.
fn drop_unreadable(versions: &mut Vec<String>) {
    let readable = |v: &String| Version::parse(v).is_ok();
    if versions.iter().any(readable) {
        versions.retain(readable);
    }
}

/// Sort versions newest-first by their ecosystem's rules, those it cannot read last.
///
/// Versions that compare equal are ordered by their text, so the order they arrived in
/// never shows.
fn newest_first(ecosystem: Ecosystem, versions: &mut [String]) {
    let readable = |v: &str| compare_versions(ecosystem, v, v).is_some();
    versions.sort_by(|a, b| {
        readable(b)
            .cmp(&readable(a))
            .then_with(|| compare_versions(ecosystem, b, a).unwrap_or(Ordering::Equal))
            .then_with(|| b.cmp(a))
    });
}

/// Whether two spellings name one release. A NuGet project may write `4.8` for what the
/// registry lists as `4.8.0`, and Packagist may list `6.7` for what a run asks about as
/// `6.7.0`. Maven publishes each spelling as its own artifact, so there
/// only the same text is the same release.
fn same_version(ecosystem: Ecosystem, a: &str, b: &str) -> bool {
    if ecosystem == Ecosystem::CSharp {
        return nuget_same_version(a, b);
    }
    if ecosystem == Ecosystem::Php {
        return full_version(a).is_some_and(|a| full_version(b) == Some(a));
    }
    compare_versions(ecosystem, a, b) == Some(Ordering::Equal)
}

/// Fetches available versions for a package from a registry.
///
/// Object-safe (returns a [`BoxFuture`]) so a high-level checker can hold one
/// fetcher per ecosystem behind `Arc<dyn RegistryFetcher>`. Adding an ecosystem is
/// purely additive: implement this trait and register it on the checker builder.
pub trait RegistryFetcher: Send + Sync {
    /// Fetch all available versions for `name`.
    ///
    /// # Errors
    /// Returns [`FetchError`] if the request fails, or the answer cannot be read or is empty
    /// ([`FetchError::EmptyVersionList`]). An empty list that is returned counts as an
    /// answer, and is cached.
    fn fetch_versions<'a>(
        &'a self,
        name: &'a str,
    ) -> BoxFuture<'a, Result<FetchedVersions, FetchError>>;

    /// Fetch the registry's public metadata for `name`.
    ///
    /// Version checking never needs this, so it is a separate request made only
    /// when something is actually going to display it. Registries that publish no
    /// such endpoint keep the default and report `None`, which a caller renders as
    /// "not available" rather than as absent metadata.
    ///
    /// # Errors
    /// Returns [`FetchError`] if the request fails or the response cannot be
    /// decoded. A package that simply has no metadata is `Ok(None)`, not an error.
    fn fetch_metadata<'a>(
        &'a self,
        name: &'a str,
    ) -> BoxFuture<'a, Result<Option<PackageMetadata>, FetchError>> {
        let _ = name;
        futures::future::ready(Ok(None)).boxed()
    }

    /// The license of `version` of `name`, keyed by version, with those of any other
    /// versions the same answer happens to state.
    ///
    /// A version is left out when the registry gives no license for it, or gives only that
    /// of another release: a package can change its license. The default reads
    /// [`fetch_metadata`](Self::fetch_metadata). A registry with a smaller answer, or whose
    /// metadata describes only the newest release, overrides it.
    ///
    /// # Errors
    /// As [`fetch_metadata`](Self::fetch_metadata).
    fn fetch_licenses<'a>(
        &'a self,
        name: &'a str,
        version: &'a str,
    ) -> BoxFuture<'a, Result<BTreeMap<String, String>, FetchError>> {
        let _ = version;
        async move {
            let metadata = self.fetch_metadata(name).await?;
            Ok(metadata.map(|m| m.licenses).unwrap_or_default())
        }
        .boxed()
    }

    /// Whether `version` of `name` exists although the version list does not have it.
    ///
    /// Asked before a version in use is reported as missing. Registries whose list is
    /// complete keep the default.
    ///
    /// # Errors
    /// Returns [`FetchError`] if the request fails.
    fn has_unlisted<'a>(
        &'a self,
        name: &'a str,
        version: &'a str,
    ) -> BoxFuture<'a, Result<bool, FetchError>> {
        let _ = (name, version);
        futures::future::ready(Ok(false)).boxed()
    }

    /// Why `name` must not be looked up outside this machine's own registries, if so.
    fn withheld(&self, name: &str) -> Option<String> {
        let _ = name;
        None
    }

    /// The registry root this fetcher talks to, for cache scoping.
    ///
    /// Two runs against different indexes must not share cached answers: a private
    /// mirror and the public registry publish different version lists for the same
    /// package name, and an entry that records only `(ecosystem, name)` lets one serve
    /// the other. Returning `None` opts out of scoping entirely.
    ///
    /// This is the fetcher's *default* root. A fetcher that sends some names elsewhere
    /// must also override [`registry_root_for`](Self::registry_root_for), which is what
    /// the cache key is actually derived from.
    fn registry_root(&self) -> Option<&str> {
        None
    }

    /// The registry root a lookup of `name` actually queries.
    ///
    /// Defaults to [`registry_root`](Self::registry_root), which is right for a fetcher
    /// that sends every name to one host. A fetcher that routes per name — npm sends an
    /// `@scope` package to the registry `.npmrc` configures for that scope — overrides
    /// this, so a version list fetched from one host is never cached under, and read
    /// back as the answer of, another.
    ///
    /// It is also the root a failed lookup of `name` is reported under, in
    /// `ManifestCheck::unreachable_registries`: a refusal names the host that was
    /// actually asked, not the fetcher's default.
    fn registry_root_for(&self, name: &str) -> Option<&str> {
        let _ = name;
        self.registry_root()
    }

    /// The repositories this fetcher asks in order. [`fetch_versions`](Self::fetch_versions)
    /// answers from the first that has the package. Empty for a fetcher that asks one
    /// registry about a name.
    ///
    /// Whether a name is private is then known only from the answer, so a fetcher that
    /// returns any must say which one gave it ([`FetchedVersions::from_repository`]), and
    /// report one that did not answer as [`FetchError::Repository`]. A package of a
    /// repository that is not [public](Repository::is_public) is never looked up in advisory
    /// data. The list and its order also scope the cache.
    fn repositories(&self) -> &[Repository] {
        &[]
    }

    /// Fetch the versions of `name` from one of [`repositories`](Self::repositories) only,
    /// by position.
    ///
    /// Asked of a public repository after another public one that has `name` but not the
    /// version in use. A fetcher with several repositories must implement it. The default
    /// has none, and says so.
    ///
    /// # Errors
    /// As [`fetch_versions`](Self::fetch_versions).
    fn fetch_versions_in<'a>(
        &'a self,
        name: &'a str,
        repository: usize,
    ) -> BoxFuture<'a, Result<FetchedVersions, FetchError>> {
        let _ = repository;
        futures::future::ready(Err(FetchError::NotFound(name.to_owned()))).boxed()
    }
}

/// The license `licenses` holds for `version`, which may be spelled differently there.
pub(crate) fn license_of<'a, L>(
    ecosystem: Ecosystem,
    licenses: &'a BTreeMap<String, L>,
    version: &str,
) -> Option<&'a L> {
    licenses.get(version).or_else(|| {
        licenses
            .iter()
            .find(|(held, _)| same_version(ecosystem, held, version))
            .map(|(_, license)| license)
    })
}

/// Fetch the feature flags each of `names` declares, from one registry, concurrently.
///
/// Only registries whose version listing carries feature data — crates.io — return
/// anything; everywhere else the flags are empty and the name is omitted. Every name is
/// sent to this one registry, so a caller must leave out those that come from another:
/// [`Checker`](crate::Checker) does, and gives [`ManifestCheck::features`](crate::ManifestCheck::features).
///
/// `names` is taken as given, so a caller that wants one request per distinct
/// package must deduplicate before calling. Per-package failures are
/// **swallowed** and packages that declare no features are omitted, so an absent
/// key means "nothing to show", never "this failed".
pub async fn fetch_features(
    fetcher: &dyn RegistryFetcher,
    names: &[String],
    concurrency: usize,
) -> BTreeMap<String, Vec<String>> {
    futures::stream::iter(names)
        .map(|name| async move {
            let features = fetcher
                .fetch_versions(name)
                .await
                .ok()
                .map(|fetched| fetched.features)
                .filter(|features| !features.is_empty())?;
            Some((name.clone(), features))
        })
        .buffer_unordered(concurrency.max(1))
        .filter_map(|entry| async move { entry })
        .collect()
        .await
}

/// Whether `ecosystem`'s registry publishes package metadata at all.
///
/// Five of the ten registries implement no metadata endpoint this crate can read —
/// the Go module proxy, JSR, NuGet, pub.dev, and Maven Central — so for those the honest
/// answer to "what license is this?" is "we cannot ask", not "none". A caller
/// showing license data uses this to say so rather than rendering a blank column.
#[must_use]
pub fn publishes_metadata(ecosystem: Ecosystem) -> bool {
    matches!(
        ecosystem,
        Ecosystem::Rust | Ecosystem::Npm | Ecosystem::Python | Ecosystem::Php | Ecosystem::Elixir
    )
}

#[cfg(test)]
mod tests {
    use wiremock::matchers::any;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;

    #[tokio::test]
    async fn a_body_past_the_limit_is_not_read() {
        let server = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200).set_body_string("12345678"))
            .mount(&server)
            .await;
        for (limit, read) in [(8, Some(b"12345678".to_vec())), (7, None)] {
            let response = reqwest::get(server.uri()).await.unwrap();
            assert_eq!(read_up_to(response, limit).await.unwrap(), read, "{limit}");
        }
    }

    #[test]
    fn a_byte_order_mark_is_not_part_of_the_text() {
        assert_eq!(text(b"\xef\xbb\xbfa"), "a");
        assert_eq!(text(b"a"), "a");
    }

    #[test]
    fn unreadable_versions_are_left_out_only_beside_readable_ones() {
        let kept = |versions: &[&str]| {
            let mut versions: Vec<String> = versions.iter().map(|v| (*v).to_owned()).collect();
            drop_unreadable(&mut versions);
            versions
        };
        assert_eq!(kept(&["1.0.0", "1.0.0.1"]), ["1.0.0"]);
        assert_eq!(kept(&["1.0.0.1"]), ["1.0.0.1"]);
    }
}
