//! The crates.io sparse-index fetcher.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use ::semver::Version;
use futures::FutureExt;
use futures::future::BoxFuture;
use serde::Deserialize;
use tokio::sync::Mutex;
use tokio::time::Instant;

use super::{FetchedVersions, Owner, OwnerKind, PackageMetadata, RegistryFetcher};
use crate::error::FetchError;

const DEFAULT_INDEX: &str = "https://index.crates.io";

/// The crates.io web API, which serves the metadata the sparse index does not
/// carry (repository, license, homepage, owners, downloads).
const DEFAULT_API: &str = "https://crates.io/api/v1";

/// The least time between two requests to the web API: its crawler policy allows one a
/// second. The sparse index is a CDN and has no such limit.
const API_INTERVAL: Duration = Duration::from_secs(1);

/// Fetches crate versions from a crates.io-compatible sparse index.
#[derive(Clone)]
pub struct CratesIoFetcher {
    client: reqwest::Client,
    base_url: String,
    auth: Option<String>,
    /// The crates.io web API base, or `None` for an alternate registry, which
    /// serves a sparse index but no such API.
    api_url: Option<String>,
    /// When the next API request may be sent. Shared by clones, since the limit is on all
    /// of them together.
    api_turn: Arc<Mutex<Option<Instant>>>,
}

#[derive(Deserialize)]
struct IndexLine {
    vers: String,
    #[serde(default)]
    yanked: bool,
    /// Feature name → the features/deps it enables.
    #[serde(default)]
    features: BTreeMap<String, Vec<String>>,
    /// Newer index table for features that enable optional dependencies; merged
    /// with `features` so the full set is reported.
    #[serde(default)]
    features2: BTreeMap<String, Vec<String>>,
}

impl IndexLine {
    /// The sorted, de-duplicated feature-flag names this version declares.
    fn feature_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .features
            .keys()
            .chain(self.features2.keys())
            .cloned()
            .collect();
        names.sort();
        names.dedup();
        names
    }
}

impl CratesIoFetcher {
    /// A fetcher against the public crates.io index.
    #[must_use]
    pub fn new(client: reqwest::Client) -> Self {
        Self {
            client,
            base_url: DEFAULT_INDEX.to_string(),
            auth: None,
            api_url: Some(DEFAULT_API.to_string()),
            api_turn: Arc::default(),
        }
    }

    /// A fetcher against an alternate sparse index, with an optional auth token.
    ///
    /// A Cargo `sparse+` scheme prefix (as stored in `config.toml`, e.g.
    /// `sparse+https://…/index/`) is accepted and stripped; a trailing slash is
    /// trimmed. The token, when present, is sent verbatim in the `Authorization`
    /// header on every request.
    #[must_use]
    pub fn with_registry(
        client: reqwest::Client,
        index_url: impl Into<String>,
        auth: Option<String>,
    ) -> Self {
        let raw = index_url.into();
        let base_url = raw
            .strip_prefix("sparse+")
            .unwrap_or(&raw)
            .trim_end_matches('/')
            .to_string();
        // The crates.io API describes crates.io. Pointing at the public index —
        // which is what the default config does — still means crates.io, so the
        // API applies; any other index is a different registry, and asking
        // crates.io about its crates would return the wrong package entirely.
        let api_url = (base_url == DEFAULT_INDEX).then(|| DEFAULT_API.to_string());
        Self {
            client,
            base_url,
            auth,
            api_url,
            api_turn: Arc::default(),
        }
    }

    /// Whether this fetcher can serve package metadata, i.e. whether its index is
    /// crates.io itself rather than an alternate registry.
    #[must_use]
    pub fn has_metadata_api(&self) -> bool {
        self.api_url.is_some()
    }

    /// Point the metadata client at a different crates.io API base (for testing).
    #[must_use]
    pub fn with_api_url(mut self, api_url: impl Into<String>) -> Self {
        self.api_url = Some(api_url.into().trim_end_matches('/').to_string());
        self
    }

    /// Send one GET to the web API, once [`API_INTERVAL`] has passed since the last.
    async fn api_get(&self, url: String) -> Result<reqwest::Response, FetchError> {
        {
            // Held while waiting, so requests go out in the order they were asked for.
            let mut next = self.api_turn.lock().await;
            if let Some(at) = *next {
                tokio::time::sleep_until(at).await;
            }
            *next = Some(Instant::now() + API_INTERVAL);
        }
        Ok(self.client.get(url).send().await?)
    }

    /// What the web API says about `name`, or `None` for an alternate registry, which
    /// serves an index but no such API.
    async fn describe(&self, name: &str) -> Result<Option<CrateResponse>, FetchError> {
        let Some(api) = self.api_url.as_deref() else {
            return Ok(None);
        };
        let resp = self.api_get(format!("{api}/crates/{name}")).await?;
        let status = resp.status();
        if is_absent(status) {
            return Err(FetchError::NotFound(name.to_string()));
        }
        if !status.is_success() {
            return Err(FetchError::Status {
                code: status.as_u16(),
                package: name.to_string(),
            });
        }
        let body = resp.json().await.map_err(|e| FetchError::Decode {
            package: name.to_string(),
            detail: e.to_string(),
        })?;
        Ok(Some(body))
    }
}

/// The `GET /api/v1/crates/{name}` response, narrowed to what we render.
#[derive(Deserialize)]
struct CrateResponse {
    #[serde(rename = "crate")]
    krate: CrateInfo,
    #[serde(default)]
    versions: Vec<VersionInfo>,
}

impl CrateResponse {
    /// The license of every release that states one.
    fn licenses(&self) -> BTreeMap<String, String> {
        self.versions
            .iter()
            .filter_map(|v| Some((v.num.clone()?, v.license.clone()?)))
            .collect()
    }
}

#[derive(Deserialize)]
struct CrateInfo {
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    homepage: Option<String>,
    #[serde(default)]
    documentation: Option<String>,
    #[serde(default)]
    repository: Option<String>,
    #[serde(default)]
    downloads: Option<u64>,
}

#[derive(Deserialize)]
struct VersionInfo {
    #[serde(default)]
    num: Option<String>,
    #[serde(default)]
    license: Option<String>,
    #[serde(default)]
    yanked: bool,
    #[serde(default)]
    rust_version: Option<String>,
    #[serde(default)]
    created_at: Option<String>,
}

/// The `GET /api/v1/crates/{name}/owners` response.
///
/// crates.io splits ownership across two arrays. A crate owned only by a team
/// has an empty `users`, so reading just that array reports a well-owned crate
/// as having no owners at all.
#[derive(Deserialize)]
struct OwnersResponse {
    #[serde(default)]
    users: Vec<ApiOwner>,
    #[serde(default)]
    teams: Vec<ApiOwner>,
}

#[derive(Deserialize)]
struct ApiOwner {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    login: Option<String>,
    #[serde(default)]
    url: Option<String>,
}

impl ApiOwner {
    fn into_owner(self, kind: OwnerKind) -> Owner {
        Owner {
            name: self.name,
            login: self.login,
            // crates.io does not publish owner emails on this endpoint.
            email: None,
            url: self.url,
            kind,
        }
    }
}

impl RegistryFetcher for CratesIoFetcher {
    fn registry_root(&self) -> Option<&str> {
        Some(&self.base_url)
    }

    fn fetch_versions<'a>(
        &'a self,
        name: &'a str,
    ) -> BoxFuture<'a, Result<FetchedVersions, FetchError>> {
        async move {
            let url = format!("{}/{}", self.base_url, index_path(name));
            let mut req = self.client.get(&url);
            if let Some(token) = &self.auth {
                req = req.header(reqwest::header::AUTHORIZATION, token);
            }
            let resp = req.send().await?;
            let status = resp.status();
            if is_absent(status) {
                return Err(FetchError::NotFound(name.to_string()));
            }
            if !status.is_success() {
                return Err(FetchError::Status {
                    code: status.as_u16(),
                    package: name.to_string(),
                });
            }
            let body = resp.text().await?;
            parse_index(&body).map_err(|error| match error {
                // The package name is only known here, at the call site.
                FetchError::Decode { detail, .. } => FetchError::Decode {
                    package: name.to_owned(),
                    detail,
                },
                other => other,
            })
        }
        .boxed()
    }

    fn fetch_metadata<'a>(
        &'a self,
        name: &'a str,
    ) -> BoxFuture<'a, Result<Option<PackageMetadata>, FetchError>> {
        async move {
            let (Some(api), Some(body)) = (self.api_url.as_deref(), self.describe(name).await?)
            else {
                return Ok(None);
            };
            let licenses = body.licenses();

            // Every listed release is dated in this same response, so the whole
            // version -> date map costs nothing beyond what we already fetched.
            let published: BTreeMap<String, String> = body
                .versions
                .iter()
                .filter_map(|v| Some((v.num.clone()?, v.created_at.clone()?)))
                .collect();

            // Per-version fields come from the newest release the API lists first.
            let newest = body.versions.first();
            let mut meta = PackageMetadata {
                description: body.krate.description,
                repository: body.krate.repository,
                homepage: body.krate.homepage,
                documentation: body.krate.documentation,
                license: newest.and_then(|v| v.license.clone()),
                licenses,
                owners: Vec::new(),
                downloads: body.krate.downloads,
                latest_published: newest.and_then(|v| v.created_at.clone()),
                published,
                yanked: newest.is_some_and(|v| v.yanked),
                msrv: newest.and_then(|v| v.rust_version.clone()),
            };

            // Owners are a second endpoint. They are enrichment, not the point:
            // a failure here must not cost the caller everything else.
            if let Ok(resp) = self.api_get(format!("{api}/crates/{name}/owners")).await
                && resp.status().is_success()
                && let Ok(owners) = resp.json::<OwnersResponse>().await
            {
                meta.owners = owners
                    .users
                    .into_iter()
                    .map(|o| o.into_owner(OwnerKind::User))
                    .chain(
                        owners
                            .teams
                            .into_iter()
                            .map(|o| o.into_owner(OwnerKind::Team)),
                    )
                    .filter(|o| !o.is_anonymous())
                    .collect();
            }

            Ok(Some(meta))
        }
        .boxed()
    }

    /// Without the owners, which are a second request.
    fn fetch_licenses<'a>(
        &'a self,
        name: &'a str,
        _version: &'a str,
    ) -> BoxFuture<'a, Result<BTreeMap<String, String>, FetchError>> {
        async move {
            let body = self.describe(name).await?;
            Ok(body.map(|body| body.licenses()).unwrap_or_default())
        }
        .boxed()
    }
}

/// Whether a registry response means "this crate does not exist", as opposed to the
/// registry failing to answer.
///
/// Cargo's sparse-index protocol treats `404`, `410` and `451` alike as "crate does
/// not exist". Only `404` was recognised, so a `410` or `451` marked the whole
/// registry unreachable and turned a `--fail-on` gate into exit 2 over one crate.
fn is_absent(status: reqwest::StatusCode) -> bool {
    matches!(
        status,
        reqwest::StatusCode::NOT_FOUND
            | reqwest::StatusCode::GONE
            | reqwest::StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS
    )
}

/// Parse the newline-delimited JSON index body into versions, newest-first, with
/// yanked releases set apart. The newest version's declared feature flags are
/// attached for `list --features`.
fn parse_index(body: &str) -> Result<FetchedVersions, FetchError> {
    let mut malformed = 0usize;
    let mut entries: Vec<IndexLine> = body
        .lines()
        .filter(|line| !line.trim().is_empty())
        .filter_map(|line| match serde_json::from_str::<IndexLine>(line) {
            Ok(entry) => Some(entry),
            Err(_) => {
                malformed += 1;
                None
            }
        })
        .collect();
    // A partially corrupt body is the dangerous case, not a wholly broken one: dropping
    // the bad lines leaves a plausible-looking but *short* version list, and if the
    // newest release was among them the dependency reports up to date. A body we cannot
    // read in full is an error, so the caller retries or reports rather than believing it.
    if malformed > 0 {
        return Err(FetchError::Decode {
            package: String::new(),
            detail: format!("{malformed} malformed line(s) in the sparse index response"),
        });
    }
    entries.sort_by(|a, b| cmp_vers_desc(&a.vers, &b.vers));
    let features = entries
        .iter()
        .find(|line| !line.yanked)
        .or(entries.first())
        .map(IndexLine::feature_names)
        .unwrap_or_default();
    let withdrawn = entries
        .iter()
        .filter(|line| line.yanked)
        .map(|line| (line.vers.clone(), "yanked".to_owned()))
        .collect();
    let versions: Vec<String> = entries.into_iter().map(|line| line.vers).collect();
    Ok(FetchedVersions::new(versions)
        .withdrawing(withdrawn)
        .with_features(features))
}

/// Order two version strings newest-first, falling back to reverse lexical order
/// for anything that does not parse as semver.
fn cmp_vers_desc(a: &str, b: &str) -> std::cmp::Ordering {
    match (Version::parse(a), Version::parse(b)) {
        (Ok(va), Ok(vb)) => vb.cmp(&va),
        _ => b.cmp(a),
    }
}

/// The path of a crate in the sparse index. Lengths and splits are in characters: an
/// alternate registry may hold a name that is not ASCII.
#[must_use]
pub fn index_path(name: &str) -> String {
    let lower = name.to_lowercase();
    let part = |from: usize, len: usize| lower.chars().skip(from).take(len).collect::<String>();
    match lower.chars().count() {
        0 => lower,
        n @ 1..=2 => format!("{n}/{lower}"),
        3 => format!("3/{}/{lower}", part(0, 1)),
        _ => format!("{}/{}/{lower}", part(0, 2), part(2, 2)),
    }
}

#[cfg(test)]
mod tests {
    use dependable_core::Ecosystem;

    use super::*;

    #[test]
    fn index_paths_follow_prefix_rules() {
        assert_eq!(index_path("a"), "1/a");
        assert_eq!(index_path("ab"), "2/ab");
        assert_eq!(index_path("abc"), "3/a/abc");
        assert_eq!(index_path("serde"), "se/rd/serde");
        assert_eq!(index_path("tokio"), "to/ki/tokio");
        assert_eq!(index_path("Serde"), "se/rd/serde"); // lowercased
    }

    #[test]
    fn parses_ndjson_and_filters_yanked() {
        let body = concat!(
            "{\"name\":\"x\",\"vers\":\"1.0.0\",\"yanked\":false}\n",
            "{\"name\":\"x\",\"vers\":\"1.1.0\",\"yanked\":true}\n",
            "{\"name\":\"x\",\"vers\":\"1.2.0\",\"yanked\":false}\n",
        );
        let fetched = parse_index(body).expect("a well-formed index body");
        assert_eq!(fetched.versions, vec!["1.2.0", "1.0.0"]);
        assert_eq!(fetched.versions.first().map(String::as_str), Some("1.2.0"));
        assert!(fetched.features.is_empty()); // no features declared
    }

    #[test]
    fn parses_features_from_the_newest_version() {
        let body = concat!(
            "{\"name\":\"x\",\"vers\":\"1.0.0\",\"yanked\":false,\"features\":{\"legacy\":[]}}\n",
            "{\"name\":\"x\",\"vers\":\"2.0.0\",\"yanked\":false,\"features\":{\"default\":[\"std\"],\"derive\":[\"x-derive\"]},\"features2\":{\"rc\":[\"dep:rc\"]}}\n",
        );
        let fetched = parse_index(body).expect("a well-formed index body");
        assert_eq!(fetched.versions, vec!["2.0.0", "1.0.0"]);
        // Newest version (2.0.0) only, merging `features` + `features2`, sorted.
        assert_eq!(fetched.features, vec!["default", "derive", "rc"]);
    }

    /// A partially corrupt body is the dangerous case: dropping the unreadable lines
    /// leaves a plausible-looking but short version list, and if the newest release was
    /// among them the dependency reports up to date.
    #[test]
    fn a_malformed_index_line_is_an_error_not_a_shorter_list() {
        let body = concat!(
            "{\"name\":\"serde\",\"vers\":\"1.0.0\",\"yanked\":false}\n",
            "{\"name\":\"serde\",\"vers\":\"1.2.0\",\"yank\n",
        );
        assert!(
            parse_index(body).is_err(),
            "a truncated line was silently dropped"
        );
    }

    /// Cargo's three "crate does not exist" answers, and nothing else.
    #[test]
    fn the_sparse_index_not_found_answers_are_absence() {
        use reqwest::StatusCode;
        for status in [
            StatusCode::NOT_FOUND,
            StatusCode::GONE,
            StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS,
        ] {
            assert!(is_absent(status), "{status}");
        }
        for status in [
            StatusCode::OK,
            StatusCode::FORBIDDEN,
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::BAD_GATEWAY,
        ] {
            assert!(!is_absent(status), "{status}");
        }
    }

    /// With nothing else to offer, the yanked releases are what there is to compare with.
    #[test]
    fn an_index_of_only_yanked_releases_still_answers() {
        let body = concat!(
            "{\"name\":\"x\",\"vers\":\"1.0.0\",\"yanked\":true}\n",
            "{\"name\":\"x\",\"vers\":\"1.1.0\",\"yanked\":true}\n",
        );
        let fetched = parse_index(body).unwrap();
        assert_eq!(fetched.versions, ["1.1.0", "1.0.0"]);
        assert_eq!(fetched.withdrawal(Ecosystem::Rust, "1.0.0"), Some("yanked"));
        assert!(!fetched.lists(Ecosystem::Rust, "1.2.0"));
    }

    #[test]
    fn a_name_that_is_not_ascii_has_a_path() {
        assert_eq!(index_path("é"), "1/é");
        assert_eq!(index_path("日本語"), "3/日/日本語");
        assert_eq!(index_path("éàüö"), "éà/üö/éàüö");
    }

    /// Blank lines are not corruption; the index body ends with one.
    #[test]
    fn blank_lines_are_not_treated_as_corruption() {
        let body = "{\"name\":\"serde\",\"vers\":\"1.0.0\",\"yanked\":false}\n\n";
        let fetched = parse_index(body).expect("a trailing newline is not a malformed line");
        assert_eq!(fetched.versions, vec!["1.0.0"]);
    }
}
