//! The Packagist fetcher for PHP/Composer (`repo.packagist.org` metadata v2).

use std::collections::{BTreeMap, HashMap};

use ::semver::Version;
use futures::FutureExt;
use futures::future::BoxFuture;
use serde::Deserialize;
use serde_json::{Map, Value};

use super::{
    FetchedVersions, Owner, OwnerKind, PackageMetadata, RegistryFetcher, document, drop_unreadable,
    not_found,
};
use crate::error::FetchError;

const DEFAULT_REGISTRY: &str = "https://repo.packagist.org";

/// Fetches package versions from a Packagist-compatible repository.
#[derive(Clone)]
pub struct PackagistFetcher {
    client: reqwest::Client,
    base_url: String,
}

impl PackagistFetcher {
    /// A fetcher against the public Packagist repository.
    #[must_use]
    pub fn new(client: reqwest::Client) -> Self {
        Self {
            client,
            base_url: DEFAULT_REGISTRY.to_string(),
        }
    }

    /// Where the versions of `name` are. Composer names have no case, and are lowercase here.
    fn url(&self, name: &str) -> String {
        format!("{}/p2/{}.json", self.base_url, name.to_ascii_lowercase())
    }

    /// Where the versions of `name` that are branches are, such as `dev-main`.
    fn branches_url(&self, name: &str) -> String {
        format!(
            "{}/p2/{}~dev.json",
            self.base_url,
            name.to_ascii_lowercase()
        )
    }

    /// The versions the document at `url` lists for `name`, which may be none.
    async fn releases(&self, name: &str, url: &str) -> Result<FetchedVersions, FetchError> {
        let resp = self.client.get(url).send().await?;
        let listed: MetadataDoc = document(resp, name, not_found).await?;
        let minified = listed.minified.is_some();
        let mut versions = Vec::new();
        let mut withdrawn = BTreeMap::new();
        for (_, releases) in listed
            .packages
            .iter()
            .filter(|(listed, _)| listed.eq_ignore_ascii_case(name))
        {
            for release in releases {
                let version = text(release, "version").ok_or_else(|| FetchError::Decode {
                    package: name.to_owned(),
                    detail: "a release states no version".to_owned(),
                })?;
                versions.push(strip_v(version));
            }
            withdrawn.extend(by_version(releases, minified, "abandoned", abandonment));
        }
        // Packagist abandons a package, not a release, and says so on each one. The branches
        // are in another document, which need not be asked for to know that.
        let whole = versions.iter().all(|v| withdrawn.contains_key(v));
        let newest = versions.first().filter(|_| whole);
        let package_withdrawn = newest.and_then(|v| withdrawn.get(v)).cloned();
        drop_unreadable(&mut versions);
        sort_desc(&mut versions);
        let mut fetched = FetchedVersions::new(versions).withdrawing(withdrawn);
        fetched.package_withdrawn = package_withdrawn;
        Ok(fetched)
    }

    /// A fetcher against an alternate Composer repository.
    #[must_use]
    pub fn with_registry(client: reqwest::Client, registry_url: impl Into<String>) -> Self {
        Self {
            client,
            base_url: registry_url.into().trim_end_matches('/').to_string(),
        }
    }
}

/// The Packagist p2 response, narrowed to what we render.
#[derive(Deserialize)]
struct MetadataDoc {
    #[serde(default)]
    packages: HashMap<String, Vec<Map<String, Value>>>,
    /// `composer/2.0` when each release states only what differs from the one before it.
    #[serde(default)]
    minified: Option<String>,
}

/// What `read` makes of the `key` each of `releases` states, by version.
///
/// In a `minified` document a release without the key has what the one before it has, and
/// `"__unset"` is how one says it has none.
fn by_version(
    releases: &[Map<String, Value>],
    minified: bool,
    key: &str,
    read: fn(&Value) -> Option<String>,
) -> BTreeMap<String, String> {
    let mut found = BTreeMap::new();
    let mut current = None;
    for release in releases {
        match release.get(key) {
            Some(stated) => current = read(stated),
            None if minified => {}
            None => current = None,
        }
        if let (Some(read), Some(version)) = (&current, text(release, "version")) {
            found.insert(strip_v(version), read.clone());
        }
    }
    found
}

/// `true`, or the name of the package to use instead.
fn abandonment(stated: &Value) -> Option<String> {
    match stated {
        Value::Bool(true) => Some("abandoned".to_owned()),
        Value::String(other) if other != "__unset" && !other.trim().is_empty() => {
            Some(format!("abandoned: use {}", other.trim()))
        }
        _ => None,
    }
}

/// The licenses in a list, any of which may be chosen.
fn license_text(stated: &Value) -> Option<String> {
    let names: Vec<&str> = stated
        .as_array()?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    (!names.is_empty()).then(|| names.join(" OR "))
}

fn text<'a>(release: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    release.get(key)?.as_str()
}

/// The newest release, which every document states in full.
#[derive(Deserialize)]
struct DetailedRelease {
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    homepage: Option<String>,
    #[serde(default)]
    authors: Vec<Author>,
    #[serde(default)]
    source: Option<Source>,
    #[serde(default)]
    time: Option<String>,
}

/// Composer authors carry contact details we can attribute a package with.
#[derive(Deserialize)]
struct Author {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    homepage: Option<String>,
}

impl From<Author> for Owner {
    fn from(a: Author) -> Self {
        Owner {
            name: a.name,
            login: None,
            email: a.email,
            url: a.homepage,
            kind: OwnerKind::User,
        }
    }
}

#[derive(Deserialize)]
struct Source {
    #[serde(default)]
    url: Option<String>,
}

impl RegistryFetcher for PackagistFetcher {
    fn registry_root(&self) -> Option<&str> {
        Some(&self.base_url)
    }

    fn fetch_versions<'a>(
        &'a self,
        name: &'a str,
    ) -> BoxFuture<'a, Result<FetchedVersions, FetchError>> {
        async move {
            let mut fetched = self.releases(name, &self.url(name)).await?;
            if fetched.versions.is_empty() {
                // One that never tagged a release, as `roave/security-advisories` has not,
                // lists its branches in a document of their own. Without that document
                // the empty answer stands.
                fetched = match self.releases(name, &self.branches_url(name)).await {
                    Err(FetchError::NotFound(_)) => fetched,
                    branches => branches?,
                };
            }
            fetched.unless_empty(name)
        }
        .boxed()
    }

    fn fetch_metadata<'a>(
        &'a self,
        name: &'a str,
    ) -> BoxFuture<'a, Result<Option<PackageMetadata>, FetchError>> {
        async move {
            let url = self.url(name);
            let resp = self.client.get(&url).send().await?;
            let body: MetadataDoc = document(resp, name, not_found).await?;

            // Packagist lists a package's releases newest-first.
            let Some(releases) = body.packages.into_values().next() else {
                return Ok(None);
            };
            let published: BTreeMap<String, String> = releases
                .iter()
                .filter_map(|r| Some((strip_v(text(r, "version")?), text(r, "time")?.to_owned())))
                .collect();
            let licenses = by_version(&releases, body.minified.is_some(), "license", license_text);
            let Some(newest) = releases.into_iter().next() else {
                return Ok(None);
            };
            let license = newest.get("license").and_then(license_text);
            let newest: DetailedRelease =
                serde_json::from_value(Value::Object(newest)).map_err(|e| FetchError::Decode {
                    package: name.to_string(),
                    detail: e.to_string(),
                })?;

            Ok(Some(PackageMetadata {
                description: newest.description,
                repository: newest.source.and_then(|s| s.url),
                homepage: newest.homepage,
                documentation: None,
                license,
                licenses,
                owners: newest
                    .authors
                    .into_iter()
                    .map(Owner::from)
                    .filter(|o| !o.is_anonymous())
                    .collect(),
                downloads: None,
                latest_published: newest.time,
                published,
                yanked: false,
                msrv: None,
            }))
        }
        .boxed()
    }
}

/// Strip a single leading `v` from a composer version tag.
fn strip_v(version: &str) -> String {
    version.strip_prefix('v').unwrap_or(version).to_string()
}

/// Sort versions newest-first, those that cannot be read last. Equal versions are
/// ordered by their text, so the order they arrived in never shows.
fn sort_desc(versions: &mut [String]) {
    versions.sort_by_cached_key(|v| std::cmp::Reverse((Version::parse(v).ok(), v.clone())));
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::path;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn a_name_is_looked_up_in_lowercase() {
        let server = MockServer::start().await;
        let body =
            r#"{"packages": {"guzzlehttp/psr7": [{"version": "2.0.0", "license": ["MIT"]}]}}"#;
        Mock::given(path("/p2/guzzlehttp/psr7.json"))
            .respond_with(ResponseTemplate::new(200).set_body_string(body))
            .mount(&server)
            .await;
        let fetcher = PackagistFetcher::with_registry(reqwest::Client::new(), server.uri());
        let found = fetcher.fetch_versions("GuzzleHttp/psr7").await.unwrap();
        assert_eq!(found.versions, ["2.0.0"]);
        let found = fetcher.fetch_metadata("GuzzleHttp/psr7").await.unwrap();
        assert_eq!(found.unwrap().license.as_deref(), Some("MIT"));
    }
}
