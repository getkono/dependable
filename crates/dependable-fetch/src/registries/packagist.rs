//! The Packagist fetcher for PHP/Composer (`repo.packagist.org` metadata v2).

use std::collections::{BTreeMap, HashMap};

use ::semver::Version;
use futures::FutureExt;
use futures::future::BoxFuture;
use serde::Deserialize;
use serde_json::{Map, Value};

use super::{FetchedVersions, Owner, OwnerKind, PackageMetadata, RegistryFetcher};
use crate::error::FetchError;

const DEFAULT_REGISTRY: &str = "https://repo.packagist.org";

/// Fetches package versions from a Packagist-compatible repository.
#[derive(Clone)]
pub struct PackagistFetcher {
    client: reqwest::Client,
    base_url: String,
}

#[derive(Deserialize)]
struct Metadata {
    #[serde(default)]
    packages: HashMap<String, Vec<Release>>,
}

#[derive(Deserialize)]
struct Release {
    version: String,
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

/// The license of each of `releases`, by version.
///
/// In a `minified` document a release without a `license` has that of the one before it,
/// and `"__unset"` is how one says it has none.
fn licenses(releases: &[Map<String, Value>], minified: bool) -> BTreeMap<String, String> {
    let mut found = BTreeMap::new();
    let mut current = None;
    for release in releases {
        match release.get("license") {
            Some(stated) => current = license_text(stated),
            None if minified => {}
            None => current = None,
        }
        if let (Some(license), Some(version)) = (&current, text(release, "version")) {
            found.insert(strip_v(version), license.clone());
        }
    }
    found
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
            let url = self.url(name);
            let resp = self.client.get(&url).send().await?;
            let status = resp.status();
            if status == reqwest::StatusCode::NOT_FOUND {
                return Err(FetchError::NotFound(name.to_string()));
            }
            if !status.is_success() {
                return Err(FetchError::Status {
                    code: status.as_u16(),
                    package: name.to_string(),
                });
            }
            let metadata: Metadata = resp.json().await.map_err(|e| FetchError::Decode {
                package: name.to_string(),
                detail: e.to_string(),
            })?;

            let mut versions: Vec<String> = metadata
                .packages
                .iter()
                .filter(|(listed, _)| listed.eq_ignore_ascii_case(name))
                .flat_map(|(_, releases)| releases)
                .map(|r| strip_v(&r.version))
                .filter(|v| Version::parse(v).is_ok())
                .collect();
            sort_desc(&mut versions);
            Ok(FetchedVersions::new(versions))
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
            let status = resp.status();
            if status == reqwest::StatusCode::NOT_FOUND {
                return Err(FetchError::NotFound(name.to_string()));
            }
            if !status.is_success() {
                return Err(FetchError::Status {
                    code: status.as_u16(),
                    package: name.to_string(),
                });
            }
            let body: MetadataDoc = resp.json().await.map_err(|e| FetchError::Decode {
                package: name.to_string(),
                detail: e.to_string(),
            })?;

            // Packagist lists a package's releases newest-first.
            let Some(releases) = body.packages.into_values().next() else {
                return Ok(None);
            };
            let published: BTreeMap<String, String> = releases
                .iter()
                .filter_map(|r| Some((strip_v(text(r, "version")?), text(r, "time")?.to_owned())))
                .collect();
            let licenses = licenses(&releases, body.minified.is_some());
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
