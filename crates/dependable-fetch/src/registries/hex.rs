//! The Hex fetcher for Elixir (`hex.pm/api/packages/<name>`).

use std::collections::BTreeMap;

use ::semver::Version;
use futures::FutureExt;
use futures::future::BoxFuture;
use serde::Deserialize;

use super::{
    FetchedVersions, Owner, PackageMetadata, RegistryFetcher, document, drop_unreadable, not_found,
};
use crate::error::FetchError;

const DEFAULT_REGISTRY: &str = "https://hex.pm";

/// Fetches package versions from a Hex-compatible API.
#[derive(Clone)]
pub struct HexFetcher {
    client: reqwest::Client,
    base_url: String,
}

#[derive(Deserialize)]
struct Package {
    #[serde(default)]
    releases: Vec<Release>,
    /// The releases that were retired, by version.
    #[serde(default)]
    retirements: BTreeMap<String, Retirement>,
}

#[derive(Deserialize)]
struct Release {
    version: String,
}

#[derive(Deserialize)]
struct Retirement {
    /// `invalid`, `security`, `deprecated`, `renamed` or `other`.
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    message: Option<String>,
}

impl Retirement {
    /// `retired: invalid; the publisher's message`, without the parts that are not stated.
    fn describe(&self) -> String {
        // A publisher can write anything, and this is shown on one line.
        let said: Vec<String> = [&self.reason, &self.message]
            .into_iter()
            .flatten()
            .map(|part| part.split_whitespace().collect::<Vec<_>>().join(" "))
            .filter(|part| !part.is_empty())
            .collect();
        if said.is_empty() {
            "retired".to_owned()
        } else {
            format!("retired: {}", said.join("; "))
        }
    }
}

impl HexFetcher {
    /// A fetcher against the public Hex API.
    #[must_use]
    pub fn new(client: reqwest::Client) -> Self {
        Self {
            client,
            base_url: DEFAULT_REGISTRY.to_string(),
        }
    }

    /// A fetcher against an alternate Hex-compatible API.
    #[must_use]
    pub fn with_registry(client: reqwest::Client, registry_url: impl Into<String>) -> Self {
        Self {
            client,
            base_url: registry_url.into().trim_end_matches('/').to_string(),
        }
    }
}

/// The Hex package response, narrowed to what we render.
#[derive(Deserialize)]
struct PackageMeta {
    #[serde(default)]
    meta: HexMeta,
    #[serde(default)]
    downloads: HexDownloads,
    #[serde(default)]
    releases: Vec<DatedRelease>,
    #[serde(default)]
    docs_html_url: Option<String>,
}

#[derive(Deserialize, Default)]
struct HexMeta {
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    licenses: Vec<String>,
    #[serde(default)]
    links: std::collections::HashMap<String, String>,
    #[serde(default)]
    maintainers: Vec<String>,
}

#[derive(Deserialize, Default)]
struct HexDownloads {
    #[serde(default)]
    all: Option<u64>,
}

#[derive(Deserialize)]
struct DatedRelease {
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    inserted_at: Option<String>,
}

/// The `links` key naming a source repository, by Hex convention.
fn hex_repository(links: &std::collections::HashMap<String, String>) -> Option<String> {
    ["GitHub", "Github", "github", "Source", "Repository"]
        .iter()
        .find_map(|key| links.get(*key).cloned())
}

impl RegistryFetcher for HexFetcher {
    fn registry_root(&self) -> Option<&str> {
        Some(&self.base_url)
    }

    fn fetch_versions<'a>(
        &'a self,
        name: &'a str,
    ) -> BoxFuture<'a, Result<FetchedVersions, FetchError>> {
        async move {
            let url = format!("{}/api/packages/{name}", self.base_url);
            let resp = self.client.get(&url).send().await?;
            let package: Package = document(resp, name, not_found).await?;

            let withdrawn = package
                .retirements
                .iter()
                .map(|(version, retired)| (version.clone(), retired.describe()))
                .collect();
            let mut versions: Vec<String> =
                package.releases.into_iter().map(|r| r.version).collect();
            drop_unreadable(&mut versions);
            sort_desc(&mut versions);
            Ok(FetchedVersions::new(versions)
                .unless_empty(name)?
                .withdrawing(withdrawn))
        }
        .boxed()
    }

    fn fetch_metadata<'a>(
        &'a self,
        name: &'a str,
    ) -> BoxFuture<'a, Result<Option<PackageMetadata>, FetchError>> {
        async move {
            let url = format!("{}/api/packages/{name}", self.base_url);
            let resp = self.client.get(&url).send().await?;
            let body: PackageMeta = document(resp, name, not_found).await?;

            let license = (!body.meta.licenses.is_empty()).then(|| body.meta.licenses.join(" OR "));
            // Hex keeps one license for the package, which each publish replaces, so it is
            // that of the release published last. A backport may not be the newest version.
            let described = body
                .releases
                .iter()
                .rev()
                .max_by_key(|release| release.inserted_at.as_deref())
                .and_then(|release| release.version.clone());

            Ok(Some(PackageMetadata {
                description: body.meta.description,
                repository: hex_repository(&body.meta.links),
                homepage: body.meta.links.get("Homepage").cloned(),
                documentation: body.docs_html_url,
                licenses: described.zip(license.clone()).into_iter().collect(),
                license,
                // Hex publishes maintainers as bare strings and nothing more.
                owners: body
                    .meta
                    .maintainers
                    .into_iter()
                    .filter(|m| !m.trim().is_empty())
                    .map(Owner::named)
                    .collect(),
                downloads: body.downloads.all,
                // Hex lists releases newest-first.
                latest_published: body.releases.iter().find_map(|r| r.inserted_at.clone()),
                published: body
                    .releases
                    .into_iter()
                    .filter_map(|r| Some((r.version?, r.inserted_at?)))
                    .collect(),
                yanked: false,
                msrv: None,
            }))
        }
        .boxed()
    }
}

/// Sort versions newest-first, those that cannot be read last. Equal versions are
/// ordered by their text, so the order they arrived in never shows.
fn sort_desc(versions: &mut [String]) {
    versions.sort_by_cached_key(|v| std::cmp::Reverse((Version::parse(v).ok(), v.clone())));
}
