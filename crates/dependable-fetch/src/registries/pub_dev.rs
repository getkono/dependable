//! The pub.dev fetcher for Dart / Flutter (`pub.dev/api/packages/<name>`).

use std::collections::BTreeMap;

use ::semver::Version;
use futures::FutureExt;
use futures::future::BoxFuture;
use serde::Deserialize;

use super::{FetchedVersions, RegistryFetcher, document, drop_unreadable, not_found};
use crate::error::FetchError;

const DEFAULT_REGISTRY: &str = "https://pub.dev";

/// Fetches package versions from a pub.dev-compatible repository.
#[derive(Clone)]
pub struct PubDevFetcher {
    client: reqwest::Client,
    base_url: String,
}

#[derive(Deserialize)]
struct Package {
    #[serde(default)]
    versions: Vec<VersionEntry>,
    #[serde(default)]
    latest: Option<VersionEntry>,
    /// Its publisher no longer maintains the package, in any version.
    #[serde(default, rename = "isDiscontinued")]
    is_discontinued: bool,
    /// The package to use in its place.
    #[serde(default, rename = "replacedBy")]
    replaced_by: Option<String>,
}

#[derive(Deserialize)]
struct VersionEntry {
    version: String,
    #[serde(default)]
    retracted: bool,
}

impl PubDevFetcher {
    /// A fetcher against the public pub.dev repository.
    #[must_use]
    pub fn new(client: reqwest::Client) -> Self {
        Self {
            client,
            base_url: DEFAULT_REGISTRY.to_string(),
        }
    }

    /// A fetcher against an alternate pub repository.
    #[must_use]
    pub fn with_registry(client: reqwest::Client, registry_url: impl Into<String>) -> Self {
        Self {
            client,
            base_url: registry_url.into().trim_end_matches('/').to_string(),
        }
    }
}

impl RegistryFetcher for PubDevFetcher {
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

            let discontinued = package.is_discontinued.then(|| match &package.replaced_by {
                Some(other) => format!("discontinued: use {other}"),
                None => "discontinued".to_owned(),
            });
            let withdrawn: BTreeMap<String, String> = package
                .versions
                .iter()
                .filter_map(|entry| {
                    let retracted = entry.retracted.then(|| "retracted".to_owned());
                    Some((entry.version.clone(), retracted.or(discontinued.clone())?))
                })
                .collect();
            let mut versions: Vec<String> =
                package.versions.into_iter().map(|v| v.version).collect();
            drop_unreadable(&mut versions);
            sort_desc(&mut versions);
            let fetched = FetchedVersions::new(versions)
                .unless_empty(name)?
                .withdrawing(withdrawn);
            Ok(match package.latest {
                Some(latest) => fetched.with_tag("latest", latest.version),
                None => fetched,
            })
        }
        .boxed()
    }
}

/// Sort versions newest-first, those that cannot be read last. Equal versions are
/// ordered by their text, so the order they arrived in never shows.
fn sort_desc(versions: &mut [String]) {
    versions.sort_by_cached_key(|v| std::cmp::Reverse((Version::parse(v).ok(), v.clone())));
}
