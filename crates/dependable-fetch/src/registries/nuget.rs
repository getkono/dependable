//! The NuGet fetcher for C#/.NET (the V3 registration API at `api.nuget.org`).
//!
//! The registration index (`registration5-gz-semver2/<id>/index.json`, gzip —
//! transparently decompressed by the shared client) is paginated: each page either
//! inlines its version leaves or references them by `@id`. Referenced pages are
//! fetched concurrently via a [`JoinSet`]. Versions are returned as raw NuGet
//! strings, sorted newest-first by their semver interpretation; the evaluation
//! layer converts them to semver for comparison.
//!
//! Each leaf also says whether its publisher unlisted or deprecated the release, so
//! reporting that takes no further request.

use std::collections::BTreeMap;

use ::semver::Version;
use dependable_core::semver::nuget::nuget_to_semver;
use futures::FutureExt;
use futures::future::BoxFuture;
use serde::Deserialize;
use tokio::task::JoinSet;

use super::{FetchedVersions, RegistryFetcher};
use crate::error::FetchError;

const DEFAULT_REGISTRY: &str = "https://api.nuget.org";

/// Fetches package versions from a NuGet V3 registration API.
#[derive(Clone)]
pub struct NuGetFetcher {
    client: reqwest::Client,
    base_url: String,
}

#[derive(Deserialize)]
struct RegistrationIndex {
    #[serde(default)]
    items: Vec<RegistrationPage>,
}

#[derive(Deserialize)]
struct RegistrationPage {
    /// The page's own URL, present when its leaves are not inlined.
    #[serde(rename = "@id")]
    id: Option<String>,
    /// Inlined version leaves (present on small packages).
    items: Option<Vec<RegistrationLeaf>>,
}

#[derive(Deserialize)]
struct PageResponse {
    #[serde(default)]
    items: Vec<RegistrationLeaf>,
}

#[derive(Deserialize)]
struct RegistrationLeaf {
    #[serde(rename = "catalogEntry")]
    catalog_entry: CatalogEntry,
}

#[derive(Deserialize)]
struct CatalogEntry {
    version: String,
    /// Whether searches offer the release. One that does not say is listed.
    listed: Option<bool>,
    deprecation: Option<Deprecation>,
}

impl CatalogEntry {
    fn is_unlisted(&self) -> bool {
        self.listed == Some(false)
    }

    /// Why nothing should newly install this release, if its publisher said so.
    fn withdrawal(&self) -> Option<String> {
        let deprecated = self.deprecation.as_ref().map(Deprecation::describe);
        match (self.is_unlisted(), deprecated) {
            (false, deprecated) => deprecated,
            (true, None) => Some("unlisted".to_owned()),
            (true, Some(deprecated)) => Some(format!("unlisted; {deprecated}")),
        }
    }
}

#[derive(Deserialize)]
struct Deprecation {
    /// `Legacy`, `CriticalBugs` or `Other`.
    reasons: Option<Vec<String>>,
    message: Option<String>,
    #[serde(rename = "alternatePackage")]
    alternate_package: Option<AlternatePackage>,
}

#[derive(Deserialize)]
struct AlternatePackage {
    id: String,
    /// The versions of it to use; `*` is any.
    range: Option<String>,
}

impl Deprecation {
    /// `deprecated: Legacy; use Other.Package; the publisher's message`, without the
    /// parts the publisher left out.
    fn describe(&self) -> String {
        let reasons = self.reasons.as_deref().unwrap_or_default().join(", ");
        let replacement = self.alternate_package.as_ref().map(|package| {
            let range = package.range.as_deref().map(str::trim);
            match range.filter(|range| !range.is_empty() && *range != "*") {
                Some(range) => format!("use {} {range}", package.id),
                None => format!("use {}", package.id),
            }
        });
        // Publishers write the message in a multi-line box, and this is shown on one line.
        let message = self.message.as_deref().unwrap_or_default();
        let message = message.split_whitespace().collect::<Vec<_>>().join(" ");
        let said: Vec<String> = [Some(reasons), replacement, Some(message)]
            .into_iter()
            .flatten()
            .filter(|part| !part.is_empty())
            .collect();
        if said.is_empty() {
            "deprecated".to_owned()
        } else {
            format!("deprecated: {}", said.join("; "))
        }
    }
}

impl NuGetFetcher {
    /// A fetcher against the public NuGet gallery.
    #[must_use]
    pub fn new(client: reqwest::Client) -> Self {
        Self {
            client,
            base_url: DEFAULT_REGISTRY.to_string(),
        }
    }

    /// A fetcher against an alternate NuGet V3 source.
    #[must_use]
    pub fn with_registry(client: reqwest::Client, registry_url: impl Into<String>) -> Self {
        Self {
            client,
            base_url: registry_url.into().trim_end_matches('/').to_string(),
        }
    }
}

impl RegistryFetcher for NuGetFetcher {
    fn registry_root(&self) -> Option<&str> {
        Some(&self.base_url)
    }

    fn fetch_versions<'a>(
        &'a self,
        name: &'a str,
    ) -> BoxFuture<'a, Result<FetchedVersions, FetchError>> {
        async move {
            let id = name.to_ascii_lowercase();
            let url = format!(
                "{}/v3/registration5-gz-semver2/{id}/index.json",
                self.base_url
            );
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
            let index: RegistrationIndex = resp.json().await.map_err(|e| FetchError::Decode {
                package: name.to_string(),
                detail: e.to_string(),
            })?;

            let mut entries: Vec<CatalogEntry> = Vec::new();
            let mut set: JoinSet<Result<Vec<CatalogEntry>, FetchError>> = JoinSet::new();
            for page in index.items {
                if let Some(leaves) = page.items {
                    entries.extend(leaves.into_iter().map(|l| l.catalog_entry));
                } else if let Some(page_url) = page.id {
                    let client = self.client.clone();
                    let pkg = name.to_string();
                    set.spawn(async move { fetch_page(&client, &page_url, &pkg).await });
                }
            }
            while let Some(joined) = set.join_next().await {
                match joined {
                    Ok(Ok(page_entries)) => entries.extend(page_entries),
                    Ok(Err(e)) => return Err(e),
                    Err(join_err) => {
                        return Err(FetchError::Decode {
                            package: name.to_string(),
                            detail: join_err.to_string(),
                        });
                    }
                }
            }

            Ok(offer(entries))
        }
        .boxed()
    }
}

/// What a new install may choose among `entries`, and what was withdrawn from it.
///
/// A deprecated release is still offered to searches and an unlisted one is not, so where
/// nothing is free of both, only the deprecated ones that are listed are choosable.
fn offer(entries: Vec<CatalogEntry>) -> FetchedVersions {
    let withdrawn: BTreeMap<String, String> = entries
        .iter()
        .filter_map(|entry| Some((entry.version.clone(), entry.withdrawal()?)))
        .collect();
    let any_listed = entries.iter().any(|entry| !entry.is_unlisted());
    let mut versions: Vec<String> = entries
        .into_iter()
        .filter(|entry| !any_listed || !entry.is_unlisted())
        .map(|entry| entry.version)
        .collect();
    sort_desc(&mut versions);
    FetchedVersions::new(versions).withdrawing(withdrawn)
}

/// Fetch one referenced registration page and collect its catalog entries.
async fn fetch_page(
    client: &reqwest::Client,
    url: &str,
    package: &str,
) -> Result<Vec<CatalogEntry>, FetchError> {
    let resp = client.get(url).send().await?;
    if !resp.status().is_success() {
        return Err(FetchError::Status {
            code: resp.status().as_u16(),
            package: package.to_string(),
        });
    }
    let page: PageResponse = resp.json().await.map_err(|e| FetchError::Decode {
        package: package.to_string(),
        detail: e.to_string(),
    })?;
    Ok(page.items.into_iter().map(|l| l.catalog_entry).collect())
}

/// Sort versions newest-first, those that cannot be read last. Equal versions are
/// ordered by their text, so the order they arrived in never shows.
fn sort_desc(versions: &mut [String]) {
    versions.sort_by_cached_key(|v| {
        std::cmp::Reverse((
            nuget_to_semver(v).and_then(|s| Version::parse(&s).ok()),
            v.clone(),
        ))
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// NuGet appends remote registration pages in the order their fetches complete,
    /// and `AWSSDK.Core` — 24 remote pages — has its `4.0.7` group straddling a page
    /// boundary.
    ///
    /// The sort compares translations, and two versions can translate alike, so a
    /// stable sort left every tie group in the order it arrived in. Breaking the tie
    /// on the version string makes the order **total**, so one input set has exactly
    /// one sorted form however it was assembled.
    #[test]
    fn sorting_is_total_so_the_arrival_order_cannot_survive_it() {
        let published = ["4.0.7.2", "4.0.7.1", "4.0.7", "4.0.6"];
        let expected = {
            let mut first: Vec<String> = published.iter().map(|v| (*v).to_string()).collect();
            sort_desc(&mut first);
            first
        };
        // Every ordering of the same set, so nothing positional can survive.
        let mut order: Vec<usize> = (0..published.len()).collect();
        let mut seen = 0;
        loop {
            let mut shuffled: Vec<String> =
                order.iter().map(|i| published[*i].to_string()).collect();
            sort_desc(&mut shuffled);
            assert_eq!(shuffled, expected, "arrived as {order:?}");
            seen += 1;
            // Next permutation, in place.
            let Some(pivot) = (0..order.len() - 1)
                .rev()
                .find(|i| order[*i] < order[i + 1])
            else {
                break;
            };
            let swap = (pivot + 1..order.len())
                .rev()
                .find(|i| order[*i] > order[pivot])
                .expect("a successor above the pivot");
            order.swap(pivot, swap);
            order[pivot + 1..].reverse();
        }
        assert_eq!(seen, 24, "every ordering was tried");
    }
}
