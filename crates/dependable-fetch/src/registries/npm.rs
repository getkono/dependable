//! The npm registry fetcher (`registry.npmjs.org` and compatible registries).

use std::collections::{BTreeMap, HashMap};

use ::semver::Version;
use futures::FutureExt;
use futures::future::BoxFuture;
use serde::Deserialize;
use serde::de::IgnoredAny;

use super::{
    FetchedVersions, Owner, OwnerKind, PackageMetadata, RegistryFetcher, document, not_found,
};
use crate::error::FetchError;

const DEFAULT_REGISTRY: &str = "https://registry.npmjs.org";
/// The abbreviated-metadata Accept header — far smaller than the full packument.
const ABBREVIATED: &str = "application/vnd.npm.install-v1+json";

/// A private npm registry configured for a package scope (`@scope`): its base URL
/// and an optional bearer token. Built from `.npmrc` by the CLI.
#[derive(Clone, Debug)]
pub struct ScopedRegistry {
    /// The registry base URL for packages in this scope.
    pub registry: String,
    /// The bearer token to send, when the scope's registry is authenticated.
    pub token: Option<String>,
}

/// Fetches package versions from an npm-compatible registry.
///
/// Optionally carries `.npmrc`-derived auth: a bearer token for the default
/// registry and per-`@scope` private registries. Scoped packages route to their
/// scope's registry (with its token); everything else uses the default registry.
#[derive(Clone)]
pub struct NpmFetcher {
    client: reqwest::Client,
    base_url: String,
    default_token: Option<String>,
    scopes: HashMap<String, ScopedRegistry>,
}

#[derive(Deserialize)]
struct Packument {
    #[serde(default)]
    versions: HashMap<String, PublishedVersion>,
    #[serde(default, rename = "dist-tags")]
    dist_tags: BTreeMap<String, String>,
}

/// The full packument of a package that lists no versions, narrowed to why.
#[derive(Deserialize)]
struct Emptied {
    #[serde(default)]
    time: Times,
}

/// When each version was published, and whether the whole package was unpublished since.
#[derive(Deserialize, Default)]
struct Times {
    #[serde(default)]
    unpublished: Option<IgnoredAny>,
    /// By version, with `created` and `modified` among them.
    #[serde(flatten)]
    at: HashMap<String, String>,
}

#[derive(Deserialize)]
struct PublishedVersion {
    /// A message, or in old documents a boolean.
    #[serde(default)]
    deprecated: Option<serde_json::Value>,
}

impl PublishedVersion {
    fn withdrawal(&self) -> Option<String> {
        match self.deprecated.as_ref()? {
            serde_json::Value::String(why) if !why.trim().is_empty() => {
                Some(format!("deprecated: {}", why.trim()))
            }
            serde_json::Value::Bool(true) => Some("deprecated".to_owned()),
            _ => None,
        }
    }
}

#[derive(Deserialize, Default)]
struct DistTags {
    latest: Option<String>,
}

impl NpmFetcher {
    /// A fetcher against the public npm registry.
    #[must_use]
    pub fn new(client: reqwest::Client) -> Self {
        Self {
            client,
            base_url: DEFAULT_REGISTRY.to_string(),
            default_token: None,
            scopes: HashMap::new(),
        }
    }

    /// A fetcher against an alternate npm-compatible registry.
    #[must_use]
    pub fn with_registry(client: reqwest::Client, registry_url: impl Into<String>) -> Self {
        Self {
            client,
            base_url: registry_url.into().trim_end_matches('/').to_string(),
            default_token: None,
            scopes: HashMap::new(),
        }
    }

    /// Attach `.npmrc`-derived authentication: a bearer `default_token` for the
    /// base registry, and per-`@scope` private registries. Scoped packages route
    /// to their scope's registry (with its own token); everything else uses the
    /// base registry and `default_token`.
    #[must_use]
    pub fn with_auth(
        mut self,
        default_token: Option<String>,
        scopes: HashMap<String, ScopedRegistry>,
    ) -> Self {
        self.default_token = default_token;
        self.scopes = scopes;
        self
    }

    /// The `(registry base URL, bearer token)` to use for `name`: a scoped package
    /// (`@scope/pkg`) uses its scope's private registry when one is configured,
    /// otherwise the default registry and token.
    fn resolve(&self, name: &str) -> (&str, Option<&str>) {
        if let Some(scope) = package_scope(name)
            && let Some(scoped) = self.scopes.get(scope)
        {
            return (
                scoped.registry.trim_end_matches('/'),
                scoped.token.as_deref(),
            );
        }
        (&self.base_url, self.default_token.as_deref())
    }

    /// The document at `path` below the registry that `name` is routed to.
    async fn document<T: serde::de::DeserializeOwned>(
        &self,
        name: &str,
        path: &str,
    ) -> Result<T, FetchError> {
        let (registry, token) = self.resolve(name);
        let mut req = self.client.get(format!("{registry}/{path}"));
        if let Some(token) = token {
            req = req.header(reqwest::header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let resp = req.send().await?;
        document(resp, name, not_found).await
    }
}

/// The **full** packument, narrowed to what we render.
///
/// Version checking asks for the abbreviated document, which omits all of this;
/// metadata therefore needs its own request without that `Accept` header.
#[derive(Deserialize)]
struct FullPackument {
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    homepage: Option<String>,
    #[serde(default)]
    license: serde_json::Value,
    #[serde(default)]
    versions: HashMap<String, Licensed>,
    #[serde(default)]
    repository: Option<Repository>,
    #[serde(default)]
    maintainers: Vec<Maintainer>,
    #[serde(default)]
    time: Times,
    #[serde(default, rename = "dist-tags")]
    dist_tags: DistTags,
}

/// One version's own document, narrowed to its license.
#[derive(Deserialize)]
struct Licensed {
    #[serde(default)]
    license: serde_json::Value,
}

/// The license in a `license` field: an SPDX string, or in older packages
/// `{"type": "MIT", "url": "..."}`. Any other shape states none that can be read.
fn license_text(license: &serde_json::Value) -> Option<String> {
    let text = license.as_str().or_else(|| license.get("type")?.as_str())?;
    let text = text.trim();
    (!text.is_empty()).then(|| text.to_owned())
}

/// npm writes `repository` either as an object or as a bare shorthand string.
#[derive(Deserialize)]
#[serde(untagged)]
enum Repository {
    Url { url: String },
    Shorthand(String),
}

impl Repository {
    fn into_url(self) -> String {
        match self {
            Self::Url { url } => url,
            Self::Shorthand(s) => s,
        }
    }
}

/// npm publishes maintainers as `{"name": "...", "email": "..."}`.
#[derive(Deserialize)]
struct Maintainer {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    email: Option<String>,
}

impl From<Maintainer> for Owner {
    fn from(m: Maintainer) -> Self {
        Owner {
            name: m.name,
            login: None,
            email: m.email,
            url: None,
            kind: OwnerKind::User,
        }
    }
}

impl RegistryFetcher for NpmFetcher {
    fn registry_root(&self) -> Option<&str> {
        Some(&self.base_url)
    }

    fn registry_root_for(&self, name: &str) -> Option<&str> {
        Some(self.resolve(name).0)
    }

    fn fetch_versions<'a>(
        &'a self,
        name: &'a str,
    ) -> BoxFuture<'a, Result<FetchedVersions, FetchError>> {
        async move {
            let (registry, token) = self.resolve(name);
            let url = format!("{}/{}", registry, encode_name(name));
            let mut req = self
                .client
                .get(&url)
                .header(reqwest::header::ACCEPT, ABBREVIATED);
            if let Some(token) = token {
                req = req.header(reqwest::header::AUTHORIZATION, format!("Bearer {token}"));
            }
            let resp = req.send().await?;
            let packument: Packument = document(resp, name, not_found).await?;
            if packument.versions.is_empty() {
                // The abbreviated document does not say that a package was unpublished.
                let emptied: Emptied = self.document(name, &encode_name(name)).await?;
                if emptied.time.unpublished.is_some() {
                    return Err(FetchError::NotFound(name.to_owned()));
                }
            }

            let withdrawn = packument
                .versions
                .iter()
                .filter_map(|(version, entry)| Some((version.clone(), entry.withdrawal()?)))
                .collect();
            let mut versions: Vec<String> = packument.versions.into_keys().collect();
            sort_desc(&mut versions);
            let mut fetched = FetchedVersions::new(versions).withdrawing(withdrawn);
            fetched.tags = packument.dist_tags;
            fetched.unless_empty(name)
        }
        .boxed()
    }

    fn fetch_metadata<'a>(
        &'a self,
        name: &'a str,
    ) -> BoxFuture<'a, Result<Option<PackageMetadata>, FetchError>> {
        async move {
            // No abbreviated `Accept` header: that form carries none of this.
            let body: FullPackument = self.document(name, &encode_name(name)).await?;
            if body.versions.is_empty() && body.time.unpublished.is_some() {
                return Err(FetchError::NotFound(name.to_owned()));
            }

            // `time` is keyed by version, plus `created`/`modified` entries; the
            // publish date we want is the one for the version tagged `latest`.
            let latest_published = body
                .dist_tags
                .latest
                .as_deref()
                .and_then(|v| body.time.at.get(v).cloned())
                .or_else(|| body.time.at.get("modified").cloned());

            Ok(Some(PackageMetadata {
                description: body.description,
                repository: body.repository.map(Repository::into_url),
                homepage: body.homepage,
                documentation: None,
                license: license_text(&body.license),
                licenses: body
                    .versions
                    .into_iter()
                    .filter_map(|(version, own)| Some((version, license_text(&own.license)?)))
                    .collect(),
                owners: body
                    .maintainers
                    .into_iter()
                    .map(Owner::from)
                    .filter(|o| !o.is_anonymous())
                    .collect(),
                downloads: None,
                latest_published,
                // `time` also carries `created`/`modified` housekeeping keys,
                // which are not versions and must not be offered as one.
                published: body
                    .time
                    .at
                    .into_iter()
                    .filter(|(k, _)| k != "created" && k != "modified")
                    .collect(),
                yanked: false,
                msrv: None,
            }))
        }
        .boxed()
    }

    /// One version's document is a few kilobytes, where the whole packument can be tens of
    /// megabytes. A registry that serves only the packument is asked for that instead.
    fn fetch_licenses<'a>(
        &'a self,
        name: &'a str,
        version: &'a str,
    ) -> BoxFuture<'a, Result<BTreeMap<String, String>, FetchError>> {
        async move {
            let path = format!("{}/{version}", encode_name(name));
            match self.document::<Licensed>(name, &path).await {
                Ok(own) => Ok(license_text(&own.license)
                    .map(|license| (version.to_owned(), license))
                    .into_iter()
                    .collect()),
                Err(error) if error.is_permanent_absence() => {
                    let whole = self.fetch_metadata(name).await?;
                    Ok(whole.map(|m| m.licenses).unwrap_or_default())
                }
                Err(error) => Err(error),
            }
        }
        .boxed()
    }
}

/// URL-encode a package name: scoped names have their `/` percent-encoded
/// (`@scope/pkg` → `@scope%2fpkg`).
fn encode_name(name: &str) -> String {
    name.replace('/', "%2f")
}

/// The `@scope` of a scoped package name (`@scope/pkg` → `@scope`), if any.
fn package_scope(name: &str) -> Option<&str> {
    if !name.starts_with('@') {
        return None;
    }
    name.split_once('/').map(|(scope, _)| scope)
}

/// Sort versions newest-first, those that cannot be read last. Equal versions are
/// ordered by their text, so the order they arrived in never shows.
fn sort_desc(versions: &mut [String]) {
    versions.sort_by_cached_key(|v| std::cmp::Reverse((Version::parse(v).ok(), v.clone())));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_scoped_names() {
        assert_eq!(encode_name("react"), "react");
        assert_eq!(encode_name("@scope/pkg"), "@scope%2fpkg");
        assert_eq!(encode_name("@jsr/std__path"), "@jsr%2fstd__path");
    }

    #[test]
    fn detects_package_scope() {
        assert_eq!(package_scope("@corp/widget"), Some("@corp"));
        assert_eq!(package_scope("react"), None);
        assert_eq!(package_scope("@corp"), None); // no `/` -> not a scoped path
    }
}
