//! The Go module proxy fetcher (the `proxy.golang.org` protocol).

use std::collections::BTreeMap;

use ::semver::Version;
use dependable_core::Ecosystem;
use dependable_core::parsers::go_mod::{GoMod, STDLIB, go_release};
use futures::FutureExt;
use futures::future::BoxFuture;
use serde::Deserialize;

use super::{FetchedVersions, RegistryFetcher, newest_first};
use crate::error::FetchError;

const DEFAULT_PROXY: &str = "https://proxy.golang.org";

/// The tag [`FetchedVersions::tags`] carries when a newer major exists under another
/// path, as `path version`.
pub(crate) const NEXT_MAJOR: &str = "next-major";

/// Majors looked for beyond the one in use. Each is one request, and the search stops at
/// the first that does not exist.
const MAX_MAJORS: u64 = 20;

/// Fetches module versions from a Go module proxy.
#[derive(Clone)]
pub struct GoProxyFetcher {
    client: reqwest::Client,
    base_url: String,
    /// `GOPRIVATE` and `GONOPROXY` patterns.
    private: Vec<String>,
    /// Set when `GOPROXY` names nothing that can be asked.
    disabled: bool,
}

#[derive(Deserialize)]
struct LatestInfo {
    #[serde(rename = "Version")]
    version: String,
}

impl GoProxyFetcher {
    /// A fetcher against the public `proxy.golang.org`.
    #[must_use]
    pub fn new(client: reqwest::Client) -> Self {
        Self::with_proxy(client, DEFAULT_PROXY)
    }

    /// A fetcher against an alternate Go module proxy.
    #[must_use]
    pub fn with_proxy(client: reqwest::Client, proxy_url: impl Into<String>) -> Self {
        Self {
            client,
            base_url: proxy_url.into().trim_end_matches('/').to_string(),
            private: Vec::new(),
            disabled: false,
        }
    }

    /// Follow Go's own settings: `goproxy` as in `GOPROXY`, and comma-separated `private`
    /// patterns as in `GOPRIVATE`, whose modules are never looked up anywhere.
    #[must_use]
    pub fn with_go_env(mut self, goproxy: Option<&str>, private: &[&str]) -> Self {
        if let Some(goproxy) = goproxy.filter(|value| !value.trim().is_empty()) {
            let proxy = goproxy
                .split([',', '|'])
                .map(str::trim)
                .find(|entry| entry.starts_with("https://") || entry.starts_with("http://"));
            match proxy {
                Some(url) => self.base_url = url.trim_end_matches('/').to_owned(),
                None => self.disabled = true,
            }
        }
        self.private = private
            .iter()
            .flat_map(|list| list.split(','))
            .map(|pattern| pattern.trim().trim_end_matches('/').to_owned())
            .filter(|pattern| !pattern.is_empty())
            .collect();
        self
    }

    /// `GET <module>/<file>`: the body, or `None` when the proxy does not have it.
    async fn get(&self, name: &str, file: &str) -> Result<Option<String>, FetchError> {
        let url = format!("{}/{}/{file}", self.base_url, escape_module_path(name));
        body(self.client.get(&url), name).await
    }

    /// The Go releases, from the module the `go` command downloads toolchains from.
    async fn toolchains(&self) -> Result<FetchedVersions, FetchError> {
        if self.disabled {
            return Ok(FetchedVersions::new(Vec::new()));
        }
        // A private proxy may not mirror it, which leaves only "is there a newer Go?"
        // unanswered.
        let list = self
            .get("golang.org/toolchain", "@v/list")
            .await?
            .unwrap_or_default();
        let mut versions: Vec<String> = list
            .lines()
            .filter_map(|line| {
                go_release(
                    line.trim()
                        .strip_prefix("v0.0.1-go")?
                        .strip_suffix(".linux-amd64")?,
                )
            })
            .collect();
        newest_first(Ecosystem::Go, &mut versions);
        Ok(FetchedVersions::new(versions))
    }

    async fn module(&self, name: &str) -> Result<FetchedVersions, FetchError> {
        let mut versions = match self.get(name, "@v/list").await? {
            Some(list) => parse_list(&list),
            None => Vec::new(),
        };
        if versions.is_empty() {
            // A module that was never tagged has only pseudo-versions.
            let latest = self
                .get(name, "@latest")
                .await?
                .ok_or_else(|| FetchError::NotFound(name.to_owned()))?;
            let info: LatestInfo =
                serde_json::from_str(&latest).map_err(|e| FetchError::Decode {
                    package: name.to_owned(),
                    detail: e.to_string(),
                })?;
            versions.push(strip_v(&info.version));
        }
        // Authors retract and deprecate in the `go.mod` of their newest release. A
        // `+incompatible` version predates modules, so a real `go.mod` outranks it.
        let compatible = versions.iter().find(|v| !v.ends_with("+incompatible"));
        let stable = |v: &&String| Version::parse(v).is_ok_and(|v| v.pre.is_empty());
        let newest = versions
            .iter()
            .filter(|v| !v.ends_with("+incompatible"))
            .find(stable)
            .or(compatible)
            .or(versions.first());
        let file = match newest {
            Some(newest) => self.get(name, &format!("@v/v{newest}.mod")).await?,
            None => None,
        };
        // An old release may hold a file today's rules reject. It retracts nothing.
        let file = file
            .and_then(|text| GoMod::parse(&text).ok())
            .unwrap_or_default();
        let mut withdrawn: BTreeMap<String, String> = BTreeMap::new();
        for version in &versions {
            if let Some(retracted) = file.retracts.iter().find(|r| r.covers(version)) {
                withdrawn.insert(version.clone(), because("retracted", &retracted.why));
            } else if let Some(why) = &file.deprecated {
                withdrawn.insert(version.clone(), because("deprecated", why));
            }
        }
        let mut fetched = FetchedVersions::new(versions).withdrawing(withdrawn);
        // The proxy makes a `go.mod` up for a release without one: a lone `module` line.
        if file.go.is_some() || !file.requires.is_empty() {
            fetched.versions.retain(|v| !v.ends_with("+incompatible"));
        }
        if let Some(next) = self.newer_major(name).await? {
            fetched = fetched.with_tag(NEXT_MAJOR, next);
        }
        Ok(fetched)
    }

    /// The newest release of the highest major after `name`'s, as `path version`.
    async fn newer_major(&self, name: &str) -> Result<Option<String>, FetchError> {
        let Some((base, separator, major)) = split_major(name) else {
            return Ok(None);
        };
        let mut found = None;
        for major in (major + 1).max(2)..=major + MAX_MAJORS {
            let path = format!("{base}{separator}{major}");
            let url = format!("{}/{}/@v/list", self.base_url, escape_module_path(&path));
            // Most of these do not exist, and there is no need to make the proxy go and
            // look for them.
            let request = self.client.get(&url).header("Disable-Module-Fetch", "true");
            let stable = body(request, &path)
                .await?
                .map(|list| parse_list(&list))
                .unwrap_or_default()
                .into_iter()
                .find(|v| Version::parse(v).is_ok_and(|v| v.pre.is_empty()));
            match stable {
                Some(version) => found = Some(format!("{path} {version}")),
                None => break,
            }
        }
        Ok(found)
    }
}

fn because(what: &str, why: &str) -> String {
    if why.is_empty() {
        what.to_owned()
    } else {
        format!("{what}: {why}")
    }
}

/// Split a module path into what precedes its major version, the separator, and the
/// major: `/v` and 1 when it names none.
fn split_major(name: &str) -> Option<(&str, &'static str, u64)> {
    if name.starts_with("gopkg.in/") {
        let (base, major) = name.rsplit_once(".v")?;
        return Some((base, ".v", major.parse().ok()?));
    }
    match name.rsplit_once("/v") {
        Some((base, major)) if major.parse::<u64>().is_ok() => {
            Some((base, "/v", major.parse().ok()?))
        }
        _ => Some((name, "/v", 1)),
    }
}

/// Send `request`, whose answer is about `name`. `None` when the proxy does not have it.
async fn body(request: reqwest::RequestBuilder, name: &str) -> Result<Option<String>, FetchError> {
    let response = request.send().await?;
    let status = response.status();
    if is_absent(status) {
        return Ok(None);
    }
    if !status.is_success() {
        return Err(FetchError::Status {
            code: status.as_u16(),
            package: name.to_owned(),
        });
    }
    Ok(Some(response.text().await?))
}

impl RegistryFetcher for GoProxyFetcher {
    fn registry_root(&self) -> Option<&str> {
        Some(&self.base_url)
    }

    fn fetch_versions<'a>(
        &'a self,
        name: &'a str,
    ) -> BoxFuture<'a, Result<FetchedVersions, FetchError>> {
        async move {
            if name == STDLIB {
                self.toolchains().await
            } else {
                self.module(name).await
            }
        }
        .boxed()
    }

    /// The list holds tagged versions only: a commit's pseudo-version has to be asked for.
    /// Toolchains are listed from Go 1.21 on, and an older one is no less real.
    fn has_unlisted<'a>(
        &'a self,
        name: &'a str,
        version: &'a str,
    ) -> BoxFuture<'a, Result<bool, FetchError>> {
        async move {
            Ok(name == STDLIB
                || self
                    .get(name, &format!("@v/v{version}.info"))
                    .await?
                    .is_some())
        }
        .boxed()
    }

    fn withheld(&self, name: &str) -> Option<String> {
        if name == STDLIB {
            return None;
        }
        if self.disabled {
            return Some("cannot be looked up, because GOPROXY names no proxy".to_owned());
        }
        self.private
            .iter()
            .any(|pattern| matches_prefix(pattern, name))
            .then(|| "is private (GOPRIVATE), so its name was not sent anywhere".to_owned())
    }
}

/// Go's prefix match: a pattern of n path elements against the first n of `name`.
fn matches_prefix(pattern: &str, name: &str) -> bool {
    let wanted: Vec<&str> = pattern.split('/').collect();
    let held: Vec<&str> = name.split('/').collect();
    wanted.len() <= held.len()
        && wanted
            .iter()
            .zip(&held)
            .all(|(pattern, part)| glob(pattern.as_bytes(), part.as_bytes()))
}

/// `*` for any run of characters and `?` for one, within one path element.
fn glob(pattern: &[u8], text: &[u8]) -> bool {
    match (pattern.split_first(), text.split_first()) {
        (None, None) => true,
        (Some((b'*', rest)), _) => {
            glob(rest, text) || text.split_first().is_some_and(|(_, t)| glob(pattern, t))
        }
        (Some((b'?', rest)), Some((_, text))) => glob(rest, text),
        (Some((a, rest)), Some((b, text))) => a == b && glob(rest, text),
        _ => false,
    }
}

/// Whether a proxy response means "this module is not here", as opposed to the proxy
/// failing to answer.
///
/// The Go module proxy protocol names **both** `404` and `410` as the not-found
/// responses, and `410 Gone` is the canonical `proxy.golang.org` answer for a module it
/// will not serve — the private or internal path a repository excludes with `GOPRIVATE`,
/// or one the proxy has been asked to forget. Reading it as a transport failure marked
/// the whole registry unreachable, and a `--fail-on` gate cannot be honoured through
/// that: one private module turned a passing run into exit 2, which is exactly the CI
/// break the 404 carve-out exists to prevent.
fn is_absent(status: reqwest::StatusCode) -> bool {
    matches!(
        status,
        reqwest::StatusCode::NOT_FOUND | reqwest::StatusCode::GONE
    )
}

/// Parse the newline-delimited `@v/list` body into clean (no leading `v`) semver
/// versions, newest-first, dropping anything unparseable.
fn parse_list(body: &str) -> Vec<String> {
    let mut versions: Vec<String> = body
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(strip_v)
        .filter(|v| Version::parse(v).is_ok())
        .collect();
    newest_first(Ecosystem::Go, &mut versions);
    versions
}

/// Strip a single leading `v` from a Go version (`v1.2.3` → `1.2.3`).
fn strip_v(version: &str) -> String {
    let trimmed = version.trim();
    trimmed.strip_prefix('v').unwrap_or(trimmed).to_string()
}

/// Encode a module path for the proxy: every uppercase letter becomes `!` plus
/// its lowercase form (the Go module proxy's case-encoding).
fn escape_module_path(module: &str) -> String {
    let mut out = String::with_capacity(module.len());
    for c in module.chars() {
        if c.is_ascii_uppercase() {
            out.push('!');
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_list_strips_v_and_sorts() {
        let body = "v1.0.0\nv1.2.0\nv1.1.0\n";
        assert_eq!(parse_list(body), vec!["1.2.0", "1.1.0", "1.0.0"]);
    }

    #[test]
    fn parse_list_drops_unparseable() {
        let body = "v1.0.0\ngarbage\n\n";
        assert_eq!(parse_list(body), vec!["1.0.0"]);
    }

    /// The protocol's two not-found answers, and nothing else. A `410` reaching the
    /// `Status` arm made a private module unreachable-registry rather than absent.
    #[test]
    fn both_not_found_statuses_mean_absent() {
        assert!(is_absent(reqwest::StatusCode::NOT_FOUND));
        assert!(is_absent(reqwest::StatusCode::GONE));
        assert!(!is_absent(reqwest::StatusCode::FORBIDDEN));
        assert!(!is_absent(reqwest::StatusCode::TOO_MANY_REQUESTS));
        assert!(!is_absent(reqwest::StatusCode::INTERNAL_SERVER_ERROR));
    }

    #[test]
    fn escapes_uppercase_letters() {
        assert_eq!(
            escape_module_path("github.com/Azure/azure-sdk"),
            "github.com/!azure/azure-sdk"
        );
        assert_eq!(escape_module_path("golang.org/x/text"), "golang.org/x/text");
    }

    #[test]
    fn private_patterns_cover_everything_under_them() {
        let fetcher = GoProxyFetcher::new(reqwest::Client::new())
            .with_go_env(None, &["*.corp.example.com,github.com/acme", "git.io/x?/y"]);
        for (name, private) in [
            ("git.corp.example.com/a/b", true),
            ("corp.example.com/a", false),
            ("github.com/acme/widget/v2", true),
            ("github.com/acme-labs/widget", false),
            ("git.io/x1/y/z", true),
            ("git.io/x1", false),
        ] {
            assert_eq!(fetcher.withheld(name).is_some(), private, "{name}");
        }
    }

    #[test]
    fn goproxy_is_followed() {
        let fetcher = |value| GoProxyFetcher::new(reqwest::Client::new()).with_go_env(value, &[]);
        let first = fetcher(Some("https://goproxy.example/,direct"));
        assert_eq!(first.registry_root(), Some("https://goproxy.example"));
        assert!(first.withheld("a.com/b").is_none());
        // `direct` fetches from the origin, which this cannot do.
        assert!(fetcher(Some("direct")).withheld("a.com/b").is_some());
        assert_eq!(fetcher(Some("")).registry_root(), Some(DEFAULT_PROXY));
    }

    #[test]
    fn a_major_version_is_read_from_the_path() {
        assert_eq!(split_major("a.com/x"), Some(("a.com/x", "/v", 1)));
        assert_eq!(split_major("a.com/x/v3"), Some(("a.com/x", "/v", 3)));
        assert_eq!(
            split_major("a.com/x/vendor"),
            Some(("a.com/x/vendor", "/v", 1))
        );
        assert_eq!(
            split_major("gopkg.in/yaml.v2"),
            Some(("gopkg.in/yaml", ".v", 2))
        );
    }
}
