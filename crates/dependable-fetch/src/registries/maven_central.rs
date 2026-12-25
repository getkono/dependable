//! The Maven fetcher for the JVM (`maven-metadata.xml`): Maven Central, or the
//! repositories it is given, in order.
//!
//! Central publishes one metadata document per artifact, at the path its
//! coordinate spells out — `com.google.guava:guava` lives under
//! `com/google/guava/guava/` — and that document lists **every** published version.
//! One request per package, complete answer, which is what
//! [`RegistryFetcher`] assumes.
//!
//! There is no metadata endpoint here: a package's description and license live in
//! its POM, which is a separate document per version and inherits through a parent
//! chain, so [`RegistryFetcher::fetch_metadata`] keeps its default and
//! `publishes_metadata(Ecosystem::Jvm)` is `false`.

use ::semver::Version;
use dependable_core::semver::maven::maven_to_semver;
use futures::FutureExt;
use futures::future::BoxFuture;

use super::{FetchedVersions, RegistryFetcher, Repository};
use crate::error::FetchError;

const DEFAULT_REGISTRY: &str = "https://repo1.maven.org/maven2";

/// Fetches artifact versions from a Maven repository, or from the first of several that has
/// the artifact.
#[derive(Clone)]
pub struct MavenCentralFetcher {
    client: reqwest::Client,
    /// Never empty.
    repositories: Vec<Repository>,
}

impl MavenCentralFetcher {
    /// A fetcher against Maven Central.
    #[must_use]
    pub fn new(client: reqwest::Client) -> Self {
        Self::with_registry(client, DEFAULT_REGISTRY)
    }

    /// A fetcher against an alternate Maven repository (Artifactory, Nexus, a
    /// mirror), which serves the same `maven-metadata.xml` layout.
    #[must_use]
    pub fn with_registry(client: reqwest::Client, registry_url: impl Into<String>) -> Self {
        Self::with_registries(client, [registry_url])
    }

    /// A fetcher that asks each of `registry_urls` in turn.
    ///
    /// [`fetch_versions`](RegistryFetcher::fetch_versions) gives what the first repository
    /// that has the artifact lists, and asks the next only when one answers that it does not
    /// have it. One that fails to answer ends the lookup as [`FetchError::Repository`],
    /// because it might have been the one that serves the artifact.
    ///
    /// That first list may lack the version in use. A [`Checker`](crate::Checker) then goes
    /// on to the next repository, as Gradle does, but unlike Gradle only from one public
    /// repository to another. A repeated address counts once, and no address at all means
    /// Maven Central.
    #[must_use]
    pub fn with_registries<I>(client: reqwest::Client, registry_urls: I) -> Self
    where
        I: IntoIterator,
        I::Item: Into<String>,
    {
        let mut repositories: Vec<Repository> = Vec::new();
        for url in registry_urls {
            let root = url.into().trim_end_matches('/').to_string();
            if !repositories.iter().any(|known| known.root() == root) {
                let public = is_public(&root);
                repositories.push(Repository::new(root, public));
            }
        }
        if repositories.is_empty() {
            repositories.push(Repository::new(DEFAULT_REGISTRY, true));
        }
        Self {
            client,
            repositories,
        }
    }

    /// The versions the repository at `root` lists under `path`.
    async fn ask(&self, root: &str, path: &str, name: &str) -> Result<FetchedVersions, FetchError> {
        let url = format!("{root}/{path}/maven-metadata.xml");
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
        let body = resp.text().await?;
        parse_metadata(&body, name)
    }
}

/// Whether `root` is Maven Central or Google's Maven repository, whose packages are the ones
/// advisories describe.
///
/// The parsed address is compared, so a lookalike host does not pass. Neither does one with
/// credentials or a port: whatever that reaches, it is not the public repository.
fn is_public(root: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(root) else {
        return false;
    };
    let plain = matches!(url.scheme(), "https" | "http")
        && url.username().is_empty()
        && url.password().is_none()
        && url.port().is_none()
        && url.query().is_none()
        && url.fragment().is_none();
    plain
        && matches!(
            (url.host_str(), url.path().trim_end_matches('/')),
            (Some("repo1.maven.org" | "repo.maven.apache.org"), "/maven2")
                | (Some("dl.google.com"), "/dl/android/maven2")
                | (Some("maven.google.com"), "")
        )
}

impl RegistryFetcher for MavenCentralFetcher {
    fn registry_root(&self) -> Option<&str> {
        self.repositories.first().map(Repository::root)
    }

    fn repositories(&self) -> &[Repository] {
        match self.repositories.as_slice() {
            [_] => &[],
            several => several,
        }
    }

    fn fetch_versions<'a>(
        &'a self,
        name: &'a str,
    ) -> BoxFuture<'a, Result<FetchedVersions, FetchError>> {
        async move {
            let Some(path) = metadata_path(name) else {
                // Without both halves there is no directory to ask for. Reported as
                // "not found" rather than as a transport failure, because nothing
                // was ever going to be there.
                return Err(FetchError::NotFound(name.to_string()));
            };
            if let [only] = self.repositories.as_slice() {
                return self.ask(only.root(), &path, name).await;
            }
            for position in 0..self.repositories.len() {
                match self.fetch_versions_in(name, position).await {
                    Err(error) if error.is_permanent_absence() => {}
                    settled => return settled,
                }
            }
            Err(FetchError::NotFound(name.to_string()))
        }
        .boxed()
    }

    fn fetch_versions_in<'a>(
        &'a self,
        name: &'a str,
        position: usize,
    ) -> BoxFuture<'a, Result<FetchedVersions, FetchError>> {
        async move {
            let (Some(path), Some(repository)) =
                (metadata_path(name), self.repositories.get(position))
            else {
                return Err(FetchError::NotFound(name.to_string()));
            };
            match self.ask(repository.root(), &path, name).await {
                Ok(fetched) => Ok(fetched.from_repository(position)),
                Err(error) if error.is_permanent_absence() => Err(error),
                Err(error) => Err(FetchError::Repository {
                    repository: repository.clone(),
                    error: Box::new(error),
                }),
            }
        }
        .boxed()
    }
}

/// The repository path for a coordinate: `com.google.guava:guava` →
/// `com/google/guava/guava`.
///
/// `None` when the name is not a `groupId:artifactId` pair, or when either half
/// carries a path separator — a coordinate cannot, and one that does would be
/// asking for a different directory than it names.
fn metadata_path(name: &str) -> Option<String> {
    let (group, artifact) = name.split_once(':')?;
    if group.is_empty() || artifact.is_empty() || artifact.contains(':') {
        return None;
    }
    if name.contains(['/', '\\']) || group.split('.').any(str::is_empty) {
        return None;
    }
    Some(format!("{}/{artifact}", group.replace('.', "/")))
}

/// Read `<versioning><versions><version>` out of a `maven-metadata.xml`, newest
/// first.
///
/// `<release>` is preferred as the latest tag where the document names one: it is
/// the newest version the repository considers released, which `<versions>` alone
/// cannot distinguish from a snapshot sitting above it.
fn parse_metadata(body: &str, package: &str) -> Result<FetchedVersions, FetchError> {
    let doc = roxmltree::Document::parse(body).map_err(|e| FetchError::Decode {
        package: package.to_string(),
        detail: e.to_string(),
    })?;
    let versioning = doc
        .descendants()
        .find(|n| n.has_tag_name("versioning"))
        .ok_or_else(|| FetchError::Decode {
            package: package.to_string(),
            detail: "no <versioning> element".to_string(),
        })?;

    let mut versions: Vec<String> = versioning
        .descendants()
        .filter(|n| n.has_tag_name("version"))
        .filter_map(|n| n.text())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
        .collect();
    // A document that parsed but names no version is *not* the repository saying the
    // artifact does not exist — a Nexus/Artifactory group repo whose upstream proxy is
    // down serves exactly this for an artifact that does exist. Reporting it as a 404
    // exempted it from the gate; reporting it distinctly keeps the gate honest.
    if versions.is_empty() {
        return Err(FetchError::EmptyVersionList {
            package: package.to_string(),
        });
    }
    sort_desc(&mut versions);

    let fetched = FetchedVersions::new(versions);
    let release = versioning
        .children()
        .find(|n| n.has_tag_name("release"))
        .and_then(|n| n.text())
        .map(str::trim)
        .filter(|v| !v.is_empty());
    Ok(match release {
        Some(tag) => fetched.with_tag("latest", tag),
        None => fetched,
    })
}

/// Sort versions newest-first, those that cannot be read last. Equal versions are
/// ordered by their text, so the order they arrived in never shows.
fn sort_desc(versions: &mut [String]) {
    versions.sort_by_cached_key(|v| {
        std::cmp::Reverse((
            maven_to_semver(v).and_then(|s| Version::parse(&s).ok()),
            v.clone(),
        ))
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_public_repositories_themselves_are_public() {
        for root in [
            DEFAULT_REGISTRY,
            "https://repo.maven.apache.org/maven2/",
            "https://dl.google.com/dl/android/maven2",
            "https://DL.google.com:443/dl/android/maven2/",
            "https://maven.google.com",
            "https://maven.google.com/",
        ] {
            assert!(is_public(root), "{root}");
        }
        for root in [
            "https://dl.google.com.evil.example/dl/android/maven2",
            "https://dl.google.com@evil.example/dl/android/maven2",
            "https://evil.example/dl.google.com/dl/android/maven2",
            "https://ci:token@dl.google.com/dl/android/maven2",
            "https://ci@repo1.maven.org/maven2",
            "https://dl.google.com:8443/dl/android/maven2",
            "https://dl.google.com/dl/android/maven2-private",
            "https://dl.google.com/dl/android/maven2/../other",
            "https://dl.google.com/",
            "https://dl.google.com/dl/android/maven2?token=x",
            "https://maven.google.com.evil.example",
            "https://maven.google.com/other",
            "https://repo1.maven.org.evil.example/maven2",
            "ftp://repo1.maven.org/maven2",
            "repo1.maven.org/maven2",
            "",
        ] {
            assert!(!is_public(root), "{root}");
        }
    }

    #[test]
    fn a_group_becomes_a_directory_chain() {
        assert_eq!(
            metadata_path("com.google.guava:guava").as_deref(),
            Some("com/google/guava/guava")
        );
        assert_eq!(
            metadata_path("org.jetbrains.kotlin:kotlin-stdlib").as_deref(),
            Some("org/jetbrains/kotlin/kotlin-stdlib")
        );
    }

    /// A name that is not a coordinate names no directory, and one carrying a
    /// separator would name a directory other than the one it spells.
    #[test]
    fn a_name_that_is_not_a_coordinate_has_no_path() {
        for name in [
            "guava",
            ":guava",
            "com.google.guava:",
            "a:b:c",
            "../etc:passwd",
            "com..google:guava",
        ] {
            assert_eq!(metadata_path(name), None, "{name}");
        }
    }

    #[test]
    fn versions_come_back_newest_first_by_maven_order() {
        let body = r#"<metadata>
  <groupId>org.example</groupId>
  <artifactId>demo</artifactId>
  <versioning>
    <latest>2.0.0-SNAPSHOT</latest>
    <release>1.10.0</release>
    <versions>
      <version>1.2.0</version>
      <version>1.9.0</version>
      <version>1.10.0</version>
      <version>2.0.0-SNAPSHOT</version>
    </versions>
  </versioning>
</metadata>"#;
        let fetched = parse_metadata(body, "org.example:demo").expect("parses");
        assert_eq!(
            fetched.versions,
            vec!["2.0.0-SNAPSHOT", "1.10.0", "1.9.0", "1.2.0"],
            "1.10.0 is newer than 1.9.0, which a string sort would reverse"
        );
        assert_eq!(
            fetched.tags.get("latest").map(String::as_str),
            Some("1.10.0"),
            "`<release>` names the newest release, not the newest snapshot"
        );
    }

    /// This pinned the opposite: an empty document was reported as `NotFound`. Once a
    /// 404 became a per-dependency carve-out from the `--fail-on` gate, that spelling
    /// silently exempted a repository that had answered without naming a version — a
    /// group repo with a dead upstream — from being gated on at all.
    #[test]
    fn a_document_with_no_versions_is_not_the_same_as_no_package() {
        let body = "<metadata><versioning><versions/></versioning></metadata>";
        let error = parse_metadata(body, "org.example:demo").expect_err("no versions to report");
        assert!(
            matches!(error, FetchError::EmptyVersionList { .. }),
            "an empty list came back as {error:?}, which the gate exempts as a 404"
        );
        // Well-formed and empty parses the same way next time, so there is nothing to
        // retry — but it is still not a 404, so the gate refuses to certify through it.
        assert!(!error.is_transient());
    }

    #[test]
    fn malformed_xml_is_a_decode_error() {
        assert!(matches!(
            parse_metadata("<metadata>", "org.example:demo"),
            Err(FetchError::Decode { .. })
        ));
        assert!(matches!(
            parse_metadata("<metadata/>", "org.example:demo"),
            Err(FetchError::Decode { .. })
        ));
    }
}
