//! An exact Maven or NuGet version is checked as its manifest spells it, whether or not
//! that spelling is semver.

mod support;

use std::collections::BTreeMap;
use std::sync::Arc;

use dependable_fetch::core::{DependencyStatus, Gap, GapKind, ManifestKind};
use dependable_fetch::{
    Checker, Ecosystem, FetchError, FetchedVersions, ManifestCheck, MavenCentralFetcher,
    NuGetFetcher, RegistryFetcher, build_client,
};
use futures::FutureExt as _;
use futures::future::BoxFuture;
use serde_json::{Value, json};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// A Maven repository and NuGet source holding `published` for the package `g:a` or `a`,
/// beside an advisory source holding `advisories`.
async fn server(published: &[&str], advisories: &[support::Advisory]) -> MockServer {
    let server = MockServer::start().await;
    support::mount(&server, advisories).await;
    let listed: String = published
        .iter()
        .map(|v| format!("<version>{v}</version>"))
        .collect();
    let metadata =
        format!("<metadata><versioning><versions>{listed}</versions></versioning></metadata>");
    let leaves: Vec<Value> = published
        .iter()
        .map(|v| json!({"catalogEntry": {"version": v}}))
        .collect();
    let index = json!({"items": [{"items": leaves}]}).to_string();
    for (at, body) in [
        ("/g/a/maven-metadata.xml", metadata),
        ("/v3/registration5-gz-semver2/a/index.json", index),
    ] {
        Mock::given(method("GET"))
            .and(path(at))
            .respond_with(ResponseTemplate::new(200).set_body_string(body))
            .mount(&server)
            .await;
    }
    server
}

async fn check_with(
    server: &MockServer,
    nuget: Arc<dyn RegistryFetcher>,
    kind: ManifestKind,
    manifest: &str,
) -> ManifestCheck {
    let client = build_client().unwrap();
    let maven = MavenCentralFetcher::with_registry(client.clone(), server.uri());
    Checker::builder()
        .http_client(client)
        .registry(Ecosystem::Jvm, Arc::new(maven))
        .registry(Ecosystem::CSharp, nuget)
        .osv_url(format!("{}/v1/querybatch", server.uri()))
        .disk_cache(false)
        .build()
        .unwrap()
        .check_manifest(kind, manifest, None)
        .await
        .unwrap()
}

async fn check(server: &MockServer, kind: ManifestKind, manifest: &str) -> ManifestCheck {
    let nuget = NuGetFetcher::with_registry(build_client().unwrap(), server.uri());
    check_with(server, Arc::new(nuget), kind, manifest).await
}

/// A catalog whose one library has `version`, given as TOML.
fn catalog(version: &str) -> String {
    format!("[libraries]\na = {{ module = \"g:a\", version = {version} }}\n")
}

fn csproj(version: &str) -> String {
    format!(
        "<Project><ItemGroup><PackageReference Include=\"a\" Version=\"{version}\" /></ItemGroup></Project>"
    )
}

fn pom(version: &str) -> String {
    format!(
        "<project><dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId><version>{version}</version></dependency></dependencies></project>"
    )
}

/// Every version the advisory source was asked about.
async fn versions_asked(server: &MockServer) -> Vec<String> {
    let mut asked = Vec::new();
    for request in server.received_requests().await.unwrap() {
        if request.url.path() != "/v1/querybatch" {
            continue;
        }
        let body: Value = serde_json::from_slice(&request.body).unwrap();
        for query in body["queries"].as_array().unwrap() {
            asked.extend(query["version"].as_str().map(str::to_owned));
        }
    }
    asked
}

/// Every gap but the one these manifests all have: nothing lists what their dependencies
/// bring in.
fn gaps(check: &ManifestCheck) -> Vec<&Gap> {
    let (unlisted, rest): (Vec<_>, Vec<_>) = check
        .coverage
        .gaps()
        .iter()
        .partition(|gap| gap.kind == GapKind::PartialTree);
    assert_eq!(unlisted.len(), 1);
    rest
}

fn kinds(check: &ManifestCheck) -> Vec<GapKind> {
    gaps(check).iter().map(|gap| gap.kind).collect()
}

#[tokio::test]
async fn an_exact_version_that_is_not_semver_is_verified_as_declared() {
    use ManifestKind::{Csproj, GradleVersionCatalog, PomXml};
    for (kind, manifest, declared, published) in [
        (GradleVersionCatalog, catalog("\"1.87\""), "1.87", "1.87"),
        (GradleVersionCatalog, catalog("\"2.2\""), "2.2", "2.2"),
        (
            GradleVersionCatalog,
            catalog("{ strictly = \"1.87\" }"),
            "1.87",
            "1.87",
        ),
        (
            GradleVersionCatalog,
            catalog("\"4.2.22.Final\""),
            "4.2.22.Final",
            "4.2.22.Final",
        ),
        (
            GradleVersionCatalog,
            catalog("\"2026.11.01\""),
            "2026.11.01",
            "2026.11.01",
        ),
        (PomXml, pom("1.9"), "1.9", "1.9"),
        (PomXml, pom("[1.9]"), "1.9", "1.9"),
        // NuGet publishes three numbers and accepts fewer.
        (Csproj, csproj("4.8"), "4.8", "4.8.0"),
        (Csproj, csproj("[4.8]"), "4.8", "4.8.0"),
        (Csproj, csproj("8.0.32.1"), "8.0.32.1", "8.0.32.1"),
        // What already worked.
        (Csproj, csproj("4.8.0"), "4.8.0", "4.8.0"),
        (
            GradleVersionCatalog,
            catalog("\"4.13.2\""),
            "4.13.2",
            "4.13.2",
        ),
    ] {
        let server = server(&[published], &[]).await;
        let check = check(&server, kind, &manifest).await;
        assert_eq!(kinds(&check), [], "{manifest}");
        assert_eq!(check.coverage.verified(), 1, "{manifest}");
        // The version in use, then the published ones it could be upgraded to.
        let asked = versions_asked(&server).await;
        assert!(asked.iter().any(|v| v == declared), "{manifest}: {asked:?}");
        assert!(
            asked.iter().all(|v| v == declared || v == published),
            "{manifest}: {asked:?}"
        );
    }
}

#[tokio::test]
async fn a_range_or_floating_version_is_still_a_gap() {
    use ManifestKind::{Csproj, GradleVersionCatalog};
    for (kind, manifest) in [
        (GradleVersionCatalog, catalog("\"[2.0,3.0)\"")),
        (GradleVersionCatalog, catalog("\"2.+\"")),
        (GradleVersionCatalog, catalog("\"latest.release\"")),
        (GradleVersionCatalog, catalog("\"2.2-SNAPSHOT\"")),
        (GradleVersionCatalog, catalog("\"2.2.0-SNAPSHOT\"")),
        (Csproj, csproj("2.*")),
        (Csproj, csproj("[2.0,3.0)")),
        (Csproj, csproj("[2.0,)")),
    ] {
        let server = server(&["2.2"], &[]).await;
        let check = check(&server, kind, &manifest).await;
        assert_eq!(kinds(&check), [GapKind::NoExactVersion], "{manifest}");
        assert_eq!(check.coverage.verified(), 0, "{manifest}");
    }
}

#[tokio::test]
async fn an_advisory_for_the_declared_version_is_found_and_leaves_no_gap() {
    let advisory = support::ranged("GHSA-m", "Maven", "g:a", "4.13.1", &["4.12"]);
    let server = server(&["4.12", "4.13.2"], &[advisory]).await;
    let check = check(
        &server,
        ManifestKind::GradleVersionCatalog,
        &catalog("\"4.12\""),
    )
    .await;
    assert_eq!(check.results[0].current_vulnerabilities, ["GHSA-m"]);
    assert_eq!(kinds(&check), []);
}

#[tokio::test]
async fn a_verified_short_version_behind_the_newest_is_not_up_to_date() {
    let server = server(&["4.12", "4.13.2"], &[]).await;
    let check = check(
        &server,
        ManifestKind::GradleVersionCatalog,
        &catalog("\"4.12\""),
    )
    .await;
    let junit = &check.results[0];
    assert_eq!(junit.status, DependencyStatus::UpdateAvailable);
    assert_eq!(junit.latest_available.as_deref(), Some("4.13.2"));
    assert_eq!(check.coverage.verified(), 1);
}

/// A source that marks `4.8.0` and `5.0.0.1` as withdrawn.
struct Withdrawing;

impl RegistryFetcher for Withdrawing {
    fn fetch_versions<'a>(
        &'a self,
        _name: &'a str,
    ) -> BoxFuture<'a, Result<FetchedVersions, FetchError>> {
        let withdrawn = ["4.8.0", "5.0.0.1"]
            .map(|v| (v.to_owned(), "deprecated: broken".to_owned()))
            .into_iter()
            .collect::<BTreeMap<_, _>>();
        let versions = ["5.0.0.1", "5.0.0", "4.8.0"].map(str::to_owned).to_vec();
        futures::future::ready(Ok(FetchedVersions::new(versions).withdrawing(withdrawn))).boxed()
    }
}

#[tokio::test]
async fn a_short_nuget_version_finds_the_withdrawn_release_it_names() {
    let server = server(&[], &[]).await;
    for (declared, withdrawn) in [
        ("4.8.0", true),
        ("4.8", true),
        ("[4.8]", true),
        ("4.8.0.0", true),
        ("5.0.0.1", true),
        // Another release, though its first three numbers are the same.
        ("5.0", false),
    ] {
        let check = check_with(
            &server,
            Arc::new(Withdrawing),
            ManifestKind::Csproj,
            &csproj(declared),
        )
        .await;
        assert_eq!(
            check.results[0].withdrawn.is_some(),
            withdrawn,
            "{declared}"
        );
    }
}

/// A bare NuGet version is a minimum: where it was never published, restore installs a
/// later release, which is not the one that was looked up.
#[tokio::test]
async fn a_nuget_version_that_was_never_published_is_a_gap() {
    for (declared, detail) in [
        (
            "16.0",
            "the registry has no version 16.0, so NuGet looks for a later one",
        ),
        (
            "16.0.0",
            "the registry has no version 16.0.0, so NuGet looks for a later one",
        ),
        ("[16.0]", "the registry has no version 16.0"),
        ("[16.0.0]", "the registry has no version 16.0.0"),
        // The fourth number tells two releases apart.
        ("[16.0.461.1]", "the registry has no version 16.0.461.1"),
    ] {
        let server = server(&["16.0.461", "17.0.0"], &[]).await;
        let check = check(&server, ManifestKind::Csproj, &csproj(declared)).await;
        assert_eq!(kinds(&check), [GapKind::NotInRegistry], "{declared}");
        assert_eq!(gaps(&check)[0].detail, detail);
        assert_eq!(check.coverage.verified(), 0, "{declared}");
    }
}

/// NuGet hides an unlisted release from search and still installs it.
#[tokio::test]
async fn an_unlisted_nuget_release_is_not_missing() {
    let server = MockServer::start().await;
    support::mount(&server, &[]).await;
    let index =
        json!({"items": [{"items": [{"catalogEntry": {"version": "4.8.0", "listed": false}}]}]});
    Mock::given(method("GET"))
        .and(path("/v3/registration5-gz-semver2/a/index.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(index))
        .mount(&server)
        .await;
    let check = check(&server, ManifestKind::Csproj, &csproj("4.8")).await;
    assert_eq!(kinds(&check), []);
    assert_eq!(check.coverage.verified(), 1);
}

/// No answer is not "no such version", and is a gap of its own.
#[tokio::test]
async fn a_nuget_registry_that_does_not_answer_is_the_gap() {
    let server = MockServer::start().await;
    support::mount(&server, &[]).await;
    Mock::given(method("GET"))
        .and(path("/v3/registration5-gz-semver2/a/index.json"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;
    let check = check(&server, ManifestKind::Csproj, &csproj("4.8")).await;
    assert_eq!(kinds(&check), [GapKind::RegistryUnavailable]);
}

#[tokio::test]
async fn a_snapshot_is_looked_up_and_still_a_gap() {
    let advisory = support::ranged("GHSA-s", "Maven", "g:a", "3.0", &["2.2.0-SNAPSHOT"]);
    let server = server(&["2.1.0"], &[advisory]).await;
    let manifest = catalog("\"2.2.0-SNAPSHOT\"");
    let check = check(&server, ManifestKind::GradleVersionCatalog, &manifest).await;
    assert_eq!(check.results[0].current_vulnerabilities, ["GHSA-s"]);
    assert_eq!(kinds(&check), [GapKind::NoExactVersion]);
}
