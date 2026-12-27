//! Hermetic HTTP tests against a local wiremock server (run in normal CI), plus
//! `#[ignore]`d live smoke tests (run via `mise run test:live`).

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::time::{Duration, Instant};

use dependable_fetch::core::parsers::go_mod::STDLIB;
use dependable_fetch::registries::fetch_features;
use dependable_fetch::{
    CheckError, Checker, CratesIoFetcher, Ecosystem, FetchError, GoProxyFetcher, HexFetcher,
    JsrFetcher, MavenCentralFetcher, NpmFetcher, NuGetFetcher, OsvClient, OsvQuery,
    PackagistFetcher, PubDevFetcher, PyPiFetcher, RegistryFetcher, ScopedRegistry, build_client,
};
use wiremock::matchers::{any, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[tokio::test]
async fn crates_io_fetch_parses_and_sorts() {
    let server = MockServer::start().await;
    let body = concat!(
        "{\"name\":\"serde\",\"vers\":\"1.0.0\",\"yanked\":false,\"features\":{\"std\":[]}}\n",
        "{\"name\":\"serde\",\"vers\":\"1.2.0\",\"yanked\":false,\"features\":{\"default\":[\"std\"],\"derive\":[\"serde_derive\"]},\"features2\":{\"rc\":[]}}\n",
        "{\"name\":\"serde\",\"vers\":\"1.1.0\",\"yanked\":true}\n",
    );
    Mock::given(method("GET"))
        .and(path("/se/rd/serde"))
        .respond_with(ResponseTemplate::new(200).set_body_string(body))
        .mount(&server)
        .await;

    let fetcher = CratesIoFetcher::with_registry(build_client().unwrap(), server.uri(), None);
    let fetched = fetcher.fetch_versions("serde").await.unwrap();
    assert_eq!(fetched.versions, vec!["1.2.0", "1.0.0"]);
    assert_eq!(fetched.versions.first().map(String::as_str), Some("1.2.0"));
    // Feature names come from the newest version (1.2.0), merging features + features2.
    assert_eq!(fetched.features, vec!["default", "derive", "rc"]);
}

#[tokio::test]
async fn fetch_features_asks_once_per_name_and_omits_the_featureless() {
    let server = MockServer::start().await;
    // `.expect(1)` is the assertion: one GET per name, verified on drop.
    Mock::given(method("GET"))
        .and(path("/se/rd/serde"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            "{\"name\":\"serde\",\"vers\":\"1.0.0\",\"yanked\":false,\"features\":{\"derive\":[]}}\n",
        ))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/le/ft/leftpad"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string("{\"name\":\"leftpad\",\"vers\":\"1.0.0\",\"yanked\":false}\n"),
        )
        .expect(1)
        .mount(&server)
        .await;

    let fetcher = CratesIoFetcher::with_registry(build_client().unwrap(), server.uri(), None);
    let names = vec!["leftpad".to_string(), "serde".to_string()];
    let features = fetch_features(&fetcher, &names, 8).await;

    assert_eq!(features["serde"], vec!["derive".to_string()]);
    assert!(
        !features.contains_key("leftpad"),
        "a crate that declares no features is omitted, not recorded as empty"
    );
    assert_eq!(server.received_requests().await.unwrap().len(), 2);
}

#[tokio::test]
async fn crates_io_alt_registry_strips_sparse_prefix_and_sends_auth() {
    let server = MockServer::start().await;
    let body = "{\"name\":\"private-crate\",\"vers\":\"0.1.0\",\"yanked\":false}\n";
    // The mock only answers when the Authorization token is presented verbatim, so
    // a passing fetch proves the header was sent (an absent header yields a 404).
    Mock::given(method("GET"))
        .and(path("/pr/iv/private-crate"))
        .and(header("authorization", "Bearer sekret"))
        .respond_with(ResponseTemplate::new(200).set_body_string(body))
        .mount(&server)
        .await;

    // `sparse+` scheme prefix and trailing slash are both normalized away.
    let fetcher = CratesIoFetcher::with_registry(
        build_client().unwrap(),
        format!("sparse+{}/", server.uri()),
        Some("Bearer sekret".to_string()),
    );
    let fetched = fetcher.fetch_versions("private-crate").await.unwrap();
    assert_eq!(fetched.versions, vec!["0.1.0"]);
}

#[tokio::test]
async fn pypi_fetch_filters_yanked_and_sorts() {
    let server = MockServer::start().await;
    let body = r#"{"releases":{
        "1.0.0":[{"yanked":false}],
        "1.1.0":[{"yanked":true}],
        "2.0.0":[{"yanked":false}],
        "2.1.0a1":[{"yanked":false}]}}"#;
    Mock::given(method("GET"))
        .and(path("/flask/json"))
        .respond_with(ResponseTemplate::new(200).set_body_string(body))
        .mount(&server)
        .await;

    let fetcher = PyPiFetcher::with_registry(build_client().unwrap(), server.uri());
    let fetched = fetcher.fetch_versions("flask").await.unwrap();
    // 1.1.0 is fully yanked; raw PEP 440 strings, newest-first by semver order.
    assert_eq!(fetched.versions, vec!["2.1.0a1", "2.0.0", "1.0.0"]);
}

#[tokio::test]
#[ignore = "hits the network (PyPI)"]
async fn live_pypi_flask_has_versions() {
    let fetcher = PyPiFetcher::new(build_client().unwrap());
    let fetched = fetcher.fetch_versions("flask").await.unwrap();
    assert!(!fetched.versions.is_empty());
    // A registry that answers must answer with something parseable: an empty-ish list
    // satisfied the old assertion no matter what shape the response had.
    assert!(
        fetched.versions.iter().all(|v| !v.trim().is_empty()),
        "blank version in {:?}",
        fetched.versions
    );
}

#[tokio::test]
async fn go_proxy_lists_versions_strips_v_and_sorts() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/github.com/foo/bar/@v/list"))
        .respond_with(ResponseTemplate::new(200).set_body_string("v1.0.0\nv1.2.0\nv1.1.0\n"))
        .mount(&server)
        .await;

    let fetcher = GoProxyFetcher::with_proxy(build_client().unwrap(), server.uri());
    let fetched = fetcher.fetch_versions("github.com/foo/bar").await.unwrap();
    assert_eq!(fetched.versions, vec!["1.2.0", "1.1.0", "1.0.0"]);
}

#[tokio::test]
async fn go_proxy_falls_back_to_latest_when_list_empty() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/example.com/m/@v/list"))
        .respond_with(ResponseTemplate::new(200).set_body_string(""))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/example.com/m/@latest"))
        .respond_with(ResponseTemplate::new(200).set_body_string(r#"{"Version":"v0.5.0"}"#))
        .mount(&server)
        .await;

    let fetcher = GoProxyFetcher::with_proxy(build_client().unwrap(), server.uri());
    let fetched = fetcher.fetch_versions("example.com/m").await.unwrap();
    assert_eq!(fetched.versions, vec!["0.5.0"]);
}

#[tokio::test]
async fn go_proxy_case_encodes_uppercase_module() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/github.com/!azure/foo/@v/list"))
        .respond_with(ResponseTemplate::new(200).set_body_string("v1.0.0\n"))
        .mount(&server)
        .await;

    let fetcher = GoProxyFetcher::with_proxy(build_client().unwrap(), server.uri());
    let fetched = fetcher
        .fetch_versions("github.com/Azure/foo")
        .await
        .unwrap();
    assert_eq!(fetched.versions, vec!["1.0.0"]);
}

#[tokio::test]
#[ignore = "hits the network (Go module proxy)"]
async fn live_go_proxy_has_versions() {
    let fetcher = GoProxyFetcher::new(build_client().unwrap());
    let fetched = fetcher.fetch_versions("golang.org/x/text").await.unwrap();
    assert!(!fetched.versions.is_empty());
    // A registry that answers must answer with something parseable: an empty-ish list
    // satisfied the old assertion no matter what shape the response had.
    assert!(
        fetched.versions.iter().all(|v| !v.trim().is_empty()),
        "blank version in {:?}",
        fetched.versions
    );
}

#[tokio::test]
async fn npm_fetch_parses_versions_and_latest_tag() {
    let server = MockServer::start().await;
    let body = r#"{"name":"react","dist-tags":{"latest":"18.2.0"},
        "versions":{"18.0.0":{},"18.2.0":{},"18.1.0":{}}}"#;
    Mock::given(method("GET"))
        .and(path("/react"))
        .respond_with(ResponseTemplate::new(200).set_body_string(body))
        .mount(&server)
        .await;

    let fetcher = NpmFetcher::with_registry(build_client().unwrap(), server.uri());
    let fetched = fetcher.fetch_versions("react").await.unwrap();
    assert_eq!(fetched.versions, vec!["18.2.0", "18.1.0", "18.0.0"]);
    assert_eq!(
        fetched.tags.get("latest").map(String::as_str),
        Some("18.2.0")
    );
}

#[tokio::test]
async fn npm_scoped_package_routes_to_private_registry_with_bearer() {
    use std::collections::HashMap;

    // The scope's private registry answers only when the bearer token is present,
    // and returns versions distinct from the default registry below.
    let scoped = MockServer::start().await;
    Mock::given(method("GET"))
        .and(header("authorization", "Bearer corp-secret"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            r#"{"dist-tags":{"latest":"2.0.0"},"versions":{"1.0.0":{},"2.0.0":{}}}"#,
        ))
        .mount(&scoped)
        .await;

    // The default registry returns a different version (and needs no auth), so a
    // routing mistake would show up as `9.9.9` in the assertion.
    let default = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_string(r#"{"versions":{"9.9.9":{}}}"#))
        .mount(&default)
        .await;

    let mut scopes = HashMap::new();
    scopes.insert(
        "@corp".to_string(),
        ScopedRegistry {
            registry: scoped.uri(),
            token: Some("corp-secret".to_string()),
        },
    );
    let fetcher =
        NpmFetcher::with_registry(build_client().unwrap(), default.uri()).with_auth(None, scopes);

    let fetched = fetcher.fetch_versions("@corp/widget").await.unwrap();
    // 2.0.0/1.0.0 come from the scoped registry; `9.9.9` would mean it wrongly hit
    // the default registry (proving both routing and bearer auth).
    assert_eq!(fetched.versions, vec!["2.0.0", "1.0.0"]);
    assert_eq!(
        fetched.tags.get("latest").map(String::as_str),
        Some("2.0.0")
    );
}

#[tokio::test]
async fn jsr_fetch_parses_versions_and_sets_yanked_ones_apart() {
    let server = MockServer::start().await;
    let body = r#"{"scope":"std","name":"path","latest":"1.0.0",
        "versions":{"1.0.0":{},"0.9.0":{"yanked":true},"0.8.0":{}}}"#;
    Mock::given(method("GET"))
        .and(path("/@std/path/meta.json"))
        .respond_with(ResponseTemplate::new(200).set_body_string(body))
        .mount(&server)
        .await;

    let fetcher = JsrFetcher::with_registry(build_client().unwrap(), server.uri());
    let fetched = fetcher.fetch_versions("@std/path").await.unwrap();
    assert_eq!(fetched.versions, vec!["1.0.0", "0.8.0"]);
    assert_eq!(fetched.withdrawn["0.9.0"], "yanked");
    assert_eq!(
        fetched.tags.get("latest").map(String::as_str),
        Some("1.0.0")
    );
}

#[tokio::test]
async fn packagist_fetch_parses_versions_and_strips_v() {
    let server = MockServer::start().await;
    let body = r#"{"packages":{"monolog/monolog":[
        {"version":"2.1.0"},{"version":"v2.0.0"},{"version":"2.2.0"}]}}"#;
    Mock::given(method("GET"))
        .and(path("/p2/monolog/monolog.json"))
        .respond_with(ResponseTemplate::new(200).set_body_string(body))
        .mount(&server)
        .await;

    let fetcher = PackagistFetcher::with_registry(build_client().unwrap(), server.uri());
    let fetched = fetcher.fetch_versions("monolog/monolog").await.unwrap();
    assert_eq!(fetched.versions, vec!["2.2.0", "2.1.0", "2.0.0"]);
}

#[tokio::test]
#[ignore = "hits the network (Packagist)"]
async fn live_packagist_monolog_has_versions() {
    let fetcher = PackagistFetcher::new(build_client().unwrap());
    let fetched = fetcher.fetch_versions("monolog/monolog").await.unwrap();
    assert!(!fetched.versions.is_empty());
    // A registry that answers must answer with something parseable: an empty-ish list
    // satisfied the old assertion no matter what shape the response had.
    assert!(
        fetched.versions.iter().all(|v| !v.trim().is_empty()),
        "blank version in {:?}",
        fetched.versions
    );
}

#[tokio::test]
async fn pub_dev_fetch_parses_versions_and_latest() {
    let server = MockServer::start().await;
    let body = r#"{"name":"http","latest":{"version":"1.1.0"},
        "versions":[{"version":"1.0.0"},{"version":"1.1.0"},{"version":"0.13.5"}]}"#;
    Mock::given(method("GET"))
        .and(path("/api/packages/http"))
        .respond_with(ResponseTemplate::new(200).set_body_string(body))
        .mount(&server)
        .await;

    let fetcher = PubDevFetcher::with_registry(build_client().unwrap(), server.uri());
    let fetched = fetcher.fetch_versions("http").await.unwrap();
    assert_eq!(fetched.versions, vec!["1.1.0", "1.0.0", "0.13.5"]); // sorted newest-first
    assert_eq!(
        fetched.tags.get("latest").map(String::as_str),
        Some("1.1.0")
    );
}

#[tokio::test]
#[ignore = "hits the network (pub.dev)"]
async fn live_pub_dev_http_has_versions() {
    let fetcher = PubDevFetcher::new(build_client().unwrap());
    let fetched = fetcher.fetch_versions("http").await.unwrap();
    assert!(!fetched.versions.is_empty());
    // A registry that answers must answer with something parseable: an empty-ish list
    // satisfied the old assertion no matter what shape the response had.
    assert!(
        fetched.versions.iter().all(|v| !v.trim().is_empty()),
        "blank version in {:?}",
        fetched.versions
    );
}

#[tokio::test]
async fn nuget_fetch_lowercases_id_inlines_and_follows_pages() {
    let server = MockServer::start().await;
    // The index inlines one page and references a second by `@id`.
    let index = format!(
        r#"{{"items":[
            {{"items":[
                {{"catalogEntry":{{"version":"12.0.3"}}}},
                {{"catalogEntry":{{"version":"13.0.1"}}}}
            ]}},
            {{"@id":"{}/page2.json"}}
        ]}}"#,
        server.uri()
    );
    Mock::given(method("GET"))
        // The package id is lowercased for the registration path.
        .and(path(
            "/v3/registration5-gz-semver2/newtonsoft.json/index.json",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_string(index))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/page2.json"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(r#"{"items":[{"catalogEntry":{"version":"13.0.3"}}]}"#),
        )
        .mount(&server)
        .await;

    let fetcher = NuGetFetcher::with_registry(build_client().unwrap(), server.uri());
    let fetched = fetcher.fetch_versions("Newtonsoft.Json").await.unwrap();
    assert_eq!(fetched.versions, vec!["13.0.3", "13.0.1", "12.0.3"]); // sorted newest-first
    assert_eq!(fetched.versions.first().map(String::as_str), Some("13.0.3"));
}

#[tokio::test]
#[ignore = "hits the network (NuGet)"]
async fn live_nuget_newtonsoft_has_versions() {
    let fetcher = NuGetFetcher::new(build_client().unwrap());
    let fetched = fetcher.fetch_versions("Newtonsoft.Json").await.unwrap();
    assert!(!fetched.versions.is_empty());
    // A registry that answers must answer with something parseable: an empty-ish list
    // satisfied the old assertion no matter what shape the response had.
    assert!(
        fetched.versions.iter().all(|v| !v.trim().is_empty()),
        "blank version in {:?}",
        fetched.versions
    );
}

#[tokio::test]
async fn hex_fetch_parses_and_sorts_releases() {
    let server = MockServer::start().await;
    let body = r#"{"name":"phoenix","releases":[
        {"version":"1.7.9"},{"version":"1.7.10"},{"version":"1.6.0"}]}"#;
    Mock::given(method("GET"))
        .and(path("/api/packages/phoenix"))
        .respond_with(ResponseTemplate::new(200).set_body_string(body))
        .mount(&server)
        .await;

    let fetcher = HexFetcher::with_registry(build_client().unwrap(), server.uri());
    let fetched = fetcher.fetch_versions("phoenix").await.unwrap();
    assert_eq!(fetched.versions, vec!["1.7.10", "1.7.9", "1.6.0"]); // sorted newest-first
    assert_eq!(fetched.versions.first().map(String::as_str), Some("1.7.10"));
}

#[tokio::test]
#[ignore = "hits the network (Hex)"]
async fn live_hex_phoenix_has_versions() {
    let fetcher = HexFetcher::new(build_client().unwrap());
    let fetched = fetcher.fetch_versions("phoenix").await.unwrap();
    assert!(!fetched.versions.is_empty());
    // A registry that answers must answer with something parseable: an empty-ish list
    // satisfied the old assertion no matter what shape the response had.
    assert!(
        fetched.versions.iter().all(|v| !v.trim().is_empty()),
        "blank version in {:?}",
        fetched.versions
    );
}

#[tokio::test]
async fn maven_central_fetch_reads_metadata_and_sorts() {
    let server = MockServer::start().await;
    let body = r#"<?xml version="1.0" encoding="UTF-8"?>
<metadata>
  <groupId>com.google.guava</groupId>
  <artifactId>guava</artifactId>
  <versioning>
    <release>33.0.0-jre</release>
    <versions>
      <version>32.1.3-jre</version>
      <version>33.0.0-jre</version>
      <version>32.0.0-android</version>
      <version>34.0.0-SNAPSHOT</version>
    </versions>
  </versioning>
</metadata>"#;
    // The coordinate's group is the directory chain, which is the whole reason a
    // Maven package fits `fetch_versions`' one-name shape.
    Mock::given(method("GET"))
        .and(path("/com/google/guava/guava/maven-metadata.xml"))
        .respond_with(ResponseTemplate::new(200).set_body_string(body))
        .mount(&server)
        .await;

    let fetcher = MavenCentralFetcher::with_registry(build_client().unwrap(), server.uri());
    let fetched = fetcher
        .fetch_versions("com.google.guava:guava")
        .await
        .unwrap();
    assert_eq!(
        fetched.versions,
        vec![
            "34.0.0-SNAPSHOT",
            "33.0.0-jre",
            "32.1.3-jre",
            "32.0.0-android"
        ]
    );
    assert_eq!(
        fetched.tags.get("latest").map(String::as_str),
        Some("33.0.0-jre")
    );
    // No metadata endpoint exists for Maven Central, so the default answers.
    assert!(
        fetcher
            .fetch_metadata("com.google.guava:guava")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn maven_central_missing_artifact_is_not_found() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/org/example/absent/maven-metadata.xml"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;

    let fetcher = MavenCentralFetcher::with_registry(build_client().unwrap(), server.uri());
    let error = fetcher
        .fetch_versions("org.example:absent")
        .await
        .expect_err("404");
    assert!(error.to_string().contains("not found"), "{error}");
}

#[tokio::test]
#[ignore = "hits the network (Maven Central)"]
async fn live_maven_central_guava_has_versions() {
    let fetcher = MavenCentralFetcher::new(build_client().unwrap());
    let fetched = fetcher
        .fetch_versions("com.google.guava:guava")
        .await
        .unwrap();
    assert!(!fetched.versions.is_empty());
}

#[tokio::test]
#[ignore = "hits the network (npm registry)"]
async fn live_npm_react_has_versions() {
    let fetcher = NpmFetcher::new(build_client().unwrap());
    let fetched = fetcher.fetch_versions("react").await.unwrap();
    assert!(!fetched.versions.is_empty());
    // A registry that answers must answer with something parseable: an empty-ish list
    // satisfied the old assertion no matter what shape the response had.
    assert!(
        fetched.versions.iter().all(|v| !v.trim().is_empty()),
        "blank version in {:?}",
        fetched.versions
    );
}

#[tokio::test]
#[ignore = "hits the network (JSR)"]
async fn live_jsr_std_path_has_versions() {
    let fetcher = JsrFetcher::new(build_client().unwrap());
    let fetched = fetcher.fetch_versions("@std/path").await.unwrap();
    assert!(!fetched.versions.is_empty());
    // A registry that answers must answer with something parseable: an empty-ish list
    // satisfied the old assertion no matter what shape the response had.
    assert!(
        fetched.versions.iter().all(|v| !v.trim().is_empty()),
        "blank version in {:?}",
        fetched.versions
    );
}

#[tokio::test]
#[ignore = "hits the network (crates.io sparse index)"]
async fn live_crates_io_serde_has_versions() {
    let fetcher = CratesIoFetcher::new(build_client().unwrap());
    let fetched = fetcher.fetch_versions("serde").await.unwrap();
    assert!(!fetched.versions.is_empty());
    // A registry that answers must answer with something parseable: an empty-ish list
    // satisfied the old assertion no matter what shape the response had.
    assert!(
        fetched.versions.iter().all(|v| !v.trim().is_empty()),
        "blank version in {:?}",
        fetched.versions
    );
}

#[tokio::test]
#[ignore = "hits the network (OSV API)"]
async fn live_osv_known_vulnerable_crate() {
    let osv = OsvClient::new(build_client().unwrap());
    // `time` 0.2.7 has a well-known advisory (RUSTSEC-2020-0071).
    let queries = vec![OsvQuery {
        ecosystem: Ecosystem::Rust,
        name: "time".into(),
        version: "0.2.7".into(),
    }];
    let out = osv.check(&queries).await.unwrap();
    assert!(
        !out[0].advisories.is_empty(),
        "expected at least one advisory for time 0.2.7"
    );
}

/// One fetcher, a package of it, an answer that lists 1.0.0, and one that lists nothing.
struct Registry {
    ecosystem: Ecosystem,
    fetcher: fn(reqwest::Client, String) -> Arc<dyn RegistryFetcher>,
    name: &'static str,
    good: &'static str,
    empty: &'static str,
}

const REGISTRIES: [Registry; 10] = [
    Registry {
        ecosystem: Ecosystem::Rust,
        fetcher: |client, url| Arc::new(CratesIoFetcher::with_registry(client, url, None)),
        name: "tool",
        good: r#"{"name":"tool","vers":"1.0.0"}"#,
        empty: "",
    },
    Registry {
        ecosystem: Ecosystem::Npm,
        fetcher: |client, url| Arc::new(NpmFetcher::with_registry(client, url)),
        name: "tool",
        good: r#"{"versions":{"1.0.0":{}}}"#,
        empty: r#"{"versions":{}}"#,
    },
    Registry {
        ecosystem: Ecosystem::Npm,
        fetcher: |client, url| Arc::new(JsrFetcher::with_registry(client, url)),
        name: "@a/tool",
        good: r#"{"versions":{"1.0.0":{}}}"#,
        empty: r#"{"versions":{}}"#,
    },
    Registry {
        ecosystem: Ecosystem::Python,
        fetcher: |client, url| Arc::new(PyPiFetcher::with_registry(client, url)),
        name: "tool",
        good: r#"{"releases":{"1.0.0":[{}]}}"#,
        empty: r#"{"releases":{}}"#,
    },
    // A module without tagged versions has another source for them; toolchains do not.
    Registry {
        ecosystem: Ecosystem::Go,
        fetcher: |client, url| Arc::new(GoProxyFetcher::with_proxy(client, url)),
        name: STDLIB,
        good: "v0.0.1-go1.0.0.linux-amd64",
        empty: "",
    },
    Registry {
        ecosystem: Ecosystem::Php,
        fetcher: |client, url| Arc::new(PackagistFetcher::with_registry(client, url)),
        name: "a/tool",
        good: r#"{"packages":{"a/tool":[{"version":"1.0.0"}]}}"#,
        empty: r#"{"packages":{"a/tool":[]}}"#,
    },
    Registry {
        ecosystem: Ecosystem::Dart,
        fetcher: |client, url| Arc::new(PubDevFetcher::with_registry(client, url)),
        name: "tool",
        good: r#"{"versions":[{"version":"1.0.0"}]}"#,
        empty: r#"{"versions":[]}"#,
    },
    Registry {
        ecosystem: Ecosystem::Elixir,
        fetcher: |client, url| Arc::new(HexFetcher::with_registry(client, url)),
        name: "tool",
        good: r#"{"releases":[{"version":"1.0.0"}]}"#,
        empty: r#"{"releases":[]}"#,
    },
    Registry {
        ecosystem: Ecosystem::CSharp,
        fetcher: |client, url| Arc::new(NuGetFetcher::with_registry(client, url)),
        name: "tool",
        good: r#"{"items":[{"items":[{"catalogEntry":{"version":"1.0.0"}}]}]}"#,
        empty: r#"{"items":[]}"#,
    },
    Registry {
        ecosystem: Ecosystem::Jvm,
        fetcher: |client, url| Arc::new(MavenCentralFetcher::with_registry(client, url)),
        name: "a:tool",
        good: "<metadata><versioning><versions><version>1.0.0</version></versions></versioning></metadata>",
        empty: "<metadata><versioning><versions/></versioning></metadata>",
    },
];

impl Registry {
    /// A checker that asks only the server at `url`, and keeps what it says in `cache`.
    fn checker(&self, url: String, cache: &std::path::Path) -> Checker {
        let client = build_client().unwrap();
        Checker::builder()
            .http_client(client.clone())
            .registry(self.ecosystem, (self.fetcher)(client, url))
            .vulnerabilities(false)
            .disk_cache_dir(cache)
            .build()
            .unwrap()
    }
}

/// The address of a server that cuts its first answer short, and then gives `body` whole.
fn cut_short_once(body: &'static str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for (served, stream) in listener.incoming().enumerate() {
            let mut stream = stream.unwrap();
            let mut request = Vec::new();
            let mut byte = [0];
            while !request.ends_with(b"\r\n\r\n") && stream.read(&mut byte).unwrap() == 1 {
                request.push(byte[0]);
            }
            let sent = if served == 0 {
                body.len() / 2
            } else {
                body.len()
            };
            let head = format!(
                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all(head.as_bytes()).unwrap();
            stream.write_all(&body.as_bytes()[..sent]).unwrap();
        }
    });
    url
}

#[tokio::test]
async fn an_answer_that_breaks_off_is_asked_for_again_by_every_fetcher() {
    for registry in &REGISTRIES {
        let cache = tempfile::tempdir().unwrap();
        let checker = registry.checker(cut_short_once(registry.good), cache.path());
        let fetched = checker
            .fetch_versions(registry.ecosystem, registry.name)
            .await
            .unwrap_or_else(|e| panic!("{:?} {}: {e}", registry.ecosystem, registry.name));
        assert_eq!(fetched.versions, ["1.0.0"], "{:?}", registry.ecosystem);
    }
}

#[tokio::test]
async fn an_answer_that_is_whole_and_wrong_is_not_asked_for_again() {
    for registry in &REGISTRIES {
        // Any text is a list to the Go proxy protocol.
        if registry.ecosystem == Ecosystem::Go {
            continue;
        }
        let server = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200).set_body_string("{\"versions\": <"))
            .expect(1)
            .mount(&server)
            .await;
        let cache = tempfile::tempdir().unwrap();
        let error = registry
            .checker(server.uri(), cache.path())
            .fetch_versions(registry.ecosystem, registry.name)
            .await
            .unwrap_err();
        assert!(
            matches!(error, CheckError::Fetch(FetchError::Decode { .. })),
            "{:?}: {error}",
            registry.ecosystem
        );
    }
}

/// Were it kept, the next run would take the same silence for an answer.
#[tokio::test]
async fn an_empty_version_list_is_an_error_and_is_not_cached() {
    for registry in &REGISTRIES {
        let server = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200).set_body_string(registry.empty))
            .mount(&server)
            .await;
        let cache = tempfile::tempdir().unwrap();
        let checker = registry.checker(server.uri(), cache.path());
        let mut asked = 0;
        for _ in 0..2 {
            let error = checker
                .fetch_versions(registry.ecosystem, registry.name)
                .await
                .unwrap_err();
            assert!(
                matches!(
                    error,
                    CheckError::Fetch(FetchError::EmptyVersionList { .. })
                ),
                "{:?}: {error}",
                registry.ecosystem
            );
            let before =
                std::mem::replace(&mut asked, server.received_requests().await.unwrap().len());
            assert!(asked > before, "{:?}", registry.ecosystem);
        }
    }
}

/// `roave/security-advisories` is such a package.
#[tokio::test]
async fn a_composer_package_that_has_only_branches_is_not_an_empty_answer() {
    let server = MockServer::start().await;
    for (at, body) in [
        ("/p2/a/tool.json", r#"{"packages":{"a/tool":[]}}"#),
        (
            "/p2/a/tool~dev.json",
            r#"{"packages":{"a/tool":[{"version":"dev-latest"}]}}"#,
        ),
    ] {
        Mock::given(path(at))
            .respond_with(ResponseTemplate::new(200).set_body_string(body))
            .mount(&server)
            .await;
    }
    let fetcher = PackagistFetcher::with_registry(build_client().unwrap(), server.uri());
    let fetched = fetcher.fetch_versions("a/tool").await.unwrap();
    assert_eq!(fetched.versions, ["dev-latest"]);
}

#[tokio::test]
async fn a_rate_limited_registry_is_asked_again_no_sooner_than_it_says() {
    let server = MockServer::start().await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(429).insert_header("retry-after", "2"))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(200).set_body_string(REGISTRIES[0].good))
        .mount(&server)
        .await;
    let cache = tempfile::tempdir().unwrap();
    let checker = REGISTRIES[0].checker(server.uri(), cache.path());
    let started = Instant::now();
    let fetched = checker.fetch_versions(Ecosystem::Rust, "tool").await;
    assert_eq!(fetched.unwrap().versions, ["1.0.0"]);
    assert!(started.elapsed() >= Duration::from_secs(2));
}
