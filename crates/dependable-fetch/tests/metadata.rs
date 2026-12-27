//! Hermetic tests for the package-metadata layer (wiremock; no real network).

use std::collections::BTreeMap;
use std::sync::Arc;

use dependable_fetch::core::GapKind;
use dependable_fetch::{
    Checker, CratesIoFetcher, Ecosystem, HexFetcher, ManifestCheck, ManifestKind, NpmFetcher,
    OwnerKind, PackagistFetcher, PyPiFetcher, RegistryFetcher, build_client,
};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn mount(server: &MockServer, at: &'static str, body: &'static str) -> impl Future<Output = ()> {
    Mock::given(method("GET"))
        .and(path(at))
        .respond_with(ResponseTemplate::new(200).set_body_string(body))
        .mount(server)
}

#[tokio::test]
async fn crates_io_reads_metadata_and_owners() {
    let server = MockServer::start().await;
    mount(
        &server,
        "/crates/serde",
        r#"{
  "crate": { "description": "Serialization framework",
             "homepage": "https://serde.rs",
             "documentation": "https://docs.rs/serde",
             "repository": "https://github.com/serde-rs/serde",
             "downloads": 5000000 },
  "versions": [ { "num": "1.0.228", "license": "MIT OR Apache-2.0", "yanked": false,
                  "rust_version": "1.61", "created_at": "2025-01-02T03:04:05Z" },
                { "num": "1.0.100", "created_at": "2022-06-07T08:09:10Z" } ]
}"#,
    )
    .await;
    mount(
        &server,
        "/crates/serde/owners",
        r#"{ "users": [ { "login": "dtolnay", "name": "David Tolnay",
                         "url": "https://github.com/dtolnay" },
                       { "login": "oli-obk", "name": null } ],
             "teams": [ { "login": "github:rust-lang:libs", "name": "libs" } ] }"#,
    )
    .await;

    let fetcher =
        CratesIoFetcher::new(build_client().unwrap()).with_api_url(format!("{}/", server.uri()));
    let meta = fetcher
        .fetch_metadata("serde")
        .await
        .expect("request")
        .expect("metadata");

    assert_eq!(
        meta.repository.as_deref(),
        Some("https://github.com/serde-rs/serde")
    );
    assert_eq!(meta.license.as_deref(), Some("MIT OR Apache-2.0"));
    assert_eq!(meta.homepage.as_deref(), Some("https://serde.rs"));
    assert_eq!(meta.documentation.as_deref(), Some("https://docs.rs/serde"));
    assert_eq!(meta.downloads, Some(5_000_000));
    assert_eq!(meta.msrv.as_deref(), Some("1.61"));
    assert_eq!(
        meta.latest_published.as_deref(),
        Some("2025-01-02T03:04:05Z")
    );
    assert_eq!(
        meta.published_at("1.0.100"),
        Some("2022-06-07T08:09:10Z"),
        "an older release is dated by its own publish date, not the newest one"
    );
    assert_eq!(meta.published_at("1.0.228"), Some("2025-01-02T03:04:05Z"));
    assert_eq!(meta.published_at("0.9.0"), None, "a version not listed");
    assert!(!meta.yanked);
    assert_eq!(meta.owners.len(), 3, "two users and one team");

    assert_eq!(meta.owners[0].name.as_deref(), Some("David Tolnay"));
    assert_eq!(
        meta.owners[0].login.as_deref(),
        Some("dtolnay"),
        "the login survives alongside the display name, not instead of it"
    );
    assert_eq!(
        meta.owners[0].url.as_deref(),
        Some("https://github.com/dtolnay")
    );
    assert_eq!(meta.owners[0].kind, OwnerKind::User);
    assert_eq!(
        meta.owners[0].email, None,
        "crates.io does not publish owner emails"
    );

    assert_eq!(meta.owners[1].name, None);
    assert_eq!(
        meta.owners[1].display_name(),
        Some("oli-obk"),
        "an owner without a display name falls back to its login"
    );

    assert_eq!(
        meta.owners[2].kind,
        OwnerKind::Team,
        "a team owner is reported, not dropped"
    );
    assert_eq!(meta.owners[2].name.as_deref(), Some("libs"));
}

#[tokio::test]
async fn crates_io_reports_a_team_only_crate_as_owned() {
    let server = MockServer::start().await;
    mount(
        &server,
        "/crates/tokio",
        r#"{ "crate": {}, "versions": [] }"#,
    )
    .await;
    // Some crates are owned solely by a team; `users` is then empty.
    mount(
        &server,
        "/crates/tokio/owners",
        r#"{ "users": [], "teams": [ { "login": "github:tokio-rs:core", "name": "core" } ] }"#,
    )
    .await;

    let fetcher = CratesIoFetcher::new(build_client().unwrap()).with_api_url(server.uri());
    let meta = fetcher
        .fetch_metadata("tokio")
        .await
        .expect("request")
        .expect("metadata");

    assert_eq!(meta.owners.len(), 1);
    assert_eq!(meta.owners[0].kind, OwnerKind::Team);
}

#[tokio::test]
async fn crates_io_still_returns_metadata_when_owners_fail() {
    let server = MockServer::start().await;
    mount(
        &server,
        "/crates/serde",
        r#"{ "crate": { "repository": "https://github.com/serde-rs/serde" }, "versions": [] }"#,
    )
    .await;
    // No `/owners` mock: wiremock answers 404, which must not sink the whole call.

    let fetcher = CratesIoFetcher::new(build_client().unwrap()).with_api_url(server.uri());
    let meta = fetcher
        .fetch_metadata("serde")
        .await
        .expect("request")
        .expect("metadata");

    assert_eq!(
        meta.repository.as_deref(),
        Some("https://github.com/serde-rs/serde")
    );
    assert!(
        meta.owners.is_empty(),
        "owners are enrichment, not the point"
    );
}

#[tokio::test]
async fn an_alternate_registry_has_no_crates_io_api() {
    // An alternate sparse index is not crates.io; asking crates.io about its
    // crates would return the wrong package, so we must report nothing instead.
    let fetcher = CratesIoFetcher::with_registry(
        build_client().unwrap(),
        "sparse+https://internal.example.com/index/",
        None,
    );
    assert_eq!(
        fetcher.fetch_metadata("internal-crate").await.unwrap(),
        None
    );
}

#[tokio::test]
async fn the_public_index_url_still_reaches_the_crates_io_api() {
    // The CLI always constructs the fetcher with an explicit index URL, which is
    // the public one by default. That is still crates.io, so metadata must work.
    let fetcher =
        CratesIoFetcher::with_registry(build_client().unwrap(), "https://index.crates.io", None);
    // Not a live call: only the decision about whether an API exists is checked,
    // by confirming it does not short-circuit to `Ok(None)` the way an alternate
    // registry does. A real request is covered by the mocked tests above.
    let alternate = CratesIoFetcher::with_registry(
        build_client().unwrap(),
        "sparse+https://internal.example.com/index/",
        None,
    );
    assert!(
        fetcher.has_metadata_api(),
        "the public index must expose the crates.io API"
    );
    assert!(
        !alternate.has_metadata_api(),
        "an alternate index must not be asked about crates.io"
    );
}

#[tokio::test]
async fn crates_io_reports_a_missing_crate_as_not_found() {
    let server = MockServer::start().await;
    let fetcher = CratesIoFetcher::new(build_client().unwrap()).with_api_url(server.uri());
    assert!(fetcher.fetch_metadata("nope").await.is_err());
}

#[tokio::test]
async fn npm_reads_the_full_packument() {
    let server = MockServer::start().await;
    mount(
        &server,
        "/react",
        r#"{
  "description": "React is a JavaScript library",
  "homepage": "https://react.dev/",
  "license": "MIT",
  "repository": { "type": "git", "url": "git+https://github.com/facebook/react.git" },
  "maintainers": [ { "name": "fb", "email": "opensource@fb.com" } ],
  "dist-tags": { "latest": "18.2.0" },
  "time": { "created": "2013-05-29T00:00:00Z", "modified": "2024-01-01T00:00:00Z",
            "18.2.0": "2022-06-14T19:46:38Z", "16.8.0": "2019-02-06T00:00:00Z" }
}"#,
    )
    .await;

    let fetcher = NpmFetcher::with_registry(build_client().unwrap(), server.uri());
    let meta = fetcher.fetch_metadata("react").await.unwrap().unwrap();

    assert_eq!(
        meta.description.as_deref(),
        Some("React is a JavaScript library")
    );
    assert_eq!(
        meta.repository.as_deref(),
        Some("git+https://github.com/facebook/react.git")
    );
    assert_eq!(meta.license.as_deref(), Some("MIT"));
    assert_eq!(meta.owners.len(), 1);
    assert_eq!(meta.owners[0].name.as_deref(), Some("fb"));
    assert_eq!(
        meta.owners[0].email.as_deref(),
        Some("opensource@fb.com"),
        "npm publishes maintainer emails and we keep them"
    );
    assert_eq!(
        meta.latest_published.as_deref(),
        Some("2022-06-14T19:46:38Z"),
        "the publish date is the one for the `latest` version, not `modified`"
    );
    assert_eq!(meta.published_at("16.8.0"), Some("2019-02-06T00:00:00Z"));
    assert_eq!(meta.published_at("18.2.0"), Some("2022-06-14T19:46:38Z"));
    assert_eq!(
        meta.published.len(),
        2,
        "`created` and `modified` are housekeeping keys, not versions"
    );
}

#[tokio::test]
async fn npm_accepts_the_shorthand_repository_form() {
    let server = MockServer::start().await;
    mount(
        &server,
        "/tiny",
        r#"{ "repository": "github:owner/tiny", "dist-tags": {} }"#,
    )
    .await;

    let fetcher = NpmFetcher::with_registry(build_client().unwrap(), server.uri());
    let meta = fetcher.fetch_metadata("tiny").await.unwrap().unwrap();
    assert_eq!(meta.repository.as_deref(), Some("github:owner/tiny"));
}

#[tokio::test]
async fn pypi_prefers_a_source_project_url() {
    let server = MockServer::start().await;
    mount(
        &server,
        "/requests/json",
        r#"{
  "info": { "summary": "HTTP for Humans", "home_page": "https://requests.readthedocs.io",
            "license": "Apache 2.0", "author": "Kenneth Reitz",
    "author_email": "me@kennethreitz.org", "maintainer": "Nate Prewitt", "yanked": false,
            "project_urls": { "Source": "https://github.com/psf/requests",
                              "Documentation": "https://requests.readthedocs.io" } },
  "urls": [ { "upload_time_iso_8601": "2023-05-22T15:12:42.123456Z" } ]
}"#,
    )
    .await;

    let fetcher = PyPiFetcher::with_registry(build_client().unwrap(), server.uri());
    let meta = fetcher.fetch_metadata("requests").await.unwrap().unwrap();

    assert_eq!(
        meta.repository.as_deref(),
        Some("https://github.com/psf/requests")
    );
    assert_eq!(meta.description.as_deref(), Some("HTTP for Humans"));
    assert_eq!(meta.owners.len(), 2, "author and a distinct maintainer");
    assert_eq!(meta.owners[0].name.as_deref(), Some("Kenneth Reitz"));
    assert_eq!(meta.owners[0].email.as_deref(), Some("me@kennethreitz.org"));
    assert_eq!(meta.owners[1].name.as_deref(), Some("Nate Prewitt"));
    assert_eq!(
        meta.documentation.as_deref(),
        Some("https://requests.readthedocs.io")
    );
}

/// A PyPI `info` block with `fields` spliced in, served for `pkg`.
async fn pypi_meta(fields: &str) -> dependable_fetch::PackageMetadata {
    let server = MockServer::start().await;
    let body = format!(r#"{{ "info": {{ {fields} }}, "urls": [] }}"#);
    Mock::given(method("GET"))
        .and(path("/pkg/json"))
        .respond_with(ResponseTemplate::new(200).set_body_string(body))
        .mount(&server)
        .await;
    let fetcher = PyPiFetcher::with_registry(build_client().unwrap(), server.uri());
    fetcher.fetch_metadata("pkg").await.unwrap().unwrap()
}

#[tokio::test]
async fn pypi_prefers_the_pep_639_license_expression() {
    let meta = pypi_meta(
        r#""license_expression": "MIT OR Apache-2.0",
           "license": "MIT License, see LICENSE",
           "classifiers": ["License :: OSI Approved :: BSD License"]"#,
    )
    .await;
    assert_eq!(meta.license.as_deref(), Some("MIT OR Apache-2.0"));
}

#[tokio::test]
async fn pypi_maps_classifiers_to_spdx_when_there_is_no_expression() {
    let meta = pypi_meta(
        r#""classifiers": ["Programming Language :: Python :: 3",
                          "License :: OSI Approved :: MIT License",
                          "License :: OSI Approved :: Apache Software License"]"#,
    )
    .await;
    assert_eq!(meta.license.as_deref(), Some("MIT OR Apache-2.0"));
}

#[tokio::test]
async fn pypi_leaves_an_ambiguous_classifier_alone() {
    // BSD-2-Clause and BSD-3-Clause share one classifier; guessing which would
    // let an allowlist approve a license the package never declared.
    let meta = pypi_meta(r#""classifiers": ["License :: OSI Approved :: BSD License"]"#).await;
    assert_eq!(meta.license, None);
}

#[tokio::test]
async fn pypi_discards_a_pasted_license_body() {
    let body = "Apache License Version 2.0, January 2004 ".repeat(80);
    let meta = pypi_meta(&format!(r#""license": "{body}""#)).await;
    assert_eq!(
        meta.license, None,
        "a license body must never reach a license allowlist"
    );

    let multiline = pypi_meta(r#""license": "MIT\n\nCopyright (c) 2024""#).await;
    assert_eq!(multiline.license, None, "a multi-line value is prose");
}

#[tokio::test]
async fn pypi_keeps_a_short_free_text_license_verbatim() {
    // Not valid SPDX — deliberately preserved rather than normalized, so the
    // allowlist reports it as unrecognized instead of silently reinterpreting it.
    let meta = pypi_meta(r#""license": "Apache 2.0""#).await;
    assert_eq!(meta.license.as_deref(), Some("Apache 2.0"));
}

#[tokio::test]
async fn pypi_dates_every_release_from_the_releases_block() {
    let server = MockServer::start().await;
    mount(
        &server,
        "/requests/json",
        r#"{
  "info": { "version": "2.31.0" },
  "urls": [ { "upload_time_iso_8601": "2023-05-22T15:12:42Z" } ],
  "releases": {
    "2.31.0": [ { "upload_time_iso_8601": "2023-05-22T15:12:42Z" },
                { "upload_time_iso_8601": "2023-05-23T09:00:00Z" } ],
    "2.28.0": [ { "upload_time_iso_8601": "2022-06-29T11:00:00Z" } ]
  }
}"#,
    )
    .await;

    let fetcher = PyPiFetcher::with_registry(build_client().unwrap(), server.uri());
    let meta = fetcher.fetch_metadata("requests").await.unwrap().unwrap();

    assert_eq!(meta.published_at("2.28.0"), Some("2022-06-29T11:00:00Z"));
    assert_eq!(
        meta.published_at("2.31.0"),
        Some("2023-05-22T15:12:42Z"),
        "a release is dated by its earliest file, not its latest"
    );
}

#[tokio::test]
async fn pypi_falls_back_to_the_newest_release_without_a_releases_block() {
    let server = MockServer::start().await;
    // PyPI has signalled it may stop serving `releases`; only the version in
    // `info` can be dated then, and nothing may be invented for the others.
    mount(
        &server,
        "/requests/json",
        r#"{
  "info": { "version": "2.31.0" },
  "urls": [ { "upload_time_iso_8601": "2023-05-22T15:12:42Z" } ]
}"#,
    )
    .await;

    let fetcher = PyPiFetcher::with_registry(build_client().unwrap(), server.uri());
    let meta = fetcher.fetch_metadata("requests").await.unwrap().unwrap();

    assert_eq!(meta.published_at("2.31.0"), Some("2023-05-22T15:12:42Z"));
    assert_eq!(meta.published.len(), 1);
    assert_eq!(meta.published_at("2.28.0"), None);
}

#[tokio::test]
async fn packagist_joins_multiple_licenses() {
    let server = MockServer::start().await;
    mount(
        &server,
        "/p2/monolog/monolog.json",
        r#"{ "packages": { "monolog/monolog": [
            { "version": "2.1.0", "description": "Logging for PHP",
              "license": ["MIT", "Apache-2.0"],
              "authors": [ { "name": "Jordi Boggiano", "email": "j.boggiano@seld.be",
                             "homepage": "https://seld.be" } ],
              "source": { "url": "https://github.com/Seldaek/monolog.git" },
              "time": "2020-05-22T08:12:19+00:00" } ] } }"#,
    )
    .await;

    let fetcher = PackagistFetcher::with_registry(build_client().unwrap(), server.uri());
    let meta = fetcher
        .fetch_metadata("monolog/monolog")
        .await
        .unwrap()
        .unwrap();

    assert_eq!(meta.license.as_deref(), Some("MIT OR Apache-2.0"));
    assert_eq!(
        meta.repository.as_deref(),
        Some("https://github.com/Seldaek/monolog.git")
    );
    assert_eq!(meta.owners.len(), 1);
    assert_eq!(meta.owners[0].name.as_deref(), Some("Jordi Boggiano"));
    assert_eq!(meta.owners[0].email.as_deref(), Some("j.boggiano@seld.be"));
    assert_eq!(meta.owners[0].url.as_deref(), Some("https://seld.be"));
}

#[tokio::test]
async fn hex_reads_links_and_downloads() {
    let server = MockServer::start().await;
    mount(
        &server,
        "/api/packages/phoenix",
        r#"{ "meta": { "description": "Productive web framework",
                       "licenses": ["MIT"],
                       "maintainers": ["Chris McCord"],
                       "links": { "GitHub": "https://github.com/phoenixframework/phoenix",
                                  "Homepage": "https://www.phoenixframework.org" } },
             "downloads": { "all": 12345 },
             "docs_html_url": "https://hexdocs.pm/phoenix/",
             "releases": [ { "version": "1.7.10", "inserted_at": "2023-11-01T10:00:00Z" } ] }"#,
    )
    .await;

    let fetcher = HexFetcher::with_registry(build_client().unwrap(), server.uri());
    let meta = fetcher.fetch_metadata("phoenix").await.unwrap().unwrap();

    assert_eq!(
        meta.repository.as_deref(),
        Some("https://github.com/phoenixframework/phoenix")
    );
    assert_eq!(
        meta.homepage.as_deref(),
        Some("https://www.phoenixframework.org")
    );
    assert_eq!(
        meta.documentation.as_deref(),
        Some("https://hexdocs.pm/phoenix/")
    );
    assert_eq!(meta.downloads, Some(12345));
    assert_eq!(
        meta.latest_published.as_deref(),
        Some("2023-11-01T10:00:00Z")
    );
}

#[tokio::test]
async fn a_registry_without_a_metadata_endpoint_reports_none() {
    // Go, NuGet, JSR and pub.dev keep the trait default until an endpoint is wired.
    let fetcher = dependable_fetch::GoProxyFetcher::new(build_client().unwrap());
    assert_eq!(
        fetcher.fetch_metadata("golang.org/x/text").await.unwrap(),
        None
    );
}

#[tokio::test]
async fn the_checker_caches_metadata_across_calls() {
    let server = MockServer::start().await;
    // `expect(1)` fails the test on drop if the endpoint is hit more than once.
    Mock::given(method("GET"))
        .and(path("/crates/serde"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            r#"{ "crate": { "repository": "https://github.com/serde-rs/serde" }, "versions": [] }"#,
        ))
        .expect(1)
        .mount(&server)
        .await;

    // Register a crates.io fetcher whose API base is the mock server.
    let fetcher = std::sync::Arc::new(
        CratesIoFetcher::new(build_client().unwrap()).with_api_url(server.uri()),
    );
    let checker = Checker::builder()
        .registry(Ecosystem::Rust, fetcher)
        .build()
        .expect("checker");

    let first = checker
        .fetch_metadata(Ecosystem::Rust, "serde")
        .await
        .expect("first");
    let second = checker
        .fetch_metadata(Ecosystem::Rust, "serde")
        .await
        .expect("second");

    assert_eq!(first, second);
    assert!(first.is_some());
}

// --- licenses, by version ---------------------------------------------------

/// How often `at` was asked for.
async fn requests_for(server: &MockServer, at: &str) -> usize {
    let requests = server.received_requests().await.unwrap();
    requests.iter().filter(|r| r.url.path() == at).count()
}

/// `(version, license)` pairs as `fetch_licenses` returns them.
fn licenses(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(version, license)| ((*version).to_owned(), (*license).to_owned()))
        .collect()
}

#[tokio::test]
async fn npm_reads_a_license_written_as_an_object() {
    let server = MockServer::start().await;
    let object = r#"{ "type": "MIT", "url": "https://example.com/LICENSE" }"#;
    Mock::given(path("/config-chain"))
        .respond_with(ResponseTemplate::new(200).set_body_string(format!(
            r#"{{ "description": "HANDLE CONFIG", "license": {object},
                  "versions": {{ "1.1.13": {{ "license": {object} }},
                                 "1.0.0": {{ "license": "ISC" }}, "0.1.0": {{}} }} }}"#
        )))
        .mount(&server)
        .await;
    Mock::given(path("/config-chain/1.1.13"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string(format!(r#"{{ "license": {object} }}"#)),
        )
        .mount(&server)
        .await;

    let fetcher = NpmFetcher::with_registry(build_client().unwrap(), server.uri());
    let meta = fetcher
        .fetch_metadata("config-chain")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(meta.license.as_deref(), Some("MIT"));
    assert_eq!(meta.description.as_deref(), Some("HANDLE CONFIG"));

    let own = fetcher
        .fetch_licenses("config-chain", "1.1.13")
        .await
        .unwrap();
    assert_eq!(own, licenses(&[("1.1.13", "MIT")]));
    assert_eq!(requests_for(&server, "/config-chain").await, 1);

    // This stand-in has no document of its own for 1.0.0, so the packument answers.
    let all = fetcher
        .fetch_licenses("config-chain", "1.0.0")
        .await
        .unwrap();
    assert_eq!(all, licenses(&[("1.0.0", "ISC"), ("1.1.13", "MIT")]));
}

#[tokio::test]
async fn crates_io_gives_each_versions_license_without_asking_for_owners() {
    let server = MockServer::start().await;
    mount(
        &server,
        "/crates/relicensed",
        r#"{ "crate": {}, "versions": [ { "num": "2.0.0", "license": "MIT" },
                                        { "num": "1.0.0", "license": "GPL-3.0" },
                                        { "num": "0.1.0" } ] }"#,
    )
    .await;
    let fetcher = CratesIoFetcher::new(build_client().unwrap()).with_api_url(server.uri());

    let found = fetcher.fetch_licenses("relicensed", "1.0.0").await.unwrap();

    assert_eq!(found, licenses(&[("1.0.0", "GPL-3.0"), ("2.0.0", "MIT")]));
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
}

/// The crawler policy of crates.io allows one request a second.
#[tokio::test]
async fn crates_io_api_requests_are_spaced_out() {
    let server = MockServer::start().await;
    mount(&server, "/crates/a", r#"{ "crate": {} }"#).await;
    let fetcher = CratesIoFetcher::new(build_client().unwrap()).with_api_url(server.uri());
    let clone = fetcher.clone();

    let start = std::time::Instant::now();
    let (first, second) = tokio::join!(
        fetcher.fetch_licenses("a", "1.0.0"),
        clone.fetch_licenses("a", "1.0.0")
    );

    assert!(first.is_ok() && second.is_ok());
    assert!(start.elapsed() >= std::time::Duration::from_secs(1));
}

#[tokio::test]
async fn pypi_gives_the_license_of_the_release_that_was_asked_about() {
    let server = MockServer::start().await;
    mount(
        &server,
        "/flask/json",
        r#"{ "info": { "version": "3.0.0", "license_expression": "MIT" } }"#,
    )
    .await;
    mount(
        &server,
        "/flask/1.0/json",
        r#"{ "info": { "version": "1.0", "license_expression": "BSD-3-Clause" } }"#,
    )
    .await;
    let fetcher = PyPiFetcher::with_registry(build_client().unwrap(), server.uri());

    let found = fetcher.fetch_licenses("flask", "1.0").await.unwrap();
    assert_eq!(found, licenses(&[("1.0", "BSD-3-Clause")]));

    let meta = fetcher.fetch_metadata("flask").await.unwrap().unwrap();
    assert_eq!(meta.licenses, licenses(&[("3.0.0", "MIT")]));
}

#[tokio::test]
async fn packagist_carries_a_license_on_only_in_a_minified_document() {
    let releases = r#"[ { "version": "v4.0.0", "license": ["MIT"], "authors": [] },
                        { "version": "3.0.0" },
                        { "version": "2.0.0", "license": ["GPL-3.0"], "authors": "__unset" },
                        { "version": "1.0.0", "license": "__unset" } ]"#;
    for (minified, expected) in [
        (
            r#""minified": "composer/2.0","#,
            &[("4.0.0", "MIT"), ("3.0.0", "MIT"), ("2.0.0", "GPL-3.0")][..],
        ),
        ("", &[("4.0.0", "MIT"), ("2.0.0", "GPL-3.0")][..]),
    ] {
        let server = MockServer::start().await;
        Mock::given(path("/p2/acme/x.json"))
            .respond_with(ResponseTemplate::new(200).set_body_string(format!(
                r#"{{ {minified} "packages": {{ "acme/x": {releases} }} }}"#
            )))
            .mount(&server)
            .await;
        let fetcher = PackagistFetcher::with_registry(build_client().unwrap(), server.uri());
        let found = fetcher.fetch_licenses("acme/x", "3.0.0").await.unwrap();
        assert_eq!(found, licenses(expected), "{minified}");
    }
}

/// Hex keeps one license for the whole package, from the last release published.
#[tokio::test]
async fn hex_knows_only_the_license_of_the_release_published_last() {
    let server = MockServer::start().await;
    mount(
        &server,
        "/api/packages/phoenix",
        r#"{ "meta": { "licenses": ["MIT"] },
             "releases": [ { "version": "1.8.0", "inserted_at": "2025-01-01T00:00:00Z" },
                           { "version": "1.7.9", "inserted_at": "2025-06-01T00:00:00Z" },
                           { "version": "1.7.8", "inserted_at": "2024-01-01T00:00:00Z" } ] }"#,
    )
    .await;
    let fetcher = HexFetcher::with_registry(build_client().unwrap(), server.uri());
    let found = fetcher.fetch_licenses("phoenix", "1.7.8").await.unwrap();
    assert_eq!(found, licenses(&[("1.7.9", "MIT")]));
}

/// A checker that collects licenses and asks `server` for npm, crates.io and PyPI, with no
/// disk cache and no advisories.
fn licensing(server: &MockServer) -> Checker {
    let client = build_client().unwrap();
    let uri = server.uri();
    let crates = CratesIoFetcher::with_registry(client.clone(), &uri, None).with_api_url(&uri);
    Checker::builder()
        .http_client(client.clone())
        .registry(Ecosystem::Rust, Arc::new(crates))
        .registry(
            Ecosystem::Npm,
            Arc::new(NpmFetcher::with_registry(client.clone(), &uri)),
        )
        .registry(
            Ecosystem::Python,
            Arc::new(PyPiFetcher::with_registry(client, &uri)),
        )
        .vulnerabilities(false)
        .licenses(true)
        .disk_cache(false)
        .build()
        .unwrap()
}

/// `name@version` and the license of each package `check` found installed.
fn installed(check: &ManifestCheck) -> Vec<(String, Option<&str>)> {
    check
        .installed
        .iter()
        .map(|p| {
            let version = p.version.as_deref().unwrap_or("?");
            (format!("{}@{version}", p.name), p.license.as_deref())
        })
        .collect()
}

async fn check_lock(checker: &Checker, name: &str, content: &str) -> ManifestCheck {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(name);
    std::fs::write(&path, content).unwrap();
    checker.check_lockfile(&path).await.unwrap()
}

#[tokio::test]
async fn a_license_request_is_retried_and_its_answer_kept() {
    let server = MockServer::start().await;
    Mock::given(path("/crates/busy"))
        .respond_with(ResponseTemplate::new(503))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    mount(
        &server,
        "/crates/busy",
        r#"{ "crate": {}, "versions": [ { "num": "1.0.0", "license": "MIT" },
                                        { "num": "2.0.0", "license": "ISC" } ] }"#,
    )
    .await;
    let lock = r#"version = 4
[[package]]
name = "busy"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
[[package]]
name = "busy"
version = "2.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#;

    let checker = licensing(&server);
    for _ in 0..2 {
        let check = check_lock(&checker, "Cargo.lock", lock).await;
        assert_eq!(check.warnings, Vec::<String>::new());
        assert_eq!(
            installed(&check),
            [
                ("busy@1.0.0".to_owned(), Some("MIT")),
                ("busy@2.0.0".to_owned(), Some("ISC")),
            ]
        );
    }
    assert_eq!(
        requests_for(&server, "/crates/busy").await,
        2,
        "the failure and the retry, whose answer serves both versions and both runs"
    );
    assert_eq!(requests_for(&server, "/crates/busy/owners").await, 0);
}

#[tokio::test]
async fn a_version_lookup_for_one_package_is_retried() {
    let server = MockServer::start().await;
    Mock::given(path("/busy"))
        .respond_with(ResponseTemplate::new(503))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    mount(&server, "/busy", r#"{ "versions": { "1.0.0": {} } }"#).await;
    let found = licensing(&server)
        .fetch_versions(Ecosystem::Npm, "busy")
        .await
        .unwrap();
    assert_eq!(found.versions, ["1.0.0"]);
}

/// A package from anywhere but the public registry is never looked up there, though the
/// public registry has one of the same name and version for every one of them.
#[tokio::test]
async fn a_private_package_is_not_judged_by_its_public_namesake() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            r#"{ "license": "MIT", "crate": {}, "info": { "license_expression": "MIT" },
                 "versions": [ { "num": "1.0.0", "license": "MIT" } ] }"#,
        ))
        .mount(&server)
        .await;
    let checker = licensing(&server);

    // One name and version from two registries, and one from git.
    let npm = r#"{ "lockfileVersion": 3, "packages": {
        "": { "name": "app" },
        "node_modules/shared": { "version": "1.0.0",
            "resolved": "https://registry.npmjs.org/shared/-/shared-1.0.0.tgz" },
        "node_modules/a": { "version": "1.0.0",
            "resolved": "https://npm.corp.example/a/-/a-1.0.0.tgz" },
        "node_modules/a/node_modules/shared": { "version": "1.0.0",
            "resolved": "https://npm.corp.example/shared/-/shared-1.0.0.tgz" },
        "node_modules/@jsr/std__path": { "version": "1.0.0",
            "resolved": "https://npm.jsr.io/~/11/@jsr/std__path/1.0.0.tgz" },
        "node_modules/forked": { "version": "1.0.0",
            "resolved": "git+ssh://git@github.com/acme/forked.git#abc" } } }"#;
    let check = check_lock(&checker, "package-lock.json", npm).await;
    let shared: Vec<_> = installed(&check)
        .into_iter()
        .filter(|(name, _)| name == "shared@1.0.0")
        .map(|(_, license)| license.map(str::to_owned))
        .collect();
    assert_eq!(shared.len(), 2);
    assert!(shared.contains(&Some("MIT".to_owned())) && shared.contains(&None));
    assert_eq!(
        check
            .installed
            .iter()
            .filter(|p| p.license.is_some())
            .count(),
        1,
        "{:?}",
        check.installed
    );

    // The same through a manifest, which names the registry or has a lockfile that does.
    let cargo = "[dependencies]\nsecret = { version = \"1\", registry = \"corp\" }\n";
    let locked = r#"version = 4
[[package]]
name = "secret"
version = "1.0.0"
source = "sparse+https://crates.corp.example/index/"
"#;
    for (kind, manifest, lock) in [
        (ManifestKind::CargoToml, cargo, None),
        (
            ManifestKind::CargoToml,
            "[dependencies]\nsecret = \"1\"\n",
            Some(locked),
        ),
        (
            ManifestKind::DenoJson,
            r#"{ "imports": { "secret": "jsr:@acme/secret@1.0.0" } }"#,
            None,
        ),
    ] {
        let check = checker.check_manifest(kind, manifest, lock).await.unwrap();
        assert_eq!(check.results.len(), 1, "{manifest}");
        assert_eq!(check.results[0].license, None, "{manifest}");
    }

    let requests = server.received_requests().await.unwrap();
    let paths: Vec<_> = requests.iter().map(|r| r.url.path()).collect();
    assert_eq!(paths, ["/shared/1.0.0"]);
}

/// A failed lookup is not an unknown license: a setting that lets those pass must not let
/// an outage pass.
#[tokio::test]
async fn a_license_lookup_that_fails_is_a_gap() {
    let server = MockServer::start().await;
    mount(&server, "/a", r#"{ "versions": { "1.0.0": {} } }"#).await;
    Mock::given(path("/a/1.0.0"))
        .respond_with(ResponseTemplate::new(403))
        .mount(&server)
        .await;
    let checker = licensing(&server);
    let lock = r#"{ "lockfileVersion": 3, "packages": { "": { "name": "app" },
        "node_modules/a": { "version": "1.0.0" } } }"#;
    let manifest = r#"{ "dependencies": { "a": "1.0.0" } }"#;

    for check in [
        check_lock(&checker, "package-lock.json", lock).await,
        checker
            .check_manifest(ManifestKind::PackageJson, manifest, None)
            .await
            .unwrap(),
    ] {
        assert!(
            check.coverage.gaps().iter().any(|gap| {
                gap.kind == GapKind::RegistryUnavailable && gap.detail.contains("licenses")
            }),
            "{:?}",
            check.coverage
        );
    }
}

/// Every lockfile format that writes a directory down as a source.
#[tokio::test]
async fn a_directory_in_a_lockfile_is_first_party() {
    let server = MockServer::start().await;
    let checker = licensing(&server);
    let poetry = |kind: &str, url: &str| {
        format!(
            "[[package]]\nname = \"lib\"\nversion = \"1.0.0\"\n\n[package.source]\n\
             type = \"{kind}\"\nurl = \"{url}\"\n\n[metadata]\nlock-version = \"2.1\"\n"
        )
    };
    let bun = |at: &str| {
        format!(
            r#"{{ "lockfileVersion": 1, "workspaces": {{ "": {{ "name": "app" }} }},
                 "packages": {{ "lib": ["lib@{at}", {{}}] }} }}"#
        )
    };
    let npm_1 = |at: &str| {
        format!(
            r#"{{ "lockfileVersion": 1, "dependencies": {{ "lib": {{ "version": "{at}" }} }} }}"#
        )
    };
    let npm_3 = |at: &str| {
        format!(
            r#"{{ "lockfileVersion": 3, "packages": {{ "": {{ "name": "app" }},
                 "node_modules/lib": {{ "version": "1.0.0", "resolved": "{at}" }} }} }}"#
        )
    };
    for (name, lock, directory) in [
        ("poetry.lock", poetry("directory", "../lib"), true),
        ("poetry.lock", poetry("file", "../lib-1.0.0.whl"), false),
        ("bun.lock", bun("file:../lib"), true),
        ("bun.lock", bun("link:lib"), true),
        ("bun.lock", bun("../lib-1.0.0.tgz"), false),
        ("package-lock.json", npm_1("file:../lib"), true),
        ("package-lock.json", npm_1("file:../lib-1.0.0.tgz"), false),
        ("package-lock.json", npm_3("file:../lib"), true),
        ("package-lock.json", npm_3("file:../lib-1.0.0.tgz"), false),
    ] {
        let check = check_lock(&checker, name, &lock).await;
        assert_eq!(check.installed.len(), 1, "{lock}");
        assert_eq!(check.installed[0].is_from_directory(), directory, "{lock}");
    }
    assert!(server.received_requests().await.unwrap().is_empty());
}

/// A `[patch]` leaves its crate in `Cargo.lock` with no source, as a project here has. What
/// tells them apart is a published crate depending on it.
#[tokio::test]
async fn a_transitive_crate_replaced_by_local_code_is_installed_with_no_license() {
    let server = MockServer::start().await;
    mount(
        &server,
        "/crates/published",
        r#"{ "crate": {}, "versions": [ { "num": "1.0.0", "license": "MIT" } ] }"#,
    )
    .await;
    let lock = r#"version = 4
[[package]]
name = "app"
version = "0.1.0"
dependencies = ["helper", "published"]
[[package]]
name = "helper"
version = "0.1.0"
[[package]]
name = "patched"
version = "1.0.0"
[[package]]
name = "published"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
dependencies = ["patched"]
"#;
    let check = check_lock(&licensing(&server), "Cargo.lock", lock).await;
    assert_eq!(
        installed(&check),
        [
            ("patched@1.0.0".to_owned(), None),
            ("published@1.0.0".to_owned(), Some("MIT")),
        ]
    );
    assert_eq!(requests_for(&server, "/crates/patched").await, 0);
}

/// With licenses to judge, an unseen dependency tree is a gap even when nothing is scanned.
#[tokio::test]
async fn licenses_make_an_unlisted_tree_a_gap_without_a_scan() {
    let server = MockServer::start().await;
    let check = licensing(&server)
        .check_manifest(ManifestKind::RequirementsTxt, "flask==1.0\n", None)
        .await
        .unwrap();
    assert!(
        check
            .coverage
            .gaps()
            .iter()
            .any(|gap| gap.kind == GapKind::PartialTree)
    );
}

// --- live smoke tests (`mise run test:live`) ------------------------------

#[tokio::test]
#[ignore = "hits the network; run with `mise run test:live`"]
async fn live_crates_io_metadata() {
    let fetcher = CratesIoFetcher::new(build_client().unwrap());
    let meta = fetcher
        .fetch_metadata("serde")
        .await
        .expect("request")
        .expect("crates.io publishes metadata for serde");

    assert!(
        meta.repository.is_some_and(|r| r.contains("serde")),
        "a repository URL is the headline field"
    );
    assert!(meta.license.is_some(), "license");
    assert!(meta.downloads.is_some_and(|d| d > 0), "downloads");
    assert!(!meta.owners.is_empty(), "owners");
}

#[tokio::test]
#[ignore = "hits the network; run with `mise run test:live`"]
async fn live_npm_metadata() {
    let fetcher = NpmFetcher::new(build_client().unwrap());
    let meta = fetcher.fetch_metadata("react").await.unwrap().unwrap();
    assert!(meta.repository.is_some_and(|r| r.contains("react")));
    assert!(meta.license.is_some());
}

#[tokio::test]
#[ignore = "hits the network; run with `mise run test:live`"]
async fn live_pypi_metadata() {
    let fetcher = PyPiFetcher::new(build_client().unwrap());
    let meta = fetcher.fetch_metadata("requests").await.unwrap().unwrap();
    assert!(meta.description.is_some());
}

#[tokio::test]
#[ignore = "hits the network; run with `mise run test:live`"]
async fn live_hex_metadata() {
    let fetcher = HexFetcher::new(build_client().unwrap());
    let meta = fetcher.fetch_metadata("phoenix").await.unwrap().unwrap();
    assert!(meta.repository.is_some(), "hex links carry the repository");
}

#[tokio::test]
#[ignore = "hits the network; run with `mise run test:live`"]
async fn live_packagist_metadata() {
    let fetcher = PackagistFetcher::new(build_client().unwrap());
    let meta = fetcher
        .fetch_metadata("monolog/monolog")
        .await
        .unwrap()
        .unwrap();
    assert!(meta.license.is_some());
}
