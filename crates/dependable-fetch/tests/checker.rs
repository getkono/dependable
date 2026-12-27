//! Hermetic end-to-end tests for the high-level [`Checker`], driving a full
//! parse → fetch → evaluate → OSV scan over inline manifest content against a
//! local wiremock server that mocks both the crates.io sparse index and OSV.

mod support;

use std::sync::Arc;

use dependable_fetch::core::{Gap, GapKind};
use dependable_fetch::{
    Checker, DependencyStatus, Ecosystem, ErrorOrigin, GoProxyFetcher, HexFetcher, JsrFetcher,
    ManifestKind, NpmFetcher, NuGetFetcher, PackageSource, PackagistFetcher, PubDevFetcher,
    PyPiFetcher, ScopedRegistry, build_client,
};
use wiremock::matchers::{method, path, path_regex};
use wiremock::{Mock, MockServer, ResponseTemplate};

const MANIFEST: &str = r#"
[dependencies]
serde = "1"
time = "=0.2.7"
local-thing = { path = "../local" }
"#;

// serde is locked behind the latest (-> UpdateAvailable); time is pinned at the
// only available version (-> UpToDate, unless OSV flags it).
const LOCK: &str = r#"
[[package]]
name = "app"
version = "0.1.0"
dependencies = ["serde", "time"]

[[package]]
name = "serde"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "time"
version = "0.2.7"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#;

/// Drop Windows' `\\?\` extended-length prefix, which `canonicalize` applies and the
/// reported workspace root does not carry. A no-op on every other platform.
fn simplified(path: std::path::PathBuf) -> std::path::PathBuf {
    let text = path.as_os_str().to_string_lossy();
    match text.strip_prefix(r"\\?\") {
        Some(rest) if rest.as_bytes().get(1) == Some(&b':') => std::path::PathBuf::from(rest),
        _ => path,
    }
}

/// Mount the crates.io sparse-index GETs for serde and time.
async fn mount_index(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/se/rd/serde"))
        .respond_with(ResponseTemplate::new(200).set_body_string(concat!(
            "{\"name\":\"serde\",\"vers\":\"1.0.0\",\"yanked\":false}\n",
            "{\"name\":\"serde\",\"vers\":\"1.2.0\",\"yanked\":false}\n",
        )))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/ti/me/time"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string("{\"name\":\"time\",\"vers\":\"0.2.7\",\"yanked\":false}\n"),
        )
        .mount(server)
        .await;
}

#[tokio::test]
async fn check_manifest_classifies_and_scans() {
    let server = MockServer::start().await;
    mount_index(&server).await;
    support::mount(&server, &[time_advisory()]).await;

    let checker = Checker::builder()
        .http_client(build_client().unwrap())
        .rust_registry(server.uri(), None)
        .osv_url(format!("{}/v1/querybatch", server.uri()))
        .concurrency(8)
        .build()
        .unwrap();

    let check = checker
        .check_manifest(ManifestKind::CargoToml, MANIFEST, Some(LOCK))
        .await
        .unwrap();

    let by_name = |n: &str| {
        check
            .results
            .iter()
            .find(|r| r.item.name == n)
            .unwrap_or_else(|| panic!("missing result for {n}"))
    };

    assert_eq!(check.ecosystem, Ecosystem::Rust);
    assert!(check.warnings.is_empty());
    // serde is locked at 1.0.0 but 1.2.0 is available.
    assert_eq!(by_name("serde").status, DependencyStatus::UpdateAvailable);
    // time has a known advisory at its locked version.
    assert_eq!(by_name("time").status, DependencyStatus::Vulnerable);
    assert_eq!(
        by_name("time").current_vulnerabilities,
        vec!["RUSTSEC-2020-0071".to_string()]
    );
    // The path dependency is skipped, never fetched or queried.
    assert_eq!(by_name("local-thing").status, DependencyStatus::Local);
}

/// A dependency whose registry fetch failed but whose locked version OSV flags is
/// `Vulnerable` — a real status — so it must not keep the fetch's error origin. Keeping
/// it made the gate read the result as not-found (ignored) or unevaluated (exit 2).
#[tokio::test]
async fn a_vulnerable_result_drops_the_error_origin_of_its_failed_fetch() {
    let server = MockServer::start().await;
    // No index route for `time`: the fetch is a 404, which records `NotFound`.
    support::mount(&server, &[time_advisory()]).await;
    let checker = Checker::builder()
        .http_client(build_client().unwrap())
        .rust_registry(server.uri(), None)
        .osv_url(format!("{}/v1/querybatch", server.uri()))
        .build()
        .unwrap();

    let check = checker
        .check_manifest(
            ManifestKind::CargoToml,
            "[dependencies]\ntime = \"0.2\"\n",
            Some("[[package]]\nname = \"time\"\nversion = \"0.2.7\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"),
        )
        .await
        .unwrap();

    let time = &check.results[0];
    assert_eq!(time.status, DependencyStatus::Vulnerable);
    assert_eq!(time.error_origin, dependable_fetch::ErrorOrigin::None);
}

#[tokio::test]
async fn check_requirements_txt_pep440() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/flask/json"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            r#"{"releases":{"2.0.0":[{"yanked":false}],"3.1.0":[{"yanked":false}],"3.2.0a1":[{"yanked":false}]}}"#,
        ))
        .mount(&server)
        .await;

    let client = build_client().unwrap();
    let checker = Checker::builder()
        .http_client(client.clone())
        .registry(
            Ecosystem::Python,
            Arc::new(PyPiFetcher::with_registry(client, server.uri())),
        )
        .vulnerabilities(false)
        .build()
        .unwrap();

    // `==2.0.0` pins below the latest; the 3.2.0a1 pre-release is excluded by default.
    let check = checker
        .check_manifest(ManifestKind::RequirementsTxt, "flask==2.0.0\n", None)
        .await
        .unwrap();

    assert_eq!(check.ecosystem, Ecosystem::Python);
    let flask = check
        .results
        .iter()
        .find(|r| r.item.name == "flask")
        .unwrap();
    assert_eq!(flask.status, DependencyStatus::UpdateAvailable);
    assert_eq!(flask.latest_available.as_deref(), Some("3.1.0")); // not 3.2.0a1
}

#[tokio::test]
async fn check_go_mod_end_to_end() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/github.com/foo/bar/@v/list"))
        .respond_with(ResponseTemplate::new(200).set_body_string("v1.0.0\nv1.2.0\n"))
        .mount(&server)
        .await;

    let client = build_client().unwrap();
    let checker = Checker::builder()
        .http_client(client.clone())
        .registry(
            Ecosystem::Go,
            Arc::new(GoProxyFetcher::with_proxy(client, server.uri())),
        )
        .vulnerabilities(false)
        .build()
        .unwrap();

    let manifest = "require (\n\tgithub.com/foo/bar v1.0.0\n)\n";
    let check = checker
        .check_manifest(ManifestKind::GoMod, manifest, None)
        .await
        .unwrap();

    assert_eq!(check.ecosystem, Ecosystem::Go);
    let r = check
        .results
        .iter()
        .find(|r| r.item.name == "github.com/foo/bar")
        .unwrap();
    // Resolved at v1.0.0, latest within the major is v1.2.0.
    assert_eq!(r.status, DependencyStatus::UpdateAvailable);
    assert_eq!(r.latest_available.as_deref(), Some("1.2.0"));
}

#[tokio::test]
async fn check_package_json_with_lockfile() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/react"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            r#"{"dist-tags":{"latest":"18.2.0"},"versions":{"18.0.0":{},"18.2.0":{}}}"#,
        ))
        .mount(&server)
        .await;

    let client = build_client().unwrap();
    let checker = Checker::builder()
        .http_client(client.clone())
        .registry(
            Ecosystem::Npm,
            Arc::new(NpmFetcher::with_registry(client, server.uri())),
        )
        .vulnerabilities(false)
        .build()
        .unwrap();

    let manifest = r#"{ "dependencies": { "react": "^18.0.0", "local": "file:../x" } }"#;
    let lock = r#"{ "lockfileVersion": 3, "packages": { "": {"dependencies":{"react":"^18.0.0"}}, "node_modules/react": { "version": "18.0.0", "resolved": "https://registry.npmjs.org/react/-/react-18.0.0.tgz" } } }"#;
    let check = checker
        .check_manifest(ManifestKind::PackageJson, manifest, Some(lock))
        .await
        .unwrap();

    assert_eq!(check.ecosystem, Ecosystem::Npm);
    let react = check
        .results
        .iter()
        .find(|r| r.item.name == "react")
        .unwrap();
    assert_eq!(react.item.locked_version.as_deref(), Some("18.0.0"));
    assert_eq!(react.status, DependencyStatus::UpdateAvailable);
    let local = check
        .results
        .iter()
        .find(|r| r.item.name == "local")
        .unwrap();
    assert_eq!(local.status, DependencyStatus::Local);
}

#[tokio::test]
async fn check_deno_routes_jsr_and_npm() {
    let server = MockServer::start().await;
    // npm-sourced `chalk`
    Mock::given(method("GET"))
        .and(path("/chalk"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(r#"{"versions":{"5.0.0":{},"5.3.0":{},"6.0.0":{}}}"#),
        )
        .mount(&server)
        .await;
    // jsr-sourced `@std/path`
    Mock::given(method("GET"))
        .and(path("/@std/path/meta.json"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(r#"{"latest":"1.0.0","versions":{"1.0.0":{}}}"#),
        )
        .mount(&server)
        .await;

    let client = build_client().unwrap();
    let checker = Checker::builder()
        .http_client(client.clone())
        .registry(
            Ecosystem::Npm,
            Arc::new(NpmFetcher::with_registry(client.clone(), server.uri())),
        )
        .jsr_registry(Arc::new(JsrFetcher::with_registry(client, server.uri())))
        .vulnerabilities(false)
        .build()
        .unwrap();

    let manifest =
        r#"{ "imports": { "chalk": "npm:chalk@^5.0.0", "@std/path": "jsr:@std/path@^1.0.0" } }"#;
    let check = checker
        .check_manifest(ManifestKind::DenoJson, manifest, None)
        .await
        .unwrap();

    // Each item was fetched from its own registry (routing by source).
    let chalk = check
        .results
        .iter()
        .find(|r| r.item.name == "chalk")
        .unwrap();
    assert_eq!(chalk.item.source, PackageSource::Registry);
    assert_eq!(chalk.latest_available.as_deref(), Some("6.0.0"));
    let path = check
        .results
        .iter()
        .find(|r| r.item.name == "@std/path")
        .unwrap();
    assert_eq!(path.item.source, PackageSource::Jsr);
    assert_eq!(path.latest_available.as_deref(), Some("1.0.0"));
}

#[tokio::test]
async fn check_composer_json_with_lockfile() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/p2/monolog/monolog.json"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            r#"{"packages":{"monolog/monolog":[{"version":"2.0.0"},{"version":"2.3.0"}]}}"#,
        ))
        .mount(&server)
        .await;

    let client = build_client().unwrap();
    let checker = Checker::builder()
        .http_client(client.clone())
        .registry(
            Ecosystem::Php,
            Arc::new(PackagistFetcher::with_registry(client, server.uri())),
        )
        .vulnerabilities(false)
        .build()
        .unwrap();

    let manifest = r#"{ "require": { "php": ">=8.0", "monolog/monolog": "^2.0" } }"#;
    let lock = r#"{ "packages": [ { "name": "monolog/monolog", "version": "2.0.0",
        "notification-url": "https://packagist.org/downloads/" } ] }"#;
    let check = checker
        .check_manifest(ManifestKind::ComposerJson, manifest, Some(lock))
        .await
        .unwrap();

    assert_eq!(check.ecosystem, Ecosystem::Php);
    // The `php` platform requirement is not a checkable result.
    assert!(check.results.iter().all(|r| r.item.name != "php"));
    let monolog = check
        .results
        .iter()
        .find(|r| r.item.name == "monolog/monolog")
        .unwrap();
    assert_eq!(monolog.item.locked_version.as_deref(), Some("2.0.0"));
    assert_eq!(monolog.status, DependencyStatus::UpdateAvailable);
}

/// Composer reads a bare version as that release alone, and `1.0` as `1.0.0`. OSV does not:
/// asked about `1.0`, it misses what was introduced in `1.0.0`.
#[tokio::test]
async fn a_bare_composer_version_is_a_pin() {
    let server = MockServer::start().await;
    let known = support::ranged("GHSA-php", "Packagist", "acme/old", "1.1.0", &["1.0.0"]);
    support::mount(&server, &[known]).await;
    Mock::given(method("GET"))
        .and(path("/p2/acme/old.json"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            r#"{"packages":{"acme/old":[
                {"version":"1.2.0","abandoned":"acme/new"},
                {"version":"1.0.1","abandoned":"acme/new"},
                {"version":"1.0.0","abandoned":"acme/new"}]}}"#,
        ))
        .mount(&server)
        .await;
    let client = build_client().unwrap();
    let checker = Checker::builder()
        .http_client(client.clone())
        .registry(
            Ecosystem::Php,
            Arc::new(PackagistFetcher::with_registry(client, server.uri())),
        )
        .osv_url(format!("{}/v1/querybatch", server.uri()))
        .disk_cache(false)
        .build()
        .unwrap();
    for pin in ["1.0.0", "1.0", "v1.0", "1", "=1.0"] {
        let manifest = format!(r#"{{"require": {{"acme/old": "{pin}"}}}}"#);
        let check = checker
            .check_manifest(ManifestKind::ComposerJson, &manifest, None)
            .await
            .unwrap();
        let [old] = check.results.as_slice() else {
            panic!("{pin}: {:?}", check.results);
        };
        assert_eq!(old.latest_compatible.as_deref(), Some("1.0.0"), "{pin}");
        assert_eq!(old.latest_available.as_deref(), Some("1.2.0"), "{pin}");
        assert_eq!(
            old.withdrawn.as_deref(),
            Some("abandoned: use acme/new"),
            "{pin}"
        );
        assert_eq!(old.current_vulnerabilities, ["GHSA-php"], "{pin}");
        let inexact = |gap: &Gap| gap.kind == GapKind::NoExactVersion;
        assert!(!check.coverage.gaps().iter().any(inexact), "{pin}");
        assert_eq!(check.coverage.verified(), 1, "{pin}");
    }
}

/// Packagist lists a release under the numbers of its tag, `6.7`, while a pin of it is
/// looked up as `6.7.0`.
#[tokio::test]
async fn a_composer_pin_finds_the_license_of_a_release_tagged_with_two_numbers() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/p2/acme/mail.json"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            r#"{"packages":{"acme/mail":[
                {"version":"v6.7.1","license":["MIT"]},
                {"version":"v6.7","license":["LGPL-2.1-only"]}]}}"#,
        ))
        .mount(&server)
        .await;
    let client = build_client().unwrap();
    let checker = Checker::builder()
        .http_client(client.clone())
        .registry(
            Ecosystem::Php,
            Arc::new(PackagistFetcher::with_registry(client, server.uri())),
        )
        .vulnerabilities(false)
        .licenses(true)
        .disk_cache(false)
        .build()
        .unwrap();
    for pin in ["6.7", "v6.7", "6.7.0", "6.7.0.0"] {
        let manifest = format!(r#"{{"require": {{"acme/mail": "{pin}"}}}}"#);
        let check = checker
            .check_manifest(ManifestKind::ComposerJson, &manifest, None)
            .await
            .unwrap();
        let license = check.results[0].license.as_deref();
        assert_eq!(license, Some("LGPL-2.1-only"), "{pin}");
    }
}

#[tokio::test]
async fn vulnerabilities_disabled_skips_osv() {
    let server = MockServer::start().await;
    mount_index(&server).await;
    // No POST mock mounted: if OSV were queried it would 404 and fail the check.

    let checker = Checker::builder()
        .http_client(build_client().unwrap())
        .rust_registry(server.uri(), None)
        .vulnerabilities(false)
        .build()
        .unwrap();

    let check = checker
        .check_manifest(ManifestKind::CargoToml, MANIFEST, Some(LOCK))
        .await
        .unwrap();

    let by_name = |n: &str| check.results.iter().find(|r| r.item.name == n).unwrap();
    // Without the OSV scan, time stays at its version-only status.
    assert_eq!(by_name("time").status, DependencyStatus::UpToDate);
    assert_eq!(by_name("serde").status, DependencyStatus::UpdateAvailable);
    assert!(by_name("time").current_vulnerabilities.is_empty());
}

/// Two workspace members declaring the same crate must cost ONE registry request.
///
/// This is the monorepo guarantee: `run_check` builds one [`Checker`] and loops
/// manifests through it, and the checker's in-process versions cache is keyed by
/// `(registry, name)` rather than by manifest. Nothing about that is enforced by
/// a type, so it is asserted here — a future change to the manifest loop (or to
/// the cache's lifetime) fails loudly instead of silently doubling the traffic.
///
/// The disk cache is off so the assertion is about the in-process cache alone.
#[tokio::test]
async fn one_checker_fetches_a_shared_package_once_across_manifests() {
    const MEMBER_A: &str = r#"
[dependencies]
serde = "1"
"#;
    // Declared on a different line, and beside a dependency the first member does
    // not have, so the two manifests are genuinely different documents.
    const MEMBER_B: &str = r#"
[dependencies]
local-thing = { path = "../local" }
serde = "1"
"#;

    let server = MockServer::start().await;
    // `.expect(1)` is the assertion; wiremock verifies it when the server drops.
    Mock::given(method("GET"))
        .and(path("/se/rd/serde"))
        .respond_with(ResponseTemplate::new(200).set_body_string(concat!(
            "{\"name\":\"serde\",\"vers\":\"1.0.0\",\"yanked\":false}\n",
            "{\"name\":\"serde\",\"vers\":\"1.2.0\",\"yanked\":false}\n",
        )))
        .expect(1)
        .mount(&server)
        .await;

    let checker = Checker::builder()
        .http_client(build_client().unwrap())
        .rust_registry(server.uri(), None)
        .vulnerabilities(false)
        .disk_cache(false)
        .build()
        .unwrap();

    let first = checker
        .check_manifest(ManifestKind::CargoToml, MEMBER_A, None)
        .await
        .unwrap();
    let second = checker
        .check_manifest(ManifestKind::CargoToml, MEMBER_B, None)
        .await
        .unwrap();

    assert_eq!(
        server.received_requests().await.unwrap().len(),
        1,
        "the second manifest must be served from the checker's versions cache"
    );

    // What is shared is the version list. Everything a rewrite needs — the line
    // and columns of the constraint — comes from each manifest's own parse, so
    // the two results describe their own files, not each other's.
    let serde = |check: &dependable_fetch::ManifestCheck| {
        check
            .results
            .iter()
            .find(|r| r.item.name == "serde")
            .expect("serde is declared")
            .clone()
    };
    let (a, b) = (serde(&first), serde(&second));
    assert_eq!(a.latest_available, b.latest_available);
    assert_ne!(
        a.item.version_line, b.item.version_line,
        "position data is per-manifest even though the fetch is shared"
    );
}

#[tokio::test]
async fn disk_cache_serves_a_second_checker() {
    let server = MockServer::start().await;
    mount_index(&server).await;
    let dir = tempfile::tempdir().unwrap();

    // First checker fetches serde + time and populates the on-disk cache.
    let first = Checker::builder()
        .http_client(build_client().unwrap())
        .rust_registry(server.uri(), None)
        .vulnerabilities(false)
        .disk_cache_dir(dir.path())
        .build()
        .unwrap();
    first
        .check_manifest(ManifestKind::CargoToml, MANIFEST, Some(LOCK))
        .await
        .unwrap();
    let after_first = server.received_requests().await.unwrap().len();
    assert_eq!(
        after_first, 2,
        "serde + time fetched once (local-thing skipped)"
    );

    // A second checker has a fresh in-process cache but shares the disk dir, so it
    // serves both packages from disk and makes no new registry requests.
    let second = Checker::builder()
        .http_client(build_client().unwrap())
        .rust_registry(server.uri(), None)
        .vulnerabilities(false)
        .disk_cache_dir(dir.path())
        .build()
        .unwrap();
    second
        .check_manifest(ManifestKind::CargoToml, MANIFEST, Some(LOCK))
        .await
        .unwrap();
    assert_eq!(
        server.received_requests().await.unwrap().len(),
        after_first,
        "second checker should hit the disk cache, not the registry"
    );
}

#[tokio::test]
async fn no_cache_forces_a_refetch() {
    let server = MockServer::start().await;
    mount_index(&server).await;
    let dir = tempfile::tempdir().unwrap();

    // Disk cache disabled: even sharing a dir, a fresh checker re-fetches everything.
    let first = Checker::builder()
        .http_client(build_client().unwrap())
        .rust_registry(server.uri(), None)
        .vulnerabilities(false)
        .disk_cache(false)
        .disk_cache_dir(dir.path())
        .build()
        .unwrap();
    first
        .check_manifest(ManifestKind::CargoToml, MANIFEST, Some(LOCK))
        .await
        .unwrap();
    let after_first = server.received_requests().await.unwrap().len();

    let second = Checker::builder()
        .http_client(build_client().unwrap())
        .rust_registry(server.uri(), None)
        .vulnerabilities(false)
        .disk_cache(false)
        .disk_cache_dir(dir.path())
        .build()
        .unwrap();
    second
        .check_manifest(ManifestKind::CargoToml, MANIFEST, Some(LOCK))
        .await
        .unwrap();
    assert_eq!(
        server.received_requests().await.unwrap().len(),
        after_first * 2,
        "with --no-cache the second checker re-fetches every package"
    );
}

/// RustSec's record for `time`, which OSV itself reports for 0.2.7.
fn time_advisory() -> support::Advisory {
    support::ranged(
        "RUSTSEC-2020-0071",
        "crates.io",
        "time",
        "0.2.23",
        &["0.2.7"],
    )
}

#[tokio::test]
async fn a_vulnerable_result_carries_the_full_advisory() {
    let server = MockServer::start().await;
    mount_index(&server).await;
    support::mount(&server, &[time_advisory()]).await;
    let checker = Checker::builder()
        .http_client(build_client().unwrap())
        .rust_registry(server.uri(), None)
        .osv_url(format!("{}/v1/querybatch", server.uri()))
        .build()
        .unwrap();
    let check = checker
        .check_manifest(ManifestKind::CargoToml, MANIFEST, Some(LOCK))
        .await
        .unwrap();
    let by_name = |n: &str| check.results.iter().find(|r| r.item.name == n).unwrap();
    let found = by_name("time").advisory("RUSTSEC-2020-0071").unwrap();
    assert_eq!(found.fixed_versions, ["0.2.23"]);
    assert!(by_name("serde").advisories.is_empty());

    // A UI asking about one package gets the same record, without another request.
    let asked = support::requests(&server).await;
    let answer = checker
        .scan_package(Ecosystem::Rust, "time", "0.2.7")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&answer.advisories[0], found);
    assert_eq!(support::requests(&server).await, asked);
}

/// Nobody maintaining a crate does not make it vulnerable, and is worth saying.
#[tokio::test]
async fn an_unmaintained_package_is_reported_and_is_not_vulnerable() {
    let server = MockServer::start().await;
    mount_index(&server).await;
    let mut notice = time_advisory();
    notice.record["affected"][0]["database_specific"] =
        serde_json::json!({"informational": "unmaintained"});
    support::mount(&server, &[notice]).await;
    let check = Checker::builder()
        .http_client(build_client().unwrap())
        .rust_registry(server.uri(), None)
        .osv_url(format!("{}/v1/querybatch", server.uri()))
        .build()
        .unwrap()
        .check_manifest(ManifestKind::CargoToml, MANIFEST, Some(LOCK))
        .await
        .unwrap();
    let time = check
        .results
        .iter()
        .find(|r| r.item.name == "time")
        .unwrap();
    assert_eq!(time.status, DependencyStatus::UpToDate);
    assert!(time.current_vulnerabilities.is_empty());
    assert_eq!(time.advisories.len(), 1);
}

/// PyPI's page for the project, which lists its versions, and the one for a release, which
/// states that release's license. The newest release has another.
async fn pypi_server() -> MockServer {
    let server = MockServer::start().await;
    for (at, body) in [
        (
            "/flask/json",
            r#"{"info":{"version":"3.0.0","license_expression":"MIT"},
                "releases":{"2.0.0":[{"yanked":false}],"3.0.0":[{"yanked":false}]}}"#,
        ),
        (
            "/flask/2.0.0/json",
            r#"{"info":{"version":"2.0.0","license_expression":"BSD-3-Clause"}}"#,
        ),
    ] {
        Mock::given(method("GET"))
            .and(path(at))
            .respond_with(ResponseTemplate::new(200).set_body_string(body))
            .mount(&server)
            .await;
    }
    server
}

#[tokio::test]
async fn a_check_collects_licenses_when_they_are_asked_for() {
    let server = pypi_server().await;
    let client = build_client().unwrap();
    let checker = Checker::builder()
        .http_client(client.clone())
        .registry(
            Ecosystem::Python,
            Arc::new(PyPiFetcher::with_registry(client, server.uri())),
        )
        .vulnerabilities(false)
        .disk_cache(false)
        .licenses(true)
        .build()
        .unwrap();

    let check = checker
        .check_manifest(ManifestKind::RequirementsTxt, "flask==2.0.0\n", None)
        .await
        .unwrap();

    assert!(check.warnings.is_empty());
    assert_eq!(check.results[0].license.as_deref(), Some("BSD-3-Clause"));
    assert_eq!(
        server.received_requests().await.unwrap().len(),
        2,
        "one version lookup plus one metadata lookup"
    );
}

#[tokio::test]
async fn a_plain_check_makes_no_metadata_request_at_all() {
    let server = pypi_server().await;
    let client = build_client().unwrap();
    let checker = Checker::builder()
        .http_client(client.clone())
        .registry(
            Ecosystem::Python,
            Arc::new(PyPiFetcher::with_registry(client, server.uri())),
        )
        .vulnerabilities(false)
        .disk_cache(false)
        .build()
        .unwrap();

    let check = checker
        .check_manifest(ManifestKind::RequirementsTxt, "flask==2.0.0\n", None)
        .await
        .unwrap();

    assert_eq!(
        check.results[0].license, None,
        "collection is opt-in; `None` is not `unlicensed`"
    );
    assert_eq!(
        server.received_requests().await.unwrap().len(),
        1,
        "the default check must not pay for data nothing asked for"
    );
}

/// A workspace member's `dep.workspace = true` is checked against the version the root
/// declares — the whole point of the feature. Before this, the member's entry parsed as a
/// constraint-less local dep and was skipped, so the crate was only ever checked at the
/// root, and not at all when the root fell outside the scan.
#[tokio::test]
async fn a_member_is_checked_against_the_workspace_roots_constraint() {
    let server = MockServer::start().await;
    mount_index(&server).await;
    let dir = tempfile::tempdir().unwrap();
    // Canonical, because the reported `workspace_root` is: on macOS the system temp
    // directory is reached through a `/var` -> `/private/var` symlink, so the two
    // spellings of the same file differ as strings.
    let root = &dir.path().canonicalize().unwrap();

    std::fs::write(
        root.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/app\"]\n\n[workspace.dependencies]\nserde = \"1.0.0\"\n",
    )
    .unwrap();
    // The lockfile sits at the root too, so this also proves the member picks up both
    // of the things that live above it — the locked version and the constraint.
    std::fs::write(root.join("Cargo.lock"), LOCK).unwrap();
    let member = root.join("crates/app/Cargo.toml");
    std::fs::create_dir_all(member.parent().unwrap()).unwrap();
    let content = "[package]\nname = \"app\"\n\n[dependencies]\nserde.workspace = true\n";
    std::fs::write(&member, content).unwrap();

    let checker = Checker::builder()
        .http_client(build_client().unwrap())
        .rust_registry(server.uri(), None)
        .vulnerabilities(false)
        .disk_cache(false)
        .build()
        .unwrap();

    let check = checker.check_path(&member).await.unwrap();

    let serde = check
        .results
        .iter()
        .find(|r| r.item.name == "serde")
        .expect("serde is declared");
    assert_eq!(serde.item.version_constraint, "1.0.0", "from the root");
    assert_eq!(serde.item.locked_version.as_deref(), Some("1.0.0"));
    assert_eq!(serde.status, DependencyStatus::UpdateAvailable);
    assert_eq!(serde.latest_available.as_deref(), Some("1.2.0"));
    assert_eq!(serde.item.source, PackageSource::Inherited);
    // The version string is in the root, so nothing here may be rewritten.
    assert!(!serde.item.is_rewritable());
    assert_eq!(
        (
            serde.item.version_line,
            serde.item.version_col_start,
            serde.item.version_col_end
        ),
        (0, 0, 0),
        "no position in this file is truthful"
    );
    assert_eq!(
        check.workspace_root.map(simplified),
        Some(simplified(root.join("Cargo.toml")))
    );

    // Same content with no file behind it: there is no tree to look up, so the entry
    // stays unresolved and reports exactly as it did before.
    let detached = checker
        .check_manifest(ManifestKind::CargoToml, content, None)
        .await
        .unwrap();
    let serde = detached
        .results
        .iter()
        .find(|r| r.item.name == "serde")
        .expect("serde is declared");
    assert_eq!(
        serde.status,
        DependencyStatus::Undetermined,
        "no root was found, so no version was read — not `Local`, which would say \
         serde has no registry"
    );
    assert!(serde.item.version_constraint.is_empty());
    assert!(detached.workspace_root.is_none());
    // And it says nothing about a root, because it never went looking for one. The
    // same buffer on disk (above) resolves against a root one directory up, so a
    // content-only check claiming "no workspace root was found above this manifest"
    // would contradict `check_path` about the very same file — the shape an IDE
    // checking an open buffer hits every keystroke.
    assert!(
        detached
            .warnings
            .iter()
            .all(|w| !w.contains("no workspace root was found")),
        "no search ran, so nothing may be reported about what one would have found: {:?}",
        detached.warnings
    );
}

/// A root declaring a crate by `path` lends the member a path dependency, not a registry
/// version — which is what Cargo itself resolves.
#[tokio::test]
async fn a_path_declaration_is_inherited_as_a_path_dependency() {
    let server = MockServer::start().await;
    mount_index(&server).await;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    std::fs::write(
        root.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/app\"]\n\n[workspace.dependencies]\nhelper = { path = \"crates/helper\" }\n",
    )
    .unwrap();
    let member = root.join("crates/app/Cargo.toml");
    std::fs::create_dir_all(member.parent().unwrap()).unwrap();
    std::fs::write(
        &member,
        "[package]\nname = \"app\"\n\n[dependencies]\nhelper.workspace = true\n",
    )
    .unwrap();

    let checker = Checker::builder()
        .http_client(build_client().unwrap())
        .rust_registry(server.uri(), None)
        .vulnerabilities(false)
        .disk_cache(false)
        .build()
        .unwrap();

    let check = checker.check_path(&member).await.unwrap();
    let helper = &check.results[0];

    assert_eq!(helper.item.name, "helper");
    assert_eq!(helper.item.source, PackageSource::Local);
    assert_eq!(helper.status, DependencyStatus::Local);
    assert!(
        server.received_requests().await.unwrap().is_empty(),
        "a path dependency has no registry to ask"
    );
}

/// Cargo refuses to build a member inheriting a crate the root never declared. Reporting
/// it as an ordinary unchecked dependency, which is what it looks like once resolution
/// finds nothing, would hide a broken manifest behind a shrug.
#[tokio::test]
async fn an_inherited_name_the_root_never_declared_is_reported() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::write(
        root.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/app\"]\n\n[workspace.dependencies]\nserde = \"1.0.0\"\n",
    )
    .unwrap();
    let member = root.join("crates/app/Cargo.toml");
    std::fs::create_dir_all(member.parent().unwrap()).unwrap();
    // Inherited in two sections: Cargo allows it, and it is one mistake to fix, not two
    // to report.
    std::fs::write(
        &member,
        "[package]\nname = \"app\"\n\n[dependencies]\ntokio.workspace = true\n\n[dev-dependencies]\ntokio.workspace = true\n",
    )
    .unwrap();

    let checker = Checker::builder()
        .http_client(build_client().unwrap())
        .rust_registry("http://127.0.0.1:1".to_string(), None)
        .vulnerabilities(false)
        .disk_cache(false)
        .build()
        .unwrap();

    let check = checker.check_path(&member).await.unwrap();

    assert_eq!(
        check.warnings.len(),
        1,
        "once per name: {:?}",
        check.warnings
    );
    assert!(
        check.warnings[0].contains("`tokio`"),
        "{:?}",
        check.warnings
    );
    assert!(
        check.warnings[0].contains("declares no such dependency"),
        "{:?}",
        check.warnings
    );
    // The dependency itself still reports as it always did — unchecked, not an error.
    assert_eq!(
        check.results.len(),
        2,
        "both declarations are still reported"
    );
    for result in &check.results {
        assert_eq!(result.status, DependencyStatus::Undetermined);
    }
}

/// One Swift pin whose repository path is mixed-case, so it is asked about under
/// two spellings: as written, and all-lowercase.
const MIXED_CASE_PACKAGE_RESOLVED: &str = r#"{
  "pins" : [
    {
      "identity" : "zipfoundation",
      "kind" : "remoteSourceControl",
      "location" : "https://github.com/Weichsel/ZIPFoundation.git",
      "state" : { "revision" : "b979e8b52c7ae7f3f39fa0182e738e9e7257eb78", "version" : "0.9.0" }
    }
  ],
  "version" : 2
}"#;

/// A Swift pin whose path is not lowercase is queried under both spellings, and the
/// two answers are folded into one result. The spellings overlap here on purpose —
/// `GHSA-bbbb` comes back under both — so the union has to deduplicate as it
/// merges, in the batch scan's IDs and in the enriched advisories alike, and the
/// one result is neither short an ID nor carrying one twice.
#[tokio::test]
async fn a_mixed_case_swift_pin_unions_both_spellings_without_duplicates() {
    const AS_WRITTEN: &str = "github.com/Weichsel/ZIPFoundation";
    const LOWERCASE: &str = "github.com/weichsel/zipfoundation";

    let server = MockServer::start().await;
    let both = |id: &str, names: &[&str]| {
        let mut advisory = support::ranged(id, "SwiftURL", names[0], "99.0.0", &["0.9.0"]);
        if let Some(second) = names.get(1) {
            let mut entry = advisory.record["affected"][0].clone();
            entry["package"]["name"] = (*second).into();
            advisory.record["affected"]
                .as_array_mut()
                .unwrap()
                .push(entry);
        }
        advisory
    };
    support::mount(
        &server,
        &[
            both("GHSA-aaaa-aaaa-aaaa", &[AS_WRITTEN]),
            both("GHSA-bbbb-bbbb-bbbb", &[AS_WRITTEN, LOWERCASE]),
            both("GHSA-cccc-cccc-cccc", &[LOWERCASE]),
        ],
    )
    .await;

    let checker = Checker::builder()
        .http_client(build_client().unwrap())
        .rust_registry("http://127.0.0.1:1".to_string(), None)
        .registryless(Ecosystem::Swift)
        .osv_url(format!("{}/v1/querybatch", server.uri()))
        .disk_cache(false)
        .build()
        .unwrap();

    let check = checker
        .check_manifest(
            ManifestKind::PackageSwift,
            "",
            Some(MIXED_CASE_PACKAGE_RESOLVED),
        )
        .await
        .unwrap();

    assert_eq!(check.results.len(), 1, "two queries, one result");
    let pin = &check.results[0];
    assert_eq!(
        pin.item.name, AS_WRITTEN,
        "the result keeps the name as written"
    );
    assert_eq!(pin.status, DependencyStatus::Vulnerable);
    assert_eq!(
        pin.current_vulnerabilities,
        [
            "GHSA-aaaa-aaaa-aaaa",
            "GHSA-bbbb-bbbb-bbbb",
            "GHSA-cccc-cccc-cccc"
        ],
        "the union of both answers, deduplicated, in the order they arrived"
    );

    let mut advisories: Vec<&str> = pin.advisories.iter().map(|a| a.id.as_str()).collect();
    advisories.sort_unstable();
    assert_eq!(
        advisories,
        [
            "GHSA-aaaa-aaaa-aaaa",
            "GHSA-bbbb-bbbb-bbbb",
            "GHSA-cccc-cccc-cccc"
        ],
        "each record once, from whichever spelling returned it"
    );
}

/// One name, two registries, one manifest. The fetch map used to be keyed by name
/// alone while the tasks were deduplicated by `(cache_key, name)`, so both routes
/// landed in the same slot and whichever request finished last answered for both —
/// non-deterministically, since they complete out of order.
#[tokio::test]
async fn a_name_published_to_two_registries_is_not_collapsed() {
    let server = MockServer::start().await;
    // The npm `foo` and the JSR `foo` are different packages with different versions.
    Mock::given(method("GET"))
        .and(path("/foo"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string(r#"{"versions":{"1.0.0":{},"9.9.9":{}}}"#),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/foo/meta.json"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(r#"{"latest":"2.0.0","versions":{"2.0.0":{}}}"#),
        )
        .mount(&server)
        .await;

    let client = build_client().unwrap();
    let checker = Checker::builder()
        .http_client(client.clone())
        .registry(
            Ecosystem::Npm,
            Arc::new(NpmFetcher::with_registry(client.clone(), server.uri())),
        )
        .jsr_registry(Arc::new(JsrFetcher::with_registry(client, server.uri())))
        .vulnerabilities(false)
        .build()
        .unwrap();

    let manifest = r#"{ "imports": { "a": "npm:foo@^1.0.0", "b": "jsr:foo@^2.0.0" } }"#;
    let check = checker
        .check_manifest(ManifestKind::DenoJson, manifest, None)
        .await
        .unwrap();

    let npm = check
        .results
        .iter()
        .find(|r| r.item.name == "foo" && r.item.source == PackageSource::Registry)
        .expect("npm foo");
    let jsr = check
        .results
        .iter()
        .find(|r| r.item.name == "foo" && r.item.source == PackageSource::Jsr)
        .expect("jsr foo");

    assert_eq!(npm.latest_available.as_deref(), Some("9.9.9"));
    assert_eq!(jsr.latest_available.as_deref(), Some("2.0.0"));
}

/// A private index and the public registry publish different version lists for the same
/// name. The on-disk entry records only `(key, name)`, so with the key naming just the
/// ecosystem, one run's answers were served to the other — and the entry's name guard
/// cannot catch it, because the name matches.
#[tokio::test]
async fn a_private_registry_does_not_share_disk_cache_entries_with_the_public_one() {
    let private = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/se/rd/serde"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string("{\"name\":\"serde\",\"vers\":\"0.0.1\",\"yanked\":false}\n"),
        )
        .mount(&private)
        .await;

    let public = MockServer::start().await;
    mount_index(&public).await;

    let dir = tempfile::tempdir().unwrap();

    let build = |uri: String| {
        Checker::builder()
            .http_client(build_client().unwrap())
            .rust_registry(uri, None)
            .vulnerabilities(false)
            .disk_cache_dir(dir.path())
            .build()
            .unwrap()
    };

    // Populate the cache from the private index first.
    let from_private = build(private.uri())
        .check_manifest(ManifestKind::CargoToml, MANIFEST, Some(LOCK))
        .await
        .unwrap();
    let private_serde = from_private
        .results
        .iter()
        .find(|r| r.item.name == "serde")
        .expect("serde");
    assert_eq!(private_serde.latest_available.as_deref(), Some("0.0.1"));

    // A public run sharing the same cache directory must ask the public index, not read
    // the private index's answer back out of the cache.
    let from_public = build(public.uri())
        .check_manifest(ManifestKind::CargoToml, MANIFEST, Some(LOCK))
        .await
        .unwrap();
    let public_serde = from_public
        .results
        .iter()
        .find(|r| r.item.name == "serde")
        .expect("serde");
    assert_ne!(
        public_serde.latest_available.as_deref(),
        Some("0.0.1"),
        "the public run was served the private index's version list"
    );
    assert!(!public.received_requests().await.unwrap().is_empty());
}

/// #126: `NpmFetcher` sends an `@scope` package to the registry `.npmrc` names for that
/// scope, so the cache key must name that registry, not the fetcher's default. With the
/// key taken from the default root, two runs whose `.npmrc` route `@acme` to different
/// hosts — or one run with the `.npmrc` and one without — read each other's answers.
#[tokio::test]
async fn npm_scoped_registries_do_not_share_disk_cache_entries() {
    let respond = |latest: &str| {
        ResponseTemplate::new(200).set_body_string(format!(
            r#"{{"dist-tags":{{"latest":"{latest}"}},"versions":{{"{latest}":{{}}}}}}"#
        ))
    };
    let public = MockServer::start().await;
    let nexus = MockServer::start().await;
    let artifactory = MockServer::start().await;
    for (server, latest) in [
        (&public, "1.0.0"),
        (&nexus, "7.0.0"),
        (&artifactory, "3.0.0"),
    ] {
        Mock::given(method("GET"))
            .and(path_regex(r"^/@acme"))
            .respond_with(respond(latest))
            .mount(server)
            .await;
    }

    let dir = tempfile::tempdir().unwrap();
    let client = build_client().unwrap();
    let check = |scope_root: Option<String>| {
        let mut fetcher = NpmFetcher::with_registry(client.clone(), public.uri());
        if let Some(registry) = scope_root {
            let scopes = std::collections::HashMap::from([(
                "@acme".to_owned(),
                ScopedRegistry {
                    registry,
                    token: None,
                },
            )]);
            fetcher = fetcher.with_auth(None, scopes);
        }
        let checker = Checker::builder()
            .http_client(client.clone())
            .registry(Ecosystem::Npm, Arc::new(fetcher))
            .vulnerabilities(false)
            .disk_cache_dir(dir.path())
            .build()
            .unwrap();
        async move {
            let check = checker
                .check_manifest(
                    ManifestKind::PackageJson,
                    r#"{ "dependencies": { "@acme/thing": "^1.0.0" } }"#,
                    None,
                )
                .await
                .unwrap();
            check
                .results
                .into_iter()
                .find(|r| r.item.name == "@acme/thing")
                .expect("@acme/thing")
                .latest_available
        }
    };

    assert_eq!(check(Some(nexus.uri())).await.as_deref(), Some("7.0.0"));
    assert_eq!(
        check(Some(artifactory.uri())).await.as_deref(),
        Some("3.0.0"),
        "a second scoped registry was served the first one's cached version list"
    );
    assert_eq!(
        check(None).await.as_deref(),
        Some("1.0.0"),
        "a run without the scope was served a scoped registry's cached version list"
    );
    for server in [&nexus, &artifactory, &public] {
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    // Each registry's own entry is still served from the cache.
    assert_eq!(check(Some(nexus.uri())).await.as_deref(), Some("7.0.0"));
    assert_eq!(nexus.received_requests().await.unwrap().len(), 1);
}

/// #126: a non-default JSR registry is keyed by its root, as every other ecosystem's
/// mirror is, rather than by the constant the public registry uses.
#[tokio::test]
async fn a_jsr_mirror_does_not_share_disk_cache_entries_with_another() {
    let first = MockServer::start().await;
    let second = MockServer::start().await;
    for (server, latest) in [(&first, "1.0.0"), (&second, "2.0.0")] {
        Mock::given(method("GET"))
            .and(path("/@std/path/meta.json"))
            .respond_with(ResponseTemplate::new(200).set_body_string(format!(
                r#"{{"latest":"{latest}","versions":{{"{latest}":{{}}}}}}"#
            )))
            .mount(server)
            .await;
    }

    let dir = tempfile::tempdir().unwrap();
    let client = build_client().unwrap();
    let check = |root: String| {
        let checker = Checker::builder()
            .http_client(client.clone())
            // A `deno.json` is an npm-ecosystem manifest, so it needs an npm fetcher
            // even though this one declares only a JSR import.
            .registry(
                Ecosystem::Npm,
                Arc::new(NpmFetcher::with_registry(client.clone(), root.clone())),
            )
            .jsr_registry(Arc::new(JsrFetcher::with_registry(client.clone(), root)))
            .vulnerabilities(false)
            .disk_cache_dir(dir.path())
            .build()
            .unwrap();
        async move {
            checker
                .check_manifest(
                    ManifestKind::DenoJson,
                    r#"{ "imports": { "@std/path": "jsr:@std/path@^1.0.0" } }"#,
                    None,
                )
                .await
                .unwrap()
                .results
                .into_iter()
                .find(|r| r.item.name == "@std/path")
                .expect("@std/path")
                .latest_available
        }
    };

    assert_eq!(check(first.uri()).await.as_deref(), Some("1.0.0"));
    assert_eq!(
        check(second.uri()).await.as_deref(),
        Some("2.0.0"),
        "a second JSR registry was served the first one's cached version list"
    );
    assert_eq!(second.received_requests().await.unwrap().len(), 1);
}

/// The leak that started all of this: constructing a checker must not, on its own, give
/// it write access to the cache directory shared by every run on the machine.
#[test]
fn a_default_checker_writes_to_no_shared_cache() {
    let checker = Checker::builder()
        .http_client(build_client().unwrap())
        .vulnerabilities(false)
        .build()
        .unwrap();
    assert!(
        !checker.uses_disk_cache(),
        "the disk cache must be opted into, not inherited"
    );
}

/// #112: a manifest is not the routing unit, so "the registry did not answer" could not
/// say which one. A `deno.json` reaches npm *and* JSR, and this is the case that
/// distinguishes a per-registry answer from a per-ecosystem one end to end — both routes
/// are `Ecosystem::Npm`, one answered and one did not, and only the routing key can tell
/// them apart.
#[tokio::test]
async fn a_deno_manifest_names_the_jsr_registry_alone_when_only_jsr_declines() {
    let npm = MockServer::start().await;
    let jsr = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/chalk"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string(r#"{"versions":{"5.0.0":{},"5.3.0":{}}}"#),
        )
        .mount(&npm)
        .await;
    // JSR declines to answer at all. `any()` rather than a path matcher because the
    // failure must not depend on how the fetcher spells `@std/path` in a URL.
    Mock::given(wiremock::matchers::any())
        .respond_with(ResponseTemplate::new(500))
        .mount(&jsr)
        .await;

    let client = build_client().unwrap();
    let checker = Checker::builder()
        .http_client(client.clone())
        .registry(
            Ecosystem::Npm,
            Arc::new(NpmFetcher::with_registry(client.clone(), npm.uri())),
        )
        .jsr_registry(Arc::new(JsrFetcher::with_registry(client, jsr.uri())))
        .vulnerabilities(false)
        .build()
        .unwrap();

    let manifest = r#"{ "imports": { "chalk": "npm:chalk@^5.0.0", "p": "jsr:@std/path@^1.0.0" } }"#;
    let check = checker
        .check_manifest(ManifestKind::DenoJson, manifest, None)
        .await
        .unwrap();

    // The npm half is fully evaluated. Nothing about JSR's outage reaches it.
    let chalk = check
        .results
        .iter()
        .find(|r| r.item.name == "chalk")
        .expect("the npm import");
    assert_eq!(chalk.latest_available.as_deref(), Some("5.3.0"));
    assert!(
        !matches!(chalk.status, DependencyStatus::Error(_)),
        "the npm route answered, so its result must not be an error: {:?}",
        chalk.status
    );

    // Exactly one registry declined, and it is JSR — named by its own root, not by npm's.
    assert_eq!(check.unreachable_registries.len(), 1, "{check:?}");
    let declined = &check.unreachable_registries[0];
    assert_eq!(declined.ecosystem, Ecosystem::Npm);
    assert_eq!(declined.root.as_deref(), Some(jsr.uri().as_str()));
    assert!(
        !declined.is_default_root(),
        "JSR is not npm's default registry"
    );

    // The label a refusal prints names the JSR host, and never the npm one.
    let label = declined.label();
    let jsr_authority = jsr.uri().trim_start_matches("http://").to_owned();
    let npm_authority = npm.uri().trim_start_matches("http://").to_owned();
    assert!(label.contains(&jsr_authority), "label was {label}");
    assert!(!label.contains(&npm_authority), "label was {label}");

    // The boolean still summarises the collection, and cannot disagree with it.
    assert!(check.registry_unreachable);
}

/// #112: the order `ManifestCheck::unreachable_registries` is published in is a contract
/// an embedding consumer reads straight off the value, so it is asserted where
/// `fetch_all` produces it rather than over a vector a test sorted for itself.
///
/// `buffer_unordered` completes in arrival order and the outcomes are gathered in a
/// `HashMap`, so without the sort in `fetch_all` the published order is whatever the
/// network and the hasher did — and the sentence a `--fail-on` refusal prints would
/// reorder itself between two runs of the same repository. Both routes here are
/// `Ecosystem::Npm`, so it is the root that has to order them, and only `fetch_all` can
/// do it.
#[tokio::test]
async fn a_deno_manifest_orders_both_declining_registries_by_root() {
    /// Each `HashMap` draws its own seed, so one check would agree with the contract
    /// half the time by luck. Repeating drives an unsorted `fetch_all`'s chance of
    /// passing to 1 in 2^ATTEMPTS. The attempts run concurrently against the same two
    /// servers, so the test still costs one round of retry backoff.
    const ATTEMPTS: usize = 8;
    const MANIFEST: &str =
        r#"{ "imports": { "chalk": "npm:chalk@^5.0.0", "p": "jsr:@std/path@^1.0.0" } }"#;

    let first = MockServer::start().await;
    let second = MockServer::start().await;
    // `any()` rather than a path matcher: the failure must not depend on how either
    // fetcher spells a package name in a URL.
    for server in [&first, &second] {
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(500))
            .mount(server)
            .await;
    }
    // The two roots differ only in an ephemeral port the OS chose, so the roles go to
    // whichever server sorts first. That fixes the expected order without the test
    // asserting anything about port allocation — and the servers are interchangeable,
    // since both decline every request.
    let (npm, jsr) = if first.uri() < second.uri() {
        (first, second)
    } else {
        (second, first)
    };
    let npm_root = npm.uri();
    let jsr_root = jsr.uri();

    let mut attempts = Vec::with_capacity(ATTEMPTS);
    for _ in 0..ATTEMPTS {
        let client = build_client().unwrap();
        // A fresh `Checker` per attempt: a warm versions cache issues no request, so a
        // reused one would decline nothing and prove nothing.
        let checker = Checker::builder()
            .http_client(client.clone())
            .registry(
                Ecosystem::Npm,
                Arc::new(NpmFetcher::with_registry(client.clone(), npm_root.clone())),
            )
            .jsr_registry(Arc::new(JsrFetcher::with_registry(
                client,
                jsr_root.clone(),
            )))
            .vulnerabilities(false)
            .build()
            .unwrap();
        attempts.push(tokio::spawn(async move {
            checker
                .check_manifest(ManifestKind::DenoJson, MANIFEST, None)
                .await
                .unwrap()
        }));
    }

    for attempt in attempts {
        let check = attempt.await.unwrap();

        // Both registries declined, and they arrive in root order — asserted against the
        // returned value itself, not against a vector this test sorted.
        let roots: Vec<&str> = check
            .unreachable_registries
            .iter()
            .map(|r| r.root.as_deref().unwrap_or_default())
            .collect();
        assert_eq!(
            roots,
            [npm_root.as_str(), jsr_root.as_str()],
            "unreachable_registries must arrive sorted by ecosystem then root: {check:?}"
        );
        assert!(
            check
                .unreachable_registries
                .iter()
                .all(|r| r.ecosystem == Ecosystem::Npm),
            "both routes belong to the npm ecosystem: {check:?}"
        );

        // Neither route answered, so neither dependency could be evaluated, and the
        // boolean still summarises the collection.
        assert!(check.registry_unreachable);
        assert_eq!(check.results.len(), 2, "{check:?}");
        assert!(
            check
                .results
                .iter()
                .all(|r| matches!(r.status, DependencyStatus::Error(_))),
            "{:?}",
            check.results.iter().map(|r| &r.status).collect::<Vec<_>>()
        );
    }
}

/// #142's mixed case in the shape the issue names: one `Cargo.toml` routing to crates.io
/// and to a private alternate registry, and only crates.io answering. Partial
/// certification rests on what this pins: the crates.io result is a real status, the
/// alternate one is an unanswered error, and the manifest reports exactly the alternate
/// registry — so a caller can name it, and leave the manifest uncertified as a whole.
#[tokio::test]
async fn a_cargo_manifest_with_one_declining_alternate_registry_reports_only_that_one() {
    let crates = MockServer::start().await;
    mount_index(&crates).await;
    let private = MockServer::start().await;
    Mock::given(wiremock::matchers::any())
        .respond_with(ResponseTemplate::new(500))
        .mount(&private)
        .await;

    let checker = Checker::builder()
        .http_client(build_client().unwrap())
        .rust_registry(crates.uri(), None)
        .rust_alt_registry("private", private.uri(), None)
        .vulnerabilities(false)
        .build()
        .unwrap();

    let manifest = r#"
[dependencies]
serde = "1"
internal = { version = "1", registry = "private" }
"#;
    let check = checker
        .check_manifest(ManifestKind::CargoToml, manifest, None)
        .await
        .unwrap();

    let by_name = |n: &str| {
        check
            .results
            .iter()
            .find(|r| r.item.name == n)
            .unwrap_or_else(|| panic!("missing result for {n}"))
    };
    // crates.io answered, so its dependency carries a real status.
    assert!(
        !matches!(by_name("serde").status, DependencyStatus::Error(_)),
        "{:?}",
        by_name("serde").status
    );
    assert_eq!(by_name("serde").error_origin, ErrorOrigin::None);
    // The alternate registry declined, and its dependency says so.
    assert!(matches!(
        by_name("internal").status,
        DependencyStatus::Error(_)
    ));
    assert_eq!(by_name("internal").error_origin, ErrorOrigin::Unanswered);

    // Only the registry that declined is reported, and crates.io is not implicated.
    assert_eq!(check.unreachable_registries.len(), 1, "{check:?}");
    let declined = &check.unreachable_registries[0];
    assert_eq!(declined.ecosystem, Ecosystem::Rust);
    assert_eq!(
        declined.root.as_deref().map(|r| r.trim_end_matches('/')),
        Some(private.uri().trim_end_matches('/'))
    );
    assert!(check.registry_unreachable);
}

/// #112: `ManifestCheck::unreachable_registries` is per *registry*, but `fetch_all`
/// collects declines per cache key, and `route_item` gives each alternate-registry alias
/// its own key. Two aliases naming one index URL are one registry reached by two routes,
/// so when both decline the published list must hold that registry once — which only
/// `fetch_all`'s dedup guarantees.
#[tokio::test]
async fn two_aliases_naming_one_declining_index_are_reported_once() {
    let index = MockServer::start().await;
    Mock::given(wiremock::matchers::any())
        .respond_with(ResponseTemplate::new(500))
        .mount(&index)
        .await;

    let checker = Checker::builder()
        .http_client(build_client().unwrap())
        .rust_alt_registry("first", index.uri(), None)
        .rust_alt_registry("second", index.uri(), None)
        .vulnerabilities(false)
        .build()
        .unwrap();

    let manifest = r#"
[dependencies]
alpha = { version = "1", registry = "first" }
beta = { version = "1", registry = "second" }
"#;
    let check = checker
        .check_manifest(ManifestKind::CargoToml, manifest, None)
        .await
        .unwrap();

    // Both routes were taken and both declined, so neither result was evaluated.
    assert_eq!(check.results.len(), 2, "{check:?}");
    assert!(
        check
            .results
            .iter()
            .all(|r| matches!(r.status, DependencyStatus::Error(_))),
        "{:?}",
        check.results.iter().map(|r| &r.status).collect::<Vec<_>>()
    );

    // One registry, however many aliases routed to it.
    assert_eq!(check.unreachable_registries.len(), 1, "{check:?}");
    let declined = &check.unreachable_registries[0];
    assert_eq!(declined.ecosystem, Ecosystem::Rust);
    assert_eq!(
        declined.root.as_deref().map(|r| r.trim_end_matches('/')),
        Some(index.uri().trim_end_matches('/'))
    );
    assert!(check.registry_unreachable);
}

/// Every request `server` received, as one text to search for a name in.
async fn sent(server: &MockServer) -> String {
    let requests = server.received_requests().await.unwrap();
    let text = |r: &wiremock::Request| format!("{} {}\n", r.url, String::from_utf8_lossy(&r.body));
    requests.iter().map(text).collect()
}

/// The names of the gaps that say a package's source is not a public registry.
fn unidentified(check: &dependable_fetch::ManifestCheck) -> Vec<&str> {
    let gaps = check.coverage.gaps().iter();
    gaps.filter(|gap| gap.kind == GapKind::UnidentifiedSource)
        .filter_map(|gap| Some(gap.package.as_ref()?.name.as_str()))
        .collect()
}

#[tokio::test]
async fn a_dependency_locked_to_a_private_source_is_sent_neither_to_osv_nor_the_registry() {
    let server = MockServer::start().await;
    support::mount(&server, &[]).await;
    for (at, body) in [
        (
            "/p2/acme/open.json",
            r#"{"packages":{"acme/open":[{"version":"1.0.0"}]}}"#,
        ),
        (
            "/api/packages/open",
            r#"{"name":"open","versions":[{"version":"1.0.0"}],"releases":[{"version":"1.0.0"}]}"#,
        ),
        ("/open", r#"{"versions":{"1.0.0":{}}}"#),
    ] {
        Mock::given(method("GET"))
            .and(path(at))
            .respond_with(ResponseTemplate::new(200).set_body_string(body))
            .mount(&server)
            .await;
    }
    let client = build_client().unwrap();
    let at = server.uri();
    let checker = Checker::builder()
        .http_client(client.clone())
        .registry(
            Ecosystem::Php,
            Arc::new(PackagistFetcher::with_registry(client.clone(), &at)),
        )
        .registry(
            Ecosystem::Dart,
            Arc::new(PubDevFetcher::with_registry(client.clone(), &at)),
        )
        .registry(
            Ecosystem::Elixir,
            Arc::new(HexFetcher::with_registry(client.clone(), &at)),
        )
        .registry(
            Ecosystem::Npm,
            Arc::new(NpmFetcher::with_registry(client, &at)),
        )
        .osv_url(format!("{at}/v1/querybatch"))
        .disk_cache(false)
        .build()
        .unwrap();
    for (kind, manifest, lock) in [
        (
            ManifestKind::ComposerJson,
            r#"{"require": {"acme/open": "^1.0", "acme/secret": "^1.0"}}"#,
            r#"{"packages": [
                {"name": "acme/open", "version": "1.0.0",
                 "notification-url": "https://packagist.org/downloads/"},
                {"name": "acme/secret", "version": "1.0.0",
                 "dist": {"type": "zip", "url": "https://satis.corp.example/secret.zip"}}]}"#,
        ),
        (
            ManifestKind::PubspecYaml,
            "dependencies:\n  open: ^1.0.0\n  secret: ^1.0.0\n",
            "packages:
  open: {description: {name: open, url: \"https://pub.dev\"}, source: hosted, version: \"1.0.0\"}
  secret: {description: {name: secret, url: \"https://pub.corp.example\"}, source: hosted, version: \"1.0.0\"}
",
        ),
        (
            ManifestKind::MixExs,
            r#"[{:open, "~> 1.0"}, {:secret, "~> 1.0"}]"#,
            r#"%{
  "open": {:hex, :open, "1.0.0", "x", [:mix], [], "hexpm", "y"},
  "secret": {:hex, :secret, "1.0.0", "x", [:mix], [], "hexpm:acme", "y"},
}"#,
        ),
        (
            ManifestKind::PackageJson,
            r#"{"dependencies": {"open": "^1.0.0", "secret": "^1.0.0"}}"#,
            r#"{"lockfileVersion": 3, "packages": {
                "": {"dependencies": {"open": "^1.0.0", "secret": "^1.0.0"}},
                "node_modules/open": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/open/-/open-1.0.0.tgz"},
                "node_modules/secret": {"version": "1.0.0", "resolved": "https://npm.corp.example/secret/-/secret-1.0.0.tgz"}}}"#,
        ),
    ] {
        let check = checker
            .check_manifest(kind, manifest, Some(lock))
            .await
            .unwrap();
        let named = unidentified(&check);
        assert_eq!(named.len(), 1, "{kind:?}: {:?}", check.coverage.gaps());
        assert!(named[0].ends_with("secret"));
        assert_eq!(check.coverage.verified(), 1, "{kind:?}");
    }
    // Nothing locks this one: the manifest itself says whose it is.
    for option in [
        r#"organization: "acme""#,
        "organization: @org",
        "repo: @repo",
        "hex: @name",
        r#""organization": "acme""#,
        r#""organization": @org"#,
        "@opts",
        "opts",
        "dep_opts()",
        "@opts ++ [only: :test]",
        "[only: :dev] ++ @opts",
    ] {
        let own = format!(r#"[{{:secret, "1.0.0", {option}}}]"#);
        let check = checker
            .check_manifest(ManifestKind::MixExs, &own, None)
            .await
            .unwrap();
        assert_eq!(unidentified(&check), ["secret"], "{option}");
        assert_eq!(check.coverage.verified(), 0, "{option}");
    }
    let sent = sent(&server).await;
    assert!(sent.contains("open"), "{sent}");
    assert!(!sent.contains("secret"), "{sent}");
}

#[tokio::test]
async fn a_jsr_package_is_not_compared_with_npm_advisories() {
    let osv = MockServer::start().await;
    let namesake = support::ranged("GHSA-npm", "npm", "@acme/pkg", "2.0.0", &["1.0.0"]);
    support::mount(&osv, &[namesake]).await;
    let npm = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/chalk"))
        .respond_with(ResponseTemplate::new(200).set_body_string(r#"{"versions":{"5.0.0":{}}}"#))
        .mount(&npm)
        .await;
    let jsr = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/@acme/pkg/meta.json"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(r#"{"latest":"1.1.0","versions":{"1.0.0":{},"1.1.0":{}}}"#),
        )
        .mount(&jsr)
        .await;
    let client = build_client().unwrap();
    let builder = || {
        Checker::builder()
            .http_client(client.clone())
            .registry(
                Ecosystem::Npm,
                Arc::new(NpmFetcher::with_registry(client.clone(), npm.uri())),
            )
            .osv_url(format!("{}/v1/querybatch", osv.uri()))
            .disk_cache(false)
    };
    let checker = builder()
        .jsr_registry(Arc::new(JsrFetcher::with_registry(
            client.clone(),
            jsr.uri(),
        )))
        .build()
        .unwrap();
    let manifest = r#"{"imports": {"x": "jsr:@acme/pkg@1.0.0", "chalk": "npm:chalk@5.0.0"}}"#;
    let check = checker
        .check_manifest(ManifestKind::DenoJson, manifest, None)
        .await
        .unwrap();
    assert_eq!(unidentified(&check), ["@acme/pkg"]);
    assert_eq!(check.coverage.verified(), 1, "chalk");
    let found = |name: &str| check.results.iter().find(|r| r.item.name == name).unwrap();
    assert!(found("@acme/pkg").advisories.is_empty());
    // JSR itself is still asked, so an update is still shown.
    assert_eq!(
        found("@acme/pkg").latest_available.as_deref(),
        Some("1.1.0")
    );
    // With no address for JSR, npm is not asked in its place.
    let check = builder()
        .build()
        .unwrap()
        .check_manifest(ManifestKind::DenoJson, manifest, None)
        .await
        .unwrap();
    assert_eq!(unidentified(&check), ["@acme/pkg"]);
    assert!(!sent(&osv).await.contains("acme"));
    assert!(!sent(&npm).await.contains("acme"));
}

/// Check `manifest`, one of `files`, against a NuGet that has 1.0.0 and 2.0.0 of anything.
/// Returns each result as `name version`, and each gap as `kind package`, or the file's
/// name for a gap about a whole file.
async fn check_dotnet(files: &[(&str, &str)], manifest: &str) -> (Vec<String>, Vec<String>) {
    let server = MockServer::start().await;
    support::mount(&server, &[]).await;
    let entry = |version| serde_json::json!({"catalogEntry": {"version": version, "listed": true}});
    let index = serde_json::json!({"items": [{"items": [entry("1.0.0"), entry("2.0.0")]}]});
    Mock::given(method("GET"))
        .and(path_regex("^/v3/registration5-gz-semver2/.+/index.json$"))
        .respond_with(ResponseTemplate::new(200).set_body_json(index))
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join(".git")).unwrap();
    for (name, content) in files {
        let file = dir.path().join(name);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, content).unwrap();
    }
    let client = build_client().unwrap();
    let nuget = NuGetFetcher::with_registry(client.clone(), server.uri());
    let check = Checker::builder()
        .http_client(client)
        .registry(Ecosystem::CSharp, Arc::new(nuget))
        .osv_url(format!("{}/v1/querybatch", server.uri()))
        .disk_cache(false)
        .build()
        .unwrap()
        .check_path(dir.path().join(manifest))
        .await
        .unwrap();
    let results = check.results.iter().map(|result| {
        let item = &result.item;
        format!("{} {}", item.name, item.version_constraint)
    });
    let gaps = check.coverage.gaps().iter().map(|gap| {
        let file = gap.path.rsplit('/').next().unwrap_or_default();
        let about = gap.package.as_ref().map_or(file, |p| p.name.as_str());
        format!("{} {about}", gap.kind.token())
    });
    (results.collect(), gaps.collect())
}

const CENTRAL: (&str, &str) = (
    "Directory.Packages.props",
    r#"<Project>
      <PackageVersion Include="Central" Version="1.0.0" />
      <PackageVersion Include="Split" Version="1.0.0" />
      <PackageVersion Include="Split" Version="2.0.0" />
    </Project>"#,
);

/// A reference without a version is covered by the central one, and is a gap where there
/// is none.
#[tokio::test]
async fn a_central_nuget_version_covers_a_reference_without_one() {
    let project = r#"<Project>
      <PackageReference Include="central" />
      <PackageReference Include="Split" />
      <PackageReference Include="Missing" />
      <PackageReference Include="Elsewhere" Version="$(Unset)" />
    </Project>"#;
    for name in ["src/App.csproj", "src/App.fsproj", "src/App.vbproj"] {
        let (results, gaps) = check_dotnet(&[CENTRAL, (name, project)], name).await;
        assert_eq!(
            results,
            [
                "central 1.0.0",
                "Split 1.0.0",
                "Split 2.0.0",
                "Missing ",
                "Elsewhere $(Unset)"
            ]
        );
        let whole = format!("partial-tree {}", name.trim_start_matches("src/"));
        assert_eq!(
            gaps,
            [
                whole.as_str(),
                "no-exact-version Missing",
                "no-exact-version Elsewhere"
            ]
        );
    }
}

/// A project that changes a central version still installs the package, at that version.
#[tokio::test]
async fn a_central_nuget_version_updated_in_the_project_is_the_one_checked() {
    let project = r#"<Project>
      <PackageReference Include="Central" />
      <PackageVersion Update="Central" Version="2.0.0" />
    </Project>"#;
    let files = [CENTRAL, ("App.csproj", project)];
    let (results, gaps) = check_dotnet(&files, "App.csproj").await;
    assert_eq!(results, ["Central 2.0.0", "Central 2.0.0"]);
    assert_eq!(gaps, ["partial-tree App.csproj"]);
}

/// NuGet writes one lockfile for each project, so one above says nothing about this one.
#[tokio::test]
async fn a_nuget_lockfile_is_named_only_beside_its_project() {
    let project = r#"<Project><PackageReference Include="A" Version="1.0.0" /></Project>"#;
    let own = [
        ("app/App.csproj", project),
        ("app/packages.lock.json", "{}"),
    ];
    let (_, gaps) = check_dotnet(&own, "app/App.csproj").await;
    assert_eq!(gaps, ["unsupported-format packages.lock.json"]);
    let above = [("app/App.csproj", project), ("packages.lock.json", "{}")];
    let (_, gaps) = check_dotnet(&above, "app/App.csproj").await;
    assert_eq!(gaps, ["partial-tree App.csproj"]);
}

/// Packages a shared file adds to every project are checked where they are written.
#[tokio::test]
async fn packages_in_a_shared_build_file_are_checked() {
    let shared = r#"<Project><PackageReference Include="Analyzer" Version="2.0.0" /></Project>"#;
    for name in ["Directory.Build.props", "Directory.Build.targets"] {
        let (results, gaps) = check_dotnet(&[(name, shared)], name).await;
        assert_eq!(results, ["Analyzer 2.0.0"]);
        assert_eq!(gaps, [format!("partial-tree {name}")]);
    }
}
