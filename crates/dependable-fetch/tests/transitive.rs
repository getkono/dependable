//! A package nobody declared is still installed, so it is still scanned.

mod support;

use std::path::Path;
use std::sync::Arc;

use dependable_fetch::core::GapKind;
use dependable_fetch::{
    Checker, DependencyKind, Ecosystem, ManifestCheck, NpmFetcher, build_client,
};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// An advisory source that knows one thing, that `deep` 1.0.0 is vulnerable, and the
/// registries that publish `deep` and `middle`.
async fn server() -> MockServer {
    let server = MockServer::start().await;
    let deep = |id, ecosystem| support::ranged(id, ecosystem, "deep", "1.0.1", &["1.0.0"]);
    let known = [deep("GHSA-deep", "crates.io"), deep("GHSA-npm-deep", "npm")];
    support::mount(&server, &known).await;
    publish(&server).await;
    server
}

async fn publish(server: &MockServer) {
    for (name, index, versions) in [
        (
            "deep",
            "/de/ep/deep",
            ["1.0.0", "1.0.1", "2.0.0"].as_slice(),
        ),
        ("middle", "/mi/dd/middle", &["2.0.0"]),
    ] {
        let lines: Vec<String> = versions
            .iter()
            .map(|v| format!(r#"{{"name":"{name}","vers":"{v}","yanked":false}}"#))
            .collect();
        let packument = serde_json::json!({
            "name": name,
            "versions": versions.iter().map(|v| ((*v).to_owned(), serde_json::json!({}))).collect::<serde_json::Map<_, _>>(),
        });
        for (at, answer) in [
            (
                index.to_owned(),
                ResponseTemplate::new(200).set_body_string(lines.join("\n")),
            ),
            (
                format!("/{name}"),
                ResponseTemplate::new(200).set_body_json(packument),
            ),
        ] {
            Mock::given(method("GET"))
                .and(path(at))
                .respond_with(answer)
                .mount(server)
                .await;
        }
    }
}

async fn scan(name: &str, content: &str) -> ManifestCheck {
    let server = server().await;
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(name), content).unwrap();
    check(&server, &dir.path().join(name)).await
}

async fn check(server: &MockServer, lockfile: &Path) -> ManifestCheck {
    let client = build_client().unwrap();
    Checker::builder()
        .http_client(client.clone())
        .rust_registry(server.uri(), None)
        .registry(
            Ecosystem::Npm,
            Arc::new(NpmFetcher::with_registry(client, server.uri())),
        )
        .osv_url(format!("{}/v1/querybatch", server.uri()))
        .disk_cache(false)
        .build()
        .unwrap()
        .check_lockfile(lockfile)
        .await
        .unwrap()
}

const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";

#[tokio::test]
async fn a_vulnerable_indirect_crate_is_found_with_the_path_that_pulls_it_in() {
    let lock = format!(
        r#"version = 4

[[package]]
name = "app"
version = "0.1.0"
dependencies = ["middle"]

[[package]]
name = "middle"
version = "2.0.0"
source = "{CRATES_IO}"
dependencies = ["deep 1.0.0"]

[[package]]
name = "deep"
version = "1.0.0"
source = "{CRATES_IO}"

[[package]]
name = "deep"
version = "1.0.1"
source = "{CRATES_IO}"
"#
    );
    let check = scan("Cargo.lock", &lock).await;
    assert_eq!(check.results.len(), 1, "{:?}", check.results);
    let deep = &check.results[0];
    assert_eq!(deep.item.name, "deep");
    assert_eq!(deep.item.locked_version.as_deref(), Some("1.0.0"));
    assert_eq!(deep.item.kind, DependencyKind::Indirect);
    assert_eq!(deep.current_vulnerabilities, ["GHSA-deep"]);
    assert_eq!(deep.via, ["app 0.1.0", "middle 2.0.0"]);
    // The first-party `app` is not a published package; the other three are.
    assert_eq!(check.coverage.verified(), 3);
    assert!(check.coverage.is_complete());
}

#[tokio::test]
async fn crates_from_git_or_a_private_registry_are_gaps_and_are_never_sent() {
    let lock = r#"version = 4

[[package]]
name = "forked"
version = "1.0.0"
source = "git+https://example.invalid/forked#abc"

[[package]]
name = "internal"
version = "1.0.0"
source = "sparse+https://crates.corp.example/index/"
"#;
    let server = server().await;
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("Cargo.lock"), lock).unwrap();
    let check = check(&server, &dir.path().join("Cargo.lock")).await;
    let kinds: Vec<GapKind> = check.coverage.gaps().iter().map(|g| g.kind).collect();
    assert_eq!(kinds, [GapKind::UnidentifiedSource; 2]);
    assert!(
        server.received_requests().await.unwrap().is_empty(),
        "a private package name left the machine"
    );
}

#[tokio::test]
async fn a_nested_npm_copy_is_scanned_at_its_own_version() {
    let lock = r#"{"name":"app","lockfileVersion":3,"packages":{
      "":{"name":"app","version":"1.0.0","dependencies":{"middle":"^2.0.0","deep":"^2.0.0"}},
      "node_modules/deep":{"version":"2.0.0","resolved":"https://registry.npmjs.org/deep/-/deep-2.0.0.tgz"},
      "node_modules/middle":{"version":"2.0.0","resolved":"https://registry.npmjs.org/middle/-/middle-2.0.0.tgz","dependencies":{"deep":"^1.0.0"}},
      "node_modules/middle/node_modules/deep":{"version":"1.0.0","resolved":"https://registry.npmjs.org/deep/-/deep-1.0.0.tgz"}
    }}"#;
    let check = scan("package-lock.json", lock).await;
    assert_eq!(check.results.len(), 1);
    assert_eq!(check.results[0].via, ["app 1.0.0", "middle 2.0.0"]);
    assert_eq!(check.coverage.verified(), 3);
}

#[tokio::test]
async fn a_lockfile_format_newer_than_this_tool_is_a_gap() {
    let lock = r#"{"lockfileVersion":9,"packages":{"node_modules/deep":{"version":"1.0.0"}}}"#;
    let check = scan("package-lock.json", lock).await;
    assert_eq!(check.coverage.gaps()[0].kind, GapKind::Malformed);
    assert_eq!(check.coverage.verified(), 0);
    assert!(check.results.is_empty());
}

#[tokio::test]
async fn the_first_npm_lockfile_format_is_scanned() {
    let lock = r#"{"name":"app","lockfileVersion":1,"dependencies":{"deep":{"version":"1.0.0","resolved":"https://registry.npmjs.org/deep/-/deep-1.0.0.tgz"}}}"#;
    let check = scan("package-lock.json", lock).await;
    assert_eq!(check.results.len(), 1);
    assert_eq!(check.coverage.verified(), 1);
}

#[tokio::test]
async fn an_unanswered_scan_of_a_lockfile_verifies_nothing() {
    let server = MockServer::start().await;
    publish(&server).await;
    let dir = tempfile::tempdir().unwrap();
    let lock = format!(
        "version = 4\n\n[[package]]\nname = \"deep\"\nversion = \"1.0.0\"\nsource = \"{CRATES_IO}\"\n"
    );
    std::fs::write(dir.path().join("Cargo.lock"), lock).unwrap();
    let check = check(&server, &dir.path().join("Cargo.lock")).await;
    assert_eq!(
        check.coverage.gaps()[0].kind,
        GapKind::AdvisoriesUnavailable
    );
    assert_eq!(check.coverage.verified(), 0);
}
