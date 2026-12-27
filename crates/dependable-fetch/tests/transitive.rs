//! A package nobody declared is still installed, so it is still scanned.

mod support;

use std::path::Path;
use std::sync::Arc;

use dependable_fetch::core::GapKind;
use dependable_fetch::{
    Checker, DependencyKind, Ecosystem, HexFetcher, ManifestCheck, NpmFetcher, PackagistFetcher,
    PubDevFetcher, build_client,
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

/// `Cargo.lock` gives a crate a `[patch]` took from a path no source, as it gives a project
/// here. A published crate depends only on published ones, so one it depends on was replaced.
#[tokio::test]
async fn a_transitive_crate_replaced_by_local_code_is_a_gap_and_is_never_sent() {
    let lock = format!(
        r#"version = 4

[[package]]
name = "app"
version = "0.1.0"
dependencies = ["helper", "middle"]

[[package]]
name = "helper"
version = "0.1.0"

[[package]]
name = "middle"
version = "2.0.0"
source = "{CRATES_IO}"
dependencies = ["patched"]

[[package]]
name = "patched"
version = "1.0.0"
"#
    );
    let server = server().await;
    let dir = tempfile::tempdir().unwrap();
    let lockfile = dir.path().join("Cargo.lock");
    std::fs::write(&lockfile, lock).unwrap();
    let checked = check(&server, &lockfile).await;
    // `helper` is a path dependency of the project itself, which is nothing to report.
    let [gap] = checked.coverage.gaps() else {
        panic!("{:?}", checked.coverage.gaps());
    };
    assert_eq!(gap.kind, GapKind::UnidentifiedSource);
    let package = gap.package.as_ref().unwrap();
    assert_eq!(package.name, "patched");
    assert_eq!(package.version.as_deref(), Some("1.0.0"));
    assert_eq!(checked.coverage.verified(), 1);
    assert_eq!(checked.locked_packages, Some(2));
    let sent = sent(&server).await;
    assert!(
        sent.contains("middle") && !sent.contains("patched"),
        "{sent}"
    );

    // With scanning off nothing is claimed about it, but the packages are the same.
    let unscanned = Checker::builder()
        .vulnerabilities(false)
        .disk_cache(false)
        .build()
        .unwrap()
        .check_lockfile(&lockfile)
        .await
        .unwrap();
    assert!(unscanned.coverage.is_complete());
    assert_eq!(unscanned.locked_packages, Some(2));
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

/// Every request `server` received, as one text to search for a name in.
async fn sent(server: &MockServer) -> String {
    let requests = server.received_requests().await.unwrap();
    let text = |r: &wiremock::Request| format!("{} {}\n", r.url, String::from_utf8_lossy(&r.body));
    requests.iter().map(text).collect()
}

#[tokio::test]
async fn a_private_copy_does_not_hide_the_public_one_in_either_order() {
    let copy = |source| {
        format!("[[package]]\nname = \"deep\"\nversion = \"1.0.0\"\nsource = \"{source}\"\n\n")
    };
    let private = copy("sparse+https://crates.corp.example/index/");
    let public = copy(CRATES_IO);
    for copies in [
        format!("{private}{public}"),
        format!("{public}{private}"),
        format!("{private}{public}{private}{public}"),
    ] {
        let server = server().await;
        let dir = tempfile::tempdir().unwrap();
        let lockfile = dir.path().join("Cargo.lock");
        std::fs::write(&lockfile, format!("version = 4\n\n{copies}")).unwrap();
        let check = check(&server, &lockfile).await;
        assert_eq!(check.results.len(), 1, "{copies}");
        assert_eq!(check.results[0].current_vulnerabilities, ["GHSA-deep"]);
        let kinds: Vec<GapKind> = check.coverage.gaps().iter().map(|g| g.kind).collect();
        assert_eq!(kinds, [GapKind::UnidentifiedSource], "{copies}");
        // The version itself is one question. The other is for every advisory on the name.
        let asked: usize = server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.url.path() == "/v1/querybatch")
            .map(|r| {
                String::from_utf8_lossy(&r.body)
                    .matches(r#""version":"1.0.0""#)
                    .count()
            })
            .sum();
        assert_eq!(asked, 1, "{copies}");
    }
}

#[tokio::test]
async fn another_registry_on_the_mirrors_host_is_not_the_mirror() {
    let server = server().await;
    let lock = format!(
        r#"version = 4

[[package]]
name = "deep"
version = "1.0.1"
source = "sparse+{0}/"

[[package]]
name = "secret"
version = "1.0.0"
source = "sparse+{0}/private/"
"#,
        server.uri()
    );
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("Cargo.lock"), lock).unwrap();
    let checked = check(&server, &dir.path().join("Cargo.lock")).await;
    assert_eq!(checked.coverage.verified(), 1);
    assert_eq!(checked.coverage.gaps()[0].kind, GapKind::UnidentifiedSource);

    let lock = format!(
        r#"{{"lockfileVersion":3,"packages":{{
      "node_modules/deep":{{"version":"2.0.0","resolved":"{0}/deep/-/deep-2.0.0.tgz"}},
      "node_modules/secret":{{"version":"1.0.0","resolved":"{0}/private/secret/-/secret-1.0.0.tgz"}}
    }}}}"#,
        server.uri()
    );
    std::fs::write(dir.path().join("package-lock.json"), lock).unwrap();
    let checked = check(&server, &dir.path().join("package-lock.json")).await;
    assert_eq!(checked.coverage.verified(), 1);
    assert_eq!(checked.coverage.gaps().len(), 1);
    let sent = sent(&server).await;
    assert!(sent.contains("deep") && !sent.contains("secret"), "{sent}");
}

#[tokio::test]
async fn private_dart_hex_and_composer_packages_are_gaps_and_are_never_sent() {
    let server = MockServer::start().await;
    let known = support::ranged("GHSA-ecto", "Hex", "ecto", "3.11.0", &["3.10.3"]);
    support::mount(&server, &[known]).await;
    // The registries are asked whether what is installed was withdrawn.
    for (at, listed) in [
        (
            "/p2/acme/open.json",
            r#"{"packages": {"acme/open": [{"version": "1.0.0"}]}}"#,
        ),
        (
            "/api/packages/open",
            r#"{"versions": [{"version": "1.0.0"}], "releases": [{"version": "1.0.0"}]}"#,
        ),
        (
            "/api/packages/ecto",
            r#"{"releases": [{"version": "3.10.3"}]}"#,
        ),
    ] {
        Mock::given(method("GET"))
            .and(path(at))
            .respond_with(ResponseTemplate::new(200).set_body_string(listed))
            .mount(&server)
            .await;
    }
    let client = build_client().unwrap();
    let checker = Checker::builder()
        .http_client(client.clone())
        .registry(
            Ecosystem::Php,
            Arc::new(PackagistFetcher::with_registry(
                client.clone(),
                server.uri(),
            )),
        )
        .registry(
            Ecosystem::Dart,
            Arc::new(PubDevFetcher::with_registry(client.clone(), server.uri())),
        )
        .registry(
            Ecosystem::Elixir,
            Arc::new(HexFetcher::with_registry(client, server.uri())),
        )
        .osv_url(format!("{}/v1/querybatch", server.uri()))
        .disk_cache(false)
        .build()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut found = Vec::new();
    for (name, content) in [
        (
            "composer.lock",
            r#"{"packages": [
              {"name": "acme/open", "version": "1.0.0", "notification-url": "https://packagist.org/downloads/"},
              {"name": "acme/secret", "version": "1.0.0", "dist": {"type": "zip", "url": "https://satis.corp.example/a.zip"}},
              {"name": "acme/secret-path", "version": "1.0.0", "dist": {"type": "path", "url": "../a"}}]}"#,
        ),
        (
            "pubspec.lock",
            "packages:
  open: {description: {name: open, url: \"https://pub.dev\"}, source: hosted, version: \"1.0.0\"}
  secret: {description: {name: secret, url: \"https://pub.corp.example\"}, source: hosted, version: \"1.0.0\"}
",
        ),
        (
            "mix.lock",
            r#"%{
  "app_a": {:hex, :open, "1.0.0", "x", [:mix], [{:my_ecto, "~> 3.0", [hex: :ecto, repo: "hexpm", optional: false]}], "hexpm", "y"},
  "my_ecto": {:hex, :ecto, "3.10.3", "x", [:mix], [], "hexpm", "y"},
  "secret": {:hex, :secret, "1.0.0", "x", [:mix], [], "hexpm:acme", "y"},
}"#,
        ),
    ] {
        let lockfile = dir.path().join(name);
        std::fs::write(&lockfile, content).unwrap();
        let check = checker.check_lockfile(&lockfile).await.unwrap();
        let kinds: Vec<GapKind> = check.coverage.gaps().iter().map(|g| g.kind).collect();
        assert_eq!(kinds, [GapKind::UnidentifiedSource], "{name}");
        let public = if name == "mix.lock" { 2 } else { 1 };
        assert_eq!(check.coverage.verified(), public, "{name}");
        found.extend(check.results);
    }
    // Asked about under the name it is published as, and still reached from its parent.
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].item.name, "ecto");
    assert_eq!(found[0].current_vulnerabilities, ["GHSA-ecto"]);
    assert_eq!(found[0].via, ["open 1.0.0"]);
    let sent = sent(&server).await;
    assert!(sent.contains("open") && !sent.contains("secret"), "{sent}");
}
