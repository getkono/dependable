//! A version that was withdrawn, or that its registry does not have, says so.

mod support;

use std::sync::Arc;

use dependable_fetch::core::GapKind;
use dependable_fetch::{
    CheckResult, Checker, DependencyStatus, Ecosystem, GoProxyFetcher, HexFetcher, JsrFetcher,
    ManifestCheck, NpmFetcher, NuGetFetcher, PackagistFetcher, PubDevFetcher, PyPiFetcher,
    RegistryFetcher, build_client,
};
use serde_json::json;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// A server holding `pages`, and an advisory source with nothing to say.
async fn server(pages: &[(&str, String)]) -> MockServer {
    let server = MockServer::start().await;
    support::mount(&server, &[]).await;
    for (at, body) in pages {
        Mock::given(method("GET"))
            .and(path(*at))
            .respond_with(ResponseTemplate::new(200).set_body_string(body.clone()))
            .mount(&server)
            .await;
    }
    server
}

fn checker(server: &MockServer, private: &str) -> Checker {
    let client = build_client().unwrap();
    let uri = server.uri();
    let go = GoProxyFetcher::with_proxy(client.clone(), &uri).with_go_env(None, &[private]);
    Checker::builder()
        .http_client(client.clone())
        .rust_registry(&uri, None)
        .registry(
            Ecosystem::Npm,
            Arc::new(NpmFetcher::with_registry(client.clone(), &uri)),
        )
        .registry(
            Ecosystem::Python,
            Arc::new(PyPiFetcher::with_registry(client.clone(), &uri)),
        )
        .registry(
            Ecosystem::CSharp,
            Arc::new(NuGetFetcher::with_registry(client.clone(), &uri)),
        )
        .registry(
            Ecosystem::Php,
            Arc::new(PackagistFetcher::with_registry(client.clone(), &uri)),
        )
        .registry(
            Ecosystem::Dart,
            Arc::new(PubDevFetcher::with_registry(client.clone(), &uri)),
        )
        .registry(
            Ecosystem::Elixir,
            Arc::new(HexFetcher::with_registry(client.clone(), &uri)),
        )
        .jsr_registry(Arc::new(JsrFetcher::with_registry(client, &uri)))
        .registry(Ecosystem::Go, Arc::new(go))
        .osv_url(format!("{uri}/v1/querybatch"))
        .disk_cache(false)
        .build()
        .unwrap()
}

/// Check `files` as a project, through the first of them.
async fn check(server: &MockServer, files: &[(&str, &str)]) -> ManifestCheck {
    let dir = tempfile::tempdir().unwrap();
    for (name, content) in files {
        let path = dir.path().join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }
    checker(server, "corp.example/*")
        .check_path(dir.path().join(files[0].0))
        .await
        .unwrap()
}

fn find<'a>(check: &'a ManifestCheck, name: &str) -> &'a CheckResult {
    let found = check.results.iter().find(|r| r.item.name == name);
    found.unwrap_or_else(|| panic!("no {name} in {:?}", check.results))
}

/// The gap of a manifest that nothing lists the whole tree of.
const UNLISTED: (GapKind, &str) = (GapKind::PartialTree, "");

fn gaps(check: &ManifestCheck) -> Vec<(GapKind, &str)> {
    let gaps = check.coverage.gaps().iter();
    gaps.map(|gap| {
        let package = gap.package.as_ref().map_or("", |p| p.name.as_str());
        (gap.kind, package)
    })
    .collect()
}

#[tokio::test]
async fn a_yanked_crate_is_named_and_never_offered() {
    let index = r#"{"name":"tool","vers":"1.0.0","yanked":true}
{"name":"tool","vers":"1.0.1","yanked":false}
{"name":"tool","vers":"1.0.2","yanked":true}"#;
    let server = server(&[("/to/ol/tool", index.to_owned())]).await;
    let manifest =
        "[package]\nname=\"a\"\nversion=\"0.1.0\"\n\n[dependencies]\ntool = \"=1.0.0\"\n";
    let check = check(&server, &[("Cargo.toml", manifest)]).await;
    let tool = find(&check, "tool");
    assert_eq!(tool.withdrawn.as_deref(), Some("yanked"));
    assert_eq!(tool.latest_available.as_deref(), Some("1.0.1"));
    assert_eq!(gaps(&check), [UNLISTED]);
}

#[tokio::test]
async fn an_npm_deprecation_and_an_unpublished_version_are_told_apart() {
    let packument = |name: &str, versions: serde_json::Value| {
        json!({"name": name, "dist-tags": {"latest": "2.0.0"}, "versions": versions}).to_string()
    };
    let server = server(&[
        (
            "/old",
            packument(
                "old",
                json!({"1.0.0": {"deprecated": "use new"}, "2.0.0": {}}),
            ),
        ),
        ("/pulled", packument("pulled", json!({"2.0.0": {}}))),
    ])
    .await;
    let manifest = r#"{"name":"a","dependencies":{"old":"1.0.0","pulled":"1.0.0"}}"#;
    let check = check(&server, &[("package.json", manifest)]).await;
    let why = find(&check, "old").withdrawn.as_deref();
    assert_eq!(why, Some("deprecated: use new"));
    assert_eq!(gaps(&check), [UNLISTED, (GapKind::NotInRegistry, "pulled")]);
}

#[tokio::test]
async fn a_yanked_python_release_gives_its_reason() {
    let file = |yanked: bool, why: serde_json::Value| json!([{"yanked": yanked, "yanked_reason": why, "requires_python": null}]);
    let body = json!({
        "info": {"name": "tool", "version": "1.1"},
        "releases": {"1.0": file(true, json!("broken wheel")), "1.1": file(false, json!(null))},
    });
    let server = server(&[("/tool/json", body.to_string())]).await;
    let check = check(&server, &[("requirements.txt", "tool==1.0\n")]).await;
    let why = find(&check, "tool").withdrawn.as_deref();
    assert_eq!(why, Some("yanked: broken wheel"));
}

/// Check a project that pins `Tool` to each of `pins` in turn, against a registry whose
/// first page is inlined and whose second has to be fetched.
async fn check_nuget(
    inlined: serde_json::Value,
    fetched: serde_json::Value,
    pins: &[&str],
) -> Vec<ManifestCheck> {
    let page = |entries: &serde_json::Value| -> serde_json::Value {
        let entries = entries.as_array().unwrap().iter();
        entries.map(|e| json!({"catalogEntry": e})).collect()
    };
    let server = server(&[("/page2.json", json!({"items": page(&fetched)}).to_string())]).await;
    let index = json!({"items": [
        {"items": page(&inlined)},
        {"@id": format!("{}/page2.json", server.uri())},
    ]});
    Mock::given(method("GET"))
        .and(path("/v3/registration5-gz-semver2/tool/index.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(index))
        .mount(&server)
        .await;
    let mut checks = Vec::new();
    for pin in pins {
        let manifest = format!(
            r#"<Project><ItemGroup><PackageReference Include="Tool" Version="{pin}" /></ItemGroup></Project>"#
        );
        checks.push(check(&server, &[("a.csproj", &manifest)]).await);
    }
    checks
}

#[tokio::test]
async fn a_deprecated_or_unlisted_nuget_release_is_named_and_never_offered() {
    let inlined = json!([
        {"version": "4.7.0", "listed": false},
        {"version": "4.8.0", "listed": true, "deprecation": {
            "reasons": ["Legacy", "CriticalBugs"],
            "message": "No longer\r\nmaintained.",
            "alternatePackage": {"id": "Better.Tool", "range": "*"},
        }},
        {"version": "4.9.0"},
    ]);
    let fetched = json!([
        {"version": "5.0.0", "listed": true},
        {"version": "5.1.0", "listed": true, "deprecation": {
            "reasons": ["Other"],
            "alternatePackage": {"id": "Better.Tool", "range": "[2.0.0, )"},
        }},
        {"version": "5.2.0", "listed": false, "deprecation": {"reasons": ["Legacy"]}},
        {"version": "5.3.0", "listed": false},
        {"version": "5.4.0", "listed": true, "deprecation": {}},
    ]);
    let legacy = "deprecated: Legacy, CriticalBugs; use Better.Tool; No longer maintained.";
    let other = "deprecated: Other; use Better.Tool [2.0.0, )";
    let (current, behind) = (
        DependencyStatus::UpToDate,
        DependencyStatus::UpdateAvailable,
    );
    // A withdrawn release newer than every one on offer is not behind them.
    let expected = [
        ("[4.7.0]", Some("unlisted"), &behind),
        ("[4.8.0]", Some(legacy), &behind),
        ("[4.8]", Some(legacy), &behind),
        ("4.8", Some(legacy), &behind),
        ("[4.9.0]", None, &behind),
        ("[5.0.0]", None, &current),
        ("[5.1.0]", Some(other), &current),
        ("[5.2.0]", Some("unlisted; deprecated: Legacy"), &current),
        ("[5.3]", Some("unlisted"), &current),
        ("[5.4.0]", Some("deprecated"), &current),
        ("5.4.0", Some("deprecated"), &current),
        // Ranges only withdrawn releases satisfy, and one that has another.
        ("[4.7.0,4.9.0)", Some(legacy), &behind),
        ("[5.4.0,6.0.0)", Some("deprecated"), &current),
        ("[4.8.0,6.0.0)", None, &current),
        // No release at all satisfies this one.
        ("[4.0.0,4.5.0)", None, &behind),
    ];
    let pins = expected.map(|(pin, ..)| pin);
    let checks = check_nuget(inlined, fetched, &pins).await;
    for ((pin, why, status), check) in expected.iter().zip(&checks) {
        let tool = find(check, "Tool");
        assert_eq!(tool.withdrawn.as_deref(), *why, "{pin}");
        assert_eq!(&tool.status, *status, "{pin}");
        assert_eq!(tool.latest_available.as_deref(), Some("5.0.0"), "{pin}");
        // A range names no exact version, which is a gap of its own.
        let expected_gaps: &[_] = if pin.contains(',') {
            &[UNLISTED, (GapKind::NoExactVersion, "Tool")]
        } else {
            &[UNLISTED]
        };
        assert_eq!(gaps(check), expected_gaps, "{pin}");
    }
}

/// A package deprecated as a whole still has releases to choose from, and an unlisted one
/// is not among them.
#[tokio::test]
async fn an_unlisted_nuget_release_is_offered_only_where_nothing_is_listed() {
    let deprecated = |version: &str, listed: bool| json!({"version": version, "listed": listed, "deprecation": {"reasons": ["Legacy"]}});
    for (listed, latest) in [(true, "1.1.0"), (false, "1.2.0")] {
        let inlined = json!([deprecated("1.0.0", listed), deprecated("1.1.0", listed)]);
        let fetched = json!([deprecated("1.2.0", false)]);
        let checks = check_nuget(inlined, fetched, &["[1.0.0]", "[1.2.0]"]).await;
        let old = find(&checks[0], "Tool");
        assert_eq!(old.latest_available.as_deref(), Some(latest));
        let newest = find(&checks[1], "Tool");
        assert_eq!(newest.status, DependencyStatus::UpToDate);
        let newest = newest.withdrawn.as_deref();
        assert_eq!(newest, Some("unlisted; deprecated: Legacy"));
        assert_eq!(gaps(&checks[1]), [UNLISTED]);
    }
}

#[tokio::test]
async fn go_retractions_new_majors_and_commits_are_understood() {
    let server = server(&[
        ("/a.com/x/@v/list", "v1.0.0\nv1.1.0\n".to_owned()),
        (
            "/a.com/x/@v/v1.1.0.mod",
            "module a.com/x\n\ngo 1.20\n\nretract v1.0.0 // leaks memory\n".to_owned(),
        ),
        ("/a.com/x/v2/@v/list", "v2.0.0\nv2.1.0-rc.1\n".to_owned()),
        ("/a.com/x/v3/@v/list", "v3.0.1\n".to_owned()),
        ("/a.com/c/@v/list", "v1.0.0\n".to_owned()),
        (
            "/a.com/c/@v/v1.0.1-0.20240101000000-abcdefabcdef.info",
            "{}".to_owned(),
        ),
        ("/a.com/gone/@v/list", "v1.0.0\n".to_owned()),
        (
            "/golang.org/toolchain/@v/list",
            "v0.0.1-go1.22.0.linux-amd64\nv0.0.1-go1.24.1.linux-amd64\nv0.0.1-go1.25rc1.linux-amd64\n"
                .to_owned(),
        ),
    ])
    .await;
    let manifest = "module m\n\ngo 1.22\n\nrequire (\n\ta.com/x v1.0.0\n\ta.com/c v1.0.1-0.20240101000000-abcdefabcdef\n\ta.com/gone v1.0.9\n)\n";
    let check = check(&server, &[("go.mod", manifest)]).await;
    let x = find(&check, "a.com/x");
    assert_eq!(x.withdrawn.as_deref(), Some("retracted: leaks memory"));
    assert_eq!(x.latest_available.as_deref(), Some("3.0.1"));
    let stdlib = find(&check, "stdlib");
    assert_eq!(stdlib.latest_available.as_deref(), Some("1.24.1"));
    assert_eq!(gaps(&check), [(GapKind::NotInRegistry, "a.com/gone")]);
}

/// The name of a private module is itself private: it goes to no proxy and no advisory
/// source, and the module is listed as unverified.
#[tokio::test]
async fn a_private_go_module_is_never_named_to_anyone() {
    let server = server(&[]).await;
    let manifest = "module m\n\ngo 1.22\n\nrequire corp.example/secret/thing v1.0.0\n";
    let check = check(&server, &[("go.mod", manifest)]).await;
    assert_eq!(
        gaps(&check),
        [(GapKind::UnidentifiedSource, "corp.example/secret/thing")]
    );
    for request in server.received_requests().await.unwrap() {
        let sent = format!("{} {}", request.url, String::from_utf8_lossy(&request.body));
        assert!(!sent.contains("secret"), "{sent}");
    }
}

#[tokio::test]
async fn a_go_workspace_decides_what_its_modules_are_built_from() {
    let server = server(&[
        ("/fork.com/x/@v/list", "v1.5.0\n".to_owned()),
        ("/a.com/other/@v/list", "v1.0.0\n".to_owned()),
    ])
    .await;
    let module = "module m.com/app\n\ngo 1.22\n\nrequire (\n\ta.com/x v1.0.0\n\tm.com/lib v0.0.0\n\ta.com/other v1.0.0\n)\n";
    let files = [
        ("app/go.mod", module),
        ("lib/go.mod", "module m.com/lib\n\ngo 1.22\n"),
        (
            "go.work",
            "go 1.22\n\nuse (\n\t./app\n\t./lib\n)\n\nreplace a.com/x => fork.com/x v1.5.0\n",
        ),
    ];
    let checked = check(&server, &files).await;
    let fork = find(&checked, "fork.com/x");
    assert_eq!(fork.item.locked_version.as_deref(), Some("1.5.0"));
    assert_eq!(gaps(&checked), []);

    // One that does not use this module says nothing about it.
    let files = [files[0], files[1], ("go.work", "go 1.22\n\nuse ./lib\n")];
    let checked = check(&server, &files).await;
    find(&checked, "a.com/x");

    let files = [files[0], files[1], ("go.work", "use (\n")];
    let checked = check(&server, &files).await;
    assert!(gaps(&checked).contains(&(GapKind::Malformed, "")));
}

#[tokio::test]
async fn a_catalog_dependency_is_checked_at_the_version_its_workspace_states() {
    let packument = json!({"name": "react", "versions": {"18.0.0": {}, "19.0.0": {}}}).to_string();
    let server = server(&[("/react", packument)]).await;
    let files = [
        (
            "apps/web/package.json",
            r#"{"dependencies":{"react":"catalog:"}}"#,
        ),
        ("pnpm-workspace.yaml", "catalog: { react: 18.0.0 }\n"),
        ("package.json", "{}"),
    ];
    let check = check(&server, &files).await;
    let react = find(&check, "react");
    assert_eq!(react.latest_available.as_deref(), Some("19.0.0"));
    assert_eq!(gaps(&check), [UNLISTED]);
}

fn release(requires_python: &str) -> serde_json::Value {
    json!([{"yanked": false, "requires_python": requires_python}])
}

#[tokio::test]
async fn python_versions_the_project_cannot_run_are_not_offered() {
    let body = json!({"releases": {"1.0": release(">=3.8"), "1.1": release(">=3.9"), "2.0": release(">=3.12")}});
    let server = server(&[("/tool/json", body.to_string())]).await;
    let manifest = "[project]\nrequires-python = \">=3.9,<4\"\ndependencies = [\"tool==1.0\"]\n";
    let check = check(&server, &[("pyproject.toml", manifest)]).await;
    let tool = find(&check, "tool");
    assert_eq!(tool.latest_available.as_deref(), Some("1.1"));
}

#[tokio::test]
async fn a_constraints_or_compiled_file_gives_the_exact_version() {
    let body = json!({"releases": {"1.0": release(">=3.8")}});
    let server = server(&[("/tool/json", body.to_string())]).await;
    for (name, content, pins) in [
        ("requirements.txt", "tool\n-c pins.txt\n", "pins.txt"),
        ("requirements.in", "tool>=1\n", "requirements.txt"),
    ] {
        let files = [(name, content), (pins, "Tool==1.0\nunused==9\n")];
        let check = check(&server, &files).await;
        assert_eq!(gaps(&check), [UNLISTED], "{name}");
        assert_eq!(check.coverage.verified(), 1);
    }
    let files = [("requirements.txt", "tool\n-c lost.txt\n")];
    let found = check(&server, &files).await;
    assert!(gaps(&found).contains(&(GapKind::Unreadable, "")));
}

#[tokio::test]
async fn a_package_from_a_private_index_is_never_named_to_anyone() {
    let server = server(&[]).await;
    let manifest = "--index-url https://pypi.corp.example/simple\nsecret==1.0\n";
    let check = check(&server, &[("requirements.txt", manifest)]).await;
    assert_eq!(
        gaps(&check),
        [UNLISTED, (GapKind::UnidentifiedSource, "secret")]
    );
    assert!(server.received_requests().await.unwrap().is_empty());
}

/// Nothing locks a build requirement: each build takes the newest that fits.
#[tokio::test]
async fn a_python_build_requirement_is_checked_at_what_a_build_would_install() {
    let body = json!({"releases": {"1.0": release(">=3.8"), "1.9": release(">=3.8"), "2.0": release(">=3.8")}});
    let server = server(&[("/tool/json", body.to_string())]).await;
    let manifest = "[build-system]\nrequires = [\"tool<2\"]\n";
    let check = check(&server, &[("pyproject.toml", manifest)]).await;
    let tool = find(&check, "tool");
    assert_eq!(tool.item.locked_version.as_deref(), Some("1.9"));
    // What it brings in is still not known.
    assert_eq!(gaps(&check), [UNLISTED]);
}

/// Several manifests checked at once still ask for a shared package once.
#[tokio::test]
async fn manifests_checked_together_share_their_requests() {
    let packument = json!({"name": "a", "versions": {"1.0.0": {}}}).to_string();
    let server = server(&[("/a", packument)]).await;
    let dir = tempfile::tempdir().unwrap();
    let manifest = dir.path().join("package.json");
    std::fs::write(&manifest, r#"{"dependencies":{"a":"1.0.0"}}"#).unwrap();
    let checker = checker(&server, "");
    let checks = futures::future::join_all((0..8).map(|_| checker.check_path(&manifest))).await;
    assert!(
        checks
            .iter()
            .all(|c| gaps(c.as_ref().unwrap()) == [UNLISTED])
    );
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.iter().filter(|r| r.url.path() == "/a").count(), 1);
}

/// A fetcher that never had to say so has nothing withheld.
#[test]
fn public_names_are_not_withheld() {
    let client = build_client().unwrap();
    assert!(GoProxyFetcher::new(client).withheld("a.com/x").is_none());
}

/// Check a lockfile on its own, which is how what nobody declared is reported.
async fn check_locked(server: &MockServer, name: &str, content: &str) -> ManifestCheck {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(name), content).unwrap();
    checker(server, "")
        .check_lockfile(dir.path().join(name))
        .await
        .unwrap()
}

#[tokio::test]
async fn an_abandoned_composer_package_is_named_with_its_replacement() {
    let page = |name: &str, releases: serde_json::Value| {
        json!({"minified": "composer/2.0", "packages": {name: releases}}).to_string()
    };
    let server = server(&[
        // Each release says only what differs from the one before it.
        (
            "/p2/a/moved.json",
            page(
                "a/moved",
                json!([{"version": "v2.0.0", "abandoned": "b/new"}, {"version": "v1.0.0"}]),
            ),
        ),
        (
            "/p2/a/left.json",
            page("a/left", json!([{"version": "1.0.0", "abandoned": true}])),
        ),
        (
            "/p2/a/kept.json",
            page(
                "a/kept",
                json!([{"version": "2.0.0", "abandoned": true}, {"version": "1.0.0", "abandoned": "__unset"}]),
            ),
        ),
    ])
    .await;
    let manifest = r#"{"require":{"a/moved":"=1.0.0","a/left":"=1.0.0","a/kept":"=1.0.0"}}"#;
    let found = check(&server, &[("composer.json", manifest)]).await;
    let why = |name| find(&found, name).withdrawn.as_deref();
    assert_eq!(why("a/moved"), Some("abandoned: use b/new"));
    assert_eq!(why("a/left"), Some("abandoned"));
    assert_eq!(why("a/kept"), None);

    let package = |name: &str| {
        json!({"name": name, "version": "v1.0.0", "notification-url": "https://packagist.org/downloads/",
            "dist": {"type": "zip", "url": format!("https://api.github.com/repos/{name}/zipball/x")}})
    };
    let lock = json!({"packages": [package("a/moved"), package("a/kept")], "packages-dev": []});
    let found = check_locked(&server, "composer.lock", &lock.to_string()).await;
    let why = find(&found, "a/moved").withdrawn.as_deref();
    assert_eq!(why, Some("abandoned: use b/new"));
    assert_eq!(found.results.len(), 1);
    assert_eq!(gaps(&found), []);
}

/// Packagist lists the branches of a package that has tags in a document of their own.
#[tokio::test]
async fn an_abandoned_composer_package_is_named_where_a_branch_is_installed() {
    let page = |name: &str, releases: serde_json::Value| {
        json!({"minified": "composer/2.0", "packages": {name: releases}}).to_string()
    };
    let server = server(&[
        (
            "/p2/a/moved.json",
            page(
                "a/moved",
                json!([{"version": "v1.1.0", "abandoned": "b/new"}, {"version": "v1.0.0"}]),
            ),
        ),
        // One release that is, beside one that is not, says nothing about a branch.
        (
            "/p2/a/partly.json",
            page(
                "a/partly",
                json!([{"version": "v1.1.0"}, {"version": "v1.0.0", "abandoned": true}]),
            ),
        ),
    ])
    .await;
    let package = |name: &str| {
        json!({"name": name, "version": "dev-master", "notification-url": "https://packagist.org/downloads/",
            "dist": {"type": "zip", "url": format!("https://api.github.com/repos/{name}/zipball/x")}})
    };
    let lock = json!({"packages": [package("a/moved"), package("a/partly")], "packages-dev": []});
    let found = check_locked(&server, "composer.lock", &lock.to_string()).await;
    let why = find(&found, "a/moved").withdrawn.as_deref();
    assert_eq!(why, Some("abandoned: use b/new"));
    assert_eq!(found.results.len(), 1);
}

/// npm goes on answering for such a package, and only the full document says what happened.
#[tokio::test]
async fn an_unpublished_npm_package_is_not_in_the_registry() {
    let server = server(&[]).await;
    let abbreviated = json!({"name": "gone", "modified": "2021-11-15T10:05:30.231Z"});
    Mock::given(path("/gone"))
        .and(header("accept", "application/vnd.npm.install-v1+json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(abbreviated))
        .with_priority(1)
        .mount(&server)
        .await;
    let full = json!({"name": "gone", "time": {
        "created": "2021-11-13T16:55:21.664Z", "1.0.0": "2021-11-13T16:55:21.847Z",
        "unpublished": {"time": "2021-11-15T10:05:30.231Z", "versions": ["1.0.0"]}}});
    Mock::given(path("/gone"))
        .respond_with(ResponseTemplate::new(200).set_body_json(full))
        .mount(&server)
        .await;
    let manifest = r#"{"name":"a","dependencies":{"gone":"1.0.0"}}"#;
    let found = check(&server, &[("package.json", manifest)]).await;
    assert_eq!(gaps(&found), [UNLISTED, (GapKind::NotInRegistry, "gone")]);

    let fetcher = NpmFetcher::with_registry(build_client().unwrap(), server.uri());
    let error = fetcher.fetch_metadata("gone").await.unwrap_err();
    assert!(error.is_permanent_absence(), "{error}");
}

#[tokio::test]
async fn a_retracted_or_discontinued_dart_package_is_named() {
    let server = server(&[
        (
            "/api/packages/pulled",
            json!({"versions": [{"version": "1.0.0", "retracted": true}, {"version": "1.0.1"}]})
                .to_string(),
        ),
        (
            "/api/packages/ended",
            json!({"isDiscontinued": true, "replacedBy": "lints", "versions": [
                {"version": "1.0.0"}, {"version": "1.1.0", "retracted": true}]})
            .to_string(),
        ),
        (
            "/api/packages/over",
            json!({"isDiscontinued": true, "versions": [{"version": "1.0.0"}]}).to_string(),
        ),
    ])
    .await;
    let manifest = "name: a\ndependencies:\n  pulled: 1.0.0\n  ended: 1.0.0\n  over: 1.0.0\n";
    let found = check(&server, &[("pubspec.yaml", manifest)]).await;
    let pulled = find(&found, "pulled");
    assert_eq!(pulled.withdrawn.as_deref(), Some("retracted"));
    assert_eq!(pulled.latest_available.as_deref(), Some("1.0.1"));
    let why = |name| find(&found, name).withdrawn.as_deref();
    assert_eq!(why("ended"), Some("discontinued: use lints"));
    assert_eq!(why("over"), Some("discontinued"));

    let lock = "packages:\n  pulled:\n    dependency: transitive\n    description:\n      name: pulled\n      url: \"https://pub.dev\"\n    source: hosted\n    version: \"1.0.0\"\n";
    let found = check_locked(&server, "pubspec.lock", lock).await;
    let why = find(&found, "pulled").withdrawn.as_deref();
    assert_eq!(why, Some("retracted"));
}

#[tokio::test]
async fn a_retired_hex_release_gives_its_reason() {
    let page = json!({
        "releases": [{"version": "1.0.2"}, {"version": "1.0.1"}, {"version": "1.0.0"}],
        "retirements": {
            "1.0.0": {"reason": "security", "message": "Use\n1.0.2"},
            "1.0.1": {"reason": "invalid", "message": null},
        },
    });
    let server = server(&[("/api/packages/tool", page.to_string())]).await;
    for (version, why) in [
        ("1.0.0", Some("retired: security; Use 1.0.2")),
        ("1.0.1", Some("retired: invalid")),
        ("1.0.2", None),
    ] {
        let manifest = format!(
            "defmodule A.MixProject do\n  defp deps do\n    [{{:tool, \"== {version}\"}}]\n  end\nend\n"
        );
        let found = check(&server, &[("mix.exs", &manifest)]).await;
        let tool = find(&found, "tool");
        assert_eq!(tool.withdrawn.as_deref(), why, "{version}");
        assert_eq!(tool.latest_available.as_deref(), Some("1.0.2"));
    }
    let lock = r#"%{
  "tool": {:hex, :tool, "1.0.0", "aa", [:mix], [], "hexpm", "bb"},
}
"#;
    let found = check_locked(&server, "mix.lock", lock).await;
    let why = find(&found, "tool").withdrawn.as_deref();
    assert_eq!(why, Some("retired: security; Use 1.0.2"));
}

#[tokio::test]
async fn a_yanked_jsr_release_is_named_and_is_not_missing() {
    let page = json!({"latest": "1.0.1", "versions": {"1.0.0": {"yanked": true}, "1.0.1": {}}});
    let server = server(&[("/@a/tool/meta.json", page.to_string())]).await;
    let manifest = r#"{"imports":{"tool":"jsr:@a/tool@1.0.0"}}"#;
    let found = check(&server, &[("deno.json", manifest)]).await;
    let tool = find(&found, "@a/tool");
    assert_eq!(tool.withdrawn.as_deref(), Some("yanked"));
    assert_eq!(tool.latest_available.as_deref(), Some("1.0.1"));
    let kinds: Vec<GapKind> = gaps(&found).into_iter().map(|(kind, _)| kind).collect();
    assert!(!kinds.contains(&GapKind::NotInRegistry), "{kinds:?}");
}

/// Acknowledging that a version does not exist must not be a way to accept an outage.
#[tokio::test]
async fn a_go_proxy_that_fails_is_not_a_version_that_does_not_exist() {
    let commit = "0.0.0-20240101000000-abcdefabcdef";
    let server = server(&[("/a.com/x/@v/list", "v1.0.0\n".to_owned())]).await;
    Mock::given(method("GET"))
        .and(path(format!("/a.com/x/@v/v{commit}.info")))
        .respond_with(ResponseTemplate::new(503))
        .mount(&server)
        .await;
    let manifest = format!("module a.com/a\n\ngo 1.21\n\nrequire a.com/x v{commit}\n");
    let found = check(&server, &[("go.mod", &manifest)]).await;
    let kinds: Vec<GapKind> = gaps(&found).into_iter().map(|(kind, _)| kind).collect();
    assert!(kinds.contains(&GapKind::RegistryUnavailable), "{kinds:?}");
    assert!(!kinds.contains(&GapKind::NotInRegistry), "{kinds:?}");
    assert!(found.registry_unreachable);
}
