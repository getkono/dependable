//! Several Maven repositories, asked in order. What the answer means depends on which one
//! gave it: only a package of a public repository is looked up in advisory data.
//!
//! The public repositories are reached through a local proxy, under their real addresses.

mod support;

use std::path::Path;
use std::sync::Arc;

use dependable_fetch::core::{DependencyStatus, GapKind, ManifestKind};
use dependable_fetch::{Checker, Ecosystem, ManifestCheck, MavenCentralFetcher};
use serde_json::Value;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

const CENTRAL: &str = "http://repo1.maven.org/maven2";
const GOOGLE: &str = "http://dl.google.com/dl/android/maven2";

fn metadata(versions: &[&str]) -> ResponseTemplate {
    let listed: String = versions
        .iter()
        .map(|v| format!("<version>{v}</version>"))
        .collect();
    ResponseTemplate::new(200).set_body_string(format!(
        "<metadata><versioning><versions>{listed}</versions></versioning></metadata>"
    ))
}

fn status(code: u16) -> ResponseTemplate {
    ResponseTemplate::new(code)
}

/// Answer for `g:<artifact>` in the repository at `root`, a URL or a path.
async fn serve(server: &MockServer, root: &str, artifact: &str, answer: ResponseTemplate) {
    let under = match root.split_once("://") {
        Some((_, rest)) => &rest[rest.find('/').unwrap_or(rest.len())..],
        None => root,
    };
    Mock::given(method("GET"))
        .and(path(format!("{under}/g/{artifact}/maven-metadata.xml")))
        .respond_with(answer)
        .mount(server)
        .await;
}

/// A stand-in for the internet: advisories, and whatever [`serve`] adds.
async fn internet() -> MockServer {
    let server = MockServer::start().await;
    support::mount(&server, &[]).await;
    server
}

fn client(server: &MockServer) -> reqwest::Client {
    // Only the two public hosts go through the proxy; the rest is on this machine.
    let to = server.uri();
    let proxy = reqwest::Proxy::custom(move |url| {
        url.host_str()
            .is_some_and(|host| host != "127.0.0.1")
            .then(|| to.clone())
    });
    reqwest::Client::builder().proxy(proxy).build().unwrap()
}

fn checker(server: &MockServer, repositories: &[&str], cache: Option<&Path>) -> Checker {
    let client = client(server);
    let maven = MavenCentralFetcher::with_registries(client.clone(), repositories.iter().copied());
    let mut builder = Checker::builder()
        .http_client(client)
        .registry(Ecosystem::Jvm, Arc::new(maven))
        .osv_url(format!("{}/v1/querybatch", server.uri()))
        .vet_upgrades(true)
        .disk_cache(cache.is_some());
    if let Some(dir) = cache {
        builder = builder.disk_cache_dir(dir.to_path_buf());
    }
    builder.build().unwrap()
}

/// A catalog of `(artifact, version)` in the group `g`.
fn catalog(libraries: &[(&str, &str)]) -> String {
    let mut out = "[libraries]\n".to_owned();
    for (name, version) in libraries {
        out.push_str(&format!(
            "{name} = {{ module = \"g:{name}\", version = \"{version}\" }}\n"
        ));
    }
    out
}

async fn check(checker: &Checker, libraries: &[(&str, &str)]) -> ManifestCheck {
    checker
        .check_manifest(
            ManifestKind::GradleVersionCatalog,
            &catalog(libraries),
            None,
        )
        .await
        .unwrap()
}

/// Every name the advisory source was asked about.
async fn names_sent_to_osv(server: &MockServer) -> Vec<String> {
    let mut names = Vec::new();
    for request in server.received_requests().await.unwrap() {
        if request.url.path() != "/v1/querybatch" {
            continue;
        }
        let body: Value = serde_json::from_slice(&request.body).unwrap();
        for query in body["queries"].as_array().unwrap() {
            names.push(query["package"]["name"].as_str().unwrap().to_owned());
        }
    }
    names
}

/// How many requests the repository at `root` got.
async fn asked(server: &MockServer, root: &str) -> usize {
    let under = |request: &&Request| request.url.path().starts_with(root);
    let all = server.received_requests().await.unwrap();
    all.iter().filter(under).count()
}

/// Every gap but the one a catalog always has: nothing lists what its libraries bring in.
fn gaps(check: &ManifestCheck) -> Vec<(GapKind, Option<&str>, &str)> {
    check
        .coverage
        .gaps()
        .iter()
        .filter(|gap| gap.kind != GapKind::PartialTree)
        .map(|gap| {
            let package = gap.package.as_ref().map(|p| p.name.as_str());
            (gap.kind, package, gap.detail.as_str())
        })
        .collect()
}

#[tokio::test]
async fn a_catalog_split_over_two_public_repositories_is_verified() {
    let net = internet().await;
    serve(&net, GOOGLE, "appcompat", metadata(&["1.7.0"])).await;
    serve(&net, CENTRAL, "junit", metadata(&["4.13.2"])).await;
    for order in [[CENTRAL, GOOGLE], [GOOGLE, CENTRAL]] {
        let check = check(
            &checker(&net, &order, None),
            &[("appcompat", "1.7.0"), ("junit", "4.13.2")],
        )
        .await;
        assert_eq!(gaps(&check), [], "{order:?}");
        assert_eq!(check.coverage.verified(), 2, "{order:?}");
        let sent = names_sent_to_osv(&net).await;
        assert!(sent.iter().any(|n| n == "g:appcompat"), "{sent:?}");
        assert!(sent.iter().any(|n| n == "g:junit"), "{sent:?}");
    }
}

#[tokio::test]
async fn a_coordinate_no_repository_has_is_a_gap() {
    let net = internet().await;
    let check = check(
        &checker(&net, &[CENTRAL, GOOGLE], None),
        &[("misspelt", "1.0.0")],
    )
    .await;
    assert_eq!(
        gaps(&check),
        [(
            GapKind::NotInRegistry,
            Some("g:misspelt"),
            "none of the configured repositories has this package"
        )]
    );
    assert_eq!(check.coverage.verified(), 0);
    assert!(!check.registry_unreachable);
}

#[tokio::test]
async fn a_package_in_the_first_repository_is_not_looked_up_in_the_second() {
    let net = internet().await;
    serve(&net, "/a", "x", metadata(&["1.0.0"])).await;
    serve(&net, "/b", "x", metadata(&["1.0.0", "9.0.0"])).await;
    let (a, b) = (format!("{}/a", net.uri()), format!("{}/b", net.uri()));
    let first = check(&checker(&net, &[&a, &b], None), &[("x", "1.0.0")]).await;
    assert_eq!(first.results[0].status, DependencyStatus::UpToDate);
    assert_eq!((asked(&net, "/a").await, asked(&net, "/b").await), (1, 0));

    let second = check(&checker(&net, &[&b, &a], None), &[("x", "1.0.0")]).await;
    assert_eq!(second.results[0].latest_available.as_deref(), Some("9.0.0"));
    assert_eq!((asked(&net, "/a").await, asked(&net, "/b").await), (1, 1));
}

/// The first repository might be the one that serves the package, so what a later one says
/// about it proves nothing.
#[tokio::test]
async fn a_failure_in_the_first_is_not_hidden_by_the_second() {
    for (answer, says) in [
        (status(401), "401"),
        (status(403), "403"),
        (status(503), "503"),
        (
            ResponseTemplate::new(200).set_body_string("<html>"),
            "decode",
        ),
        (metadata(&[]), "no versions"),
    ] {
        let net = internet().await;
        serve(&net, GOOGLE, "x", answer).await;
        serve(&net, CENTRAL, "x", metadata(&["1.0.0"])).await;
        let check = check(&checker(&net, &[GOOGLE, CENTRAL], None), &[("x", "1.0.0")]).await;
        assert_eq!(check.coverage.verified(), 0, "{says}");
        assert_eq!(asked(&net, "/maven2").await, 0, "{says}");
        let found = gaps(&check);
        assert!(
            found.iter().all(|g| g.0 == GapKind::RegistryUnavailable),
            "{found:?}"
        );
        let own = found.iter().find(|g| g.1 == Some("g:x")).expect(says);
        assert!(own.2.starts_with("dl.google.com: "), "{own:?}");
        assert!(own.2.contains(says), "{own:?}");
        // The one that failed is named, not the first or the default.
        assert_eq!(check.unreachable_registries.len(), 1);
        assert_eq!(
            check.unreachable_registries[0].root.as_deref(),
            Some(GOOGLE)
        );
    }
}

#[tokio::test]
async fn an_unreachable_later_repository_is_not_no_such_package() {
    let net = internet().await;
    serve(&net, CENTRAL, "junit", metadata(&["4.13.2"])).await;
    // Nothing listens on port 1.
    let check = check(
        &checker(&net, &[CENTRAL, "http://127.0.0.1:1/m"], None),
        &[("junit", "4.13.2"), ("x", "1.0.0")],
    )
    .await;
    assert_eq!(check.coverage.verified(), 1);
    assert!(
        gaps(&check)
            .iter()
            .all(|g| g.0 == GapKind::RegistryUnavailable),
        "{:?}",
        gaps(&check)
    );
    assert_eq!(
        check.unreachable_registries[0].root.as_deref(),
        Some("http://127.0.0.1:1/m")
    );
    // A private repository did not answer, so the name may be private.
    let sent = names_sent_to_osv(&net).await;
    assert!(!sent.contains(&"g:x".to_owned()), "{sent:?}");
}

/// Google and Maven Central each hold a stale copy of some of the other's packages.
async fn stale_copies(net: &MockServer) {
    serve(net, GOOGLE, "ksp", metadata(&["1.5.30-1.0.0"])).await;
    serve(net, CENTRAL, "ksp", metadata(&["2.3.4", "2.3.5"])).await;
    serve(net, GOOGLE, "agp", metadata(&["9.3.2", "9.4.0"])).await;
    serve(net, CENTRAL, "agp", metadata(&["2.3.0"])).await;
}

#[tokio::test]
async fn a_stale_copy_in_one_public_repository_passes_on_to_the_other() {
    for order in [[GOOGLE, CENTRAL], [CENTRAL, GOOGLE]] {
        let net = internet().await;
        stale_copies(&net).await;
        let checker = checker(&net, &order, None);
        let check = check(&checker, &[("ksp", "2.3.4"), ("agp", "9.3.2")]).await;
        assert_eq!(gaps(&check), [], "{order:?}");
        assert_eq!(check.coverage.verified(), 2, "{order:?}");
        let newest: Vec<_> = check
            .results
            .iter()
            .map(|r| (r.item.name.as_str(), r.latest_available.as_deref()))
            .collect();
        assert_eq!(
            newest,
            [("g:ksp", Some("2.3.5")), ("g:agp", Some("9.4.0"))],
            "updates come from the repository that serves the version: {order:?}"
        );
        for (name, version, newest) in [("g:ksp", "2.3.4", "2.3.5"), ("g:agp", "9.3.2", "9.4.0")] {
            let listed = checker
                .fetch_versions_for(Ecosystem::Jvm, name, version)
                .await
                .unwrap();
            assert_eq!(listed.versions[0], newest, "{order:?}");
            let answer = checker.scan_package(Ecosystem::Jvm, name, version).await;
            assert_eq!(answer.unwrap().unwrap().problem, None, "{order:?}");
        }
    }
}

/// Two versions of one package may come from two repositories.
#[tokio::test]
async fn each_version_in_use_finds_its_own_repository() {
    let net = internet().await;
    stale_copies(&net).await;
    let manifest = "[libraries]\n\
                    old = { module = \"g:ksp\", version = \"1.5.30-1.0.0\" }\n\
                    new = { module = \"g:ksp\", version = \"2.3.4\" }\n";
    let check = checker(&net, &[GOOGLE, CENTRAL], None)
        .check_manifest(ManifestKind::GradleVersionCatalog, manifest, None)
        .await
        .unwrap();
    assert_eq!(gaps(&check), []);
    let newest: Vec<_> = check.results.iter().map(|r| &r.latest_available).collect();
    assert_eq!(
        newest,
        [&Some("1.5.30-1.0.0".to_owned()), &Some("2.3.5".to_owned())]
    );
}

#[tokio::test]
async fn a_version_no_public_repository_has_is_a_gap_and_offers_nothing() {
    let net = internet().await;
    stale_copies(&net).await;
    let checker = checker(&net, &[GOOGLE, CENTRAL], None);
    let check = check(&checker, &[("ksp", "7.0.0")]).await;
    assert_eq!(
        gaps(&check),
        [(
            GapKind::NotInRegistry,
            Some("g:ksp"),
            "dl.google.com has this package, and no configured repository has version 7.0.0"
        )]
    );
    assert_eq!(check.coverage.verified(), 0);
    let ksp = &check.results[0];
    assert_eq!(ksp.status, DependencyStatus::Undetermined);
    assert_eq!(
        (&ksp.latest_compatible, &ksp.latest_available),
        (&None, &None)
    );
    let answer = checker.scan_package(Ecosystem::Jvm, "g:ksp", "7.0.0").await;
    assert_eq!(
        answer.unwrap().unwrap().problem.unwrap().0,
        GapKind::NotInRegistry
    );
    let listed = checker.fetch_versions_for(Ecosystem::Jvm, "g:ksp", "7.0.0");
    assert_eq!(listed.await.unwrap().versions, Vec::<String>::new());
}

/// The same name in a private repository and a public one may be two packages, so a version
/// is not looked for from one to the other.
#[tokio::test]
async fn a_version_is_never_looked_for_across_a_private_repository() {
    let net = internet().await;
    serve(&net, "/corp", "x", metadata(&["1.0.0"])).await;
    serve(&net, GOOGLE, "x", metadata(&["1.5.0"])).await;
    serve(&net, CENTRAL, "x", metadata(&["2.0.0"])).await;
    serve(&net, "/corp", "y", metadata(&["2.0.0"])).await;
    serve(&net, GOOGLE, "y", metadata(&["1.5.0"])).await;
    let corp = format!("{}/corp", net.uri());

    // Out of a private one.
    let out = check(
        &checker(&net, &[&corp, GOOGLE, CENTRAL], None),
        &[("x", "2.0.0")],
    )
    .await;
    assert_eq!(gaps(&out)[0].0, GapKind::UnidentifiedSource);
    assert_eq!(out.coverage.verified(), 0);
    assert_eq!(out.results[0].latest_available, None);
    assert_eq!(asked(&net, "/maven2").await + asked(&net, "/dl").await, 0);
    assert_eq!(names_sent_to_osv(&net).await, Vec::<String>::new());

    // Into one, and over one to a public repository that does have the version.
    for (name, order) in [
        ("y", vec![GOOGLE, &corp]),
        ("y", vec![GOOGLE, CENTRAL, &corp]),
        ("x", vec![GOOGLE, &corp, CENTRAL]),
    ] {
        let into = check(&checker(&net, &order, None), &[(name, "2.0.0")]).await;
        assert_eq!(
            gaps(&into),
            [(
                GapKind::NotInRegistry,
                Some(format!("g:{name}").as_str()),
                "dl.google.com has this package without version 2.0.0, which is not looked for \
                 across a private repository"
            )],
            "{order:?}"
        );
        assert_eq!(into.coverage.verified(), 0);
    }
    assert_eq!(
        asked(&net, "/corp").await,
        1,
        "only when it was listed first"
    );
}

/// One that does not have the package at all is passed as before.
#[tokio::test]
async fn a_private_repository_without_the_package_does_not_stop_two_public_ones() {
    let net = internet().await;
    stale_copies(&net).await;
    let corp = format!("{}/corp", net.uri());
    let check = check(
        &checker(&net, &[&corp, GOOGLE, CENTRAL], None),
        &[("ksp", "2.3.4")],
    )
    .await;
    assert_eq!(gaps(&check), []);
    assert_eq!(check.coverage.verified(), 1);
}

#[tokio::test]
async fn a_failure_while_looking_for_the_version_is_still_a_failure() {
    let net = internet().await;
    serve(&net, GOOGLE, "x", metadata(&["1.0.0"])).await;
    serve(&net, CENTRAL, "x", status(403)).await;
    let checker = checker(&net, &[GOOGLE, CENTRAL], None);
    let check = check(&checker, &[("x", "2.0.0")]).await;
    assert_eq!(check.coverage.verified(), 0);
    assert!(
        gaps(&check)
            .iter()
            .all(|g| g.0 == GapKind::RegistryUnavailable),
        "{:?}",
        gaps(&check)
    );
    assert!(
        gaps(&check)
            .iter()
            .any(|g| g.1 == Some("g:x") && g.2.starts_with("repo1.maven.org: ")),
        "{:?}",
        gaps(&check)
    );
    assert_eq!(
        check.unreachable_registries[0].root.as_deref(),
        Some(CENTRAL)
    );
    let answer = checker.scan_package(Ecosystem::Jvm, "g:x", "2.0.0").await;
    assert_eq!(
        answer.unwrap().unwrap().problem.unwrap().0,
        GapKind::RegistryUnavailable
    );
}

/// A range names no version in use, so it stays a gap. What it is compared with is the first
/// repository that has something it allows.
#[tokio::test]
async fn a_range_takes_the_first_repository_with_something_it_allows() {
    let net = internet().await;
    stale_copies(&net).await;
    for (range, newest) in [
        ("[9.0,10.0)", Some("9.4.0")),
        ("[2.0,3.0)", Some("2.3.0")),
        ("[20.0,21.0)", None),
    ] {
        let check = check(&checker(&net, &[CENTRAL, GOOGLE], None), &[("agp", range)]).await;
        let kinds: Vec<_> = gaps(&check).iter().map(|g| g.0).collect();
        assert_eq!(kinds, [GapKind::NoExactVersion], "{range}");
        assert_eq!(check.coverage.verified(), 0, "{range}");
        assert_eq!(
            check.results[0].latest_available.as_deref(),
            newest,
            "{range}"
        );
    }
}

/// What one version needed is cached for each repository apart, so another version of the
/// package reads neither a list too short nor one from the wrong place.
#[tokio::test]
async fn the_disk_cache_keeps_the_repositories_of_a_list_apart() {
    let net = internet().await;
    stale_copies(&net).await;
    let dir = tempfile::tempdir().unwrap();
    for (version, newest, requests) in [
        ("2.3.4", "2.3.5", 2),
        ("2.3.4", "2.3.5", 2),
        ("1.5.30-1.0.0", "1.5.30-1.0.0", 2),
        ("2.3.5", "2.3.5", 2),
    ] {
        // A new checker has only the disk to remember by.
        let checker = checker(&net, &[GOOGLE, CENTRAL], Some(dir.path()));
        let check = check(&checker, &[("ksp", version)]).await;
        assert_eq!(gaps(&check), [], "{version}");
        assert_eq!(
            check.results[0].latest_available.as_deref(),
            Some(newest),
            "{version}"
        );
        assert_eq!(
            asked(&net, "/maven2").await + asked(&net, "/dl").await,
            requests,
            "{version}"
        );
    }
}

#[tokio::test]
async fn a_name_a_private_repository_answered_never_reaches_osv() {
    let net = internet().await;
    serve(&net, "/corp", "secret", metadata(&["1.0.0", "2.0.0"])).await;
    serve(&net, CENTRAL, "junit", metadata(&["4.13.2"])).await;
    let corp = format!("{}/corp", net.uri());
    let private = corp.replace("http://", "http://ci:hunter2@");
    for order in [[private.as_str(), CENTRAL], [CENTRAL, private.as_str()]] {
        let checker = checker(&net, &order, None);
        let check = check(&checker, &[("secret", "1.0.0"), ("junit", "4.13.2")]).await;
        assert_eq!(check.coverage.verified(), 1, "{order:?}");
        let host = corp.trim_start_matches("http://").trim_end_matches("/corp");
        assert_eq!(
            gaps(&check),
            [(
                GapKind::UnidentifiedSource,
                Some("g:secret"),
                format!("comes from {host}, and advisories describe public packages").as_str()
            )],
            "{order:?}"
        );
        assert!(!format!("{check:?}").contains("hunter2"));
        // The terminal UI asks about one package at a time.
        let answer = checker
            .scan_package(Ecosystem::Jvm, "g:secret", "1.0.0")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(answer.problem.unwrap().0, GapKind::UnidentifiedSource);
        let sent = names_sent_to_osv(&net).await;
        assert!(sent.contains(&"g:junit".to_owned()), "{sent:?}");
        assert!(!sent.contains(&"g:secret".to_owned()), "{sent:?}");
    }
    // Listed first, the private repository also keeps the name from the public one.
    let to_central = net.received_requests().await.unwrap();
    let leaked = to_central
        .iter()
        .filter(|r| r.url.path() == "/maven2/g/secret/maven-metadata.xml")
        .count();
    assert_eq!(leaked, 1, "only the run that lists Central first asks it");
}

#[tokio::test]
async fn an_unresolved_name_is_not_sent_where_a_private_repository_is_listed() {
    let net = internet().await;
    serve(&net, "/corp", "failing", status(403)).await;
    serve(&net, CENTRAL, "failing", metadata(&["1.0.0"])).await;
    let corp = format!("{}/corp", net.uri());
    let checker = checker(&net, &[&corp, CENTRAL], None);
    let check = check(&checker, &[("nowhere", "1.0.0"), ("failing", "1.0.0")]).await;
    assert_eq!(check.coverage.verified(), 0);
    for (name, kind) in [
        ("g:nowhere", GapKind::NotInRegistry),
        ("g:failing", GapKind::RegistryUnavailable),
    ] {
        assert!(
            gaps(&check)
                .iter()
                .any(|g| (g.0, g.1) == (kind, Some(name))),
            "{:?}",
            gaps(&check)
        );
        let answer = checker
            .scan_package(Ecosystem::Jvm, name, "1.0.0")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(answer.problem.unwrap().0, kind);
    }
    assert_eq!(names_sent_to_osv(&net).await, Vec::<String>::new());
    assert_eq!(
        asked(&net, "/maven2/g/failing").await,
        0,
        "a failure does not send the name on to a public host"
    );
}

/// One repository stands in for Maven Central, in either spelling: an exact version is
/// looked up in advisory data, whatever its host.
#[tokio::test]
async fn one_repository_is_treated_as_it_always_was() {
    let net = internet().await;
    serve(&net, "/mirror", "x", metadata(&["1.0.0"])).await;
    let root = format!("{}/mirror", net.uri());
    let slash = format!("{root}/");
    for list in [vec![root.as_str()], vec![root.as_str(), slash.as_str()]] {
        let check = check(
            &checker(&net, &list, None),
            &[("x", "1.0.0"), ("gone", "1.0.0")],
        )
        .await;
        assert_eq!(check.coverage.verified(), 1, "{list:?}");
        assert_eq!(
            gaps(&check),
            [(
                GapKind::NotInRegistry,
                Some("g:gone"),
                "the registry has no such package"
            )]
        );
        assert!(names_sent_to_osv(&net).await.contains(&"g:x".to_owned()));
    }
}

#[tokio::test]
async fn no_repository_means_maven_central() {
    let net = internet().await;
    let none = MavenCentralFetcher::with_registries(client(&net), Vec::<String>::new());
    let default = MavenCentralFetcher::new(client(&net));
    use dependable_fetch::RegistryFetcher as _;
    assert!(none.registry_root().is_some());
    assert_eq!(none.registry_root(), default.registry_root());
}

/// The answer depends on the whole list and its order, so each list has its own entries.
#[tokio::test]
async fn the_disk_cache_keeps_different_lists_apart() {
    let net = internet().await;
    let dir = tempfile::tempdir().unwrap();
    serve(&net, "/a", "x", metadata(&["1.0.0"])).await;
    serve(&net, "/b", "x", metadata(&["1.0.0", "2.0.0"])).await;
    let (a, b) = (format!("{}/a", net.uri()), format!("{}/b", net.uri()));
    let lists: [(&[&str], &str); 5] = [
        (&[&a], "1.0.0"),
        (&[&a, &b], "1.0.0"),
        (&[&b, &a], "2.0.0"),
        (&[&b], "2.0.0"),
        (&[&a, &b, CENTRAL], "1.0.0"),
    ];
    let mut requests = 0;
    for (list, newest) in lists {
        for _ in 0..2 {
            let check = check(&checker(&net, list, Some(dir.path())), &[("x", "1.0.0")]).await;
            assert_eq!(
                check.results[0].latest_available.as_deref(),
                Some(newest),
                "{list:?}"
            );
            // Which repository answered is remembered with the answer.
            assert_eq!(check.coverage.verified(), usize::from(list.len() == 1));
        }
        requests += 1;
        assert_eq!(
            asked(&net, "/a").await + asked(&net, "/b").await,
            requests,
            "{list:?} is fetched once and then read back"
        );
    }
}

/// Google has another version of the package, and the private repository, where the search
/// stops, may be the one with this version. The name and version may then be private.
#[tokio::test]
async fn a_version_that_may_be_a_private_repositorys_is_not_sent() {
    let stated = ["5.0-corp", "5.0-SNAPSHOT"];
    let advisory = support::ranged("GHSA-f", "Maven", "g:fork", "9.0", &stated);
    let net = MockServer::start().await;
    support::mount(&net, &[advisory]).await;
    serve(&net, GOOGLE, "fork", metadata(&["1.0"])).await;
    serve(&net, "/corp", "fork", metadata(&["5.0-corp"])).await;
    let corp = format!("{}/corp", net.uri());
    let checker = checker(&net, &[GOOGLE, &corp, CENTRAL], None);
    for (version, kind) in [
        ("5.0-corp", GapKind::NotInRegistry),
        ("5.0-SNAPSHOT", GapKind::NoExactVersion),
        ("5.0.0-SNAPSHOT", GapKind::NoExactVersion),
    ] {
        let check = check(&checker, &[("fork", version)]).await;
        let kinds: Vec<_> = gaps(&check).iter().map(|g| g.0).collect();
        assert_eq!(kinds, [kind], "{version}");
        assert!(check.results[0].advisories.is_empty(), "{version}");
        assert_eq!(check.coverage.verified(), 0, "{version}");

        let answer = checker.scan_package(Ecosystem::Jvm, "g:fork", version);
        let answer = answer.await.unwrap().unwrap();
        assert_eq!(answer.problem.unwrap().0, GapKind::NotInRegistry);
        assert!(answer.advisories.is_empty(), "{version}");

        let versions = checker.fetch_versions_for(Ecosystem::Jvm, "g:fork", version);
        let versions = versions.await.unwrap();
        assert!(versions.versions.is_empty(), "{version}");
        let public = checker.has_public_page(Ecosystem::Jvm, "g:fork", None, Some(&versions));
        assert!(!public, "{version}");
    }
    assert_eq!(names_sent_to_osv(&net).await, Vec::<String>::new());
}

/// With only public repositories there is no secret to keep, so what is known is reported.
#[tokio::test]
async fn a_version_no_public_repository_has_is_still_looked_up() {
    let advisory = support::ranged("GHSA-f", "Maven", "g:fork", "9.0", &["5.0"]);
    let net = MockServer::start().await;
    support::mount(&net, &[advisory]).await;
    serve(&net, GOOGLE, "fork", metadata(&["1.0"])).await;
    let checker = checker(&net, &[GOOGLE, CENTRAL], None);
    let check = check(&checker, &[("fork", "5.0")]).await;
    assert_eq!(check.results[0].current_vulnerabilities, ["GHSA-f"]);
    assert_eq!(gaps(&check)[0].0, GapKind::NotInRegistry);
    let answer = checker.scan_package(Ecosystem::Jvm, "g:fork", "5.0").await;
    let answer = answer.unwrap().unwrap();
    assert_eq!(answer.advisories.len(), 1);
    assert_eq!(answer.problem.unwrap().0, GapKind::NotInRegistry);

    let versions = checker.fetch_versions_for(Ecosystem::Jvm, "g:fork", "5.0");
    let versions = versions.await.unwrap();
    assert!(versions.versions.is_empty());
    assert!(checker.has_public_page(Ecosystem::Jvm, "g:fork", None, Some(&versions)));
}

/// A snapshot is not exact, and is compared as it is with one repository.
#[tokio::test]
async fn a_snapshot_is_compared_as_with_one_repository() {
    for published in [&["2.0-SNAPSHOT", "2.0"][..], &["2.0"]] {
        let net = internet().await;
        serve(&net, GOOGLE, "snap", metadata(&["1.0"])).await;
        serve(&net, CENTRAL, "snap", metadata(published)).await;
        let snap = [("snap", "2.0-SNAPSHOT")];
        let one = check(&checker(&net, &[CENTRAL], None), &snap).await;
        assert_eq!(one.results[0].status, DependencyStatus::UpdateAvailable);
        assert_eq!(one.results[0].latest_available.as_deref(), Some("2.0"));
        for order in [[CENTRAL, GOOGLE], [GOOGLE, CENTRAL]] {
            let list = check(&checker(&net, &order, None), &snap).await;
            let shown = |check: &ManifestCheck| format!("{:?}", check.results);
            assert_eq!(shown(&list), shown(&one), "{order:?} {published:?}");
            assert_eq!(gaps(&list), gaps(&one), "{order:?} {published:?}");
            assert_eq!(gaps(&list)[0].0, GapKind::NoExactVersion);
        }
    }
}

/// A public repository with something newer is not where a snapshot has to come from. A
/// private one listed later may have it, so nothing about it is sent.
#[tokio::test]
async fn a_snapshot_that_may_be_a_private_repositorys_is_not_sent() {
    let versions = [
        "2.0.0-SNAPSHOT",
        "2.0-SNAPSHOT",
        "2.0.0-snapshot",
        "[2.0.0-SNAPSHOT]",
    ];
    let stated = ["2.0.0-SNAPSHOT", "2.0-SNAPSHOT", "2.0.0-snapshot", "2.1.0"];
    let advisory = support::ranged("GHSA-f", "Maven", "g:fork", "9.0", &stated);
    let net = MockServer::start().await;
    support::mount(&net, &[advisory]).await;
    serve(&net, CENTRAL, "fork", metadata(&["2.1.0"])).await;
    serve(&net, GOOGLE, "fork", metadata(&["1.0.0"])).await;
    serve(&net, "/corp", "fork", metadata(&["2.0.0-SNAPSHOT"])).await;
    let corp = format!("{}/corp", net.uri());
    for order in [
        vec![CENTRAL, &corp],
        vec![CENTRAL, GOOGLE, &corp],
        vec![GOOGLE, CENTRAL, &corp],
        vec![CENTRAL, &corp, GOOGLE],
    ] {
        let checker = checker(&net, &order, None);
        for version in versions {
            let case = format!("{version} {order:?}");
            let check = check(&checker, &[("fork", version)]).await;
            let kinds: Vec<_> = gaps(&check).iter().map(|g| g.0).collect();
            assert_eq!(kinds, [GapKind::NoExactVersion], "{case}");
            assert_eq!(check.coverage.verified(), 0, "{case}");
            let fork = &check.results[0];
            assert!(fork.advisories.is_empty(), "{case}");
            assert!(fork.current_vulnerabilities.is_empty(), "{case}");
            assert_eq!(fork.status, DependencyStatus::UpdateAvailable, "{case}");
            assert_eq!(fork.latest_available.as_deref(), Some("2.1.0"), "{case}");
            let vetted = fork.upgrade_vulnerabilities.as_ref().unwrap();
            assert!(vetted.is_empty(), "2.1.0 was not looked up: {case}");
        }
        let answer = checker
            .scan_package(Ecosystem::Jvm, "g:fork", "2.0.0-SNAPSHOT")
            .await;
        let answer = answer.unwrap().unwrap();
        assert_eq!(answer.problem.unwrap().0, GapKind::NotInRegistry);
        assert!(answer.advisories.is_empty(), "{order:?}");
    }
    assert_eq!(names_sent_to_osv(&net).await, Vec::<String>::new());
    assert_eq!(asked(&net, "/corp").await, 0);
}

/// A public repository that lists the very snapshot is its source, and one that is not
/// known to list it, because it did not answer, is not.
#[tokio::test]
async fn a_snapshot_a_public_repository_lists_is_still_looked_up() {
    let advisory = support::ranged("GHSA-f", "Maven", "g:fork", "9.0", &["2.0.0-SNAPSHOT"]);
    let snapshot = [("fork", "2.0.0-SNAPSHOT")];
    let has = || metadata(&["2.0.0-SNAPSHOT", "2.1.0"]);
    let newer = || metadata(&["2.1.0"]);
    for (first, second, private_at, sent) in [
        // The first one has it.
        (has(), status(404), 2, true),
        // The first has something newer, and the second has it.
        (newer(), has(), 2, true),
        (newer(), status(403), 2, false),
        // The private one was asked, and does not have the package.
        (newer(), status(404), 0, true),
        // It is not known what comes after a private one.
        (newer(), has(), 1, false),
    ] {
        let net = MockServer::start().await;
        support::mount(&net, std::slice::from_ref(&advisory)).await;
        serve(&net, CENTRAL, "fork", first).await;
        serve(&net, GOOGLE, "fork", second).await;
        let corp = format!("{}/corp", net.uri());
        let mut order = vec![CENTRAL, GOOGLE];
        order.insert(private_at, &corp);

        let check = check(&checker(&net, &order, None), &snapshot).await;
        let fork = &check.results[0];
        let held = !fork.current_vulnerabilities.is_empty();
        assert_eq!(held, sent, "{order:?}");
        assert_eq!(!names_sent_to_osv(&net).await.is_empty(), sent, "{order:?}");
        assert_eq!(fork.latest_available.as_deref(), Some("2.1.0"), "{order:?}");
        let kinds: Vec<_> = gaps(&check).iter().map(|g| g.0).collect();
        assert_eq!(kinds, [GapKind::NoExactVersion], "{order:?}");
        let vetted = fork.upgrade_vulnerabilities.as_ref().unwrap();
        assert_eq!(vetted.contains_key("2.1.0"), sent, "{order:?}");
    }
}

/// With only public repositories no snapshot is a secret, and no other one is asked for it.
#[tokio::test]
async fn a_snapshot_with_only_public_repositories_is_looked_up() {
    let advisory = support::ranged("GHSA-f", "Maven", "g:fork", "9.0", &["2.0.0-SNAPSHOT"]);
    let net = MockServer::start().await;
    support::mount(&net, &[advisory]).await;
    serve(&net, CENTRAL, "fork", metadata(&["2.1.0"])).await;
    let checker = checker(&net, &[CENTRAL, GOOGLE], None);
    let check = check(&checker, &[("fork", "2.0.0-SNAPSHOT")]).await;
    let fork = &check.results[0];
    assert_eq!(fork.current_vulnerabilities, ["GHSA-f"]);
    assert_eq!(fork.latest_available.as_deref(), Some("2.1.0"));
    assert_eq!(gaps(&check)[0].0, GapKind::NoExactVersion);
    assert_eq!(asked(&net, "/dl").await, 0);
}

/// A range that ends at a snapshot is not one: what the public repository has in it is
/// looked up, though a private repository is listed later.
#[tokio::test]
async fn a_range_that_ends_at_a_snapshot_is_still_looked_up() {
    let advisory = support::ranged("GHSA-f", "Maven", "g:fork", "9.0", &["1.5.0"]);
    let net = MockServer::start().await;
    support::mount(&net, &[advisory]).await;
    serve(&net, CENTRAL, "fork", metadata(&["1.5.0", "2.1.0"])).await;
    let corp = format!("{}/corp", net.uri());
    let checker = checker(&net, &[CENTRAL, &corp], None);
    let check = check(&checker, &[("fork", "[1.0,2.0-SNAPSHOT]")]).await;
    let fork = &check.results[0];
    assert_eq!(fork.latest_compatible.as_deref(), Some("1.5.0"));
    assert_eq!(fork.current_vulnerabilities, ["GHSA-f"]);
    let vetted = fork.upgrade_vulnerabilities.as_ref().unwrap();
    assert!(vetted.contains_key("2.1.0"));
    assert_eq!(gaps(&check)[0].0, GapKind::NoExactVersion);
}

/// Before anyone has answered, a name may be a private one.
#[tokio::test]
async fn a_public_page_goes_with_the_repository_that_answered() {
    let net = internet().await;
    let corp = MockServer::start().await;
    serve(&corp, &corp.uri(), "ours", metadata(&["1.0.0"])).await;
    serve(&net, CENTRAL, "theirs", metadata(&["1.0.0"])).await;
    let checker = checker(&net, &[&corp.uri(), CENTRAL], None);

    for (name, public) in [("g:ours", false), ("g:theirs", true)] {
        let page = |versions| checker.has_public_page(Ecosystem::Jvm, name, None, versions);
        assert!(!page(None), "{name}");
        let versions = checker
            .fetch_versions_for(Ecosystem::Jvm, name, "1.0.0")
            .await
            .unwrap();
        assert_eq!(page(Some(versions.as_ref())), public, "{name}");
    }
}
