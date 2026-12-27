//! The advisory engine against a stand-in for OSV: which advisories apply, what happens
//! when the two answers differ or one does not arrive, caching, and snapshots.

mod support;

use std::sync::Arc;
use std::time::{Duration, Instant};

use dependable_fetch::core::GapKind;
use dependable_fetch::osv::{AdvisoryCategory, CvssVersion, Severity};
use dependable_fetch::{
    Answer, Checker, Ecosystem, GoProxyFetcher, NpmFetcher, OsvClient, OsvQuery, PyPiFetcher,
    Snapshot, build_client,
};
use support::{advisory, mount, mount_paged, ranged, requests};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// A RUSTSEC-shaped record: a CVSS vector, no severity word.
const RUSTSEC: &str = r#"{
  "id": "RUSTSEC-2020-0071",
  "summary": "Potential segfault in the time crate",
  "aliases": ["CVE-2020-26235", "GHSA-wcg3-cvx6-7396"],
  "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}],
  "affected": [{
    "package": {"name": "time", "ecosystem": "crates.io"},
    "ranges": [{"type": "SEMVER", "events": [{"introduced": "0.0.0-0"}, {"fixed": "0.2.23"}]}]
  }],
  "references": [{"type": "ADVISORY", "url": "https://rustsec.org/advisories/RUSTSEC-2020-0071.html"}],
  "database_specific": {"cwe_ids": ["CWE-476"]}
}"#;

/// GitHub's record of the same thing: a severity word, no vector.
const GHSA: &str = r#"{
  "id": "GHSA-wcg3-cvx6-7396",
  "summary": "Segmentation fault in time",
  "aliases": ["CVE-2020-26235"],
  "affected": [{
    "package": {"name": "time", "ecosystem": "crates.io"},
    "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "0.2.23"}]}]
  }],
  "references": [{"type": "ADVISORY", "url": "https://github.com/advisories/GHSA-wcg3-cvx6-7396"}],
  "database_specific": {"severity": "HIGH"}
}"#;

fn client(server: &MockServer) -> OsvClient {
    OsvClient::with_url(
        build_client().unwrap(),
        format!("{}/v1/querybatch", server.uri()),
    )
}

fn query(ecosystem: Ecosystem, name: &str, version: &str) -> OsvQuery {
    OsvQuery {
        ecosystem,
        name: name.to_owned(),
        version: version.to_owned(),
    }
}

fn time() -> OsvQuery {
    query(Ecosystem::Rust, "time", "0.2.7")
}

async fn one(client: &OsvClient, query: OsvQuery) -> Answer {
    client.check(&[query]).await.unwrap().pop().unwrap()
}

fn ids(answer: &Answer) -> Vec<&str> {
    answer.advisories.iter().map(|a| a.id.as_str()).collect()
}

/// Both kinds of request wait: the backoff alone would come back after a quarter of a second.
#[tokio::test]
async fn a_rate_limited_osv_is_asked_again_no_sooner_than_it_says() {
    let server = MockServer::start().await;
    for (verb, at) in [
        ("POST", "/v1/querybatch"),
        ("GET", "/v1/vulns/RUSTSEC-2020-0071"),
    ] {
        Mock::given(method(verb))
            .and(path(at))
            .respond_with(ResponseTemplate::new(429).insert_header("retry-after", "1"))
            .up_to_n_times(1)
            .expect(1)
            .with_priority(1)
            .mount(&server)
            .await;
    }
    mount(&server, &[advisory(RUSTSEC, &["0.2.7"])]).await;
    let started = Instant::now();
    let answer = one(&client(&server), time()).await;
    assert_eq!(ids(&answer), ["RUSTSEC-2020-0071"]);
    assert!(started.elapsed() >= Duration::from_secs(2));
}

#[tokio::test]
async fn one_vulnerability_in_two_databases_is_one_finding() {
    let server = MockServer::start().await;
    mount(
        &server,
        &[advisory(GHSA, &["0.2.7"]), advisory(RUSTSEC, &["0.2.7"])],
    )
    .await;
    let answer = one(&client(&server), time()).await;
    assert_eq!(answer.problem, None);
    assert_eq!(ids(&answer), ["RUSTSEC-2020-0071"]);
    let found = &answer.advisories[0];
    assert_eq!(found.aliases, ["CVE-2020-26235", "GHSA-wcg3-cvx6-7396"]);
    assert_eq!(found.fixed_versions, ["0.2.23"]);
    assert_eq!(found.references.len(), 2);
    // GitHub calls it high and RustSec's vector scores 6.2: the worse one stands.
    assert_eq!(found.severity.band, Some(Severity::High));
}

#[tokio::test]
async fn an_unrelated_advisory_stays_its_own_finding() {
    let server = MockServer::start().await;
    let other = ranged(
        "GHSA-aaaa-bbbb-cccc",
        "crates.io",
        "time",
        "0.3.0",
        &["0.2.7"],
    );
    mount(&server, &[advisory(RUSTSEC, &["0.2.7"]), other]).await;
    let answer = one(&client(&server), time()).await;
    assert_eq!(ids(&answer), ["GHSA-aaaa-bbbb-cccc", "RUSTSEC-2020-0071"]);
    let rustsec = &answer.advisories[1];
    assert_eq!(rustsec.severity.score, Some(6.2));
    assert_eq!(rustsec.severity.cvss_version, Some(CvssVersion::V3));
}

#[tokio::test]
async fn an_unaffected_version_is_clean_and_confirmed() {
    let server = MockServer::start().await;
    mount(&server, &[advisory(RUSTSEC, &["0.2.7"])]).await;
    let answer = one(&client(&server), query(Ecosystem::Rust, "time", "0.2.23")).await;
    assert!(answer.advisories.is_empty());
    assert_eq!(answer.problem, None);
}

/// Each side can be the one that is wrong, so both are reported and neither is trusted.
#[tokio::test]
async fn a_difference_between_the_local_match_and_osv_is_a_problem() {
    for (version, stated, expected) in [
        ("0.2.7", &[][..], "OSV does not report RUSTSEC-2020-0071"),
        (
            "0.2.23",
            &["0.2.23"][..],
            "only OSV reports RUSTSEC-2020-0071",
        ),
    ] {
        let server = MockServer::start().await;
        mount(&server, &[advisory(RUSTSEC, stated)]).await;
        let answer = one(&client(&server), query(Ecosystem::Rust, "time", version)).await;
        assert_eq!(ids(&answer), ["RUSTSEC-2020-0071"], "still reported");
        let (kind, why) = answer.problem.expect("a problem");
        assert_eq!(kind, GapKind::AdvisoryDisagreement);
        assert!(why.contains(expected), "{why}");
    }
}

/// Nothing here implements Maven's version order, so OSV's own answer is used.
#[tokio::test]
async fn an_ecosystem_without_local_ordering_uses_osvs_answer() {
    let server = MockServer::start().await;
    mount(
        &server,
        &[ranged("GHSA-m", "Maven", "a:b", "2.0", &["1.0.Final"])],
    )
    .await;
    let answer = one(&client(&server), query(Ecosystem::Jvm, "a:b", "1.0.Final")).await;
    assert_eq!(ids(&answer), ["GHSA-m"]);
    assert_eq!(answer.problem, None);
}

#[tokio::test]
async fn each_kind_of_advisory_is_told_apart() {
    let record = |id: &str, extra: &str| {
        advisory(
            &format!(
                r#"{{"id":"{id}","affected":[{{"package":{{"name":"p","ecosystem":"npm"}},"versions":["1.0.0"]{extra}}}]}}"#
            ),
            &["1.0.0"],
        )
    };
    let server = MockServer::start().await;
    let informational =
        |kind: &str| format!(r#","database_specific":{{"informational":"{kind}"}}"#);
    mount(
        &server,
        &[
            record("A-1", ""),
            record("MAL-2025-1", ""),
            record("R-1", &informational("unmaintained")),
            record("R-2", &informational("unsound")),
            record("R-3", &informational("notice")),
        ],
    )
    .await;
    let answer = one(&client(&server), query(Ecosystem::Npm, "p", "1.0.0")).await;
    let kinds: Vec<(&str, AdvisoryCategory, bool)> = answer
        .advisories
        .iter()
        .map(|a| (a.id.as_str(), a.category, a.category.is_vulnerable()))
        .collect();
    assert_eq!(
        kinds,
        [
            ("A-1", AdvisoryCategory::Vulnerability, true),
            ("MAL-2025-1", AdvisoryCategory::Malicious, true),
            ("R-1", AdvisoryCategory::Unmaintained, false),
            ("R-2", AdvisoryCategory::Unsound, true),
            ("R-3", AdvisoryCategory::Notice, false),
        ]
    );
}

#[tokio::test]
async fn a_python_name_is_looked_up_under_its_normalized_spelling() {
    let server = MockServer::start().await;
    mount(
        &server,
        &[ranged("GHSA-p", "PyPI", "foo-bar", "2.0", &["1.0"])],
    )
    .await;
    let answer = one(&client(&server), query(Ecosystem::Python, "Foo_Bar", "1.0")).await;
    assert_eq!(ids(&answer), ["GHSA-p"]);
}

#[tokio::test]
async fn every_page_is_read() {
    let server = MockServer::start().await;
    let many: Vec<_> = ["GHSA-1", "GHSA-2", "GHSA-3"]
        .iter()
        .map(|id| ranged(id, "crates.io", "time", "1.0.0", &["0.2.7"]))
        .collect();
    mount_paged(&server, &many, 1).await;
    let answer = one(&client(&server), time()).await;
    assert_eq!(ids(&answer), ["GHSA-1", "GHSA-2", "GHSA-3"]);
}

async fn fails(server: &MockServer) -> String {
    let queries = [time(), query(Ecosystem::Rust, "serde", "1.0.0")];
    client(server)
        .check(&queries)
        .await
        .unwrap_err()
        .to_string()
}

/// OSV answers one result per query, in order. Fewer leaves queries unanswered, which
/// is not the same as clean.
#[tokio::test]
async fn an_incomplete_answer_is_an_error() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_string(r#"{"results":[{}]}"#))
        .mount(&server)
        .await;
    assert!(fails(&server).await.contains("1 of 4"));
}

#[tokio::test]
async fn a_record_that_does_not_arrive_or_is_not_the_one_asked_for_is_an_error() {
    let listed = r#"{"results":[{"vulns":[{"id":"X-1","modified":"2024"}]},{},{},{}]}"#;
    for (record, expected) in [
        (ResponseTemplate::new(404), "404"),
        (
            ResponseTemplate::new(200).set_body_string("{\"id\":\"X-1\""),
            "parsed",
        ),
        (ResponseTemplate::new(200).set_body_string("{}"), "parsed"),
        (
            ResponseTemplate::new(200).set_body_string("{\"id\":\"X-2\"}"),
            "X-2",
        ),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_string(listed))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .respond_with(record)
            .mount(&server)
            .await;
        let error = fails(&server).await;
        assert!(error.contains(expected), "{error}");
    }
}

/// The ID becomes part of a URL and a file name.
#[tokio::test]
async fn an_advisory_id_that_is_a_path_is_refused() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            r#"{"results":[{"vulns":[{"id":"../../x","modified":"2024"}]},{},{},{}]}"#,
        ))
        .mount(&server)
        .await;
    assert!(fails(&server).await.contains("not an advisory ID"));
}

#[tokio::test]
async fn a_transient_failure_is_retried_and_a_lasting_one_is_an_error() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(503))
        .up_to_n_times(2)
        .with_priority(1)
        .mount(&server)
        .await;
    mount(&server, &[advisory(RUSTSEC, &["0.2.7"])]).await;
    assert_eq!(one(&client(&server), time()).await.advisories.len(), 1);

    let down = MockServer::start().await;
    Mock::given(path("/v1/querybatch"))
        .respond_with(ResponseTemplate::new(503))
        .expect(4)
        .mount(&down)
        .await;
    assert!(fails(&down).await.contains("503"));
}

#[tokio::test]
async fn records_are_kept_between_runs_until_osv_says_they_changed() {
    let dir = tempfile::tempdir().unwrap();
    let run = async |server: &MockServer| {
        let client = client(server).with_disk_cache(dir.path().to_path_buf());
        let first = one(&client, time()).await;
        // Within a process nothing is asked twice.
        let before = requests(server).await;
        assert_eq!(ids(&one(&client, time()).await), ids(&first));
        assert_eq!(requests(server).await, before);
        (first, before)
    };
    let server = MockServer::start().await;
    mount(&server, &[advisory(RUSTSEC, &["0.2.7"])]).await;
    assert_eq!(run(&server).await.1, (1, 1));

    let server = MockServer::start().await;
    mount(&server, &[advisory(RUSTSEC, &["0.2.7"])]).await;
    let (answer, asked) = run(&server).await;
    // The index is always fetched, and the record comes from disk.
    assert_eq!(asked, (1, 0));
    assert_eq!(ids(&answer), ["RUSTSEC-2020-0071"]);

    let server = MockServer::start().await;
    let mut changed = advisory(RUSTSEC, &["0.2.7"]);
    changed.record["modified"] = "2025-01-01T00:00:00Z".into();
    changed.record["summary"] = "Rewritten".into();
    mount(&server, &[changed.clone()]).await;
    let (answer, asked) = run(&server).await;
    assert_eq!(asked, (1, 1));
    assert_eq!(answer.advisories[0].title(), "Rewritten");

    // A damaged file is fetched again, not believed.
    std::fs::write(dir.path().join("RUSTSEC-2020-0071.json"), "{\"id\":").unwrap();
    let server = MockServer::start().await;
    mount(&server, &[changed]).await;
    assert_eq!(run(&server).await.1, (1, 1));
}

async fn saved() -> (Answer, Snapshot) {
    let server = MockServer::start().await;
    mount(
        &server,
        &[advisory(GHSA, &["0.2.7"]), advisory(RUSTSEC, &["0.2.7"])],
    )
    .await;
    let client = client(&server);
    let queries = [time(), query(Ecosystem::Rust, "serde", "1.0.0")];
    let answer = client.check(&queries).await.unwrap().swap_remove(0);
    (answer, client.snapshot())
}

#[tokio::test]
async fn a_saved_snapshot_gives_the_same_answers_offline() {
    let (live, snapshot) = saved().await;
    let reread = Snapshot::from_json(&snapshot.to_json().unwrap()).unwrap();
    assert_eq!(reread.sha256(), snapshot.sha256());
    assert_eq!(reread.fetched_at, snapshot.fetched_at);
    let replay = OsvClient::replay(reread);
    let answer = one(&replay, time()).await;
    assert_eq!(answer.advisories, live.advisories);
    assert_eq!(answer.problem, None);
    // Another version of a covered package is matched locally.
    let fixed = one(&replay, query(Ecosystem::Rust, "time", "0.2.23")).await;
    assert!(fixed.advisories.is_empty() && fixed.problem.is_none());
    // A package it never asked about is not clean, it is unknown.
    let (kind, _) = one(&replay, query(Ecosystem::Rust, "rand", "0.8.0"))
        .await
        .problem
        .unwrap();
    assert_eq!(kind, GapKind::NotInSnapshot);
}

#[tokio::test]
async fn the_same_data_hashes_the_same_whenever_it_was_fetched() {
    let (_, mut a) = saved().await;
    let (_, b) = saved().await;
    a.fetched_at = 1;
    assert_eq!(a.sha256(), b.sha256());
    assert_eq!(a.package_count(), 2);
}

#[tokio::test]
async fn an_edited_snapshot_is_refused() {
    let json = saved().await.1.to_json().unwrap();
    for (from, to) in [
        // The advisory itself.
        ("0.2.23", "0.1.0"),
        // Which advisories were filed under the package.
        (
            "\"advisories\": [\n        \"GHSA-wcg3-cvx6-7396\",",
            "\"advisories\": [",
        ),
        // A clean package it never covered.
        ("\"serde\"", "\"rand\""),
        ("\"format\": 1", "\"format\": 2"),
    ] {
        assert!(json.contains(from), "{from} in {json}");
        let edited = json.replacen(from, to, 1);
        assert!(Snapshot::from_json(&edited).is_err(), "{from} -> {to}");
    }
}

/// The real check on the matcher: every published version of packages with long advisory
/// histories, decided locally and by OSV, must come out the same.
async fn agrees_with_osv(ecosystem: Ecosystem, names: &[&str]) {
    let http = build_client().unwrap();
    let checker = Checker::builder()
        .http_client(http.clone())
        .registry(Ecosystem::Npm, Arc::new(NpmFetcher::new(http.clone())))
        .registry(Ecosystem::Python, Arc::new(PyPiFetcher::new(http.clone())))
        .registry(Ecosystem::Go, Arc::new(GoProxyFetcher::new(http.clone())))
        .build()
        .unwrap();
    let osv = OsvClient::new(http);
    futures::future::join_all(names.iter().map(async |name| {
        let fetched = checker.fetch_versions(ecosystem, name).await.unwrap();
        let versions: Vec<&String> = fetched
            .versions
            .iter()
            .chain(fetched.withdrawn.keys())
            .collect();
        assert!(
            versions.len() > 20,
            "{name} has only {} versions",
            versions.len()
        );
        let queries: Vec<OsvQuery> = versions.iter().map(|v| query(ecosystem, name, v)).collect();
        let answers = osv.check(&queries).await.unwrap();
        assert!(
            answers.iter().any(|a| !a.advisories.is_empty()),
            "{name} has a history of advisories"
        );
        for (query, answer) in queries.iter().zip(&answers) {
            assert_eq!(answer.problem, None, "{} {}", query.name, query.version);
        }
    }))
    .await;
}

#[tokio::test]
#[ignore = "hits the network (crates.io and OSV)"]
async fn live_rust_matching_agrees_with_osv() {
    agrees_with_osv(
        Ecosystem::Rust,
        &["openssl", "tokio", "rustls", "hyper", "wasmtime"],
    )
    .await;
}

#[tokio::test]
#[ignore = "hits the network (npm and OSV)"]
async fn live_npm_matching_agrees_with_osv() {
    agrees_with_osv(
        Ecosystem::Npm,
        &["lodash", "axios", "next", "undici", "vite"],
    )
    .await;
}

#[tokio::test]
#[ignore = "hits the network (PyPI and OSV)"]
async fn live_python_matching_agrees_with_osv() {
    agrees_with_osv(
        Ecosystem::Python,
        &["django", "pillow", "urllib3", "tensorflow", "jinja2"],
    )
    .await;
}

#[tokio::test]
#[ignore = "hits the network (the Go proxy and OSV)"]
async fn live_go_matching_agrees_with_osv() {
    agrees_with_osv(
        Ecosystem::Go,
        &[
            "golang.org/x/net",
            "golang.org/x/crypto",
            "github.com/gin-gonic/gin",
        ],
    )
    .await;
}

/// A run asks once per file, and must not wait out the same dead server each time.
#[tokio::test]
async fn a_dead_server_is_not_asked_again_at_once() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&server)
        .await;
    let client = client(&server);
    assert!(client.check(&[time()]).await.is_err());
    let asked = server.received_requests().await.unwrap().len();
    let error = client.check(&[time()]).await.unwrap_err().to_string();
    assert!(error.contains("503"), "{error}");
    assert_eq!(server.received_requests().await.unwrap().len(), asked);
}
