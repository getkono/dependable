//! Every advisory OSV publishes for a version has to reach the result, whichever
//! database it came from and however many pages the answer spans.

use dependable_fetch::{Checker, DependencyStatus, ManifestKind, build_client};
use wiremock::matchers::{body_string_contains, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const MANIFEST: &str = "[dependencies]\ntime = \"0.1\"\n";
const LOCK: &str = "version = 4\n\n[[package]]\nname = \"time\"\nversion = \"0.1.45\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n";

async fn server() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/ti/me/time"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            "{\"name\":\"time\",\"vers\":\"0.1.45\",\"deps\":[],\"cksum\":\"\",\"features\":{},\"yanked\":false}\n",
        ))
        .mount(&server)
        .await;
    server
}

async fn ids(server: &MockServer) -> (DependencyStatus, Vec<String>) {
    let check = Checker::builder()
        .http_client(build_client().unwrap())
        .rust_registry(server.uri(), None)
        .osv_url(format!("{}/v1/querybatch", server.uri()))
        .build()
        .unwrap()
        .check_manifest(ManifestKind::CargoToml, MANIFEST, Some(LOCK))
        .await
        .unwrap();
    let time = &check.results[0];
    (time.status.clone(), time.current_vulnerabilities.clone())
}

#[tokio::test]
async fn an_advisory_known_only_to_github_is_reported_by_default() {
    let server = server().await;
    Mock::given(method("POST"))
        .and(path("/v1/querybatch"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(r#"{"results":[{"vulns":[{"id":"GHSA-aaaa-bbbb-cccc"}]}]}"#),
        )
        .mount(&server)
        .await;
    let (status, ids) = ids(&server).await;
    assert_eq!(status, DependencyStatus::Vulnerable);
    assert_eq!(ids, ["GHSA-aaaa-bbbb-cccc"]);
}

#[tokio::test]
async fn every_page_of_a_batch_answer_is_read() {
    let server = server().await;
    Mock::given(method("POST"))
        .and(path("/v1/querybatch"))
        .and(body_string_contains("page-two"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(r#"{"results":[{"vulns":[{"id":"RUSTSEC-0000-0002"}]}]}"#),
        )
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/querybatch"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            r#"{"results":[{"vulns":[{"id":"RUSTSEC-0000-0001"}],"next_page_token":"page-two"}]}"#,
        ))
        .mount(&server)
        .await;
    let (_, ids) = ids(&server).await;
    assert_eq!(ids, ["RUSTSEC-0000-0001", "RUSTSEC-0000-0002"]);
}
