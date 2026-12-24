//! A stand-in for OSV, holding whatever records a test gives it.
#![allow(dead_code)]

use serde_json::{Value, json};
use wiremock::matchers::{method, path, path_regex};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

/// One advisory record, and the versions OSV's own answer lists it for.
#[derive(Clone)]
pub struct Advisory {
    pub record: Value,
    pub stated: Vec<&'static str>,
}

/// `record`, which OSV itself reports for `stated`.
pub fn advisory(record: &str, stated: &[&'static str]) -> Advisory {
    let mut record: Value = serde_json::from_str(record).unwrap();
    if record["modified"].is_null() {
        record["modified"] = json!("2024-01-02T03:04:05.123456789Z");
    }
    Advisory {
        record,
        stated: stated.to_vec(),
    }
}

/// An advisory for `name` below `fixed`.
pub fn ranged(
    id: &str,
    ecosystem: &str,
    name: &str,
    fixed: &str,
    stated: &[&'static str],
) -> Advisory {
    advisory(
        &json!({
            "id": id,
            "affected": [{
                "package": {"name": name, "ecosystem": ecosystem},
                "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": fixed}]}]
            }]
        })
        .to_string(),
        stated,
    )
}

/// Serve `advisories`, `page` of them per answer.
pub async fn mount_paged(server: &MockServer, advisories: &[Advisory], page: usize) {
    let held = advisories.to_vec();
    Mock::given(method("POST"))
        .and(path("/v1/querybatch"))
        .respond_with(move |request: &Request| {
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            let results: Vec<Value> = body["queries"]
                .as_array()
                .unwrap()
                .iter()
                .map(|query| answer(&held, query, page))
                .collect();
            ResponseTemplate::new(200).set_body_json(json!({ "results": results }))
        })
        .mount(server)
        .await;
    let held = advisories.to_vec();
    Mock::given(method("GET"))
        .and(path_regex("^/v1/vulns/.+$"))
        .respond_with(move |request: &Request| {
            let id = request.url.path().rsplit('/').next().unwrap();
            match held.iter().find(|a| a.record["id"] == id) {
                Some(found) => ResponseTemplate::new(200).set_body_json(&found.record),
                None => ResponseTemplate::new(404),
            }
        })
        .mount(server)
        .await;
}

pub async fn mount(server: &MockServer, advisories: &[Advisory]) {
    mount_paged(server, advisories, 1000).await;
}

fn answer(held: &[Advisory], query: &Value, page: usize) -> Value {
    let matching: Vec<Value> = held
        .iter()
        .filter(|a| {
            a.record["affected"].as_array().unwrap().iter().any(|e| {
                e["package"]["name"] == query["package"]["name"]
                    && e["package"]["ecosystem"] == query["package"]["ecosystem"]
            })
        })
        .filter(|a| query["version"].is_null() || a.stated.iter().any(|v| query["version"] == *v))
        .map(|a| {
            // OSV truncates the time here to microseconds.
            let modified = a.record["modified"].as_str().unwrap();
            let short = match modified.split_once('.') {
                Some((whole, part)) => format!("{whole}.{}Z", &part[..6]),
                None => modified.to_owned(),
            };
            json!({"id": a.record["id"], "modified": short})
        })
        .collect();
    let start: usize = query["page_token"]
        .as_str()
        .map_or(0, |t| t.parse().unwrap());
    let end = (start + page).min(matching.len());
    let mut out = json!({ "vulns": matching[start..end] });
    if end < matching.len() {
        out["next_page_token"] = json!(end.to_string());
    }
    out
}

/// How many requests of each kind arrived: `(batches, records)`.
pub async fn requests(server: &MockServer) -> (usize, usize) {
    let all = server.received_requests().await.unwrap();
    let count = |prefix: &str| {
        all.iter()
            .filter(|r| r.url.path().starts_with(prefix))
            .count()
    };
    (count("/v1/querybatch"), count("/v1/vulns/"))
}
