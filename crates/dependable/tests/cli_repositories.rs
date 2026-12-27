//! End-to-end: `[jvm] registry` as a list.
//!
//! Hermetic. The public repositories keep their real addresses and are reached through a
//! local HTTP proxy that stands in for them and for OSV.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;

use tempfile::TempDir;

const LIST: &str = r#"["http://dl.google.com/dl/android/maven2", "http://repo1.maven.org/maven2"]"#;

/// Answer every request for one of `published`, given as `(host, path)`, with version 1.0.0,
/// every OSV query with nothing, and anything else with 404. A host named in `down` answers
/// 401. Returns the proxy's address and the requests it got.
fn internet(
    published: &'static [(&'static str, &'static str)],
    down: &'static str,
) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let address = format!("http://{}", listener.local_addr().expect("local addr"));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut request = Vec::new();
            let mut buffer = [0; 4096];
            // Read the head, then as much of the body as it announces.
            let text = loop {
                let read = stream.read(&mut buffer).unwrap_or(0);
                request.extend_from_slice(&buffer[..read]);
                let text = String::from_utf8_lossy(&request).into_owned();
                let whole = text.split_once("\r\n\r\n").is_some_and(|(head, body)| {
                    let length = head.lines().find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().ok())?
                    });
                    body.len() >= length.unwrap_or(0)
                });
                if read == 0 || whole {
                    break text;
                }
            };
            let url = text.split(' ').nth(1).unwrap_or_default().to_owned();
            let (code, body) = if url.ends_with("/v1/querybatch") {
                let queries = text.matches("\"package\"").count();
                (
                    200,
                    format!("{{\"results\":[{}]}}", vec!["{}"; queries].join(",")),
                )
            } else if !down.is_empty() && url.contains(down) {
                (401, String::new())
            } else if published
                .iter()
                .any(|(host, path)| url == format!("http://{host}/{path}/maven-metadata.xml"))
            {
                (
                    200,
                    "<metadata><versioning><versions><version>1.0.0</version></versions>\
                     </versioning></metadata>"
                        .to_owned(),
                )
            } else {
                (404, String::new())
            };
            log.lock().expect("log").push(text);
            let _ = write!(
                stream,
                "HTTP/1.1 {code} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    (address, seen)
}

const PUBLISHED: &[(&str, &str)] = &[
    (
        "dl.google.com/dl/android/maven2",
        "androidx/appcompat/appcompat",
    ),
    ("repo1.maven.org/maven2", "junit/junit"),
];

/// A catalog with one library on each repository, and the given `[jvm] registry`.
fn project(registry: &str, proxy: &str, androidx: &str) -> (TempDir, PathBuf) {
    let tmp = tempfile::Builder::new()
        .prefix("repositories")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("create the scratch directory");
    let dir = tmp.path().to_path_buf();
    fs::create_dir(dir.join(".git")).expect("mark the repository root");
    fs::create_dir(dir.join("gradle")).expect("create gradle/");
    fs::write(
        dir.join("gradle/libs.versions.toml"),
        format!(
            "[libraries]\na = {{ module = \"{androidx}\", version = \"1.0.0\" }}\n\
             j = {{ module = \"junit:junit\", version = \"1.0.0\" }}\n"
        ),
    )
    .expect("write the catalog");
    fs::write(
        dir.join(".dependable.toml"),
        format!(
            "[jvm]\nregistry = {registry}\n\n\
             [vulnerability]\nosv_batch_url = \"{proxy}/v1/querybatch\"\n"
        ),
    )
    .expect("write the config");
    (tmp, dir)
}

/// `(everything printed, exit code)`.
fn check(dir: &PathBuf, proxy: &str) -> (String, i32) {
    let output = Command::new(env!("CARGO_BIN_EXE_dependable"))
        .args(["check", "."])
        .current_dir(dir)
        .env("HOME", dir)
        .env("NO_COLOR", "1")
        .env("DEPENDABLE_NO_CACHE", "1")
        // Removed before the lowercase ones are set: Windows ignores case in these names,
        // so removing them afterwards would remove the proxy too.
        .env_remove("HTTP_PROXY")
        .env_remove("NO_PROXY")
        .env_remove("ALL_PROXY")
        .env_remove("all_proxy")
        .env("http_proxy", proxy)
        .env("no_proxy", "127.0.0.1")
        .env_remove("DEPENDABLE_FAIL_ON")
        .env_remove("DEPENDABLE_NO_VULN")
        .output()
        .expect("run dependable check");
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    (text, output.status.code().unwrap_or(-1))
}

const APPCOMPAT: &str = "androidx.appcompat:appcompat";

#[test]
fn an_android_catalog_is_verified_with_both_repositories() {
    let (proxy, seen) = internet(PUBLISHED, "");
    let (_tmp, dir) = project(LIST, &proxy, APPCOMPAT);
    let (text, code) = check(&dir, &proxy);
    // Both libraries are, and what they bring in is not.
    assert_eq!(code, 2, "{text}");
    assert!(
        text.contains("Verified 2 packages") && text.contains("NOT VERIFIED (1)"),
        "{text}"
    );
    let sent = seen.lock().unwrap().join("\n");
    assert!(sent.contains("\"androidx.appcompat:appcompat\""), "{sent}");
}

#[test]
fn a_misspelt_coordinate_is_still_a_gap() {
    let (proxy, _) = internet(PUBLISHED, "");
    let (_tmp, dir) = project(LIST, &proxy, "androidx.appcompat:apcompat");
    let (text, code) = check(&dir, &proxy);
    assert_eq!(code, 2, "{text}");
    assert!(
        text.contains(
            "androidx.appcompat:apcompat: none of the configured repositories has this package"
        ),
        "{text}"
    );
}

#[test]
fn one_repository_leaves_the_other_library_unverified() {
    let (proxy, _) = internet(PUBLISHED, "");
    let (_tmp, dir) = project("\"http://repo1.maven.org/maven2\"", &proxy, APPCOMPAT);
    let (text, code) = check(&dir, &proxy);
    assert_eq!(code, 2, "{text}");
    assert!(
        text.contains("androidx.appcompat:appcompat: the registry has no such package"),
        "{text}"
    );
}

#[test]
fn a_repository_that_refuses_is_named_and_is_not_no_such_package() {
    let (proxy, _) = internet(PUBLISHED, "dl.google.com");
    let (_tmp, dir) = project(LIST, &proxy, APPCOMPAT);
    let (text, code) = check(&dir, &proxy);
    assert_eq!(code, 2, "{text}");
    assert!(
        text.contains("dl.google.com: registry returned status 401"),
        "{text}"
    );
    assert!(!text.contains("has this package\n"), "{text}");
    assert!(!text.contains("no such package"), "{text}");
}

#[test]
fn credentials_and_private_names_stay_where_they_belong() {
    let (proxy, seen) = internet(PUBLISHED, "");
    // Refuses, so its address has a reason to be printed.
    let (nexus, _) = internet(&[], "/m/com/corp");
    let private = nexus.replace("http://", "http://ci:hunter2@");
    let list = format!("[\"{private}/m\", \"http://repo1.maven.org/maven2\"]");
    let (_tmp, dir) = project(&list, &proxy, "com.corp:secret");
    let (text, code) = check(&dir, &proxy);
    assert_eq!(code, 2, "{text}");
    assert!(!text.contains("hunter2"), "{text}");
    let host = nexus.trim_start_matches("http://");
    assert!(
        text.contains(&format!("{host}: registry returned status 401")),
        "{text}"
    );
    // Neither OSV nor Maven Central heard of it.
    let sent = seen.lock().unwrap().join("\n");
    assert!(sent.contains("junit"), "{sent}");
    assert!(!sent.contains("corp"), "{sent}");
}

#[test]
fn an_empty_list_is_an_error() {
    let (proxy, _) = internet(PUBLISHED, "");
    let (_tmp, dir) = project("[]", &proxy, APPCOMPAT);
    let (text, code) = check(&dir, &proxy);
    assert_eq!(code, 2, "{text}");
    assert!(text.contains("the list names no repository"), "{text}");
}
