//! End-to-end coverage for the `--fail-on` gate, driven against a throwaway HTTP
//! registry on loopback.
//!
//! Every defect these falsify shipped past a review because the suite had no way to make
//! a registry *answer*: `cli_policy.rs` and `cli_sarif.rs` stay hermetic by declaring
//! path dependencies, so no fetch is ever built and no status code is ever seen. A gate
//! that turns on the difference between "the registry said no such package", "the
//! registry did not answer", and "this run could not read the constraint" cannot be
//! tested that way at all.
//!
//! So these run the real binary against a single-shot server on `127.0.0.1:0`, in the
//! shape `cli_fix.rs` established: hermetic, no dev-dependency, and the real fetch path
//! rather than a stub of it.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use tempfile::TempDir;

/// A fresh scratch directory no other test process can pick, named after `name`.
///
/// The directory is removed when the returned guard drops, so bind it to a named
/// variable (`_tmp`, not `_`) for the length of the test.
fn workdir(name: &str) -> (TempDir, PathBuf) {
    let tmp = tempfile::Builder::new()
        .prefix(name)
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("create the scratch directory");
    let dir = tmp.path().to_path_buf();
    (tmp, dir)
}

/// One canned response: status code, `Content-Type`, body.
type Response = (u16, &'static str, String);

fn json(body: impl Into<String>) -> Response {
    (200, "application/json", body.into())
}

fn text(body: impl Into<String>) -> Response {
    (200, "text/plain", body.into())
}

fn xml(body: impl Into<String>) -> Response {
    (200, "application/xml", body.into())
}

/// A status with no body — the shape a proxy's `404`/`410` takes.
fn status(code: u16) -> Response {
    (code, "text/plain", String::new())
}

/// A single-shot registry: a path-to-response table served on loopback.
///
/// Deliberately minimal rather than a mock-server crate — `dependable` has no
/// dev-dependencies at all. Unlike the fixture in `cli_fix.rs` this one carries the
/// status code and content type per route, because the defects here are *about* status
/// codes and about documents that are not JSON. Every response closes the connection, so
/// no keep-alive state has to be modelled. An unrouted path is a plain `404`.
fn registry(routes: Vec<(String, Response)>) -> String {
    use std::io::{BufRead as _, BufReader, Read as _, Write as _};
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind a loopback port");
    let addr = listener.local_addr().expect("read the bound port");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let routes = routes.clone();
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().expect("clone the socket"));
                let mut request = String::new();
                if reader.read_line(&mut request).is_err() {
                    return;
                }
                // Drain the headers so the client is never left writing into a socket
                // nobody is reading, which some stacks report as a reset rather than as
                // the response we are about to send.
                let mut line = String::new();
                let mut length = 0usize;
                while reader.read_line(&mut line).is_ok_and(|n| n > 2) {
                    if let Some((name, value)) = line.split_once(':')
                        && name.eq_ignore_ascii_case("content-length")
                    {
                        length = value.trim().parse().unwrap_or(0);
                    }
                    line.clear();
                }
                let mut sent = vec![0; length];
                if reader.read_exact(&mut sent).is_err() {
                    return;
                }
                let path = request.split_whitespace().nth(1).unwrap_or("").to_string();
                let (code, content_type, body) = if path == OSV_BATCH_PATH {
                    advisory_batch(&String::from_utf8_lossy(&sent))
                } else if let Some(id) = path.strip_prefix("/v1/vulns/") {
                    advisory_record(id)
                } else {
                    routes
                        .iter()
                        .find(|(route, _)| *route == path)
                        .map(|(_, response)| response.clone())
                        .unwrap_or_else(|| status(404))
                };
                let reason = match code {
                    200 => "OK",
                    404 => "Not Found",
                    410 => "Gone",
                    _ => "Status",
                };
                let response = format!(
                    "HTTP/1.1 {code} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: \
                     {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            });
        }
    });
    format!("http://{addr}")
}

/// Where the fixture serves OSV's `querybatch`.
const OSV_BATCH_PATH: &str = "/v1/querybatch";

/// The record behind each ID [`advisory_batch`] answers with.
fn advisory_record(id: &str) -> Response {
    let (name, extra) = match id {
        "GHSA-deep" => ("deep", ""),
        "RUSTSEC-stale" => (
            "stale",
            r#","database_specific":{"informational":"unmaintained"}"#,
        ),
        _ => return status(404),
    };
    json(format!(
        r#"{{"id":"{id}","modified":"2024-01-01T00:00:00Z","affected":[{{"package":{{"name":"{name}","ecosystem":"npm"}},"versions":["1.0.0"]{extra}}}]}}"#
    ))
}

/// A `querybatch` answer in which only the packages named `deep` and `stale` are affected.
///
/// The scan has to actually *run* here: `--fail-on vulnerable` is unenforceable with
/// scanning off. `querybatch` promises exactly one result per query, and the client
/// rejects any other count.
fn advisory_batch(request: &str) -> Response {
    let request: serde_json::Value = serde_json::from_str(request).expect("a JSON query");
    let answers: Vec<&str> = request["queries"]
        .as_array()
        .expect("a list of queries")
        .iter()
        .map(|query| match query["package"]["name"].as_str() {
            Some("deep") => r#"{"vulns":[{"id":"GHSA-deep","modified":"2024-01-01T00:00:00Z"}]}"#,
            Some("stale") => {
                r#"{"vulns":[{"id":"RUSTSEC-stale","modified":"2024-01-01T00:00:00Z"}]}"#
            }
            _ => "{}",
        })
        .collect();
    json(format!("{{\"results\":[{}]}}", answers.join(",")))
}

/// An npm abbreviated packument: the version keys and the `latest` dist-tag are all the
/// version checker reads.
fn packument(name: &str, versions: &[&str], latest: &str) -> Response {
    let entries: Vec<String> = versions
        .iter()
        .map(|v| format!("\"{v}\":{{\"name\":\"{name}\",\"version\":\"{v}\"}}"))
        .collect();
    json(format!(
        "{{\"name\":\"{name}\",\"dist-tags\":{{\"latest\":\"{latest}\"}},\"versions\":{{{}}}}}",
        entries.join(",")
    ))
}

/// Point every ecosystem fetcher at `base` and switch OSV off, so a run touches nothing
/// but the loopback registry.
fn write_config(dir: &Path, base: &str) -> PathBuf {
    let config = dir.join(".dependable.toml");
    fs::write(
        &config,
        format!(
            "[npm]\nregistry = \"{base}\"\n\n[python]\nregistry = \"{base}/pypi\"\n\n\
             [go]\nregistry = \"{base}\"\n\n[jvm]\nregistry = \"{base}\"\n\n\
             [dart]\nregistry = \"{base}\"\n\n\
             [csharp]\nregistry = \"{base}\"\n\n\
             [vulnerability]\nenabled = true\nosv_batch_url = \"{base}{OSV_BATCH_PATH}\"\n"
        ),
    )
    .unwrap();
    config
}

/// Point npm at one base and Go at another, so a run reaches two registries that can
/// fail independently. The single-base [`write_config`] cannot express that, and it is
/// exactly the shape #112 is about.
///
/// Scanning stays on and points at the npm base, exactly as [`write_config`] does:
/// `--fail-on vulnerable` with scanning switched off is a refused configuration, not a
/// registry failure, and it is the *registry* that has to decline here. Every
/// [`registry`] serves [`OSV_BATCH_PATH`] itself, so the route is there and cannot
/// collide with a package path.
fn write_split_config(dir: &Path, npm: &str, go: &str) -> PathBuf {
    let config = dir.join(".dependable.toml");
    fs::write(
        &config,
        format!(
            "[npm]\nregistry = \"{npm}\"\n\n[go]\nregistry = \"{go}\"\n\n\
             [vulnerability]\nenabled = true\nosv_batch_url = \"{npm}{OSV_BATCH_PATH}\"\n"
        ),
    )
    .unwrap();
    config
}

fn check(dir: &Path, config: &Path, args: &[&str]) -> Output {
    run("check", dir, config, args)
}

fn run(subcommand: &str, dir: &Path, config: &Path, args: &[&str]) -> Output {
    command(subcommand, dir, config, args).output().unwrap()
}

/// What `check` writes to the job summary and to stderr with annotations on.
fn check_in_a_job(dir: &Path, config: &Path, args: &[&str]) -> (String, String) {
    let summary = dir.join("summary.md");
    let args = [&["--annotations", "always"], args].concat();
    let output = command("check", dir, config, &args)
        .env("GITHUB_STEP_SUMMARY", &summary)
        .output()
        .unwrap();
    let markdown = fs::read_to_string(&summary).unwrap();
    fs::remove_file(&summary).unwrap();
    (markdown, outcome(&output).1)
}

fn command(subcommand: &str, dir: &Path, config: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_dependable"));
    command
        .arg(subcommand)
        .arg(dir)
        .arg("--config")
        .arg(config)
        .args(args);
    command.env("DEPENDABLE_NO_CACHE", "1");
    command.env_remove("DEPENDABLE_FAIL_ON");
    command.env_remove("DEPENDABLE_NO_VULN");
    // On a runner these add an annotation that repeats each gap on stderr.
    command.env_remove("GITHUB_ACTIONS");
    command.env_remove("GITHUB_WORKSPACE");
    command.env_remove("GITHUB_STEP_SUMMARY");
    // A user `.npmrc` would override the configured registry and send the run at the
    // real npm.
    command.env("HOME", dir);
    command.current_dir(dir);
    command
}

/// `(stdout, stderr, exit code)`.
fn outcome(output: &Output) -> (String, String, i32) {
    (
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
        output.status.code().unwrap_or(-1),
    )
}

// ---------------------------------------------------------------------------
// A registry that answers "no such module" with `410 Gone`
// ---------------------------------------------------------------------------

/// The Go module proxy protocol names **both** `404` and `410` as the not-found
/// responses, and `410 Gone` is `proxy.golang.org`'s answer for a module it will not
/// serve. Reading it as a transport failure marked the whole registry unreachable, which
/// blames an outage for what is one private module.
#[test]
fn a_go_module_the_proxy_answers_410_for_is_named_and_the_proxy_is_not_blamed() {
    let (_tmp, dir) = workdir("gate_go_gone");
    let base = registry(vec![
        ("/github.com/acme/private/@v/list".to_string(), status(410)),
        ("/github.com/acme/private/@latest".to_string(), status(410)),
        (
            "/github.com/stretchr/testify/@v/list".to_string(),
            text("v1.8.0\nv1.9.0\n"),
        ),
    ]);
    let config = write_config(&dir, &base);
    fs::write(
        dir.join("go.mod"),
        "module example.com/app\n\ngo 1.22\n\nrequire (\n\tgithub.com/acme/private v0.1.0\n\t\
         github.com/stretchr/testify v1.8.0\n)\n",
    )
    .unwrap();

    let output = check(&dir, &config, &["--fail-on", "vulnerable"]);
    let (stdout, stderr, code) = outcome(&output);

    assert_eq!(code, 2, "stdout: {stdout}\nstderr: {stderr}");
    assert!(
        stdout.contains("package `github.com/acme/private` not found"),
        "a 410 was not read as an absent module:\n{stdout}"
    );
    assert!(
        !stderr.contains("did not answer"),
        "one private module marked the whole registry unreachable:\n{stderr}"
    );
    assert!(
        stderr.contains("github.com/acme/private: the registry has no such package"),
        "stderr: {stderr}"
    );
    // The module that *did* resolve is still evaluated.
    assert!(stdout.contains("update available"), "stdout: {stdout}");
}

// ---------------------------------------------------------------------------
// "No such package" and "could not be read" are different gaps
// ---------------------------------------------------------------------------

/// An unparseable constraint never reaches a registry, so nothing is established about
/// the dependency, and the message must not claim the registry had no such package.
#[test]
fn an_unreadable_constraint_still_refuses_to_certify_the_build() {
    let (_tmp, dir) = workdir("gate_unreadable_constraint");
    let base = registry(vec![
        (
            "/lodash".to_string(),
            packument("lodash", &["4.17.20", "4.17.21"], "4.17.21"),
        ),
        (
            "/express".to_string(),
            packument("express", &["4.19.2"], "4.19.2"),
        ),
    ]);
    let config = write_config(&dir, &base);
    fs::write(
        dir.join("package.json"),
        "{\"name\":\"app\",\"dependencies\":{\"lodash\":\"^^^bogus\",\"express\":\"^4.19.0\"}}\n",
    )
    .unwrap();

    let output = check(&dir, &config, &["--fail-on", "vulnerable"]);
    let (stdout, stderr, code) = outcome(&output);

    assert_eq!(code, 2, "stdout: {stdout}\nstderr: {stderr}");
    assert!(
        stderr.contains("NOT VERIFIED") && stderr.contains("lodash"),
        "stderr: {stderr}"
    );
    assert!(
        !stderr.contains("the registry has no such package"),
        "the note blamed a registry that was never asked:\n{stderr}"
    );
}

/// A private or internal package is a permanent fact about one dependency. It was not
/// verified, so it fails until it is acknowledged by name.
#[test]
fn a_package_the_registry_does_not_have_is_named_even_under_quiet() {
    let (_tmp, dir) = workdir("gate_404_carve_out");
    let base = registry(vec![(
        "/express".to_string(),
        packument("express", &["4.19.2"], "4.19.2"),
    )]);
    let config = write_config(&dir, &base);
    fs::write(
        dir.join("package.json"),
        "{\"name\":\"app\",\"dependencies\":{\"@acme/internal\":\"^1.0.0\",\"express\":\
         \"^4.19.0\"}}\n",
    )
    .unwrap();

    let output = check(&dir, &config, &["--fail-on", "vulnerable"]);
    let (stdout, stderr, code) = outcome(&output);

    assert_eq!(code, 2, "stdout: {stdout}\nstderr: {stderr}");
    assert!(
        stderr.contains("@acme/internal: the registry has no such package"),
        "stderr: {stderr}"
    );
    // `--quiet` still prints it: it is why the run fails.
    let quiet = check(&dir, &config, &["--fail-on", "vulnerable", "-q"]);
    let (_, quiet_stderr, quiet_code) = outcome(&quiet);
    assert_eq!(quiet_code, 2);
    assert!(
        quiet_stderr.contains("the registry has no such package"),
        "`-q` hid the reason: {quiet_stderr}"
    );
}

// ---------------------------------------------------------------------------
// A `>` inside an override key's range
// ---------------------------------------------------------------------------

/// pnpm and Yarn both allow a range in an override key, and a range contains `>`.
/// Splitting on every `>` cut each key inside its own range, so the run asked the
/// registry for `=1.0.0`, `=1`, `1.0.0` and `b` — and, with a 404 no longer failing the
/// gate, said nothing about it.
#[test]
fn an_override_key_carrying_a_range_is_checked_as_its_own_package() {
    let (_tmp, dir) = workdir("gate_override_range");
    let base = registry(vec![
        (
            "/lodash".to_string(),
            packument("lodash", &["4.17.21"], "4.17.21"),
        ),
        ("/bar".to_string(), packument("bar", &["2.0.0"], "2.0.0")),
        ("/foo".to_string(), packument("foo", &["1.0.0"], "1.0.0")),
        ("/a".to_string(), packument("a", &["1.0.0"], "1.0.0")),
    ]);
    let config = write_config(&dir, &base);
    fs::write(
        dir.join("package.json"),
        "{\"name\":\"app\",\"overrides\":{\"lodash@>=1.0.0\":\"4.17.21\",\"foo>bar@>=1\":\
         \"2.0.0\",\"foo@>1.0.0\":\"1.0.0\",\"a@>b\":\"1.0.0\",\"quux@1>bar@^2.1.0\":\"2.0.0\"}}\n",
    )
    .unwrap();

    let output = check(&dir, &config, &["--fail-on", "vulnerable"]);
    let (stdout, stderr, code) = outcome(&output);

    assert_eq!(code, 0, "stdout: {stdout}\nstderr: {stderr}");
    for fragment in ["=1.0.0", "not found"] {
        assert!(
            !stdout.contains(fragment),
            "a range fragment was read as a package name:\n{stdout}"
        );
    }
    assert!(
        stdout.contains("lodash") && stdout.contains("bar") && stdout.contains("foo"),
        "stdout: {stdout}"
    );
    assert!(stdout.contains("5 up to date"), "stdout: {stdout}");
}

// ---------------------------------------------------------------------------
// Poetry's `"*"`
// ---------------------------------------------------------------------------

/// `*` is PEP 440's and Poetry's explicit "any version", and the most common way to
/// write an unpinned dependency. It translated to the empty string, which the
/// failed-translation heuristic then read as a constraint nobody could parse — so every
/// Poetry project with an unpinned dependency was excluded from `--fail-on outdated` and
/// failed `--fail-on any`.
#[test]
fn a_poetry_wildcard_resolves_instead_of_going_undetermined() {
    let (_tmp, dir) = workdir("gate_poetry_wildcard");
    let base = registry(vec![(
        "/pypi/requests/json".to_string(),
        json("{\"releases\":{\"2.31.0\":[],\"2.32.3\":[]}}"),
    )]);
    let config = write_config(&dir, &base);
    fs::write(
        dir.join("pyproject.toml"),
        "[tool.poetry.dependencies]\nrequests = \"*\"\n",
    )
    .unwrap();

    let output = check(&dir, &config, &["--fail-on", "any"]);
    let (stdout, stderr, code) = outcome(&output);

    assert_eq!(code, 2, "stdout: {stdout}\nstderr: {stderr}");
    assert!(
        stdout.contains("up to date") && !stdout.contains("undetermined"),
        "stdout: {stdout}"
    );
}

// ---------------------------------------------------------------------------
// `Undetermined` says so
// ---------------------------------------------------------------------------

/// A constraint that names nothing leaves a dependency unverified, and it is named.
#[test]
fn a_dependency_whose_version_could_not_be_read_is_noted() {
    let (_tmp, dir) = workdir("gate_undetermined_note");
    let base = registry(vec![(
        "/express".to_string(),
        packument("express", &["4.19.2"], "4.19.2"),
    )]);
    let config = write_config(&dir, &base);
    fs::write(
        dir.join("package.json"),
        "{\"name\":\"app\",\"dependencies\":{\"express\":\"^4.19.0\"},\"overrides\":\
         {\"lodash\":\"$nope\",\"minimist\":\"$\"}}\n",
    )
    .unwrap();

    let output = check(&dir, &config, &["--fail-on", "outdated"]);
    let (stdout, stderr, code) = outcome(&output);

    assert_eq!(code, 2, "stdout: {stdout}\nstderr: {stderr}");
    // `"$"` names nothing, and used to reach the checker as a literal constraint and
    // hard-fail on the `$`.
    assert!(
        !stdout.contains("unparseable constraint"),
        "a dangling reference was read as a constraint:\n{stdout}"
    );
    assert!(stdout.contains("2 undetermined"), "stdout: {stdout}");
    assert!(
        stderr.contains("express: `^4.19.0` is not an exact version")
            && stderr.contains("lodash, minimist (2 packages): states no version"),
        "stderr: {stderr}"
    );
}

/// A Swift pin is `Undetermined` because SwiftPM has no registry to compare it against,
/// not because its version went unread: `Package.resolved` states the version, and the
/// vulnerability scan is keyed by it. Counting those pins in the undetermined note told a
/// passing `--fail-on outdated` that versions it had read "could not" be read.
#[test]
fn a_registryless_pin_is_not_noted_as_an_unread_version() {
    let (_tmp, dir) = workdir("gate_swift_undetermined_note");
    let base = registry(Vec::new());
    let config = write_config(&dir, &base);
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sample-swift");
    for file in ["Package.swift", "Package.resolved"] {
        fs::copy(fixture.join(file), dir.join(file)).expect("copy the Swift fixture");
    }

    let output = check(&dir, &config, &["--fail-on", "outdated"]);
    let (stdout, stderr, code) = outcome(&output);

    // One pin is a branch and has no version; that one, and only that one, is a gap.
    assert_eq!(code, 2, "stdout: {stdout}\nstderr: {stderr}");
    assert!(stdout.contains("undetermined"), "stdout: {stdout}");
    assert!(
        stderr.contains("NOT VERIFIED (1):") && stderr.contains("swift-experimental"),
        "stderr: {stderr}"
    );
    // What the note was standing in for is still said, by the manifest-level warning.
    assert!(
        stderr.contains("Swift publishes no package registry"),
        "stderr: {stderr}"
    );
}

// ---------------------------------------------------------------------------
// A 200 that lists no versions
// ---------------------------------------------------------------------------

/// A `maven-metadata.xml` that parses but names no version is not an authoritative "this
/// artifact does not exist" — a Nexus or Artifactory group repository whose upstream
/// proxy is down serves exactly such a locally-merged document. Reporting it as a 404
/// exempted it from the gate, certifying a build against a dependency nothing was ever
/// known about.
#[test]
fn a_metadata_document_listing_no_versions_is_not_exempt_from_the_gate() {
    let (_tmp, dir) = workdir("gate_empty_metadata");
    let base = registry(vec![(
        "/com/acme/thing/maven-metadata.xml".to_string(),
        xml(
            "<metadata><groupId>com.acme</groupId><artifactId>thing</artifactId><versioning>\
             <versions></versions></versioning></metadata>",
        ),
    )]);
    let config = write_config(&dir, &base);
    fs::create_dir_all(dir.join("gradle")).unwrap();
    fs::write(
        dir.join("gradle/libs.versions.toml"),
        "[libraries]\nthing = { module = \"com.acme:thing\", version = \"1.0.0\" }\n",
    )
    .unwrap();

    let output = check(&dir, &config, &["--fail-on", "vulnerable"]);
    let (stdout, stderr, code) = outcome(&output);

    assert_eq!(code, 2, "stdout: {stdout}\nstderr: {stderr}");
    assert!(stderr.contains(": the JVM ("), "stderr: {stderr}");
    assert!(
        stderr.contains(") registry did not answer"),
        "the refusal did not name the registry it could not read:\nstderr: {stderr}"
    );
    assert!(
        !stderr.contains("the registry has no such package"),
        "an answered-but-empty document was reported as a 404:\n{stderr}"
    );
}

// ---------------------------------------------------------------------------
// What a Gradle catalog leaves out
// ---------------------------------------------------------------------------

/// Check a catalog of `entries` below `com.acme:thing` 1.0.0, which is up to date.
fn check_catalog(name: &str, entries: &str, args: &[&str]) -> (String, String, i32) {
    run_catalog("check", name, entries, args)
}

/// Run `subcommand` on the catalog [`check_catalog`] describes.
fn run_catalog(
    subcommand: &str,
    name: &str,
    entries: &str,
    args: &[&str],
) -> (String, String, i32) {
    let (_tmp, dir) = workdir(name);
    let base = registry(vec![(
        "/com/acme/thing/maven-metadata.xml".to_string(),
        xml(
            "<metadata><groupId>com.acme</groupId><artifactId>thing</artifactId><versioning>\
             <versions><version>1.0.0</version></versions></versioning></metadata>",
        ),
    )]);
    let config = write_config(&dir, &base);
    fs::create_dir_all(dir.join("gradle")).unwrap();
    fs::write(
        dir.join("gradle/libs.versions.toml"),
        format!(
            "[versions]\nthing = \"1.0.0\"\n[libraries]\n\
             thing = {{ module = \"com.acme:thing\", version.ref = \"thing\" }}\n{entries}"
        ),
    )
    .unwrap();
    outcome(&run(subcommand, &dir, &config, args))
}

const UNCHECKED_ENTRIES: &str = "managed = { module = \"com.acme:managed\" }\n\
     typo = { module = \"com.acme:typo\", version.ref = \"nope\" }\n\
     [plugins]\nbuild = { id = \"com.acme.build\", version = \"2.0.0\" }\n";

/// These were dropped by the parser, so the run said nothing of them and exited 0.
#[test]
fn a_catalog_entry_that_was_not_checked_is_a_gap() {
    let (stdout, stderr, code) = check_catalog("gate_catalog_gaps", UNCHECKED_ENTRIES, &[]);
    assert_eq!(code, 2, "stdout: {stdout}\nstderr: {stderr}");
    // Three entries, each reported once, and what the libraries bring in.
    assert!(stderr.contains("NOT VERIFIED (4):"), "stderr: {stderr}");
    for (name, why) in [
        ("com.acme:managed", "platform (BOM)"),
        ("com.acme:typo", "`nope`"),
        ("com.acme.build", "Gradle plugin"),
    ] {
        assert!(
            stderr
                .lines()
                .any(|line| line.contains(name) && line.contains(why)),
            "{name}: {stderr}"
        );
    }
}

/// The gap line stops at eight names, and each plugin is acknowledged by its own.
#[test]
fn every_catalog_plugin_is_named_however_many_there_are() {
    let ids: Vec<String> = (1..=12).map(|n| format!("com.acme.plugin{n:02}")).collect();
    let mut entries = "[plugins]\n".to_owned();
    for (n, id) in ids.iter().enumerate() {
        entries.push_str(&format!("p{n} = {{ id = \"{id}\", version = \"1.0\" }}\n"));
    }
    let (stdout, stderr, code) = check_catalog("gate_catalog_plugins", &entries, &[]);
    assert_eq!(code, 2, "stdout: {stdout}\nstderr: {stderr}");
    assert!(stderr.contains("and 4 more"), "stderr: {stderr}");
    assert!(
        stderr
            .lines()
            .any(|line| line.contains("Gradle plugins") && ids.iter().all(|id| line.contains(id))),
        "stderr: {stderr}"
    );
}

const NAMELESS_LIBRARY: &str = "nameless = { version = \"1.0\" }\n";

/// An entry that names no package is a gap in reading the file, so it stands whether or
/// not the scan runs.
#[test]
fn a_catalog_library_that_names_no_package_is_a_gap_with_or_without_the_scan() {
    // The scan adds what the catalog's libraries bring in.
    for (args, count) in [(&[][..], 2), (&["--no-vuln", "--fail-on", "outdated"], 1)] {
        let (stdout, stderr, code) = check_catalog("gate_catalog_nameless", NAMELESS_LIBRARY, args);
        assert_eq!(code, 2, "{args:?} stdout: {stdout}\nstderr: {stderr}");
        assert!(
            stderr.contains(&format!("NOT VERIFIED ({count}):"))
                && stderr.contains("nameless: is a library entry that does not name"),
            "{args:?} stderr: {stderr}"
        );
    }
}

/// `fix` could not look the entry up either, and its error says which entry it was.
#[test]
fn fix_names_the_catalog_library_it_could_not_read() {
    let (stdout, stderr, code) = run_catalog("fix", "fix_catalog_nameless", NAMELESS_LIBRARY, &[]);
    assert_eq!(code, 2, "stdout: {stdout}\nstderr: {stderr}");
    assert!(
        stderr.lines().any(|line| line.starts_with("error: ")
            && line.contains("libs.versions.toml: nameless: is a library entry")),
        "stderr: {stderr}"
    );
}

/// Check `files`, then again with every gap of `path`, or of one `package` in it,
/// acknowledged. Each registry has version 1.0.0 of `thing`, and no advisory.
fn check_and_acknowledge(
    files: &[(&str, &str)],
    path: &str,
    package: Option<&str>,
) -> [(String, String, i32); 2] {
    let (_tmp, dir) = workdir("gate_unlisted");
    let maven = "<metadata><versioning><versions><version>1.0.0</version></versions>\
                 </versioning></metadata>";
    let nuget = r#"{"items":[{"items":[{"catalogEntry":{"version":"1.0.0","listed":true}}]}]}"#;
    let base = registry(vec![
        (
            "/v3/registration5-gz-semver2/thing/index.json".to_owned(),
            json(nuget),
        ),
        ("/com/acme/thing/maven-metadata.xml".to_owned(), xml(maven)),
        ("/thing".to_owned(), packument("thing", &["1.0.0"], "1.0.0")),
        (
            "/pypi/thing/json".to_owned(),
            json(r#"{"releases":{"1.0.0":[{"yanked":false}]}}"#),
        ),
    ]);
    let config = write_config(&dir, &base);
    fs::create_dir(dir.join(".git")).unwrap();
    for (name, content) in files {
        let file = dir.join(name);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, content).unwrap();
    }
    let before = outcome(&check(&dir, &config, &[]));
    let mut settings = fs::read_to_string(&config).unwrap();
    settings.push_str(&format!(
        "\n[[acknowledge]]\npath = \"{path}\"\nreason = \"known\"\n"
    ));
    if let Some(package) = package {
        settings.push_str(&format!("package = \"{package}\"\n"));
    }
    fs::write(&config, settings).unwrap();
    [before, outcome(&check(&dir, &config, &[]))]
}

const POM: &str = "<project><dependencies><dependency><groupId>com.acme</groupId>\
                   <artifactId>thing</artifactId><version>1.0.0</version></dependency>\
                   </dependencies></project>";

/// Every version is exact and verified, and what the packages bring in never was. These
/// runs exited 0.
#[test]
fn an_exact_manifest_without_a_transitive_list_has_one_gap() {
    for (path, content) in [
        (
            "App.csproj",
            r#"<Project><PackageReference Include="thing" Version="1.0.0" /></Project>"#,
        ),
        ("pom.xml", POM),
        (
            "gradle/libs.versions.toml",
            "[libraries]\nthing = \"com.acme:thing:1.0.0\"\n",
        ),
        ("deno.json", r#"{"imports":{"thing":"npm:thing@1.0.0"}}"#),
        ("requirements.txt", "thing==1.0.0\n"),
    ] {
        let [(stdout, stderr, code), after] = check_and_acknowledge(&[(path, content)], path, None);
        assert_eq!(code, 2, "{path} {stdout}{stderr}");
        assert!(stdout.contains("Verified 1 package"), "{path} {stdout}");
        assert!(stderr.contains("NOT VERIFIED (1):"), "{path} {stderr}");
        assert!(stderr.contains("bring in"), "{path} {stderr}");
        assert_eq!(after.2, 0, "{path} {}{}", after.0, after.1);
    }
}

/// A `<parent>` supplies these versions. The line blamed a lockfile, which Maven has not.
#[test]
fn packages_with_one_reason_share_a_line_that_gives_it() {
    let entry = |name: &str| {
        format!(
            "<dependency><groupId>com.acme</groupId><artifactId>{name}</artifactId></dependency>"
        )
    };
    let pom = format!(
        "<project><dependencies>{}{}</dependencies></project>",
        entry("one"),
        entry("two")
    );
    let [(stdout, stderr, code), _] = check_and_acknowledge(&[("pom.xml", &pom)], "pom.xml", None);
    assert_eq!(code, 2, "{stdout}{stderr}");
    assert!(
        stderr.contains("pom.xml: com.acme:one, com.acme:two (2 packages): states no version"),
        "{stderr}"
    );
    assert!(!stderr.contains("no lockfile resolves"), "{stderr}");
}

/// Nothing is installed by a manifest that declares nothing, or only versions.
#[test]
fn a_manifest_that_installs_nothing_has_no_gap() {
    for (path, content) in [
        ("App.csproj", "<Project />"),
        (
            "Directory.Packages.props",
            r#"<Project><PackageVersion Include="thing" Version="1.0.0" /></Project>"#,
        ),
        ("Directory.Build.props", "<Project />"),
        ("pom.xml", "<project />"),
        ("deno.json", r#"{"imports":{"a":"./a.ts","fs":"node:fs"}}"#),
        ("requirements.txt", "# none\n"),
    ] {
        let [(stdout, stderr, code), _] = check_and_acknowledge(&[(path, content)], path, None);
        assert_eq!(code, 0, "{path} {stdout}{stderr}");
        assert!(!stderr.contains("NOT VERIFIED"), "{path} {stderr}");
    }
}

/// What each parser used to drop, with the name its gap has to be acknowledged by.
#[test]
fn an_entry_that_is_not_checked_is_a_gap_naming_it() {
    let profile = format!(
        "<project><profiles><profile>{}</profile></profiles></project>",
        POM.trim_start_matches("<project>")
            .trim_end_matches("</project>")
    );
    let plugin = "<project><build><plugins><plugin><artifactId>shade</artifactId></plugin>\
                  </plugins></build></project>";
    for (path, content, package) in [
        ("pom.xml", profile.as_str(), Some("com.acme:thing")),
        ("pom.xml", plugin, Some("org.apache.maven.plugins:shade")),
        ("deno.json", r#"{"importMap":"./map.json"}"#, None),
        ("packages.config", "<packages />", None),
        ("packages.lock.json", "{}", None),
    ] {
        let [(stdout, stderr, code), after] =
            check_and_acknowledge(&[(path, content)], path, package);
        assert_eq!(code, 2, "{content} {stdout}{stderr}");
        assert!(stderr.contains("NOT VERIFIED (1):"), "{content} {stderr}");
        assert!(
            stderr.contains(package.unwrap_or(path)),
            "{content} {stderr}"
        );
        assert_eq!(after.2, 0, "{content} {}{}", after.0, after.1);
    }
    let url = r#"{"imports":{"lodash":"https://esm.sh/lodash@4.17.15"}}"#;
    let [(_, stderr, code), _] = check_and_acknowledge(&[("deno.json", url)], "deno.json", None);
    assert_eq!(code, 2, "{stderr}");
    assert!(stderr.contains("lodash"), "{stderr}");
}

#[test]
fn a_catalog_that_states_every_version_leaves_only_what_it_cannot_list() {
    let (stdout, stderr, code) = check_catalog("gate_catalog_complete", "", &[]);
    assert_eq!(code, 2, "stdout: {stdout}\nstderr: {stderr}");
    assert!(stderr.contains("NOT VERIFIED (1):"), "stderr: {stderr}");
}

/// Without the scan there is nothing these entries were left out of.
#[test]
fn a_catalog_entry_is_not_a_gap_when_scanning_is_off() {
    let (stdout, stderr, code) = check_catalog(
        "gate_catalog_no_scan",
        UNCHECKED_ENTRIES,
        &["--no-vuln", "--fail-on", "outdated"],
    );
    assert_eq!(code, 0, "stdout: {stdout}\nstderr: {stderr}");
    assert!(!stderr.contains("NOT VERIFIED"), "stderr: {stderr}");
}

// ---------------------------------------------------------------------------
// The ranges npm, Composer and Dart document
// ---------------------------------------------------------------------------

/// A union, a space-separated range, a hyphen range and a stability flag are ordinary,
/// valid declarations. Every one of them reached `VersionReq::parse` verbatim, failed,
/// and was recorded as a dependency the run could not evaluate — and the new
/// `unevaluated` gate turns a single one of those into exit 2 for the whole repository,
/// under the `fail-on: vulnerable` the shipped Action defaults to. On `master` the same
/// manifest exited 0.
#[test]
fn the_ordinary_npm_ranges_are_evaluated() {
    let (_tmp, dir) = workdir("gate_npm_range_dialects");
    let base = registry(vec![
        (
            "/react".to_string(),
            packument("react", &["16.8.0", "16.14.0", "18.3.1"], "18.3.1"),
        ),
        (
            "/lodash".to_string(),
            packument("lodash", &["4.17.20", "4.17.21"], "4.17.21"),
        ),
        (
            "/express".to_string(),
            packument("express", &["4.18.2", "4.19.2"], "4.19.2"),
        ),
        (
            "/symfony".to_string(),
            packument("symfony", &["6.4.0"], "6.4.0"),
        ),
    ]);
    let config = write_config(&dir, &base);
    fs::write(
        dir.join("package.json"),
        "{\"name\":\"app\",\"dependencies\":{\"react\":\"^15.0.0 || ^16.0.0\",\"lodash\":\
         \">=4.17.20 <5.0.0\",\"express\":\"4.18.2 - 4.19.2\",\"symfony\":\"6.4.*\"}}\n",
    )
    .unwrap();

    let output = check(&dir, &config, &["--fail-on", "vulnerable"]);
    let (stdout, stderr, code) = outcome(&output);

    assert_eq!(code, 2, "stdout: {stdout}\nstderr: {stderr}");
    assert!(
        !stderr.contains("could not be evaluated"),
        "a documented range was read as unevaluable:\n{stderr}"
    );
    assert!(
        !stdout.contains("unparseable constraint") && !stdout.contains("undetermined"),
        "stdout: {stdout}"
    );
    // All four are real evaluations. The union resolves to its highest branch, so
    // `react`'s newest admissible release is 16.14.0 and the 18.3.1 outside it is an
    // available update; the other three are already at the newest release they admit.
    assert!(stdout.contains("Totals: 3 up to date"), "stdout: {stdout}");
    assert!(
        stdout.contains("^15.0.0 || ^16.0.0") && stdout.contains("update available"),
        "stdout: {stdout}"
    );
}

/// Dart spells "no constraint" as `any`, and `pubspec.yaml` carries an explicit clause to
/// accept it — so the tool read a value in one module and hard-failed the whole run on it
/// in another.
#[test]
fn a_dart_any_constraint_is_read_as_no_constraint() {
    let (_tmp, dir) = workdir("gate_dart_any");
    let base = registry(vec![(
        "/api/packages/meta".to_string(),
        json("{\"versions\":[{\"version\":\"1.15.0\"},{\"version\":\"1.16.0\"}]}"),
    )]);
    let config = write_config(&dir, &base);
    fs::write(
        dir.join("pubspec.yaml"),
        "name: my_app\ndependencies:\n  meta: any\n",
    )
    .unwrap();

    let output = check(&dir, &config, &["--fail-on", "vulnerable"]);
    let (stdout, stderr, code) = outcome(&output);

    assert_eq!(code, 2, "stdout: {stdout}\nstderr: {stderr}");
    assert!(
        !stderr.contains("could not be evaluated"),
        "`any` was read as unevaluable:\n{stderr}"
    );
    assert!(stdout.contains("up to date"), "stdout: {stdout}");
}

/// pub reads a bare version as exact (#149). Read as a caret range, `provider: 6.0.5`
/// admitted the published `6.1.0` and was reported up to date; read as pub reads it,
/// the newer release is outside the constraint and is an available update.
#[test]
fn a_bare_dart_version_is_exact_and_a_newer_release_is_an_update() {
    let (_tmp, dir) = workdir("gate_dart_bare_version");
    let base = registry(vec![(
        "/api/packages/provider".to_string(),
        json("{\"versions\":[{\"version\":\"6.0.5\"},{\"version\":\"6.1.0\"}]}"),
    )]);
    let config = write_config(&dir, &base);
    fs::write(
        dir.join("pubspec.yaml"),
        "name: my_app\ndependencies:\n  provider: 6.0.5\n",
    )
    .unwrap();

    let output = check(&dir, &config, &["--fail-on", "vulnerable"]);
    let (stdout, stderr, code) = outcome(&output);

    // Its dependencies are not known without a lockfile.
    assert_eq!(code, 2, "stdout: {stdout}\nstderr: {stderr}");
    assert!(stderr.contains("pubspec.yaml: no lockfile"), "{stderr}");
    assert!(stdout.contains("update available"), "stdout: {stdout}");
    assert!(!stdout.contains("up to date"), "stdout: {stdout}");
}

/// A dist-tag names a channel, not a range. It is `undetermined` — noted, outside the
/// vulnerability and staleness gates, and still failing `--fail-on any`, which is the
/// setting that promises every constraint was established.
#[test]
fn a_dist_tag_is_undetermined_rather_than_unevaluated() {
    let (_tmp, dir) = workdir("gate_dist_tag");
    let base = registry(vec![(
        "/express".to_string(),
        packument("express", &["4.19.2"], "4.19.2"),
    )]);
    let config = write_config(&dir, &base);
    fs::write(
        dir.join("package.json"),
        "{\"name\":\"app\",\"dependencies\":{\"express\":\"next\"}}\n",
    )
    .unwrap();

    let output = check(&dir, &config, &["--fail-on", "vulnerable"]);
    let (stdout, stderr, code) = outcome(&output);

    assert_eq!(code, 2, "stdout: {stdout}\nstderr: {stderr}");
    assert!(stdout.contains("undetermined"), "stdout: {stdout}");
    assert!(
        stderr.contains("express: `next` is not an exact version"),
        "stderr: {stderr}"
    );

    // `--fail-on any` is where "everything must be established" lives, and it still fires.
    let strict = check(&dir, &config, &["--fail-on", "any"]);
    let (_, strict_stderr, strict_code) = outcome(&strict);
    assert_eq!(strict_code, 1, "stderr: {strict_stderr}");
}

// ---------------------------------------------------------------------------
// A gate whose entire subject matter was switched off
// ---------------------------------------------------------------------------

/// `--fail-on vulnerable` is the whole of a claim about advisories, and with scanning off
/// every advisory list is empty — so nothing is ever `Vulnerable`, the gate cannot fail,
/// and the run exits 0 having checked nothing. `[policy]` already refuses this exact
/// configuration one function away; the `--fail-on` gate did not.
#[test]
fn a_vulnerability_gate_with_no_scan_is_refused_rather_than_passed() {
    let (_tmp, dir) = workdir("gate_vacuous_vulnerable");
    let base = registry(vec![(
        "/express".to_string(),
        packument("express", &["4.19.2"], "4.19.2"),
    )]);
    let config = write_config(&dir, &base);
    fs::write(
        dir.join("package.json"),
        "{\"name\":\"app\",\"dependencies\":{\"express\":\"^4.19.0\"}}\n",
    )
    .unwrap();

    let output = check(&dir, &config, &["--fail-on", "vulnerable", "--no-vuln"]);
    let (stdout, stderr, code) = outcome(&output);

    assert_eq!(code, 2, "stdout: {stdout}\nstderr: {stderr}");
    assert!(
        stderr.contains("requires vulnerability scanning, which is disabled"),
        "stderr: {stderr}"
    );

    // An offline freshness check promises nothing about advisories and still runs.
    let offline = check(&dir, &config, &["--fail-on", "outdated", "--no-vuln"]);
    let (_, offline_stderr, offline_code) = outcome(&offline);
    assert_eq!(offline_code, 0, "stderr: {offline_stderr}");
}

// ---------------------------------------------------------------------------
// An override that references a workspace dependency
// ---------------------------------------------------------------------------

/// A `$name` override takes the referenced entry's raw manifest value, which is whatever
/// `package.json` allows a dependency to be. Reading it as a registry range sent
/// `"my-lib": "workspace:*"` to npm as the literal constraint `workspace:*`, which
/// `VersionReq` cannot parse — so an ordinary pnpm workspace shape took the whole run to
/// exit 2.
#[test]
fn an_override_referencing_a_workspace_dependency_is_not_sent_to_a_registry() {
    let (_tmp, dir) = workdir("gate_override_workspace_referent");
    let base = registry(vec![(
        "/express".to_string(),
        packument("express", &["4.19.2"], "4.19.2"),
    )]);
    let config = write_config(&dir, &base);
    fs::write(
        dir.join("package.json"),
        "{\"name\":\"app\",\"dependencies\":{\"my-lib\":\"workspace:*\",\"express\":\
         \"^4.19.0\"},\"overrides\":{\"my-lib\":\"$my-lib\"}}\n",
    )
    .unwrap();

    let output = check(&dir, &config, &["--fail-on", "vulnerable"]);
    let (stdout, stderr, code) = outcome(&output);

    assert_eq!(code, 2, "stdout: {stdout}\nstderr: {stderr}");
    assert!(
        !stdout.contains("unparseable constraint") && !stdout.contains("not found"),
        "a workspace referent was asked of npm:\n{stdout}"
    );
    assert!(!stderr.contains("my-lib"), "stderr: {stderr}");
}

// ---------------------------------------------------------------------------
// One registry declines; the other answers
// ---------------------------------------------------------------------------

/// #112. `registry_unreachable` was one boolean per manifest, so a run whose Go proxy
/// timed out while npm answered every request could say only "the registry did not
/// answer" — naming no host, and reading as though nothing at all had been established.
///
/// The negative assertion is the whole issue: npm answered, and the refusal must not
/// implicate it.
#[test]
fn the_refusal_names_the_registry_that_declined_and_not_the_one_that_answered() {
    let (_tmp, dir) = workdir("gate_split_registries");
    let npm_base = registry(vec![(
        "/express".to_string(),
        packument("express", &["4.19.2"], "4.19.2"),
    )]);
    // A proxy that answers 500 has not said "no such module"; it has declined to answer.
    let go_base = registry(vec![
        ("/github.com/acme/thing/@v/list".to_string(), status(500)),
        ("/github.com/acme/thing/@latest".to_string(), status(500)),
    ]);
    let config = write_split_config(&dir, &npm_base, &go_base);
    fs::write(
        dir.join("package.json"),
        "{\"name\":\"app\",\"dependencies\":{\"express\":\"^4.19.0\"}}\n",
    )
    .unwrap();
    fs::write(
        dir.join("go.mod"),
        "module example.com/app\n\ngo 1.22\n\nrequire github.com/acme/thing v0.1.0\n",
    )
    .unwrap();

    let output = check(&dir, &config, &["--fail-on", "vulnerable"]);
    let (stdout, stderr, code) = outcome(&output);

    assert_eq!(code, 2, "stdout: {stdout}\nstderr: {stderr}");
    let refusal = stderr
        .lines()
        .find(|line| line.contains("did not answer"))
        .unwrap_or_else(|| panic!("no refusal on stderr:\n{stderr}"));

    // The Go proxy is named, by its own host.
    let go_authority = go_base.trim_start_matches("http://");
    assert!(
        refusal.contains(&format!("the Go ({go_authority}) registry did not answer")),
        "the refusal did not name the Go proxy:\n{refusal}"
    );
    // npm answered every request, and must not be implicated in the refusal.
    let npm_authority = npm_base.trim_start_matches("http://");
    assert!(
        !refusal.contains("npm"),
        "npm answered, but the refusal blamed it:\n{refusal}"
    );
    assert!(
        !refusal.contains(npm_authority),
        "the refusal named the registry that answered:\n{refusal}"
    );
    // The manifest whose registry answered is still evaluated in full.
    assert!(stdout.contains("express"), "stdout: {stdout}");
}

// ---------------------------------------------------------------------------
// A `[policy]` severity rule over a registry that never answered
// ---------------------------------------------------------------------------

/// An unlocked dependency whose fetch failed has no version to ask OSV about, so it is
/// never queried and its advisory list is empty — exactly as on a run whose scan did not
/// complete. A `max_cvss` rule passed over it with exit 0; it must refuse, as
/// `--fail-on vulnerable` does, with exit 2.
#[cfg(feature = "report")]
#[test]
fn a_severity_policy_refuses_a_run_whose_registry_never_answered() {
    let (_tmp, dir) = workdir("gate_policy_registry_unanswered");
    let base = registry(vec![(
        "/lodash".to_string(),
        (503, "text/plain", String::new()),
    )]);
    let config = write_config(&dir, &base);
    let mut content = fs::read_to_string(&config).unwrap();
    content.push_str("\n[policy]\nmax_cvss = 7.0\n");
    fs::write(&config, content).unwrap();
    fs::write(
        dir.join("package.json"),
        "{\"name\":\"app\",\"dependencies\":{\"lodash\":\"^4.17.0\"}}\n",
    )
    .unwrap();

    let output = check(&dir, &config, &[]);
    let (stdout, stderr, code) = outcome(&output);

    assert_eq!(code, 2, "stdout: {stdout}\nstderr: {stderr}");
    assert!(
        stderr.contains("gates on advisory severity") && stderr.contains("did not answer"),
        "stderr: {stderr}"
    );

    // No package broke the rule, so each output has to say why it is not met all the same.
    let none = ["--fail-on", "none"];
    let (stdout, _, code) = outcome(&check(
        &dir,
        &config,
        &[&none[..], &["--format", "json"]].concat(),
    ));
    assert_eq!(code, 2, "{stdout}");
    let document: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let policy = &document["policy"];
    assert_eq!(policy["passed"], false, "{policy}");
    assert_eq!(policy["violations"], serde_json::json!([]), "{policy}");
    assert_eq!(policy["incomplete"][0]["rule"], "max_cvss", "{policy}");
    let why = policy["incomplete"][0]["message"].as_str().unwrap();
    assert!(why.contains("was not verified"), "{policy}");

    let (stdout, _, _) = outcome(&check(
        &dir,
        &config,
        &[&none[..], &["--format", "text"]].concat(),
    ));
    assert!(
        stdout
            .lines()
            .any(|l| l == "POLICY-NOT-EVALUATED max_cvss - -"),
        "{stdout}"
    );
    let (stdout, _, _) = outcome(&check(&dir, &config, &none));
    assert!(stdout.contains("policy NOT evaluated in full"), "{stdout}");
    let (stdout, _, _) = outcome(&check(
        &dir,
        &config,
        &[&none[..], &["--format", "sarif"]].concat(),
    ));
    let log: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let said = &log["runs"][0]["invocations"][0]["toolConfigurationNotifications"];
    assert_eq!(said.as_array().map(Vec::len), Some(1), "{said}");
    assert_eq!(said[0]["level"], "error");
    let text = said[0]["message"]["text"].as_str().unwrap();
    assert!(text.contains("max_cvss") && text.contains(why), "{said}");

    let (markdown, stderr) = check_in_a_job(&dir, &config, &none);
    assert!(
        markdown.contains("| not evaluated in full | `max_cvss` | — | — | `part of this project"),
        "{markdown}"
    );
    assert!(
        stderr.contains("::error title=dependable%3A policy not evaluated in full::max_cvss: "),
        "{stderr}"
    );
}

// ---------------------------------------------------------------------------
// What a lockfile installs and no manifest declares
// ---------------------------------------------------------------------------

const NESTED_LOCK: &str = r#"{"name":"app","version":"1.0.0","lockfileVersion":3,"packages":{
  "":{"name":"app","version":"1.0.0","dependencies":{"middle":"^2.0.0"}},
  "node_modules/middle":{"version":"2.0.0","resolved":"https://registry.npmjs.org/middle/-/middle-2.0.0.tgz","dependencies":{"deep":"^1.0.0"}},
  "node_modules/deep":{"version":"1.0.0","resolved":"https://registry.npmjs.org/deep/-/deep-1.0.0.tgz"}
}}"#;

fn nested_project(name: &str) -> (TempDir, PathBuf, PathBuf) {
    let (tmp, dir) = workdir(name);
    let base = registry(vec![
        (
            "/middle".to_string(),
            packument("middle", &["2.0.0"], "2.0.0"),
        ),
        (
            "/deep".to_string(),
            packument("deep", &["1.0.0", "1.0.1"], "1.0.1"),
        ),
        (
            "/stale".to_string(),
            packument("stale", &["1.0.0"], "1.0.0"),
        ),
    ]);
    let config = write_config(&dir, &base);
    fs::create_dir(dir.join(".git")).unwrap();
    fs::write(
        dir.join("package.json"),
        r#"{"name":"app","version":"1.0.0","dependencies":{"middle":"^2.0.0"}}"#,
    )
    .unwrap();
    fs::write(dir.join("package-lock.json"), NESTED_LOCK).unwrap();
    (tmp, dir, config)
}

#[test]
fn a_vulnerable_package_nobody_declared_fails_the_run_and_names_its_path() {
    let (_tmp, dir, config) = nested_project("gate_nested");
    let (stdout, stderr, code) = outcome(&check(&dir, &config, &[]));
    assert_eq!(code, 1, "{stdout}{stderr}");
    assert!(stdout.contains("(2 packages installed)"), "{stdout}");
    assert!(
        stdout.contains("(via app 1.0.0 > middle 2.0.0)"),
        "{stdout}"
    );

    let (stdout, _, _) = outcome(&check(&dir, &config, &["--format", "json"]));
    let document: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(document["coverage"]["verified_packages"], 2);
    assert_eq!(document["lockfiles"][0]["packages"], 2);
    let deep = &document["results"][1];
    assert_eq!(deep["name"], "deep");
    assert_eq!(
        deep["via"],
        serde_json::json!(["app 1.0.0", "middle 2.0.0"])
    );
}

/// `middle`, declared, is behind; `deep`, declared too, has an accepted advisory and
/// `newest` as its newest release.
fn accepted_project(name: &str, newest: &str) -> (TempDir, PathBuf, PathBuf) {
    let (tmp, dir) = workdir(name);
    fs::create_dir(dir.join(".git")).unwrap();
    let mut versions = vec!["1.0.0", newest];
    versions.dedup();
    let base = registry(vec![(
        "/deep".to_string(),
        packument("deep", &versions, newest),
    )]);
    let config = write_config(&dir, &base);
    let accept = "[[accept]]\nadvisory = \"GHSA-deep\"\npackage = \"deep\"\n\
                  reason = \"not reachable\"\nexpires = \"2999-01-01\"\n";
    let text = fs::read_to_string(&config).unwrap();
    fs::write(&config, format!("{text}\n{accept}")).unwrap();
    fs::write(
        dir.join("package.json"),
        r#"{"name":"app","dependencies":{"deep":"1.0.0"}}"#,
    )
    .unwrap();
    fs::write(
        dir.join("package-lock.json"),
        r#"{"lockfileVersion":3,"packages":{"":{"name":"app","dependencies":{"deep":"1.0.0"}},
            "node_modules/deep":{"version":"1.0.0","resolved":"https://registry.npmjs.org/deep/-/deep-1.0.0.tgz"}}}"#,
    )
    .unwrap();
    (tmp, dir, config)
}

#[test]
fn an_accepted_advisory_does_not_excuse_being_outdated() {
    let (_tmp, dir, config) = accepted_project("gate_accepted_outdated", "3.0.0");
    let (stdout, stderr, code) = outcome(&check(&dir, &config, &[]));
    assert_eq!(code, 0, "{stdout}{stderr}");
    assert!(stdout.contains("GHSA-deep, "), "{stdout}");
    let args = ["--fail-on", "outdated", "--annotations", "always"];
    let (_, stderr, code) = outcome(&check(&dir, &config, &args));
    assert_eq!(code, 1, "{stderr}");
    assert!(
        stderr.contains("::warning ")
            && stderr.contains("latest is 3.0.0 (its advisories are accepted)"),
        "{stderr}"
    );
    // The line above the tables counts what they list.
    let (markdown, _) = check_in_a_job(&dir, &config, &[]);
    assert!(markdown.contains("### Outdated (1)"), "{markdown}");
    assert!(
        markdown.contains("1 dependency checked — 0 vulnerable, 1 outdated, 0 errors, 0 up to"),
        "{markdown}"
    );
    #[cfg(feature = "report")]
    {
        let outdated = sarif_results(&dir, &config, &[], |r| r["ruleId"] == "DEP001");
        assert_eq!(outdated.len(), 1, "{outdated:?}");
        assert_eq!(outdated[0]["level"], "note");
        assert_eq!(outdated[0]["properties"]["package"], "deep");
        assert_eq!(outdated[0]["properties"]["latestVersion"], "3.0.0");
        assert!(outdated[0].get("suppressions").is_none(), "{outdated:?}");
    }

    let (_tmp, dir, config) = accepted_project("gate_accepted_current", "1.0.0");
    let (stdout, stderr, code) = outcome(&check(&dir, &config, &["--fail-on", "outdated"]));
    assert_eq!(code, 0, "{stdout}{stderr}");
    let (markdown, _) = check_in_a_job(&dir, &config, &[]);
    assert!(
        markdown.contains("0 vulnerable, 1 with accepted advisories, 0 outdated"),
        "{markdown}"
    );
    #[cfg(feature = "report")]
    assert!(sarif_results(&dir, &config, &[], |r| r["ruleId"] == "DEP001").is_empty());
}

/// The SARIF results of `check` that `wanted` picks, each checked to point at its own rule.
#[cfg(feature = "report")]
fn sarif_results(
    dir: &Path,
    config: &Path,
    args: &[&str],
    wanted: impl Fn(&serde_json::Value) -> bool,
) -> Vec<serde_json::Value> {
    let args = [&["--format", "sarif"], args].concat();
    let (stdout, _, _) = outcome(&check(dir, config, &args));
    let log: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let run = &log["runs"][0];
    let results = run["results"].as_array().unwrap();
    for result in results {
        let index = usize::try_from(result["ruleIndex"].as_u64().unwrap()).unwrap();
        let rule = &run["tool"]["driver"]["rules"][index]["id"];
        assert_eq!(*rule, result["ruleId"], "{result}");
    }
    results.iter().filter(|r| wanted(r)).cloned().collect()
}

/// Switching the scan off is a choice, so it fails nothing, but no output may then read as
/// if vulnerabilities had been looked for.
#[test]
fn nothing_claims_a_scan_that_was_switched_off() {
    let (_tmp, dir, config) = nested_project("gate_scan_off");
    let run = |args: &[&str]| {
        let (stdout, stderr, code) = outcome(&check(&dir, &config, args));
        assert_eq!(code, 0, "{stdout}{stderr}");
        (stdout, stderr)
    };
    let (stdout, _) = run(&["--no-vuln", "--format", "json"]);
    let document: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(document["coverage"]["complete"], false, "{stdout}");
    assert_eq!(document["coverage"]["vulnerabilities_scanned"], false);
    let (stdout, _) = run(&["--no-vuln", "--format", "text"]);
    assert!(stdout.contains("UNVERIFIED scanning-off - -"), "{stdout}");
    let (stdout, _) = run(&["--no-vuln"]);
    assert!(
        stdout.contains("Vulnerability scanning was off"),
        "{stdout}"
    );
    assert!(!stdout.contains("against known advisories"), "{stdout}");
    #[cfg(feature = "report")]
    {
        let notified = |stdout: &str| -> serde_json::Value {
            let log: serde_json::Value = serde_json::from_str(stdout).unwrap();
            log["runs"][0]["invocations"].clone()
        };
        let (stdout, _) = run(&["--no-vuln", "--format", "sarif"]);
        let said = &notified(&stdout)[0]["toolConfigurationNotifications"][0];
        let text = said["message"]["text"].as_str().unwrap_or_default();
        assert!(text.contains("scanning was off"), "{stdout}");
        let (stdout, _, _) = outcome(&check(&dir, &config, &["--format", "sarif"]));
        assert!(notified(&stdout).is_null(), "{stdout}");
    }
}

#[test]
fn no_gate_applies_is_said_only_when_none_was_chosen() {
    let (_tmp, dir, config) = nested_project("gate_message");
    let said = |args: &[&str]| {
        let (_, stderr, _) = outcome(&check(&dir, &config, args));
        stderr.contains("no gate applies")
    };
    assert!(said(&["--no-vuln"]));
    for chosen in ["any", "outdated", "none"] {
        assert!(!said(&["--no-vuln", "--fail-on", chosen]), "{chosen}");
    }
}

/// The documented variables mean the same in every command that looks something up.
#[test]
fn every_command_reads_the_same_variables() {
    let (_tmp, dir, config) = nested_project("gate_env");
    let mut commands = vec!["check", "list", "fix"];
    if cfg!(feature = "report") {
        commands.push("report");
    }
    for subcommand in commands {
        let mut command = Command::new(env!("CARGO_BIN_EXE_dependable"));
        command
            .arg(subcommand)
            .arg(&dir)
            .arg("--config")
            .arg(&config);
        if subcommand == "list" {
            command.arg("--licenses");
        }
        command
            .env("DEPENDABLE_CONCURRENCY", "many")
            .env("HOME", &dir);
        let (_, stderr, code) = outcome(&command.output().unwrap());
        assert_eq!(code, 2, "{subcommand}: {stderr}");
        assert!(
            stderr.contains("DEPENDABLE_CONCURRENCY"),
            "{subcommand}: {stderr}"
        );
    }
}

/// The reader of either stream may leave early. The verdict is still the run's own.
#[test]
fn a_closed_pipe_does_not_change_the_verdict() {
    let (_tmp, dir, config) = nested_project("gate_closed_pipe");
    for format in ["table", "json", "text"] {
        for both in [false, true] {
            let (reader, writer) = std::io::pipe().unwrap();
            drop(reader);
            let mut command = Command::new(env!("CARGO_BIN_EXE_dependable"));
            command.arg("check").arg(&dir).arg("--config").arg(&config);
            command.args(["--format", format]);
            if both {
                command.stderr(writer.try_clone().unwrap());
            }
            command.stdout(writer);
            command.env("DEPENDABLE_NO_CACHE", "1").env("HOME", &dir);
            command.env_remove("DEPENDABLE_FAIL_ON");
            command.env_remove("DEPENDABLE_NO_VULN");
            let (_, stderr, code) = outcome(&command.output().unwrap());
            assert_eq!(code, 1, "{format} {both}: {stderr}");
        }
    }
}

/// A lockfile says what is installed whether or not its manifest is there.
#[test]
fn a_lockfile_is_scanned_on_its_own() {
    let (_tmp, dir, config) = nested_project("gate_lock_only");
    fs::remove_file(dir.join("package.json")).unwrap();
    let (stdout, stderr, code) = outcome(&check(&dir, &config, &[]));
    assert_eq!(code, 1, "{stdout}{stderr}");
    assert!(stdout.contains("deep 1.0.0"), "{stdout}");
}

/// A directly declared package is in the lockfile too, and is one finding.
#[test]
fn a_declared_package_is_not_reported_again_for_its_lockfile() {
    let (_tmp, dir, config) = nested_project("gate_once");
    fs::write(
        dir.join("package.json"),
        r#"{"name":"app","version":"1.0.0","dependencies":{"deep":"^1.0.0"}}"#,
    )
    .unwrap();
    fs::write(
        dir.join("package-lock.json"),
        NESTED_LOCK.replace(
            r#""dependencies":{"middle":"^2.0.0"}"#,
            r#""dependencies":{"deep":"^1.0.0"}"#,
        ),
    )
    .unwrap();
    let (stdout, _, code) = outcome(&check(&dir, &config, &["--format", "json"]));
    assert_eq!(code, 1, "{stdout}");
    let document: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(document["summary"]["vulnerable"], 1, "{stdout}");
}

/// Without the lockfile only the declared range is left, which is not a version.
#[test]
fn ignoring_the_lockfile_leaves_the_project_unverified() {
    let (_tmp, dir, config) = nested_project("gate_no_lock");
    let (stdout, stderr, code) = outcome(&check(&dir, &config, &["--no-lock-file"]));
    assert_eq!(code, 2, "{stdout}{stderr}");
    assert!(stderr.contains("middle"), "{stderr}");
    // One gap for the lockfile, and none for the manifest it governs.
    let ignored = "package-lock.json: this lockfile was ignored";
    assert_eq!(stderr.matches(ignored).count(), 1, "{stderr}");
    assert!(!stderr.contains("no lockfile that is read"), "{stderr}");
}

/// A lockfile above the working directory governs a manifest named relative to it.
#[test]
fn a_lockfile_above_the_working_directory_is_found() {
    let (_tmp, dir) = workdir("gate_member");
    fs::create_dir(dir.join(".git")).unwrap();
    let base = registry(vec![(
        "/api/packages/fine".to_string(),
        json("{\"versions\":[{\"version\":\"1.0.0\"}]}"),
    )]);
    let config = write_config(&dir, &base);
    let member = dir.join("packages/a");
    fs::create_dir_all(&member).unwrap();
    fs::write(
        member.join("pubspec.yaml"),
        "name: a\nresolution: workspace\ndependencies:\n  fine: 1.0.0\n",
    )
    .unwrap();
    fs::write(
        dir.join("pubspec.lock"),
        "packages:\n  fine:\n    dependency: \"direct main\"\n    description:\n      \
         name: fine\n      url: \"https://pub.dev\"\n    source: hosted\n    \
         version: \"1.0.0\"\n",
    )
    .unwrap();
    let from_member = |args: &[&str]| {
        let mut command = command("check", Path::new("."), &config, args);
        outcome(&command.current_dir(&member).output().unwrap())
    };

    let (stdout, stderr, code) = from_member(&[]);
    assert_eq!(code, 0, "{stdout}{stderr}");

    let (stdout, stderr, code) = from_member(&["--no-lock-file"]);
    assert_eq!(code, 2, "{stdout}{stderr}");
    let ignored = "pubspec.lock: this lockfile was ignored";
    assert_eq!(stderr.matches(ignored).count(), 1, "{stderr}");
    assert!(!stderr.contains("no lockfile that is read"), "{stderr}");
}

/// Exact versions say nothing about what they bring in.
#[test]
fn exact_pins_without_a_lockfile_fail_until_it_is_acknowledged() {
    let (_tmp, dir, config) = accepted_project("gate_exact_pin", "1.0.0");
    fs::remove_file(dir.join("package-lock.json")).unwrap();
    let (stdout, stderr, code) = outcome(&check(&dir, &config, &[]));
    assert_eq!(code, 2, "{stdout}{stderr}");
    assert!(stderr.contains("package.json: no lockfile"), "{stderr}");
    let text = fs::read_to_string(&config).unwrap();
    let accepted = "[[acknowledge]]\npath = \"package.json\"\nreason = \"a library\"\n";
    fs::write(&config, format!("{text}\n{accepted}")).unwrap();
    let (stdout, stderr, code) = outcome(&check(&dir, &config, &[]));
    assert_eq!(code, 0, "{stdout}{stderr}");
}

#[test]
fn an_accepted_advisory_is_printed_and_stops_failing_until_it_expires() {
    let (_tmp, dir, config) = nested_project("gate_accept");
    let base = fs::read_to_string(&config).unwrap();
    let accept = |expires: &str| {
        fs::write(
            &config,
            format!(
                "{base}\n[[accept]]\nadvisory = \"GHSA-deep\"\npackage = \"deep\"\n\
                 reason = \"never reached\"\nexpires = \"{expires}\"\n"
            ),
        )
        .unwrap();
        outcome(&check(&dir, &config, &[]))
    };
    let (stdout, stderr, code) = accept("2999-01-01");
    assert_eq!(code, 0, "{stdout}{stderr}");
    assert!(stderr.contains("never reached"), "{stderr}");
    let (_, stderr, code) = accept("2020-01-01");
    assert_eq!(code, 1, "{stderr}");
    assert!(stderr.contains("expired on 2020-01-01"), "{stderr}");
}

/// A requirements file installs what it includes, so that is checked under any name, and
/// one that is not there is not passed over.
#[test]
fn an_included_requirements_file_is_checked_whatever_it_is_called() {
    let (_tmp, dir) = workdir("gate_includes");
    let base = registry(vec![(
        "/pypi/tool/json".to_string(),
        json(r#"{"releases":{"1.0":[{"yanked":false}]}}"#),
    )]);
    let config = write_config(&dir, &base);
    fs::write(dir.join("requirements.txt"), "-r base.pip\n").unwrap();
    fs::write(dir.join("base.pip"), "tool==1.0\n-r requirements.txt\n").unwrap();
    let (stdout, stderr, code) = outcome(&check(&dir, &config, &[]));
    assert_eq!(code, 2, "{stdout}{stderr}");
    assert!(stdout.contains("Verified 1 package"), "{stdout}");
    // Of the two files, the one that installs something.
    assert!(
        stderr.contains("NOT VERIFIED (1):") && stderr.contains("base.pip"),
        "{stderr}"
    );

    fs::remove_file(dir.join("base.pip")).unwrap();
    let (stdout, stderr, code) = outcome(&check(&dir, &config, &[]));
    assert_eq!(code, 2, "{stdout}{stderr}");
    assert!(stderr.contains("base.pip"), "{stderr}");
}

/// Nobody maintaining a package is worth printing, and is not a vulnerability.
#[test]
fn an_unmaintained_package_is_printed_and_does_not_fail() {
    let (_tmp, dir, config) = nested_project("gate_notice");
    let lock = NESTED_LOCK.replace("deep", "stale");
    fs::write(dir.join("package-lock.json"), lock).unwrap();
    let (stdout, stderr, code) = outcome(&check(&dir, &config, &[]));
    assert_eq!(code, 0, "{stdout}{stderr}");
    assert!(stdout.contains("unmaintained (RUSTSEC-stale)"), "{stdout}");
    let (stdout, _, code) = outcome(&check(&dir, &config, &["--fail-on", "any"]));
    assert_eq!(code, 1, "{stdout}");
}

#[test]
fn a_saved_snapshot_replays_without_the_advisory_source() {
    let (_tmp, dir, config) = nested_project("gate_snapshot");
    let saved = dir.join("advisories.json");
    let saved = saved.to_str().unwrap();
    let run = |args: &[&str]| {
        let (stdout, stderr, code) = outcome(&check(
            &dir,
            &config,
            &[&["--format", "json"], args].concat(),
        ));
        let document: serde_json::Value =
            serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("{e}: {stdout}{stderr}"));
        (document, code)
    };
    let (live, code) = run(&["--save-snapshot", saved]);
    assert_eq!(code, 1);
    assert_eq!(live["advisory_data"]["replayed"], false);

    // Nothing answers here any more.
    let working = fs::read_to_string(&config).unwrap();
    let broken = working.replace(OSV_BATCH_PATH, "/gone");
    fs::write(&config, &broken).unwrap();
    let (replayed, code) = run(&["--snapshot", saved]);
    assert_eq!(code, 1);
    assert_eq!(replayed["results"], live["results"]);
    assert_eq!(replayed["coverage"], live["coverage"]);
    assert_eq!(
        replayed["advisory_data"]["sha256"],
        live["advisory_data"]["sha256"]
    );

    // A package added since is not covered, and is not clean.
    let lock = NESTED_LOCK.replace("deep", "added");
    fs::write(dir.join("package-lock.json"), lock).unwrap();
    let (document, code) = run(&["--snapshot", saved]);
    assert_eq!(code, 2);
    assert_eq!(
        document["coverage"]["unverified"][0]["reason"],
        "not-in-snapshot"
    );

    fs::write(saved, "{}").unwrap();
    let (_, stderr, code) = outcome(&check(&dir, &config, &["--snapshot", saved]));
    assert_eq!(code, 2);
    assert!(stderr.contains("snapshot"), "{stderr}");
}

// ---------------------------------------------------------------------------
// `fix` writes nothing it would then have to report
// ---------------------------------------------------------------------------

/// The newest `deep` is vulnerable and the newest `fine` is not: only one is written.
#[test]
fn fix_does_not_write_a_vulnerable_version() {
    let (_tmp, dir) = workdir("fix_vulnerable_target");
    let base = registry(vec![
        (
            "/deep".to_string(),
            packument("deep", &["0.9.0", "1.0.0"], "1.0.0"),
        ),
        (
            "/fine".to_string(),
            packument("fine", &["0.9.0", "1.0.0"], "1.0.0"),
        ),
    ]);
    let config = write_config(&dir, &base);
    let manifest = dir.join("package.json");
    fs::write(
        &manifest,
        r#"{"dependencies":{"deep":"^0.9.0","fine":"^0.9.0"}}"#,
    )
    .unwrap();

    let (stdout, stderr, code) = outcome(&run("fix", &dir, &config, &["--all"]));

    assert_eq!(code, 0, "{stdout}{stderr}");
    assert_eq!(
        fs::read_to_string(&manifest).unwrap(),
        r#"{"dependencies":{"deep":"^0.9.0","fine":"^1.0.0"}}"#
    );
    assert!(
        stderr.contains("left deep") && stderr.contains("known vulnerabilities"),
        "{stderr}"
    );
}

/// With no advisories to go by, there is no knowing whether a version is safe to write.
#[test]
fn fix_writes_nothing_it_could_not_look_up() {
    let (_tmp, dir) = workdir("fix_unvetted_target");
    let base = registry(vec![(
        "/fine".to_string(),
        packument("fine", &["0.9.0", "1.0.0"], "1.0.0"),
    )]);
    let config = write_config(&dir, &base);
    let text = fs::read_to_string(&config).unwrap();
    fs::write(&config, text.replace(OSV_BATCH_PATH, "/nowhere")).unwrap();
    let manifest = dir.join("package.json");
    let before = r#"{"dependencies":{"fine":"^0.9.0"}}"#;
    fs::write(&manifest, before).unwrap();

    let (stdout, stderr, code) = outcome(&run("fix", &dir, &config, &["--all"]));

    assert_eq!(code, 2, "{stdout}{stderr}");
    assert_eq!(fs::read_to_string(&manifest).unwrap(), before);
}

/// A requirements file installs what it includes, whatever the included file is called.
#[test]
fn fix_reaches_an_included_requirements_file() {
    let (_tmp, dir) = workdir("fix_included");
    let release = r#"[{"yanked":false}]"#;
    let base = registry(vec![(
        "/pypi/fine/json".to_string(),
        json(format!(
            r#"{{"releases":{{"1.0":{release},"1.5":{release}}}}}"#
        )),
    )]);
    let config = write_config(&dir, &base);
    fs::write(dir.join("requirements.txt"), "-r common.txt\nfine<1.5\n").unwrap();
    fs::write(dir.join("common.txt"), "fine==1.0\n").unwrap();

    let (stdout, stderr, code) = outcome(&run("fix", &dir, &config, &["--all"]));

    assert_eq!(code, 0, "{stdout}{stderr}");
    assert_eq!(
        fs::read_to_string(dir.join("common.txt")).unwrap(),
        "fine==1.5\n"
    );
    // A limit is not a version in use.
    assert_eq!(
        fs::read_to_string(dir.join("requirements.txt")).unwrap(),
        "-r common.txt\nfine<1.5\n"
    );
}

// ---------------------------------------------------------------------------
// Every output says what was not verified
// ---------------------------------------------------------------------------

/// `deep` is vulnerable, `stale` is unmaintained, and `gone` is in no registry. That there
/// is no lockfile is accepted.
fn mixed_project(name: &str) -> (TempDir, PathBuf, PathBuf) {
    let (tmp, dir) = workdir(name);
    fs::create_dir(dir.join(".git")).unwrap();
    let one = |name: &str| (format!("/{name}"), packument(name, &["1.0.0"], "1.0.0"));
    let base = registry(vec![one("deep"), one("stale")]);
    let config = write_config(&dir, &base);
    let text = fs::read_to_string(&config).unwrap();
    let accepted = "[[acknowledge]]\npath = \"package.json\"\nreason = \"no lockfile\"\n";
    fs::write(&config, format!("{text}\n{accepted}")).unwrap();
    fs::write(
        dir.join("package.json"),
        r#"{"dependencies":{"deep":"1.0.0","stale":"1.0.0","gone":"1.0.0"}}"#,
    )
    .unwrap();
    (tmp, dir, config)
}

#[cfg(feature = "report")]
fn append(config: &Path, text: &str) {
    let before = fs::read_to_string(config).unwrap();
    fs::write(config, format!("{before}\n{text}")).unwrap();
}

#[cfg(feature = "report")]
#[test]
fn sarif_reports_gaps_and_notices_and_closes_what_is_accepted() {
    let (_tmp, dir, config) = mixed_project("gate_sarif_coverage");
    append(
        &config,
        "[[accept]]\nadvisory = \"GHSA-deep\"\npackage = \"deep\"\nreason = \"not reachable\"\nexpires = \"2999-01-01\"\n",
    );
    let (stdout, stderr, code) = outcome(&check(&dir, &config, &["--format", "sarif"]));
    assert_eq!(code, 2, "{stderr}");
    let log: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let results = log["runs"][0]["results"].as_array().unwrap();
    let find = |rule: &str| {
        results
            .iter()
            .find(|r| r["ruleId"] == rule)
            .unwrap_or_else(|| panic!("no {rule}: {stdout}"))
    };
    let gap = find("DEP003");
    assert!(
        gap["message"]["text"].as_str().unwrap().contains("gone"),
        "{gap}"
    );
    assert_eq!(gap["level"], "error");
    assert!(gap.get("suppressions").is_none());
    assert_eq!(
        gap["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "package.json"
    );
    assert_eq!(find("DEP005")["properties"]["advisoryId"], "RUSTSEC-stale");
    let accepted = &find("DEP002")["suppressions"][0];
    assert_eq!(accepted["kind"], "external");
    assert!(
        accepted["justification"]
            .as_str()
            .unwrap()
            .contains("not reachable")
    );
}

#[test]
fn a_pull_request_is_told_what_was_not_verified() {
    let (_tmp, dir, config) = mixed_project("gate_github_coverage");
    let (_, stderr, code) = outcome(&check(&dir, &config, &["--annotations", "always"]));
    assert_eq!(code, 1, "{stderr}");
    let gap = stderr
        .lines()
        .find(|line| line.starts_with("::error title=dependable%3A not verified::"))
        .unwrap_or_else(|| panic!("{stderr}"));
    assert!(gap.contains("gone"), "{gap}");
    assert!(stderr.contains("stale 1.0.0: unmaintained"), "{stderr}");
}

#[cfg(feature = "report")]
#[test]
fn the_html_report_does_not_call_an_unverified_project_clean() {
    let (_tmp, dir, config) = mixed_project("gate_html_coverage");
    fs::write(
        dir.join("package.json"),
        r#"{"dependencies":{"gone":"1.0.0"}}"#,
    )
    .unwrap();
    let (stdout, stderr, code) = outcome(&run("report", &dir, &config, &[]));
    assert_eq!(code, 0, "{stderr}");
    assert!(!stdout.contains("No advisories affect this"), "{stdout}");
    assert!(
        stdout.contains("not verified, so there may be some"),
        "{stdout}"
    );
}

// ---------------------------------------------------------------------------
// A policy that could not be evaluated was not met
// ---------------------------------------------------------------------------

#[cfg(feature = "report")]
#[test]
fn a_policy_sees_what_only_the_lockfile_installs() {
    let (_tmp, dir, config) = mixed_project("policy_transitive");
    fs::write(
        dir.join("package.json"),
        r#"{"dependencies":{"top":"1.0.0"}}"#,
    )
    .unwrap();
    fs::write(
        dir.join("package-lock.json"),
        r#"{"lockfileVersion":3,"packages":{"":{"dependencies":{"top":"1.0.0"}},
        "node_modules/top":{"version":"1.0.0","dependencies":{"under":"1.0.0"}},
        "node_modules/under":{"version":"1.0.0"}}}"#,
    )
    .unwrap();
    append(
        &config,
        "[policy]\ndenied_packages = [{ name = \"under\" }]\n",
    );
    let (_, stderr, code) = outcome(&check(&dir, &config, &["--fail-on", "none"]));
    assert_eq!(code, 1, "{stderr}");
    assert!(stderr.contains("under 1.0.0"), "{stderr}");
}

#[cfg(feature = "report")]
#[test]
fn a_policy_without_its_data_fails_until_the_gap_is_acknowledged() {
    let (_tmp, dir, config) = mixed_project("policy_unmeasured");
    fs::write(
        dir.join("package.json"),
        r#"{"dependencies":{"gone":"1.0.0"}}"#,
    )
    .unwrap();
    append(&config, "[policy]\nmax_major_behind = 1\n");
    let (_, stderr, code) = outcome(&check(&dir, &config, &["--fail-on", "none"]));
    assert_eq!(code, 2, "{stderr}");
    assert!(stderr.contains("policy not evaluated: gone"), "{stderr}");

    let unapplied = sarif_results(&dir, &config, &[], |r| {
        r["properties"]["policyRule"] == "max_major_behind"
    });
    assert_eq!(unapplied.len(), 1, "{unapplied:?}");
    assert_eq!(unapplied[0]["ruleId"], "DEP003");
    assert_eq!(unapplied[0]["level"], "error");
    let text = unapplied[0]["message"]["text"].as_str().unwrap();
    assert!(text.starts_with("Policy not evaluated: `gone`"), "{text}");
    let (stdout, _, _) = outcome(&check(&dir, &config, &["--format", "text"]));
    assert!(
        stdout.contains("POLICY-NOT-EVALUATED max_major_behind gone "),
        "{stdout}"
    );
    let (markdown, stderr) = check_in_a_job(&dir, &config, &[]);
    assert!(
        markdown.contains("| not evaluated | `max_major_behind` | `gone"),
        "{markdown}"
    );
    assert!(
        stderr.contains("title=dependable%3A policy not evaluated::max_major_behind: gone"),
        "{stderr}"
    );

    append(
        &config,
        "[[acknowledge]]\npath = \"package.json\"\npackage = \"gone\"\nreason = \"internal\"\n",
    );
    let (_, stderr, code) = outcome(&check(&dir, &config, &[]));
    assert_eq!(code, 0, "{stderr}");
}

/// Accepting an advisory once is enough, and an unmaintained package has no severity.
#[cfg(feature = "report")]
#[test]
fn a_severity_policy_honours_acceptance_and_ignores_notices() {
    let (_tmp, dir, config) = mixed_project("policy_accepted");
    fs::write(
        dir.join("package.json"),
        r#"{"dependencies":{"deep":"1.0.0","stale":"1.0.0"}}"#,
    )
    .unwrap();
    append(&config, "[policy]\nmax_cvss = 7.0\n");
    let (_, stderr, code) = outcome(&check(&dir, &config, &["--fail-on", "none"]));
    assert_eq!(code, 1, "an unscored vulnerability passed: {stderr}");
    append(
        &config,
        "[[accept]]\nadvisory = \"GHSA-deep\"\npackage = \"deep\"\nreason = \"r\"\nexpires = \"2999-01-01\"\n",
    );
    let (_, stderr, code) = outcome(&check(&dir, &config, &[]));
    assert_eq!(code, 0, "{stderr}");
}

/// A project's `.npmrc` can name any variable and any server, so scanning somebody
/// else's project must not fill its variables in from this machine.
#[test]
fn a_scanned_projects_npmrc_cannot_read_the_environment() {
    let (_tmp, dir, config) = mixed_project("npmrc_environment");
    let (_other, elsewhere) = workdir("npmrc_elsewhere");
    let base = registry(vec![(
        "/s3cret/fine".to_owned(),
        packument("fine", &["1.0.0"], "1.0.0"),
    )]);
    fs::write(
        dir.join("package.json"),
        r#"{"dependencies":{"fine":"1.0.0"}}"#,
    )
    .unwrap();
    fs::write(dir.join(".npmrc"), format!("registry={base}/${{LEAK}}\n")).unwrap();
    let text = fs::read_to_string(&config).unwrap();
    fs::write(&config, text.split_once("\n\n").unwrap().1).unwrap();
    let from = |cwd: &Path| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_dependable"));
        command
            .args(["check", "--fail-on", "vulnerable", "--config"])
            .arg(&config)
            .arg(&dir);
        command
            .env("LEAK", "s3cret")
            .env("HOME", &elsewhere)
            .env("DEPENDABLE_NO_CACHE", "1");
        command.env_remove("DEPENDABLE_FAIL_ON");
        outcome(&command.current_dir(cwd).output().unwrap())
    };
    let (_, stderr, code) = from(&dir);
    assert_eq!(code, 0, "{stderr}");
    let (_, stderr, code) = from(&elsewhere);
    assert_eq!(code, 2, "the variable was filled in: {stderr}");
}

#[test]
fn a_glob_that_matches_nothing_fails_and_an_unused_ecosystem_does_not() {
    let (_tmp, dir) = workdir("nothing_matches");
    fs::write(dir.join("package.json"), "{}").unwrap();
    let check = |extra: &[&str]| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_dependable"));
        command.arg("check").arg(&dir).args(extra);
        command.env_remove("DEPENDABLE_FAIL_ON");
        outcome(&command.output().unwrap())
    };
    let (_, stderr, code) = check(&["--manifest-glob", "packges/*/package.json"]);
    assert_eq!(code, 2, "{stderr}");
    assert!(stderr.contains("no manifest matched packges/"), "{stderr}");
    let (_, stderr, code) = check(&["--ecosystem", "go"]);
    assert_eq!(code, 0, "{stderr}");
}

// ---------------------------------------------------------------------------
// What `--help` promises
// ---------------------------------------------------------------------------

/// Each sentence of the `--fail-on` help, beside a run that shows it.
#[test]
fn the_fail_on_help_says_what_the_gate_does() {
    let help = Command::new(env!("CARGO_BIN_EXE_dependable"))
        .args(["check", "--help"])
        .output()
        .unwrap();
    let help = outcome(&help).0;
    let help = help.split_whitespace().collect::<Vec<_>>().join(" ");
    let says = |claim: &str| assert!(help.contains(claim), "no \"{claim}\" in {help}");

    let (_tmp, dir, config) = nested_project("gate_help");
    let code = |args: &[&str]| outcome(&check(&dir, &config, args)).2;

    says("a finding exits 1");
    says("The default is `vulnerable`, or `none` when vulnerability scanning is off");
    assert_eq!(code(&[]), 1);
    assert_eq!(code(&["--fail-on", "none"]), 0);
    assert_eq!(code(&["--no-vuln"]), 0);

    // Without its lockfile the project has gaps and no finding.
    says("Every value but `none` also exits 2 when anything could not be verified");
    for (level, expected) in [("vulnerable", 2), ("outdated", 2), ("any", 2), ("none", 0)] {
        let args = ["--no-lock-file", "--fail-on", level];
        assert_eq!(code(&args), expected, "{level}");
    }

    // The one package is at its latest release, and its advisory is accepted.
    says("A known advisory, even an accepted one, or a dependency that is not current");
    let (_accepted, current, accepting) = accepted_project("gate_help_accepted", "1.0.0");
    for (level, expected) in [("vulnerable", 0), ("outdated", 0), ("any", 1)] {
        let run = check(&current, &accepting, &["--fail-on", level]);
        assert_eq!(outcome(&run).2, expected, "{level}");
    }

    #[cfg(feature = "report")]
    {
        says("`[policy]` rules apply whatever this says, so `none` can still exit 1 or 2");
        let without = fs::read_to_string(&config).unwrap();
        for (rule, expected) in [
            ("denied_packages = [{ name = \"middle\" }]", 1),
            ("max_cvss = 7.0\nunrated_advisories = \"ignore\"", 2),
        ] {
            fs::write(&config, format!("{without}\n[policy]\n{rule}\n")).unwrap();
            let args = ["--no-lock-file", "--fail-on", "none"];
            assert_eq!(code(&args), expected, "{rule}");
        }
    }
}
