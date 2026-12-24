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
                    clean_advisory_batch(&String::from_utf8_lossy(&sent))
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

/// A `querybatch` answer in which no version is affected.
///
/// The scan has to actually *run* here: `--fail-on vulnerable` is unenforceable with
/// scanning off, so a fixture that turned it off could not exercise the gate at all —
/// and turning it off is precisely the configuration error the guard now rejects.
///
/// `querybatch` promises exactly one result per query and the client rejects any other
/// count, so the answer is sized from the request.
fn clean_advisory_batch(request: &str) -> Response {
    let queries = request.matches("\"package\":").count();
    json(format!(
        "{{\"results\":[{}]}}",
        vec!["{}"; queries].join(",")
    ))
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
    let mut command = Command::new(env!("CARGO_BIN_EXE_dependable"));
    command
        .arg("check")
        .arg(dir)
        .arg("--config")
        .arg(config)
        .arg("--no-cache")
        .args(args);
    command.env_remove("DEPENDABLE_FAIL_ON");
    command.env_remove("DEPENDABLE_NO_VULN");
    // A user `.npmrc` would override the configured registry and send the run at the
    // real npm.
    command.env("HOME", dir);
    command.current_dir(dir);
    command.output().expect("run dependable check")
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
/// serve — the private path the 404 carve-out exists for. Reading it as a transport
/// failure marked the whole registry unreachable, so one private module took a Go
/// repository from a passing `--fail-on vulnerable` (the shipped Action's default) to
/// exit 2.
#[test]
fn a_go_module_the_proxy_answers_410_for_does_not_break_the_gate() {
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

    assert_eq!(code, 0, "stdout: {stdout}\nstderr: {stderr}");
    assert!(
        stdout.contains("package `github.com/acme/private` not found"),
        "a 410 was not read as an absent module:\n{stdout}"
    );
    assert!(
        !stderr.contains("did not answer"),
        "one private module marked the whole registry unreachable:\n{stderr}"
    );
    assert!(
        stderr.contains("note: 1 dependency was not found in its registry"),
        "stderr: {stderr}"
    );
    // The module that *did* resolve is still evaluated.
    assert!(stdout.contains("update available"), "stdout: {stdout}");
}

// ---------------------------------------------------------------------------
// The 404 carve-out covers a 404, and nothing else
// ---------------------------------------------------------------------------

/// The regression the carve-out introduced. An unparseable constraint never reaches a
/// registry, so nothing is established about the dependency at all — but it produced the
/// same `DependencyStatus::Error` as a 404 and was exempted with them. Two dependencies
/// were left unevaluated, the note blamed a registry that was never asked, and
/// `--fail-on vulnerable` certified the build.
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
        stderr.contains("error: cannot honour --fail-on: 1 dependency could not be evaluated"),
        "stderr: {stderr}"
    );
    assert!(
        !stderr.contains("not found in its registry"),
        "the note blamed a registry that was never asked:\n{stderr}"
    );
}

/// The other half, which must survive the repair: a registry that answers `404` answered.
/// A private or internal package is a permanent per-dependency fact, reported and not
/// gated on, and it must not turn `--fail-on vulnerable` into exit 2 for the
/// dependencies that did resolve.
#[test]
fn a_package_the_registry_answers_404_for_does_not_break_the_gate() {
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

    assert_eq!(code, 0, "stdout: {stdout}\nstderr: {stderr}");
    assert!(
        stderr.contains("note: 1 dependency was not found in its registry, so it is not gated on"),
        "stderr: {stderr}"
    );
    // `--quiet` says "Only print errors"; a note about what was skipped is not one.
    let quiet = check(&dir, &config, &["--fail-on", "vulnerable", "-q"]);
    let (_, quiet_stderr, quiet_code) = outcome(&quiet);
    assert_eq!(quiet_code, 0);
    assert!(
        !quiet_stderr.contains("not found in its registry"),
        "`-q` still printed the note: {quiet_stderr}"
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

    assert_eq!(code, 0, "stdout: {stdout}\nstderr: {stderr}");
    assert!(
        stdout.contains("up to date") && !stdout.contains("undetermined"),
        "stdout: {stdout}"
    );
}

// ---------------------------------------------------------------------------
// `Undetermined` says so
// ---------------------------------------------------------------------------

/// `Undetermined` was gated on by nothing and noted by nothing, so a run that could not
/// read two constraints printed a clean `--fail-on outdated` and said nothing at all
/// about them. The status stays out of the gate — `--fail-on any` already fails on it —
/// but the run now says what it could not evaluate.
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

    assert_eq!(code, 0, "stdout: {stdout}\nstderr: {stderr}");
    // `"$"` names nothing, and used to reach the checker as a literal constraint and
    // hard-fail on the `$`.
    assert!(
        !stdout.contains("unparseable constraint"),
        "a dangling reference was read as a constraint:\n{stdout}"
    );
    assert!(stdout.contains("2 undetermined"), "stdout: {stdout}");
    assert!(
        stderr.contains(
            "note: 2 dependencies have a declared version this run could not read, so they are \
             not gated on"
        ),
        "stderr: {stderr}"
    );

    let quiet = check(&dir, &config, &["--fail-on", "outdated", "-q"]);
    let (_, quiet_stderr, quiet_code) = outcome(&quiet);
    assert_eq!(quiet_code, 0);
    assert!(
        !quiet_stderr.contains("could not read"),
        "`-q` still printed the note: {quiet_stderr}"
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

    assert_eq!(code, 0, "stdout: {stdout}\nstderr: {stderr}");
    assert!(stdout.contains("undetermined"), "stdout: {stdout}");
    assert!(
        !stderr.contains("could not read"),
        "Swift pins whose versions were read were noted as unread:\n{stderr}"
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
    assert!(
        stderr.contains("error: cannot honour --fail-on: the JVM ("),
        "stderr: {stderr}"
    );
    assert!(
        stderr.contains(") registry did not answer"),
        "the refusal did not name the registry it could not read:\nstderr: {stderr}"
    );
    assert!(
        !stderr.contains("not found in its registry"),
        "an answered-but-empty document was reported as a 404:\n{stderr}"
    );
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
fn the_ordinary_npm_ranges_no_longer_make_a_repository_unanswerable() {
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
         \">=4.17.20 <5.0.0\",\"express\":\"4.18.2 - 4.19.2\",\"symfony\":\"6.4.*@dev\"}}\n",
    )
    .unwrap();

    let output = check(&dir, &config, &["--fail-on", "vulnerable"]);
    let (stdout, stderr, code) = outcome(&output);

    assert_eq!(code, 0, "stdout: {stdout}\nstderr: {stderr}");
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

    assert_eq!(code, 0, "stdout: {stdout}\nstderr: {stderr}");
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

    assert_eq!(code, 0, "stdout: {stdout}\nstderr: {stderr}");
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

    assert_eq!(code, 0, "stdout: {stdout}\nstderr: {stderr}");
    assert!(stdout.contains("undetermined"), "stdout: {stdout}");
    assert!(
        stderr.contains("note: 1 dependency has a declared version this run could not read"),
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

    assert_eq!(code, 0, "stdout: {stdout}\nstderr: {stderr}");
    assert!(
        !stdout.contains("unparseable constraint") && !stdout.contains("not found"),
        "a workspace referent was asked of npm:\n{stdout}"
    );
    assert!(
        !stderr.contains("could not be evaluated"),
        "stderr: {stderr}"
    );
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
        .find(|line| line.contains("cannot honour --fail-on"))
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
// `--certify-answered`: certify the manifests whose registries all answered
// ---------------------------------------------------------------------------

/// #142's mixed case: one manifest, two routes, one answered. A `deno.json` whose npm
/// imports resolve against a registry that answers while its JSR imports go to one that
/// returns `500` — and, beside it, a `package.json` whose only registry answered.
///
/// Returns the scratch guard, the directory, the config, and JSR's printed authority.
/// `chalk` is the `deno.json`'s npm import; `chalk_range` decides whether it is behind.
fn mixed_deno_project(name: &str, chalk_range: &str) -> (TempDir, PathBuf, PathBuf, String) {
    let (tmp, dir) = workdir(name);
    let npm = registry(vec![
        (
            "/express".to_string(),
            packument("express", &["4.19.2"], "4.19.2"),
        ),
        (
            "/chalk".to_string(),
            packument("chalk", &["4.1.2", "5.3.0"], "5.3.0"),
        ),
    ]);
    // JSR declines rather than saying "no such package": a 404 would be an answer.
    let jsr = registry(vec![("/@std/path/meta.json".to_string(), status(500))]);
    let config = dir.join(".dependable.toml");
    fs::write(
        &config,
        format!(
            "[npm]\nregistry = \"{npm}\"\njsr_registry = \"{jsr}\"\n\n\
             [vulnerability]\nenabled = true\nosv_batch_url = \"{npm}{OSV_BATCH_PATH}\"\n"
        ),
    )
    .unwrap();
    fs::create_dir_all(dir.join("edge")).unwrap();
    fs::write(
        dir.join("edge/deno.json"),
        format!(
            "{{ \"imports\": {{ \"chalk\": \"npm:chalk@{chalk_range}\", \
             \"path\": \"jsr:@std/path@^1.0.0\" }} }}\n"
        ),
    )
    .unwrap();
    let jsr_authority = jsr.trim_start_matches("http://").to_owned();
    (tmp, dir, config, jsr_authority)
}

/// The fully answered `package.json` beside [`mixed_deno_project`]'s `deno.json`.
fn write_answered_package_json(dir: &Path) {
    fs::write(
        dir.join("package.json"),
        "{\"name\":\"app\",\"dependencies\":{\"express\":\"^4.19.0\"}}\n",
    )
    .unwrap();
}

/// #142. By default one declining registry refuses the whole run. Under
/// `--certify-answered` the manifest whose registries all answered is certified, and the
/// `deno.json` is left uncertified *in full* — its npm import answered too, but the
/// manifest is the unit the warning and the reader see.
#[test]
fn certify_answered_certifies_the_answered_manifest_and_names_the_mixed_one() {
    let (_tmp, dir, config, jsr_authority) = mixed_deno_project("gate_certify_mixed", "^5.0.0");
    write_answered_package_json(&dir);

    let (stdout, stderr, code) = outcome(&check(&dir, &config, &["--fail-on", "vulnerable"]));
    assert_eq!(code, 2, "stdout: {stdout}\nstderr: {stderr}");
    assert!(
        stderr.contains("cannot honour --fail-on"),
        "stderr: {stderr}"
    );

    let (stdout, stderr, code) = outcome(&check(
        &dir,
        &config,
        &["--fail-on", "vulnerable", "--certify-answered"],
    ));
    assert_eq!(code, 0, "stdout: {stdout}\nstderr: {stderr}");
    assert!(
        !stderr.contains("cannot honour --fail-on"),
        "a run with an answered manifest was still refused:\n{stderr}"
    );
    let uncertified: Vec<&str> = stderr
        .lines()
        .filter(|line| line.contains("is not certified"))
        .collect();
    assert_eq!(uncertified.len(), 1, "stderr: {stderr}");
    assert!(
        uncertified[0].contains("deno.json")
            && uncertified[0].contains(&format!(
                "the npm ({jsr_authority}) registry did not answer"
            )),
        "the mixed manifest was not named with the registry that declined:\n{stderr}"
    );
    // Both manifests are still reported in full.
    assert!(
        stdout.contains("express") && stdout.contains("chalk"),
        "stdout: {stdout}"
    );
}

/// A finding the answered half of an uncertified manifest established still fails the
/// build: only *passing* over that manifest was in doubt.
#[test]
fn certify_answered_still_fails_on_a_finding_in_an_uncertified_manifest() {
    let (_tmp, dir, config, _) = mixed_deno_project("gate_certify_finding", "^4.0.0");
    write_answered_package_json(&dir);

    let (stdout, stderr, code) = outcome(&check(
        &dir,
        &config,
        &["--fail-on", "outdated", "--certify-answered"],
    ));
    assert_eq!(code, 1, "stdout: {stdout}\nstderr: {stderr}");
    assert!(stderr.contains("is not certified"), "stderr: {stderr}");
}

/// With nothing fully answered there is nothing to certify, and certifying the empty set
/// would be the vacuous pass the gate exists to refuse.
#[test]
fn certify_answered_refuses_a_run_with_no_fully_answered_manifest() {
    let (_tmp, dir, config, jsr_authority) = mixed_deno_project("gate_certify_nothing", "^5.0.0");

    let (stdout, stderr, code) = outcome(&check(
        &dir,
        &config,
        &["--fail-on", "vulnerable", "--certify-answered"],
    ));
    assert_eq!(code, 2, "stdout: {stdout}\nstderr: {stderr}");
    assert!(
        stderr.contains(&format!(
            "cannot honour --fail-on: the npm ({jsr_authority}) registry did not answer"
        )),
        "stderr: {stderr}"
    );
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
}
