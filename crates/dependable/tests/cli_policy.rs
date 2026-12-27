//! End-to-end: the `[policy]` block of `.dependable.toml` gates `dependable
//! check`'s exit code.
//!
//! Every case here asserts *enforcement*, which is what the `report` feature builds,
//! so the file states that requirement rather than failing a `--no-default-features`
//! run for the absence of a subcommand it never compiled. That a `[policy]` block
//! still **loads** without the feature is asserted in `config::schema_tests`, which
//! runs in both builds.
#![cfg(feature = "report")]
//!
//! Hermetic. The fixture declares nothing but path dependencies, so no registry
//! fetch task and no OSV query is built — yet every declared dependency still
//! yields a result for the policy engine to judge. The license tests have a local
//! server stand in for the registry.
//!
//! Exit codes under test: `0` clean, `1` policy violation (the same code
//! `--fail-on` already produces), `2` a policy that cannot be enforced.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};
use std::thread;

use tempfile::TempDir;

/// A denied package that the fixture actually declares.
const DENY_LEFT_PAD: &str = "[policy]\ndenied_packages = [{ name = \"left-pad\" }]\n";

fn fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sample-policy")
}

/// A config file of our own, so no test reads the repository's real
/// `.dependable.toml`.
///
/// It lives in a fresh scratch directory no other test process can pick, removed
/// when the returned guard drops, so bind the guard to a named variable (`_tmp`, not
/// `_`) for the length of the test.
fn config(name: &str, content: &str) -> (TempDir, PathBuf) {
    let tmp = tempfile::Builder::new()
        .prefix(name)
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("create the scratch directory");
    let path = tmp.path().join("dependable.toml");
    fs::write(&path, content).expect("write the config");
    (tmp, path)
}

/// The binary, as run outside a GitHub Actions job. The suite itself runs in one in CI, where
/// an inherited variable would turn annotations on or write to the job's own summary.
fn dependable() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_dependable"));
    for key in ["GITHUB_ACTIONS", "GITHUB_WORKSPACE", "GITHUB_STEP_SUMMARY"] {
        command.env_remove(key);
    }
    command
}

fn check(config: &Path, extra: &[&str], env: &[(&str, &str)]) -> Output {
    let fixture = fixture();
    let mut args = vec![
        "check",
        fixture.to_str().expect("fixture path"),
        "--config",
        config.to_str().expect("config path"),
    ];
    args.extend_from_slice(extra);
    let mut command = dependable();
    command.args(&args);
    // Inherited overrides would silently change what is under test.
    for key in [
        "DEPENDABLE_NO_POLICY",
        "DEPENDABLE_MAX_CVSS",
        "DEPENDABLE_FAIL_ON_SEVERITY",
        "DEPENDABLE_MAX_MAJOR_BEHIND",
        "DEPENDABLE_FAIL_ON",
        "DEPENDABLE_CONCURRENCY",
    ] {
        command.env_remove(key);
    }
    for (key, value) in env {
        command.env(key, value);
    }
    command.output().expect("run dependable")
}

fn code(output: &Output) -> i32 {
    output.status.code().expect("an exit code")
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn a_denied_package_fails_the_check() {
    let (_tmp, config) = config("policy_denied", DENY_LEFT_PAD);

    let output = check(&config, &["--no-vuln"], &[]);
    let stderr = stderr(&output);

    assert_eq!(code(&output), 1, "stderr: {stderr}");
    // The config key is in the message, so the failing line is the line to edit.
    assert!(stderr.contains("denied_packages"), "stderr: {stderr}");
    assert!(stderr.contains("left-pad"), "stderr: {stderr}");
}

#[test]
fn the_same_run_without_the_rule_passes() {
    // The control: the fixture itself is clean, so exit 1 above came from the
    // policy and nothing else.
    let (_tmp, config) = config("policy_clean", "[policy]\ndenied_packages = []\n");

    let output = check(&config, &["--no-vuln"], &[]);

    assert_eq!(code(&output), 0, "stderr: {}", stderr(&output));
}

#[test]
fn a_cvss_rule_without_vulnerability_scanning_fails_fast() {
    // Every score would be `None`, so the gate would pass vacuously. That is a
    // configuration error, not a pass.
    let (_tmp, config) = config("policy_no_vuln", "[policy]\nmax_cvss = 7.0\n");

    let output = check(&config, &["--no-vuln"], &[]);
    let stderr = stderr(&output);

    assert_eq!(code(&output), 2, "stderr: {stderr}");
    assert!(stderr.contains("max_cvss"), "stderr: {stderr}");
    assert!(stderr.contains("--no-vuln"), "stderr: {stderr}");
}

#[test]
fn a_mistyped_policy_key_fails_the_run_rather_than_disabling_the_gate() {
    let (_tmp, config) = config("policy_typo", "[policy]\nmax_cvvs = 7.0\n");

    let output = check(&config, &["--no-vuln"], &[]);
    let stderr = stderr(&output);

    assert_eq!(code(&output), 2, "stderr: {stderr}");
    assert!(stderr.contains("max_cvvs"), "stderr: {stderr}");
}

#[test]
fn an_unknown_severity_band_fails_the_run_and_lists_the_valid_ones() {
    let (_tmp, config) = config("policy_band", "[policy]\nfail_on_severity = \"nope\"\n");

    let output = check(&config, &["--no-vuln"], &[]);
    let stderr = stderr(&output);

    assert_eq!(code(&output), 2, "stderr: {stderr}");
    assert!(stderr.contains("critical"), "stderr: {stderr}");
}

#[test]
fn a_typo_outside_the_policy_block_is_also_an_error() {
    // This used to assert the opposite: only `[policy]` was strict, and a typo anywhere
    // else was silently dropped. That leniency was not a smaller version of the same
    // safety — it was the hole. A dropped `[global]` key resets the table it is in, so
    // one mistyped character put `fail_on` back to `none` and disarmed the CI gate,
    // with nothing on stderr to say why.
    let (_tmp, config) = config("policy_other_typo", "[global]\nconcurrencyy = 4\n");

    let output = check(&config, &["--no-vuln"], &[]);
    let stderr = stderr(&output);

    assert_eq!(code(&output), 2, "stderr: {stderr}");
    // The message names the offending key and the ones that would have worked.
    assert!(stderr.contains("concurrencyy"), "stderr: {stderr}");
    assert!(stderr.contains("concurrency"), "stderr: {stderr}");
}

/// A `--config` that names a missing file used to be indistinguishable from the
/// unnamed default, so a moved CI config ran on defaults and every `[policy]` gate
/// in it vanished with nothing on stderr.
#[test]
fn a_named_config_that_does_not_exist_refuses_the_run() {
    let (tmp, _config) = config("policy_missing_config", DENY_LEFT_PAD);
    let missing = tmp.path().join("moved.toml");

    let output = check(&missing, &["--no-vuln"], &[]);
    let stderr = stderr(&output);

    assert_eq!(code(&output), 2, "stderr: {stderr}");
    // The same `reading PATH: why` shape as a config that does not parse.
    assert!(
        stderr.contains(&format!("reading {}", missing.display())),
        "stderr: {stderr}"
    );
}

#[test]
fn a_named_config_that_is_a_directory_refuses_the_run() {
    let (tmp, _config) = config("policy_dir_config", DENY_LEFT_PAD);

    let output = check(tmp.path(), &["--no-vuln"], &[]);
    let stderr = stderr(&output);

    assert_eq!(code(&output), 2, "stderr: {stderr}");
    assert!(stderr.contains("not a file"), "stderr: {stderr}");
}

#[test]
fn the_kill_switch_disables_the_gate_without_a_flag() {
    let (_tmp, config) = config("policy_kill_switch", DENY_LEFT_PAD);

    let output = check(&config, &["--no-vuln"], &[("DEPENDABLE_NO_POLICY", "1")]);

    assert_eq!(code(&output), 0, "stderr: {}", stderr(&output));
}

#[test]
fn an_environment_override_reaches_the_same_gate() {
    // No `[policy]` block at all: the rule arrives entirely from the environment,
    // and still hits the "not enforceable" precondition.
    let (_tmp, config) = config("policy_env", "[global]\nconcurrency = 4\n");

    let output = check(&config, &["--no-vuln"], &[("DEPENDABLE_MAX_CVSS", "7.0")]);
    let stderr = stderr(&output);

    assert_eq!(code(&output), 2, "stderr: {stderr}");
    assert!(stderr.contains("max_cvss"), "stderr: {stderr}");
}

#[test]
fn an_unusable_environment_override_is_an_error_not_a_silent_no_op() {
    let (_tmp, config) = config("policy_env_bad", "[global]\nconcurrency = 4\n");

    let output = check(
        &config,
        &["--no-vuln"],
        &[("DEPENDABLE_MAX_CVSS", "very-bad")],
    );
    let stderr = stderr(&output);

    assert_eq!(code(&output), 2, "stderr: {stderr}");
    assert!(stderr.contains("DEPENDABLE_MAX_CVSS"), "stderr: {stderr}");
}

/// A mistyped `DEPENDABLE_FAIL_ON` used to fall through to the config default
/// (`none`), so a workflow typo turned the gate off and every build passed green.
#[test]
fn an_unrecognised_fail_on_level_is_an_error_not_a_disarmed_gate() {
    let (_tmp, config) = config("fail_on_env_bad", "[global]\nconcurrency = 4\n");

    let output = check(
        &config,
        &["--no-vuln"],
        &[("DEPENDABLE_FAIL_ON", "vulnerabilities")],
    );
    let stderr = stderr(&output);

    assert_eq!(code(&output), 2, "stderr: {stderr}");
    assert!(stderr.contains("DEPENDABLE_FAIL_ON"), "stderr: {stderr}");
    assert!(stderr.contains("vulnerabilities"), "stderr: {stderr}");
    assert!(stderr.contains("outdated"), "stderr: {stderr}");
}

/// The recognised spellings still reach the gate, case- and whitespace-insensitively.
#[test]
fn a_recognised_fail_on_level_from_the_environment_still_gates() {
    let (_tmp, config) = config("fail_on_env_good", "[global]\nconcurrency = 4\n");

    // No `--fail-on vulnerable` on the command line: the precondition that rejects
    // it without a scan can only fire if the environment value was read.
    let output = check(
        &config,
        &["--no-vuln"],
        &[("DEPENDABLE_FAIL_ON", " Vulnerable ")],
    );
    let stderr = stderr(&output);

    assert_eq!(code(&output), 2, "stderr: {stderr}");
    assert!(stderr.contains("--fail-on vulnerable"), "stderr: {stderr}");
}

/// An empty value is what an unset workflow expression expands to: it overrides
/// nothing, so the config still governs.
#[test]
fn an_empty_fail_on_level_overrides_nothing() {
    let (_tmp, config) = config("fail_on_env_empty", "[global]\nconcurrency = 4\n");

    let output = check(&config, &["--no-vuln"], &[("DEPENDABLE_FAIL_ON", "")]);

    assert_eq!(code(&output), 0, "stderr: {}", stderr(&output));
}

#[test]
fn an_unparseable_concurrency_is_an_error_not_a_silent_default() {
    let (_tmp, config) = config("concurrency_env_bad", "[global]\nconcurrency = 4\n");

    let output = check(
        &config,
        &["--no-vuln"],
        &[("DEPENDABLE_CONCURRENCY", "ten")],
    );
    let stderr = stderr(&output);

    assert_eq!(code(&output), 2, "stderr: {stderr}");
    assert!(
        stderr.contains("DEPENDABLE_CONCURRENCY"),
        "stderr: {stderr}"
    );
}

#[test]
fn a_violation_is_still_reported_under_quiet() {
    // The findings explain the exit code, so suppressing them would leave a red
    // build with nothing to read.
    let (_tmp, config) = config("policy_quiet", DENY_LEFT_PAD);

    let output = check(&config, &["--no-vuln", "--quiet"], &[]);
    let stderr = stderr(&output);

    assert_eq!(code(&output), 1, "stderr: {stderr}");
    assert!(stderr.contains("denied_packages"), "stderr: {stderr}");
}

#[test]
fn json_output_stays_machine_readable_while_findings_go_to_stderr() {
    let (_tmp, config) = config("policy_json", DENY_LEFT_PAD);

    let output = check(&config, &["--no-vuln", "--format", "json"], &[]);
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = stderr(&output);

    assert_eq!(code(&output), 1, "stderr: {stderr}");
    let document: serde_json::Value = serde_json::from_str(&stdout).expect("stdout is valid JSON");
    let policy = &document["policy"];
    assert_eq!(policy["passed"], false, "{stdout}");
    let violation = &policy["violations"][0];
    assert_eq!(violation["rule"], "denied_packages", "{stdout}");
    assert_eq!(violation["package"], "left-pad", "{stdout}");
    assert!(
        violation["manifest"]
            .as_str()
            .is_some_and(|path| path.contains("sample-policy")),
        "{stdout}"
    );
    assert!(stderr.contains("denied_packages"), "stderr: {stderr}");
}

/// Whoever reads one output only must still learn why the run failed.
#[test]
fn every_output_names_the_violation() {
    let (tmp, config) = config("policy_everywhere", DENY_LEFT_PAD);
    let run = |args: &[&str], env: &[(&str, &str)]| {
        let output = check(&config, &[&["--no-vuln"], args].concat(), env);
        assert_eq!(code(&output), 1, "{}", stderr(&output));
        (
            String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr(&output),
        )
    };

    let (stdout, _) = run(&["--format", "sarif"], &[]);
    let log: serde_json::Value = serde_json::from_str(&stdout).expect("SARIF");
    let results = log["runs"][0]["results"].as_array().expect("results");
    let result = results
        .iter()
        .find(|result| result["ruleId"] == "DEP006")
        .unwrap_or_else(|| panic!("{stdout}"));
    assert_eq!(result["level"], "error");
    let index = usize::try_from(result["ruleIndex"].as_u64().expect("an index")).expect("small");
    let rules = &log["runs"][0]["tool"]["driver"]["rules"];
    assert_eq!(rules[index]["id"], "DEP006");
    assert_eq!(result["properties"]["policyRule"], "denied_packages");

    let (stdout, _) = run(&["--format", "text"], &[]);
    assert!(
        stdout.contains("POLICY-VIOLATION denied_packages left-pad "),
        "{stdout}"
    );
    let (stdout, _) = run(&[], &[]);
    assert!(stdout.contains("policy NOT met (1 violation)"), "{stdout}");

    let summary = tmp.path().join("summary.md");
    let (_, stderr) = run(
        &["--annotations", "always"],
        &[("GITHUB_STEP_SUMMARY", summary.to_str().expect("UTF-8"))],
    );
    let annotation = stderr
        .lines()
        .find(|line| line.contains("title=dependable%3A policy violation::"))
        .unwrap_or_else(|| panic!("{stderr}"));
    assert!(annotation.starts_with("::error "), "{annotation}");
    assert!(annotation.contains("left-pad"), "{annotation}");
    let markdown = fs::read_to_string(&summary).expect("a summary");
    assert!(
        markdown.contains("| violation | `denied_packages` | `left-pad"),
        "{markdown}"
    );
    assert!(!markdown.contains("dependencies found."), "{markdown}");
}

/// A rule nobody could apply is not met either, and a policy that is met says so.
#[test]
fn the_document_tells_a_policy_that_passed_from_one_that_was_not_evaluated() {
    let policy = |name: &str, text: &str| {
        let (tmp, config) = config(name, text);
        let project = tmp.path().join("project");
        fs::create_dir(&project).expect("create the project");
        fs::write(
            project.join("package.json"),
            r#"{"dependencies": {"left-pad": "git+https://git.example/left-pad.git"}}"#,
        )
        .expect("write the manifest");
        let output = dependable()
            .args(["check", "--no-vuln", "--format", "json", "--config"])
            .arg(&config)
            .arg(&project)
            .env_remove("DEPENDABLE_NO_POLICY")
            .env_remove("DEPENDABLE_FAIL_ON")
            .output()
            .expect("run dependable");
        let document: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("stdout is valid JSON");
        document["policy"].clone()
    };
    let met = policy(
        "policy_met",
        "[policy]\ndenied_packages = [{ name = \"nobody\" }]\n",
    );
    assert_eq!(met["passed"], true, "{met}");
    let unknown = policy(
        "policy_unknown",
        "[policy]\nminimum_versions = [{ name = \"left-pad\", min_version = \"1.0.0\" }]\n",
    );
    assert_eq!(unknown["passed"], false, "{unknown}");
    assert_eq!(
        unknown["not_evaluated"][0]["rule"], "minimum_versions",
        "{unknown}"
    );
    assert!(policy("policy_none", "").is_null());
}

#[test]
fn a_policy_message_cannot_control_the_terminal_or_the_runner() {
    let hostile = r"evil\n::stop-commands::t\u001b[31m ##[stop-commands]t";
    let (tmp, config) = config(
        "policy_hostile",
        &format!(
            "[policy]\ndenied_packages = [{{ name = \"{hostile}\" }}]\n\
             minimum_versions = [{{ name = \"{hostile}\", min_version = \"2\" }}]\n"
        ),
    );
    let project = tmp.path().join("project");
    fs::create_dir(&project).expect("create the project");
    fs::write(
        project.join("package.json"),
        format!("{{\"dependencies\": {{\"{hostile}\": \"git+https://git.example/x.git\"}}}}"),
    )
    .expect("write the manifest");
    for (annotations, format) in [
        ("never", "table"),
        ("never", "text"),
        ("never", "json"),
        ("never", "sarif"),
        ("always", "table"),
    ] {
        let output = dependable()
            .args([
                "check",
                "--no-vuln",
                "--format",
                format,
                "--annotations",
                annotations,
                "--config",
            ])
            .arg(&config)
            .arg(&project)
            .env_remove("DEPENDABLE_NO_POLICY")
            .env_remove("DEPENDABLE_FAIL_ON")
            .output()
            .expect("run dependable");
        let stderr = stderr(&output);
        assert_eq!(code(&output), 1, "{stderr}");
        assert!(
            stderr.contains("policy violation: denied_packages"),
            "{stderr}"
        );
        assert!(stderr.contains("policy not evaluated"), "{stderr}");
        assert!(!stderr.contains('\u{1b}'), "{stderr:?}");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("[stop-commands]t"), "{stdout}");
        // An annotation is itself a command, and the runner looks for no second one in it.
        let printed = stderr.lines().filter(|line| !line.starts_with("::error "));
        for line in stdout.lines().chain(printed) {
            assert!(!line.contains("##["), "{format}: {line}");
            assert!(!line.trim_start().starts_with("::"), "{format}: {line}");
        }
        // The only commands the runner may see are the annotations asked for.
        let commands: Vec<_> = stderr
            .lines()
            .filter(|line| line.trim_start().starts_with("::"))
            .collect();
        assert_eq!(commands.is_empty(), annotations == "never", "{stderr}");
        assert!(
            commands.iter().all(|line| line.starts_with("::error ")),
            "{stderr}"
        );
    }
}

/// Serve `documents`, given as `(path, body)`, and 404 for anything else. Returns the
/// address and the paths asked for.
fn registry(
    documents: &'static [(&'static str, &'static str)],
) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let address = format!("http://{}", listener.local_addr().expect("local addr"));
    let asked = Arc::new(Mutex::new(Vec::new()));
    let log = asked.clone();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut request = Vec::new();
            let mut buffer = [0; 4096];
            while !request.ends_with(b"\r\n\r\n") {
                match stream.read(&mut buffer) {
                    Ok(read) if read > 0 => request.extend_from_slice(&buffer[..read]),
                    _ => break,
                }
            }
            let text = String::from_utf8_lossy(&request).into_owned();
            let path = text.split(' ').nth(1).unwrap_or_default().to_owned();
            let found = documents.iter().find(|(at, _)| *at == path);
            log.lock().expect("log").push(path);
            let (code, body) = found.map_or((404, ""), |(_, body)| (200, body));
            let _ = write!(
                stream,
                "HTTP/1.1 {code} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    (address, asked)
}

/// `direct` is MIT since 2.0.0 and was GPL before, `copyleft` is GPL, and nothing is known of
/// `mystery`.
const PACKAGES: &[(&str, &str)] = &[
    (
        "/direct",
        r#"{"versions": {"1.0.0": {}, "2.0.0": {}}, "license": "MIT"}"#,
    ),
    ("/direct/1.0.0", r#"{"license": "GPL-3.0"}"#),
    ("/direct/2.0.0", r#"{"license": "MIT"}"#),
    ("/copyleft/1.0.0", r#"{"license": {"type": "GPL-3.0"}}"#),
    ("/mystery/1.0.0", r"{}"),
];

/// Check an npm project that installs `direct` at the version given, a path and a git
/// dependency, and `transitive` below them, allowing only MIT. `unknown` is
/// `unknown_licenses`.
fn check_licenses(direct: &str, transitive: &str, unknown: &str) -> (i32, String, Vec<String>) {
    let (url, asked) = registry(PACKAGES);
    let (tmp, config) = config(
        "policy_licenses",
        &format!(
            "[npm]\nregistry = \"{url}\"\n\n[policy]\nallowed_licenses = [\"MIT\"]\n\
             unknown_licenses = \"{unknown}\"\n"
        ),
    );
    let project = tmp.path().join("project");
    fs::create_dir_all(project.join("local")).expect("create the project");
    fs::write(
        project.join("package.json"),
        r#"{"name": "app", "dependencies": {"direct": ">=1", "local": "file:local",
            "forked": "git+https://git.example/forked.git"}}"#,
    )
    .expect("write the manifest");
    fs::write(
        project.join("package-lock.json"),
        format!(
            r#"{{"lockfileVersion": 3, "packages": {{
                "": {{"name": "app", "dependencies": {{"direct": ">=1", "local": "file:local",
                    "forked": "git+https://git.example/forked.git"}}}},
                "local": {{"version": "1.0.0"}},
                "node_modules/local": {{"resolved": "local", "link": true}},
                "node_modules/forked": {{"version": "1.0.0",
                    "resolved": "git+https://git.example/forked.git#abc"}},
                "node_modules/direct": {{"version": "{direct}",
                    "resolved": "https://registry.npmjs.org/direct/-/direct-{direct}.tgz"}},
                "node_modules/{transitive}": {{"version": "1.0.0",
                    "resolved": "https://registry.npmjs.org/x/-/x-1.0.0.tgz"}}}}}}"#
        ),
    )
    .expect("write the lockfile");
    let output = dependable()
        .args(["check", "--no-vuln", "--config"])
        .arg(&config)
        .arg(&project)
        .env("DEPENDABLE_NO_CACHE", "1")
        .env("NO_PROXY", "127.0.0.1")
        .env_remove("DEPENDABLE_NO_POLICY")
        .env_remove("DEPENDABLE_FAIL_ON")
        .output()
        .expect("run dependable");
    let asked = asked.lock().expect("log").clone();
    (code(&output), stderr(&output), asked)
}

/// The lines of `stderr` the license rule wrote about `package`.
fn about<'a>(stderr: &'a str, package: &str) -> Vec<&'a str> {
    stderr
        .lines()
        .filter(|line| line.contains("allowed_licenses  ") && line.contains(package))
        .collect()
}

#[test]
fn a_transitive_package_with_a_disallowed_license_fails_the_check() {
    let (code, stderr, asked) = check_licenses("2.0.0", "copyleft", "ignore");

    assert_eq!(code, 1, "{stderr}");
    assert_eq!(about(&stderr, "copyleft 1.0.0").len(), 1, "{stderr}");
    assert!(stderr.contains("license `GPL-3.0` is not in"), "{stderr}");
    assert!(about(&stderr, "direct").is_empty(), "{stderr}");
    assert!(
        !asked
            .iter()
            .any(|path| path.contains("local") || path.contains("forked")),
        "{asked:?}"
    );
}

#[test]
fn an_unknown_license_follows_the_setting_wherever_the_package_is() {
    let (failed, stderr, _) = check_licenses("2.0.0", "mystery", "fail");
    assert_eq!(failed, 1, "{stderr}");
    assert_eq!(about(&stderr, "mystery 1.0.0").len(), 1, "{stderr}");
    let forked = about(&stderr, "forked");
    assert_eq!(forked.len(), 1, "once, not once for each file: {stderr}");
    assert!(
        forked[0].contains("comes from a git repository"),
        "{stderr}"
    );
    assert!(about(&stderr, "local").is_empty(), "{stderr}");

    let (warned, stderr, _) = check_licenses("2.0.0", "mystery", "warn");
    assert_eq!(warned, 0, "{stderr}");
    assert!(about(&stderr, "mystery")[0].contains("warning"), "{stderr}");

    let (ignored, stderr, _) = check_licenses("2.0.0", "mystery", "ignore");
    assert_eq!(ignored, 0, "{stderr}");
}

#[test]
fn a_relicensed_package_is_judged_on_the_version_in_use() {
    let (code, stderr, _) = check_licenses("1.0.0", "mystery", "ignore");

    assert_eq!(code, 1, "{stderr}");
    assert_eq!(about(&stderr, "direct 1.0.0").len(), 1, "{stderr}");
}

/// Live: enrichment → CVSS → gate, end to end against crates.io and OSV.
///
/// The hermetic tests above prove the plumbing; only a real advisory proves the
/// score actually arrives. `time = "=0.2.7"` in the Rust fixture carries a known
/// RUSTSEC advisory, and `max_cvss = 0.1` fails on any rated advisory at all.
#[test]
#[ignore = "hits crates.io and OSV; run with `mise run test:live`"]
fn a_real_advisory_trips_the_cvss_gate() {
    let (_tmp, config) = config("policy_live", "[policy]\nmax_cvss = 0.1\n");
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sample-rust");

    let output = dependable()
        .args([
            "check",
            fixture.to_str().expect("fixture path"),
            "--config",
            config.to_str().expect("config path"),
        ])
        .env_remove("DEPENDABLE_NO_POLICY")
        .env_remove("DEPENDABLE_MAX_CVSS")
        .output()
        .expect("run dependable");
    let stderr = stderr(&output);

    assert_eq!(code(&output), 1, "stderr: {stderr}");
    assert!(stderr.contains("max_cvss"), "stderr: {stderr}");
    assert!(stderr.contains("time"), "stderr: {stderr}");
}
