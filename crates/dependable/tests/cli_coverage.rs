//! The exit code has to mean what the README says it means. Each case here once exited 0
//! having checked little or nothing. Hermetic: nothing in this file reaches a network.

use std::path::Path;
use std::process::{Command, Output};

fn check(cwd: &Path, args: &[&str]) -> (String, String, i32) {
    let output: Output = Command::new(env!("CARGO_BIN_EXE_dependable"))
        .arg("check")
        .args(args)
        .arg("--no-cache")
        .env_remove("DEPENDABLE_FAIL_ON")
        .env_remove("DEPENDABLE_NO_VULN")
        .env("HOME", cwd)
        .current_dir(cwd)
        .output()
        .expect("run dependable");
    (
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
        output.status.code().unwrap_or(-1),
    )
}

/// A repository whose one manifest declares nothing, so no request is ever made.
fn repository() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::create_dir(dir.path().join(".git")).unwrap();
    write(dir.path(), "package.json", "{}");
    dir
}

fn write(dir: &Path, name: &str, content: &str) {
    let path = dir.join(name);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

#[test]
fn a_project_with_nothing_to_verify_is_complete() {
    let repo = repository();
    let (stdout, stderr, code) = check(repo.path(), &[]);
    assert_eq!(code, 0, "{stdout}{stderr}");
    assert!(stdout.contains("Verified 0 packages"), "{stdout}");
}

#[test]
fn a_path_that_does_not_exist_fails() {
    let repo = repository();
    for args in [&["nope"][..], &["--manifest", "nope/Cargo.toml"][..]] {
        let (_, stderr, code) = check(repo.path(), args);
        assert_eq!(code, 2, "{args:?}: {stderr}");
        assert!(stderr.contains("does not exist"), "{stderr}");
    }
}

#[test]
fn an_unsupported_lockfile_fails_by_name_until_it_is_acknowledged() {
    let repo = repository();
    write(repo.path(), "web/package.json", "{}");
    write(repo.path(), "web/yarn.lock", "# yarn lockfile v1\n");
    let (_, stderr, code) = check(repo.path(), &["-q"]);
    assert_eq!(code, 2, "{stderr}");
    assert!(
        stderr.contains("web/yarn.lock: yarn.lock is not supported"),
        "{stderr}"
    );

    write(
        repo.path(),
        ".dependable.toml",
        "[[acknowledge]]\npath = \"web/yarn.lock\"\nreason = \"moving to pnpm\"\n",
    );
    let (stdout, stderr, code) = check(repo.path(), &["--format", "json"]);
    assert_eq!(code, 0, "{stderr}");
    assert!(
        stderr.contains("[acknowledged: moving to pnpm]"),
        "{stderr}"
    );
    let json: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(json["coverage"]["complete"], true);
    assert_eq!(json["coverage"]["acknowledged"][0]["path"], "web/yarn.lock");

    // A second one that nobody acknowledged fails again.
    write(repo.path(), "api/package.json", "{}");
    write(repo.path(), "api/yarn.lock", "# yarn lockfile v1\n");
    assert_eq!(check(repo.path(), &[]).2, 2);
}

#[test]
fn one_broken_manifest_does_not_hide_the_others() {
    let repo = repository();
    write(repo.path(), "a/Cargo.toml", "[dependencies\n");
    write(repo.path(), "b/Cargo.toml", "[dependencies]\n");
    let (stdout, stderr, code) = check(repo.path(), &[]);
    assert_eq!(code, 2, "{stderr}");
    assert!(
        stderr.contains("a/Cargo.toml: could not be parsed"),
        "{stderr}"
    );
    assert!(stdout.contains("b/Cargo.toml"), "{stdout}");
}

#[test]
fn the_config_is_the_scanned_projects_and_not_the_callers() {
    let caller = repository();
    write(
        caller.path(),
        ".dependable.toml",
        "[global]\nfail_on = \"none\"\n",
    );
    let other = repository();
    write(other.path(), "yarn.lock", "");
    let target = other.path().to_str().unwrap();
    assert_eq!(check(caller.path(), &[target]).2, 2);

    // From a subdirectory, the repository's own config still applies.
    write(caller.path(), "sub/package.json", "{}");
    write(caller.path(), "sub/yarn.lock", "");
    assert_eq!(check(&caller.path().join("sub"), &[]).2, 0);
}

#[test]
fn a_manifest_past_the_depth_limit_is_reported() {
    let repo = repository();
    write(repo.path(), "a/b/c/Cargo.toml", "[dependencies]\n");
    let (_, stderr, code) = check(repo.path(), &["--depth", "1"]);
    assert_eq!(code, 2, "{stderr}");
    assert!(stderr.contains("a/b/c/Cargo.toml"), "{stderr}");
    assert_eq!(check(repo.path(), &[]).2, 0);
}

#[test]
fn a_blank_reason_or_an_unknown_key_is_a_config_error() {
    let repo = repository();
    for bad in [
        "[[acknowledge]]\npath = \"x\"\nreason = \"\"\n",
        "[[acknowledge]]\npath = \"x\"\n",
        "[[accept]]\nadvisory = \"A\"\npackage = \"p\"\nreason = \"r\"\n",
        "[[accept]]\nadvisory = \"A\"\npackage = \"p\"\nreason = \"r\"\nexpires = \"later\"\n",
        "[swift]\nenabld = false\n",
    ] {
        write(repo.path(), ".dependable.toml", bad);
        assert_eq!(check(repo.path(), &[]).2, 2, "accepted: {bad}");
    }
}
