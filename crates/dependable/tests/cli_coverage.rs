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
        // On a runner these add an annotation that repeats each gap on stderr.
        .env_remove("GITHUB_ACTIONS")
        .env_remove("GITHUB_WORKSPACE")
        .env_remove("GITHUB_STEP_SUMMARY")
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

/// A lockfile that is switched off was not checked, however it was switched off and
/// wherever it is.
#[test]
fn an_ignored_lockfile_fails_by_name_until_it_is_acknowledged() {
    let repo = tempfile::tempdir().expect("tempdir");
    std::fs::create_dir(repo.path().join(".git")).unwrap();
    write(
        repo.path(),
        "Cargo.toml",
        "[workspace]\nmembers = [\"a\"]\n",
    );
    write(
        repo.path(),
        "a/Cargo.toml",
        "[package]\nname = \"a\"\nversion = \"1.0.0\"\n",
    );
    write(
        repo.path(),
        "Cargo.lock",
        "version = 4\n\n[[package]]\nname = \"a\"\nversion = \"1.0.0\"\n",
    );
    let ignored = "Cargo.lock: this lockfile was ignored";
    let (_, stderr, code) = check(repo.path(), &[]);
    assert_eq!(code, 0, "{stderr}");
    assert!(!stderr.contains(ignored), "{stderr}");

    for args in [
        &["--no-lock-file"][..],
        // Neither of these finds it by looking through the folder.
        &["--manifest", "a/Cargo.toml", "--no-lock-file"][..],
        &["a", "--no-lock-file"][..],
        &["--manifest-glob", "a/*", "--no-lock-file"][..],
    ] {
        let (_, stderr, code) = check(repo.path(), args);
        assert_eq!(code, 2, "{args:?}: {stderr}");
        assert_eq!(stderr.matches(ignored).count(), 1, "{args:?}: {stderr}");
    }

    write(
        repo.path(),
        ".dependable.toml",
        "[global]\nlock_file = false\n",
    );
    for args in [&[][..], &["--manifest", "Cargo.lock"][..]] {
        let (_, stderr, code) = check(repo.path(), args);
        assert_eq!(code, 2, "{args:?}: {stderr}");
        assert_eq!(stderr.matches(ignored).count(), 1, "{args:?}: {stderr}");
    }
    write(
        repo.path(),
        ".dependable.toml",
        "[global]\nlock_file = false\n\n[[acknowledge]]\npath = \"Cargo.lock\"\n\
         reason = \"ranges only\"\n",
    );
    assert_eq!(check(repo.path(), &[]).2, 0);
}

/// A lockfile that has nothing to do with the manifest named is not reported for it.
#[test]
fn a_lockfile_of_another_project_is_not_reported_as_ignored() {
    let repo = repository();
    write(repo.path(), "Cargo.lock", "version = 4\n");
    write(
        repo.path(),
        "Cargo.toml",
        "[workspace]\nexclude = [\"b\"]\n",
    );
    write(
        repo.path(),
        "b/Cargo.toml",
        "[package]\nname = \"b\"\nversion = \"1.0.0\"\n",
    );
    let (_, stderr, code) = check(
        repo.path(),
        &["--manifest", "b/Cargo.toml", "--no-lock-file"],
    );
    assert_eq!(code, 0, "{stderr}");
}

#[test]
fn no_lock_file_is_rejected_with_a_lockfile() {
    let repo = repository();
    write(repo.path(), "Cargo.lock", "version = 4\n");
    let (stdout, stderr, code) =
        check(repo.path(), &["--manifest", "Cargo.lock", "--no-lock-file"]);
    assert_eq!(code, 2, "{stdout}{stderr}");
    assert!(stdout.is_empty(), "{stdout}");
    assert!(
        stderr.contains("`--no-lock-file` cannot be used with `--manifest Cargo.lock`"),
        "{stderr}"
    );
}

#[cfg(unix)]
#[test]
fn a_manifest_behind_a_symlink_fails_by_name_until_it_is_acknowledged() {
    let outside = tempfile::tempdir().expect("tempdir");
    write(outside.path(), "a/Cargo.toml", "[dependencies]\n");
    let repo = repository();
    std::os::unix::fs::symlink(outside.path(), repo.path().join("libs")).unwrap();
    let (_, stderr, code) = check(repo.path(), &[]);
    assert_eq!(code, 2, "{stderr}");
    let printed = stderr
        .split_whitespace()
        .find_map(|word| word.strip_suffix("Cargo.toml:"))
        .map(|dir| format!("{dir}Cargo.toml"))
        .unwrap_or_else(|| panic!("it is not named: {stderr}"));
    write(
        repo.path(),
        ".dependable.toml",
        &format!("[[acknowledge]]\npath = \"{printed}\"\nreason = \"scanned there\"\n"),
    );
    let (_, stderr, code) = check(repo.path(), &[]);
    assert_eq!(code, 0, "{stderr}");
}

/// A lockfile that lists its packages in a way this does not read is not an empty one.
#[test]
fn a_malformed_lockfile_fails_by_name_and_an_empty_one_passes() {
    let npm = ("package.json", r#"{"name": "a"}"#);
    let python = (
        "pyproject.toml",
        "[project]\nname = \"a\"\nversion = \"1.0.0\"\n",
    );
    let cargo = (
        "Cargo.toml",
        "[package]\nname = \"a\"\nversion = \"1.0.0\"\n",
    );
    for ((manifest, declares), lockfile, malformed, empty) in [
        (
            ("Package.swift", "// swift-tools-version:5.9\n"),
            "Package.resolved",
            "{}",
            r#"{"pins": [], "version": 2}"#,
        ),
        (
            ("Package.swift", "// swift-tools-version:5.9\n"),
            "Package.resolved",
            r#"{"pins": [], "version": 9}"#,
            r#"{"object": {"pins": []}, "version": 1}"#,
        ),
        (
            ("composer.json", "{}"),
            "composer.lock",
            r#"{"packages": [{"version": "1.0.0"}], "packages-dev": []}"#,
            r#"{"packages": [], "packages-dev": []}"#,
        ),
        (
            ("pubspec.yaml", "name: a\n"),
            "pubspec.lock",
            "packages: [http]\n",
            "packages: {}\n",
        ),
        (
            npm,
            "package-lock.json",
            r#"{"lockfileVersion": 3, "packages": []}"#,
            r#"{"lockfileVersion": 3, "packages": {"": {"name": "a"}}}"#,
        ),
        (
            npm,
            "bun.lock",
            r#"{"workspaces": {"": {"name": "a"}}, "packages": []}"#,
            r#"{"workspaces": {"": {"name": "a"}}, "packages": {}}"#,
        ),
        (
            npm,
            "pnpm-lock.yaml",
            "lockfileVersion: '9.0'\nimporters: {.: {}}\npackages: none\n",
            "lockfileVersion: '9.0'\nimporters: {.: {}}\n",
        ),
        (
            python,
            "uv.lock",
            "version = 1\npackage = \"a\"\n",
            "version = 1\n[[package]]\nname = \"a\"\nsource = { virtual = \".\" }\n",
        ),
        (
            python,
            "poetry.lock",
            "package = \"a\"\n[metadata]\nlock-version = \"2.1\"\n",
            "package = []\n[metadata]\nlock-version = \"2.1\"\n",
        ),
        (
            cargo,
            "Cargo.lock",
            "version = 4\npackage = \"a\"\n",
            "version = 4\n[[package]]\nname = \"a\"\nversion = \"1.0.0\"\n",
        ),
    ] {
        let repo = repository();
        write(repo.path(), manifest, declares);
        write(repo.path(), lockfile, malformed);
        let (_, stderr, code) = check(repo.path(), &[]);
        assert_eq!(code, 2, "{lockfile}: {stderr}");
        assert!(
            stderr.contains(&format!("{lockfile}: could not be parsed")),
            "{lockfile}: {stderr}"
        );
        write(repo.path(), lockfile, empty);
        let (_, stderr, code) = check(repo.path(), &[]);
        assert_eq!(code, 0, "{lockfile}: {stderr}");
    }
}

/// None of these is looked up, so each is known only by the gap it gives.
#[test]
fn an_entry_that_is_not_from_a_registry_fails_by_name() {
    for (manifest, declares, said) in [
        (
            "pubspec.yaml",
            "dependencies:\n    forked:\n        git: https://example.com/a.git\n",
            "forked",
        ),
        (
            "pubspec.yaml",
            "dependencies:\n  http: ^1.0.0\n bad: x\n",
            "could not be parsed",
        ),
        (
            "mix.exs",
            "defp deps do\n  [{:forked, github: \"a/forked\"}]\nend\n",
            "forked",
        ),
        (
            "mix.exs",
            "def project, do: [deps: Shared.deps()]\n",
            "outside this file",
        ),
        (
            "mix.exs",
            "def project, do: [deps: [Shared.package(:plug)]]\n",
            "outside this file",
        ),
        (
            "mix.exs",
            "def project, do: [deps: deps()]\ndefp deps, do: Enum.map([:plug], &{&1, \"1.0.0\"})\n",
            "code this tool does not run",
        ),
        (
            "mix.exs",
            "def project, do: base()\ndefp base, do: Keyword.new(libs())\n",
            "code this tool does not run",
        ),
        (
            "pyproject.toml",
            "[tool.pdm.dev-dependencies]\ndev = [\"-e git+https://example.com/a.git#egg=forked\"]\n",
            "forked",
        ),
    ] {
        let repo = repository();
        write(repo.path(), manifest, declares);
        let (_, stderr, code) = check(repo.path(), &[]);
        assert_eq!(code, 2, "{declares}: {stderr}");
        assert!(stderr.contains(manifest), "{declares}: {stderr}");
        assert!(stderr.contains(said), "{declares}: {stderr}");
    }
    let repo = repository();
    write(
        repo.path(),
        "mix.exs",
        "defp deps do\n  [\n    # {:old, \"~> 1.0\"}\n  ]\nend\ndefp f, do: {:error, \"message\"}\n",
    );
    let (stdout, stderr, code) = check(repo.path(), &[]);
    assert_eq!(code, 0, "{stdout}{stderr}");
}
