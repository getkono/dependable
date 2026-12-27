//! End-to-end behaviour of the `report` subcommand.
//!
//! `report` renders one self-contained HTML document. These tests pin where that
//! document goes (stdout by default, a file with `--output`), that the command is
//! advertised on the help screen now that it can do its job, and that a template
//! override which is unknown or malformed is a hard error rather than a silent
//! fall back to the built-in.
//!
//! Hermetic: every rendering test points at a temporary tree whose only manifest
//! belongs to an ecosystem the supplied config disables, so the skip happens at
//! the in-memory registry lookup, before any network access.
#![cfg(feature = "report")]

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

use tempfile::TempDir;

/// An Elixir manifest plus a config disabling Elixir: discovery finds it, the
/// checker declines it, and nothing touches the network.
const MIX_EXS: &str = "defmodule Sample.MixProject do\n  use Mix.Project\n  defp deps do\n    [{:phoenix, \"~> 1.7\"}]\n  end\nend\n";
const DISABLE_ELIXIR: &str = "[elixir]\nenabled = false\n";

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_dependable"))
        .args(args)
        .output()
        .expect("run dependable")
}

/// A fresh scratch directory no other test process can pick, named after `name`.
///
/// The directory is removed when the returned guard drops, so bind it to a named
/// variable (`_tmp`, not `_`) for the length of the test.
fn workdir(name: &str) -> (TempDir, PathBuf) {
    let tmp = tempfile::Builder::new()
        .prefix(name)
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("create the work directory");
    let dir = tmp.path().to_path_buf();
    (tmp, dir)
}

/// A tree with one manifest whose ecosystem the config turns off.
fn hermetic_tree(name: &str) -> (TempDir, PathBuf, PathBuf) {
    let (tmp, dir) = workdir(name);
    fs::write(dir.join("mix.exs"), MIX_EXS).expect("write mix.exs");
    let config = dir.join("dependable.toml");
    fs::write(&config, DISABLE_ELIXIR).expect("write the config");
    (tmp, dir, config)
}

/// A CI job that prints the report has its runner read every line of it.
#[test]
fn a_report_on_stdout_cannot_control_the_runner() {
    let (_tmp, dir) = workdir("report_hostile");
    fs::write(
        dir.join("package.json"),
        r###"{"dependencies": {"evil\n::stop-commands::t": "file:x", "##[stop-commands]t": "file:y"}}"###,
    )
    .unwrap();
    let output = run(&["report", dir.to_str().unwrap(), "--no-vuln"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{stdout}");
    assert!(stdout.contains("&#58;:stop-commands::t"), "{stdout}");
    assert!(stdout.contains("#&#35;[stop-commands]t"), "{stdout}");
    for line in stdout.lines() {
        assert!(!line.contains("##["), "{line}");
        assert!(!line.trim_start().starts_with("::"), "{line}");
    }
}

#[test]
fn report_writes_a_document_to_stdout() {
    let (_tmp, dir, config) = hermetic_tree("report_stdout");

    let out = run(&[
        "report",
        dir.to_str().expect("a UTF-8 path"),
        "--config",
        config.to_str().expect("a UTF-8 path"),
        "--no-vuln",
    ]);

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout.starts_with("<!doctype html>"), "{stdout}");
    assert!(stdout.contains("</html>"), "{stdout}");
    assert!(stdout.contains("1. Executive summary"), "{stdout}");
    // The skip reached the document, not only the console.
    assert!(stdout.contains("Skipped mix.exs"), "{stdout}");
}

/// A manifest the config switches off is skipped, and its lockfile is then not the
/// report's business: a Swift project with no `Package.resolved` must not carry
/// advice on resolving a dependency list nobody asked to read into the document.
#[test]
fn report_carries_no_lockfile_note_for_a_skipped_manifest() {
    let (_tmp, dir) = workdir("report_swift_disabled_no_resolved");
    fs::copy(
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/sample-swift/Package.swift"
        ),
        dir.join("Package.swift"),
    )
    .expect("copy Package.swift");
    let config = dir.join("dependable.toml");
    fs::write(&config, "[swift]\nenabled = false\n").expect("write the config");

    let out = run(&[
        "report",
        dir.to_str().expect("a UTF-8 path"),
        "--config",
        config.to_str().expect("a UTF-8 path"),
        "--no-vuln",
    ]);

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout.contains("Skipped Package.swift"), "{stdout}");
    assert!(
        !stdout.contains("Package.resolved"),
        "a skipped manifest gets no lockfile note; {stdout}"
    );
}

#[test]
fn report_output_flag_writes_a_file_and_leaves_stdout_empty() {
    let (_tmp, dir, config) = hermetic_tree("report_output_file");
    let target = dir.join("report.html");

    let out = run(&[
        "report",
        dir.to_str().expect("a UTF-8 path"),
        "--config",
        config.to_str().expect("a UTF-8 path"),
        "--no-vuln",
        "--output",
        target.to_str().expect("a UTF-8 path"),
    ]);

    assert_eq!(out.status.code(), Some(0));
    assert!(
        out.stdout.is_empty(),
        "stdout must stay clean when --output is given"
    );
    let written = fs::read_to_string(&target).expect("the report file");
    assert!(written.starts_with("<!doctype html>"), "{written}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("wrote"), "{stderr}");
}

#[test]
fn report_on_a_tree_with_no_manifests_says_so_and_exits_zero() {
    let (_tmp, dir) = workdir("report_no_manifests");

    let out = run(&["report", dir.to_str().expect("a UTF-8 path")]);

    assert_eq!(out.status.code(), Some(0));
    assert!(
        out.stdout.is_empty(),
        "nothing to report, nothing on stdout"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("No supported manifests found."), "{stderr}");
}

#[test]
fn report_rejects_an_unknown_template_override_name() {
    let (_tmp, dir, config) = hermetic_tree("report_unknown_override");
    let templates = dir.join("dependable-templates");
    fs::create_dir_all(&templates).expect("create the override directory");
    fs::write(templates.join("sections.html"), "<p>mine</p>").expect("write the override");

    let out = run(&[
        "report",
        dir.to_str().expect("a UTF-8 path"),
        "--config",
        config.to_str().expect("a UTF-8 path"),
        "--no-vuln",
    ]);

    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty(), "a rejected override renders nothing");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("sections.html"), "{stderr}");
    assert!(stderr.contains("report.html"), "the valid set: {stderr}");
    assert!(
        stderr.contains("ecosystems.html"),
        "the valid set: {stderr}"
    );
}

#[test]
fn report_ignores_unrelated_files_in_the_override_directory() {
    let (_tmp, dir, config) = hermetic_tree("report_override_readme");
    let templates = dir.join("dependable-templates");
    fs::create_dir_all(&templates).expect("create the override directory");
    fs::write(templates.join("README.md"), "how to theme this report").expect("write the README");

    let out = run(&[
        "report",
        dir.to_str().expect("a UTF-8 path"),
        "--config",
        config.to_str().expect("a UTF-8 path"),
        "--no-vuln",
    ]);

    assert_eq!(
        out.status.code(),
        Some(0),
        "a README is ignored, not rejected: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn report_rejects_a_malformed_template_override() {
    let (_tmp, dir, config) = hermetic_tree("report_malformed_override");
    let templates = dir.join("dependable-templates");
    fs::create_dir_all(&templates).expect("create the override directory");
    fs::write(templates.join("summary.html"), "{% for x in %}").expect("write the override");

    let out = run(&[
        "report",
        dir.to_str().expect("a UTF-8 path"),
        "--config",
        config.to_str().expect("a UTF-8 path"),
        "--no-vuln",
    ]);

    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty(), "no half-rendered document");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("summary.html"), "{stderr}");
    assert!(
        !stderr.contains("Executive summary"),
        "a broken override must not silently fall back to the built-in: {stderr}"
    );
}

#[test]
fn report_uses_a_supplied_styles_override() {
    let (_tmp, dir, config) = hermetic_tree("report_styles_override");
    let templates = dir.join("dependable-templates");
    fs::create_dir_all(&templates).expect("create the override directory");
    fs::write(
        templates.join("styles.css"),
        "body { color: rebeccapurple }",
    )
    .expect("write the override");

    let out = run(&[
        "report",
        dir.to_str().expect("a UTF-8 path"),
        "--config",
        config.to_str().expect("a UTF-8 path"),
        "--no-vuln",
    ]);

    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("body { color: rebeccapurple }"), "{stdout}");
    assert!(
        !stdout.contains("--accent"),
        "the built-in CSS must be replaced"
    );
}

#[test]
fn report_is_advertised_on_the_help_screen() {
    // It was hidden only while it was a scaffold that could not do its job. That
    // reason has expired.
    let out = run(&["--help"]);

    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    for command in ["check", "list", "tree", "fix", "tui", "report"] {
        assert!(stdout.contains(command), "`{command}` vanished: {stdout}");
    }
}

#[test]
fn report_still_parses_its_own_arguments() {
    let out = run(&["report", "--help"]);

    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    for flag in [
        "--manifest",
        "--config",
        "--depth",
        "--no-vuln",
        "--output",
        "--quiet",
        "--verbose",
    ] {
        assert!(stdout.contains(flag), "`{flag}` is missing: {stdout}");
    }
    // The formats and gates that deliberately do not exist here.
    assert!(!stdout.contains("--format"), "HTML is the format: {stdout}");
    assert!(
        !stdout.contains("--fail-on"),
        "a report never gates a build: {stdout}"
    );
}

/// The one non-hermetic test: a real tree, real crates.io, real OSV.
#[test]
#[ignore = "hits crates.io and OSV; run with `mise run test:live`"]
fn report_renders_a_real_tree_end_to_end() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

    let out = run(&["report", dir, "--depth", "2"]);

    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.starts_with("<!doctype html>"), "{stdout}");
    assert!(stdout.contains("5. Ecosystem breakdown"), "{stdout}");
}

/// Nothing was read in any of these, so there is no document, and success would say there
/// was nothing to read.
#[test]
fn report_on_what_could_not_be_read_fails_and_names_it() {
    let (_tmp, dir) = workdir("report_unread");
    fs::create_dir(dir.join(".git")).expect("mark the repository root");
    fs::create_dir(dir.join("web")).expect("create the project");
    fs::write(dir.join("web/yarn.lock"), "").expect("write yarn.lock");
    fs::write(dir.join("README.md"), "").expect("write the README");
    fs::create_dir(dir.join("broken")).expect("create the broken project");
    fs::write(dir.join("broken/Cargo.toml"), "[dependencies\n").expect("write Cargo.toml");
    let at = |name: &str| dir.join(name).to_str().expect("a UTF-8 path").to_owned();

    for (args, named) in [
        (vec![at("nonexistent")], "nonexistent: this path does not"),
        (vec![at("web")], "web/yarn.lock: "),
        (vec![at("broken")], "broken/Cargo.toml: "),
        (
            vec!["--manifest".to_owned(), at("broken/Cargo.toml")],
            "broken/Cargo.toml: ",
        ),
        (
            vec!["--manifest".to_owned(), at("web/Cargo.toml")],
            "web/Cargo.toml: this file does not exist",
        ),
        (
            vec!["--manifest".to_owned(), at("README.md")],
            "README.md: this is not a manifest",
        ),
    ] {
        let args: Vec<&str> = std::iter::once("report")
            .chain(args.iter().map(String::as_str))
            .collect();
        let out = run(&args);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {stderr}");
        assert!(out.stdout.is_empty(), "{args:?}");
        assert!(stderr.contains(named), "{args:?}: {stderr}");
    }

    fs::write(
        dir.join(".dependable.toml"),
        "[[acknowledge]]\npath = \"web/yarn.lock\"\nreason = \"moving\"\n",
    )
    .expect("write the config");
    let out = run(&["report", &at("web")]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
}

#[test]
fn report_on_a_folder_that_declares_nothing_exits_zero() {
    let (_tmp, dir) = workdir("report_nothing_declared");
    fs::write(dir.join("README.md"), "").expect("write the README");
    let out = run(&["report", dir.to_str().expect("a UTF-8 path")]);
    assert_eq!(out.status.code(), Some(0));
}

/// A lockfile declares nothing, and installs a great deal.
#[test]
fn report_counts_what_a_lockfile_installs() {
    let (_tmp, dir) = workdir("report_lockfile");
    fs::write(dir.join("package.json"), "{\"name\": \"app\"}").expect("write the manifest");
    fs::write(
        dir.join("package-lock.json"),
        r#"{"lockfileVersion": 3, "packages": {"": {"name": "app"},
            "node_modules/a": {"version": "1.0.0"}, "node_modules/b": {"version": "1.0.0"}}}"#,
    )
    .expect("write the lockfile");
    let at = dir.to_str().expect("a UTF-8 path");
    let out = run(&["report", at, "--no-vuln", "--quiet"]);
    let html = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{html}");
    assert!(
        html.contains("package-lock.json</code> — npm (2 packages installed)"),
        "{html}"
    );
    assert!(html.contains("scanning was off"), "{html}");
    // Said under `--quiet` too, or the empty sections read as clean ones.
    assert!(
        html.contains("Vulnerability scanning was disabled"),
        "{html}"
    );
    let manifests = "<span class=\"n\">1</span><span class=\"k\">manifests</span>";
    assert!(html.contains(manifests), "{html}");
}
