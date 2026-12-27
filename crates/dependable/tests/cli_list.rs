//! End-to-end: `dependable list` reports the projects in a repository and the
//! dependencies each declares. Hermetic — `list` parses manifests and lockfiles from
//! disk and never touches the network unless `--features` or `--licenses` is passed, and
//! then a local server stands in for the registry.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;

use serde_json::Value;

fn fixture(rel: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(rel)
}

fn run(args: &[&str]) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_dependable"))
        .args(args)
        .env_remove("FORCE_COLOR")
        .env_remove("CLICOLOR_FORCE")
        .env("NO_COLOR", "1")
        .output()
        .expect("run dependable");
    assert!(
        output.status.success(),
        "list failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("utf-8 output")
}

/// The warnings a run printed, which is where an unread manifest is reported.
fn run_stderr(args: &[&str]) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_dependable"))
        .args(args)
        .env_remove("FORCE_COLOR")
        .env_remove("CLICOLOR_FORCE")
        .env("NO_COLOR", "1")
        .output()
        .expect("run dependable");
    assert!(output.status.success(), "list failed");
    String::from_utf8(output.stderr).expect("utf-8 stderr")
}

fn list_json(path: &Path, extra: &[&str]) -> Value {
    let mut args = vec!["list", path.to_str().unwrap(), "--format", "json"];
    args.extend_from_slice(extra);
    serde_json::from_str(&run(&args)).expect("valid JSON")
}

/// One project by name, or a panic naming what was found instead.
fn project<'a>(doc: &'a Value, name: &str) -> &'a Value {
    doc["projects"]
        .as_array()
        .expect("projects array")
        .iter()
        .find(|p| p["name"] == name)
        .unwrap_or_else(|| panic!("no project {name} in {}", doc["projects"]))
}

fn dependency<'a>(project: &'a Value, name: &str) -> &'a Value {
    project["dependencies"]
        .as_array()
        .expect("dependencies array")
        .iter()
        .find(|d| d["name"] == name)
        .unwrap_or_else(|| panic!("no dependency {name}"))
}

#[test]
fn reports_every_project_in_a_workspace_with_its_identity() {
    let doc = list_json(&fixture("sample-workspace"), &[]);
    assert_eq!(doc["schema"], "dependable.list/v1");
    assert_eq!(doc["summary"]["projects"], 3);
    assert_eq!(doc["summary"]["by_ecosystem"]["Rust"], 3);
    // Always emitted, and zero where every list was read: a consumer can read the
    // key unconditionally rather than treating its absence as "none".
    assert_eq!(doc["summary"]["manifests_unread"], 0);

    let app = project(&doc, "app");
    assert_eq!(app["version"], "0.1.0");
    assert_eq!(app["role"], "package");
    // Paths are `/`-separated on every platform: the document is consumed by tooling
    // that joins them with paths from git and other tools, which speak `/`.
    assert_eq!(app["manifest"], "crates/app/Cargo.toml");

    // The workspace root declares no package of its own.
    let root = doc["projects"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["manifest"] == "Cargo.toml")
        .expect("workspace root");
    assert_eq!(root["role"], "workspace");
    assert_eq!(root["name"], Value::Null);
}

/// Every dependency carries where it came from and whether the package itself depends
/// on it — the distinctions an inventory exists to make.
#[test]
fn dependencies_carry_source_kind_and_locked_version() {
    let doc = list_json(&fixture("sample-workspace"), &[]);
    let app = project(&doc, "app");

    let leftpad = dependency(app, "leftpad");
    assert_eq!(leftpad["source"], "registry");
    assert_eq!(leftpad["kind"], "normal");
    assert_eq!(leftpad["direct"], true);
    // The workspace lockfile sits above the member, and is reported by path.
    assert_eq!(leftpad["locked"], "1.2.0");
    assert_eq!(app["lockfile"], "Cargo.lock");

    assert_eq!(dependency(app, "util")["source"], "local");
    assert_eq!(dependency(app, "gitdep")["source"], "git");
}

#[test]
fn no_lock_file_omits_locked_versions() {
    let doc = list_json(&fixture("sample-workspace"), &["--no-lock-file"]);
    let app = project(&doc, "app");
    assert_eq!(app["lockfile"], Value::Null);
    assert_eq!(dependency(app, "leftpad")["locked"], Value::Null);
}

/// npm splits runtime from development dependencies, and an inventory has to preserve
/// the split — a `devDependencies` entry ships with nobody.
#[test]
fn npm_dev_dependencies_are_distinguished() {
    let doc = list_json(&fixture("sample-npm"), &[]);
    let app = project(&doc, "sample-app");
    assert_eq!(app["version"], "0.1.0");
    assert_eq!(app["ecosystem"], "npm");

    assert_eq!(dependency(app, "react")["kind"], "normal");
    assert_eq!(dependency(app, "typescript")["kind"], "dev");
    assert_eq!(dependency(app, "typescript")["locked"], "5.4.2");
    assert_eq!(dependency(app, "local-ui")["source"], "local");
}

/// The text format is one tab-separated record per dependency, project first.
#[test]
fn text_format_emits_one_line_per_dependency() {
    let path = fixture("sample-npm");
    let out = run(&["list", path.to_str().unwrap(), "--format", "text"]);
    let react = out
        .lines()
        .find(|l| l.contains("\treact\t"))
        .expect("a react line");
    let fields: Vec<&str> = react.split('\t').collect();
    assert_eq!(fields[0], "sample-app");
    assert_eq!(fields[1], "npm");
    assert_eq!(fields[2], "package.json");
    assert_eq!(fields[3], "react");
    assert_eq!(fields[4], "^18.0.0");
    assert_eq!(fields[5], "normal");
    assert_eq!(fields[6], "registry");
    assert_eq!(fields[7], "18.0.0");
    // The license field always exists, so the record keeps a fixed arity; it is
    // an em-dash until `--licenses` fetches one.
    assert_eq!(fields[8], "—");
    assert_eq!(fields.len(), 9);
    assert_eq!(out.lines().count(), 4);
}

/// Licenses live on registry metadata, not in a manifest, so `list` must not go
/// looking for them unless it is asked to — this file's whole contract.
#[test]
fn licenses_are_absent_and_offline_unless_asked_for() {
    let doc = list_json(&fixture("sample-npm"), &[]);
    let react = dependency(project(&doc, "sample-app"), "react");
    assert_eq!(
        react.get("license"),
        None,
        "no `license` key without --licenses"
    );
}

/// The opt-in path end to end. Ignored by default: it reaches the real registry.
///
/// `sample-workspace` locks a `leftpad` that was never published, so nothing states its
/// license, whatever that of the newest release is.
#[test]
#[ignore = "network"]
fn licenses_are_reported_when_asked_for() {
    let doc = list_json(&fixture("sample-rust"), &["--licenses"]);
    let tokio = dependency(project(&doc, "sample-rust"), "tokio");
    assert_eq!(tokio["license"], "MIT", "{tokio:?}");

    let doc = list_json(&fixture("sample-workspace"), &["--licenses"]);
    let leftpad = dependency(project(&doc, "app"), "leftpad");
    assert_eq!(leftpad.get("license"), None, "{leftpad:?}");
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

/// `list --features --licenses` asks the configured registry about the version in use, and
/// never about a package that comes from another one.
#[test]
fn what_is_looked_up_comes_from_each_packages_own_registry() {
    let (url, asked) = registry(&[
        (
            "/shared",
            r#"{"versions": {"1.0.0": {}, "2.0.0": {}}, "license": "MIT"}"#,
        ),
        ("/shared/1.0.0", r#"{"license": "GPL-3.0"}"#),
        (
            "/sh/ar/shared",
            r#"{"vers": "1.0.0", "features": {"public": []}}"#,
        ),
    ]);
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("scratch directory");
    let write = |name: &str, content: &str| {
        std::fs::write(tmp.path().join(name), content).expect("write the project");
    };
    write(
        ".dependable.toml",
        &format!("[npm]\nregistry = \"{url}\"\n[rust]\nregistry = \"{url}\"\n"),
    );
    write(
        "package.json",
        r#"{"name": "web", "dependencies": {"shared": ">=1", "secret": "1"}}"#,
    );
    write(
        "package-lock.json",
        r#"{"lockfileVersion": 3, "packages": {
            "": {"name": "web", "dependencies": {"shared": ">=1", "secret": "1"}},
            "node_modules/shared": {"version": "1.0.0",
                "resolved": "https://registry.npmjs.org/shared/-/shared-1.0.0.tgz"},
            "node_modules/secret": {"version": "1.0.0",
                "resolved": "https://npm.corp.example/secret/-/secret-1.0.0.tgz"}}}"#,
    );
    write(
        "Cargo.toml",
        "[package]\nname = \"core\"\n[dependencies]\nshared = \"1\"\n\
         secret = { version = \"1\", registry = \"corp\" }\n\
         [dev-dependencies]\nshared = { version = \"1\", registry = \"corp\" }\n",
    );
    let output = Command::new(env!("CARGO_BIN_EXE_dependable"))
        .args(["list", "--features", "--licenses", "--format", "json"])
        .arg(tmp.path())
        .env("DEPENDABLE_NO_CACHE", "1")
        .env("NO_PROXY", "127.0.0.1")
        .env("CARGO_HOME", tmp.path())
        .output()
        .expect("run dependable");
    let doc: Value = serde_json::from_slice(&output.stdout).expect("valid JSON");

    let web = project(&doc, "web");
    assert_eq!(dependency(web, "shared")["license"], "GPL-3.0");
    assert_eq!(dependency(web, "secret").get("license"), None);
    let features: Vec<_> = project(&doc, "core")["dependencies"]
        .as_array()
        .expect("dependencies")
        .iter()
        .map(|d| (d["name"].as_str(), d["kind"].as_str(), d.get("features")))
        .collect();
    let public = Value::from(vec!["public"]);
    assert_eq!(
        features,
        [
            (Some("shared"), Some("normal"), Some(&public)),
            (Some("secret"), Some("normal"), None),
            (Some("shared"), Some("dev"), None),
        ]
    );
    let asked = asked.lock().expect("log").clone();
    assert!(
        !asked.iter().any(|path| path.contains("secret")),
        "{asked:?}"
    );
}

/// `list` with the color variables set to exactly `env`, whatever the caller exports.
fn run_colored(format: &str, env: &[(&str, &str)]) -> String {
    let path = fixture("sample-npm");
    let mut command = Command::new(env!("CARGO_BIN_EXE_dependable"));
    command.args(["list", path.to_str().unwrap(), "--format", format]);
    for name in ["NO_COLOR", "FORCE_COLOR", "CLICOLOR_FORCE", "CLICOLOR"] {
        command.env_remove(name);
    }
    let output = command.envs(env.iter().copied()).output().expect("run");
    assert!(output.status.success());
    String::from_utf8(output.stdout).expect("utf-8 output")
}

/// Color follows what stdout can show: none down a pipe, some when it is forced, and never
/// in a format a program reads.
#[test]
fn color_is_only_for_a_stdout_that_can_show_it() {
    let forced = [("FORCE_COLOR", "1")];
    assert!(!run_colored("table", &[]).contains('\u{1b}'));
    assert!(run_colored("table", &forced).contains("\u{1b}[36mtypescript\u{1b}["));
    for format in ["json", "text"] {
        assert!(!run_colored(format, &forced).contains('\u{1b}'), "{format}");
    }
}

/// The default format stays human-readable, and now names the package it describes.
#[test]
fn table_format_labels_each_project() {
    let path = fixture("sample-npm");
    let out = run(&["list", path.to_str().unwrap()]);
    assert!(
        out.starts_with("package.json — sample-app v0.1.0 — npm (4 dependencies)"),
        "unexpected header: {out}"
    );
    assert!(
        out.contains("typescript ~5.4.0 (locked 5.4.2) (dev)"),
        "{out}"
    );
}

#[test]
fn manifest_glob_narrows_discovery_without_letting_a_star_cross_a_slash() {
    let root = fixture("sample-monorepo");
    let doc = list_json(
        &root,
        &["--depth", "4", "--manifest-glob", "services/*/Cargo.toml"],
    );

    let manifests: Vec<&str> = doc["projects"]
        .as_array()
        .expect("projects array")
        .iter()
        .map(|p| p["manifest"].as_str().expect("a manifest path"))
        .collect();
    assert_eq!(
        manifests,
        vec!["services/a/Cargo.toml", "services/b/Cargo.toml"],
        "`tools/` is outside the pattern and `services/a/nested/` is a level too deep"
    );
}

#[test]
fn manifest_glob_and_manifest_are_mutually_exclusive() {
    let output = Command::new(env!("CARGO_BIN_EXE_dependable"))
        .args([
            "list",
            "--manifest",
            "Cargo.toml",
            "--manifest-glob",
            "*/Cargo.toml",
        ])
        .output()
        .expect("run dependable");
    assert!(!output.status.success(), "the combination must be rejected");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--manifest-glob"), "{stderr}");
}

/// A member's `dep.workspace = true` states no version of its own, and an inventory that
/// reported it that way would hide both the version in force and where it came from.
#[test]
fn workspace_members_report_the_constraint_the_root_declares() {
    let doc = list_json(&fixture("sample-workspace-inherit"), &[]);

    let app = project(&doc, "app");
    let leftpad = dependency(app, "leftpad");
    assert_eq!(leftpad["constraint"], "1.0.0", "from the root");
    assert_eq!(leftpad["source"], "inherited");
    assert_eq!(leftpad["inherited"], true);
    assert_eq!(leftpad["kind"], "normal");
    // The lockfile is applied *after* inheritance, so the locked version is chosen
    // against the constraint the root supplied rather than against an empty one.
    assert_eq!(leftpad["locked"], "1.0.5");
    assert_eq!(
        app["lockfile"], "Cargo.lock",
        "the fixture's own, not the repo's"
    );

    // The section the *member* declared it in survives inheritance, and so does an
    // alternate registry named only at the root.
    let rightpad = dependency(app, "rightpad");
    assert_eq!(rightpad["constraint"], "2.0.0");
    assert_eq!(rightpad["kind"], "dev");
    assert_eq!(rightpad["registry"], "internal");

    // Every member that opts in gets its own entry, against its own manifest.
    let util = project(&doc, "util");
    assert_eq!(dependency(util, "leftpad")["constraint"], "1.0.0");
    assert_eq!(dependency(util, "leftpad")["inherited"], true);
}

/// Cargo resolves a member's `path` entry to the path whatever the root says about a
/// crate of that name. Matching on the name alone would hand this one the root's version.
#[test]
fn a_path_override_is_not_treated_as_inherited() {
    let doc = list_json(&fixture("sample-workspace-inherit"), &[]);
    let util = dependency(project(&doc, "app"), "util");

    assert_eq!(util["source"], "local");
    assert_eq!(util["inherited"], false);
    assert_eq!(util["constraint"], Value::Null);
}

/// A Cargo root that is also a package inherits its scalars from its **own**
/// `[workspace.package]` table — the table is legal there, and the crate declaring
/// `version.workspace = true` is the same file that holds it. A walk that excludes the
/// asking manifest never finds it, and reports the version as unknown while still
/// flagging it inherited: the inventory says both "there is no version" and "the version
/// came from somewhere else". Dependency inheritance already resolves this case; the
/// scalar axis has to agree.
#[test]
fn a_root_that_is_also_a_package_inherits_its_version_from_itself() {
    let tmp = tempfile::TempDir::new().expect("temp dir");
    std::fs::write(
        tmp.path().join("Cargo.toml"),
        r#"
[workspace]

[workspace.package]
version = "9.9.9"

[package]
name = "selfroot"
version.workspace = true

[dependencies]
serde = "1"
"#,
    )
    .expect("write manifest");

    let doc = list_json(tmp.path(), &[]);
    let root = project(&doc, "selfroot");
    assert_eq!(root["version"], "9.9.9");
    assert_eq!(root["version_inherited"], true);
}

/// A nested Cargo root that is also a package is governed by its **own**
/// `[workspace.package]` table, even when that table has no `version`. Cargo does not
/// fall through to an outer workspace for a field the governing root leaves out, so the
/// inventory reports the version as unknown — still flagged inherited — rather than
/// borrowing the outer root's.
#[test]
fn a_nested_root_without_a_version_does_not_borrow_an_outer_roots() {
    let tmp = tempfile::TempDir::new().expect("temp dir");
    std::fs::write(
        tmp.path().join("Cargo.toml"),
        r#"
[workspace]
exclude = ["inner"]

[workspace.package]
version = "1.2.3"
"#,
    )
    .expect("write outer manifest");
    let inner = tmp.path().join("inner");
    std::fs::create_dir(&inner).expect("create inner dir");
    std::fs::write(
        inner.join("Cargo.toml"),
        r#"
[workspace]

[workspace.package]
edition = "2021"

[package]
name = "innerroot"
version.workspace = true

[dependencies]
serde = "1"
"#,
    )
    .expect("write inner manifest");

    let doc = list_json(tmp.path(), &[]);
    let inner = project(&doc, "innerroot");
    assert_eq!(inner["version"], Value::Null);
    assert_eq!(inner["version_inherited"], true);
}

/// The root's `[workspace.dependencies]` are central declarations, not dependencies of
/// the root — and it inherits nothing, because it is what everything else inherits from.
#[test]
fn the_workspace_root_declares_rather_than_inherits() {
    let doc = list_json(&fixture("sample-workspace-inherit"), &[]);
    let root = doc["projects"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["manifest"] == "Cargo.toml")
        .expect("workspace root");

    assert_eq!(root["role"], "workspace");
    for name in ["leftpad", "rightpad", "util"] {
        let declaration = dependency(root, name);
        assert_eq!(declaration["kind"], "workspace", "{name}");
        assert_eq!(declaration["direct"], false, "{name}");
        assert_eq!(declaration["inherited"], false, "{name}");
    }
}

/// A notice about a manifest that could not be read is advice to enable
/// something, and `[jvm] enabled = false` has already answered it.
///
/// `check`, `fix`, and `report` all gate the notice on the configured ecosystems;
/// `list` read no config at all, so it warned every time — about the one thing the
/// user had explicitly turned off.
#[test]
fn a_disabled_ecosystem_is_not_warned_about() {
    let kotlin = fixture("sample-kotlin");
    let kotlin = kotlin.to_str().expect("utf-8 path");
    let config = fixture("jvm-disabled.toml");
    let config = config.to_str().expect("utf-8 path");

    let default = run_stderr(&["list", kotlin, "--format", "json"]);
    assert!(
        default.contains("legacy/build.gradle") || default.contains("legacy\\build.gradle"),
        "an unread Gradle build is worth saying so about: {default}"
    );

    let disabled = run_stderr(&["list", kotlin, "--format", "json", "--config", config]);
    assert!(
        !disabled.contains("build.gradle"),
        "`[jvm] enabled = false` is an answer, not a question: {disabled}"
    );
}

/// An empty selection is exit 0 — and under `--format json` it is still a
/// document.
///
/// `list --ecosystem csharp --format json | jq '.summary.projects'` is the shape
/// this flag exists for: one shard per ecosystem in a CI matrix. Returning
/// before the document was built made every shard whose ecosystem the repository
/// does not use exit 0 with byte-empty stdout, so `jq` failed to parse — on
/// precisely the ecosystems exit 0 was chosen to keep green. The stderr line
/// saying what was searched is not machine-readable.
///
/// `table` and `text` are unchanged: a human handed an empty table wants the
/// stderr line, not a blank one.
#[test]
fn an_empty_selection_is_an_empty_document_not_empty_stdout() {
    let npm = fixture("sample-npm");

    let filtered = list_json(&npm, &["--ecosystem", "rust"]);
    assert_eq!(filtered["schema"], "dependable.list/v1");
    assert_eq!(filtered["summary"]["projects"], 0);
    assert_eq!(filtered["summary"]["dependencies"], 0);
    assert_eq!(filtered["summary"]["by_ecosystem"], serde_json::json!({}));
    assert!(
        filtered["projects"]
            .as_array()
            .expect("projects array")
            .is_empty()
    );

    // The other way a selection empties: the glob path, which prints its own
    // diagnostic and reached the same byte-empty stdout.
    // A glob that matches nothing is a mistake, so the document comes with exit code 2.
    let path = npm.to_str().expect("utf-8 path");
    let output = Command::new(env!("CARGO_BIN_EXE_dependable"))
        .args([
            "list",
            path,
            "--format",
            "json",
            "--manifest-glob",
            "nope/*",
        ])
        .output()
        .expect("run dependable");
    assert_eq!(output.status.code(), Some(2));
    let globbed: Value = serde_json::from_slice(&output.stdout).expect("valid JSON");
    assert_eq!(globbed["summary"]["projects"], 0);

    for format in ["table", "text"] {
        assert!(
            run(&["list", path, "--format", format, "--ecosystem", "rust"]).is_empty(),
            "{format} says nothing on stdout when nothing was selected"
        );
    }
}

/// However the folder is named, a lockfile inside it is named relative to it, and one above
/// it by its whole path.
#[test]
fn a_lockfile_is_named_relative_to_the_scanned_folder() {
    let locks = |cwd: &Path, path: &str| -> Vec<String> {
        let output = Command::new(env!("CARGO_BIN_EXE_dependable"))
            .args(["list", path, "--format", "json"])
            .current_dir(cwd)
            .output()
            .expect("run dependable");
        let doc: Value = serde_json::from_slice(&output.stdout).expect("valid JSON");
        let projects = doc["projects"].as_array().unwrap().iter();
        projects
            .map(|p| p["lockfile"].as_str().unwrap().to_owned())
            .collect()
    };
    let workspace = fixture("sample-workspace");
    assert_eq!(locks(&workspace, "."), ["Cargo.lock"; 3]);
    let above = locks(&workspace, "crates/app");
    assert!(
        above[0].ends_with("/sample-workspace/Cargo.lock"),
        "{above:?}"
    );
    assert!(!above[0].starts_with("//"), "{above:?}");
}

/// A library is listed whether or not the catalog gives it a version.
#[test]
fn a_catalog_library_without_a_version_is_listed() {
    let doc = list_json(&fixture("sample-kotlin/gradle"), &[]);
    let catalog = &doc["projects"][0];
    for name in [
        "com.fasterxml.jackson.core:jackson-databind",
        "org.yaml:snakeyaml",
    ] {
        let library = dependency(catalog, name);
        assert_eq!(library["constraint"], Value::Null, "{name}");
        assert_eq!(library["source"], "inherited", "{name}");
    }

    let kotlin = fixture("sample-kotlin/gradle");
    let table = run(&["list", kotlin.to_str().unwrap()]);
    let row = table
        .lines()
        .find(|line| line.contains("org.yaml:snakeyaml"))
        .unwrap_or_else(|| panic!("no snakeyaml in {table}"));
    assert!(row.contains("(unresolved)"), "{row}");
}

/// `list` reads manifests only, so anything else would be left out without a word.
#[test]
fn a_named_file_that_is_not_a_manifest_is_an_error_naming_it() {
    let lockfile = fixture("sample-rust/Cargo.lock");
    let config = fixture("sample-rust/README.md");
    for (path, why) in [
        (&lockfile, "is a lockfile"),
        (&config, "is not a manifest this tool can read"),
    ] {
        let path = path.to_str().unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_dependable"))
            .args(["list", "--manifest", path])
            .output()
            .expect("run dependable");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{stderr}");
        assert!(stderr.contains(&format!("{path} {why}")), "{stderr}");
    }
}

/// It used to print the whole workspace.
#[test]
fn a_tree_of_a_package_that_is_not_there_is_an_error_naming_it() {
    let path = fixture("sample-workspace");
    let output = Command::new(env!("CARGO_BIN_EXE_dependable"))
        .args(["tree", path.to_str().unwrap(), "-p", "nosuch"])
        .output()
        .expect("run dependable");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2), "{stderr}");
    assert!(output.stdout.is_empty());
    assert!(stderr.contains("no package named \"nosuch\""), "{stderr}");
}

/// Fail if `output` holds an escape sequence, or a line a GitHub runner would act on.
fn assert_inert(output: &str) {
    assert!(!output.contains('\u{1b}'), "{output:?}");
    assert!(
        !output
            .lines()
            .any(|line| line.trim_start().starts_with("::") || line.contains("##[")),
        "{output}"
    );
}

/// What a repository calls its packages is printed by every command that reads it, so it
/// must neither drive the terminal nor give a workflow command to a CI runner.
#[test]
fn names_and_constraints_cannot_control_the_terminal_or_the_runner() {
    let tmp = tempfile::TempDir::new().expect("temp dir");
    std::fs::write(
        tmp.path().join("package.json"),
        r###"{"name": "app\n::stop-commands::t", "version": "1\u001b[2J",
            "dependencies": {"evil\n::stop-commands::t\t\u001b[31m": "1.0\n::error::x",
                "##[stop-commands]t": "1.0 ##[error]x"}}"###,
    )
    .expect("write the manifest");
    std::fs::write(
        tmp.path().join("Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\n\
         [dependencies]\n\"evil\\n::stop-commands::t\\u001b\\\\\" = \"1.0\"\n\
         \"##[stop-commands]t\" = \"1.0\"\n",
    )
    .expect("write the manifest");
    let path = tmp.path().to_str().expect("a UTF-8 path");

    for format in ["table", "text"] {
        let stdout = run(&["list", path, "--format", format]);
        assert_inert(&stdout);
        assert!(
            stdout.contains(r"evil\n::stop-commands::t\t\u{1b}[31m"),
            "{stdout}"
        );
    }
    for command in ["list", "tree"] {
        let stdout = run(&[command, path, "--format", "json"]);
        assert_inert(&stdout);
        let document: Value = serde_json::from_str(&stdout).expect("JSON");
        assert!(
            document.to_string().contains("\"##[stop-commands]t\""),
            "the document no longer says what the name is: {stdout}"
        );
    }
    let text = run(&["list", path, "--format", "text"]);
    for line in text.lines() {
        assert_eq!(line.split('\t').count(), 9, "{line}");
    }
    for format in ["tree", "dot"] {
        let stdout = run(&["tree", path, "--format", format]);
        assert_inert(&stdout);
        assert!(stdout.contains("::stop-commands::t"), "{stdout}");
    }
    let dot = run(&["tree", path, "--format", "dot"]);
    // The backslash that ends the name does not take the closing quote with it.
    assert!(dot.contains(r#"\\u{1b}\\"];"#), "{dot}");
}

/// A file name can hold a line break too, and notices name files.
#[cfg(unix)]
#[test]
fn a_file_name_cannot_control_the_runner() {
    let tmp = tempfile::TempDir::new().expect("temp dir");
    let dir = tmp.path().join("a\n::stop-commands::t\n");
    std::fs::create_dir(&dir).expect("create the directory");
    std::fs::write(dir.join("package.json"), "{}").expect("write the manifest");
    std::fs::write(dir.join("bun.lockb"), "").expect("write the lockfile");
    std::fs::write(dir.join("Cargo.toml"), "[package]\nname = 1 = 2").expect("write a broken one");

    let output = Command::new(env!("CARGO_BIN_EXE_dependable"))
        .arg("list")
        .arg(tmp.path())
        .env("NO_COLOR", "1")
        .env_remove("FORCE_COLOR")
        .env_remove("CLICOLOR_FORCE")
        .output()
        .expect("run dependable");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("bun.lockb"), "{stderr}");
    assert!(stderr.contains("error: parsing "), "{stderr}");
    assert_inert(&stderr);
    assert_inert(&String::from_utf8_lossy(&output.stdout));
}

/// `dependable list | head -1`: the reader has what it wanted and leaves.
#[test]
fn a_closed_pipe_is_not_a_failure() {
    let path = fixture("sample-workspace");
    let path = path.to_str().expect("a UTF-8 path");
    for args in [
        &["list", path][..],
        &["list", path, "--format", "json"],
        &["list", path, "--format", "text"],
        &["tree", path],
    ] {
        let (reader, writer) = std::io::pipe().expect("a pipe");
        drop(reader);
        let output = Command::new(env!("CARGO_BIN_EXE_dependable"))
            .args(args)
            .stdout(writer)
            .output()
            .expect("run dependable");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(0), "{args:?}: {stderr}");
        assert!(!stderr.contains("panicked"), "{args:?}: {stderr}");
    }
}

/// A .NET project is named by its file. The build files projects share have no name.
#[test]
fn a_dotnet_project_is_named_by_its_file_and_a_shared_file_is_not() {
    let tmp = tempfile::TempDir::new().expect("temp dir");
    let files = [
        ("One.csproj", Some("One")),
        ("Two.fsproj", Some("Two")),
        ("Three.vbproj", Some("Three")),
        ("Directory.Build.props", None),
        ("Directory.Build.targets", None),
    ];
    for (file, _) in files {
        let content = r#"<Project><PackageReference Include="Json" Version="1.0.0" /></Project>"#;
        std::fs::write(tmp.path().join(file), content).expect("write manifest");
    }
    let doc = list_json(tmp.path(), &[]);
    let projects = doc["projects"].as_array().expect("projects array");
    for (file, name) in files {
        let listed = projects
            .iter()
            .find(|p| {
                p["manifest"]
                    .as_str()
                    .is_some_and(|path| path.ends_with(file))
            })
            .unwrap_or_else(|| panic!("no {file} in {doc}"));
        assert_eq!(listed["name"].as_str(), name, "{file}");
    }
}
