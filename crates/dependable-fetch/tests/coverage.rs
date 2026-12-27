//! What a check could not verify has to be recorded, never left to look clean.

use std::path::Path;
use std::sync::Arc;

use dependable_fetch::core::GapKind;
use dependable_fetch::{
    Checker, Ecosystem, HexFetcher, ManifestCheck, NpmFetcher, PackagistFetcher, PubDevFetcher,
    PyPiFetcher, build_client,
};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

const MANIFEST: &str = "[package]\nname = \"app\"\nversion = \"0.1.0\"\n\n[dependencies]\n";

fn index_line(name: &str, version: &str) -> String {
    format!(
        "{{\"name\":\"{name}\",\"vers\":\"{version}\",\"deps\":[],\"cksum\":\"\",\"features\":{{}},\"yanked\":false}}\n"
    )
}

/// A registry serving `time` 0.1.45 and an advisory source that knows of nothing.
async fn clean_server() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/ti/me/time"))
        .respond_with(ResponseTemplate::new(200).set_body_string(index_line("time", "0.1.45")))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/querybatch"))
        .respond_with(|request: &Request| {
            let body = String::from_utf8_lossy(&request.body).into_owned();
            let answers = vec!["{}"; body.matches("\"package\":").count()].join(",");
            ResponseTemplate::new(200).set_body_string(format!("{{\"results\":[{answers}]}}"))
        })
        .mount(&server)
        .await;
    server
}

async fn check(server: &MockServer, dir: &Path) -> ManifestCheck {
    Checker::builder()
        .http_client(build_client().unwrap())
        .rust_registry(server.uri(), None)
        .osv_url(format!("{}/v1/querybatch", server.uri()))
        .disk_cache(false)
        .build()
        .unwrap()
        .check_path(dir.join("Cargo.toml"))
        .await
        .unwrap()
}

/// A repository holding `deps` and, when given, a `Cargo.lock`.
fn project(deps: &str, lock: Option<&str>) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join(".git")).unwrap();
    std::fs::write(dir.path().join("Cargo.toml"), format!("{MANIFEST}{deps}")).unwrap();
    if let Some(lock) = lock {
        std::fs::write(dir.path().join("Cargo.lock"), lock).unwrap();
    }
    dir
}

const TIME_LOCK: &str = "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"time\"]\n\n[[package]]\nname = \"time\"\nversion = \"0.1.45\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n";

fn kinds(check: &ManifestCheck) -> Vec<GapKind> {
    check.coverage.gaps().iter().map(|gap| gap.kind).collect()
}

#[tokio::test]
async fn a_locked_package_with_a_complete_scan_is_verified() {
    let server = clean_server().await;
    let dir = project("time = \"0.1\"\n", Some(TIME_LOCK));
    let check = check(&server, dir.path()).await;
    assert_eq!(kinds(&check), []);
    assert_eq!(check.coverage.verified(), 1);
}

#[tokio::test]
async fn a_lockfile_that_does_not_parse_is_a_gap_naming_the_lockfile() {
    let server = clean_server().await;
    let dir = project("time = \"0.1\"\n", Some("version = 4\n<<<<<<< HEAD\n"));
    let check = check(&server, dir.path()).await;
    let gap = &check.coverage.gaps()[0];
    assert_eq!(gap.kind, GapKind::Malformed);
    assert!(gap.path.ends_with("Cargo.lock"), "{}", gap.path);
}

#[tokio::test]
async fn a_lockfile_that_cannot_be_read_is_a_gap() {
    let server = clean_server().await;
    let dir = project("time = \"0.1\"\n", None);
    std::fs::write(dir.path().join("Cargo.lock"), [0xff, 0xfe, 0x00]).unwrap();
    let check = check(&server, dir.path()).await;
    assert!(
        kinds(&check).contains(&GapKind::Unreadable),
        "{:?}",
        check.coverage.gaps()
    );
}

#[tokio::test]
async fn a_range_with_no_lockfile_has_no_exact_version_to_verify() {
    let server = clean_server().await;
    let dir = project("time = \"0.1\"\n", None);
    let check = check(&server, dir.path()).await;
    assert_eq!(
        kinds(&check),
        [GapKind::PartialTree, GapKind::NoExactVersion]
    );
    assert_eq!(check.coverage.verified(), 0);
}

/// Every `partial-tree` gap of the manifest `name`, by the file it is about.
async fn partial(files: &[(&str, &str)], name: &str, read_lockfiles: bool) -> Vec<String> {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join(".git")).unwrap();
    for (name, content) in files {
        let path = dir.path().join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }
    // No registry has any of them, which is a gap of its own.
    let server = clean_server().await;
    let nowhere = server.uri();
    let client = build_client().unwrap();
    let check = Checker::builder()
        .rust_registry(&nowhere, None)
        .registry(
            Ecosystem::Npm,
            Arc::new(NpmFetcher::with_registry(client.clone(), &nowhere)),
        )
        .registry(
            Ecosystem::Python,
            Arc::new(PyPiFetcher::with_registry(client.clone(), &nowhere)),
        )
        .registry(
            Ecosystem::Php,
            Arc::new(PackagistFetcher::with_registry(client.clone(), &nowhere)),
        )
        .registry(
            Ecosystem::Dart,
            Arc::new(PubDevFetcher::with_registry(client.clone(), &nowhere)),
        )
        .registry(
            Ecosystem::Elixir,
            Arc::new(HexFetcher::with_registry(client.clone(), &nowhere)),
        )
        .http_client(client)
        .osv_url(format!("{nowhere}/v1/querybatch"))
        .read_lockfiles(read_lockfiles)
        .disk_cache(false)
        .build()
        .unwrap()
        .check_path(dir.path().join(name))
        .await
        .unwrap();
    let gaps = check.coverage.gaps().iter();
    gaps.filter(|gap| gap.kind == GapKind::PartialTree)
        .map(|gap| {
            assert!(gap.kind.is_acknowledgeable() && gap.package.is_none());
            gap.path.rsplit('/').next().unwrap_or_default().to_owned()
        })
        .collect()
}

/// A manifest of each kind with a lockfile, pinning one package exactly, then the same
/// project installing nothing, and an empty lockfile it accepts.
const PINNED: [(&str, &str, &str, &str, &str); 6] = [
    (
        "Cargo.toml",
        "[package]\nname = \"app\"\n[dependencies]\ntime = \"=0.1.45\"\n",
        "[package]\nname = \"app\"\n[dependencies]\nown = { path = \"own\" }\n",
        "Cargo.lock",
        "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n",
    ),
    (
        "package.json",
        r#"{"name": "app", "dependencies": {"express": "4.18.2"}}"#,
        r#"{"name": "app", "overrides": {"express": "4.18.2"}}"#,
        "package-lock.json",
        r#"{"lockfileVersion": 3, "packages": {"": {"name": "app"}}}"#,
    ),
    (
        "pyproject.toml",
        "[project]\nname = \"app\"\ndependencies = [\"flask==3.0.0\"]\n",
        "[project]\nname = \"app\"\ndependencies = []\n",
        "uv.lock",
        "version = 1\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { virtual = \".\" }\n",
    ),
    (
        "composer.json",
        r#"{"require": {"php": ">=8.1", "monolog/monolog": "3.5.0"}}"#,
        r#"{"require": {"php": ">=8.1"}}"#,
        "composer.lock",
        r#"{"packages": [], "packages-dev": []}"#,
    ),
    (
        "pubspec.yaml",
        "name: app\ndependencies:\n  http: 1.2.0\n",
        "name: app\ndependencies:\n  own:\n    path: own\n",
        "pubspec.lock",
        "packages: {}\n",
    ),
    (
        "mix.exs",
        "defmodule A.MixProject do\n  use Mix.Project\n  def project do\n    [app: :a, deps: deps()]\n  end\n  defp deps do\n    [{:jason, \"== 1.4.1\"}]\n  end\nend\n",
        "defmodule A.MixProject do\n  use Mix.Project\n  def project do\n    [app: :a, deps: deps()]\n  end\n  defp deps do\n    []\n  end\nend\n",
        "mix.lock",
        "%{\n}\n",
    ),
];

/// Exact pins say nothing about what the pinned packages bring in.
#[tokio::test]
async fn exact_pins_without_a_lockfile_are_a_gap_naming_the_manifest() {
    for (name, pinned, nothing, _, _) in PINNED {
        assert_eq!(partial(&[(name, pinned)], name, true).await, [name]);
        let none = partial(&[(name, nothing)], name, true).await;
        assert!(none.is_empty(), "{name}: {none:?}");
    }
}

#[tokio::test]
async fn a_lockfile_that_was_read_or_is_a_gap_leaves_no_partial_tree() {
    for (name, pinned, _, lockfile, content) in PINNED {
        for content in [content, "<<<<<<< HEAD"] {
            let files = [(name, pinned), (lockfile, content)];
            let found = partial(&files, name, true).await;
            assert!(found.is_empty(), "{name}, {content}: {found:?}");
        }
    }
    let files = [(PINNED[1].0, PINNED[1].1), ("yarn.lock", "")];
    let found = partial(&files, "package.json", true).await;
    assert!(found.is_empty(), "{found:?}");
}

/// The lockfile is what was not checked, so it is named and the manifest is not.
#[tokio::test]
async fn a_lockfile_that_is_switched_off_is_the_one_gap() {
    for (name, pinned, nothing, lockfile, content) in PINNED {
        for manifest in [pinned, nothing] {
            // A broken one is there all the same.
            for content in [content, "<<<<<<< HEAD"] {
                let files = [(name, manifest), (lockfile, content)];
                assert_eq!(partial(&files, name, false).await, [lockfile], "{content}");
            }
        }
        assert_eq!(partial(&[(name, pinned)], name, false).await, [name]);
    }
}

const UV: &str = "version = 1\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { editable = \".\" }\n";
const UV_TOOL: &str = "dependencies = [{ name = \"tool\" }]\n\n[[package]]\nname = \"tool\"\nversion = \"1.5\"\nsource = { registry = \"https://pypi.org/simple\" }\n";
const UV_SIBLING: &str = "dependencies = [{ name = \"tool\" }]\n\n[[package]]\nname = \"tool\"\nversion = \"1.5\"\nsource = { editable = \"tool\" }\n";
const POETRY: &str = "[[package]]\nname = \"flask\"\nversion = \"3.0.0\"\n[package.dependencies]\ntool = \"*\"\n\n[[package]]\nname = \"tool\"\nversion = \"1.5\"\n\n[metadata]\nlock-version = \"2.1\"\n";

/// A lockfile that was read lists what the project installs, not what building it does.
#[tokio::test]
async fn a_build_requirement_the_lockfile_leaves_out_is_a_partial_tree() {
    let app = |more: &str| format!("[project]\nname = \"app\"\n{more}");
    let builds = |deps: &str, requires: &str| {
        app(&format!(
            "dependencies = [{deps}]\n[build-system]\nrequires = [{requires}]\n"
        ))
    };
    let locked = format!("{UV}{UV_TOOL}");
    let sibling = format!("{UV}{UV_SIBLING}");
    let overridden = "[tool.uv]\noverride-dependencies = [\"tool\"]\n";
    let constrained = "[tool.uv]\nconstraint-dependencies = [\"tool\"]\n";
    let from_git = "[tool.poetry.dependencies]\ntool = { git = \"https://example.invalid/t\" }\n";
    let from_index = "[tool.poetry.dependencies]\ntool = { version = \"*\", source = \"own\" }\n[[tool.poetry.source]]\nname = \"own\"\nurl = \"https://example.invalid/simple\"\npriority = \"explicit\"\n";
    let group = "[dependency-groups]\ndev = [\"tool\"]\n";
    let cases = [
        // Not in the lockfile at all, however many there are and however exact.
        (builds("", r#""tool==1.5""#), "uv.lock", UV, true),
        (builds("", r#""tool", "other>=2""#), "uv.lock", UV, true),
        (
            builds("", r#""tool @ git+https://example.invalid/t""#),
            "uv.lock",
            UV,
            true,
        ),
        // A dependency of the project, at a version the build may use.
        (
            builds(r#""Tool>=1""#, r#""tool""#),
            "uv.lock",
            &locked,
            false,
        ),
        (
            builds(r#""tool""#, r#""tool>=1,<2""#),
            "uv.lock",
            &locked,
            false,
        ),
        (builds("", r#""tool""#) + group, "uv.lock", &locked, false),
        (
            builds(r#""flask", "tool""#, r#""tool==1.5""#),
            "poetry.lock",
            POETRY,
            false,
        ),
        // Another requirement is still left out.
        (
            builds(r#""tool""#, r#""tool", "other""#),
            "uv.lock",
            &locked,
            true,
        ),
        // The build installs another version than the locked one.
        (
            builds(r#""tool""#, r#""tool>=2""#),
            "uv.lock",
            &locked,
            true,
        ),
        // Something else brings it in, or a setting only names it.
        (
            builds(r#""flask""#, r#""tool""#),
            "poetry.lock",
            POETRY,
            true,
        ),
        (
            builds("", r#""tool""#) + overridden,
            "poetry.lock",
            POETRY,
            true,
        ),
        (
            builds("", r#""tool""#) + constrained,
            "poetry.lock",
            POETRY,
            true,
        ),
        // The project takes it from somewhere else.
        (
            builds("", r#""tool""#) + from_git,
            "poetry.lock",
            POETRY,
            true,
        ),
        (
            builds("", r#""tool""#) + from_index,
            "poetry.lock",
            POETRY,
            true,
        ),
        // An extra brings in more than the package does.
        (
            builds(r#""tool""#, r#""tool[x]>=1""#),
            "uv.lock",
            &locked,
            true,
        ),
        (
            builds(r#""tool""#, r#""tool[x]""#),
            "uv.lock",
            &locked,
            true,
        ),
        (
            builds(r#""tool[x]""#, r#""tool[x]>=1""#),
            "uv.lock",
            &locked,
            false,
        ),
        (
            builds(r#""tool[x]""#, r#""tool""#),
            "uv.lock",
            &locked,
            false,
        ),
        // A project beside this one is checked where it is.
        (builds(r#""tool""#, r#""tool""#), "uv.lock", &sibling, false),
        (
            builds("", r#""tool @ file:///x/tool""#),
            "uv.lock",
            UV,
            false,
        ),
        (builds("", ""), "uv.lock", UV, false),
        (app(""), "uv.lock", UV, false),
    ];
    for (manifest, lockfile, content, expected) in cases {
        let files = [("pyproject.toml", manifest.as_str()), (lockfile, content)];
        let expected: &[&str] = if expected { &["pyproject.toml"] } else { &[] };
        let found = partial(&files, "pyproject.toml", true).await;
        assert_eq!(found, expected, "{manifest}");
    }
}

/// However TOML spells a requirement on a package the project locks, its extras count.
#[tokio::test]
async fn an_extra_of_a_build_requirement_is_never_missed() {
    let locked = format!("{UV}{UV_TOOL}");
    let cases = [
        (r#""tool[tool-x]>=1""#, true),
        (r#""""tool[x]>=1""""#, true),
        (r#""""tool[x]""""#, true),
        ("\"\"\"\ntool[x]>=1\"\"\"", true),
        (r#""tool\u005bx]>=1""#, true),
        (r#""tool\u005bx]""#, true),
        (r#""tool[x] (>=1)""#, true),
        (r#""tool[x]; python_version > '3'""#, true),
        // A quote inside the requirement does not open it.
        (r#""""tool[x] ; python_version > "tool" """"#, true),
        (r#""""tool[x] ; python_version > ["tool" """"#, true),
        (r#""tool[x] ; python_version > \"tool;\" ""#, true),
        (r#""tool['tool[]>=1""#, true),
        // No extra to miss.
        (r#""tool; python_version > '3'""#, false),
        (r#""tool (>=1)""#, false),
        ("'tool'", false),
        (r#""tool ; python_version > 'tool'""#, false),
        (r#"'tool ; python_version > "3"', "tool>=1""#, false),
    ];
    for (requirement, expected) in cases {
        let manifest = format!(
            "[project]\nname = \"app\"\ndependencies = [\"tool\"]\n[build-system]\nrequires = [{requirement}]\n"
        );
        let files = [("pyproject.toml", manifest.as_str()), ("uv.lock", &locked)];
        let expected: &[&str] = if expected { &["pyproject.toml"] } else { &[] };
        let found = partial(&files, "pyproject.toml", true).await;
        assert_eq!(found, expected, "{requirement}");
    }
}

/// Whatever became of the lockfile, there is one gap for what was not seen.
#[tokio::test]
async fn a_build_requirement_adds_nothing_to_a_lockfile_that_was_not_read() {
    let manifest = "[build-system]\nrequires = [\"tool\"]\n";
    let alone = [("pyproject.toml", manifest)];
    let ignored = [("pyproject.toml", manifest), ("uv.lock", UV)];
    let broken = [("pyproject.toml", manifest), ("uv.lock", "<<<<<<< HEAD")];
    let name = "pyproject.toml";
    assert_eq!(partial(&alone, name, true).await, [name]);
    assert_eq!(partial(&ignored, name, false).await, ["uv.lock"]);
    // That it is malformed is the gap.
    assert!(partial(&broken, name, true).await.is_empty());
}

/// Only Python builds from packages its lockfile leaves out.
#[tokio::test]
async fn a_locked_cargo_build_dependency_is_no_partial_tree() {
    let manifest = "[package]\nname = \"app\"\n[build-dependencies]\ntime = \"0.1\"\n";
    let files = [("Cargo.toml", manifest), ("Cargo.lock", TIME_LOCK)];
    assert!(partial(&files, "Cargo.toml", true).await.is_empty());
}

#[tokio::test]
async fn an_exact_pin_is_verified_without_a_lockfile() {
    let server = clean_server().await;
    let dir = project("time = \"=0.1.45\"\n", None);
    let check = check(&server, dir.path()).await;
    assert_eq!(kinds(&check), [GapKind::PartialTree]);
    assert_eq!(check.coverage.verified(), 1);
}

#[tokio::test]
async fn a_git_dependency_is_a_gap_and_a_path_dependency_is_not() {
    let server = clean_server().await;
    let dir = project(
        "remote = { git = \"https://example.invalid/remote\" }\nlocal = { path = \"../local\" }\n",
        None,
    );
    let check = check(&server, dir.path()).await;
    let gaps = check.coverage.gaps();
    assert_eq!(gaps.len(), 2, "{gaps:?}");
    // What the git dependency brings in is not known either.
    assert_eq!(gaps[0].kind, GapKind::PartialTree);
    assert_eq!(gaps[1].kind, GapKind::UnidentifiedSource);
    assert_eq!(gaps[1].package.as_ref().unwrap().name, "remote");
}

#[tokio::test]
async fn an_unanswered_scan_verifies_nothing() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/ti/me/time"))
        .respond_with(ResponseTemplate::new(200).set_body_string(index_line("time", "0.1.45")))
        .mount(&server)
        .await;
    let dir = project("time = \"0.1\"\n", Some(TIME_LOCK));
    let check = check(&server, dir.path()).await;
    assert_eq!(kinds(&check), [GapKind::AdvisoriesUnavailable]);
    assert_eq!(check.coverage.verified(), 0);
}

#[tokio::test]
async fn a_package_the_registry_does_not_have_is_a_gap() {
    let server = clean_server().await;
    let dir = project("missing = \"=1.0.0\"\n", None);
    let check = check(&server, dir.path()).await;
    assert_eq!(
        kinds(&check),
        [GapKind::PartialTree, GapKind::NotInRegistry]
    );
}

#[tokio::test]
async fn a_yarn_lockfile_is_named_as_unsupported() {
    let server = clean_server().await;
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join(".git")).unwrap();
    std::fs::write(dir.path().join("package.json"), "{}").unwrap();
    std::fs::write(dir.path().join("yarn.lock"), "# yarn lockfile v1\n").unwrap();
    let check = Checker::builder()
        .http_client(build_client().unwrap())
        .osv_url(format!("{}/v1/querybatch", server.uri()))
        .registry(
            dependable_fetch::Ecosystem::Npm,
            std::sync::Arc::new(dependable_fetch::NpmFetcher::with_registry(
                build_client().unwrap(),
                server.uri(),
            )),
        )
        .disk_cache(false)
        .build()
        .unwrap()
        .check_path(dir.path().join("package.json"))
        .await
        .unwrap();
    let gap = &check.coverage.gaps()[0];
    assert_eq!(gap.kind, GapKind::UnsupportedFormat);
    assert!(gap.path.ends_with("yarn.lock"));
    assert!(gap.detail.contains("not supported"), "{}", gap.detail);
}
