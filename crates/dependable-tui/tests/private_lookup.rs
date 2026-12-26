//! What the UI sends out about a package locked to a registry that is not the public one.
//!
//! Each test takes the path a user does: a project on disk, discovery, the selected row,
//! the lookup it starts and the pane it ends up in. The stand-in servers for the default
//! registry and OSV are then asked what they were told.

use std::fs;
use std::sync::Arc;

use dependable_fetch::{
    Checker, Ecosystem, MavenCentralFetcher, NpmFetcher, PyPiFetcher, ScopedRegistry, build_client,
};
use dependable_tui::app::{Action, App, End};
use dependable_tui::data::{Message, discover_projects, spawn_lookup};
use dependable_tui::model::PackageData;
use dependable_tui::ui;
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use tempfile::TempDir;
use wiremock::matchers::method;
use wiremock::{Mock, MockServer, ResponseTemplate};

/// A server that finds no package and no advisory, whatever it is asked.
async fn stand_in() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_string(r#"{"results":[{}],"vulns":[]}"#))
        .mount(&server)
        .await;
    server
}

/// A checker whose default registries and advisory source are all `server`, and whose
/// `@corp` npm scope is routed to `corp`.
fn checker(server: &MockServer, corp: &str) -> Arc<Checker> {
    let client = build_client().unwrap();
    let uri = server.uri();
    let scope = ScopedRegistry {
        registry: corp.to_owned(),
        token: None,
    };
    let npm = NpmFetcher::with_registry(client.clone(), &uri)
        .with_auth(None, [("@corp".to_owned(), scope)].into());
    let checker = Checker::builder()
        .http_client(client.clone())
        .rust_registry(&uri, None)
        .registry(Ecosystem::Npm, Arc::new(npm))
        .registry(
            Ecosystem::Python,
            Arc::new(PyPiFetcher::with_registry(client, &uri)),
        )
        .osv_url(format!("{uri}/v1/querybatch"))
        .disk_cache(false)
        .build()
        .unwrap();
    Arc::new(checker)
}

/// The UI over a project made of `files`.
fn app(files: &[(&str, &str)]) -> (TempDir, App) {
    let dir = TempDir::new().unwrap();
    for (name, content) in files {
        fs::write(dir.path().join(name), content).unwrap();
    }
    let (projects, _) = discover_projects(dir.path(), 1);
    assert_eq!(projects.len(), 1);
    (dir, App::new(projects))
}

/// Select the `nth` row called `name`, opening everything on the way.
fn select(app: &mut App, name: &str, nth: usize) {
    app.apply(Action::JumpTo(End::Top));
    let mut left = nth;
    for _ in 0..32 {
        if app.selected().is_some_and(|row| row.name == name) {
            if left == 0 {
                return;
            }
            left -= 1;
        }
        app.apply(Action::Expand);
        app.apply(Action::Move(1));
    }
    panic!("no row {nth} named {name}");
}

/// Look up the selection as the event loop does.
async fn look_up(app: &mut App, checker: &Arc<Checker>) {
    let key = app.selected_key().expect("a registry package");
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    spawn_lookup(Arc::clone(checker), key, tx);
    match rx.recv().await {
        Some(Message::Package(key, data)) => app.set_data(key, data),
        other => panic!("not a lookup's answer: {other:?}"),
    }
}

/// Everything on screen, wide enough that no message here is broken over two lines.
fn screen(app: &mut App) -> String {
    let mut terminal = Terminal::new(TestBackend::new(160, 30)).unwrap();
    terminal
        .draw(|frame| {
            ui::draw(frame, app);
        })
        .unwrap();
    let cells = terminal.backend().buffer().content();
    cells
        .chunks(160)
        .map(|row| row.iter().map(|cell| cell.symbol()).collect::<String>() + "\n")
        .collect()
}

/// Whether `server` was sent `name`, in an address or in a body.
async fn was_sent(server: &MockServer, name: &str) -> bool {
    let requests = server.received_requests().await.unwrap();
    requests.iter().any(|request| {
        request.url.as_str().contains(name) || String::from_utf8_lossy(&request.body).contains(name)
    })
}

/// The selected package was asked about nowhere, and the UI says so and why.
async fn assert_withheld(app: &mut App, server: &MockServer, name: &str, why: &str) {
    assert_eq!(app.selected_url(), None, "before the lookup, too");
    look_up(app, &checker(server, &server.uri())).await;
    assert!(!was_sent(server, name).await, "{name} was sent");
    assert_eq!(
        app.selected_url(),
        None,
        "its namesake's page is not its own"
    );
    let screen = screen(app);
    assert!(screen.contains("NOT VERIFIED"), "{screen}");
    assert!(screen.contains("unverified"), "the tree's badge: {screen}");
    assert!(screen.contains(why), "{screen}");
    assert!(!screen.contains("crates.io/crates/"), "{screen}");
    assert!(!screen.contains("pypi.org/project/"), "{screen}");
}

const CARGO_TOML: &str = "[package]\nname = \"app\"\nversion = \"0.1.0\"\n";

/// `shared` twice at one version, from crates.io and from a private registry.
const CARGO_LOCK: &str = r#"
version = 4

[[package]]
name = "app"
version = "0.1.0"
dependencies = [
 "corp-secret",
 "shared 1.0.0 (registry+https://github.com/rust-lang/crates.io-index)",
 "shared 1.0.0 (sparse+https://crates.corp.example/index/)",
]

[[package]]
name = "corp-secret"
version = "1.0.0"
source = "sparse+https://crates.corp.example/index/"

[[package]]
name = "shared"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "shared"
version = "1.0.0"
source = "sparse+https://crates.corp.example/index/"
"#;

#[tokio::test]
async fn a_crate_from_an_alternate_registry_is_not_sent_anywhere() {
    let server = stand_in().await;
    let (_dir, mut app) = app(&[("Cargo.toml", CARGO_TOML), ("Cargo.lock", CARGO_LOCK)]);
    select(&mut app, "corp-secret", 0);
    assert_withheld(
        &mut app,
        &server,
        "corp-secret",
        "comes from crates.corp.example",
    )
    .await;
}

#[tokio::test]
async fn one_name_from_two_registries_is_two_packages() {
    let server = stand_in().await;
    let (_dir, mut app) = app(&[("Cargo.toml", CARGO_TOML), ("Cargo.lock", CARGO_LOCK)]);

    select(&mut app, "shared", 0);
    let public = app.selected_key();
    select(&mut app, "shared", 1);
    assert_ne!(public, app.selected_key());
    assert_withheld(
        &mut app,
        &server,
        "shared",
        "comes from crates.corp.example",
    )
    .await;

    // What was found out about the private one is not said of the public one, which is
    // looked up at both places as it always was.
    select(&mut app, "shared", 0);
    assert!(app.selected_data().is_none());
    assert!(app.selected_url().is_some());
    look_up(&mut app, &checker(&server, &server.uri())).await;
    assert!(matches!(app.selected_data(), Some(PackageData::Ready(_))));
    let requests = server.received_requests().await.unwrap();
    let sent = |path: &str| requests.iter().any(|r| r.url.path() == path);
    assert!(sent("/sh/ar/shared"), "the registry");
    assert!(sent("/v1/querybatch"), "OSV");
}

#[tokio::test]
async fn a_python_package_from_a_private_index_is_not_sent_anywhere() {
    let server = stand_in().await;
    let (_dir, mut app) = app(&[
        (
            "pyproject.toml",
            "[project]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"corp-secret\", \"requests\"]\n",
        ),
        (
            "uv.lock",
            r#"
version = 1

[[package]]
name = "app"
version = "0.1.0"
source = { virtual = "." }
dependencies = [{ name = "corp-secret" }, { name = "requests" }]

[[package]]
name = "corp-secret"
version = "1.0.0"
source = { registry = "https://ci:hunter2@pypi.corp.example/simple" }

[[package]]
name = "requests"
version = "2.0.0"
source = { registry = "https://pypi.org/simple" }
"#,
        ),
    ]);
    select(&mut app, "corp-secret", 0);
    assert_withheld(
        &mut app,
        &server,
        "corp-secret",
        "comes from pypi.corp.example",
    )
    .await;
    assert!(!screen(&mut app).contains("hunter2"));

    select(&mut app, "requests", 0);
    look_up(&mut app, &checker(&server, &server.uri())).await;
    assert!(was_sent(&server, "requests").await);
}

/// No lockfile, so the manifest's exact version is what is looked up, and the registry it
/// names is all that says where the package is from.
#[tokio::test]
async fn a_registry_only_the_manifest_names_counts_too() {
    for (file, content, why) in [
        (
            "Cargo.toml",
            format!(
                "{CARGO_TOML}[dependencies]\ncorp-secret = {{ version = \"=1.0.0\", registry = \"corp\" }}\n"
            ),
            "comes from corp,",
        ),
        // Declared twice, and only the second time with its registry.
        (
            "Cargo.toml",
            format!(
                "{CARGO_TOML}[dependencies]\ncorp-secret = \"=1.0.0\"\n[dev-dependencies]\n\
                 corp-secret = {{ version = \"=1.0.0\", registry = \"corp\" }}\n"
            ),
            "comes from corp,",
        ),
        (
            "requirements.txt",
            "--index-url https://pypi.corp.example/simple\ncorp-secret==1.0.0\n".to_owned(),
            "comes from pypi.corp.example",
        ),
    ] {
        let server = stand_in().await;
        let (_dir, mut app) = app(&[(file, &content)]);
        select(&mut app, "corp-secret", 0);
        assert_withheld(&mut app, &server, "corp-secret", why).await;
    }
}

/// `.npmrc` says which registry has the scope, and the lockfile says the package came from
/// there. So it is asked, and nobody else is.
#[tokio::test]
async fn a_package_from_the_registry_its_scope_is_routed_to_is_looked_up_there() {
    let (server, corp) = (stand_in().await, stand_in().await);
    let lock = format!(
        r#"{{"name":"app","lockfileVersion":3,"packages":{{
            "":{{"name":"app","dependencies":{{"@corp/secret":"1.0.0"}}}},
            "node_modules/@corp/secret":{{"version":"1.0.0",
            "resolved":"{}/@corp/secret/-/secret-1.0.0.tgz"}}}}}}"#,
        corp.uri()
    );
    let (_dir, mut app) = app(&[
        (
            "package.json",
            r#"{"name":"app","dependencies":{"@corp/secret":"1.0.0"}}"#,
        ),
        ("package-lock.json", &lock),
    ]);
    let checker = checker(&server, &corp.uri());
    app.checker = Some(Arc::clone(&checker));
    select(&mut app, "@corp/secret", 0);
    assert_eq!(app.selected_url(), None, "before the lookup");
    look_up(&mut app, &checker).await;
    assert!(!matches!(
        app.selected_data(),
        Some(PackageData::Withheld(_))
    ));
    assert!(was_sent(&corp, "secret").await);
    assert!(!was_sent(&server, "secret").await);

    // An answer does not make the public page of that name this package's.
    assert_eq!(app.selected_url(), None, "after the lookup");
    assert!(!screen(&mut app).contains("npmjs.com"));

    // A link the private registry publishes is the package's own.
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            r#"{"name":"@corp/secret","dist-tags":{"latest":"1.0.0"},
                "repository":{"url":"https://git.corp.example/secret"},
                "versions":{"1.0.0":{"name":"@corp/secret","version":"1.0.0"}}}"#,
        ))
        .mount(&corp)
        .await;
    look_up(&mut app, &checker).await;
    assert_eq!(
        app.selected_url().as_deref(),
        Some("https://git.corp.example/secret")
    );
    assert!(!screen(&mut app).contains("npmjs.com"));
}

/// With no lockfile the source is only the ecosystem's default, so the routing is all that
/// says a name is private.
#[tokio::test]
async fn a_routed_scope_has_no_public_page_without_a_lockfile() {
    let (server, corp) = (stand_in().await, stand_in().await);
    let (_dir, mut app) = app(&[(
        "package.json",
        r#"{"name":"app","dependencies":{"@corp/secret":"1.0.0","left-pad":"1.3.0"}}"#,
    )]);
    let checker = checker(&server, &corp.uri());
    app.checker = Some(Arc::clone(&checker));
    select(&mut app, "@corp/secret", 0);
    assert_eq!(app.selected_url(), None, "before the lookup");
    look_up(&mut app, &checker).await;
    assert_eq!(app.selected_url(), None, "after the lookup");
    assert!(!was_sent(&server, "secret").await);

    select(&mut app, "left-pad", 0);
    let page = Some("https://www.npmjs.com/package/left-pad");
    assert_eq!(app.selected_url().as_deref(), page);
    look_up(&mut app, &checker).await;
    assert_eq!(app.selected_url().as_deref(), page);
}

/// With several Maven repositories, only the answer says which one has a package.
#[tokio::test]
async fn an_artifact_a_private_repository_answered_for_has_no_public_page() {
    let (server, corp) = (stand_in().await, stand_in().await);
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            "<metadata><versioning><versions><version>1.0.0</version></versions></versioning></metadata>",
        ))
        .mount(&corp)
        .await;
    let client = build_client().unwrap();
    let central = "https://repo.maven.apache.org/maven2".to_owned();
    let maven = MavenCentralFetcher::with_registries(client.clone(), [corp.uri(), central]);
    let checker = Checker::builder()
        .http_client(client)
        .registry(Ecosystem::Jvm, Arc::new(maven))
        .osv_url(format!("{}/v1/querybatch", server.uri()))
        .disk_cache(false)
        .build()
        .unwrap();
    let checker = Arc::new(checker);
    let (_dir, mut app) = app(&[(
        "pom.xml",
        "<project><groupId>com.corp</groupId><artifactId>app</artifactId><version>1</version>\
         <dependencies><dependency><groupId>com.corp</groupId><artifactId>secret</artifactId>\
         <version>1.0.0</version></dependency></dependencies></project>",
    )]);
    app.checker = Some(Arc::clone(&checker));
    select(&mut app, "com.corp:secret", 0);
    assert_eq!(app.selected_url(), None, "before the lookup");
    look_up(&mut app, &checker).await;
    assert!(matches!(app.selected_data(), Some(PackageData::Ready(_))));
    assert_eq!(app.selected_url(), None, "after the lookup");
    assert!(!was_sent(&server, "secret").await);
}
