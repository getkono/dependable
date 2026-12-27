//! A name routed away from the public registry never reaches the advisory source, whichever
//! way it is asked about and whatever routes it.

mod support;

use std::collections::HashMap;
use std::sync::Arc;

use dependable_fetch::core::GapKind;
use dependable_fetch::{
    Checker, Ecosystem, GoProxyFetcher, MavenCentralFetcher, NpmFetcher, PyPiFetcher,
    ScopedRegistry, build_client,
};
use wiremock::MockServer;

/// Nothing listens here, so nothing about these packages depends on an answer.
const PRIVATE: &str = "http://127.0.0.1:1";

/// Every way a name is routed to a private registry, all at once.
async fn checker(server: &MockServer) -> Checker {
    let client = build_client().unwrap();
    let uri = server.uri();
    let corp = ScopedRegistry {
        registry: PRIVATE.to_owned(),
        token: None,
    };
    let scopes = HashMap::from([("@corp".to_owned(), corp)]);
    let npm = NpmFetcher::with_registry(client.clone(), &uri).with_auth(None, scopes);
    let go =
        GoProxyFetcher::with_proxy(client.clone(), &uri).with_go_env(None, &["corp.example/*"]);
    let maven =
        MavenCentralFetcher::with_registries(client.clone(), [PRIVATE, "http://127.0.0.1:1/other"]);
    Checker::builder()
        .http_client(client.clone())
        .rust_registry(&uri, None)
        .rust_alt_registry("corp", PRIVATE, None)
        .registry(Ecosystem::Npm, Arc::new(npm))
        .registry(Ecosystem::Go, Arc::new(go))
        .registry(Ecosystem::Jvm, Arc::new(maven))
        .registry(
            Ecosystem::Python,
            Arc::new(PyPiFetcher::with_registry(client, &uri)),
        )
        .osv_url(format!("{uri}/v1/querybatch"))
        .disk_cache(false)
        .build()
        .unwrap()
}

async fn server() -> MockServer {
    let server = MockServer::start().await;
    support::mount(&server, &[]).await;
    server
}

/// Whether the advisory source was sent `name`.
async fn sent(server: &MockServer, name: &str) -> bool {
    let all = server.received_requests().await.unwrap();
    all.iter()
        .filter(|r| r.url.path() == "/v1/querybatch")
        .any(|r| String::from_utf8_lossy(&r.body).contains(&format!("\"{name}\"")))
}

#[tokio::test]
async fn a_private_name_is_not_scanned_on_its_own() {
    let server = server().await;
    let checker = checker(&server).await;
    for (ecosystem, name, kind) in [
        (Ecosystem::Npm, "@corp/secret", GapKind::UnidentifiedSource),
        (
            Ecosystem::Go,
            "corp.example/secret",
            GapKind::UnidentifiedSource,
        ),
        // Neither repository answers, so the name may be private.
        (Ecosystem::Jvm, "corp:secret", GapKind::RegistryUnavailable),
    ] {
        let answer = checker.scan_package(ecosystem, name, "1.0.0").await;
        let problem = answer.unwrap().unwrap().problem;
        assert_eq!(problem.expect(name).0, kind, "{name}");
        assert!(!sent(&server, name).await, "{name}");
    }
}

#[tokio::test]
async fn a_public_name_is_scanned_on_its_own() {
    let server = server().await;
    let checker = checker(&server).await;
    for (ecosystem, name) in [
        (Ecosystem::Npm, "left-pad"),
        (Ecosystem::Npm, "@other/thing"),
        (Ecosystem::Go, "github.com/a/b"),
        (Ecosystem::Rust, "serde"),
        (Ecosystem::Python, "requests"),
    ] {
        let answer = checker.scan_package(ecosystem, name, "1.0.0").await;
        assert_eq!(answer.unwrap().unwrap().problem, None, "{name}");
        assert!(sent(&server, name).await, "{name}");
    }
}

/// Through the manifest that declares it, and then through the lockfile that installs it.
#[tokio::test]
async fn a_private_name_in_a_project_is_a_gap_and_is_not_sent() {
    for (name, files) in [
        (
            "@corp/secret",
            &[
                (
                    "package.json",
                    r#"{"name":"app","dependencies":{"@corp/secret":"1.0.0"}}"#,
                ),
                (
                    "package-lock.json",
                    r#"{"name":"app","lockfileVersion":3,"packages":{
                        "":{"name":"app","dependencies":{"@corp/secret":"1.0.0"}},
                        "node_modules/@corp/secret":{"version":"1.0.0",
                        "resolved":"https://registry.npmjs.org/@corp/secret/-/secret-1.0.0.tgz"}}}"#,
                ),
            ][..],
        ),
        (
            "corp.example/secret",
            &[(
                "go.mod",
                "module a.com/app\n\nrequire corp.example/secret v1.0.0\n",
            )],
        ),
        (
            "secret",
            &[
                (
                    "Cargo.toml",
                    "[package]\nname = \"app\"\nversion = \"0.1.0\"\n\n[dependencies]\n\
                     secret = { version = \"1.0.0\", registry = \"corp\" }\n",
                ),
                (
                    "Cargo.lock",
                    "version = 3\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n\
                     dependencies = [\"secret\"]\n\n[[package]]\nname = \"secret\"\n\
                     version = \"1.0.0\"\nsource = \"sparse+https://corp.example/index/\"\n",
                ),
            ],
        ),
        (
            "secret",
            &[
                (
                    "pyproject.toml",
                    "[project]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"secret\"]\n",
                ),
                (
                    "uv.lock",
                    "version = 1\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n\
                     source = { virtual = \".\" }\ndependencies = [{ name = \"secret\" }]\n\n\
                     [[package]]\nname = \"secret\"\nversion = \"1.0.0\"\n\
                     source = { registry = \"https://corp.example/simple\" }\n",
                ),
            ],
        ),
        (
            "secret",
            &[(
                "pyproject.toml",
                "[project]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"secret==1.0.0\"]\n\n\
                 [[tool.pdm.source]]\nname = \"corp\"\nurl = \"https://corp.example/simple\"\n",
            )],
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(".git")).unwrap();
        for (file, content) in files {
            std::fs::write(dir.path().join(file), content).unwrap();
        }
        let server = server().await;
        let checker = checker(&server).await;
        for (at, (file, _)) in files.iter().enumerate() {
            let path = dir.path().join(file);
            let check = match at {
                0 => checker.check_path(&path).await,
                _ => checker.check_lockfile(&path).await,
            }
            .unwrap();
            let gaps = check.coverage.gaps();
            assert!(
                gaps.iter()
                    .any(|gap| gap.kind == GapKind::UnidentifiedSource
                        && gap.package.as_ref().is_some_and(|p| p.name == name)),
                "{file}: {gaps:?}"
            );
            assert_eq!(check.coverage.verified(), 0, "{file}");
            assert!(!sent(&server, name).await, "{file}");
        }
    }
}
