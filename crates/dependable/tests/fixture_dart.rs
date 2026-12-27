//! Offline parse of the Dart fixture: dependencies/dev_dependencies, SDK/path
//! skip, lockfile application, and version-offset round-tripping.

use std::path::{Path, PathBuf};

use dependable_fetch::core::{Item, parse};
use dependable_fetch::{ManifestKind, project_lock};

fn fixture(rel: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(rel)
}

fn slice<'a>(content: &'a str, item: &Item) -> &'a str {
    let line = content.lines().nth(item.version_line).unwrap();
    &line[item.version_col_start..item.version_col_end]
}

#[test]
fn parses_pubspec_yaml_and_lockfile() {
    let manifest = std::fs::read_to_string(fixture("sample-dart/pubspec.yaml")).unwrap();
    let mut parsed = parse(ManifestKind::PubspecYaml, &manifest).unwrap();
    project_lock(
        &fixture("sample-dart/pubspec.yaml"),
        ManifestKind::PubspecYaml,
        &manifest,
    )
    .unwrap()
    .expect("its lockfile governs it")
    .annotate(&mut parsed.items, ManifestKind::PubspecYaml.ecosystem());

    // `flutter`/`flutter_test` (SDK) and `local_pkg` (path) are listed and not looked up.
    let names = |checkable| -> Vec<&str> {
        let items = parsed.items.iter();
        let wanted = items.filter(|i| i.is_checkable() == checkable);
        wanted.map(|i| i.name.as_str()).collect()
    };
    assert_eq!(names(true), ["http", "provider", "test"]);
    assert_eq!(names(false), ["flutter", "local_pkg", "flutter_test"]);

    let http = parsed.items.iter().find(|i| i.name == "http").unwrap();
    assert_eq!(http.version_constraint, "^1.1.0");
    assert_eq!(slice(&manifest, http), "^1.1.0");
    assert_eq!(http.locked_version.as_deref(), Some("1.1.0"));

    let provider = parsed.items.iter().find(|i| i.name == "provider").unwrap();
    assert_eq!(slice(&manifest, provider), "6.0.5"); // quotes excluded
    assert_eq!(provider.locked_version.as_deref(), Some("6.0.5"));

    let test = parsed.items.iter().find(|i| i.name == "test").unwrap();
    assert_eq!(test.locked_version.as_deref(), Some("1.24.9"));
}
