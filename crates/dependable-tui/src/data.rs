//! The async side: discovering projects, and fetching what a selected package
//! needs without ever blocking the render loop.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use dependable_fetch::core::{Gap, parse};
use dependable_fetch::{
    Checker, Ecosystem, Evaluation, FetchedVersions, LockfileKind, ManifestKind, UnstableFilter,
    WorkspaceGraphOptions, build_project_graph, evaluate_versions, locate_lockfile,
};
use tokio::sync::mpsc::UnboundedSender;

use crate::model::{PackageData, PackageFacts, PackageKey, Project};

/// A message from a background task to the event loop.
#[derive(Debug)]
pub enum Message {
    /// Project discovery finished.
    Projects(Vec<Project>),
    /// A package lookup finished (successfully or not).
    Package(PackageKey, PackageData),
    /// Something was not read, or not in full. Kept for the whole session, in
    /// [`App::notices`](crate::app::App::notices).
    Notice(String),
    /// This signal asked the process to stop.
    Terminated(i32),
}

/// [`discover_enabled`], with every ecosystem switched on.
#[must_use]
pub fn discover_projects(root: &Path, depth: usize) -> (Vec<Project>, Vec<String>) {
    discover_enabled(root, depth, |_| true)
}

/// Discover every project under `root` in an ecosystem that is `enabled`, and build
/// each one's graph.
///
/// Beside the projects comes a line for everything that was not read: a directory that
/// could not be listed, a format nothing here parses, a lockfile no project uses. An
/// ecosystem that is switched off is in neither.
///
/// Entirely offline and synchronous — it reads manifests and lockfiles — so the
/// caller runs it on a blocking thread and the tree is ready almost immediately.
#[must_use]
pub fn discover_enabled(
    root: &Path,
    depth: usize,
    enabled: impl Fn(Ecosystem) -> bool,
) -> (Vec<Project>, Vec<String>) {
    let mut projects = Vec::new();

    // One walk answers both. A manifest we cannot read yields no project, so
    // nothing later in this loop could ever mention it. The gaps include what
    // `found.notices` says.
    let found = dependable_fetch::discover(root, depth, &enabled);
    let mut notices: Vec<String> = found
        .gaps
        .iter()
        .map(|gap| described(&gap.path, gap))
        .collect();
    let mut used = HashSet::new();
    let listed: HashSet<PathBuf> = found.manifests.iter().map(|m| real(m)).collect();

    for manifest in found.manifests {
        let Some(kind) = ManifestKind::detect(&manifest) else {
            continue;
        };
        if !enabled(kind.ecosystem()) {
            continue;
        }
        used.extend(locate_lockfile(&real(&manifest), kind).map(|(path, _)| real(&path)));
        // A lockfile that is present but unusable is the state a user can act
        // on, and it used to be indistinguishable from having none.
        for notice in dependable_fetch::lockfile_notices(&manifest, kind) {
            notices.push(format!("{}: {}", spelled(&notice.path), notice.reason));
        }

        // A Cargo workspace is reached through any of its members, which would
        // otherwise produce one identical graph per member.
        match build_project_graph(&manifest, &WorkspaceGraphOptions::default()) {
            Ok(built) => {
                notices.extend(left_out(&manifest, kind, &listed));
                projects.push(Project {
                    label: label_for(root, &manifest),
                    manifest,
                    ecosystem: kind.ecosystem(),
                    graph: built.graph,
                    source: built.source,
                    nested_roots: built.nested_roots,
                });
            }
            Err(error) => {
                notices.push(format!("skipped {}: {error}", spelled(&manifest)));
            }
        }
    }

    // The tree is built from manifests, so what only a lockfile lists is not in it.
    for lockfile in &found.lockfiles {
        let on = LockfileKind::detect(lockfile)
            .is_some_and(|kind| enabled(kind.manifest_kind().ecosystem()));
        if on && !used.contains(&real(lockfile)) {
            notices.push(format!(
                "{}: no project here uses this lockfile, so what it installs is not shown",
                spelled(lockfile)
            ));
        }
    }

    dedupe_workspaces(&mut projects);
    // A lockfile nothing here can read is reported by the walk and by its manifest.
    let mut said = HashSet::new();
    notices.retain(|notice| said.insert(notice.clone()));
    (projects, notices)
}

/// `path` as the file system names it, for telling whether two paths are one file.
fn real(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_owned())
}

/// `path` as a gap spells it: `/` separators on every platform. Two notices about one file
/// are the same line only when both spell it alike.
fn spelled(path: &Path) -> String {
    let path = path.display().to_string();
    if cfg!(windows) {
        path.replace('\\', "/")
    } else {
        path
    }
}

/// `gap` as a line to read, about the file at `path`.
fn described(path: &str, gap: &Gap) -> String {
    match &gap.package {
        Some(package) => format!("{path}: {}: {}", package.name, gap.detail),
        None => format!("{path}: {}", gap.detail),
    }
}

/// What `manifest` declares that is not in its graph, which is built from whatever could
/// be read and does not say what could not. A requirements file it installs as well is left
/// out unless it is one of the manifests `listed`, which are read on their own.
fn left_out(manifest: &Path, kind: ManifestKind, listed: &HashSet<PathBuf>) -> Vec<String> {
    let path = spelled(manifest);
    let content = match std::fs::read_to_string(manifest) {
        Ok(content) => content,
        Err(error) => return vec![format!("{path}: could not be read: {error}")],
    };
    let parsed = match parse(kind, &content) {
        Ok(parsed) => parsed,
        Err(error) => return vec![format!("{path}: could not be parsed: {error}")],
    };
    // A package that is in the tree is not left out, and one a notice names was said.
    let said = |name: &str| {
        parsed.items.iter().any(|item| item.name == name)
            || parsed.notices.iter().any(|notice| notice.contains(name))
    };
    let gaps = parsed
        .gaps
        .iter()
        .filter(|gap| gap.package.as_ref().is_none_or(|p| !said(&p.name)))
        .map(|gap| described(&path, gap));
    let notices = parsed
        .notices
        .iter()
        .map(|notice| format!("{path}: {notice}"));
    let included = parsed
        .includes
        .iter()
        .filter(|name| !listed.contains(&real(&manifest.with_file_name(name))))
        .map(|name| format!("{path}: also installs what {name} lists, which is not shown"));
    notices.chain(gaps).chain(included).collect()
}

/// Collapse projects that resolved to the same graph roots, which is what every
/// member of one Cargo workspace does.
fn dedupe_workspaces(projects: &mut Vec<Project>) {
    let mut seen: Vec<(Ecosystem, Vec<String>)> = Vec::new();
    projects.retain(|project| {
        let mut fingerprint: Vec<String> = project
            .graph
            .roots()
            .iter()
            .map(|&i| {
                let node = &project.graph.nodes()[i];
                // An unresolved version is its own fingerprint value: two roots
                // that both have one are as alike as two that share a version.
                format!("{} {}", node.name, node.version.as_deref().unwrap_or("?"))
            })
            .collect();
        fingerprint.sort();
        if fingerprint.is_empty() {
            return true;
        }
        let entry = (project.ecosystem, fingerprint);
        if seen.contains(&entry) {
            return false;
        }
        seen.push(entry);
        true
    });
}

/// How a manifest is labelled in the tree: relative to the scanned root.
fn label_for(root: &Path, manifest: &Path) -> String {
    manifest
        .strip_prefix(root)
        .unwrap_or(manifest)
        .display()
        .to_string()
}

/// Fetch everything the detail pane shows for one package.
///
/// Runs as its own task; the result is delivered over `tx`, so a slow or failing
/// registry never stalls the UI.
pub fn spawn_lookup(checker: Arc<Checker>, key: PackageKey, tx: UnboundedSender<Message>) {
    tokio::spawn(async move {
        // Every request below names the package and nothing else, so this is the last
        // place that knows where it came from.
        let withheld = checker.withheld_source(key.ecosystem, &key.name, key.source.as_deref());
        let data = match withheld {
            Some(why) => PackageData::Withheld(why),
            None => match lookup(&checker, &key).await {
                Ok(facts) => PackageData::Ready(Box::new(facts)),
                Err(error) => PackageData::Failed(error),
            },
        };
        let _ = tx.send(Message::Package(key, data));
    });
}

/// How far `version` is behind what the registry publishes, as the detail pane
/// reports it.
///
/// No declared constraint governs a resolved package, so an empty constraint asks
/// the only question that applies: is the version actually in use behind what the
/// registry now offers? It is empty rather than `*` because `*` is not a range
/// every dialect reads (Maven has no such spelling, and an unreadable constraint
/// is `Undetermined`), while an empty one means "any version" in each of them.
/// Both `published` and `version` are in the registry's own dialect, and
/// [`evaluate_versions`] compares them as that ecosystem reads them — the same
/// translation the CLI applies — and reports the newest release under the
/// spelling the registry publishes. Pre-releases stay candidates, as they always
/// have in this pane.
#[must_use]
pub fn freshness(ecosystem: Ecosystem, published: &FetchedVersions, version: &str) -> Evaluation {
    evaluate_versions(
        ecosystem,
        "",
        published,
        Some(version),
        UnstableFilter::IncludeAlways,
    )
}

/// Gather metadata, freshness, and advisories for one package.
async fn lookup(checker: &Checker, key: &PackageKey) -> Result<PackageFacts, String> {
    let (ecosystem, name, version) = (key.ecosystem, key.name.as_str(), key.version.as_str());
    let mut facts = PackageFacts::default();

    // Metadata is the headline; a failure here is the one worth reporting.
    match checker.fetch_metadata(ecosystem, name).await {
        Ok(metadata) => facts.metadata = metadata,
        Err(error) => return Err(error.to_string()),
    }

    // Freshness and advisories are enrichment: if either is unavailable, still
    // show what we have, with a note, rather than failing the whole pane.
    let versions = checker.fetch_versions_for(ecosystem, name, version).await;
    let answer = versions.as_deref().ok();
    facts.public_page = checker.has_public_page(ecosystem, name, key.source.as_deref(), answer);
    match versions {
        // No repository has this version, so there is nothing to compare it with.
        Ok(versions) if versions.versions.is_empty() && versions.repository.is_some() => facts
            .warnings
            .push("no repository that was asked lists this version".to_owned()),
        Ok(versions) => {
            let evaluation = freshness(ecosystem, &versions, version);
            facts.latest = evaluation.latest_available.clone();
            facts.status = Some(evaluation.status);
        }
        Err(error) => facts
            .warnings
            .push(format!("versions unavailable: {error}")),
    }

    match checker.scan_package(ecosystem, name, version).await {
        Ok(Some(answer)) => {
            facts.verified = answer.problem.is_none();
            for advisory in answer.advisories {
                if advisory.category.is_vulnerable() {
                    facts.vulnerabilities.push(advisory.id);
                } else {
                    let kind = advisory.category.token();
                    facts.warnings.push(format!("{kind}: {}", advisory.id));
                }
            }
            facts.warnings.extend(
                answer
                    .problem
                    .map(|(_, why)| format!("not verified: {why}")),
            );
        }
        Ok(None) => facts
            .warnings
            .push("vulnerability scanning is switched off".to_owned()),
        Err(error) => facts
            .warnings
            .push(format!("vulnerability scan unavailable: {error}")),
    }

    Ok(facts)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A directory holding `files`.
    fn tree(files: &[(&str, &str)]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("tempdir");
        for (path, content) in files {
            let path = dir.path().join(path);
            std::fs::create_dir_all(path.parent().expect("inside the directory")).expect("mkdir");
            std::fs::write(path, content).expect("write");
        }
        dir
    }

    const PACKAGE: &str = r#"{ "name": "web", "dependencies": { "react": "18.2.0" } }"#;
    const LOCK: &str = r#"{ "name": "web", "lockfileVersion": 3,
        "packages": { "node_modules/react": { "version": "18.2.0" } } }"#;

    #[test]
    fn everything_the_walk_did_not_read_is_said_once() {
        let dir = tree(&[
            ("web/package.json", PACKAGE),
            ("web/bun.lockb", ""),
            ("deep/er/package.json", PACKAGE),
        ]);
        let (projects, notices) = discover_projects(dir.path(), 1);
        assert_eq!(projects.len(), 1);
        let about = |file: &str| notices.iter().filter(|n| n.contains(file)).count();
        assert_eq!(about("bun.lockb"), 1, "{notices:?}");
        assert_eq!(about("deeper than --depth 1"), 1, "{notices:?}");

        let (projects, notices) = discover_projects(&dir.path().join("gone"), 1);
        assert!(projects.is_empty());
        assert_eq!(notices.len(), 1);
        assert!(notices[0].contains("does not exist"), "{notices:?}");
    }

    #[test]
    fn a_lockfile_no_project_uses_is_said_and_one_in_use_is_not() {
        let dir = tree(&[
            ("web/package.json", PACKAGE),
            ("web/package-lock.json", LOCK),
            ("web/member/package.json", PACKAGE),
            ("alone/package-lock.json", LOCK),
        ]);
        let (_, notices) = discover_projects(dir.path(), 9);
        assert_eq!(notices.len(), 1, "{notices:?}");
        assert!(notices[0].contains("alone"), "{notices:?}");
    }

    #[test]
    fn a_manifest_that_does_not_parse_is_said() {
        let dir = tree(&[("web/package.json", "{ \"dependencies\": ")]);
        let (_, notices) = discover_projects(dir.path(), 9);
        assert_eq!(notices.len(), 1, "{notices:?}");
        assert!(notices[0].contains("could not be parsed"), "{notices:?}");
    }

    #[test]
    fn what_a_parser_leaves_out_of_the_tree_is_said_once() {
        let dir = tree(&[
            (
                "jvm/gradle/libs.versions.toml",
                "[libraries]\nlib = \"g:a:1.0\"\nbom = { module = \"g:b\" }\n\
                 [plugins]\np = \"the.plugin:1.0\"\n",
            ),
            (
                "py/pyproject.toml",
                "[project]\nname = \"p\"\ndynamic = [\"dependencies\"]\n",
            ),
        ]);
        let (projects, notices) = discover_projects(dir.path(), 9);
        assert_eq!(projects.len(), 2);
        let about = |text: &str| notices.iter().filter(|n| n.contains(text)).count();
        assert_eq!(about("the.plugin"), 1, "{notices:?}");
        assert_eq!(about("g:b"), 1, "{notices:?}");
        // This parser reports what it left out as a gap, and in no notice.
        assert_eq!(about("pyproject.toml"), 1, "{notices:?}");
    }

    #[test]
    fn a_requirements_file_that_is_only_included_is_said_and_a_listed_one_is_not() {
        let dir = tree(&[
            (
                "pip/requirements.txt",
                "-r other/base.in\n-r requirements-dev.txt\n-r gone.txt\n",
            ),
            ("pip/other/base.in", "flask==1.0\n"),
            ("pip/requirements-dev.txt", "pytest==8.0.0\n"),
            (
                "tools/pyproject.toml",
                "[project]\nname = \"p\"\ndynamic = [\"dependencies\"]\n\
                 [tool.setuptools.dynamic]\ndependencies = { file = \"deps.in\" }\n",
            ),
            ("tools/deps.in", "django==3.0\n"),
        ]);
        let (_, notices) = discover_projects(dir.path(), 9);
        assert_eq!(notices.len(), 3, "{notices:?}");
        for (manifest, included) in [
            ("pip/requirements.txt: ", " other/base.in "),
            ("pip/requirements.txt: ", " gone.txt "),
            ("tools/pyproject.toml: ", " deps.in "),
        ] {
            let said = |n: &&String| n.contains(manifest) && n.contains(included);
            assert_eq!(notices.iter().filter(said).count(), 1, "{notices:?}");
        }
    }

    #[test]
    fn a_switched_off_ecosystem_is_not_listed() {
        let dir = tree(&[
            ("web/package.json", PACKAGE),
            ("web/bun.lockb", ""),
            ("alone/package-lock.json", LOCK),
            ("mod/go.mod", "module example.com/m\n\ngo 1.22\n"),
        ]);
        let (projects, notices) =
            discover_enabled(dir.path(), 9, |ecosystem| ecosystem != Ecosystem::Npm);
        let found: Vec<_> = projects.iter().map(|p| p.ecosystem).collect();
        assert_eq!(found, [Ecosystem::Go]);
        assert_eq!(notices, Vec::<String>::new());
    }
}
