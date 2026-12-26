//! The async side: discovering projects, and fetching what a selected package
//! needs without ever blocking the render loop.

use std::path::Path;
use std::sync::Arc;

use dependable_fetch::{
    Checker, Ecosystem, Evaluation, FetchedVersions, ManifestKind, UnstableFilter,
    WorkspaceGraphOptions, build_project_graph, evaluate_versions,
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
    /// Something went wrong that the user should see in the status bar.
    Notice(String),
}

/// Discover every project under `root` and build each one's graph.
///
/// Entirely offline and synchronous — it reads manifests and lockfiles — so the
/// caller runs it on a blocking thread and the tree is ready almost immediately.
#[must_use]
pub fn discover_projects(root: &Path, depth: usize) -> (Vec<Project>, Vec<String>) {
    let mut projects = Vec::new();
    let mut notices = Vec::new();

    // One walk answers both. A manifest we cannot read yields no project, so
    // nothing later in this loop could ever mention it.
    //
    // The TUI reads no config file, so every ecosystem counts as enabled.
    let found = dependable_fetch::discover(root, depth, |_| true);
    for notice in &found.notices {
        notices.push(notice.to_string());
    }

    for manifest in found.manifests {
        let Some(kind) = ManifestKind::detect(&manifest) else {
            continue;
        };
        // A lockfile that is present but unusable is the state a user can act
        // on, and it used to be indistinguishable from having none.
        for notice in dependable_fetch::lockfile_notices(&manifest, kind) {
            notices.push(notice.to_string());
        }

        // A Cargo workspace is reached through any of its members, which would
        // otherwise produce one identical graph per member.
        match build_project_graph(&manifest, &WorkspaceGraphOptions::default()) {
            Ok(built) => projects.push(Project {
                label: label_for(root, &manifest),
                manifest,
                ecosystem: kind.ecosystem(),
                graph: built.graph,
                source: built.source,
                nested_roots: built.nested_roots,
            }),
            Err(error) => {
                notices.push(format!("skipped {}: {error}", manifest.display()));
            }
        }
    }

    dedupe_workspaces(&mut projects);
    (projects, notices)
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
