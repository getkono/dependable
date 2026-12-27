//! Output for `dependable list`: the repository's projects and what each declares.
//!
//! `check` reports one flat stream of dependency *results*; `list` reports the
//! *inventory* — every manifest that was discovered, what it calls itself, and what it
//! declares — which is why the two do not share a renderer.

use std::collections::BTreeMap;
use std::io::IsTerminal as _;
use std::path::{Path, PathBuf};

use dependable_fetch::core::ProjectRole;
use dependable_fetch::{Ecosystem, Item, PackageSource};
use owo_colors::Style;
use serde::Serialize;

use crate::cli::Format;
use crate::output::{inert_json, kind_annotation, paint, path_text, posix, printable};

/// The identifier of the JSON document's shape. Consumers can pin on it; any
/// incompatible change to the shape takes a new version.
///
/// The *shape*, and specifically what a consumer may rely on remaining true:
/// removing a field, renaming one, or changing one's type takes a new version.
/// *Adding* a field does not — a consumer that reads the fields it knows is
/// unaffected by a key it never looks at, and a version bump would break every
/// consumer pinning `v1` in order to protect none of them. The token sets inside
/// those fields are likewise open and always have been: `source` already falls back
/// to `"unknown"` for a variant this function does not name, so a consumer that
/// matched exhaustively on them was never safe. Adding a token (`"locked"`) or a
/// field (`dependencies_unread`, `summary.manifests_unread`) therefore stays within
/// `v1`.
/// The README states the same policy for readers who never open this file.
const SCHEMA: &str = "dependable.list/v1";

/// One discovered manifest: its identity and the dependencies it declares.
pub struct ProjectReport {
    /// The manifest path relative to the scanned root, for display and output.
    pub relative: PathBuf,
    /// The ecosystem the manifest belongs to.
    pub ecosystem: Ecosystem,
    /// The declared package name, or `None` for a manifest that declares none.
    pub name: Option<String>,
    /// The declared version, with any workspace inheritance already resolved.
    pub version: Option<String>,
    /// Whether [`version`](Self::version) came from a workspace root rather than the
    /// manifest itself.
    pub version_inherited: bool,
    /// Whether this is a package, a central-version manifest, or an unnamed list.
    pub role: ProjectRole,
    /// The lockfile that supplied locked versions, relative to the scanned root.
    pub lockfile: Option<PathBuf>,
    /// Whether the file that *is* this project's dependency list went unread, so
    /// [`Self::items`] being empty says nothing about the project.
    ///
    /// The same fact [`crate::output::ManifestReport::dependencies_unread`] carries
    /// for `check`, and set from the same notices: only a SwiftPM project can set
    /// it, because a `Package.swift` is a program this tool declines to read, so
    /// with no readable `Package.resolved` beside it there is no dependency list at
    /// all. A `Package.resolved` that parses to zero pins leaves this `false`, and so
    /// does a missing one beside a manifest that cannot declare a dependency — that
    /// project really does declare nothing.
    pub dependencies_unread: bool,
    /// Dependencies whose constraint was inherited from a workspace root.
    pub inherited: Vec<String>,
    /// The declared dependencies, in manifest order.
    pub items: Vec<Item>,
    /// Available feature flags per dependency, by index into [`items`](Self::items), when
    /// `--features` was passed.
    pub features: BTreeMap<usize, Vec<String>>,
    /// The registry-declared license per dependency, by index into
    /// [`items`](Self::items), when `--licenses` was passed. An absent key is "not
    /// published to us", never "unlicensed".
    pub licenses: BTreeMap<usize, String>,
}

impl ProjectReport {
    /// The manifest's display name: its declared name, else its file name.
    fn label(&self) -> String {
        self.name.clone().unwrap_or_else(|| {
            self.relative.file_name().map_or_else(
                || self.relative.display().to_string(),
                |n| n.to_string_lossy().into_owned(),
            )
        })
    }
}

/// Render `reports` in the requested `format`.
///
/// # Errors
/// Propagates serialization / IO errors from the chosen renderer.
pub fn render(format: Format, reports: &[ProjectReport], root: &Path) -> anyhow::Result<()> {
    match format {
        Format::Table => table(reports)?,
        Format::Json => json(reports, root)?,
        Format::Text => text(reports)?,
    }
    Ok(())
}

/// Human-readable output: a header per project, then one line per dependency.
///
/// On a terminal the names and constraints are padded into columns, which is what makes
/// the listing readable where color is off. Anywhere else each line keeps single spaces,
/// so what `grep` and scripts match does not depend on the other dependencies.
fn table(reports: &[ProjectReport]) -> std::io::Result<()> {
    let align = std::io::stdout().is_terminal();
    for (index, report) in reports.iter().enumerate() {
        if index > 0 {
            outln!()?;
        }
        outln!("{}", heading(report))?;
        let columns = if align {
            Columns::of(&report.items)
        } else {
            Columns::default()
        };
        for (i, item) in report.items.iter().enumerate() {
            outln!("{}", dependency_line(report, i, item, &columns))?;
            if let Some(features) = report.features.get(&i)
                && !features.is_empty()
            {
                let features = printable(&format!("features: {}", features.join(", ")));
                outln!("      {}", paint(&features, Style::new().dimmed()))?;
            }
        }
    }
    Ok(())
}

/// `path — name v1.0.0 — Rust [workspace] (3 dependencies)`.
fn heading(report: &ProjectReport) -> String {
    let named = Style::new().cyan().bold();
    let identity = match (&report.name, &report.version) {
        (Some(name), Some(version)) => {
            let identity = printable(&format!("{name} v{version}"));
            format!("{} — ", paint(&identity, named))
        }
        (Some(name), None) => format!("{} — ", paint(&printable(name), named)),
        (None, _) => String::new(),
    };
    let role = match report.role {
        ProjectRole::Workspace => " [workspace]",
        _ => "",
    };
    // A count is a claim about the project. Where the file that *is* the
    // dependency list went unread there was nothing to count, so the heading
    // says that instead — in the same words `check` and the HTML report use, so
    // a reader comparing the three sees one phrase and not three. The
    // `is_empty` conjunct is load-bearing: a partially-read list still gets
    // counted rather than disclaimed.
    let scope = if report.items.is_empty() && report.dependencies_unread {
        paint("(dependency list unread)", Style::new().yellow())
    } else {
        let count = format!("({} dependencies)", report.items.len());
        paint(&count, Style::new().dimmed())
    };
    format!(
        "{} — {identity}{}{role} {scope}",
        paint(&path_text(&report.relative), Style::new().bold()),
        report.ecosystem.display_name(),
    )
}

/// How wide to pad the columns of one project's dependencies. Zero pads nothing.
#[derive(Default)]
struct Columns {
    name: usize,
    constraint: usize,
}

impl Columns {
    fn of(items: &[Item]) -> Self {
        let widest = |cell: fn(&Item) -> &str| {
            let widths = items
                .iter()
                .map(|item| printable(cell(item)).chars().count());
            widths.max().unwrap_or(0)
        };
        Self {
            name: widest(|item| &item.name),
            constraint: widest(|item| blank_as_dash(&item.version_constraint)),
        }
    }
}

/// One dependency: its name, its constraint, then whatever else there is to say.
fn dependency_line(report: &ProjectReport, i: usize, item: &Item, columns: &Columns) -> String {
    let name = printable(&item.name);
    let constraint = printable(blank_as_dash(&item.version_constraint));
    let notes = [
        (locked_note(item), Style::new().green()),
        (annotation(item).to_owned(), annotation_style(item)),
        (license_note(report, i), Style::new().magenta()),
    ];
    // Padding goes outside the styled text, so escapes are never counted as width.
    let mut line = format!("  {}", paint(&name, Style::new().cyan()));
    line.push_str(&padding(&name, columns.name));
    line.push(' ');
    line.push_str(&constraint);
    if notes.iter().any(|(note, _)| !note.is_empty()) {
        line.push_str(&padding(&constraint, columns.constraint));
    }
    for (note, style) in notes {
        if !note.is_empty() {
            line.push_str(&paint(&printable(&note), style));
        }
    }
    line
}

/// The spaces that bring `text` up to `width`.
fn padding(text: &str, width: usize) -> String {
    " ".repeat(width.saturating_sub(text.chars().count()))
}

/// Yellow for a dependency whose version or identity was never established, which is a
/// gap to notice, and dimmed for one that is only being described.
fn annotation_style(item: &Item) -> Style {
    match item.source {
        PackageSource::Unidentified | PackageSource::Unresolved => Style::new().yellow(),
        PackageSource::Inherited if item.version_constraint.is_empty() => Style::new().yellow(),
        _ => Style::new().dimmed(),
    }
}

/// Machine-readable line output: one tab-separated record per dependency.
///
/// A project whose dependency list went unread therefore writes nothing here, and
/// deliberately: every line of this format is a dependency, with a fixed arity, and
/// a manifest-level record or a sentinel name would break that for every consumer
/// (a sentinel is also a string a real package could hold). The fact is carried by
/// the warning on stderr, which every `--format` prints, and by `--format json`'s
/// `dependencies_unread` and `summary.manifests_unread`. The README says the same.
fn text(reports: &[ProjectReport]) -> std::io::Result<()> {
    for report in reports {
        // Escaped, so no field can hold a tab or a line break and split its record.
        let label = printable(&report.label());
        let manifest = printable(&posix(&report.relative));
        for (i, item) in report.items.iter().enumerate() {
            // The license is emitted unconditionally, so every record keeps the
            // same arity whether or not `--licenses` was passed.
            outln!(
                "{label}\t{}\t{manifest}\t{}\t{}\t{}\t{}\t{}\t{}",
                report.ecosystem.display_name(),
                printable(&item.name),
                printable(blank_as_dash(&item.version_constraint)),
                item.kind.token(),
                source_token(item.source),
                printable(item.locked_version.as_deref().unwrap_or("—")),
                printable(report.licenses.get(&i).map_or("—", String::as_str)),
            )?;
        }
    }
    Ok(())
}

/// The inventory as a single JSON document.
fn json(reports: &[ProjectReport], root: &Path) -> anyhow::Result<()> {
    let mut by_ecosystem: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut dependencies = 0;
    let mut manifests_unread = 0;
    for report in reports {
        *by_ecosystem
            .entry(report.ecosystem.display_name())
            .or_default() += 1;
        dependencies += report.items.len();
        manifests_unread += usize::from(report.dependencies_unread);
    }

    let projects = reports
        .iter()
        .map(|report| ProjectDto {
            name: report.name.as_deref(),
            version: report.version.as_deref(),
            version_inherited: report.version_inherited,
            ecosystem: report.ecosystem.display_name(),
            role: role_token(report.role),
            manifest: posix(&report.relative),
            lockfile: report.lockfile.as_deref().map(posix),
            dependencies_unread: report.dependencies_unread,
            dependencies: report
                .items
                .iter()
                .enumerate()
                .map(|(i, item)| DependencyDto {
                    name: &item.name,
                    constraint: (!item.version_constraint.is_empty())
                        .then_some(item.version_constraint.as_str()),
                    kind: item.kind.token(),
                    direct: item.kind.is_direct(),
                    source: source_token(item.source),
                    locked: item.locked_version.as_deref(),
                    registry: item.registry.as_deref(),
                    inherited: item.source == PackageSource::Inherited
                        || report.inherited.contains(&item.name),
                    features: report.features.get(&i).map(Vec::as_slice),
                    license: report.licenses.get(&i).map(String::as_str),
                })
                .collect(),
        })
        .collect();

    let output = Output {
        schema: SCHEMA,
        root: posix(root),
        summary: SummaryDto {
            projects: reports.len(),
            dependencies,
            manifests_unread,
            by_ecosystem,
        },
        projects,
    };
    outln!("{}", inert_json(&serde_json::to_string_pretty(&output)?))?;
    Ok(())
}

#[derive(Serialize)]
struct Output<'a> {
    schema: &'static str,
    root: String,
    summary: SummaryDto,
    projects: Vec<ProjectDto<'a>>,
}

#[derive(Serialize)]
struct SummaryDto {
    projects: usize,
    dependencies: usize,
    /// How many of the [`projects`](Self::projects) had their dependency list go
    /// unread — the count of `dependencies_unread: true` across `projects`, so a
    /// consumer can ask "was anything here unread?" without iterating.
    ///
    /// Named as `check --format json` names the same count, so a consumer reading
    /// both documents meets one name for one fact, even though this summary counts
    /// `projects` where `check`'s counts `manifests`: every project here *is* one
    /// discovered manifest. Additive, so the schema is unchanged.
    manifests_unread: usize,
    by_ecosystem: BTreeMap<&'static str, usize>,
}

#[derive(Serialize)]
struct ProjectDto<'a> {
    name: Option<&'a str>,
    version: Option<&'a str>,
    version_inherited: bool,
    ecosystem: &'static str,
    role: &'static str,
    manifest: String,
    lockfile: Option<String>,
    /// Whether the file that *is* this project's dependency list went unread, so an
    /// empty `dependencies` says nothing about the project. Always emitted — the
    /// answer is always known — and `false` for every ecosystem but SwiftPM.
    ///
    /// `lockfile: null` is not a substitute: `--no-lock-file` produces that too, and so
    /// does a Swift package that cannot declare a dependency. That one, like a
    /// `Package.resolved` that parses to zero pins, leaves this `false` because the
    /// project really does declare nothing. Additive, so the schema is unchanged.
    dependencies_unread: bool,
    dependencies: Vec<DependencyDto<'a>>,
}

#[derive(Serialize)]
struct DependencyDto<'a> {
    name: &'a str,
    constraint: Option<&'a str>,
    kind: &'static str,
    /// Whether the package itself depends on this — false for a central declaration or
    /// a recorded transitive requirement.
    direct: bool,
    source: &'static str,
    locked: Option<&'a str>,
    registry: Option<&'a str>,
    /// Whether this dependency's version is declared somewhere other than its own
    /// entry *but still in a manifest*: a Cargo `workspace = true` resolved against
    /// the root, a Gradle `[versions]` alias, a shared Maven `<properties>` value.
    ///
    /// True for every entry whose `source` is `inherited`, so the two fields can no
    /// longer contradict each other on the same object. Also true where the root's
    /// declaration supplied a `path` or `git` source, which replaces `source`
    /// outright and would otherwise lose the fact that it was inherited at all.
    ///
    /// False for `"source": "locked"`, and deliberately: a lockfile pin was not
    /// inherited from anything, because nothing declared it. The point of the field
    /// is to send a consumer to the file where the version can be bumped, and for a
    /// locked entry there is no such file.
    inherited: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    features: Option<&'a [String]>,
    /// The registry-declared license, when `--licenses` was passed and the
    /// registry published one. Additive and optional, so the schema is unchanged.
    #[serde(skip_serializing_if = "Option::is_none")]
    license: Option<&'a str>,
}

/// ` [MIT OR Apache-2.0]` in table output, or nothing when no license is known.
fn license_note(report: &ProjectReport, i: usize) -> String {
    match report.licenses.get(&i) {
        Some(license) => format!(" [{license}]"),
        None => String::new(),
    }
}

/// A stable token for a project's role.
fn role_token(role: ProjectRole) -> &'static str {
    match role {
        ProjectRole::Package => "package",
        ProjectRole::Workspace => "workspace",
        _ => "unnamed",
    }
}

/// A stable token for where a dependency comes from.
fn source_token(source: PackageSource) -> &'static str {
    match source {
        PackageSource::Registry => "registry",
        PackageSource::Jsr => "jsr",
        PackageSource::Local => "local",
        PackageSource::Git => "git",
        PackageSource::Inherited => "inherited",
        PackageSource::Locked => "locked",
        PackageSource::Unidentified => "unidentified",
        // Its own token, not the catch-all: a dangling `$name` override is a real
        // published package whose version this manifest does not state, and a consumer
        // that cannot tell it from any other unknown source cannot report it.
        PackageSource::Unresolved => "unresolved",
        // Reachable only by a variant added to `PackageSource` without an arm here,
        // which `every_source_has_its_own_token` fails on. A release build keeps the
        // documented `"unknown"` fallback rather than aborting a listing a consumer
        // can still mostly use.
        _ => {
            debug_assert!(false, "no token for {source:?}");
            "unknown"
        }
    }
}

fn blank_as_dash(value: &str) -> &str {
    if value.is_empty() { "—" } else { value }
}

/// ` (locked 1.2.3)` when a lockfile pinned a different version than the constraint.
fn locked_note(item: &Item) -> String {
    match &item.locked_version {
        Some(locked) if *locked != item.version_constraint => format!(" (locked {locked})"),
        _ => String::new(),
    }
}

/// The trailing annotation in table output: a non-registry source, or a section that
/// means the manifest does not itself depend on the package.
fn annotation(item: &Item) -> &'static str {
    match item.source {
        PackageSource::Local => " (local)",
        PackageSource::Git => " (git)",
        PackageSource::Jsr => " (jsr)",
        // An inherited entry that never found its declaration states no version, and
        // would otherwise render as a bare `—` that reads like a parse failure. A
        // resolved one falls through to its section, so a `dev` dep still says so.
        PackageSource::Inherited if item.version_constraint.is_empty() => " (unresolved)",
        // `Locked` deliberately has no annotation of its own: it falls through to its
        // kind with `Registry` below. A lockfile pin states a version, so it is
        // not unresolved, and it is not a source a reader of a table needs told about
        // — what a reader wants to know is that it is not a declared direct
        // dependency, which is exactly what its `kind` says below.

        // The version beside it may be perfectly clear; what is missing is a name for
        // the package that its ecosystem's key can answer for — the file never stated
        // one, or stated an identity (a Swift registry pin's `scope.name`) no query
        // here is keyed by — so nothing was fetched under that name.
        PackageSource::Unidentified => " (unidentified)",
        // The kind's label is shared with `check`'s table, so the two commands spell
        // each kind the same way. Every source that falls through to it is named, so
        // a new variant has to be placed deliberately rather than inheriting this.
        PackageSource::Registry
        | PackageSource::Inherited
        | PackageSource::Locked
        | PackageSource::Unresolved => kind_annotation(item.kind),
        // Reachable only by a variant added without being considered above, which
        // `every_source_has_a_considered_annotation` fails on.
        _ => {
            debug_assert!(false, "no annotation decision for {:?}", item.source);
            kind_annotation(item.kind)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every source a manifest can state gets its own token. A dangling `$name` override
    /// is a real published package whose version this manifest does not state, and it
    /// serialized as `"unknown"` — indistinguishable, to a consumer of
    /// `list --format json`, from any other source the tool has no name for.
    #[test]
    fn every_known_source_has_its_own_token() {
        assert_eq!(source_token(PackageSource::Registry), "registry");
        assert_eq!(source_token(PackageSource::Jsr), "jsr");
        assert_eq!(source_token(PackageSource::Local), "local");
        assert_eq!(source_token(PackageSource::Git), "git");
        assert_eq!(source_token(PackageSource::Inherited), "inherited");
        assert_eq!(source_token(PackageSource::Unresolved), "unresolved");
    }

    /// No source reaches the `"unknown"` fallback. `PackageSource::ALL` is generated
    /// from the enum itself, so a variant added without an arm in `source_token`
    /// fails here instead of shipping `"source": "unknown"` in `list --format json`.
    /// The tokens are also distinct, so two sources never read as one.
    #[test]
    fn every_source_has_its_own_token() {
        let mut seen = std::collections::BTreeSet::new();
        for &source in PackageSource::ALL {
            let token = source_token(source);
            assert_ne!(token, "unknown", "{source:?}");
            assert!(seen.insert(token), "{source:?} shares the token {token:?}");
        }
    }

    /// Every source has a deliberate annotation decision, even where that decision is
    /// to fall through to the kind's label. Each is rendered with and without a stated
    /// version, since `Inherited` answers differently for the two; an unconsidered
    /// variant trips the `debug_assert` in the wildcard arm.
    #[test]
    fn every_source_has_a_considered_annotation() {
        let declared = dependable_fetch::core::parse(
            dependable_fetch::ManifestKind::CargoToml,
            "[dependencies]\nserde = \"1.0\"\n",
        )
        .expect("parse the fixture manifest")
        .items
        .into_iter()
        .next()
        .expect("one dependency");
        let mut versionless = declared.clone();
        versionless.version_constraint.clear();

        for &source in PackageSource::ALL {
            for base in [&declared, &versionless] {
                let mut item = base.clone();
                item.source = source;
                let _ = annotation(&item);
            }
        }
    }

    /// Columns line up by character, not by byte, and a dependency with nothing after
    /// its constraint gets no trailing spaces.
    #[test]
    fn columns_line_up_only_when_asked_to() {
        let mut items = dependable_fetch::core::parse(
            dependable_fetch::ManifestKind::CargoToml,
            "[dependencies]\nab = \"1.0\"\nlonger = { path = \"x\" }\n",
        )
        .expect("parse the fixture manifest")
        .items;
        items[0].locked_version = Some("1.0.3".to_owned());
        assert_eq!(padding("—", 3), "  ");

        let aligned = Columns::of(&items);
        assert_eq!((aligned.name, aligned.constraint), (6, 3));
        assert_eq!(padding(&items[0].name, aligned.name), "    ");
        let none = Columns::default();
        assert_eq!(padding(&items[0].name, none.name), "");
    }
}
