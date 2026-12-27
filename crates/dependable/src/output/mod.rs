//! Output rendering: table (default), JSON, machine-readable text, and SARIF,
//! plus the GitHub Actions side channels in [`github`].

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use dependable_fetch::{
    CheckResult, DependencyKind, DependencyStatus, Ecosystem, InstalledPackage,
};
use owo_colors::{OwoColorize, Stream, Style};

use crate::cli::CheckFormat;
use crate::gate::{Base, Verdict};

/// `println!` that a reader which stopped reading does not turn into a panic: see
/// [`write_stdout`]. Gives a `Result`, for a disk that is full.
macro_rules! outln {
    () => {
        $crate::output::write_stdout(format_args!("\n"))
    };
    ($($arg:tt)*) => {
        $crate::output::write_stdout(format_args!("{}\n", format_args!($($arg)*)))
    };
}
pub(crate) use outln;

/// `eprintln!` that gives up quietly. There is nowhere left to say that stderr is gone.
macro_rules! errln {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr(), $($arg)*);
    }};
}
pub(crate) use errln;

/// Write to stdout. A pipe its reader closed (`| head -1`) takes no more, and that is not
/// a failure: the command still has its own result to give, and `check` its verdict.
///
/// # Errors
/// Any other write failure.
pub fn write_stdout(text: std::fmt::Arguments<'_>) -> std::io::Result<()> {
    use std::io::Write as _;

    let mut stdout = std::io::stdout().lock();
    // Flushed, because what is still buffered when the process exits fails unseen.
    match stdout.write_fmt(text).and_then(|()| stdout.flush()) {
        Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
        written => written,
    }
}

pub mod github;
pub mod json;
pub mod list;
#[cfg(feature = "report")]
pub mod sarif;
pub mod table;
pub mod text;
pub mod tree;

/// The check results for a single manifest, or for everything a lockfile installs.
pub struct ManifestReport {
    pub path: PathBuf,
    pub ecosystem: Ecosystem,
    pub results: Vec<CheckResult>,
    /// The manifest whose `[workspace.dependencies]` supplied any inherited constraint.
    /// `None` outside a workspace.
    pub workspace_root: Option<PathBuf>,
    /// Whether the file that *is* this project's dependency list went unread, so
    /// [`Self::results`] being empty says nothing about the project.
    ///
    /// Only a SwiftPM project can set this: a `Package.swift` is a program this
    /// tool declines to read, so with no readable `Package.resolved` beside it
    /// there is no dependency list at all, unless the package cannot declare a
    /// dependency in the first place. `--fail-on any` reads it, because
    /// "nothing was found wrong" and "nothing was looked at" must not share an
    /// exit code.
    pub dependencies_unread: bool,
    /// The lockfile that supplied the installed versions.
    pub lockfile: Option<PathBuf>,
    /// For a lockfile, how many packages it holds; [`Self::results`] has only the
    /// vulnerable ones no manifest already reports. `None` for a manifest.
    pub locked_packages: Option<usize>,
    /// For a lockfile, every package it installs.
    #[cfg_attr(not(feature = "report"), allow(dead_code))]
    pub installed: Vec<InstalledPackage>,
}

#[cfg(feature = "report")]
impl ManifestReport {
    /// This manifest as the report module reads it.
    #[must_use]
    pub fn as_results(&self) -> crate::report::ManifestResults {
        let mut out = crate::report::ManifestResults::new(
            self.path.clone(),
            self.ecosystem,
            self.results.clone(),
        )
        .with_dependencies_unread(self.dependencies_unread)
        .with_locked_packages(self.locked_packages);
        out.installed.clone_from(&self.installed);
        out
    }
}

/// Aggregate status counts across one or more reports.
///
/// # Per occurrence, not per package
/// Every status count — [`total`](Self::total) included — counts *declarations*,
/// not distinct packages. A crate that is outdated in three workspace members is
/// three entries here, because it is three edits to make, and because
/// `--fail-on` gates on results one at a time: a deduplicated rollup would
/// disagree with the exit code it sits beside.
///
/// [`unique_packages`](Self::unique_packages) is the dedup-aware number, and it
/// sits *beside* the status counts rather than replacing any of them.
#[derive(Default)]
pub struct Summary {
    /// How many manifests were rolled up. `1` for a single-project run.
    pub manifests: usize,
    /// Distinct `(ecosystem, name)` pairs across every report, counting only
    /// dependencies that have a registry to check. What a monorepo actually
    /// depends on, as opposed to how many times it says so.
    pub unique_packages: usize,
    pub total: usize,
    pub up_to_date: usize,
    pub patch_available: usize,
    pub update_available: usize,
    pub outdated: usize,
    pub vulnerable: usize,
    pub error: usize,
    pub local: usize,
    pub git: usize,
    /// [`DependencyStatus::Undetermined`] count: declarations whose currency this
    /// run could not establish. Kept apart from [`local`](Self::local) and
    /// [`git`](Self::git), which are deliberately skipped and therefore clean,
    /// because these were not skipped on purpose — nothing was learned about them:
    /// an unresolved inheritance, an untranslatable constraint, or a reference to
    /// something never declared.
    pub undetermined: usize,
    /// Results with something to know besides vulnerabilities: see [`notices`].
    /// They are counted under their own status too.
    pub notices: usize,
    /// How many of the [`manifests`](Self::manifests) had their dependency list go
    /// unread — [`ManifestReport::dependencies_unread`].
    ///
    /// The counter that stops a machine-readable report saying "clean" about a
    /// project nothing was read from. Every status count above is a tally of rows
    /// that *were* read, so all of them are zero for such a manifest and the
    /// document is byte-identical to a genuinely empty one. Non-zero here is the
    /// only thing in the summary that separates the two.
    pub manifests_unread: usize,
}

impl Summary {
    /// Tally the statuses across `reports`.
    #[must_use]
    pub fn of(reports: &[ManifestReport]) -> Self {
        let mut s = Summary::default();
        let mut unique: HashSet<(Ecosystem, &str)> = HashSet::new();
        for report in reports {
            for result in &report.results {
                if result.item.is_checkable() {
                    unique.insert((report.ecosystem, result.item.name.as_str()));
                }
                s.total += 1;
                s.notices += usize::from(!notices(result).is_empty());
                match result.status {
                    DependencyStatus::UpToDate => s.up_to_date += 1,
                    DependencyStatus::PatchAvailable => s.patch_available += 1,
                    DependencyStatus::UpdateAvailable => s.update_available += 1,
                    DependencyStatus::Outdated => s.outdated += 1,
                    DependencyStatus::Vulnerable => s.vulnerable += 1,
                    DependencyStatus::Error(_) => s.error += 1,
                    DependencyStatus::Local => s.local += 1,
                    DependencyStatus::Git => s.git += 1,
                    DependencyStatus::Undetermined => s.undetermined += 1,
                    _ => {}
                }
            }
        }
        s.manifests = reports
            .iter()
            .filter(|r| r.locked_packages.is_none())
            .count();
        s.manifests_unread = reports.iter().filter(|r| r.dependencies_unread).count();
        s.unique_packages = unique.len();
        s
    }
}

/// What there is to know about the version in use besides vulnerabilities:
/// `unmaintained (RUSTSEC-…)`, `yanked`, `deprecated: use x instead`.
#[must_use]
pub fn notices(result: &CheckResult) -> Vec<String> {
    result
        .advisories
        .iter()
        .filter(|advisory| !advisory.category.is_vulnerable())
        .map(|advisory| {
            format!(
                "{} ({})",
                advisory.category.token(),
                printable(&advisory.id)
            )
        })
        .chain(result.withdrawn.iter().map(|why| printable(why)))
        .collect()
}

/// Render `reports` in the requested `format`.
///
/// `paths` are what the verdict's paths are relative to, and the repository's root.
///
/// # Errors
/// Propagates serialization / IO errors from the chosen renderer.
pub fn render(
    format: CheckFormat,
    reports: &[ManifestReport],
    verdict: &Verdict,
    #[cfg_attr(not(feature = "report"), allow(unused_variables))] paths: (&Base, &Base),
    quiet: bool,
) -> anyhow::Result<()> {
    match format {
        CheckFormat::Table => table::render(reports, verdict, quiet),
        CheckFormat::Json => json::render(reports, verdict),
        CheckFormat::Text => text::render(reports, verdict),
        // `quiet` is ignored, exactly as it is for JSON: a machine-readable
        // document is either emitted whole or not at all.
        #[cfg(feature = "report")]
        CheckFormat::Sarif => sarif::render(reports, verdict, paths.0, paths.1),
    }
}

/// How GitHub's older workflow commands begin. Its runner looks for them anywhere in a line,
/// where it takes a `::command` only at the start.
const BRACKET_COMMAND: &str = "##[";

/// `text` with every control character escaped, and no GitHub `##[command]` in it.
///
/// Package names, paths and constraints come from files this tool does not control. One
/// carrying an escape sequence could repaint the terminal, and one carrying a newline
/// could forge a line of output or a GitHub workflow command.
#[must_use]
pub fn printable(text: &str) -> String {
    let escaped: String = text
        .chars()
        .flat_map(|c| {
            let escape = c.is_control() || matches!(c, '\u{2028}' | '\u{2029}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
            let escaped = escape.then(|| c.escape_default());
            let plain = (!escape).then_some(c);
            escaped.into_iter().flatten().chain(plain)
        })
        .collect();
    escaped.replace(BRACKET_COMMAND, "#\\u{23}[")
}

/// A JSON document that means the same and holds no GitHub `##[command]`. A `#` can only be
/// inside a string there.
#[must_use]
pub fn inert_json(document: &str) -> String {
    document.replace(BRACKET_COMMAND, "#\\u0023[")
}

/// An HTML document that reads the same and holds no GitHub workflow command, for a report
/// written to stdout. What a repository wrote is only in the body, after the styles.
#[cfg(feature = "report")]
#[must_use]
pub fn inert_html(document: &str) -> String {
    let body = document
        .rfind("</style>")
        .map_or(0, |at| at + "</style>".len());
    let (head, body) = document.split_at(body);
    let mut out = head.to_owned();
    for line in body.split_inclusive(['\n', '\r']) {
        let text = line.trim_start();
        if text.starts_with("::") {
            out.push_str(&line[..line.len() - text.len()]);
            out.push_str("&#58;");
            out.push_str(&text[1..]);
        } else {
            out.push_str(line);
        }
    }
    out.replace(BRACKET_COMMAND, "#&#35;[")
}

/// [`printable`], for an error that is meant to span lines, as a TOML one does. A line that
/// a GitHub runner would take for a workflow command is prefixed so that it is not one.
#[must_use]
pub fn printable_lines(text: &str) -> String {
    let lines: Vec<String> = text
        .lines()
        .map(|line| {
            let guard = if line.trim_start().starts_with("::") {
                "| "
            } else {
                ""
            };
            format!("{guard}{}", printable(line))
        })
        .collect();
    lines.join("\n")
}

/// A path for a person to read, with every control character escaped. A file name can hold
/// a newline.
#[must_use]
pub fn path_text(path: &Path) -> String {
    printable(&path.to_string_lossy())
}

/// `text` in `style` where stdout can show it, and `text` alone where it cannot.
///
/// What stdout can show is its own answer: a pipe, `NO_COLOR` and `TERM=dumb` get plain
/// text, and `FORCE_COLOR` gets color anywhere. Only the terminal's own sixteen colors are
/// used, so the result follows the user's theme.
#[must_use]
pub fn paint(text: &str, style: Style) -> String {
    text.if_supports_color(Stream::Stdout, |t| t.style(style))
        .to_string()
}

/// A path with `/` separators, whatever the platform uses.
///
/// Two callers need it and need it to agree: the machine-readable formats, which
/// are consumed by tooling that joins these paths with paths from elsewhere (git,
/// a config file, another tool's output), all of which speak `/`; and
/// `--manifest-glob`, whose patterns a user writes with `/` on every platform. A
/// Windows run must not produce a differently-shaped document, nor need a
/// differently-spelled glob.
#[must_use]
pub fn posix(path: &Path) -> String {
    shown(&path.components().collect::<std::path::PathBuf>())
}

/// A path as every output prints it, so a printed path can be matched with one in
/// `[[acknowledge]]`: `/` on every platform, and otherwise as given.
#[must_use]
pub fn shown(path: &Path) -> String {
    let path = path.to_string_lossy();
    if cfg!(windows) {
        path.replace('\\', "/")
    } else {
        path.into_owned()
    }
}

/// ` (via app 0.1.0 > middle 2.0.0)` for a package something else pulls in.
#[must_use]
pub fn via_note(result: &CheckResult) -> String {
    if result.via.is_empty() {
        String::new()
    } else {
        format!(" (via {})", printable(&result.via.join(" > ")))
    }
}

/// The version to display as "current": the locked version, else the declared
/// constraint, else a dash.
#[must_use]
pub fn current_display(result: &CheckResult) -> String {
    result
        .item
        .locked_version
        .clone()
        .or_else(|| {
            (!result.item.version_constraint.is_empty())
                .then(|| result.item.version_constraint.clone())
        })
        .unwrap_or_else(|| "—".to_string())
}

/// The parenthesized label a human-readable table gives a dependency kind —
/// ` (dev)`, ` (override)`, … — or nothing for an ordinary runtime dependency.
///
/// The one spelling of each kind for every table in the binary: `list` and
/// `check`'s table (see [`table`]) both print it for every kind. Two renderers deriving their own words for the same fact is how a
/// binary ends up saying `override` in one place and `forced` in another.
#[must_use]
pub fn kind_annotation(kind: DependencyKind) -> &'static str {
    match kind {
        DependencyKind::Dev => " (dev)",
        DependencyKind::Build => " (build)",
        DependencyKind::Optional => " (optional)",
        DependencyKind::Peer => " (peer)",
        DependencyKind::Workspace => " (declared)",
        DependencyKind::Indirect => " (indirect)",
        DependencyKind::Override => " (override)",
        _ => "",
    }
}

/// The version to display as "latest": the absolute latest, else the latest
/// compatible, else a dash.
#[must_use]
pub fn latest_display(result: &CheckResult) -> String {
    result
        .latest_available
        .clone()
        .or_else(|| result.latest_compatible.clone())
        .unwrap_or_else(|| "—".to_string())
}

#[cfg(test)]
mod tests {
    use dependable_fetch::core::parse;
    use dependable_fetch::{Item, ManifestKind};

    use super::*;

    /// A real [`Item`], obtained the only way another crate can — `Item` is
    /// `#[non_exhaustive]` and has no constructor, so it is parsed out of a
    /// manifest.
    fn item(declaration: &str) -> Item {
        parse(
            ManifestKind::CargoToml,
            &format!("[dependencies]\n{declaration}\n"),
        )
        .expect("parse the fixture manifest")
        .items
        .into_iter()
        .next()
        .expect("one dependency")
    }

    fn report(path: &str, declarations: &[(&str, DependencyStatus)]) -> ManifestReport {
        ManifestReport {
            path: PathBuf::from(path),
            ecosystem: Ecosystem::Rust,
            results: declarations
                .iter()
                .map(|(declaration, status)| {
                    dependable_fetch::CheckResult::new(item(declaration), status.clone())
                })
                .collect(),
            workspace_root: None,
            dependencies_unread: false,
            lockfile: None,
            locked_packages: None,
            installed: Vec::new(),
        }
    }

    /// The runner acts on `##[` wherever it is, and on `::` at the start of a line.
    #[test]
    fn no_output_can_hold_a_workflow_command() {
        assert_eq!(printable("a###[stop]"), r"a##\u{23}[stop]");
        assert_eq!(printable("C## [x] #[y]"), "C## [x] #[y]");
        let lines = printable_lines("in ##[stop]\n ::stop::t");
        assert_eq!(lines, "in #\\u{23}[stop]\n|  ::stop::t");

        let json = inert_json(r###"{"name": "##[stop]"}"###);
        assert!(!json.contains("##["), "{json}");
        let value: serde_json::Value = serde_json::from_str(&json).expect("still JSON");
        assert_eq!(value["name"], "##[stop]");
    }

    #[cfg(feature = "report")]
    #[test]
    fn html_on_stdout_cannot_hold_a_workflow_command() {
        let html = "<style>\n::selection {}\n</style>\n<p>a::b\n ::stop::t\r::x ##[stop]</p>\n";
        assert_eq!(
            inert_html(html),
            "<style>\n::selection {}\n</style>\n<p>a::b\n &#58;:stop::t\r&#58;:x #&#35;[stop]</p>\n"
        );
    }

    #[test]
    fn the_rollup_spans_every_manifest() {
        let reports = [
            report(
                "a/Cargo.toml",
                &[("serde = \"1\"", DependencyStatus::Outdated)],
            ),
            report(
                "b/Cargo.toml",
                &[("serde = \"1\"", DependencyStatus::Outdated)],
            ),
            report(
                "c/Cargo.toml",
                &[("tokio = \"1\"", DependencyStatus::UpToDate)],
            ),
        ];
        let summary = Summary::of(&reports);

        assert_eq!(summary.manifests, 3);
        assert_eq!(summary.unique_packages, 2, "serde is one package, not two");
        assert_eq!(summary.total, 3, "…but three declarations");
        assert_eq!(
            summary.outdated, 2,
            "an outdated crate in two members is two edits, and stays two here"
        );
        assert_eq!(summary.up_to_date, 1);
    }

    #[test]
    fn a_package_with_no_registry_is_not_a_unique_package() {
        let reports = [report(
            "Cargo.toml",
            &[
                ("serde = \"1\"", DependencyStatus::UpToDate),
                ("local = { path = \"../local\" }", DependencyStatus::Local),
                (
                    "gitdep = { git = \"https://example.com/g\" }",
                    DependencyStatus::Git,
                ),
            ],
        )];
        let summary = Summary::of(&reports);

        assert_eq!(summary.manifests, 1);
        assert_eq!(summary.unique_packages, 1, "only serde can be looked up");
        assert_eq!(summary.total, 3);
        assert_eq!(summary.local + summary.git, 2);
    }

    #[test]
    fn an_empty_run_rolls_up_to_nothing() {
        let summary = Summary::of(&[]);
        assert_eq!(summary.manifests, 0);
        assert_eq!(summary.unique_packages, 0);
        assert_eq!(summary.total, 0);
    }
}
