//! GitHub Actions integration: pull-request annotations and a job summary.
//!
//! Two side channels, both written *beside* whatever `--format` puts on stdout:
//!
//! 1. **Annotations** — [workflow commands][cmd] of the form
//!    `::error file=…,line=…,title=…::message`, one per line, written to
//!    **stderr**. The runner parses workflow commands on stderr exactly as it
//!    does on stdout (both streams are fed to output managers built from the
//!    same command manager, which inspects a line without knowing which stream
//!    it came from). Using stderr is what lets `--format json` and
//!    `--format sarif` keep stdout a single valid document while the
//!    annotations still reach the pull request. No format has to be excluded and
//!    nothing has to be suppressed.
//! 2. **A job summary** — Markdown appended to the file named by
//!    `GITHUB_STEP_SUMMARY`, when that variable is set.
//!
//! [`emit`] returns `()`, never a `Result`. That is the mechanism rather than a
//! style choice: with no `Result` there is no `?`, so no failure in here can
//! reach the binary's error arm and turn a clean run into exit 2. Every internal
//! failure is logged to stderr and swallowed.
//!
//! **`col`/`endColumn` are deliberately never emitted.** [`Item::version_col_start`]
//! and `version_col_end` are *byte* offsets, and GitHub counts columns in
//! characters. They coincide only for an ASCII line; any earlier non-ASCII byte
//! silently shifts the highlight. A silently wrong column is worse than none —
//! the diff highlights the whole line regardless, so the payoff is zero.
//!
//! [cmd]: https://docs.github.com/actions/reference/workflow-commands-for-github-actions
//! [`Item::version_col_start`]: dependable_fetch::Item::version_col_start

use std::cmp::Ordering;
use std::fmt::Write as _;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::{Component, Path, PathBuf};

use dependable_fetch::core::result::Advisory;
use dependable_fetch::{CheckResult, DependencyStatus, Ecosystem, PackageSource};

use crate::cli::AnnotationMode;
use crate::gate::{PolicyFinding, PolicyReport, Verdict};
use crate::output::{
    ManifestReport, Summary, current_display, latest_display, printable, via_note,
};

/// How many annotations of one level are emitted before the rest are elided.
///
/// GitHub renders at most ten `error` and ten `warning` annotations per step;
/// emitting more is not an error, they are simply never shown. Self-capping
/// keeps the log honest about what the reader will actually see.
pub const MAX_ANNOTATIONS_PER_LEVEL: usize = 10;

/// How many rows one job-summary table may carry.
///
/// Applied before the byte budget so a five-thousand-dependency monorepo
/// produces something readable long before size matters.
pub const MAX_ROWS_PER_TABLE: usize = 100;

/// GitHub's documented per-step job-summary size limit, in bytes.
pub const SUMMARY_LIMIT: usize = 1_048_576;

/// Bytes held back from [`SUMMARY_LIMIT`] as a safety margin.
pub const SUMMARY_MARGIN: usize = 4_096;

/// The annotation levels GitHub renders, in descending severity.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
enum Level {
    Error,
    Warning,
    Notice,
}

impl Level {
    /// The workflow-command name.
    fn token(self) -> &'static str {
        match self {
            Level::Error => "error",
            Level::Warning => "warning",
            Level::Notice => "notice",
        }
    }

    /// The `title=` property shared by every annotation at this level.
    fn title(self) -> &'static str {
        match self {
            Level::Error => "dependable: vulnerable dependency",
            Level::Warning => "dependable: outdated dependency",
            Level::Notice => "dependable: worth a look",
        }
    }

    /// How the elision note names the findings at this level.
    fn noun(self) -> &'static str {
        match self {
            Level::Error => "vulnerable",
            Level::Warning => "outdated",
            Level::Notice => "unresolved",
        }
    }
}

/// The level a status is annotated at, or `None` when it is not annotated.
///
/// `PatchAvailable` is deliberately excluded: a patch-level bump inside the
/// declared constraint is noise on a pull request. It still appears in the table
/// and in the job summary's totals.
///
/// `Undetermined` is a notice, like `Error`: both say the dependency was not
/// checked. In an ecosystem with no registry *every* row carries it, so those
/// notices say why in their own words (see [`message`]) and share the notice
/// level's ten-per-step cap; the job summary, in [`totals`] and in [`caveats`],
/// still counts every one of them.
///
/// Levels are independent of `--fail-on`. Deriving the level from whether a
/// finding trips the gate would make a vulnerability a warning under
/// `--fail-on outdated`, and would silence everything under `--fail-on none`.
fn level_of(status: &DependencyStatus) -> Option<Level> {
    match status {
        DependencyStatus::Vulnerable => Some(Level::Error),
        DependencyStatus::Outdated | DependencyStatus::UpdateAvailable => Some(Level::Warning),
        // Both are "this dependency was not checked": one because the registry or the
        // fetch failed, one because the declared version could not be read. A plain
        // `Error` got a notice and `Undetermined` got nothing at all, so the status made
        // honest elsewhere was the one status a pull request never heard about.
        DependencyStatus::Error(_) | DependencyStatus::Undetermined | DependencyStatus::Notice => {
            Some(Level::Notice)
        }
        _ => None,
    }
}

/// One annotatable result, paired with the manifest location it was found in.
struct Finding<'a> {
    result: &'a CheckResult,
    /// Repository-relative, forward-slashed path, or `None` when the manifest
    /// lies outside the repository and no honest `file=` can be written.
    file: Option<String>,
    /// What to show a human: [`Self::file`] when there is one, else the
    /// absolute path.
    manifest: String,
    /// The manifest's ecosystem, which decides why an `Undetermined` result
    /// could not be checked.
    ecosystem: Ecosystem,
    /// What to call the result. Its own status, unless its advisories are all accepted and
    /// it is behind too: then how far behind.
    status: DependencyStatus,
}

impl Finding<'_> {
    /// Whether this result went unchecked because its ecosystem publishes no
    /// registry, rather than because its declared version could not be read.
    ///
    /// Only a checkable item qualifies: a path or git entry, or one whose version
    /// is missing, would have gone unchecked with a registry too.
    fn is_registryless(&self) -> bool {
        !self.ecosystem.has_registry() && self.result.item.is_checkable()
    }

    /// Whether this result went unchecked because its identity is not one any
    /// query here is keyed by, although the entry states a version that was read.
    ///
    /// A Swift `Package.resolved` registry pin is the case: never checkable, so
    /// [`Self::is_registryless`] does not claim it, yet its version is plain.
    fn is_unidentified_with_version(&self) -> bool {
        let item = &self.result.item;
        item.source == PackageSource::Unidentified && !item.version_constraint.is_empty()
    }
}

/// Escape a workflow-command **message** (everything after `::`).
///
/// `%`, CR, LF and the control characters [`printable`] escapes, which the runner has no
/// spelling for. `:` and `,` are left alone, because a message is
/// terminated by end-of-line, not by a delimiter. Advisory summaries routinely
/// contain both, and escaping them here would render literal `%3A`/`%2C` in the
/// annotation.
///
/// A single pass over the input is what makes the ordering bug unrepresentable:
/// with a chained `str::replace`, the `%` written by a `\n` → `%0A` replacement
/// would be re-escaped into `%250A` by a later `%` pass.
#[must_use]
fn escape_data(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '%' => out.push_str("%25"),
            '\r' => out.push_str("%0D"),
            '\n' => out.push_str("%0A"),
            other => out.push_str(&printable(other.encode_utf8(&mut [0; 4]))),
        }
    }
    out
}

/// Escape a workflow-command **property value** (the right-hand side of
/// `file=`, `line=`, `title=`).
///
/// The three [`escape_data`] replacements plus `:` → `%3A` and `,` → `%2C`,
/// which do terminate a property list. A Windows path `C:\proj` becomes
/// `C%3A\proj`.
#[must_use]
fn escape_property(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '%' => out.push_str("%25"),
            '\r' => out.push_str("%0D"),
            '\n' => out.push_str("%0A"),
            ':' => out.push_str("%3A"),
            ',' => out.push_str("%2C"),
            other => out.push_str(&printable(other.encode_utf8(&mut [0; 4]))),
        }
    }
    out
}

/// Normalise a path lexically: drop `.`, resolve `..` against the preceding
/// component, and collapse redundant separators.
///
/// Deliberately *not* `Path::canonicalize`: that resolves symlinks, and a macOS
/// runner's workspace and `TMPDIR` differ in exactly that way, so canonicalising
/// both sides can fail to strip a prefix that is genuinely there.
#[must_use]
fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                } else {
                    out.push("..");
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// The repository-relative, forward-slashed path for `manifest`, or `None`.
///
/// `None` means no `file=`/`line=`/`endLine=` may be written at all: GitHub
/// defaults an absent `file` to `.github`, so a *wrong* path would attach the
/// finding to an unrelated file. A fileless annotation beats a misattributed one.
#[must_use]
fn relative_file(manifest: &Path, workspace: Option<&Path>, cwd: Option<&Path>) -> Option<String> {
    let absolute = if manifest.is_absolute() {
        manifest.to_path_buf()
    } else {
        cwd.map_or_else(|| manifest.to_path_buf(), |dir| dir.join(manifest))
    };
    let absolute = lexical_normalize(&absolute);

    for base in [workspace, cwd].into_iter().flatten() {
        let base = lexical_normalize(base);
        if let Ok(rest) = absolute.strip_prefix(&base)
            && let Some(text) = rest.to_str()
            && !text.is_empty()
        {
            return Some(text.replace('\\', "/"));
        }
    }
    None
}

/// Group every annotatable result by level, each list in emission order.
fn group<'a>(
    reports: &'a [ManifestReport],
    verdict: &Verdict,
    workspace: Option<&Path>,
    cwd: Option<&Path>,
) -> [Vec<Finding<'a>>; 3] {
    let mut grouped: [Vec<Finding<'a>>; 3] = [Vec::new(), Vec::new(), Vec::new()];
    for report in reports {
        let file = relative_file(&report.path, workspace, cwd);
        let manifest = file
            .clone()
            .unwrap_or_else(|| report.path.display().to_string());
        for result in &report.results {
            let behind = verdict.accepted_but_behind(result, report.ecosystem);
            let level = match level_of(&result.status) {
                // An accepted advisory does not fail the run, and does not excuse being
                // out of date.
                Some(Level::Error) if behind.is_some() => Level::Warning,
                Some(Level::Error) if !verdict.is_vulnerable(result) => Level::Notice,
                Some(level) => level,
                None if !super::notices(result).is_empty() => Level::Notice,
                None => continue,
            };
            let slot = match level {
                Level::Error => 0,
                Level::Warning => 1,
                Level::Notice => 2,
            };
            grouped[slot].push(Finding {
                result,
                file: file.clone(),
                manifest: manifest.clone(),
                ecosystem: report.ecosystem,
                status: behind.unwrap_or_else(|| result.status.clone()),
            });
        }
    }
    grouped[0].sort_by(cmp_error);
    grouped[1].sort_by(cmp_warning);
    grouped[2].sort_by(cmp_notice);
    grouped
}

/// Compare two `Option<f64>` so the larger score sorts first and `None` sorts
/// last. `f64::total_cmp` keeps this a total order even for exotic values.
fn cmp_score_desc(a: Option<f64>, b: Option<f64>) -> Ordering {
    match (a, b) {
        (Some(x), Some(y)) => y.total_cmp(&x),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => Ordering::Equal,
    }
}

/// The last tie-breakers every level shares, making each ordering *total* — and
/// so the whole output byte-stable for the same input.
fn cmp_location(a: &Finding<'_>, b: &Finding<'_>) -> Ordering {
    a.manifest
        .cmp(&b.manifest)
        .then_with(|| a.result.item.name.cmp(&b.result.item.name))
        .then_with(|| a.result.item.version_line.cmp(&b.result.item.version_line))
        .then_with(|| {
            a.result
                .item
                .version_constraint
                .cmp(&b.result.item.version_constraint)
        })
}

/// Worst first: CVSS score, then severity band, then how many advisories hit.
fn cmp_error(a: &Finding<'_>, b: &Finding<'_>) -> Ordering {
    cmp_score_desc(a.result.max_cvss(), b.result.max_cvss())
        .then_with(|| b.result.max_severity().cmp(&a.result.max_severity()))
        .then_with(|| {
            b.result
                .current_vulnerabilities
                .len()
                .cmp(&a.result.current_vulnerabilities.len())
        })
        .then_with(|| cmp_location(a, b))
}

/// `Outdated` (outside the constraint) before `UpdateAvailable` (inside it).
///
/// Deliberately *not* "how many major versions behind": that would need semver
/// re-parsing here for a marginal gain in ordering quality.
fn cmp_warning(a: &Finding<'_>, b: &Finding<'_>) -> Ordering {
    fn rank(status: &DependencyStatus) -> u8 {
        match status {
            DependencyStatus::Outdated => 0,
            _ => 1,
        }
    }
    rank(&a.status)
        .cmp(&rank(&b.status))
        .then_with(|| cmp_location(a, b))
}

/// Errors carry no severity, so location alone orders them.
fn cmp_notice(a: &Finding<'_>, b: &Finding<'_>) -> Ordering {
    cmp_location(a, b)
}

/// The advisory that best represents a result: the highest-scoring one, else the
/// first recorded.
fn top_advisory(result: &CheckResult) -> Option<&Advisory> {
    result
        .advisories
        .iter()
        .filter(|advisory| advisory.category.is_vulnerable())
        .max_by(|a, b| cmp_score_desc(b.severity.score, a.severity.score))
}

/// `critical (9.8)`, `high`, or `unrated` — never a fabricated `0.0`.
fn severity_display(result: &CheckResult) -> String {
    match result.max_severity() {
        Some(band) => match result.max_cvss() {
            Some(score) => format!("{} ({score:.1})", band.label()),
            None => band.label().to_string(),
        },
        None => "unrated".to_string(),
    }
}

/// The annotation body for one finding, before escaping.
fn message(finding: &Finding<'_>, level: Level) -> String {
    let result = finding.result;
    let name = &result.item.name;
    let current = current_display(result);
    let mut body = match level {
        Level::Error => {
            let mut text = format!(
                "{name} {current} is vulnerable ({})",
                severity_display(result)
            );
            if !result.current_vulnerabilities.is_empty() {
                text.push_str(&format!(": {}", result.current_vulnerabilities.join(", ")));
            }
            if let Some(advisory) = top_advisory(result)
                && advisory.title() != advisory.id
            {
                text.push_str(&format!(" — {}", advisory.title()));
            }
            if let Some(fixed) = result.fixed_version(finding.ecosystem) {
                text.push_str(&format!("; fixed in {fixed}"));
            }
            text.push_str(&via_note(result));
            text
        }
        Level::Warning => format!(
            "{name} {current} is {}; latest is {}{}",
            finding.status.label(),
            latest_display(result),
            if result.status == DependencyStatus::Vulnerable {
                " (its advisories are accepted)"
            } else {
                ""
            }
        ),
        Level::Notice => match &result.status {
            DependencyStatus::Error(why) => format!("{name} could not be checked: {why}"),
            DependencyStatus::Vulnerable => format!(
                "{name} {current} has accepted advisories: {}{}",
                result.current_vulnerabilities.join(", "),
                via_note(result)
            ),
            // The version was read (a Swift pin's comes from `Package.resolved`), so
            // "could not be read" would be false: what is missing is a registry.
            DependencyStatus::Undetermined if finding.is_registryless() => format!(
                "{name} {current} could not be checked for a newer version: {} publishes \
                 no package registry",
                finding.ecosystem.display_name()
            ),
            // An unidentified entry that states a version (a Swift registry pin's comes
            // from `Package.resolved`) was read too: what went unresolved is which
            // package it is, so neither the registry nor the version is to blame.
            DependencyStatus::Undetermined if finding.is_unidentified_with_version() => {
                format!(
                    "{name} {current} could not be checked: its version was read, but its \
                     identity is not one any registry or advisory query here can look up"
                )
            }
            DependencyStatus::Undetermined => {
                format!("{name} could not be checked: its declared version could not be read")
            }
            _ => format!(
                "{name} {current}: {}{}",
                super::notices(result).join(", "),
                via_note(result)
            ),
        },
    };
    // With no `file=` the annotation floats free of the diff, so the path has to
    // be in the text or the reader cannot tell which manifest is meant.
    if finding.file.is_none() {
        body = format!("{} — {body}", finding.manifest);
    }
    body
}

/// Render one finding as a workflow command.
fn command(finding: &Finding<'_>, level: Level) -> String {
    let mut properties = Vec::new();
    if let Some(file) = &finding.file {
        properties.push(format!("file={}", escape_property(file)));
        // Same rule as the columns: a location this file cannot support is worse than
        // none. An inherited dependency's version lives in the workspace root, so its
        // recorded line is a zero that would annotate line 1 of the wrong file.
        if finding.result.item.has_position() {
            // Zero-indexed in the parser, one-based in the command.
            let line = finding.result.item.version_line + 1;
            properties.push(format!("line={line}"));
            properties.push(format!("endLine={line}"));
        }
    }
    properties.push(format!("title={}", escape_property(level.title())));
    format!(
        "::{} {}::{}",
        level.token(),
        properties.join(","),
        escape_data(&message(finding, level))
    )
}

/// The plain-text note that stands in for the annotations a level had to drop.
///
/// Deliberately *not* itself an annotation: spending one of ten rendered slots
/// to say "there are more" is a bad trade. The full list lives in the job
/// summary, which is not capped at ten.
fn elision(level: Level, omitted: usize) -> String {
    let noun = if omitted == 1 {
        "dependency"
    } else {
        "dependencies"
    };
    format!(
        "dependable: {omitted} more {} {noun} not annotated (GitHub renders at most {} {} annotations per step); see the job summary.",
        level.noun(),
        MAX_ANNOTATIONS_PER_LEVEL,
        level.token()
    )
}

/// The `title=` carried by the annotation for a manifest whose dependency list
/// went unread. Distinct from [`Level::title`], because the subject is a file
/// rather than a dependency.
const UNREAD_TITLE: &str = "dependable: dependency list could not be read";

/// The `::notice` for one manifest whose dependency list went unread.
///
/// Per **manifest**, not per dependency — it exists precisely because there is no
/// dependency to emit one against, which is the same reason SARIF keys `DEP003`
/// that way. Without it such a manifest reaches a pull request as no annotation
/// at all, and no annotation is exactly what a clean project looks like.
///
/// No `line=`: the missing information is a file that is *not there*, so there is
/// no line in the manifest to point at. The `file=` still names the manifest.
fn unread_command(report: &ManifestReport, workspace: Option<&Path>, cwd: Option<&Path>) -> String {
    let file = relative_file(&report.path, workspace, cwd);
    let manifest = file
        .clone()
        .unwrap_or_else(|| report.path.display().to_string());
    let mut properties = Vec::new();
    if let Some(file) = &file {
        properties.push(format!("file={}", escape_property(file)));
    }
    properties.push(format!("title={}", escape_property(UNREAD_TITLE)));
    format!(
        "::{} {}::{}",
        Level::Notice.token(),
        properties.join(","),
        escape_data(&format!(
            "The dependency list for {manifest} could not be read, so no dependency in it \
             was checked. An empty result set for this manifest means nothing was looked at, \
             not that nothing is wrong."
        ))
    )
}

/// Every line to write to stderr: the workflow commands, plus a plain elision
/// note for each level that had to be capped.
///
/// Pure — `workspace` and `cwd` are passed in rather than read from the
/// environment, which is what makes the ordering and escaping testable.
#[must_use]
pub fn annotations(
    reports: &[ManifestReport],
    verdict: &Verdict,
    workspace: Option<&Path>,
    cwd: Option<&Path>,
) -> Vec<String> {
    let grouped = group(reports, verdict, workspace, cwd);
    let mut lines = Vec::new();
    for (slot, level) in [Level::Error, Level::Warning, Level::Notice]
        .into_iter()
        .enumerate()
    {
        // The unread-list notices lead the notice level and share its cap rather
        // than getting one of their own: GitHub's ten-per-step limit is per
        // level, so a second independent cap would let twenty notices be emitted
        // of which ten silently never render. Leading, because they are the only
        // thing this channel has to say about a manifest that produced no rows at
        // all — everything behind them is still named in the job summary, which
        // is not capped at ten.
        // A gap fails the run by itself, so it is an error too.
        let leading: Vec<String> = if level == Level::Error {
            // One, so it neither crowds out the vulnerabilities nor is crowded out.
            let open = verdict.coverage.gaps().len();
            let first = verdict
                .unverified()
                .into_iter()
                .find(|e| e.acknowledged.is_none());
            first
                .map(|entry| {
                    let rest = match open {
                        0 | 1 => String::new(),
                        _ => format!(" ({open} gaps in all; see the job summary)"),
                    };
                    format!(
                        "::error title={}::{}",
                        escape_property("dependable: not verified"),
                        escape_data(&format!("{}: {}{rest}", entry.path, entry.what))
                    )
                })
                .into_iter()
                .collect()
        } else if level == Level::Notice {
            reports
                .iter()
                .filter(|report| report.dependencies_unread)
                .map(|report| unread_command(report, workspace, cwd))
                .collect()
        } else {
            Vec::new()
        };
        let findings = &grouped[slot];
        let total = leading.len() + findings.len();
        let mut policy = verdict.policy.as_ref().map_or_else(Vec::new, |policy| {
            policy_annotations(policy, level, workspace, cwd)
        });
        // They share the level's cap, and up to half of it is kept for them: each is a
        // reason of its own for the run to fail.
        let cap = MAX_ANNOTATIONS_PER_LEVEL - policy.len().min(POLICY_ANNOTATIONS);
        let mut emitted = 0;
        for line in leading {
            if emitted == cap {
                break;
            }
            lines.push(line);
            emitted += 1;
        }
        for finding in findings {
            if emitted == cap {
                break;
            }
            lines.push(command(finding, level));
            emitted += 1;
        }
        if total > emitted {
            lines.push(elision(level, total - emitted));
        }
        let room = MAX_ANNOTATIONS_PER_LEVEL - emitted;
        let omitted = policy.len().saturating_sub(room);
        policy.truncate(room);
        lines.extend(policy);
        if omitted > 0 {
            lines.push(format!(
                "dependable: {omitted} more policy findings not annotated; see the job \
                     summary."
            ));
        }
    }
    lines
}

/// How many annotations of one level are kept for the policy, however full the level is.
const POLICY_ANNOTATIONS: usize = 5;

/// The workflow commands for what the policy decided at `level`.
fn policy_annotations(
    policy: &PolicyReport,
    level: Level,
    workspace: Option<&Path>,
    cwd: Option<&Path>,
) -> Vec<String> {
    let groups = match level {
        Level::Error => vec![
            (&policy.violations, "dependable: policy violation"),
            (&policy.not_evaluated, "dependable: policy not evaluated"),
        ],
        Level::Warning => vec![(&policy.warnings, "dependable: policy warning")],
        Level::Notice => Vec::new(),
    };
    let one = |entry: &PolicyFinding, title: &str| {
        let mut properties = Vec::new();
        let mut body = format!("{}: {}: {}", entry.rule, versioned(entry), entry.message);
        if let Some(file) = relative_file(&entry.manifest, workspace, cwd) {
            properties.push(format!("file={}", escape_property(&file)));
            if let Some(line) = entry.line {
                properties.push(format!("line={line}"));
                properties.push(format!("endLine={line}"));
            }
        } else {
            body = format!("{} — {body}", super::shown(&entry.manifest));
        }
        properties.push(format!("title={}", escape_property(title)));
        format!(
            "::{} {}::{}",
            level.token(),
            properties.join(","),
            escape_data(&body)
        )
    };
    // First, because it is about the whole project and there are at most two.
    let incomplete = policy
        .incomplete
        .iter()
        .filter(|_| level == Level::Error)
        .map(|entry| {
            format!(
                "::{} title={}::{}",
                level.token(),
                escape_property("dependable: policy not evaluated in full"),
                escape_data(&format!("{}: {}", entry.rule, entry.message))
            )
        });
    let findings = groups
        .into_iter()
        .flat_map(|(entries, title)| entries.iter().map(move |entry| one(entry, title)));
    incomplete.chain(findings).collect()
}

/// `package 1.2.3`, or the name alone where no version is known.
fn versioned(entry: &PolicyFinding) -> String {
    match &entry.version {
        Some(version) => format!("{} {version}", entry.package),
        None => entry.package.clone(),
    }
}

/// `text` as it can stand inside a code span in a Markdown table cell: on one line, with no
/// backtick to end the span and no unescaped `|` to end the cell.
fn cell(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            // After a backslash, the one that escapes the `|` would be escaped itself.
            '|' if out.ends_with('\\') => out.push_str(" \\|"),
            '|' => out.push_str("\\|"),
            '\r' | '\n' => out.push(' '),
            '`' => {}
            other => out.push_str(&printable(other.encode_utf8(&mut [0; 4]))),
        }
    }
    out
}

/// A table cell holding text from a registry, an advisory or a manifest.
///
/// Always a code span: in it a link, an image, HTML and an `@mention` are only text. As
/// Markdown, the author of a package could put a link of their own under this tool's name.
fn code_cell(text: &str) -> String {
    let inner = cell(text);
    match inner.trim() {
        "" => "—".to_owned(),
        inner => format!("`{inner}`"),
    }
}

/// `url` as the target of a Markdown link, or `None` when it is not a web address. Whatever
/// could end the target, or the table cell, is percent-encoded.
fn link_target(url: &str) -> Option<String> {
    let url = url.trim();
    let web = ["https://", "http://"].iter().any(|scheme| {
        url.get(..scheme.len())
            .is_some_and(|s| s.eq_ignore_ascii_case(scheme))
    });
    web.then(|| {
        let mut out = String::with_capacity(url.len());
        for ch in url.chars() {
            if ch.is_ascii_graphic() && !"()<>|\\`\"".contains(ch) {
                out.push(ch);
            } else {
                for byte in ch.encode_utf8(&mut [0; 4]).bytes() {
                    let _ = write!(out, "%{byte:02X}");
                }
            }
        }
        out
    })
}

/// One Markdown table, kept structured so truncation can drop whole rows.
struct Table {
    heading: String,
    columns: &'static str,
    divider: &'static str,
    rows: Vec<String>,
    notes: Vec<String>,
}

impl Table {
    /// Append this table to `out`, keeping at most `keep` rows. Writes nothing
    /// when `keep` is zero.
    fn write(&self, out: &mut String, keep: usize) {
        if keep == 0 {
            return;
        }
        let _ = writeln!(out, "{}\n", self.heading);
        let _ = writeln!(out, "{}", self.columns);
        let _ = writeln!(out, "{}", self.divider);
        for row in self.rows.iter().take(keep) {
            let _ = writeln!(out, "{row}");
        }
        out.push('\n');
        for note in &self.notes {
            let _ = writeln!(out, "{note}\n");
        }
    }
}

/// `n singular` / `n plural`, since English will not derive one from the other.
fn counted(count: usize, singular: &str, plural: &str) -> String {
    if count == 1 {
        format!("{count} {singular}")
    } else {
        format!("{count} {plural}")
    }
}

/// The tally of `reports` under the statuses the tables below it give them, and how many
/// dependencies are current but have accepted advisories. As [`group`] has it, a dependency
/// whose advisories are all accepted is not vulnerable, and may be outdated.
fn judged(reports: &[ManifestReport], verdict: &Verdict) -> (Summary, usize) {
    let mut summary = Summary::of(reports);
    let mut accepted = 0;
    for report in reports {
        for result in &report.results {
            if result.status != DependencyStatus::Vulnerable || verdict.is_vulnerable(result) {
                continue;
            }
            summary.vulnerable -= 1;
            match verdict.accepted_but_behind(result, report.ecosystem) {
                Some(DependencyStatus::Outdated) => summary.outdated += 1,
                Some(_) => summary.update_available += 1,
                None => accepted += 1,
            }
        }
    }
    (summary, accepted)
}

/// The totals line, from the same [`Summary`] the table renderer uses.
///
/// `undetermined` is carried here for the same reason [`crate::output::table`]
/// carries it: a dependency whose currency was never established is neither up
/// to date nor outdated, so leaving it out of the line makes every one of them
/// vanish into a row of zeros. A Swift project — every checkable pin of which is
/// undetermined, because the ecosystem publishes no registry — would otherwise
/// render as a fully checked project with nothing wrong.
///
/// The clause appears only when the count is non-zero. A run with no
/// undetermined row has nothing to disclaim, and leaving its line exactly as it
/// was keeps every such run's job summary byte-identical to before.
///
/// So does the clause for accepted advisories, which [`judged`] counts.
fn totals(summary: &Summary, accepted: usize, scan_off: bool) -> String {
    let accepted = if accepted == 0 {
        String::new()
    } else {
        format!(", {accepted} with accepted advisories")
    };
    let undetermined = if summary.undetermined == 0 {
        String::new()
    } else {
        format!(", {} undetermined", summary.undetermined)
    };
    // A zero would say that none was found.
    let vulnerable = if scan_off {
        "vulnerabilities not looked for".to_owned()
    } else {
        format!("{} vulnerable", summary.vulnerable)
    };
    format!(
        "{} checked — {vulnerable}{accepted}, {} outdated, {}{undetermined}, {} up to date.",
        counted(summary.total, "dependency", "dependencies"),
        summary.outdated + summary.update_available,
        counted(summary.error, "error", "errors"),
        summary.up_to_date + summary.patch_available
    )
}

/// The manifests whose dependency list went unread, named the way an annotation
/// names them: repository-relative where that is possible, absolute otherwise.
fn unread_manifests(
    reports: &[ManifestReport],
    workspace: Option<&Path>,
    cwd: Option<&Path>,
) -> Vec<String> {
    reports
        .iter()
        .filter(|report| report.dependencies_unread)
        .map(|report| {
            relative_file(&report.path, workspace, cwd)
                .unwrap_or_else(|| report.path.display().to_string())
        })
        .collect()
}

/// The coverage caveat: what this run did **not** establish, said in the one
/// place a line of zeros would otherwise be read as denying it.
///
/// Every count in [`totals`] is a tally of rows that were read *and* compared
/// against a registry. An undetermined row was read and never compared; an
/// unread dependency list produced no rows at all. Both therefore land as zeros,
/// and without this block the summary of a project nothing was established about
/// is byte-identical to the summary of a genuinely clean one.
///
/// The manifests are named for the same reason SARIF's `DEP003` names them: the
/// fact belongs to a file, not to a dependency, because there is no dependency
/// to hang it on.
///
/// Empty when there is nothing to caveat, so a clean run is unchanged.
fn caveats(
    reports: &[ManifestReport],
    summary: &Summary,
    workspace: Option<&Path>,
    cwd: Option<&Path>,
) -> String {
    let unread = unread_manifests(reports, workspace, cwd);
    if summary.undetermined == 0 && unread.is_empty() {
        return String::new();
    }
    let mut out = String::from("**Coverage caveat**\n\n");
    if summary.undetermined > 0 {
        let _ = writeln!(
            out,
            "- {} could not be checked for a newer version, so this run establishes \
             nothing about their currency and the totals above do not claim it.",
            counted(summary.undetermined, "dependency", "dependencies")
        );
    }
    if !unread.is_empty() {
        let mut list = unread
            .iter()
            .take(MAX_ROWS_PER_TABLE)
            .map(|manifest| code_cell(manifest))
            .collect::<Vec<String>>()
            .join(", ");
        if unread.len() > MAX_ROWS_PER_TABLE {
            let _ = write!(list, ", … {} more", unread.len() - MAX_ROWS_PER_TABLE);
        }
        let _ = writeln!(
            out,
            "- The dependency list for {} could not be read, so no dependency in {} was \
             checked. An empty result set for such a manifest means nothing was looked at, \
             not that nothing is wrong: {list}.",
            counted(unread.len(), "manifest", "manifests"),
            if unread.len() == 1 { "it" } else { "them" }
        );
    }
    out.push('\n');
    out
}

/// How many lines of the verdict the job summary carries.
const MAX_VERDICT_LINES: usize = 100;

/// What was not verified, acknowledged or accepted. In a code block, because the names in
/// it come from files this tool does not control.
fn verdict_block(verdict: &Verdict) -> String {
    let lines = verdict.lines();
    if lines.is_empty() {
        return String::new();
    }
    let mut out = String::from("```text\n");
    for line in lines.iter().take(MAX_VERDICT_LINES) {
        let _ = writeln!(out, "{}", line.replace("```", "` ` `"));
    }
    if lines.len() > MAX_VERDICT_LINES {
        let _ = writeln!(out, "… {} more lines", lines.len() - MAX_VERDICT_LINES);
    }
    out.push_str("```\n\n");
    out
}

/// The advisory cell: a Markdown link where there is a canonical page, else the
/// advisory's title or the bare IDs.
fn advisory_cell(result: &CheckResult) -> String {
    let Some(advisory) = top_advisory(result) else {
        return code_cell(&result.current_vulnerabilities.join(", "));
    };
    // An advisory with an empty title still has an ID to link.
    let title = Some(advisory.title()).filter(|title| !cell(title).trim().is_empty());
    let title = code_cell(title.unwrap_or(&advisory.id));
    match advisory.advisory_url().and_then(link_target) {
        Some(url) => format!("[{title}]({url})"),
        None => title,
    }
}

/// The table of what the policy decided, or `None` when it found nothing to report.
fn policy_table(
    policy: &PolicyReport,
    workspace: Option<&Path>,
    cwd: Option<&Path>,
) -> Option<Table> {
    let incomplete = policy.incomplete.iter().map(|entry| {
        format!(
            "| not evaluated in full | {} | — | — | {} |",
            code_cell(entry.rule),
            code_cell(entry.message)
        )
    });
    let findings = [
        ("violation", &policy.violations),
        ("not evaluated", &policy.not_evaluated),
        ("warning", &policy.warnings),
    ]
    .into_iter()
    .flat_map(|(what, entries)| entries.iter().map(move |entry| (what, entry)))
    .map(|(what, entry)| {
        let manifest = relative_file(&entry.manifest, workspace, cwd)
            .unwrap_or_else(|| super::shown(&entry.manifest));
        format!(
            "| {what} | {} | {} | {} | {} |",
            code_cell(entry.rule),
            code_cell(&versioned(entry)),
            code_cell(&manifest),
            code_cell(&entry.message)
        )
    });
    // The most general first, so that the row cap cannot drop it.
    let rows: Vec<String> = incomplete.chain(findings).collect();
    let total = rows.len();
    (total > 0).then(|| Table {
        heading: format!("### Policy ({total})"),
        columns: "| Result | Rule | Package | Manifest | Why |",
        divider: "| --- | --- | --- | --- | --- |",
        notes: (total > MAX_ROWS_PER_TABLE)
            .then(|| not_shown(total))
            .into_iter()
            .collect(),
        rows: rows.into_iter().take(MAX_ROWS_PER_TABLE).collect(),
    })
}

/// The note under a table that had more than [`MAX_ROWS_PER_TABLE`] rows.
fn not_shown(total: usize) -> String {
    format!(
        "_… {} more not shown (at most {MAX_ROWS_PER_TABLE} rows per table)._",
        total - MAX_ROWS_PER_TABLE
    )
}

/// Build the three tables, already ordered and row-capped.
fn tables(grouped: &[Vec<Finding<'_>>; 3]) -> Vec<Table> {
    let mut out = Vec::new();
    let specs: [(Level, &str, &'static str, &'static str); 3] = [
        (
            Level::Error,
            "Vulnerable",
            "| Package | Manifest | Current | Fixed | Severity | Advisory |",
            "| --- | --- | --- | --- | --- | --- |",
        ),
        (
            Level::Warning,
            "Outdated",
            "| Package | Manifest | Current | Latest | Status |",
            "| --- | --- | --- | --- | --- |",
        ),
        (
            Level::Notice,
            "Not checked, or worth a look",
            "| Package | Manifest | Why |",
            "| --- | --- | --- |",
        ),
    ];

    for (slot, (level, name, columns, divider)) in specs.into_iter().enumerate() {
        let findings = &grouped[slot];
        if findings.is_empty() {
            continue;
        }
        let rows: Vec<String> = findings
            .iter()
            .take(MAX_ROWS_PER_TABLE)
            .map(|finding| {
                let result = finding.result;
                let package = code_cell(&result.item.name);
                let manifest = code_cell(&finding.manifest);
                match level {
                    Level::Error => format!(
                        "| {package} | {manifest} | {} | {} | {} | {} |",
                        code_cell(&current_display(result)),
                        code_cell(
                            &result
                                .fixed_version(finding.ecosystem)
                                .unwrap_or_else(|| "—".to_string())
                        ),
                        cell(&severity_display(result)),
                        advisory_cell(result),
                    ),
                    Level::Warning => format!(
                        "| {package} | {manifest} | {} | {} | {} |",
                        code_cell(&current_display(result)),
                        code_cell(&latest_display(result)),
                        cell(finding.status.label()),
                    ),
                    Level::Notice => format!(
                        "| {package} | {manifest} | {} |",
                        match &result.status {
                            DependencyStatus::Error(why) => code_cell(why),
                            DependencyStatus::Undetermined => cell(result.status.label()),
                            DependencyStatus::Vulnerable => cell("advisories accepted"),
                            _ => code_cell(&super::notices(result).join(", ")),
                        }
                    ),
                }
            })
            .collect();

        let mut notes = Vec::new();
        if findings.len() > MAX_ROWS_PER_TABLE {
            notes.push(not_shown(findings.len()));
        }
        if findings.len() > MAX_ANNOTATIONS_PER_LEVEL {
            notes.push(format!(
                "_Not all of these were annotated: GitHub renders at most {MAX_ANNOTATIONS_PER_LEVEL} {} annotations per step._",
                level.token()
            ));
        }

        out.push(Table {
            heading: format!("### {name} ({})", findings.len()),
            columns,
            divider,
            rows,
            notes,
        });
    }
    out
}

/// Assemble the document with `keep[i]` rows of table `i` and, when `omitted` is
/// non-zero, a closing note saying how many rows the size limit cost.
fn assemble(head: &str, tables: &[Table], keep: &[usize], omitted: usize) -> String {
    let mut out = String::from(head);
    for (table, keep) in tables.iter().zip(keep) {
        table.write(&mut out, *keep);
    }
    if omitted > 0 {
        let _ = writeln!(
            out,
            "_… {omitted} more omitted (step summary size limit)._\n"
        );
    }
    out
}

/// The job-summary Markdown for `reports`, at most `budget` bytes.
///
/// Returns an empty string when even the heading does not fit — the caller warns
/// and writes nothing rather than appending a fragment.
///
/// Truncation drops **whole table rows** from the end, in reverse priority
/// order, which makes a cut in the middle of a line, or of a UTF-8 sequence,
/// impossible by construction.
#[must_use]
pub fn summary_markdown(
    reports: &[ManifestReport],
    verdict: &Verdict,
    budget: usize,
    workspace: Option<&Path>,
    cwd: Option<&Path>,
) -> String {
    let grouped = group(reports, verdict, workspace, cwd);
    let (summary, accepted) = judged(reports, verdict);
    let scanning = if verdict.scan_off {
        "**Vulnerability scanning was off for this run.** Nothing below says whether a \
         dependency has a known vulnerability.\n\n"
    } else {
        ""
    };
    let head = format!(
        "## dependable\n\n{}\n\n{scanning}{}{}",
        totals(&summary, accepted, verdict.scan_off),
        verdict_block(verdict),
        caveats(reports, &summary, workspace, cwd)
    );
    // First, so that it is the last to be cut for size.
    let policy = verdict.policy.as_ref();
    let tables: Vec<Table> = policy
        .and_then(|policy| policy_table(policy, workspace, cwd))
        .into_iter()
        .chain(tables(&grouped))
        .collect();

    if tables.is_empty() {
        // An empty summary is indistinguishable from a step that never ran, so
        // say so explicitly — but only where the run actually established it.
        // With an undetermined dependency, or a manifest whose dependency list
        // went unread, there is nothing to have found: "no outdated or vulnerable
        // dependencies found" would turn "we did not look" into "we looked and
        // found nothing", and the caveat above is the whole of what can honestly
        // be said. Every other surface already draws this line — the table
        // heading, the HTML report, `manifests_unread` in JSON, `DEP003` in
        // SARIF — and the job summary is the one a pull request actually shows.
        let out = if summary.undetermined == 0
            && summary.manifests_unread == 0
            && verdict.unverified().is_empty()
        {
            let found = if verdict.scan_off {
                "outdated"
            } else {
                "outdated or vulnerable"
            };
            format!("{head}No {found} dependencies found.\n\n")
        } else {
            head
        };
        return if out.len() <= budget {
            out
        } else {
            String::new()
        };
    }

    let mut keep: Vec<usize> = tables.iter().map(|table| table.rows.len()).collect();
    let mut omitted = 0;
    loop {
        let out = assemble(&head, &tables, &keep, omitted);
        if out.len() <= budget {
            return out;
        }
        let Some(index) = keep.iter().rposition(|count| *count > 0) else {
            return String::new();
        };
        keep[index] -= 1;
        omitted += 1;
    }
}

/// Whether the GitHub side channels are on.
///
/// `auto` is on exactly when `GITHUB_ACTIONS` is `true`, which is what the
/// runner sets. `always` is what makes the behaviour reproducible locally and
/// testable without faking a runner.
fn enabled(mode: AnnotationMode) -> bool {
    match mode {
        AnnotationMode::Always => true,
        AnnotationMode::Never => false,
        AnnotationMode::Auto => {
            std::env::var("GITHUB_ACTIONS").is_ok_and(|value| value.eq_ignore_ascii_case("true"))
        }
    }
}

/// Append the job summary to `GITHUB_STEP_SUMMARY`, if it is set.
///
/// Absent variable → silent no-op: the variable exists only under the runner, so
/// its absence is simply "not in CI". Anything else that goes wrong is a
/// `warning:` on stderr and nothing more.
fn write_summary(
    reports: &[ManifestReport],
    verdict: &Verdict,
    workspace: Option<&Path>,
    cwd: Option<&Path>,
) {
    let Some(path) = std::env::var_os("GITHUB_STEP_SUMMARY") else {
        return;
    };
    // Append rather than truncate: summaries are per-step, the toolkit appends,
    // and appending means two `dependable` runs in one step concatenate instead
    // of one clobbering the other.
    let mut file = match OpenOptions::new().create(true).append(true).open(&path) {
        Ok(file) => file,
        Err(why) => {
            errln!("warning: could not write GitHub step summary: {why}");
            return;
        }
    };
    // The limit applies to the file, not to this run's contribution — which is
    // precisely why the existing length has to be measured.
    let existing = usize::try_from(file.metadata().map(|meta| meta.len()).unwrap_or(0))
        .unwrap_or(SUMMARY_LIMIT);
    let budget = SUMMARY_LIMIT
        .saturating_sub(existing)
        .saturating_sub(SUMMARY_MARGIN);

    let markdown = summary_markdown(reports, verdict, budget, workspace, cwd);
    if markdown.is_empty() {
        errln!("warning: GitHub step summary is at its size limit; nothing written");
        return;
    }
    if let Err(why) = file.write_all(markdown.as_bytes()) {
        errln!("warning: could not write GitHub step summary: {why}");
    }
}

/// Write the annotations and the job summary for `reports`.
///
/// Returns `()`, never a `Result` — see the module documentation. Exit codes are
/// unaffected by anything that happens in here.
pub fn emit(reports: &[ManifestReport], verdict: &Verdict, mode: AnnotationMode) {
    if !enabled(mode) {
        return;
    }
    let workspace = std::env::var_os("GITHUB_WORKSPACE").map(PathBuf::from);
    let cwd = std::env::current_dir().ok();

    let lines = annotations(reports, verdict, workspace.as_deref(), cwd.as_deref());
    if !lines.is_empty() {
        // One lock for the whole batch: a workflow command is a whole line, so
        // interleaved output would corrupt it.
        let stderr = std::io::stderr();
        let mut handle = stderr.lock();
        for line in &lines {
            let _ = writeln!(handle, "{line}");
        }
        let _ = handle.flush();
    }

    write_summary(reports, verdict, workspace.as_deref(), cwd.as_deref());
}

#[cfg(test)]
mod tests {
    use dependable_fetch::core::parse;
    use dependable_fetch::core::result::{AdvisoryReference, AdvisorySeverity, ReferenceKind};
    use dependable_fetch::{Ecosystem, Item, ManifestKind, PackageSource};

    use super::*;

    /// A real [`Item`], obtained the only way another crate can — `Item` is
    /// `#[non_exhaustive]` and has no constructor, so it is parsed out of a
    /// manifest and then moved to the line the test wants.
    fn item(name: &str, line: usize) -> Item {
        let manifest = format!("[dependencies]\n{name} = \"1.0\"\n");
        let mut item = parse(ManifestKind::CargoToml, &manifest)
            .expect("parse the fixture manifest")
            .items
            .into_iter()
            .next()
            .expect("one dependency");
        item.version_line = line;
        item.locked_version = Some("1.0.0".to_string());
        item
    }

    fn vulnerable(name: &str, line: usize, score: f64) -> CheckResult {
        let advisory = Advisory::new(format!("RUSTSEC-2020-{line:04}"))
            .with_summary(format!("{name}: use after free, plus a comma"))
            .with_severity(AdvisorySeverity::from_score(score))
            .with_fixed_versions(vec!["2.0.0".to_string()])
            .with_references(vec![AdvisoryReference::new(
                ReferenceKind::Advisory,
                "https://osv.dev/x",
            )]);
        let mut result = CheckResult::new(item(name, line), DependencyStatus::Vulnerable);
        result.current_vulnerabilities = vec![advisory.id.clone()];
        result.advisories = vec![advisory];
        result
    }

    fn report(path: &str, results: Vec<CheckResult>) -> ManifestReport {
        ManifestReport {
            path: PathBuf::from(path),
            ecosystem: Ecosystem::Rust,
            results,
            workspace_root: None,
            dependencies_unread: false,
            lockfile: None,
            locked_packages: None,
            installed: Vec::new(),
        }
    }

    fn workspace() -> PathBuf {
        PathBuf::from("/w")
    }

    fn lines_for(reports: &[ManifestReport]) -> Vec<String> {
        annotations(
            reports,
            &Verdict::default(),
            Some(&workspace()),
            Some(Path::new("/w")),
        )
    }

    #[test]
    fn escape_data_handles_percent_and_newlines_but_not_delimiters() {
        assert_eq!(escape_data("100% \n done"), "100%25 %0A done");
        assert_eq!(escape_data("a,b:c"), "a,b:c");
        assert_eq!(escape_data("\r\n"), "%0D%0A");
    }

    #[test]
    fn escape_data_escapes_percent_before_the_others() {
        // Literal text, not an already-escaped newline: a chained `replace`
        // would produce `%250A` only by accident, and `%0A` -> `%250A` here is
        // the proof the single pass never re-escapes its own output.
        assert_eq!(escape_data("%0A"), "%250A");
        assert_eq!(escape_data("%\n"), "%25%0A");
    }

    #[test]
    fn escape_property_also_escapes_the_delimiters() {
        assert_eq!(escape_property("a,b:c"), "a%2Cb%3Ac");
        assert_eq!(escape_property("C:\\proj"), "C%3A\\proj");
        assert_eq!(escape_property("%0A"), "%250A");
    }

    #[test]
    fn the_message_keeps_colons_and_commas_the_properties_escape() {
        let reports = vec![report("/w/Cargo.toml", vec![vulnerable("serde", 3, 9.8)])];
        let line = &lines_for(&reports)[0];
        let (properties, message) = line
            .strip_prefix("::error ")
            .expect("an error command")
            .split_once("::")
            .expect("a message");

        assert!(properties.contains("title=dependable%3A vulnerable dependency"));
        assert!(!properties.contains("dependable: "));
        // The same characters, unescaped, on the other side of the `::`.
        assert!(
            message.contains("use after free, plus a comma"),
            "{message}"
        );
        assert!(
            message.contains("is vulnerable (critical (9.8))"),
            "{message}"
        );
        assert!(
            !message.contains("%3A") && !message.contains("%2C"),
            "{message}"
        );
    }

    #[test]
    fn version_line_is_rebased_to_one() {
        let reports = vec![report(
            "/w/Cargo.toml",
            vec![vulnerable("a", 0, 9.0), vulnerable("b", 11, 9.0)],
        )];
        let lines = lines_for(&reports);
        assert!(
            lines.iter().any(|l| l.contains("line=1,endLine=1")),
            "{lines:?}"
        );
        assert!(
            lines.iter().any(|l| l.contains("line=12,endLine=12")),
            "{lines:?}"
        );
    }

    /// A workspace member's `dep.workspace = true` is checkable — so it does reach the
    /// annotator — but its version string is in the root manifest. Annotating line 1 of
    /// the member would point a reviewer at the wrong line of the right file, which is
    /// the same trade the columns already lose.
    #[test]
    fn an_inherited_dependency_is_annotated_without_a_line() {
        let mut result = vulnerable("serde", 0, 9.8);
        result.item.source = PackageSource::Inherited;
        result.item.version_constraint = "1.0.100".to_string();
        assert!(result.item.is_checkable() && !result.item.is_rewritable());

        let reports = vec![report("/w/crates/app/Cargo.toml", vec![result])];
        let lines = lines_for(&reports);

        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("file=crates/app/Cargo.toml"), "{lines:?}");
        assert!(!lines[0].contains("line="), "{lines:?}");
        assert!(!lines[0].contains("endLine="), "{lines:?}");
    }

    #[test]
    fn columns_are_never_emitted() {
        let mut result = vulnerable("serde", 3, 9.8);
        result.item.version_col_start = 9;
        result.item.version_col_end = 14;
        let reports = vec![report("/w/Cargo.toml", vec![result])];
        for line in lines_for(&reports) {
            assert!(!line.contains("col="), "{line}");
            assert!(!line.contains("endColumn="), "{line}");
        }
    }

    #[test]
    fn paths_are_made_workspace_relative() {
        assert_eq!(
            relative_file(
                Path::new("/w/crates/a/Cargo.toml"),
                Some(Path::new("/w")),
                None
            )
            .as_deref(),
            Some("crates/a/Cargo.toml")
        );
        // `.` components are dropped and `..` resolved lexically.
        assert_eq!(
            relative_file(
                Path::new("./crates/./b/../a/Cargo.toml"),
                Some(Path::new("/w")),
                Some(Path::new("/w"))
            )
            .as_deref(),
            Some("crates/a/Cargo.toml")
        );
        // The workspace wins over the working directory.
        assert_eq!(
            relative_file(
                Path::new("/w/a/Cargo.toml"),
                Some(Path::new("/w")),
                Some(Path::new("/w/a"))
            )
            .as_deref(),
            Some("a/Cargo.toml")
        );
        // Outside both: no honest relative path exists.
        assert_eq!(
            relative_file(
                Path::new("/elsewhere/Cargo.toml"),
                Some(Path::new("/w")),
                Some(Path::new("/w"))
            ),
            None
        );
    }

    #[test]
    fn a_manifest_outside_the_repository_gets_no_file_property() {
        let reports = vec![report(
            "/elsewhere/Cargo.toml",
            vec![vulnerable("serde", 3, 9.8)],
        )];
        let line = &lines_for(&reports)[0];
        assert!(!line.contains("file="), "{line}");
        assert!(!line.contains("line="), "{line}");
        assert!(!line.contains("endLine="), "{line}");
        // The path has to survive somewhere, so it goes in the message.
        assert!(line.contains("/elsewhere/Cargo.toml — serde"), "{line}");
    }

    #[test]
    fn backslashes_become_forward_slashes() {
        let file = relative_file(
            Path::new("/w/crates\\a\\Cargo.toml"),
            Some(Path::new("/w")),
            None,
        );
        assert_eq!(file.as_deref(), Some("crates/a/Cargo.toml"));
    }

    #[test]
    fn errors_are_capped_at_ten_worst_first_with_a_plain_elision_note() {
        let results: Vec<CheckResult> = (0u8..25)
            .map(|i| vulnerable(&format!("pkg{i:02}"), usize::from(i), f64::from(i) / 3.0))
            .collect();
        let reports = vec![report("/w/Cargo.toml", results)];
        let lines = lines_for(&reports);

        let commands: Vec<&String> = lines.iter().filter(|l| l.starts_with("::error")).collect();
        assert_eq!(commands.len(), MAX_ANNOTATIONS_PER_LEVEL);
        // 24 scores highest, then 23, …
        assert!(commands[0].contains("pkg24"), "{:?}", commands[0]);
        assert!(commands[9].contains("pkg15"), "{:?}", commands[9]);

        let notes: Vec<&String> = lines.iter().filter(|l| !l.starts_with("::")).collect();
        assert_eq!(notes.len(), 1);
        assert!(
            notes[0].starts_with("dependable: 15 more vulnerable"),
            "{:?}",
            notes[0]
        );
    }

    #[test]
    fn output_is_byte_stable_for_the_same_input() {
        let mut results = vec![
            vulnerable("zzz", 4, 5.0),
            vulnerable("aaa", 4, 5.0),
            CheckResult::new(item("mmm", 2), DependencyStatus::Outdated),
            CheckResult::new(item("bbb", 1), DependencyStatus::UpdateAvailable),
            CheckResult::new(item("ccc", 3), DependencyStatus::Error("boom".into())),
        ];
        let reports = vec![report("/w/Cargo.toml", results.clone())];
        results.reverse();
        let reversed = vec![report("/w/Cargo.toml", results)];

        let first = lines_for(&reports);
        assert_eq!(first, lines_for(&reports));
        // A total order means the input order cannot change the output.
        assert_eq!(first, lines_for(&reversed));
        assert_eq!(first.len(), 5);
    }

    #[test]
    fn patch_available_is_not_annotated() {
        let reports = vec![report(
            "/w/Cargo.toml",
            vec![
                CheckResult::new(item("a", 1), DependencyStatus::PatchAvailable),
                CheckResult::new(item("b", 2), DependencyStatus::UpToDate),
                CheckResult::new(item("c", 3), DependencyStatus::Local),
            ],
        )];
        assert!(lines_for(&reports).is_empty());
    }

    #[test]
    fn a_clean_run_still_writes_a_summary() {
        let reports = vec![report(
            "/w/Cargo.toml",
            vec![CheckResult::new(item("a", 1), DependencyStatus::UpToDate)],
        )];
        let markdown = summary_markdown(
            &reports,
            &Verdict::default(),
            SUMMARY_LIMIT,
            Some(Path::new("/w")),
            Some(Path::new("/w")),
        );
        assert!(markdown.starts_with("## dependable\n"));
        assert!(markdown.contains("1 dependency checked"), "{markdown}");
        assert!(markdown.contains("No outdated or vulnerable dependencies found."));
    }

    /// A run with nothing undetermined keeps the totals line it always had, so
    /// the job summary of every such run is unchanged; one with an undetermined
    /// row names the count.
    #[test]
    fn the_totals_line_names_undetermined_only_when_there_is_one() {
        let clean = vec![report(
            "/w/Cargo.toml",
            vec![CheckResult::new(item("a", 1), DependencyStatus::UpToDate)],
        )];
        assert_eq!(
            totals(&Summary::of(&clean), 0, false),
            "1 dependency checked — 0 vulnerable, 0 outdated, 0 errors, 1 up to date."
        );

        let unknown = vec![report(
            "/w/Cargo.toml",
            vec![
                CheckResult::new(item("a", 1), DependencyStatus::UpToDate),
                CheckResult::new(item("b", 2), DependencyStatus::Undetermined),
            ],
        )];
        assert_eq!(
            totals(&Summary::of(&unknown), 0, false),
            "2 dependencies checked — 0 vulnerable, 0 outdated, 0 errors, 1 undetermined, \
             1 up to date."
        );
    }

    /// An undetermined row lands in the errors table, so the totals line has to count
    /// it too, or the table and the line above it disagree.
    #[test]
    fn the_totals_line_counts_undetermined_rows() {
        let reports = vec![report(
            "/w/package.json",
            vec![
                CheckResult::new(item("next-thing", 1), DependencyStatus::Undetermined),
                CheckResult::new(item("b", 2), DependencyStatus::UpToDate),
            ],
        )];
        let line = totals(&Summary::of(&reports), 0, false);
        assert!(line.contains("1 undetermined"), "{line}");
        assert!(line.contains("0 errors"), "{line}");
    }

    #[test]
    fn the_summary_tabulates_each_level() {
        let reports = vec![report(
            "/w/Cargo.toml",
            vec![
                vulnerable("serde", 3, 9.8),
                CheckResult::new(item("tokio", 4), DependencyStatus::Outdated),
                CheckResult::new(item("time", 5), DependencyStatus::Error("boom".into())),
            ],
        )];
        let markdown = summary_markdown(
            &reports,
            &Verdict::default(),
            SUMMARY_LIMIT,
            Some(Path::new("/w")),
            Some(Path::new("/w")),
        );
        assert!(markdown.contains("### Vulnerable (1)"), "{markdown}");
        assert!(markdown.contains("### Outdated (1)"), "{markdown}");
        assert!(
            markdown.contains("### Not checked, or worth a look (1)"),
            "{markdown}"
        );
        assert!(markdown.contains("[`serde: use after free, plus a comma`](https://osv.dev/x)"));
        assert!(markdown.contains("critical (9.8)"));
        assert!(markdown.contains("`2.0.0`"));
    }

    #[test]
    fn the_summary_truncates_at_a_row_boundary_and_says_so() {
        let results: Vec<CheckResult> = (0u8..60)
            .map(|i| vulnerable(&format!("pkg{i:02}"), usize::from(i), f64::from(i) / 7.0))
            .collect();
        let reports = vec![report("/w/Cargo.toml", results)];
        let full = summary_markdown(
            &reports,
            &Verdict::default(),
            SUMMARY_LIMIT,
            Some(Path::new("/w")),
            Some(Path::new("/w")),
        );
        let budget = full.len() / 2;
        let cut = summary_markdown(
            &reports,
            &Verdict::default(),
            budget,
            Some(Path::new("/w")),
            Some(Path::new("/w")),
        );

        assert!(!cut.is_empty());
        assert!(cut.len() <= budget, "{} > {budget}", cut.len());
        assert!(
            cut.contains("more omitted (step summary size limit)"),
            "{cut}"
        );
        // Every table line is a whole row: row-granular truncation makes a
        // mid-line or mid-UTF-8 cut impossible.
        for line in cut.lines().filter(|l| l.starts_with("| `")) {
            assert!(line.ends_with('|'), "{line}");
        }
    }

    #[test]
    fn a_budget_that_cannot_hold_the_heading_yields_nothing() {
        let reports = vec![report("/w/Cargo.toml", vec![vulnerable("serde", 3, 9.8)])];
        assert!(
            summary_markdown(
                &reports,
                &Verdict::default(),
                4,
                Some(Path::new("/w")),
                Some(Path::new("/w"))
            )
            .is_empty()
        );
    }

    /// Everything in the summary that a registry wrote is only text there.
    #[test]
    fn registry_text_is_not_markdown() {
        let hostile = "[Fix now](https://evil.example) ![x](https://evil.example/x.png) \
                       <img src=x> `<b>` a\\|b @someone";
        let mut noted = CheckResult::new(item("noted", 1), DependencyStatus::UpToDate);
        noted.withdrawn = Some(format!("deprecated: {hostile}"));
        let failed = CheckResult::new(item("failed", 2), DependencyStatus::Error(hostile.into()));
        let mut bad = vulnerable("bad", 3, 9.0);
        bad.advisories = vec![
            Advisory::new("GHSA-bad")
                .with_summary(hostile)
                .with_severity(AdvisorySeverity::from_score(9.0))
                .with_references(vec![AdvisoryReference::new(
                    ReferenceKind::Advisory,
                    "https://osv.dev/x) [y](https://evil.example",
                )]),
        ];
        let reports = vec![report("/w/Cargo.toml", vec![noted, failed, bad])];
        let markdown = summary_markdown(&reports, &Verdict::default(), SUMMARY_LIMIT, None, None);

        // What is left once every code span is taken out is what Markdown would act on.
        let live: String = markdown.split('`').step_by(2).collect();
        let rows: Vec<&str> = markdown.lines().filter(|l| l.starts_with("| `")).collect();
        assert_eq!(rows.len(), 3, "{markdown}");
        assert!(!live.contains("](https://evil"), "{live}");
        assert!(!live.contains('<') && !live.contains('@'), "{live}");
        assert!(!live.contains("!["), "{live}");
        assert!(
            live.contains("](https://osv.dev/x%29%20[y]%28https://evil.example)"),
            "{live}"
        );
        assert!(
            markdown.contains("[Fix now](https://evil.example)"),
            "{markdown}"
        );
        for row in rows {
            let cells = row.replace("\\|", "").matches('|').count();
            assert!(cells == 4 || cells == 7, "{row}");
        }
    }

    #[test]
    fn only_a_web_address_is_linked() {
        assert_eq!(link_target("javascript:alert(1)"), None);
        assert_eq!(
            link_target("https://osv.dev/a_b").as_deref(),
            Some("https://osv.dev/a_b")
        );
    }

    /// A policy with many violations takes no more than half the level, and is told of.
    #[test]
    fn policy_annotations_share_the_cap_of_their_level() {
        let finding = |i: usize| PolicyFinding {
            rule: "denied_packages",
            package: format!("denied{i}"),
            version: None,
            manifest: PathBuf::from("/w/Cargo.toml"),
            ecosystem: Ecosystem::Rust,
            message: "listed".to_owned(),
            line: Some(i),
        };
        let verdict = Verdict {
            policy: Some(PolicyReport {
                violations: (1..=7).map(finding).collect(),
                ..PolicyReport::default()
            }),
            ..Verdict::default()
        };
        let results = (0..12).map(|i| vulnerable(&format!("p{i:02}"), i, 9.0));
        let reports = vec![report("/w/Cargo.toml", results.collect())];
        let lines = annotations(&reports, &verdict, Some(&workspace()), None);
        let errors: Vec<_> = lines.iter().filter(|l| l.starts_with("::error")).collect();
        assert_eq!(errors.len(), MAX_ANNOTATIONS_PER_LEVEL, "{lines:?}");
        let policy = errors.iter().filter(|l| l.contains("policy violation"));
        assert_eq!(policy.count(), POLICY_ANNOTATIONS, "{lines:?}");
        assert!(lines.iter().any(|l| l.contains("7 more vulnerable")));
        assert!(lines.iter().any(|l| l.contains("2 more policy findings")));
        assert!(errors[9].contains("file=Cargo.toml,line=5"), "{lines:?}");
    }

    #[test]
    fn table_cells_cannot_break_the_table() {
        assert_eq!(cell("a|b\nc"), "a\\|b c");
        assert_eq!(code_cell("a`b`c"), "`abc`");
    }

    /// Both statuses mean "this dependency was not checked", and a pull request has to
    /// hear about both. `Undetermined` produced no annotation at all while a plain
    /// `Error` got a notice, so the one status that says "we could not read this" was
    /// the one nobody saw.
    #[test]
    fn a_dependency_that_could_not_be_checked_is_annotated_either_way() {
        assert_eq!(
            level_of(&DependencyStatus::Undetermined),
            Some(Level::Notice)
        );
        assert_eq!(
            level_of(&DependencyStatus::Error("boom".to_owned())),
            Some(Level::Notice)
        );
        assert_eq!(level_of(&DependencyStatus::UpToDate), None);
        assert_eq!(level_of(&DependencyStatus::PatchAvailable), None);
    }

    /// A registry-less ecosystem's `Undetermined` is a version that *was* read and
    /// had nowhere to be compared, so its notice says that rather than claiming the
    /// version could not be read. Anywhere else the old text still holds.
    #[test]
    fn an_undetermined_notice_names_a_missing_registry_only_where_there_is_none() {
        let undetermined =
            || CheckResult::new(item("swift-nio", 3), DependencyStatus::Undetermined);
        let mut swift = report("/w/Package.swift", vec![undetermined()]);
        swift.ecosystem = Ecosystem::Swift;
        let rust = report("/w/Cargo.toml", vec![undetermined()]);

        let swift_lines = lines_for(&[swift]);
        assert_eq!(swift_lines.len(), 1, "{swift_lines:?}");
        assert!(
            swift_lines[0].contains(
                "could not be checked for a newer version: Swift publishes no package registry"
            ),
            "{swift_lines:?}"
        );
        assert!(
            !swift_lines[0].contains("could not be read"),
            "{swift_lines:?}"
        );

        let rust_lines = lines_for(&[rust]);
        assert!(
            rust_lines[0]
                .contains("swift-nio could not be checked: its declared version could not be read"),
            "{rust_lines:?}"
        );
    }

    /// An entry with no version to check would have gone unchecked with a registry
    /// too, so blaming the missing registry for it would be the opposite mistake.
    #[test]
    fn an_unversioned_registryless_entry_keeps_the_could_not_be_read_text() {
        let mut unversioned = item("swift-nio", 3);
        unversioned.source = PackageSource::Unresolved;
        let mut swift = report(
            "/w/Package.swift",
            vec![CheckResult::new(
                unversioned,
                DependencyStatus::Undetermined,
            )],
        );
        swift.ecosystem = Ecosystem::Swift;
        let lines = lines_for(&[swift]);
        assert!(
            lines[0].contains("its declared version could not be read"),
            "{lines:?}"
        );
        assert!(
            !lines[0].contains("publishes no package registry"),
            "{lines:?}"
        );
    }

    /// A Swift registry pin is `Unidentified` with its version read from
    /// `Package.resolved`. It is not checkable, so the registry-less text does not
    /// claim it, and "its declared version could not be read" would be false: what
    /// went unresolved is its identity.
    #[test]
    fn an_unidentified_pin_with_a_version_is_annotated_as_unidentified_not_unread() {
        // A dotted name is not a bare TOML key, so the fixture is parsed first.
        let mut pin = item("linkedlist", 3);
        pin.name = "mona.linkedlist".to_string();
        pin.source = PackageSource::Unidentified;
        pin.locked_version = None;
        let mut swift = report(
            "/w/Package.swift",
            vec![CheckResult::new(pin, DependencyStatus::Undetermined)],
        );
        swift.ecosystem = Ecosystem::Swift;
        let lines = lines_for(&[swift]);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            lines[0].contains(
                "mona.linkedlist 1.0 could not be checked: its version was read, but its \
                 identity is not one any registry or advisory query here can look up"
            ),
            "{lines:?}"
        );
        assert!(!lines[0].contains("could not be read"), "{lines:?}");
        assert!(
            !lines[0].contains("publishes no package registry"),
            "{lines:?}"
        );
    }
}
