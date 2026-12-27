//! The data the TUI renders: discovered projects and per-package lookups.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;

use dependable_fetch::{
    DependencyGraph, DependencyStatus, Ecosystem, GraphSource, PackageMetadata,
};

/// One discovered project and its dependency graph.
#[derive(Debug, Clone)]
pub struct Project {
    /// Path to the manifest that declares the project.
    pub manifest: PathBuf,
    /// How the manifest is shown in the tree (repository-relative where possible).
    pub label: String,
    /// The ecosystem the manifest belongs to.
    pub ecosystem: Ecosystem,
    /// The resolved (or shallow) dependency graph.
    pub graph: DependencyGraph,
    /// Where the graph's edges came from, so the UI can say why a tree stops.
    pub source: GraphSource,
    /// The workspace nodes a nested workspace root governs rather than this
    /// project's own, each mapped to that root's directory: the scan's
    /// [`dependable_fetch::WorkspaceGraph::nested_roots`], carried so a nested
    /// crate is not presented as a member of this workspace.
    pub nested_roots: BTreeMap<usize, PathBuf>,
}

impl Project {
    /// The caveat to show about this project's graph, if any.
    ///
    /// A shallow graph is not a graph with no edges, and the difference matters:
    /// the user must not read "no dependencies" where we mean "we cannot tell".
    #[must_use]
    pub fn caveat(&self) -> Option<&'static str> {
        match self.source {
            GraphSource::Lockfile => None,
            GraphSource::Manifests => {
                Some("no lockfile found — showing directly declared dependencies only")
            }
            GraphSource::Unsupported => Some(
                "this ecosystem's lockfile records no dependency edges — \
                 showing directly declared dependencies only",
            ),
            GraphSource::UnreadableLockfile => Some(
                "a lockfile is present but could not be read — \
                 showing directly declared dependencies only",
            ),
            // `GraphSource` is `#[non_exhaustive]`; a future source is unknown to us.
            _ => Some("the dependency graph may be incomplete"),
        }
    }
}

/// What is known about one package, fetched lazily when it is selected.
#[derive(Debug, Clone, Default)]
pub enum PackageData {
    /// Nothing has been requested yet.
    #[default]
    Unloaded,
    /// A request is in flight.
    Loading,
    /// The lookup succeeded. Any field may still be absent — see [`PackageFacts`].
    Ready(Box<PackageFacts>),
    /// The lookup failed; the message is shown in place of the data.
    Failed(String),
    /// Nothing was asked, because the package did not come from the registry that would
    /// have answered. The reason is shown in place of the data.
    Withheld(String),
}

/// Everything the detail pane shows about one package.
#[derive(Debug, Clone, Default)]
pub struct PackageFacts {
    /// Public metadata, or `None` when the registry publishes none.
    pub metadata: Option<PackageMetadata>,
    /// The newest version the registry offers.
    pub latest: Option<String>,
    /// How the resolved version compares to what is available.
    pub status: Option<DependencyStatus>,
    /// OSV advisory IDs affecting the resolved version.
    pub vulnerabilities: Vec<String>,
    /// Whether every advisory for the resolved version was looked up. Without it an
    /// empty [`Self::vulnerabilities`] says nothing.
    pub verified: bool,
    /// Whether the answers showed that the public registry's page for the name is this
    /// package's. `false` says only that they did not: see
    /// [`App::has_public_page`](crate::app::App::has_public_page).
    pub public_page: bool,
    /// Non-fatal notes — a skipped vulnerability scan, a registry warning.
    pub warnings: Vec<String>,
}

/// Identifies a package across projects: the same crate in two workspaces is the
/// same lookup, so it is fetched and cached once.
///
/// The source is part of the identity. Two registries can each serve a `utils 1.0.0`, and
/// what is known about one says nothing about the other.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PackageKey {
    /// The ecosystem the package belongs to.
    pub ecosystem: Ecosystem,
    /// Its name.
    pub name: String,
    /// The version in use.
    pub version: String,
    /// Where it came from: [`dependable_fetch::Node::source`].
    pub source: Option<String>,
}

/// Lazily-populated per-package lookups, keyed independently of the graph so that
/// revisiting a package is instant and expanding a subtree costs nothing.
pub type PackageStore = HashMap<PackageKey, PackageData>;

/// The key for a package at `version` in `ecosystem`, from `source`.
#[must_use]
pub fn key(ecosystem: Ecosystem, name: &str, version: &str, source: Option<&str>) -> PackageKey {
    PackageKey {
        ecosystem,
        name: name.to_owned(),
        version: version.to_owned(),
        source: source.map(str::to_owned),
    }
}

/// Format an RFC 3339 timestamp as an approximate age (`3 months ago`).
///
/// Returns the input unchanged when it cannot be parsed, because showing the raw
/// timestamp is more useful than showing nothing.
#[must_use]
pub fn relative_age(timestamp: &str) -> String {
    let Ok(then) = timestamp.parse::<jiff::Timestamp>() else {
        return timestamp.to_owned();
    };
    // Epoch seconds, not a `Span`: a span normalizes into calendar units, so its
    // hours component is the remainder after whole days, not the elapsed hours.
    const DAY: i64 = 24 * 60 * 60;
    let days = (jiff::Timestamp::now().as_second() - then.as_second()) / DAY;
    match days {
        d if d < 0 => timestamp.to_owned(),
        0 => "today".to_owned(),
        1 => "yesterday".to_owned(),
        d if d < 30 => format!("{d} days ago"),
        d if d < 365 => plural(d / 30, "month"),
        d => plural(d / 365, "year"),
    }
}

/// Format an RFC 3339 timestamp as a date and its age: `2023-04-11 (2 years ago)`.
///
/// The datestamp is what makes two packages comparable and is the thing to cite
/// in an issue; the age is what makes it meaningful at a glance. Showing only
/// the relative form, as this pane used to, throws away the precise answer for
/// a rounded one.
///
/// Falls back to the age alone when the timestamp carries no readable date, and
/// to the raw input when it cannot be parsed at all.
#[must_use]
pub fn dated_age(timestamp: &str) -> String {
    let age = relative_age(timestamp);
    match calendar_date(timestamp) {
        // `relative_age` returns its input verbatim when parsing failed, and a
        // date beside itself reads as a mistake.
        Some(date) if age != timestamp => format!("{date} ({age})"),
        Some(date) => date,
        None => age,
    }
}

/// The `YYYY-MM-DD` portion of an RFC 3339 timestamp.
fn calendar_date(timestamp: &str) -> Option<String> {
    let then = timestamp.parse::<jiff::Timestamp>().ok()?;
    Some(
        then.to_zoned_datetime(jiff::tz::TimeZone::UTC)
            .date()
            .to_string(),
    )
}

/// Format an RFC 3339 timestamp as an age narrow enough for a column: `3d`,
/// `5mo`, `2y`.
///
/// The tree shows one of these per row, so the width has to be bounded and the
/// same for every row; the detail pane spells the same fact out in full.
/// Returns an empty string when the timestamp cannot be read, because a column
/// of noise is worse than a column of gaps.
#[must_use]
pub fn compact_age(timestamp: &str) -> String {
    let Ok(then) = timestamp.parse::<jiff::Timestamp>() else {
        return String::new();
    };
    const DAY: i64 = 24 * 60 * 60;
    let days = (jiff::Timestamp::now().as_second() - then.as_second()) / DAY;
    match days {
        d if d < 0 => String::new(),
        0 => "today".to_owned(),
        d if d < 30 => format!("{d}d"),
        d if d < 365 => format!("{}mo", d / 30),
        d => format!("{}y", d / 365),
    }
}

/// `1 month ago` / `4 months ago`.
fn plural(n: i64, unit: &str) -> String {
    if n == 1 {
        format!("1 {unit} ago")
    } else {
        format!("{n} {unit}s ago")
    }
}

/// Format a download count compactly (`5.0M`, `12.3k`).
#[must_use]
pub fn compact_count(n: u64) -> String {
    match n {
        n if n >= 1_000_000_000 => format!("{:.1}B", n as f64 / 1_000_000_000.0),
        n if n >= 1_000_000 => format!("{:.1}M", n as f64 / 1_000_000.0),
        n if n >= 1_000 => format!("{:.1}k", n as f64 / 1_000.0),
        n => n.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unreadable_lockfile_is_named_in_the_caveat() {
        let project = Project {
            manifest: PathBuf::from("package.json"),
            label: "package.json".to_owned(),
            ecosystem: Ecosystem::Npm,
            graph: DependencyGraph::default(),
            source: GraphSource::UnreadableLockfile,
            nested_roots: BTreeMap::new(),
        };

        let caveat = project.caveat().expect("a shallow graph carries a caveat");
        assert!(
            caveat.contains("could not be read"),
            "the user must be told a lockfile is present but unread, got {caveat:?}"
        );
        assert!(
            !caveat.starts_with("no lockfile found"),
            "an unread lockfile must not be reported as a missing one"
        );
    }

    #[test]
    fn compact_counts_read_at_a_glance() {
        assert_eq!(compact_count(42), "42");
        assert_eq!(compact_count(12_345), "12.3k");
        assert_eq!(compact_count(5_000_000), "5.0M");
        assert_eq!(compact_count(2_500_000_000), "2.5B");
    }

    #[test]
    fn an_unparseable_timestamp_is_shown_verbatim() {
        assert_eq!(relative_age("not a date"), "not a date");
    }

    #[test]
    fn a_recent_timestamp_reads_as_days() {
        let two_days_ago = jiff::Timestamp::now() - jiff::SignedDuration::from_hours(48);
        assert_eq!(relative_age(&two_days_ago.to_string()), "2 days ago");
    }

    #[test]
    fn a_compact_age_stays_narrow_enough_for_a_column() {
        let now = jiff::Timestamp::now();
        let day = jiff::SignedDuration::from_hours(24);
        assert_eq!(compact_age(&now.to_string()), "today");
        assert_eq!(compact_age(&(now - day * 3).to_string()), "3d");
        assert_eq!(compact_age(&(now - day * 70).to_string()), "2mo");
        assert_eq!(compact_age(&(now - day * 400).to_string()), "1y");

        for age in [1, 40, 400, 4000] {
            let rendered = compact_age(&(now - day * age).to_string());
            assert!(rendered.len() <= 5, "{rendered:?} is too wide for a column");
        }
    }

    #[test]
    fn an_unreadable_timestamp_leaves_the_age_column_empty() {
        // A column of raw timestamps would be worse than a column of gaps.
        assert_eq!(compact_age("not a date"), "");
    }

    #[test]
    fn a_date_is_shown_with_its_age_beside_it() {
        assert_eq!(
            dated_age("2023-04-11T09:30:00Z"),
            format!("2023-04-11 ({})", relative_age("2023-04-11T09:30:00Z")),
        );
    }

    #[test]
    fn a_date_is_read_in_utc_not_the_local_zone() {
        // Rendering in the viewer's zone would make the same package show
        // different publish dates to two people reading the same registry.
        assert!(dated_age("2023-04-11T23:30:00Z").starts_with("2023-04-11"));
        assert!(dated_age("2023-04-11T00:30:00Z").starts_with("2023-04-11"));
    }

    #[test]
    fn an_unparseable_timestamp_keeps_its_raw_form_without_a_date() {
        assert_eq!(dated_age("not a date"), "not a date");
    }

    #[test]
    fn older_timestamps_round_to_months_and_years() {
        let now = jiff::Timestamp::now();
        let months = now - jiff::SignedDuration::from_hours(24 * 70);
        assert_eq!(relative_age(&months.to_string()), "2 months ago");
        let year = now - jiff::SignedDuration::from_hours(24 * 400);
        assert_eq!(relative_age(&year.to_string()), "1 year ago");
    }
}
