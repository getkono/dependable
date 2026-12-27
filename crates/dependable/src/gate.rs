//! The verdict: findings and the coverage ledger in, one exit code out.
//!
//! | Exit | Meaning |
//! |---|---|
//! | 0 | Nothing the gate looks for was found, and nothing was left unverified |
//! | 1 | Something the gate looks for was found |
//! | 2 | Nothing was found, but part of the project was not verified |
//!
//! A finding outranks a gap: it is a fact whatever else went unread. Both are always
//! printed, so exit 1 never hides that the run was also incomplete.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use dependable_fetch::core::{Acknowledgement, Coverage, Gap, GapKind, is_prerelease};
use dependable_fetch::{
    CheckResult, DependencyStatus, Ecosystem, FetchedVersions, UnstableFilter, evaluate_versions,
};
use serde::{Deserialize, Serialize};
use time::{Date, Month, OffsetDateTime};

use crate::cli::FailOn;
use crate::output::{ManifestReport, printable};

/// One `[[acknowledge]]` entry: a gap the project accepts, and why.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcknowledgeEntry {
    /// The path exactly as the tool prints it.
    pub path: String,
    /// The package, when the gap is about one package and not the file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
    /// Why this is acceptable. Printed on every run.
    pub reason: String,
}

/// One `[[accept]]` entry: a known advisory the project has decided to live with.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptEntry {
    /// The advisory's ID, or any of its aliases.
    pub advisory: String,
    /// The package it is accepted for.
    pub package: String,
    /// Why this is acceptable. Printed on every run.
    pub reason: String,
    /// The last day it applies, `YYYY-MM-DD`. Required, so a decision is revisited.
    pub expires: String,
}

/// The validated `[[acknowledge]]` and `[[accept]]` entries.
#[derive(Debug, Default)]
pub struct Exceptions {
    acknowledge: Vec<Acknowledgement>,
    accept: Vec<(AcceptEntry, Date)>,
}

impl Exceptions {
    /// Validate the config's entries.
    ///
    /// # Errors
    /// When a reason is blank or an expiry is not a date. An exception nobody can
    /// explain, or that never ends by accident, is a configuration error.
    pub fn new(acknowledge: &[AcknowledgeEntry], accept: &[AcceptEntry]) -> anyhow::Result<Self> {
        let mut out = Self::default();
        for entry in acknowledge {
            anyhow::ensure!(
                !entry.reason.trim().is_empty(),
                "`[[acknowledge]]` for {} needs a reason",
                entry.path
            );
            let rule = Acknowledgement::new(&entry.path, &entry.reason);
            out.acknowledge.push(match &entry.package {
                Some(package) => rule.for_package(package),
                None => rule,
            });
        }
        for entry in accept {
            anyhow::ensure!(
                !entry.reason.trim().is_empty(),
                "`[[accept]]` for {} needs a reason",
                entry.advisory
            );
            let expires = parse_date(&entry.expires).ok_or_else(|| {
                anyhow::anyhow!(
                    "`[[accept]]` for {}: expires = \"{}\" is not a YYYY-MM-DD date",
                    entry.advisory,
                    entry.expires
                )
            })?;
            out.accept.push((entry.clone(), expires));
        }
        Ok(out)
    }
}

/// `YYYY-MM-DD`, strictly.
fn parse_date(text: &str) -> Option<Date> {
    let mut parts = text.split('-');
    let (year, month, day) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() || year.len() != 4 || month.len() != 2 || day.len() != 2 {
        return None;
    }
    let month = Month::try_from(month.parse::<u8>().ok()?).ok()?;
    Date::from_calendar_date(year.parse().ok()?, month, day.parse().ok()?).ok()
}

/// A finding covered by an `[[accept]]` entry. Still a finding, and still printed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Accepted {
    pub package: String,
    pub advisory: String,
    pub reason: String,
    pub expires: String,
}

/// Everything the exit code and the renderers read about one finished run.
#[derive(Debug, Default)]
pub struct Verdict {
    /// What was verified, what was not, and what was acknowledged.
    pub coverage: Coverage,
    /// The findings an unexpired `[[accept]]` entry covers.
    pub accepted: Vec<Accepted>,
    /// Exceptions that did not apply, in words: stale, or expired.
    pub notes: Vec<String>,
    /// The advisory data the run relied on. `None` when scanning was off.
    pub advisory_data: Option<AdvisoryData>,
    /// Vulnerability scanning was switched off. That is a choice and not a gap, so it
    /// changes no exit code, but no output may claim more than was looked for.
    pub scan_off: bool,
    /// What `[policy]` decided. `None` when no policy applied.
    pub policy: Option<PolicyReport>,
}

/// What `[policy]` decided, as the outputs report it.
#[derive(Debug, Clone, Default, Serialize)]
pub struct PolicyReport {
    /// No violation, and every rule could be applied.
    pub passed: bool,
    /// How many dependencies the rules were applied to.
    pub evaluated: usize,
    /// What fails the run.
    pub violations: Vec<PolicyFinding>,
    /// Rules that could not be applied for want of data, which fails the run too.
    pub not_evaluated: Vec<PolicyFinding>,
    /// Rules applied to only part of the project, which fails the run too. What was not
    /// verified is in [`Verdict::coverage`].
    pub incomplete: Vec<IncompleteRule>,
    pub warnings: Vec<PolicyFinding>,
}

/// One rule that nobody could say is met, and no one package is the reason.
#[derive(Debug, Clone, Serialize)]
pub struct IncompleteRule {
    /// The `[policy]` key.
    pub rule: &'static str,
    pub message: &'static str,
}

/// One rule, and the package it is about.
#[derive(Debug, Clone, Serialize)]
pub struct PolicyFinding {
    /// The `[policy]` key.
    pub rule: &'static str,
    pub package: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(serialize_with = "as_shown")]
    pub manifest: PathBuf,
    #[serde(serialize_with = "as_display_name")]
    pub ecosystem: Ecosystem,
    pub message: String,
    /// The line of `manifest` that states the version, counted from one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
}

fn as_shown<S: serde::Serializer>(path: &Path, to: S) -> Result<S::Ok, S::Error> {
    to.serialize_str(&crate::output::shown(path))
}

fn as_display_name<S: serde::Serializer>(ecosystem: &Ecosystem, to: S) -> Result<S::Ok, S::Error> {
    to.serialize_str(ecosystem.display_name())
}

/// The status of `result` with its advisories left aside.
///
/// A vulnerable result says nothing about being outdated, so that is worked out again from
/// the versions it carries. Every other result says it itself.
#[must_use]
pub fn currency(result: &CheckResult, ecosystem: Ecosystem) -> DependencyStatus {
    if result.status != DependencyStatus::Vulnerable {
        return result.status.clone();
    }
    let known = [
        &result.latest_available,
        &result.latest_compatible,
        &result.latest_in_major,
    ];
    let mut offered = FetchedVersions::new(known.into_iter().flatten().cloned().collect());
    if let Some(latest) = &result.latest_available {
        offered.tags.insert("latest".to_owned(), latest.clone());
    }
    let constraint = &result.item.version_constraint;
    // What a constraint that names a channel resolved to.
    if let Some(compatible) = &result.latest_compatible {
        let tag = offered.tags.entry(constraint.clone());
        tag.or_insert_with(|| compatible.clone());
    }
    // The registry's list was filtered before these were chosen from it.
    let unstable = if offered.versions.iter().any(|v| is_prerelease(v, ecosystem)) {
        UnstableFilter::IncludeAlways
    } else {
        UnstableFilter::Exclude
    };
    let locked = result.item.locked_version.as_deref();
    evaluate_versions(ecosystem, constraint, &offered, locked, unstable).status
}

fn is_behind(status: &DependencyStatus) -> bool {
    matches!(
        status,
        DependencyStatus::Outdated | DependencyStatus::UpdateAvailable
    )
}

/// Which advisory data a run used: the same hash means the same data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AdvisoryData {
    pub sha256: String,
    /// RFC 3339, UTC.
    pub fetched_at: String,
    /// Whether it came from `--snapshot`.
    pub replayed: bool,
}

impl AdvisoryData {
    /// Describe `snapshot`, or `None` when nothing was looked up.
    #[must_use]
    pub fn of(snapshot: &dependable_fetch::Snapshot, replayed: bool) -> Option<Self> {
        if snapshot.package_count() == 0 {
            return None;
        }
        let fetched_at = i64::try_from(snapshot.fetched_at)
            .ok()
            .and_then(|seconds| OffsetDateTime::from_unix_timestamp(seconds).ok())?
            .format(&time::format_description::well_known::Rfc3339)
            .ok()?;
        Some(Self {
            sha256: snapshot.sha256(),
            fetched_at,
            replayed,
        })
    }
}

/// One file, or some packages in it, that was not verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unverified {
    /// The file, relative to the project.
    pub path: String,
    /// What was not verified, and why.
    pub what: String,
    /// The reason given in `[[acknowledge]]`. `None` for a gap that fails the run.
    pub acknowledged: Option<String>,
}

impl Verdict {
    /// Everything that was not verified, one entry per file and reason, those nobody
    /// acknowledged first. Text from outside is escaped.
    #[must_use]
    pub fn unverified(&self) -> Vec<Unverified> {
        let entry = |(path, what), acknowledged| Unverified {
            path,
            what,
            acknowledged,
        };
        let mut out: Vec<Unverified> = grouped(self.coverage.gaps().iter())
            .into_iter()
            .map(|line| entry(line, None))
            .collect();
        for (gap, reason) in self.coverage.acknowledged() {
            let lines = grouped(std::iter::once(gap)).into_iter();
            out.extend(lines.map(|line| entry(line, Some(printable(reason)))));
        }
        out
    }

    /// The accepted entry covering this advisory, if there is one.
    #[must_use]
    pub fn acceptance(&self, package: &str, advisory: &str) -> Option<&Accepted> {
        self.accepted
            .iter()
            .find(|a| a.package == package && a.advisory == advisory)
    }

    /// Apply `exceptions` to what a run found, as of today in UTC.
    #[must_use]
    pub fn new(reports: &[ManifestReport], coverage: Coverage, exceptions: &Exceptions) -> Self {
        Self::on(
            OffsetDateTime::now_utc().date(),
            reports,
            coverage,
            exceptions,
        )
    }

    fn on(
        today: Date,
        reports: &[ManifestReport],
        mut coverage: Coverage,
        exceptions: &Exceptions,
    ) -> Self {
        let mut notes = Vec::new();
        for stale in coverage.acknowledge(&exceptions.acknowledge) {
            let package = stale
                .package
                .as_ref()
                .map_or_else(String::new, |p| format!(" ({p})"));
            notes.push(format!(
                "`[[acknowledge]]` for {}{package} covers nothing in this run; remove it if the gap is gone",
                stale.path
            ));
        }
        let mut accepted: Vec<Accepted> = Vec::new();
        for (entry, expires) in &exceptions.accept {
            if *expires < today {
                notes.push(format!(
                    "`[[accept]]` for {} in {} expired on {} and no longer applies",
                    entry.advisory, entry.package, entry.expires
                ));
                continue;
            }
            let mut used = false;
            for result in reports.iter().flat_map(|report| &report.results) {
                if result.item.name != entry.package {
                    continue;
                }
                for id in &result.current_vulnerabilities {
                    let matches = *id == entry.advisory
                        || result
                            .advisory(id)
                            .is_some_and(|a| a.aliases.contains(&entry.advisory));
                    if matches {
                        used = true;
                        let found = Accepted {
                            package: entry.package.clone(),
                            advisory: id.clone(),
                            reason: entry.reason.clone(),
                            expires: entry.expires.clone(),
                        };
                        if !accepted.contains(&found) {
                            accepted.push(found);
                        }
                    }
                }
            }
            if !used {
                notes.push(format!(
                    "`[[accept]]` for {} in {} matches nothing in this run; remove it if the advisory is gone",
                    entry.advisory, entry.package
                ));
            }
        }
        Self {
            coverage,
            accepted,
            notes,
            ..Self::default()
        }
    }

    /// How far behind a result is whose advisories are all accepted: outdated, or an update
    /// available. The outputs then report it as they would without the advisories, because
    /// `--fail-on outdated` does.
    #[must_use]
    pub fn accepted_but_behind(
        &self,
        result: &CheckResult,
        ecosystem: Ecosystem,
    ) -> Option<DependencyStatus> {
        if result.status != DependencyStatus::Vulnerable || self.is_vulnerable(result) {
            return None;
        }
        Some(currency(result, ecosystem)).filter(is_behind)
    }

    /// Whether any advisory on this result is not accepted.
    #[must_use]
    pub fn is_vulnerable(&self, result: &CheckResult) -> bool {
        result.status == DependencyStatus::Vulnerable
            && !(!result.current_vulnerabilities.is_empty()
                && result
                    .current_vulnerabilities
                    .iter()
                    .all(|id| self.acceptance(&result.item.name, id).is_some()))
    }

    /// The process exit code under `fail_on`.
    #[must_use]
    pub fn exit_code(&self, reports: &[ManifestReport], fail_on: FailOn) -> u8 {
        if fail_on == FailOn::None {
            return 0;
        }
        let found = reports
            .iter()
            .flat_map(|report| report.results.iter().map(|r| (r, report.ecosystem)))
            .any(|(result, ecosystem)| {
                let clean = matches!(
                    result.status,
                    DependencyStatus::UpToDate | DependencyStatus::Local | DependencyStatus::Git
                ) && result.advisories.is_empty()
                    && result.withdrawn.is_none();
                match fail_on {
                    FailOn::None => false,
                    FailOn::Vulnerable => self.is_vulnerable(result),
                    // An accepted advisory says nothing about being current.
                    FailOn::Outdated => {
                        is_behind(&result.status)
                            || self.is_vulnerable(result)
                            || self.accepted_but_behind(result, ecosystem).is_some()
                    }
                    FailOn::Any => !clean,
                }
            });
        if found {
            1
        } else if self.coverage.is_complete() {
            0
        } else {
            2
        }
    }

    /// The report for people: what was not verified, what was acknowledged or accepted,
    /// and which exceptions are stale. Empty for a complete run with no exceptions.
    #[must_use]
    pub fn lines(&self) -> Vec<String> {
        let mut out = Vec::new();
        let (known, open): (Vec<_>, Vec<_>) = self
            .unverified()
            .into_iter()
            .partition(|entry| entry.acknowledged.is_some());
        if !open.is_empty() {
            out.push(format!("NOT VERIFIED ({}):", self.coverage.gaps().len()));
            out.extend(open.iter().map(|e| format!("  {}: {}", e.path, e.what)));
        }
        if !self.coverage.acknowledged().is_empty() {
            out.push(format!(
                "NOT VERIFIED, acknowledged ({}):",
                self.coverage.acknowledged().len()
            ));
            out.extend(known.iter().map(|e| {
                let reason = e.acknowledged.as_deref().unwrap_or_default();
                format!("  {}: {} [acknowledged: {reason}]", e.path, e.what)
            }));
        }
        if !self.accepted.is_empty() {
            out.push(format!("ACCEPTED advisories ({}):", self.accepted.len()));
            for a in &self.accepted {
                out.push(format!(
                    "  {} in {} until {}: {}",
                    printable(&a.advisory),
                    printable(&a.package),
                    a.expires,
                    printable(&a.reason)
                ));
            }
        }
        out.extend(
            self.notes
                .iter()
                .map(|note| format!("warning: {}", printable(note))),
        );
        out
    }
}

/// How many package names one line lists before it counts the rest.
const NAMED: usize = 8;

/// One `(file, what)` per file and reason, naming the packages it covers.
///
/// Packages of one file and kind that each have a reason of their own share a line too. It
/// says only what the kind does, because no one reason holds for all of them.
fn grouped<'a>(gaps: impl Iterator<Item = &'a Gap>) -> Vec<(String, String)> {
    let mut packages: BTreeMap<(&str, GapKind), Vec<&Gap>> = BTreeMap::new();
    let mut out = Vec::new();
    for gap in gaps {
        if gap.package.is_some() {
            packages.entry((&gap.path, gap.kind)).or_default().push(gap);
        } else {
            out.push((printable(&gap.path), printable(&gap.detail)));
        }
    }
    for ((path, kind), gaps) in packages {
        let mut reasons: BTreeMap<&str, Vec<&Gap>> = BTreeMap::new();
        for gap in &gaps {
            reasons.entry(&gap.detail).or_default().push(gap);
        }
        let alone: Vec<&Gap> = gaps
            .into_iter()
            .filter(|gap| reasons[gap.detail.as_str()].len() == 1)
            .collect();
        for (reason, gaps) in &reasons {
            let count = match gaps.len() {
                1 if alone.len() > 1 => continue,
                1 => String::new(),
                n => format!(" ({n} packages)"),
            };
            out.push((
                printable(path),
                format!("{}{count}: {}", names(gaps), printable(reason)),
            ));
        }
        if alone.len() > 1 {
            out.push((
                printable(path),
                format!(
                    "{} packages {}: {}",
                    alone.len(),
                    describe(kind),
                    names(&alone)
                ),
            ));
        }
    }
    out
}

/// The packages `gaps` are about: the first [`NAMED`], and how many more there are.
fn names(gaps: &[&Gap]) -> String {
    let shown: Vec<String> = gaps
        .iter()
        .take(NAMED)
        .filter_map(|gap| gap.package.as_ref())
        .map(|package| printable(&package.name))
        .collect();
    let more = match gaps.len().saturating_sub(NAMED) {
        0 => String::new(),
        n => format!(" and {n} more"),
    };
    format!("{}{more}", shown.join(", "))
}

/// What is true of every package with a gap of this kind, as the end of a sentence.
///
/// Never a cause: gaps of one kind have several.
fn describe(kind: GapKind) -> &'static str {
    match kind {
        GapKind::NoExactVersion => "have no exact version",
        GapKind::UnidentifiedSource => "were not matched to a public package",
        GapKind::NotInRegistry => "are not in their registry, or their version is not",
        GapKind::NotInSnapshot => "are not covered by the snapshot",
        GapKind::AdvisoryDisagreement => "got a different answer from the advisory source",
        _ => "were not verified",
    }
}

/// The directory ledger paths are written relative to, and the way to get there.
#[derive(Debug, Clone)]
pub struct Base(Option<PathBuf>);

impl Base {
    /// Paths relative to `dir`.
    #[must_use]
    pub fn new(dir: &Path) -> Self {
        Self(std::fs::canonicalize(dir).ok())
    }

    /// The file a ledger path names.
    #[cfg(feature = "report")]
    #[must_use]
    pub fn locate(&self, label: &str) -> PathBuf {
        self.0
            .as_ref()
            .map_or_else(|| PathBuf::from(label), |base| base.join(label))
    }

    /// `path` as the ledger prints it: relative to the base where it is inside it, and
    /// unchanged where it is not.
    #[must_use]
    pub fn label(&self, path: &str) -> String {
        let real = resolve(Path::new(path));
        match (&self.0, real) {
            (Some(base), Some(real)) => real
                .strip_prefix(base)
                .map_or_else(|_| path.to_owned(), crate::output::posix),
            _ => path.to_owned(),
        }
    }
}

/// `path` with its directory resolved. The final component is kept as written, so a
/// file that is itself missing or is a symlink keeps the name it was asked for by.
fn resolve(path: &Path) -> Option<PathBuf> {
    match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) => {
            let parent = if parent.as_os_str().is_empty() {
                Path::new(".")
            } else {
                parent
            };
            Some(std::fs::canonicalize(parent).ok()?.join(name))
        }
        _ => std::fs::canonicalize(path).ok(),
    }
}

#[cfg(test)]
mod tests {
    use dependable_fetch::core::parse;
    use dependable_fetch::{CheckResult, Ecosystem, ManifestKind};

    use super::*;

    fn report(name: &str, status: DependencyStatus, ids: &[&str]) -> ManifestReport {
        let item = parse(
            ManifestKind::CargoToml,
            &format!("[dependencies]\n{name} = \"1\"\n"),
        )
        .expect("fixture")
        .items
        .remove(0);
        let mut result = CheckResult::new(item, status);
        result.current_vulnerabilities = ids.iter().map(|id| (*id).to_owned()).collect();
        ManifestReport {
            path: PathBuf::from("Cargo.toml"),
            ecosystem: Ecosystem::Rust,
            results: vec![result],
            workspace_root: None,
            dependencies_unread: false,
            lockfile: None,
            locked_packages: None,
            installed: Vec::new(),
        }
    }

    fn gapped() -> Coverage {
        let mut coverage = Coverage::new();
        coverage.record(Gap::new(
            GapKind::UnsupportedFormat,
            "yarn.lock",
            "not supported",
        ));
        coverage
    }

    fn accept(advisory: &str, expires: &str) -> Exceptions {
        Exceptions::new(
            &[],
            &[AcceptEntry {
                advisory: advisory.into(),
                package: "time".into(),
                reason: "not reachable".into(),
                expires: expires.into(),
            }],
        )
        .expect("valid")
    }

    fn today() -> Date {
        parse_date("2026-06-15").expect("date")
    }

    fn code(reports: &[ManifestReport], coverage: Coverage, fail_on: FailOn) -> u8 {
        Verdict::on(today(), reports, coverage, &Exceptions::default()).exit_code(reports, fail_on)
    }

    /// The status without its advisories, from the versions a result carries.
    #[test]
    fn a_vulnerable_result_can_be_asked_whether_it_is_current() {
        let status = |locked: Option<&str>, compatible: Option<&str>, latest: Option<&str>| {
            let mut report = report("time", DependencyStatus::Vulnerable, &["RUSTSEC-1"]);
            let result = &mut report.results[0];
            result.item.locked_version = locked.map(str::to_owned);
            result.latest_compatible = compatible.map(str::to_owned);
            result.latest_available = latest.map(str::to_owned);
            currency(result, Ecosystem::Rust)
        };
        let current = status(Some("1.2.0"), Some("1.2.0"), Some("1.2.0"));
        assert!(!is_behind(&current), "{current:?}");
        let old = status(Some("1.2.0"), Some("1.2.0"), Some("2.0.0"));
        assert!(is_behind(&old), "{old:?}");
        // A lockfile-only row was compared with no release.
        let unknown = status(Some("1.2.0"), None, None);
        assert!(!is_behind(&unknown), "{unknown:?}");
    }

    #[test]
    fn a_complete_clean_run_is_the_only_way_to_exit_zero() {
        let clean = [report("time", DependencyStatus::UpToDate, &[])];
        for gate in [FailOn::Vulnerable, FailOn::Outdated, FailOn::Any] {
            assert_eq!(code(&clean, Coverage::new(), gate), 0, "{gate:?}");
            assert_eq!(code(&clean, gapped(), gate), 2, "{gate:?}");
        }
        assert_eq!(code(&clean, gapped(), FailOn::None), 0);
    }

    #[test]
    fn a_finding_outranks_a_gap() {
        let bad = [report("time", DependencyStatus::Vulnerable, &["RUSTSEC-1"])];
        assert_eq!(code(&bad, gapped(), FailOn::Vulnerable), 1);
    }

    #[test]
    fn being_outdated_alone_does_not_fail_the_default_gate() {
        let old = [report("time", DependencyStatus::Outdated, &[])];
        assert_eq!(code(&old, Coverage::new(), FailOn::Vulnerable), 0);
        assert_eq!(code(&old, Coverage::new(), FailOn::Outdated), 1);
    }

    #[test]
    fn an_accepted_advisory_stops_failing_and_stays_printed() {
        let bad = [report("time", DependencyStatus::Vulnerable, &["RUSTSEC-1"])];
        let verdict = Verdict::on(
            today(),
            &bad,
            Coverage::new(),
            &accept("RUSTSEC-1", "2026-06-15"),
        );
        assert_eq!(verdict.exit_code(&bad, FailOn::Vulnerable), 0);
        assert!(verdict.lines().join("\n").contains("RUSTSEC-1 in time"));
    }

    #[test]
    fn accepting_one_advisory_does_not_cover_another_on_the_same_package() {
        let bad = [report(
            "time",
            DependencyStatus::Vulnerable,
            &["RUSTSEC-1", "RUSTSEC-2"],
        )];
        let verdict = Verdict::on(
            today(),
            &bad,
            Coverage::new(),
            &accept("RUSTSEC-1", "2027-01-01"),
        );
        assert_eq!(verdict.exit_code(&bad, FailOn::Vulnerable), 1);
    }

    #[test]
    fn an_expired_acceptance_fails_again_and_says_so() {
        let bad = [report("time", DependencyStatus::Vulnerable, &["RUSTSEC-1"])];
        let verdict = Verdict::on(
            today(),
            &bad,
            Coverage::new(),
            &accept("RUSTSEC-1", "2026-06-14"),
        );
        assert_eq!(verdict.exit_code(&bad, FailOn::Vulnerable), 1);
        assert!(verdict.notes[0].contains("expired"));
    }

    #[test]
    fn an_exception_needs_a_reason_and_a_real_date() {
        let blank = AcknowledgeEntry {
            path: "yarn.lock".into(),
            package: None,
            reason: " ".into(),
        };
        assert!(Exceptions::new(&[blank], &[]).is_err());
        for date in ["2026-02-30", "soon", "26-01-01", "2026-1-1", ""] {
            assert!(parse_date(date).is_none(), "{date}");
        }
    }

    #[test]
    fn many_packages_with_one_cause_are_one_line() {
        let gaps: Vec<Gap> = (0..20)
            .map(|i| {
                Gap::new(GapKind::NoExactVersion, "requirements.txt", "x")
                    .for_package(format!("p{i}"), None)
            })
            .collect();
        let lines = grouped(gaps.iter());
        assert_eq!(lines.len(), 1);
        assert!(
            lines[0].1.ends_with("p7 and 12 more (20 packages): x"),
            "{lines:?}"
        );
    }

    #[test]
    fn a_reason_is_given_only_for_the_packages_it_was_recorded_for() {
        let gap = |name: &str, detail: &str| {
            Gap::new(GapKind::NoExactVersion, "pom.xml", detail).for_package(name, None)
        };
        let whats = |gaps: &[Gap]| -> Vec<String> {
            grouped(gaps.iter())
                .into_iter()
                .map(|line| line.1)
                .collect()
        };
        let shared = [
            gap("a", "states no version"),
            gap("b", "`1+` is not exact"),
            gap("c", "states no version"),
        ];
        assert_eq!(
            whats(&shared),
            [
                "b: `1+` is not exact",
                "a, c (2 packages): states no version"
            ]
        );
        // The reasons differ, so the line says only what holds for both.
        assert_eq!(
            whats(&shared[..2]),
            ["2 packages have no exact version: a, b"]
        );
    }

    #[test]
    fn control_characters_in_a_name_never_reach_the_terminal() {
        let gap = Gap::new(GapKind::NoExactVersion, "a", "x")
            .for_package("e\u{1b}[31mvil\n::error::", None);
        let line = grouped(std::iter::once(&gap)).remove(0);
        assert!(
            [&line.0, &line.1]
                .iter()
                .all(|t| !t.contains(['\u{1b}', '\n'])),
            "{line:?}"
        );
    }
}
