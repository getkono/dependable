//! The coverage ledger: what a run verified, and what it did not.
//!
//! A check that found nothing and a check that looked at nothing produce the same
//! empty list of findings. The ledger is what tells them apart. Every manifest,
//! lockfile, and package a run touches ends up counted as verified or recorded as a
//! [`Gap`], and every output format and the exit code read the same ledger, so they
//! cannot disagree about whether a run was complete.
//!
//! Paths are plain strings here because this crate performs no IO: a path is a label
//! the caller chose, compared exactly and never opened.

use std::collections::BTreeSet;

use crate::ecosystem::Ecosystem;

/// Why something was not verified.
///
/// `#[non_exhaustive]`: match with a wildcard arm, and treat an unknown kind as a gap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum GapKind {
    /// A path the caller named does not exist.
    PathMissing,
    /// A file or directory exists and could not be read.
    Unreadable,
    /// A manifest or lockfile was read and is not valid in its own format.
    Malformed,
    /// A recognized format this tool does not parse.
    UnsupportedFormat,
    /// A manifest lies deeper than the search was told to go.
    DepthLimit,
    /// A symlink leads out of the scanned directory to a manifest that was not read.
    OutsideRoot,
    /// The file describes only part of the dependency tree.
    PartialTree,
    /// A package has no exact version, so there was nothing to compare.
    NoExactVersion,
    /// A package comes from somewhere advisories are not published against: a git
    /// repository, a URL, or a private registry.
    UnidentifiedSource,
    /// The registry says the package, or the installed version of it, does not exist.
    NotInRegistry,
    /// A registry did not answer.
    RegistryUnavailable,
    /// The advisory source did not answer, or its answer was incomplete.
    AdvisoriesUnavailable,
    /// Local matching and the advisory source's own answer differ.
    AdvisoryDisagreement,
    /// A snapshot was replayed and does not cover this package.
    NotInSnapshot,
}

impl GapKind {
    /// A stable token for machine-readable output.
    #[must_use]
    pub fn token(self) -> &'static str {
        match self {
            Self::PathMissing => "path-missing",
            Self::Unreadable => "unreadable",
            Self::Malformed => "malformed",
            Self::UnsupportedFormat => "unsupported-format",
            Self::DepthLimit => "depth-limit",
            Self::OutsideRoot => "outside-root",
            Self::PartialTree => "partial-tree",
            Self::NoExactVersion => "no-exact-version",
            Self::UnidentifiedSource => "unidentified-source",
            Self::NotInRegistry => "not-in-registry",
            Self::RegistryUnavailable => "registry-unavailable",
            Self::AdvisoriesUnavailable => "advisories-unavailable",
            Self::AdvisoryDisagreement => "advisory-disagreement",
            Self::NotInSnapshot => "not-in-snapshot",
        }
    }

    /// Whether a user may acknowledge this kind of gap.
    ///
    /// Only a standing property of the project can be accepted in advance. A failure
    /// of the run itself cannot: acknowledging "the advisory source was down" would
    /// turn every later outage into a pass.
    #[must_use]
    pub fn is_acknowledgeable(self) -> bool {
        match self {
            Self::Unreadable
            | Self::Malformed
            | Self::UnsupportedFormat
            | Self::DepthLimit
            | Self::OutsideRoot
            | Self::PartialTree
            | Self::NoExactVersion
            | Self::UnidentifiedSource
            | Self::NotInRegistry => true,
            Self::PathMissing
            | Self::RegistryUnavailable
            | Self::AdvisoriesUnavailable
            | Self::AdvisoryDisagreement
            | Self::NotInSnapshot => false,
        }
    }
}

/// The package a [`Gap`] is about.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct GapPackage {
    /// The package name, as the ecosystem spells it.
    pub name: String,
    /// The version in question, when one was known.
    pub version: Option<String>,
}

/// One thing a run did not verify.
///
/// `#[non_exhaustive]`: build with [`Gap::new`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Gap {
    /// Why it was not verified.
    pub kind: GapKind,
    /// The file or directory it concerns, relative to the scanned root with `/`
    /// separators.
    pub path: String,
    /// The ecosystem, when it was known.
    pub ecosystem: Option<Ecosystem>,
    /// The package, when the gap is about one package and not the whole file.
    pub package: Option<GapPackage>,
    /// What happened, in words a reader can act on.
    pub detail: String,
}

impl Gap {
    /// A gap about the whole of `path`.
    #[must_use]
    pub fn new(kind: GapKind, path: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            kind,
            path: path.into(),
            ecosystem: None,
            package: None,
            detail: detail.into(),
        }
    }

    /// Name the ecosystem.
    #[must_use]
    pub fn in_ecosystem(mut self, ecosystem: Ecosystem) -> Self {
        self.ecosystem = Some(ecosystem);
        self
    }

    /// Narrow the gap to one package.
    #[must_use]
    pub fn for_package(mut self, name: impl Into<String>, version: Option<String>) -> Self {
        self.package = Some(GapPackage {
            name: name.into(),
            version,
        });
        self
    }
}

/// A gap the project has accepted in advance, with the reason it gave.
///
/// `#[non_exhaustive]`: build with [`Acknowledgement::new`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Acknowledgement {
    /// The exact path, matched against [`Gap::path`]. Not a pattern: a pattern would
    /// cover files that did not exist when it was written.
    pub path: String,
    /// The one package it covers. Without it, only gaps about the file itself match,
    /// so a new unverified package in an acknowledged file still fails.
    pub package: Option<String>,
    /// Why this is acceptable. Printed on every run.
    pub reason: String,
}

impl Acknowledgement {
    /// Acknowledge gaps about the file at `path` itself.
    #[must_use]
    pub fn new(path: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            package: None,
            reason: reason.into(),
        }
    }

    /// Acknowledge gaps about one package in that file instead.
    #[must_use]
    pub fn for_package(mut self, name: impl Into<String>) -> Self {
        self.package = Some(name.into());
        self
    }

    /// Whether this covers `gap`.
    #[must_use]
    pub fn covers(&self, gap: &Gap) -> bool {
        gap.kind.is_acknowledgeable()
            && normalized(&self.path) == normalized(&gap.path)
            && self.package.as_deref() == gap.package.as_ref().map(|p| p.name.as_str())
    }
}

/// `./a/b` and `a/b` name the same file.
fn normalized(path: &str) -> &str {
    path.strip_prefix("./").unwrap_or(path)
}

/// What a run verified, and what it did not.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Coverage {
    /// `(ecosystem, name, version)`, so a package reached twice counts once.
    verified: BTreeSet<(&'static str, String, String)>,
    gaps: Vec<Gap>,
    acknowledged: Vec<(Gap, String)>,
}

impl Coverage {
    /// An empty ledger. It verifies nothing, and records no gap either.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record one package version as identified and compared with advisory data. The
    /// same one recorded twice counts once.
    pub fn verify(&mut self, ecosystem: Ecosystem, name: &str, version: &str) {
        self.verified
            .insert((ecosystem.osv_name(), name.to_owned(), version.to_owned()));
    }

    /// Record something that was not verified. An identical gap is recorded once.
    pub fn record(&mut self, gap: Gap) {
        if !self.gaps.contains(&gap) {
            self.gaps.push(gap);
        }
    }

    /// Drop every gap `keep` says no to: one that another gap already reports.
    pub fn retain_gaps(&mut self, keep: impl FnMut(&Gap) -> bool) {
        self.gaps.retain(keep);
    }

    /// Fold another ledger into this one.
    pub fn merge(&mut self, other: Self) {
        self.verified.extend(other.verified);
        for gap in other.gaps {
            self.record(gap);
        }
        for entry in other.acknowledged {
            if !self.acknowledged.contains(&entry) {
                self.acknowledged.push(entry);
            }
        }
    }

    /// Move every gap `rules` covers to the acknowledged list, and return the rules
    /// that covered nothing so the caller can say they are stale.
    #[must_use = "a rule that covers nothing is stale and should be reported"]
    pub fn acknowledge<'a>(&mut self, rules: &'a [Acknowledgement]) -> Vec<&'a Acknowledgement> {
        let mut used = vec![false; rules.len()];
        let mut open = Vec::new();
        for gap in std::mem::take(&mut self.gaps) {
            match rules.iter().position(|rule| rule.covers(&gap)) {
                Some(i) => {
                    used[i] = true;
                    self.acknowledged.push((gap, rules[i].reason.clone()));
                }
                None => open.push(gap),
            }
        }
        self.gaps = open;
        rules
            .iter()
            .zip(used)
            .filter_map(|(rule, used)| (!used).then_some(rule))
            .collect()
    }

    /// Rewrite every path, so a caller can print them relative to its own root.
    #[must_use]
    pub fn map_paths(mut self, label: impl Fn(&str) -> String) -> Self {
        for gap in &mut self.gaps {
            gap.path = label(&gap.path);
        }
        for (gap, _) in &mut self.acknowledged {
            gap.path = label(&gap.path);
        }
        self
    }

    /// How many distinct package versions were verified.
    #[must_use]
    pub fn verified(&self) -> usize {
        self.verified.len()
    }

    /// The gaps nobody acknowledged, in the order they were found.
    #[must_use]
    pub fn gaps(&self) -> &[Gap] {
        &self.gaps
    }

    /// The acknowledged gaps, each with the reason given. Still unverified.
    #[must_use]
    pub fn acknowledged(&self) -> &[(Gap, String)] {
        &self.acknowledged
    }

    /// Whether nothing is left unverified and unacknowledged.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.gaps.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unsupported(path: &str) -> Gap {
        Gap::new(
            GapKind::UnsupportedFormat,
            path,
            "yarn.lock is not supported",
        )
    }

    #[test]
    fn a_gap_makes_the_run_incomplete_however_much_was_verified() {
        let mut coverage = Coverage::new();
        coverage.verify(Ecosystem::Npm, "a", "1.0.0");
        assert!(coverage.is_complete());
        coverage.record(unsupported("yarn.lock"));
        assert!(!coverage.is_complete());
        assert_eq!(coverage.verified(), 1);
    }

    #[test]
    fn an_acknowledged_gap_stops_failing_and_stays_listed() {
        let mut coverage = Coverage::new();
        coverage.record(unsupported("web/yarn.lock"));
        let rules = [Acknowledgement::new("./web/yarn.lock", "moving to pnpm")];
        assert!(coverage.acknowledge(&rules).is_empty());
        assert!(coverage.is_complete());
        assert_eq!(coverage.acknowledged().len(), 1);
        assert_eq!(coverage.acknowledged()[0].1, "moving to pnpm");
    }

    #[test]
    fn an_acknowledgement_covers_only_the_exact_path() {
        let mut coverage = Coverage::new();
        coverage.record(unsupported("web/yarn.lock"));
        coverage.record(unsupported("api/yarn.lock"));
        let rules = [Acknowledgement::new("web/yarn.lock", "moving to pnpm")];
        assert!(coverage.acknowledge(&rules).is_empty());
        assert_eq!(coverage.gaps(), [unsupported("api/yarn.lock")]);
    }

    #[test]
    fn acknowledging_a_file_does_not_cover_a_new_package_gap_inside_it() {
        let gap = Gap::new(GapKind::NoExactVersion, "requirements.txt", "no lockfile")
            .for_package("django", None);
        let mut coverage = Coverage::new();
        coverage.record(gap.clone());

        let whole_file = [Acknowledgement::new("requirements.txt", "tools only")];
        assert_eq!(coverage.acknowledge(&whole_file).len(), 1);
        assert_eq!(coverage.gaps(), [gap]);

        let named = [Acknowledgement::new("requirements.txt", "tools only").for_package("django")];
        assert!(coverage.acknowledge(&named).is_empty());
        assert!(coverage.is_complete());
    }

    #[test]
    fn a_failure_of_the_run_itself_cannot_be_acknowledged() {
        for kind in [
            GapKind::PathMissing,
            GapKind::RegistryUnavailable,
            GapKind::AdvisoriesUnavailable,
            GapKind::AdvisoryDisagreement,
            GapKind::NotInSnapshot,
        ] {
            let mut coverage = Coverage::new();
            coverage.record(Gap::new(kind, "Cargo.toml", "failed"));
            let rules = [Acknowledgement::new("Cargo.toml", "ignore outages")];
            assert_eq!(coverage.acknowledge(&rules).len(), 1, "{kind:?}");
            assert!(!coverage.is_complete(), "{kind:?}");
        }
    }

    #[test]
    fn merging_counts_each_package_once_and_keeps_every_distinct_gap_once() {
        let mut a = Coverage::new();
        a.verify(Ecosystem::Npm, "a", "1.0.0");
        a.record(unsupported("yarn.lock"));
        let mut b = Coverage::new();
        b.verify(Ecosystem::Npm, "a", "1.0.0");
        b.verify(Ecosystem::Npm, "a", "2.0.0");
        b.record(unsupported("yarn.lock"));
        b.record(unsupported("web/yarn.lock"));
        a.merge(b);
        assert_eq!(a.verified(), 2);
        assert_eq!(a.gaps().len(), 2);
    }
}
