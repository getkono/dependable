//! Composer (`composer.json`) → semver constraint translation for PHP.
//!
//! The shared front-end [`normalize_range_constraint`] reads every range Composer has,
//! with two exceptions. The first is a **bare** version. Composer reads `1.0.0` as that
//! release and no other, and spells the caret range `^1.0.0`; Cargo and the shared
//! front-end read the bare form as the caret range. A partial version is no wider:
//! Composer fills in the missing numbers with zeros, so `1.0` is `1.0.0`, and `1.0.*` is
//! how it says any `1.0`.
//!
//! The second is a tilde with two numbers. Composer lets the last number written rise, so
//! `~1.2` is `>=1.2.0, <2.0.0`; Cargo and the shared front-end stop it at `1.3.0`. They
//! agree on `~1` and `~1.2.3`.
//!
//! So this module reads those two forms itself, wherever they stand in a constraint, and
//! hands everything else to the shared front-end unchanged.

use ::semver::{BuildMetadata, Op, Version, VersionReq};

use crate::semver::normalize::{normalize_range_constraint, strip_stability_flag};

/// The three-number spelling of a Composer version: `v1.0` is `1.0.0`, as `1.0.0.0` is.
///
/// Composer takes all of these for one release. An advisory source need not, so this is
/// the spelling to ask one about. Build metadata is dropped, as Composer drops it.
///
/// `None` for what is not a version, and for one that three numbers cannot express, such
/// as `1.0.0.1`. `None` as well for a `-dev` version (`1.0-dev`, `1.0.0-dev`), which is how
/// a branch is named: a branch moves, so it is not one release.
///
/// Pure: consults no registry, filesystem, or network.
///
/// # Examples
/// ```
/// use dependable_core::semver::composer::full_version;
///
/// assert_eq!(full_version("v1.0").as_deref(), Some("1.0.0"));
/// assert_eq!(full_version("1.0-beta1").as_deref(), Some("1.0.0-beta1"));
/// assert_eq!(full_version("1.0.*"), None);
/// ```
#[must_use]
pub fn full_version(version: &str) -> Option<String> {
    let version = version.trim();
    let version = version.strip_prefix(['v', 'V']).unwrap_or(version);
    let mut parsed = Version::parse(version)
        .ok()
        .or_else(|| padded(version))
        .filter(|version| !version.pre.eq_ignore_ascii_case("dev"))?;
    parsed.build = BuildMetadata::EMPTY;
    Some(parsed.to_string())
}

/// A version written with one, two or four numbers, the fourth being zero.
fn padded(version: &str) -> Option<Version> {
    let (core, suffix) = version.split_at(version.find(['-', '+']).unwrap_or(version.len()));
    let core = match core.split('.').count() {
        1 => format!("{core}.0.0"),
        2 => format!("{core}.0"),
        4 => core.strip_suffix(".0")?.to_owned(),
        _ => return None,
    };
    Version::parse(&format!("{core}{suffix}")).ok()
}

/// The one release a constraint without a union names: a bare version, or one after the
/// `=` or `==` that means the same.
fn named_release(constraint: &str) -> Option<String> {
    let version = strip_stability_flag(constraint.trim());
    let version = version
        .strip_prefix("==")
        .or_else(|| version.strip_prefix('='))
        .unwrap_or(version);
    full_version(version)
}

/// One range of a union, with `~1.2` written out as Composer reads it: `>=1.2.0, <2.0.0`.
///
/// Cargo, and so the shared front-end, stops it at `1.3.0`. A range with no such tilde is
/// returned as written.
fn with_composer_tilde(range: &str) -> String {
    let two_numbers = |c: &::semver::Comparator| {
        (c.op == Op::Tilde && c.patch.is_none())
            .then_some(c.minor)
            .flatten()
    };
    match VersionReq::parse(&normalize_range_constraint(range)) {
        Ok(req) if req.comparators.iter().any(|c| two_numbers(c).is_some()) => {
            let written_out: Vec<String> = req
                .comparators
                .iter()
                .map(|c| match two_numbers(c) {
                    Some(minor) => format!(
                        ">={}.{minor}.0, <{}.0.0",
                        c.major,
                        c.major.saturating_add(1)
                    ),
                    None => c.to_string(),
                })
                .collect();
            written_out.join(", ")
        }
        _ => range.trim().to_owned(),
    }
}

/// Convert a Composer version constraint into a `semver::VersionReq`-compatible string.
///
/// A bare version becomes the exact comparator `=x.y.z`, whatever its precision, and so
/// does one written after `=`. `~1.2` is written out as Composer reads it, up to `2.0.0`,
/// alone, in a union or beside other comparators. Every other spelling is handed to
/// [`normalize_range_constraint`] unchanged.
///
/// In a union that front-end keeps one branch, the highest. A version that a range beside
/// it already admits is left out first, or `^1.0 || 1.5.0` would admit nothing but `1.5.0`.
///
/// Pure: consults no registry, filesystem, or network.
///
/// # Examples
/// ```
/// use dependable_core::semver::composer::composer_constraint_to_semver;
///
/// assert_eq!(composer_constraint_to_semver("1.0.0"), "=1.0.0");
/// assert_eq!(composer_constraint_to_semver("1.0"), "=1.0.0");
/// assert_eq!(composer_constraint_to_semver("^1.0"), "^1.0");
/// assert_eq!(composer_constraint_to_semver("~1.2"), ">=1.2.0, <2.0.0");
/// assert_eq!(composer_constraint_to_semver("^1.0 || 2.0.0"), "=2.0.0");
/// ```
#[must_use]
pub fn composer_constraint_to_semver(constraint: &str) -> String {
    let (mut releases, mut ranges) = (Vec::new(), Vec::new());
    for branch in constraint.split('|').filter(|b| !b.trim().is_empty()) {
        match named_release(branch) {
            Some(release) => releases.push(release),
            None => ranges.push(with_composer_tilde(branch)),
        }
    }
    if releases.is_empty() && !constraint.contains('~') {
        return normalize_range_constraint(constraint);
    }
    let admitted: Vec<VersionReq> = ranges
        .iter()
        .filter_map(|range| VersionReq::parse(&normalize_range_constraint(range)).ok())
        .collect();
    releases.retain(|release| {
        // A range admits a pre-release only where it names one, which is not the question.
        let Ok(mut version) = Version::parse(release) else {
            return true;
        };
        version.pre = ::semver::Prerelease::EMPTY;
        !admitted.iter().any(|range| range.matches(&version))
    });
    let branches: Vec<String> = releases
        .iter()
        .map(|release| format!("={release}"))
        .chain(ranges)
        .collect();
    normalize_range_constraint(&branches.join(" || "))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn admits(constraint: &str, version: &str) -> bool {
        VersionReq::parse(&composer_constraint_to_semver(constraint))
            .unwrap_or_else(|e| panic!("{constraint:?} must translate to a VersionReq: {e}"))
            .matches(&Version::parse(version).expect("a version"))
    }

    #[test]
    fn a_bare_version_is_exact_at_any_precision() {
        for (constraint, want) in [
            ("1.0.0", "=1.0.0"),
            ("  1.0.0 ", "=1.0.0"),
            ("v1.0.0", "=1.0.0"),
            ("V1.0", "=1.0.0"),
            ("1.0", "=1.0.0"),
            ("1", "=1.0.0"),
            ("1.0.0.0", "=1.0.0"),
            ("=1.0", "=1.0.0"),
            ("== 1.0.0", "=1.0.0"),
            ("1.0.0-beta1", "=1.0.0-beta1"),
            ("1.0-RC2", "=1.0.0-RC2"),
            ("1.0.0+build", "=1.0.0"),
            ("1.0.0@dev", "=1.0.0"),
            ("1.0@beta", "=1.0.0"),
        ] {
            assert_eq!(
                composer_constraint_to_semver(constraint),
                want,
                "{constraint:?}"
            );
        }
        assert!(!admits("1.0.0", "1.0.1"));
        assert!(!admits("1.0", "1.0.1"));
        assert!(!admits("1", "1.2.0"));
    }

    #[test]
    fn a_bare_branch_of_a_union_is_exact() {
        for constraint in ["1.0.0 || 2.0.0", "2.0|1.0", "^1.0 || v2.0", "||2.0.0"] {
            assert_eq!(
                composer_constraint_to_semver(constraint),
                "=2.0.0",
                "{constraint:?}"
            );
        }
        assert_eq!(composer_constraint_to_semver("1.0.0 || ^2.0"), "^2.0");
        assert_eq!(
            composer_constraint_to_semver("1.0@dev || dev-main"),
            "=1.0.0"
        );
    }

    #[test]
    fn a_version_its_union_admits_anyway_does_not_narrow_it() {
        for constraint in [
            "^1.0 || 1.5.0",
            "1.5|^1.0",
            ">=1.0 <2.0 || 1.5",
            "^1.0 || 1.5.0-beta1",
            "~1.2 || 1.5.0",
            "1.5|~1.2@beta",
            "~1.2 <1.9.5 || 1.5.0",
        ] {
            assert!(admits(constraint, "1.9.0"), "{constraint:?}");
            assert!(!admits(constraint, "2.0.0"), "{constraint:?}");
        }
        // With three numbers a tilde stops at the next minor version, as in Cargo.
        assert_eq!(composer_constraint_to_semver("~1.2.0 || 1.5.0"), "=1.5.0");
    }

    #[test]
    fn a_two_number_tilde_runs_up_to_the_next_major_version() {
        for constraint in [
            "~1.2",
            " ~ 1.2 ",
            "~1.2@beta",
            "~1.2 || ^0.9",
            "^0.9|~1.2",
            "~0.3 || ~1.2",
            "~1.2 || 1.0.0",
            ">=1.0 ~1.2",
            "~1.2, <3.0",
        ] {
            assert!(!admits(constraint, "1.1.9"), "{constraint:?}");
            assert!(admits(constraint, "1.2.0"), "{constraint:?}");
            assert!(admits(constraint, "1.9.0"), "{constraint:?}");
            assert!(!admits(constraint, "2.0.0"), "{constraint:?}");
        }
        assert!(admits("~0.3", "0.9.0"));
        assert!(!admits("~0.3", "1.0.0"));
        // What stands beside the tilde still applies.
        assert!(admits("~1.2 <1.9.5", "1.9.0"));
        assert!(!admits("~1.2 <1.9.5", "1.9.5"));
        // With three numbers it stops at the next minor version, in a union too.
        assert!(!admits("~1.2.3 || ~0.3", "1.3.0"));
    }

    #[test]
    fn every_other_spelling_is_left_to_the_shared_front_end() {
        for constraint in [
            "",
            "*",
            "^1.0",
            "~1",
            "~1.2.3",
            "1.0.*",
            "1.x",
            ">=1.0 <2.0",
            "1.0 - 2.0",
            "^1.0 || ^2.0",
            "2.8.*@dev",
            "@dev",
            "dev-master",
            "1.0-dev",
            "1.0.0-dev",
            "v1.0.0-DEV",
            "=1.0.0-dev",
            "1.0.x-dev",
            "dev-main as 1.0.x-dev",
            "!=1.0.0",
            // Not expressible in three numbers.
            "1.0.0.1",
            "^^^bogus",
        ] {
            assert_eq!(
                composer_constraint_to_semver(constraint),
                normalize_range_constraint(constraint),
                "{constraint:?}"
            );
        }
    }
}
