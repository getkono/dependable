//! Compare a dependency with what its registry offers, in the ecosystem's own rules.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::str::FromStr;

use ::semver::{Version, VersionReq};

use super::checker::Evaluation;
use super::normalize::UnstableFilter;
use super::{npm, python};
use crate::ecosystem::Ecosystem;
use crate::result::DependencyStatus;

/// What a registry offers for one package.
#[derive(Debug, Clone, Copy, Default)]
pub struct Offered<'a> {
    /// The versions a new install may choose, withdrawn ones left out. Any order.
    pub versions: &'a [String],
    /// Named channels, such as npm's dist-tags. `latest` is the version the registry
    /// itself calls the newest, and is believed over the highest number.
    pub tags: Option<&'a BTreeMap<String, String>>,
}

impl Offered<'_> {
    fn tag(&self, name: &str) -> Option<&str> {
        self.tags?.get(name).map(String::as_str)
    }
}

/// Whether [`evaluate`] implements this ecosystem's own rules. The rest go through
/// [`check_version_for`](super::check_version_for).
#[must_use]
pub fn has_native_rules(ecosystem: Ecosystem) -> bool {
    matches!(
        ecosystem,
        Ecosystem::Rust | Ecosystem::Npm | Ecosystem::Python | Ecosystem::Go
    )
}

/// One version, in the order its ecosystem gives it.
#[derive(Debug, Clone)]
enum Release {
    Semver(Version),
    Pep440(pep440_rs::Version),
}

impl Release {
    fn parse(ecosystem: Ecosystem, text: &str) -> Option<Self> {
        let text = text.trim();
        if ecosystem == Ecosystem::Python {
            return pep440_rs::Version::from_str(text).ok().map(Self::Pep440);
        }
        let text = text.strip_prefix('v').unwrap_or(text);
        Version::parse(text).ok().map(Self::Semver)
    }

    fn order(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Semver(a), Self::Semver(b)) => a.cmp_precedence(b),
            (Self::Pep440(a), Self::Pep440(b)) => a.cmp(b),
            _ => Ordering::Equal,
        }
    }

    fn is_prerelease(&self) -> bool {
        match self {
            Self::Semver(v) => !v.pre.is_empty(),
            Self::Pep440(v) => v.any_prerelease(),
        }
    }

    /// The epoch and the first three numbers.
    fn numbers(&self) -> [u64; 4] {
        match self {
            Self::Semver(v) => [0, v.major, v.minor, v.patch],
            Self::Pep440(v) => {
                let release = v.release();
                let part = |i: usize| release.get(i).copied().unwrap_or(0);
                [v.epoch(), part(0), part(1), part(2)]
            }
        }
    }
}

/// A constraint, ready to be tested against versions.
enum Requirement {
    Any,
    Cargo(VersionReq),
    Npm(npm::Range),
    Python(python::Constraint),
    /// A channel, and the version it points at.
    Tag(Release),
}

impl Requirement {
    fn admits(&self, release: &Release) -> bool {
        match (self, release) {
            (Self::Any, _) => true,
            (Self::Cargo(req), Release::Semver(v)) => req.matches(v),
            (Self::Npm(range), Release::Semver(v)) => range.contains(v),
            (Self::Python(constraint), Release::Pep440(v)) => constraint.contains(v),
            (Self::Tag(target), v) => target.order(v) == Ordering::Equal,
            _ => false,
        }
    }

    /// Whether this asks for the pre-release `release` by naming one like it. Cargo's and
    /// npm's ranges only ever match pre-releases on those terms.
    fn asks_for(&self, release: &Release) -> bool {
        match self {
            Self::Any => false,
            Self::Python(constraint) => constraint.names_prerelease() && self.admits(release),
            _ => self.admits(release),
        }
    }
}

/// A constraint that could not be turned into a [`Requirement`].
enum Unusable {
    /// It names a channel or branch this registry does not have.
    UnknownName,
    Malformed,
}

fn requirement(
    ecosystem: Ecosystem,
    constraint: &str,
    offered: &Offered<'_>,
) -> Result<Requirement, Unusable> {
    let constraint = constraint.trim();
    if constraint.is_empty() {
        return Ok(Requirement::Any);
    }
    match ecosystem {
        Ecosystem::Python => python::Constraint::parse(constraint)
            .map(Requirement::Python)
            .ok_or(Unusable::Malformed),
        Ecosystem::Npm => {
            if let Some(range) = npm::Range::parse(constraint) {
                return Ok(Requirement::Npm(range));
            }
            let is_name = constraint.starts_with(|c: char| c.is_ascii_alphabetic())
                && !constraint.contains(|c: char| c.is_whitespace() || "<>=^~|*:".contains(c));
            if !is_name {
                return Err(Unusable::Malformed);
            }
            let target = offered
                .tag(constraint)
                .and_then(|version| Release::parse(ecosystem, version));
            match target {
                Some(target) => Ok(Requirement::Tag(target)),
                None if constraint == "latest" => Ok(Requirement::Any),
                None => Err(Unusable::UnknownName),
            }
        }
        // `go.mod` states the lowest version that will do, and an import path promises
        // compatibility within its major.
        Ecosystem::Go => match Release::parse(ecosystem, constraint) {
            Some(Release::Semver(mut version)) => {
                version.build = ::semver::BuildMetadata::EMPTY;
                VersionReq::parse(&format!("^{version}"))
                    .map(Requirement::Cargo)
                    .map_err(|_| Unusable::Malformed)
            }
            _ => Err(Unusable::Malformed),
        },
        _ => VersionReq::parse(constraint)
            .map(Requirement::Cargo)
            .map_err(|_| Unusable::Malformed),
    }
}

/// Classify a dependency declared as `constraint`, with `locked` as the version in use
/// where that is known. Reported versions are spelled the way the registry spells them.
#[must_use]
pub fn evaluate(
    ecosystem: Ecosystem,
    constraint: &str,
    offered: Offered<'_>,
    locked: Option<&str>,
    unstable: UnstableFilter,
) -> Evaluation {
    let mut all: Vec<(Release, &str)> = offered
        .versions
        .iter()
        .filter_map(|text| Some((Release::parse(ecosystem, text)?, text.as_str())))
        .collect();
    // Equal versions with different spellings are settled by the spelling, so the
    // registry's own order never decides.
    all.sort_by(|(a, x), (b, y)| a.order(b).then_with(|| x.cmp(y)));
    let locked = locked.and_then(|text| Some((Release::parse(ecosystem, text)?, text)));
    let mut out = Evaluation {
        status: DependencyStatus::Undetermined,
        latest_compatible: None,
        latest_available: None,
        patch_available: false,
        latest_in_major: None,
    };
    if all.is_empty() {
        out.status = DependencyStatus::Error("no parseable versions".to_owned());
        return out;
    }
    let requirement = requirement(ecosystem, constraint, &offered);

    // Pre-releases are left out, except those of the release whose pre-release the
    // project already uses, and those its constraint asks for.
    let in_use = locked.as_ref().map(|(release, _)| release);
    let on_prerelease = in_use.is_some_and(Release::is_prerelease);
    let opted_in = match unstable {
        UnstableFilter::IncludeAlways => true,
        UnstableFilter::IncludeIfCurrent => on_prerelease,
        UnstableFilter::Exclude => false,
    };
    let choosable: Vec<&(Release, &str)> = all
        .iter()
        .filter(|(release, _)| {
            opted_in
                || !release.is_prerelease()
                || (on_prerelease && in_use.is_some_and(|v| v.numbers() == release.numbers()))
                || requirement.as_ref().is_ok_and(|r| r.asks_for(release))
        })
        .collect();
    let choosable = if choosable.is_empty() {
        all.iter().collect()
    } else {
        choosable
    };

    // The registry's own choice, unless the project asked for more than that covers.
    let named = offered
        .tag("latest")
        .filter(|_| !opted_in && !on_prerelease)
        .and_then(|latest| all.iter().find(|(_, text)| *text == latest));
    let Some(newest) = named.or_else(|| choosable.last().copied()) else {
        return out;
    };
    out.latest_available = Some(newest.1.to_owned());
    let in_major = |current: &Release| {
        choosable
            .iter()
            .rev()
            .find(|(release, _)| release.numbers()[..2] == current.numbers()[..2])
            .map(|(_, text)| (*text).to_owned())
    };

    let requirement = match requirement {
        Ok(requirement) => requirement,
        Err(why) => {
            if matches!(why, Unusable::Malformed) {
                out.status = DependencyStatus::Error(format!(
                    "`{}` is not a version constraint",
                    constraint.trim()
                ));
            }
            out.latest_in_major = in_use.and_then(in_major);
            return out;
        }
    };
    // npm installs what `latest` points at when the range admits it, and otherwise the
    // highest version that fits.
    let compatible = named
        .filter(|(release, _)| requirement.admits(release))
        .or_else(|| {
            choosable
                .iter()
                .rev()
                .copied()
                .find(|(release, _)| requirement.admits(release))
        });
    out.latest_compatible = compatible.map(|(_, text)| (*text).to_owned());
    let Some(current) = in_use.or(compatible.map(|(release, _)| release)) else {
        // Nothing the constraint allows is offered.
        out.status = DependencyStatus::UpdateAvailable;
        return out;
    };
    out.latest_in_major = in_major(current);
    if !requirement.admits(current) && !matches!(requirement, Requirement::Tag(_)) {
        out.status = DependencyStatus::Outdated;
        return out;
    }
    let [_, major, minor, _] = current.numbers();
    out.status = if current.order(&newest.0) != Ordering::Less {
        DependencyStatus::UpToDate
    } else if compatible.is_some_and(|(release, _)| {
        // On `0.0.z` every release may break, so nothing there is a patch.
        release.order(current) == Ordering::Greater
            && release.numbers()[..3] == current.numbers()[..3]
            && (major, minor) != (0, 0)
    }) {
        DependencyStatus::PatchAvailable
    } else {
        DependencyStatus::UpdateAvailable
    };
    out.patch_available = out.status == DependencyStatus::PatchAvailable;
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(
        ecosystem: Ecosystem,
        constraint: &str,
        versions: &[&str],
        locked: Option<&str>,
    ) -> (String, Option<String>, Option<String>) {
        let versions: Vec<String> = versions.iter().map(|v| (*v).to_owned()).collect();
        let offered = Offered {
            versions: &versions,
            ..Offered::default()
        };
        let e = evaluate(
            ecosystem,
            constraint,
            offered,
            locked,
            UnstableFilter::Exclude,
        );
        (
            e.status.token().to_owned(),
            e.latest_compatible,
            e.latest_available,
        )
    }

    fn row(
        status: &str,
        compatible: &str,
        available: &str,
    ) -> (String, Option<String>, Option<String>) {
        let some = |v: &str| (!v.is_empty()).then(|| v.to_owned());
        (status.to_owned(), some(compatible), some(available))
    }

    #[test]
    fn python_versions_keep_every_part_they_have() {
        use Ecosystem::Python;
        // A fourth number, a post-release and an epoch are all newer.
        for (locked, newer) in [
            ("2.7.6", "2.7.6.1"),
            ("1.0", "1.0.post1"),
            ("2024.1", "1!1.0"),
        ] {
            let (state, _, available) = status(Python, "", &[locked, newer], Some(locked));
            assert_ne!(state, "OK", "{locked} < {newer}");
            assert_eq!(available.as_deref(), Some(newer));
        }
        assert_eq!(status(Python, "", &["1.0", "1.0.0"], Some("1.0")).0, "OK");
    }

    #[test]
    fn python_constraints_mean_what_their_tool_says() {
        use Ecosystem::Python;
        let offered = ["1.2.3", "1.2.9", "1.4.0", "1.9.0", "2.0.0"];
        for (constraint, compatible) in [
            ("~=1.2.3", "1.2.9"),
            ("~=1.2", "1.9.0"),
            ("==1.2.*", "1.2.9"),
            (">=1.2,!=1.9.0,<2", "1.4.0"),
            (">=1.2 <1.4", "1.2.9"),
            ("^1.2.3", "1.9.0"),
            ("~1.2", "1.2.9"),
            ("~1", "1.9.0"),
            ("1.2.3", "1.2.3"),
            ("=1.2", "1.2.9"),
            ("<1.4 || >=2", "2.0.0"),
            ("(>=1.2,<2)", "1.9.0"),
            ("*", "2.0.0"),
        ] {
            let (_, found, _) = status(Python, constraint, &offered, None);
            assert_eq!(found.as_deref(), Some(compatible), "{constraint}");
        }
        for bad in ["not a version", "1.2 or so", ">=", "^x"] {
            assert_eq!(status(Python, bad, &offered, None).0, "ERROR", "{bad}");
        }
    }

    #[test]
    fn a_pre_release_in_use_is_compared_with_its_successors() {
        for ecosystem in [Ecosystem::Rust, Ecosystem::Npm] {
            let offered = ["1.0.0", "2.0.0-rc.1", "2.0.0-rc.2", "3.0.0-beta.1"];
            assert_eq!(
                status(ecosystem, "^2.0.0-rc.1", &offered, Some("2.0.0-rc.1"))
                    .2
                    .as_deref(),
                Some("2.0.0-rc.2"),
                "{ecosystem:?}"
            );
        }
        let offered = ["1.0", "2.0rc1", "2.0rc2"];
        let found = status(Ecosystem::Python, ">=2.0rc1", &offered, Some("2.0rc1"));
        assert_eq!(found, row("PATCH", "2.0rc2", "2.0rc2"));
    }

    #[test]
    fn npm_prefers_what_the_registry_calls_latest() {
        let versions: Vec<String> = ["1.0.0", "1.1.0", "2.0.0"].map(str::to_owned).to_vec();
        let tags = [("latest", "1.0.0"), ("next", "2.0.0")];
        let tags = tags.map(|(k, v)| (k.to_owned(), v.to_owned())).into();
        let offered = Offered {
            versions: &versions,
            tags: Some(&tags),
        };
        let run = |constraint: &str, locked| {
            evaluate(
                Ecosystem::Npm,
                constraint,
                offered,
                locked,
                UnstableFilter::Exclude,
            )
        };
        let found = run("^1.0.0", None);
        assert_eq!(found.latest_compatible.as_deref(), Some("1.0.0"));
        assert_eq!(found.status, DependencyStatus::UpToDate);
        assert_eq!(
            run("next", None).latest_compatible.as_deref(),
            Some("2.0.0")
        );
        assert_eq!(run("canary", None).status, DependencyStatus::Undetermined);
        assert!(matches!(
            run("^^1", None).status,
            DependencyStatus::Error(_)
        ));
    }

    #[test]
    fn go_stays_on_the_major_its_path_names() {
        let offered = ["1.2.3", "1.2.4", "1.5.0"];
        let found = status(Ecosystem::Go, "v1.2.3", &offered, Some("v1.2.3"));
        assert_eq!(found, row("UPDATE", "1.5.0", "1.5.0"));
        assert_eq!(
            status(Ecosystem::Go, "v1.5.0", &offered, Some("1.5.0")).0,
            "OK"
        );
    }
}
