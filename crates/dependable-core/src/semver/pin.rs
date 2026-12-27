//! Recognizing a constraint that names exactly one release.
//!
//! Most constraints are ranges: they say which releases a project would accept,
//! not which one it uses. A few name a single release outright — Cargo's
//! `=1.2.3`, PEP 440's `==2.28.1`, NuGet's `[1.2.3]`, a bare Maven, Hex, or NuGet
//! version — and for those the manifest has already answered the question a
//! lockfile would otherwise have to.
//!
//! Two questions are asked of such a constraint, and they have different answers:
//!
//! - [`exact_declared_version`]: *does it name one release?* This is what decides
//!   whether a package can be looked up in advisory data, which needs the version as
//!   its registry spells it and nothing more.
//! - [`exact_pin`]: *and can that version be compared as semver, as written?* This is
//!   what a dependency graph needs, because its consumers compare what it holds.
//!
//! The first is decided by *translation*: the constraint goes through the same
//! [`to_semver_constraint`] every version check already uses, and it names one release
//! only when that translation is a single `=` comparator at full precision. Nothing
//! here invents a reading an ecosystem's translator does not already make.
//!
//! A Maven `4.12` passes the first and fails the second: it means exactly `4.12`, but
//! every consumer reads `Node::version` as written, and `Version::parse("4.12")`
//! fails — which `check_version` treats as no locked version at all and answers
//! with a green `ok` against a registry offering `4.13.2`.

use ::semver::{Op, Version, VersionReq};

use crate::ecosystem::Ecosystem;
use crate::semver::normalize::{strip_stability_flag, to_semver_constraint};
use crate::semver::{composer, maven, nuget};

/// Characters that cannot appear inside a single published version, and whose
/// presence means the extracted literal is still part of a range, a union, or a
/// build-system expression rather than a version.
///
/// `-` and `+` are deliberately absent: they open semver's pre-release and build
/// metadata (`32.1.3-jre`, `1.2.3+sha.5114f85`), which are part of the version.
const NOT_IN_A_VERSION: &[char] = &[
    ',', '[', ']', '(', ')', '=', '<', '>', '~', '^', '!', '*', '|', '$', '"', '\'',
];

/// The single version a constraint names, whether or not it is semver, or `None` when it
/// names anything else.
///
/// Unlike [`exact_pin`], this does not ask for semver: a Maven `1.87` or `4.2.22.Final`
/// a NuGet `4.8` or `1.2.3.4`, and a Composer `1.0` each name one release, and come back
/// **as declared**, never padded. That is the spelling to ask an advisory source about,
/// except for Composer, whose [`full_version`](composer::full_version) is. It is not one
/// to hand to a semver comparison, which cannot read it.
///
/// `None` for every range, union, wildcard and floating selector, as for [`exact_pin`],
/// and for what is neither semver nor a version in its own ecosystem. `None` as well for
/// a Maven snapshot (`1.0-SNAPSHOT`, `1.0.0-SNAPSHOT`), which names whichever build was
/// published last. [`exact_pin`] does report one that is semver.
///
/// That a version is exact does not mean its registry has it. NuGet reads a bare version
/// as a minimum, so one that was never published resolves to a later release.
///
/// Pure: consults no registry, filesystem, or network.
///
/// # Examples
/// ```
/// use dependable_core::{Ecosystem, exact_declared_version};
///
/// assert_eq!(exact_declared_version("4.12", Ecosystem::Jvm), Some("4.12"));
/// assert_eq!(exact_declared_version("[4.8]", Ecosystem::CSharp), Some("4.8"));
/// assert_eq!(exact_declared_version("[2.0,3.0)", Ecosystem::Jvm), None);
/// assert_eq!(exact_declared_version("4.*", Ecosystem::CSharp), None);
/// ```
#[must_use]
pub fn exact_declared_version(constraint: &str, ecosystem: Ecosystem) -> Option<&str> {
    let literal = single_version(constraint, ecosystem)?;
    // The translations read past what they do not recognize, so a literal that is not
    // semver has to be a version by its own ecosystem's rules.
    let exact = match ecosystem {
        // Read as PEP 440 already.
        Ecosystem::Python => true,
        Ecosystem::Jvm => {
            !maven::is_snapshot(literal)
                && (Version::parse(literal).is_ok() || maven::is_version(literal))
        }
        Ecosystem::CSharp => Version::parse(literal).is_ok() || nuget::is_version(literal),
        Ecosystem::Php => composer::full_version(literal).is_some(),
        _ => Version::parse(literal).is_ok(),
    };
    exact.then_some(literal)
}

/// The Maven snapshot a constraint names (`1.0-SNAPSHOT`, `[1.0-SNAPSHOT]`), as declared,
/// or `None` when it names anything else. No other ecosystem has them.
///
/// This is what [`exact_declared_version`] leaves out for naming whichever build was
/// published last. `None` for a range that ends at a snapshot. The text is not checked to
/// be a version, so that a caller keeping a snapshot private also keeps a misspelled one.
///
/// Pure: consults no registry, filesystem, or network.
///
/// # Examples
/// ```
/// use dependable_core::{Ecosystem, declared_snapshot};
///
/// assert_eq!(declared_snapshot("[1.0-SNAPSHOT]", Ecosystem::Jvm), Some("1.0-SNAPSHOT"));
/// assert_eq!(declared_snapshot("[1.0,2.0-SNAPSHOT]", Ecosystem::Jvm), None);
/// assert_eq!(declared_snapshot("1.0", Ecosystem::Jvm), None);
/// ```
#[must_use]
pub fn declared_snapshot(constraint: &str, ecosystem: Ecosystem) -> Option<&str> {
    let version = without_brackets(constraint);
    (ecosystem == Ecosystem::Jvm && maven::is_snapshot(version) && !version.contains(','))
        .then_some(version)
}

/// The text of the one version `constraint` translates to, before asking whether that text
/// is a version anything can use.
fn single_version(constraint: &str, ecosystem: Ecosystem) -> Option<&str> {
    if ecosystem == Ecosystem::Python {
        return crate::semver::python::pinned(constraint);
    }
    let literal = match ecosystem {
        Ecosystem::Npm => {
            let literal = pin_literal(constraint)?;
            literal.strip_prefix('v').unwrap_or(literal)
        }
        Ecosystem::Php => {
            let literal = pin_literal(strip_stability_flag(constraint.trim()))?;
            literal.strip_prefix(['v', 'V']).unwrap_or(literal)
        }
        _ => pin_literal(constraint)?,
    };

    // The ecosystem's own translation decides. One comparator, `=`, at full
    // precision: anything else names a set, however exact it looks.
    let req = VersionReq::parse(&to_semver_constraint(constraint, ecosystem)).ok()?;
    let [only] = req.comparators.as_slice() else {
        return None;
    };
    if only.op != Op::Exact || only.minor.is_none() || only.patch.is_none() {
        return None;
    }
    Some(literal)
}

/// The single version a constraint names, or `None` when it names anything else or names
/// one that is not semver as written.
///
/// Returns a slice of `constraint` itself — the version **as the manifest spells
/// it**, with only surrounding whitespace, an enclosing single-version interval
/// (`[1.2.3]`), and a leading exact-match operator (`=`, `==`, `===`) removed. It
/// is never the translated form. `to_semver_constraint` pads, truncates, and
/// rewrites to produce a string the comparison engine accepts: a Maven or NuGet
/// `1.0` becomes `1.0.0`, a Maven `6.4.4.Final` becomes `6.4.4`, a NuGet `1.0.0.4`
/// becomes `1.0.0`, and none of those names the artifact the manifest asked for. A
/// version reported to a user has to be one the registry actually publishes, so the
/// declared spelling is what comes back and the translation is used only to decide.
///
/// `None` for everything that admits more than one release: a range
/// (`^1.2`, `>=1, <2`, `[1.0,2.0)`), a union, a wildcard or floating selector
/// (`1.2.+`, `1.*`), a dist-tag (`latest`, `latest.release`), a partial-precision
/// exact requirement whose ecosystem leaves the rest free (Cargo `=1.2`), an
/// unparseable string, and an unexpanded build-system property
/// (`$(SerilogVersion)`). A union of intervals (`[1.0],[2.0]`) is a set too, and
/// is rejected before translation: `maven::interval_range` keeps the last interval
/// of a union, so the translated form would look like a pin.
///
/// Python versions are read as PEP 440 has them, so `==0.20` is a pin. Elsewhere it is
/// also `None` for a pin whose spelling the comparison engine cannot parse
/// **as written** — a four-segment NuGet `1.2.3.4`, a Maven `6.4.4.Final`, and
/// equally a two-segment Maven `4.12` or a NuGet `[1.0]`.
/// Such a version is exact beyond doubt, but every consumer of it compares with
/// `semver::Version` on the declared string, and one that fails to parse is
/// silently treated as *no* version at all: the comparison falls back to the
/// newest compatible release and reports the dependency as up to date. A
/// `junit:junit` pinned at `4.12` would render a green `ok` against a registry
/// offering `4.13.2`. Reporting nothing is honest; reporting a version that turns
/// into a false "ok" downstream is not.
///
/// [`exact_declared_version`] is the question without that condition, for a caller that
/// looks the version up instead of comparing it.
///
/// Padding the literal to make it parse is not available: `4.12.0` is a different
/// artifact from `4.12` and the registry may publish neither, so the only string
/// that can be reported is the declared one, and the only test that means anything
/// is whether *that* string parses.
///
/// Note that "exact" is the translator's reading, not the string's shape. A bare
/// `1.2.3` translates to an exact version for Maven, Hex, NuGet, Dart, Composer, and
/// npm, and a caret range for Cargo — this reports a pin only where that
/// ecosystem's translator already says so.
///
/// Pure: consults no registry, filesystem, or network.
///
/// # Examples
/// ```
/// use dependable_core::{Ecosystem, exact_pin};
///
/// assert_eq!(exact_pin("=1.2.3", Ecosystem::Rust), Some("1.2.3"));
/// assert_eq!(exact_pin("1.2.3", Ecosystem::Rust), None);
/// assert_eq!(exact_pin("==2.28.1", Ecosystem::Python), Some("2.28.1"));
/// // The declared spelling, never the translation (Maven reads a release alias as
/// // contributing nothing, so the translated `1.0.0` names a different artifact).
/// assert_eq!(exact_pin("1.0.0-RELEASE", Ecosystem::Jvm), Some("1.0.0-RELEASE"));
/// // Exact, but not a `semver::Version` as written, so no consumer could use it.
/// assert_eq!(exact_pin("4.12", Ecosystem::Jvm), None);
/// ```
#[must_use]
pub fn exact_pin(constraint: &str, ecosystem: Ecosystem) -> Option<&str> {
    let version = single_version(constraint, ecosystem)?;
    // The version has to survive the trip every consumer makes with it, which is
    // `Version::parse` on the string exactly as written. Nothing downstream pads:
    // `declared_pin` puts this straight into a `Node::version`, and the renderers, the
    // JSON and DOT emitters, and the TUI's lookup all read that field raw. Normalizing
    // here would prove a claim about a string no consumer ever constructs. Python is
    // compared under PEP 440, which has already read it.
    (ecosystem == Ecosystem::Python || Version::parse(version).is_ok()).then_some(version)
}

/// Strip a constraint down to the version literal it is built around, without
/// interpreting it. Returns `None` when what is left could not be a version.
fn pin_literal(constraint: &str) -> Option<&str> {
    // Cargo's `=`, PEP 440's `==` and `===`, Hex's `==`.
    let c = without_brackets(constraint)
        .trim_start_matches('=')
        .trim_start();
    if c.is_empty() || c.contains(NOT_IN_A_VERSION) || c.contains(char::is_whitespace) {
        return None;
    }
    Some(c)
}

/// What is inside an interval naming one version rather than a range, `[1.2.3]`, or else
/// the whole constraint. A range written `[1.0,2.0]` loses its brackets too.
fn without_brackets(constraint: &str) -> &str {
    let c = constraint.trim();
    c.strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .map_or(c, str::trim)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One table over every ecosystem whose translator this consults, so a change
    /// to any of them shows up here rather than in a graph test.
    #[test]
    fn recognizes_exactly_the_constraints_that_name_one_release() {
        let cases: &[(&str, Ecosystem, Option<&str>)] = &[
            // -- C# / NuGet ------------------------------------------------
            // A bare `Version` is read as exact (#113): it is the release restore
            // resolves to. A partial one is exact too, but `1.0` is not a
            // `semver::Version` as written, so it is not reported.
            ("13.0.1", Ecosystem::CSharp, Some("13.0.1")),
            ("1.0", Ecosystem::CSharp, None),
            ("1.0.0.4", Ecosystem::CSharp, None),
            ("[2.10.0,3.0.0)", Ecosystem::CSharp, None),
            ("[1.2.3]", Ecosystem::CSharp, Some("1.2.3")),
            ("1.*", Ecosystem::CSharp, None),
            // An unexpanded MSBuild property is not a version.
            ("$(SerilogVersion)", Ecosystem::CSharp, None),
            // Exact, but four segments: `semver::Version` cannot read it, so a
            // consumer would compare against nothing at all.
            ("[1.2.3.4]", Ecosystem::CSharp, None),
            // Exact, but two segments, and unreadable for the same reason. The
            // translation pads to `=1.0.0`; nothing downstream pads, so reporting
            // `1.0` would hand every consumer a string it reads as no version.
            ("[1.0]", Ecosystem::CSharp, None),
            // A union of intervals names a set. `nuget::interval_range` cannot read
            // one, but the Maven translator deliberately keeps the *last* interval,
            // so both are asserted rather than left to the character screen.
            ("[1.0],[2.0]", Ecosystem::CSharp, None),
            // -- JVM / Maven + Gradle --------------------------------------
            ("4.12.0", Ecosystem::Jvm, Some("4.12.0")),
            ("1.9.24", Ecosystem::Jvm, Some("1.9.24")),
            ("3.14.0", Ecosystem::Jvm, Some("3.14.0")),
            // A build variant, which `semver::Version` reads as a pre-release and
            // Maven keeps: reported as declared, because `32.1.3-android` is a
            // different artifact and Maven Central publishes no bare `32.1.3`.
            ("32.1.3-jre", Ecosystem::Jvm, Some("32.1.3-jre")),
            // A release alias the translation drops (`=1.0.0`). The declared
            // spelling is what the repository serves, so it is what comes back.
            ("1.0.0-RELEASE", Ecosystem::Jvm, Some("1.0.0-RELEASE")),
            ("[1.0,2.0)", Ecosystem::Jvm, None),
            ("1.2.+", Ecosystem::Jvm, None),
            ("latest.release", Ecosystem::Jvm, None),
            // Exact in Maven, unreadable to `semver::Version`.
            ("6.4.4.Final", Ecosystem::Jvm, None),
            // Exact in Maven and unreadable for the same reason: `junit:junit` is
            // published as `4.12`, not `4.12.0`, so the padded form names no
            // artifact and the declared form no consumer can parse. Reporting it
            // rendered a green `ok` against Maven Central's `4.13.2`.
            ("4.12", Ecosystem::Jvm, None),
            ("1.0", Ecosystem::Jvm, None),
            // `maven::interval_range` uses `rfind`, so it reads a union as its last
            // interval and would translate this to a single full-precision `=`. It
            // is a set, and stays one.
            ("[1.0],[2.0]", Ecosystem::Jvm, None),
            ("(,1.0],[1.2,)", Ecosystem::Jvm, None),
            // -- Rust / Cargo ----------------------------------------------
            ("=1.2.3", Ecosystem::Rust, Some("1.2.3")),
            ("= 1.2.3", Ecosystem::Rust, Some("1.2.3")),
            ("1.2.3", Ecosystem::Rust, None),
            ("=1.2", Ecosystem::Rust, None),
            ("^1.2", Ecosystem::Rust, None),
            ("*", Ecosystem::Rust, None),
            (">=1, <2", Ecosystem::Rust, None),
            ("=1.2.3-alpha.1", Ecosystem::Rust, Some("1.2.3-alpha.1")),
            // -- npm --------------------------------------------------------
            ("^18.0.0", Ecosystem::Npm, None),
            ("latest", Ecosystem::Npm, None),
            // node-semver reads a bare version as exact and spells the caret range
            // `^` (#155).
            ("1.2.3", Ecosystem::Npm, Some("1.2.3")),
            ("2.0.0-beta.1", Ecosystem::Npm, Some("2.0.0-beta.1")),
            ("=1.3.0", Ecosystem::Npm, Some("1.3.0")),
            ("v1.2.3", Ecosystem::Npm, Some("1.2.3")),
            // A partial version is an X-range to npm, not a pin.
            ("1.2", Ecosystem::Npm, None),
            ("~1.2.3", Ecosystem::Npm, None),
            // -- Python -----------------------------------------------------
            ("==2.28.1", Ecosystem::Python, Some("2.28.1")),
            ("==0.20", Ecosystem::Python, Some("0.20")),
            // Poetry's bare version.
            ("1.2", Ecosystem::Python, Some("1.2")),
            ("==1.2.3+local", Ecosystem::Python, Some("1.2.3+local")),
            (">=2.0", Ecosystem::Python, None),
            ("==1.0.*", Ecosystem::Python, None),
            ("~=1.4.2", Ecosystem::Python, None),
            (">=1.0,<2.0", Ecosystem::Python, None),
            // -- Elixir / Hex -----------------------------------------------
            ("3.10.3", Ecosystem::Elixir, Some("3.10.3")),
            ("== 3.10.3", Ecosystem::Elixir, Some("3.10.3")),
            ("~> 3.10", Ecosystem::Elixir, None),
            (">= 3.0.0", Ecosystem::Elixir, None),
            // -- Dart / pub --------------------------------------------------
            // pub reads a bare version as exact and spells the caret range `^`
            // (#149).
            ("6.0.5", Ecosystem::Dart, Some("6.0.5")),
            ("2.0.0-dev.1", Ecosystem::Dart, Some("2.0.0-dev.1")),
            // Build metadata is part of the published version and is reported
            // as declared, though the translation drops it.
            ("1.2.3+4", Ecosystem::Dart, Some("1.2.3+4")),
            ("^1.1.0", Ecosystem::Dart, None),
            (">=1.0.0 <2.0.0", Ecosystem::Dart, None),
            ("any", Ecosystem::Dart, None),
            // -- Go, PHP ----------------------------------------------------
            ("v1.6.0", Ecosystem::Go, None),
            ("^2.0", Ecosystem::Php, None),
            // Composer reads a bare version as exact and spells the caret range `^`.
            ("1.0.0", Ecosystem::Php, Some("1.0.0")),
            ("v1.0.0", Ecosystem::Php, Some("1.0.0")),
            ("=1.0.0", Ecosystem::Php, Some("1.0.0")),
            ("1.0.0@dev", Ecosystem::Php, Some("1.0.0")),
            ("1.0", Ecosystem::Php, None),
            ("1.0.0 || 2.0.0", Ecosystem::Php, None),
            // -- Nothing at all ---------------------------------------------
            ("", Ecosystem::Rust, None),
            ("   ", Ecosystem::Jvm, None),
            ("workspace:*", Ecosystem::Npm, None),
        ];

        for &(constraint, ecosystem, want) in cases {
            assert_eq!(
                exact_pin(constraint, ecosystem),
                want,
                "{constraint:?} ({ecosystem:?})"
            );
        }
    }

    /// What names one release but is not semver: exact, and still not a pin for the graph.
    #[test]
    fn an_exact_version_does_not_have_to_be_semver() {
        for (constraint, ecosystem, want) in [
            ("1.87", Ecosystem::Jvm, "1.87"),
            ("2.2", Ecosystem::Jvm, "2.2"),
            ("[1.87]", Ecosystem::Jvm, "1.87"),
            ("4.2.22.Final", Ecosystem::Jvm, "4.2.22.Final"),
            ("2026.11.01", Ecosystem::Jvm, "2026.11.01"),
            ("20231013", Ecosystem::Jvm, "20231013"),
            ("9.4.51.v20230217", Ecosystem::Jvm, "9.4.51.v20230217"),
            ("2.0-no_aop", Ecosystem::Jvm, "2.0-no_aop"),
            ("4.8", Ecosystem::CSharp, "4.8"),
            ("[4.8]", Ecosystem::CSharp, "4.8"),
            ("4", Ecosystem::CSharp, "4"),
            ("4.8-beta.1", Ecosystem::CSharp, "4.8-beta.1"),
            ("1.2.3.4", Ecosystem::CSharp, "1.2.3.4"),
            ("1.0", Ecosystem::Php, "1.0"),
            ("v1", Ecosystem::Php, "1"),
            ("=1.0", Ecosystem::Php, "1.0"),
            ("1.0.0.0", Ecosystem::Php, "1.0.0.0"),
        ] {
            let about = format!("{constraint:?} ({ecosystem:?})");
            assert_eq!(
                exact_declared_version(constraint, ecosystem),
                Some(want),
                "{about}"
            );
            assert_eq!(exact_pin(constraint, ecosystem), None, "{about}");
        }
    }

    /// Every pin is an exact version too, but for a Maven snapshot: the graph shows what
    /// the manifest says, and coverage needs to know which build that was.
    #[test]
    fn only_a_snapshot_is_a_pin_without_being_exact() {
        for (constraint, ecosystem, exact) in [
            ("2.2.0-SNAPSHOT", Ecosystem::Jvm, false),
            ("2.2.0", Ecosystem::Jvm, true),
            ("32.1.3-jre", Ecosystem::Jvm, true),
            ("1.0.0-x", Ecosystem::Jvm, true),
            ("1.0.0--1", Ecosystem::Jvm, true),
            // One build of a snapshot, by its timestamp.
            ("2.2.0-20240101.120000-1", Ecosystem::Jvm, true),
            // The word means nothing outside Maven.
            ("2.2.0-SNAPSHOT", Ecosystem::CSharp, true),
            ("2.2.0-SNAPSHOT", Ecosystem::Npm, true),
            ("=2.2.0-snapshot", Ecosystem::Rust, true),
            ("2.2.0-snapshot", Ecosystem::Elixir, true),
            ("2.2.0-snapshot", Ecosystem::Dart, true),
        ] {
            let about = format!("{constraint:?} ({ecosystem:?})");
            let pin = exact_pin(constraint, ecosystem);
            assert!(pin.is_some(), "{about}");
            let expected = if exact { pin } else { None };
            assert_eq!(
                exact_declared_version(constraint, ecosystem),
                expected,
                "{about}"
            );
        }
    }

    #[test]
    fn a_declared_snapshot_is_one_maven_version() {
        for (constraint, ecosystem, want) in [
            ("2.2-SNAPSHOT", Ecosystem::Jvm, Some("2.2-SNAPSHOT")),
            (" 2.2.0-snapshot ", Ecosystem::Jvm, Some("2.2.0-snapshot")),
            ("[ 2.2-SNAPSHOT ]", Ecosystem::Jvm, Some("2.2-SNAPSHOT")),
            // Not a version, and still not something to treat as published.
            ("2.2 SNAPSHOT", Ecosystem::Jvm, Some("2.2 SNAPSHOT")),
            ("2.2.0", Ecosystem::Jvm, None),
            ("2.2.0-20240101.120000-1", Ecosystem::Jvm, None),
            ("[1.0,2.0-SNAPSHOT]", Ecosystem::Jvm, None),
            ("[1.0,2.0-SNAPSHOT)", Ecosystem::Jvm, None),
            ("[1.0-SNAPSHOT],[2.0-SNAPSHOT]", Ecosystem::Jvm, None),
            ("2.2.0-SNAPSHOT", Ecosystem::CSharp, None),
        ] {
            assert_eq!(
                declared_snapshot(constraint, ecosystem),
                want,
                "{constraint:?} ({ecosystem:?})"
            );
        }
    }

    #[test]
    fn what_does_not_name_one_release_has_no_exact_version() {
        for (constraint, ecosystem) in [
            ("[2.0,3.0)", Ecosystem::Jvm),
            ("[2.0,)", Ecosystem::Jvm),
            ("(1.0)", Ecosystem::Jvm),
            ("[1.0],[2.0]", Ecosystem::Jvm),
            ("2.+", Ecosystem::Jvm),
            ("+", Ecosystem::Jvm),
            ("latest.release", Ecosystem::Jvm),
            ("LATEST", Ecosystem::Jvm),
            ("RELEASE", Ecosystem::Jvm),
            // Not a wildcard to Maven, and not a version anybody publishes.
            ("2.x", Ecosystem::Jvm),
            ("2.2-SNAPSHOT", Ecosystem::Jvm),
            ("2.2.0-SNAPSHOT", Ecosystem::Jvm),
            ("2.2.0-beta-snapshot", Ecosystem::Jvm),
            ("[2.2.0-SNAPSHOT]", Ecosystem::Jvm),
            ("[5.9,6.0)!!5.10", Ecosystem::Jvm),
            ("${junit.version}", Ecosystem::Jvm),
            ("1.${minor}", Ecosystem::Jvm),
            ("1..2", Ecosystem::Jvm),
            ("1.0@aar", Ecosystem::Jvm),
            ("4.*", Ecosystem::CSharp),
            ("4.8-*", Ecosystem::CSharp),
            ("[4.8,5.0)", Ecosystem::CSharp),
            ("[4.8,)", Ecosystem::CSharp),
            ("(4.8)", Ecosystem::CSharp),
            ("$(RoslynVersion)", Ecosystem::CSharp),
            ("1.2.3.x", Ecosystem::CSharp),
            ("1.2.3.4.5", Ecosystem::CSharp),
            ("4.8-", Ecosystem::CSharp),
            // A partial version is a range in these.
            ("1.2", Ecosystem::Npm),
            ("=1.2", Ecosystem::Rust),
            ("1.0.*", Ecosystem::Php),
            // A branch moves, so naming one is not naming a release.
            ("1.0-dev", Ecosystem::Php),
            ("1.0.0-dev", Ecosystem::Php),
            ("=1.0.0-dev", Ecosystem::Php),
            ("1.0.x-dev", Ecosystem::Php),
            ("1.0 || 2.0", Ecosystem::Php),
            ("==1.0.*", Ecosystem::Python),
            ("", Ecosystem::Jvm),
        ] {
            assert_eq!(
                exact_declared_version(constraint, ecosystem),
                None,
                "{constraint:?} ({ecosystem:?})"
            );
        }
    }

    /// The reported version has to exist on the registry, so it is a slice of what
    /// the manifest wrote. Every row here is one the translation *rewrites*, which
    /// is what makes returning the translated string a live hazard rather than a
    /// theoretical one.
    ///
    /// The rewrites here are all *lossy* ones the guard permits — a Maven build
    /// variant, a Maven release alias, a PEP 440 local segment — never a padding of
    /// partial precision. Padding is how the translation used to differ, and those
    /// inputs are `None` now, so a witness that padded would prove the rule on a
    /// case the rule rejects.
    #[test]
    fn reports_the_declared_spelling_and_never_the_translation() {
        for (constraint, ecosystem) in [
            // Maven reads a release alias as contributing nothing, so this
            // translates to a bare `=1.0.0` the repository does not publish.
            ("1.0.0-RELEASE", Ecosystem::Jvm),
            // pub's build metadata is part of the published version, and the
            // translation drops it because a comparator cannot carry it.
            ("1.2.3+4", Ecosystem::Dart),
        ] {
            let pin = exact_pin(constraint, ecosystem).expect("a pin");
            assert!(
                constraint.contains(pin),
                "{pin:?} must be a slice of {constraint:?}"
            );
            assert_ne!(
                pin,
                to_semver_constraint(constraint, ecosystem).trim_start_matches('='),
                "{constraint:?} must not be reported in its translated form"
            );
        }
    }

    /// Whatever comes back is a version, not the empty string and not a fragment
    /// of the range it was cut out of — the invariant every caller relies on when
    /// it puts the result straight into a graph node.
    #[test]
    fn a_reported_pin_is_always_a_usable_version() {
        let probes = [
            "",
            " ",
            "=",
            "==",
            "===",
            "[]",
            "[,]",
            "[1.0,2.0]",
            "[1.0],[2.0]",
            "(,1.0],[1.2,)",
            ">=1",
            "1.x",
            "*",
            "+",
            "1.+",
            "latest",
            "^",
            "~>",
            "$(Prop)",
            "==1.0.*",
            "=1.2.3.4",
            "git+https://example.com/x#v1.2.3",
            "workspace:^1.0.0",
            "1.2.3 || 2.0.0",
            "=1.2.3, =1.2.3",
        ];
        for ecosystem in [
            Ecosystem::Rust,
            Ecosystem::Go,
            Ecosystem::Npm,
            Ecosystem::Php,
            Ecosystem::Dart,
            Ecosystem::CSharp,
            Ecosystem::Elixir,
            Ecosystem::Jvm,
        ] {
            for probe in probes {
                let Some(pin) = exact_pin(probe, ecosystem) else {
                    continue;
                };
                assert!(!pin.is_empty(), "{probe:?} ({ecosystem:?})");
                // Parsed exactly as written — the trip every consumer of a
                // `Node::version` makes. Normalizing here would test a string
                // nothing downstream ever builds.
                assert!(
                    Version::parse(pin).is_ok(),
                    "{probe:?} ({ecosystem:?}) yielded {pin:?}"
                );
            }
        }
    }
}
