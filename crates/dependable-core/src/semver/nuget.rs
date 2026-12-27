//! NuGet → semver translation for C#/.NET versions and version ranges.
//!
//! NuGet versions are close to semver but allow a 4th "revision" segment
//! (`1.0.0.0`) and short forms (`1`, `1.2`); NuGet *constraints* use interval
//! notation (`[1.0,2.0)`, `[1.0]`, `(1.0,)`) and floating wildcards (`1.*`).
//! These helpers translate both into the closest `semver`/`semver::VersionReq`
//! equivalent so the generic engine can compare them. The 4th revision segment is
//! dropped (rare on the SemVer 2.0 registration feed), which is lossy only when two
//! versions differ solely in that segment.

/// Convert a NuGet version into a parseable semver string.
///
/// Normalizes the numeric core to exactly `Major.Minor.Patch` (padding short
/// forms, dropping a 4th revision segment) and preserves the `-prerelease` and
/// `+build` suffixes. Returns `None` if there is no numeric release component.
#[must_use]
pub fn nuget_to_semver(version: &str) -> Option<String> {
    let v = version.trim();
    let (rest, build) = split_once(v, '+');
    let (core, pre) = split_once(rest, '-');

    let nums: Vec<&str> = core.split('.').collect();
    let major = nums.first().copied().unwrap_or("");
    let minor = nums.get(1).copied().unwrap_or("0");
    let patch = nums.get(2).copied().unwrap_or("0");
    // Every used segment must be a non-empty run of digits.
    for seg in [major, minor, patch] {
        if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
    }

    let mut out = format!("{major}.{minor}.{patch}");
    if let Some(pre) = pre.filter(|p| !p.is_empty()) {
        out.push('-');
        out.push_str(pre);
    }
    if let Some(build) = build.filter(|b| !b.is_empty()) {
        out.push('+');
        out.push_str(build);
    }
    Some(out)
}

/// Convert a NuGet version range into a `semver::VersionReq`-compatible string.
///
/// Handles interval notation (`[1.0,2.0)`, `[1.0]`, `(1.0,)`, `(,2.0]`), floating
/// wildcards (`*`, `1.*`, `1.0.*`), and a bare version (`13.0.1`, `1.0`).
///
/// A bare version is read as **exact** (`13.0.1` → `=13.0.1`, `1.0` → `=1.0.0`), as
/// Maven's and Hex's are. NuGet *resolves* it as an inclusive minimum, but restore
/// then picks the lowest release at or above it, so the version a project actually
/// builds with is the one written. Reading it as an open `>=` bound instead would let
/// every later release satisfy it and report every such reference as up to date
/// whatever the registry publishes. A partial version is padded and read the same
/// way, since `1.0` restores `1.0.0` exactly as `1.0.0` does.
///
/// Anything else returns the **empty string**, the signal
/// [`try_to_semver_constraint`](crate::semver::try_to_semver_constraint) reads as a
/// failed translation. A wildcard shape this does not recognise used to widen to `"*"`,
/// which matches every version and so reports the newest release as satisfying a
/// constraint nobody read — a confident `up to date` is the worst available answer for a
/// constraint that was never understood.
#[must_use]
pub fn nuget_constraint_to_semver(constraint: &str) -> String {
    let c = constraint.trim();
    if c.is_empty() {
        return String::new();
    }
    if c.contains('*') {
        return floating_range(c).unwrap_or_default();
    }
    if c.starts_with('[') || c.starts_with('(') {
        return interval_range(c).unwrap_or_default();
    }
    // A bare version is read as exact: it is the release restore resolves to.
    nuget_to_semver(c).map_or_else(String::new, |v| format!("={v}"))
}

/// Parse an interval such as `[1.0,2.0)` / `[1.0]` / `(1.0,)` / `(,2.0]`.
fn interval_range(c: &str) -> Option<String> {
    let open_incl = c.starts_with('[');
    let close_incl = c.ends_with(']');
    if !(c.ends_with(']') || c.ends_with(')')) {
        return None;
    }
    let inner = &c[1..c.len() - 1];
    match inner.split_once(',') {
        Some((lo, hi)) => {
            let mut clauses = Vec::new();
            let lo = lo.trim();
            let hi = hi.trim();
            if !lo.is_empty() {
                let v = nuget_to_semver(lo)?;
                clauses.push(format!("{}{v}", if open_incl { ">=" } else { ">" }));
            }
            if !hi.is_empty() {
                let v = nuget_to_semver(hi)?;
                clauses.push(format!("{}{v}", if close_incl { "<=" } else { "<" }));
            }
            if clauses.is_empty() {
                return Some("*".to_string());
            }
            Some(clauses.join(", "))
        }
        // No comma: an exact version, e.g. `[1.0]` → `=1.0.0`.
        None => nuget_to_semver(inner.trim()).map(|v| format!("={v}")),
    }
}

/// Expand a floating wildcard: `*` → any, `1.*` → `>=1.0.0, <2.0.0`,
/// `1.0.*` → `>=1.0.0, <1.1.0`.
fn floating_range(c: &str) -> Option<String> {
    if c == "*" {
        return Some("*".to_string());
    }
    let prefix = c.strip_suffix(".*")?;
    let nums: Vec<u64> = prefix
        .split('.')
        .map(|s| s.parse().ok())
        .collect::<Option<_>>()?;
    if nums.is_empty() {
        return None;
    }
    let lower = pad_to_semver(&nums);
    let upper = bump_last(&nums)?;
    Some(format!(">={lower}, <{upper}"))
}

/// What [`nuget_to_semver`] threw away, as a comparison key.
///
/// The translation drops the 4th and later revision segments, so `8.0.32` and
/// `8.0.32.1` — both published `MySql.Data` releases — translate alike and compare
/// equal. Which of them is the newer is decided by exactly what was dropped, and
/// this is it: `8.0.32.1` outranks `8.0.32`, which has no revision segment at all.
///
/// A caller that has to name one published artifact out of a group translating
/// alike orders them by this rather than by their position in a list. NuGet's
/// registration pages arrive in whatever order their fetches complete, so the
/// position carries no information — and `AWSSDK.Core`'s `4.0.7` group straddles a
/// page boundary, which is a stale revision reported as newest whenever the later
/// page lands first.
#[must_use]
pub fn discarded_precision(version: &str) -> Vec<u64> {
    let v = version.trim();
    let core = v.split(['-', '+']).next().unwrap_or(v);
    core.split('.')
        .skip(3)
        .map(|segment| segment.parse().unwrap_or(0))
        .collect()
}

/// Whether `version` has the shape of a NuGet version: one to four numbers, then an
/// optional pre-release and build suffix. [`nuget_to_semver`] ignores what follows the
/// third number.
#[must_use]
pub(crate) fn is_version(version: &str) -> bool {
    let core = version.split(['-', '+']).next().unwrap_or(version);
    core.split('.').count() <= 4
        && core
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
        && !version.ends_with(['-', '+'])
}

/// Whether two spellings name one NuGet release: `4.8`, `4.8.0` and `4.8.0.0` do, and
/// `4.8.0.1` is another. Case and build metadata make no difference, as in NuGet.
///
/// `false` when either cannot be read.
#[must_use]
pub fn same_version(a: &str, b: &str) -> bool {
    let key = |version: &str| {
        if !is_version(version.trim()) {
            return None;
        }
        let semver = nuget_to_semver(&version.to_ascii_lowercase())?;
        let parsed = ::semver::Version::parse(&semver).ok()?;
        // At most the fourth number, where leaving it out means zero.
        let revision = discarded_precision(version).first().copied().unwrap_or(0);
        Some((
            parsed.major,
            parsed.minor,
            parsed.patch,
            revision,
            parsed.pre,
        ))
    };
    key(a).is_some_and(|a| key(b) == Some(a))
}

/// Split on the first occurrence of `sep`, returning the head and an optional tail.
fn split_once(s: &str, sep: char) -> (&str, Option<&str>) {
    match s.split_once(sep) {
        Some((head, tail)) => (head, Some(tail)),
        None => (s, None),
    }
}

/// Render version numbers as an `X.Y.Z` semver string (padding with zeros).
fn pad_to_semver(nums: &[u64]) -> String {
    let major = nums.first().copied().unwrap_or(0);
    let minor = nums.get(1).copied().unwrap_or(0);
    let patch = nums.get(2).copied().unwrap_or(0);
    format!("{major}.{minor}.{patch}")
}

/// Bump the last given segment by one and zero the rest (`[1]` → `2.0.0`;
/// `[1,0]` → `1.1.0`). `None` when there is no next number.
fn bump_last(nums: &[u64]) -> Option<String> {
    let (last, head) = nums.split_last()?;
    let mut out: Vec<u64> = head.to_vec();
    out.push(last.checked_add(1)?);
    Some(pad_to_semver(&out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_versions() {
        assert_eq!(nuget_to_semver("1.2.3").as_deref(), Some("1.2.3"));
        assert_eq!(nuget_to_semver("1.2").as_deref(), Some("1.2.0"));
        assert_eq!(nuget_to_semver("1").as_deref(), Some("1.0.0"));
        assert_eq!(nuget_to_semver("1.0.0.4").as_deref(), Some("1.0.0")); // revision dropped
        assert_eq!(
            nuget_to_semver("13.0.1-beta1").as_deref(),
            Some("13.0.1-beta1")
        );
        assert_eq!(nuget_to_semver("$(Version)"), None);
    }

    /// A revision segment is the whole difference between naming the newest
    /// published `MySql.Data` and naming a superseded one, and the translation drops
    /// it — so the group it collapses needs an order that does not come from a list
    /// position.
    #[test]
    fn a_dropped_revision_still_ranks_two_versions_that_translate_alike() {
        assert_eq!(nuget_to_semver("8.0.32").as_deref(), Some("8.0.32"));
        assert_eq!(nuget_to_semver("8.0.32.1").as_deref(), Some("8.0.32"));
        assert!(discarded_precision("8.0.32") < discarded_precision("8.0.32.1"));
        assert!(discarded_precision("4.0.7.1") < discarded_precision("4.0.7.2"));
        assert!(discarded_precision("4.0.7.9") < discarded_precision("4.0.7.10"));
        assert_eq!(discarded_precision("8.0.32"), discarded_precision("8.0.32"));
        // A pre-release or build suffix is kept by the translation, so it is not
        // part of what this ranks.
        assert_eq!(
            discarded_precision("1.0.0.4-beta1"),
            discarded_precision("1.0.0.4")
        );
    }

    #[test]
    fn a_wildcard_after_the_largest_number_is_not_translated() {
        for constraint in ["18446744073709551615.*", "1.18446744073709551615.*"] {
            assert_eq!(nuget_constraint_to_semver(constraint), "", "{constraint}");
        }
    }

    #[test]
    fn one_release_has_several_spellings() {
        for (a, b, same) in [
            ("4.8", "4.8.0", true),
            ("4", "4.0.0.0", true),
            ("4.8.0-RC1", "4.8-rc1", true),
            ("4.8.0+abc", "4.8.0", true),
            ("4.8.0.1", "4.8.0", false),
            ("4.8.0.1", "4.8.0.2", false),
            ("4.8.0-rc1", "4.8.0", false),
            ("4.8", "4.8.1", false),
            ("$(V)", "$(V)", false),
        ] {
            assert_eq!(same_version(a, b), same, "{a} {b}");
            assert_eq!(same_version(b, a), same, "{b} {a}");
        }
    }

    #[test]
    fn converts_interval_ranges() {
        assert_eq!(nuget_constraint_to_semver("[1.0,2.0)"), ">=1.0.0, <2.0.0");
        assert_eq!(nuget_constraint_to_semver("(1.0,2.0]"), ">1.0.0, <=2.0.0");
        assert_eq!(nuget_constraint_to_semver("[1.0]"), "=1.0.0");
        assert_eq!(nuget_constraint_to_semver("[1.0,)"), ">=1.0.0");
        assert_eq!(nuget_constraint_to_semver("(,2.0]"), "<=2.0.0");
    }

    #[test]
    fn converts_bare_and_floating() {
        // Bare version → exact, partial forms padded (#113).
        assert_eq!(nuget_constraint_to_semver("13.0.1"), "=13.0.1");
        assert_eq!(nuget_constraint_to_semver("1.0"), "=1.0.0");
        assert_eq!(nuget_constraint_to_semver("1"), "=1.0.0");
        assert_eq!(nuget_constraint_to_semver("1.0.0.4"), "=1.0.0");
        assert_eq!(nuget_constraint_to_semver("*"), "*");
        assert_eq!(nuget_constraint_to_semver("1.*"), ">=1.0.0, <2.0.0");
        assert_eq!(nuget_constraint_to_semver("1.2.*"), ">=1.2.0, <1.3.0");
    }
}
