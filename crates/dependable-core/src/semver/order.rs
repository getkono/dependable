//! Which of two versions comes first, for matching a version against an advisory.

use std::cmp::Ordering;
use std::str::FromStr;

use ::semver::Version;

use crate::ecosystem::Ecosystem;

/// Whether [`compare_versions`] knows this ecosystem's order.
///
/// Maven, NuGet and Composer each have an order of their own that nothing here
/// implements.
#[must_use]
pub fn has_version_order(ecosystem: Ecosystem) -> bool {
    !matches!(
        ecosystem,
        Ecosystem::Jvm | Ecosystem::CSharp | Ecosystem::Php
    )
}

/// Compare two versions the way `ecosystem` orders them, or `None` when either is not a
/// version it recognizes.
///
/// Build metadata is ignored, and so is a Python local version (`2.0+cu118`): it names a
/// rebuild of the same release, which is what an advisory describes.
#[must_use]
pub fn compare_versions(ecosystem: Ecosystem, a: &str, b: &str) -> Option<Ordering> {
    if !has_version_order(ecosystem) {
        return None;
    }
    if ecosystem == Ecosystem::Python {
        let parse = |text: &str| {
            pep440_rs::Version::from_str(text.trim())
                .ok()
                .map(pep440_rs::Version::without_local)
        };
        return Some(parse(a)?.cmp(&parse(b)?));
    }
    Some(lenient(a)?.cmp_precedence(&lenient(b)?))
}

/// SemVer, allowing what advisories and Go tags add to it: a leading `v`, and a missing
/// minor or patch number.
fn lenient(text: &str) -> Option<Version> {
    let text = text.trim();
    let text = text.strip_prefix('v').unwrap_or(text);
    if let Ok(version) = Version::parse(text) {
        return Some(version);
    }
    let end = text.find(['-', '+']).unwrap_or(text.len());
    let (core, rest) = text.split_at(end);
    let padded = match core.split('.').count() {
        1 => format!("{core}.0.0{rest}"),
        2 => format!("{core}.0{rest}"),
        _ => return None,
    };
    Version::parse(&padded).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_sort_the_way_their_ecosystem_sorts_them() {
        let ascending: &[(Ecosystem, &[&str])] = &[
            (
                Ecosystem::Npm,
                &[
                    "0",
                    "0.0.0",
                    "1.0.0-alpha.9",
                    "1.0.0-alpha.10",
                    "1.0.0-rc",
                    "1",
                    "1.0.1",
                ],
            ),
            (
                Ecosystem::Go,
                &["1.16.0-0", "v1.16.0", "1.16.1", "v2.0.0+incompatible"],
            ),
            (
                Ecosystem::Go,
                &[
                    "v0.0.0-20190101000000-aaaaaaaaaaaa",
                    "v0.0.0-20200101000000-aaaaaaaaaaaa",
                    "0.0.1",
                ],
            ),
            (
                Ecosystem::Python,
                &[
                    "0",
                    "1.0.dev1",
                    "1.0a1",
                    "1.0b2",
                    "1.0rc1",
                    "1.0",
                    "1.0.post1",
                    "1.0.1",
                    "1.10",
                    "1!0.1",
                ],
            ),
        ];
        for (ecosystem, versions) in ascending {
            for (i, a) in versions.iter().enumerate() {
                for (j, b) in versions.iter().enumerate() {
                    let expected = match (*a, *b) {
                        ("0", "0.0.0") | ("0.0.0", "0") => Ordering::Equal,
                        _ => i.cmp(&j),
                    };
                    assert_eq!(
                        compare_versions(*ecosystem, a, b),
                        Some(expected),
                        "{a} {b}"
                    );
                }
            }
        }
    }

    #[test]
    fn rebuilds_of_one_release_are_equal() {
        for (ecosystem, a, b) in [
            (Ecosystem::Python, "2.0.0+cu118", "2.0"),
            (Ecosystem::Rust, "2.1.1+zstd.1.5.7", "2.1.1"),
        ] {
            assert_eq!(compare_versions(ecosystem, a, b), Some(Ordering::Equal));
        }
    }

    #[test]
    fn what_is_not_a_version_is_not_compared() {
        assert_eq!(compare_versions(Ecosystem::Npm, "1.2.3.4", "1.0.0"), None);
        assert_eq!(compare_versions(Ecosystem::Python, "2004d", "1.0"), None);
        assert_eq!(compare_versions(Ecosystem::Jvm, "1.0", "1.0"), None);
    }
}
