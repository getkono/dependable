//! Whether an advisory record applies to a version, decided here and not by the server.
//!
//! This is the evaluation the OSV schema specifies: a version is affected when a record
//! lists it, or when it falls inside one of the record's ranges.

use std::cmp::Ordering;

use dependable_core::Ecosystem;
use dependable_core::semver::compare_versions;

use super::types::{Affected, Event, Vuln};

/// What a record says about one version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Match {
    Yes,
    No,
    /// The record is about this package, and its range could not be compared.
    Unknown,
}

/// One OSV spelling of a package name, so two spellings are not two packages.
pub(crate) fn canonical_name(ecosystem: Ecosystem, name: &str) -> String {
    match ecosystem {
        Ecosystem::Python => dependable_core::python_name(name),
        Ecosystem::Php => name.to_ascii_lowercase(),
        _ => name.to_owned(),
    }
}

/// The entries of `vuln` about this package. OSV qualifies some ecosystem names with a
/// distribution (`Debian:11`), so only the part before the colon is compared.
pub(crate) fn entries<'a>(
    vuln: &'a Vuln,
    ecosystem: Ecosystem,
    name: &str,
) -> impl Iterator<Item = &'a Affected> {
    let name = canonical_name(ecosystem, name);
    vuln.affected.iter().filter(move |entry| {
        let theirs = &entry.package;
        theirs.ecosystem.split(':').next() == Some(ecosystem.osv_name())
            && canonical_name(ecosystem, &theirs.name) == name
    })
}

/// Whether `vuln` applies to `version` of the package.
pub(crate) fn affects(vuln: &Vuln, ecosystem: Ecosystem, name: &str, version: &str) -> Match {
    if vuln.withdrawn.is_some() {
        return Match::No;
    }
    let mut about_it = false;
    let mut unknown = false;
    for entry in entries(vuln, ecosystem, name) {
        about_it = true;
        let listed = entry.versions.iter().any(|v| {
            v == version || compare_versions(ecosystem, v, version) == Some(Ordering::Equal)
        });
        if listed {
            return Match::Yes;
        }
        for range in &entry.ranges {
            // Bounded by commits, which say nothing about a version.
            if range.kind.eq_ignore_ascii_case("GIT") {
                continue;
            }
            match within(&range.events, ecosystem, version) {
                Some(true) => return Match::Yes,
                Some(false) => {}
                None => unknown = true,
            }
        }
    }
    if unknown || !about_it {
        Match::Unknown
    } else {
        Match::No
    }
}

/// Walk a range's events in version order. `None` when a bound cannot be compared.
fn within(events: &[Event], ecosystem: Ecosystem, version: &str) -> Option<bool> {
    // `None` as a bound is "0", the beginning of time.
    let mut bounds: Vec<(Option<&str>, &Event)> = Vec::new();
    for event in events {
        let bound = [&event.introduced, &event.fixed, &event.last_affected]
            .into_iter()
            .find_map(|field| field.as_deref());
        match bound {
            Some("0") => bounds.push((None, event)),
            Some(bound) => {
                compare_versions(ecosystem, bound, version)?;
                bounds.push((Some(bound), event));
            }
            // `limit`, or an event kind newer than this code.
            None => {}
        }
    }
    bounds.sort_by(|(a, _), (b, _)| match (a, b) {
        (Some(a), Some(b)) => compare_versions(ecosystem, a, b).unwrap_or(Ordering::Equal),
        _ => a.is_some().cmp(&b.is_some()),
    });
    // Every range has a start. One without says something this does not understand.
    events.iter().find(|event| event.introduced.is_some())?;
    let mut affected = false;
    for (bound, event) in bounds {
        let position = match bound {
            None => Ordering::Greater,
            Some(bound) => compare_versions(ecosystem, version, bound)?,
        };
        if event.introduced.is_some() && position.is_ge() {
            affected = true;
        } else if (event.fixed.is_some() && position.is_ge())
            || (event.last_affected.is_some() && position.is_gt())
        {
            affected = false;
        }
    }
    Some(affected)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vuln(affected: &str) -> Vuln {
        serde_json::from_str(&format!(r#"{{"id":"X","affected":[{affected}]}}"#)).unwrap()
    }

    fn ranged(events: &str) -> Vuln {
        vuln(&format!(
            r#"{{"package":{{"name":"a","ecosystem":"npm"}},"ranges":[{{"type":"SEMVER","events":{events}}}]}}"#
        ))
    }

    #[test]
    fn a_range_includes_its_start_and_excludes_its_fix() {
        let two = ranged(
            r#"[{"introduced":"0"},{"fixed":"1.0.0"},{"introduced":"2.0.0"},{"last_affected":"2.5.0"}]"#,
        );
        // Out of order means the same thing.
        let shuffled = ranged(
            r#"[{"last_affected":"2.5.0"},{"introduced":"2.0.0"},{"fixed":"1.0.0"},{"introduced":"0"}]"#,
        );
        for (version, expected) in [
            ("0.0.1", Match::Yes),
            ("1.0.0-rc.1", Match::Yes),
            ("1.0.0", Match::No),
            ("1.9.9", Match::No),
            ("2.0.0", Match::Yes),
            ("2.5.0", Match::Yes),
            ("2.5.1", Match::No),
        ] {
            for record in [&two, &shuffled] {
                assert_eq!(
                    affects(record, Ecosystem::Npm, "a", version),
                    expected,
                    "{version}"
                );
            }
        }
    }

    #[test]
    fn a_listed_version_is_affected_whatever_its_spelling() {
        let record =
            vuln(r#"{"package":{"name":"Foo_Bar","ecosystem":"PyPI"},"versions":["1.0","2004d"]}"#);
        for (version, expected) in [
            ("1.0.0", Match::Yes),
            ("2004d", Match::Yes),
            ("1.1", Match::No),
        ] {
            assert_eq!(
                affects(&record, Ecosystem::Python, "foo-bar", version),
                expected
            );
        }
    }

    #[test]
    fn a_composer_name_matches_whatever_its_case() {
        let record = vuln(
            r#"{"package":{"name":"guzzlehttp/psr7","ecosystem":"Packagist"},"versions":["1.0.0"]}"#,
        );
        let name = "GuzzleHttp/psr7";
        assert_eq!(canonical_name(Ecosystem::Php, name), "guzzlehttp/psr7");
        assert_eq!(affects(&record, Ecosystem::Php, name, "1.0.0"), Match::Yes);
    }

    #[test]
    fn what_cannot_be_compared_is_not_called_clean() {
        let odd = ranged(r#"[{"introduced":"0"},{"fixed":"not a version"}]"#);
        assert_eq!(affects(&odd, Ecosystem::Npm, "a", "1.0.0"), Match::Unknown);
        let endless = ranged(r#"[{"fixed":"2.0.0"}]"#);
        assert_eq!(
            affects(&endless, Ecosystem::Npm, "a", "1.0.0"),
            Match::Unknown
        );
        // A record filed under this name that does not mention it.
        assert_eq!(affects(&odd, Ecosystem::Npm, "b", "1.0.0"), Match::Unknown);
    }

    #[test]
    fn a_withdrawn_record_applies_to_nothing() {
        let mut record = ranged(r#"[{"introduced":"0"}]"#);
        assert_eq!(affects(&record, Ecosystem::Npm, "a", "1.0.0"), Match::Yes);
        record.withdrawn = Some("2024-01-01T00:00:00Z".into());
        assert_eq!(affects(&record, Ecosystem::Npm, "a", "1.0.0"), Match::No);
    }

    #[test]
    fn a_commit_range_says_nothing_about_versions() {
        let record = vuln(
            r#"{"package":{"name":"a","ecosystem":"npm"},"ranges":[{"type":"GIT","events":[{"introduced":"0"}]}]}"#,
        );
        assert_eq!(affects(&record, Ecosystem::Npm, "a", "1.0.0"), Match::No);
    }
}
