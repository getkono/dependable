//! Python version constraints: PEP 440, and what Poetry and pixi add to it.

use std::str::FromStr;

use pep440_rs::{Operator, Version, VersionSpecifier, VersionSpecifiers};

/// A parsed constraint: a version is in it when any branch admits it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Constraint(Vec<VersionSpecifiers>);

impl Constraint {
    /// Parse a constraint, or `None` when it is not one.
    ///
    /// Everything is rewritten as PEP 440 specifiers: Poetry's `^1.2` and `~1.2`, its
    /// bare version (exactly that release), pixi's fuzzy `=1.2`, unions with `||`, and
    /// clauses separated by spaces.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.split(';').next().unwrap_or(text).trim();
        let text = text
            .strip_prefix('(')
            .and_then(|inner| inner.strip_suffix(')'))
            .unwrap_or(text);
        let mut branches = Vec::new();
        for branch in text.split('|').map(str::trim) {
            if branch.is_empty() && text.contains('|') {
                continue;
            }
            let mut out = Vec::new();
            for clause in clauses(branch)? {
                if let Some(specifiers) = specifier(clause.0, clause.1)? {
                    out.push(specifiers);
                }
            }
            branches.push(VersionSpecifiers::from_str(&out.join(",")).ok()?);
        }
        Some(Self(branches))
    }

    /// Whether `version` satisfies the constraint. This is only the comparison: PEP 440
    /// also asks an installer to prefer releases to pre-releases, which is a choice
    /// among candidates.
    #[must_use]
    pub fn contains(&self, version: &Version) -> bool {
        self.0
            .iter()
            .any(|branch| branch.iter().all(|clause| admits(clause, version)))
    }

    /// Whether it names a pre-release, which is how a project opts in to them.
    #[must_use]
    pub fn names_prerelease(&self) -> bool {
        self.0
            .iter()
            .flat_map(|branch| branch.iter())
            .any(|specifier| specifier.version().any_prerelease())
    }

    /// The lowest version it names as a minimum: for `requires-python`, the oldest
    /// Python the project supports.
    #[must_use]
    pub fn minimum(&self) -> Option<&Version> {
        self.0
            .iter()
            .filter_map(|branch| {
                branch
                    .iter()
                    .filter(|s| {
                        matches!(
                            s.operator(),
                            Operator::GreaterThanEqual
                                | Operator::GreaterThan
                                | Operator::TildeEqual
                                | Operator::Equal
                                | Operator::EqualStar
                        )
                    })
                    .map(|s| s.version())
                    .max()
            })
            .min()
    }
}

/// Whether one clause admits `version`, as Python's `packaging` decides it.
fn admits(clause: &VersionSpecifier, version: &Version) -> bool {
    let named = clause.version();
    match clause.operator() {
        // `<1.2` leaves out the pre-releases of 1.2 itself, and `<1.2rc1` does not.
        Operator::LessThan => {
            let release = version
                .clone()
                .without_local()
                .with_pre(None)
                .with_dev(None);
            let release = match version.pre() {
                Some(_) => release.with_post(None),
                None => release,
            };
            version < named
                && (named.any_prerelease() || !version.any_prerelease() || release != *named)
        }
        // `>1.2` leaves out the post-releases and local builds of 1.2 itself.
        Operator::GreaterThan => {
            let public = version.clone().without_local();
            let release = public.clone().with_post(None).with_dev(None);
            version > named
                && public != *named
                && (named.is_post() || !version.is_post() || release != *named)
        }
        // This one compares the text.
        Operator::ExactEqual => version.to_string() == named.to_string(),
        // `pep440_rs` compares only the numbers a version writes out, so `1` would be in
        // `==1.1.*`. Trailing zeros change nothing else.
        _ => {
            let mut release = version.release().to_vec();
            release.resize(release.len().max(named.release().len()), 0);
            clause.contains(&version.clone().with_release(release))
        }
    }
}

/// The one version a constraint names, as written, or `None` for a range.
#[must_use]
pub fn pinned(text: &str) -> Option<&str> {
    let text = text.trim();
    let version = text
        .strip_prefix("===")
        .or_else(|| text.strip_prefix("=="))
        .unwrap_or(text)
        .trim();
    // `Version` accepts surrounding space only, so what parses is one version.
    Version::from_str(version).ok().map(|_| version)
}

/// The first three numbers of a version, as semver's three: for counting how far apart
/// two releases are, not for deciding which is newer.
#[must_use]
pub fn numbers(text: &str) -> Option<::semver::Version> {
    let version = Version::from_str(text.trim()).ok()?;
    let release = version.release();
    let part = |i: usize| release.get(i).copied().unwrap_or(0);
    Some(::semver::Version::new(part(0), part(1), part(2)))
}

const OPERATORS: [&str; 11] = ["===", "==", "~=", "!=", ">=", "<=", "^", "~", ">", "<", "="];

/// The `(operator, version)` clauses of one branch, separated by commas or spaces.
fn clauses(branch: &str) -> Option<Vec<(&'static str, &str)>> {
    let mut out = Vec::new();
    let mut rest = branch.trim_start_matches([',', ' ', '\t']);
    while !rest.is_empty() {
        let op = OPERATORS
            .into_iter()
            .find(|op| rest.starts_with(op))
            .unwrap_or("");
        rest = rest[op.len()..].trim_start();
        let end = rest
            .find(|c: char| c == ',' || c.is_whitespace() || "<>=~^".contains(c))
            .unwrap_or(rest.len());
        // A `!` on its own ends an epoch: `1!2.0`.
        let end = rest[..end]
            .find("!")
            .filter(|at| rest[*at..].starts_with("!="))
            .unwrap_or(end);
        if end == 0 {
            return None;
        }
        out.push((op, &rest[..end]));
        rest = rest[end..].trim_start_matches(|c: char| c == ',' || c.is_whitespace());
    }
    Some(out)
}

/// One clause as PEP 440 specifiers: `Some(None)` when it admits everything.
#[expect(clippy::option_option, reason = "unreadable and unconstrained differ")]
fn specifier(op: &str, version: &str) -> Option<Option<String>> {
    if version == "*" {
        return matches!(op, "" | "=" | "==").then_some(None);
    }
    Some(Some(match op {
        "" | "==" => format!("=={version}"),
        // pixi's fuzzy match.
        "=" => format!("=={}.*", version.trim_end_matches(".*")),
        "^" | "~" => {
            let version = version.trim_end_matches(".*");
            let release = Version::from_str(version).ok()?.release().to_vec();
            // `^` may change what follows the first number that is not zero, and `~`
            // what follows the second.
            let keep = if op == "~" {
                release.len().min(2)
            } else {
                release
                    .iter()
                    .position(|n| *n != 0)
                    .map_or(release.len(), |at| at + 1)
            };
            let mut upper = release[..keep].to_vec();
            let last = upper.last_mut()?;
            *last = last.checked_add(1)?;
            let upper: Vec<String> = upper.iter().map(u64::to_string).collect();
            format!(">={version},<{}", upper.join("."))
        }
        _ => format!("{op}{version}"),
    }))
}
