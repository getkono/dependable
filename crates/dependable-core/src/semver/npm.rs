//! npm's range grammar, as the `semver` package npm itself uses reads it.
//!
//! Every form reduces to a union of comparator sets, which is what makes `^`, `~`,
//! x-ranges, hyphen ranges and `||` one thing to test a version against.

use std::cmp::Ordering;

use ::semver::{Prerelease, Version};

/// A parsed npm range: a version is in it when it satisfies every comparator of any set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Range(Vec<Vec<Comparator>>);

#[derive(Debug, Clone, PartialEq, Eq)]
struct Comparator {
    op: Op,
    version: Version,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Less,
    LessEq,
    Greater,
    GreaterEq,
    Equal,
}

/// A version with parts left out or written `x`. What follows a missing part is missing.
struct Partial {
    major: Option<u64>,
    minor: Option<u64>,
    patch: Option<u64>,
    pre: Prerelease,
}

impl Range {
    /// Parse a range, or `None` when it is not one: a dist-tag, or malformed.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        text.split("||").map(set).collect::<Option<_>>().map(Self)
    }

    /// Whether `version` is in the range. A pre-release is only where a comparator names
    /// a pre-release of the same `major.minor.patch`.
    #[must_use]
    pub fn contains(&self, version: &Version) -> bool {
        self.0.iter().any(|set| {
            set.iter().all(|c| c.matches(version))
                && (version.pre.is_empty()
                    || set.iter().any(|c| {
                        !c.version.pre.is_empty()
                            && (c.version.major, c.version.minor, c.version.patch)
                                == (version.major, version.minor, version.patch)
                    }))
        })
    }
}

impl Comparator {
    fn matches(&self, version: &Version) -> bool {
        let order = version.cmp_precedence(&self.version);
        match self.op {
            Op::Less => order == Ordering::Less,
            Op::LessEq => order != Ordering::Greater,
            Op::Greater => order == Ordering::Greater,
            Op::GreaterEq => order != Ordering::Less,
            Op::Equal => order == Ordering::Equal,
        }
    }
}

fn at(op: Op, major: u64, minor: u64, patch: u64, pre: Prerelease) -> Comparator {
    let mut version = Version::new(major, minor, patch);
    version.pre = pre;
    Comparator { op, version }
}

/// `<major.minor.patch-0`: below that release and every pre-release of it.
fn below(major: u64, minor: u64, patch: u64) -> Comparator {
    let lowest = Prerelease::new("0").unwrap_or(Prerelease::EMPTY);
    at(Op::Less, major, minor, patch, lowest)
}

fn from(p: &Partial) -> Comparator {
    let or_zero = |part: Option<u64>| part.unwrap_or(0);
    at(
        Op::GreaterEq,
        or_zero(p.major),
        or_zero(p.minor),
        or_zero(p.patch),
        p.pre.clone(),
    )
}

/// One branch of a union.
fn set(text: &str) -> Option<Vec<Comparator>> {
    let words: Vec<&str> = text.split_whitespace().collect();
    if let [low, "-", high] = words.as_slice() {
        // npm puts an operator in front of these, and then has two.
        let doubled = |text: &str, whole: bool| whole && text.starts_with('=');
        let (from, to) = (partial(low)?, partial(high)?);
        if doubled(low, from.patch.is_some())
            || doubled(high, to.patch.is_some() && to.pre.is_empty())
        {
            return None;
        }
        return hyphen(&from, &to);
    }
    let mut out = Vec::new();
    let mut held = String::new();
    for word in words {
        held.push_str(word);
        // `>= 1.2.3` is one comparator in two words.
        if word.ends_with(['<', '>', '=', '~', '^']) {
            continue;
        }
        out.extend(comparator(&held)?);
        held.clear();
    }
    held.is_empty().then_some(out)
}

fn hyphen(low: &Partial, high: &Partial) -> Option<Vec<Comparator>> {
    let mut out = Vec::new();
    if low.major.is_some() {
        out.push(from(low));
    }
    match (high.major, high.minor, high.patch) {
        (None, ..) => {}
        (Some(major), None, _) => out.push(below(major.checked_add(1)?, 0, 0)),
        (Some(major), Some(minor), None) => out.push(below(major, minor.checked_add(1)?, 0)),
        (Some(major), Some(minor), Some(patch)) => {
            out.push(at(Op::LessEq, major, minor, patch, high.pre.clone()));
        }
    }
    Some(out)
}

fn comparator(text: &str) -> Option<Vec<Comparator>> {
    let ops = ["<=", ">=", "~>", "<", ">", "=", "~", "^"];
    let op = ops.iter().find(|op| text.starts_with(**op)).copied();
    let rest = &text[op.map_or(0, str::len)..];
    let p = partial(rest)?;
    // `==1.2.3` is not npm's, though `==1.2` is.
    let compares = op.is_some_and(|op| !matches!(op, "^" | "~" | "~>"));
    if compares && p.patch.is_some() && rest.starts_with('=') {
        return None;
    }
    let Some(major) = p.major else {
        // `<*` and `>*` admit nothing; every other spelling of it admits everything.
        return Some(match op {
            Some("<" | ">") => vec![below(0, 0, 0)],
            _ => Vec::new(),
        });
    };
    let next_major = || Some(below(major.checked_add(1)?, 0, 0));
    let next_minor = |minor: u64| Some(below(major, minor.checked_add(1)?, 0));
    // What `1`, `1.2` and `~1.2.3` leave open.
    let open = || p.minor.map_or_else(next_major, next_minor);
    Some(match op {
        Some("^") => {
            let upper = match (major, p.minor, p.patch) {
                (0, Some(0), Some(patch)) => below(0, 0, patch.checked_add(1)?),
                (0, Some(minor), _) => next_minor(minor)?,
                _ => next_major()?,
            };
            vec![from(&p), upper]
        }
        Some("~" | "~>") => vec![from(&p), open()?],
        _ if p.patch.is_none() => match op {
            // Past everything `1.2` stands for.
            Some(">") => {
                let mut next = open()?;
                next.op = Op::GreaterEq;
                next.version.pre = Prerelease::EMPTY;
                vec![next]
            }
            Some("<=") => vec![open()?],
            Some("<") => vec![below(major, p.minor.unwrap_or(0), 0)],
            Some(">=") => vec![from(&p)],
            _ => vec![from(&p), open()?],
        },
        _ => {
            let mut exact = from(&p);
            exact.op = match op {
                Some("<") => Op::Less,
                Some("<=") => Op::LessEq,
                Some(">") => Op::Greater,
                Some(">=") => Op::GreaterEq,
                _ => Op::Equal,
            };
            vec![exact]
        }
    })
}

fn partial(text: &str) -> Option<Partial> {
    let text = text.trim_start_matches(['v', '=']);
    let text = text.split_once('+').map_or(text, |(core, _)| core);
    let (core, pre) = match text.split_once('-') {
        Some((core, pre)) => (core, Some(pre)),
        None => (text, None),
    };
    let mut parts = Vec::new();
    if core.is_empty() {
        // Nothing at all is `*`, and a pre-release of nothing is a stray hyphen.
        if pre.is_some() {
            return None;
        }
    } else {
        for part in core.split('.') {
            parts.push(match part {
                "x" | "X" | "*" => None,
                digits if digits.bytes().all(|b| b.is_ascii_digit()) => {
                    // `01` is not a number here, as it is not in a version.
                    if digits.len() > 1 && digits.starts_with('0') {
                        return None;
                    }
                    Some(digits.parse().ok()?)
                }
                _ => return None,
            });
        }
    }
    if parts.len() > 3 {
        return None;
    }
    let mut parts = parts.into_iter();
    let major = parts.next().flatten();
    let minor = major.and(parts.next().flatten());
    let patch = minor.and(parts.next().flatten());
    let pre = match pre {
        // A pre-release of a version with parts missing says nothing.
        Some(pre) if patch.is_some() => Prerelease::new(pre).ok()?,
        _ => Prerelease::EMPTY,
    };
    Some(Partial {
        major,
        minor,
        patch,
        pre,
    })
}
