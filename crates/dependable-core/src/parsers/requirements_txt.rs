//! Parser for Python requirements files (`requirements.txt`, `*.in`), as pip reads them.
//!
//! A line that is not a requirement or an option pip has is an error. Requirements that
//! do not come from the index are kept, marked with where they do come from.

use super::Parser;
use crate::error::ParseError;
use crate::item::{DependencyKind, Item, PackageSource};
use crate::manifest::{ManifestKind, ParsedManifest};

/// Parses `requirements.txt`.
pub struct RequirementsTxtParser;

/// Options that take a value and do not change which packages are installed, or from
/// where. `--extra-index-url` is among them because PyPI is still asked.
const VALUED: &[&str] = &[
    "--extra-index-url",
    "--find-links",
    "-f",
    "--trusted-host",
    "--no-binary",
    "--only-binary",
    "--use-feature",
    "--exclude-newer",
    "--uploaded-prior-to",
];
/// The same, for options that stand alone.
const FLAGS: &[&str] = &["--pre", "--prefer-binary", "--require-hashes"];

impl Parser for RequirementsTxtParser {
    fn parse(&self, content: &str) -> Result<ParsedManifest, ParseError> {
        let mut parsed = ParsedManifest::new(ManifestKind::RequirementsTxt, Vec::new());
        let mut index = None;
        for (number, line) in logical_lines(content) {
            let bad = || {
                ParseError::Structural(format!(
                    "line {}: `{}` is not a requirement",
                    number + 1,
                    line.trim()
                ))
            };
            let start = line.len() - line.trim_start().len();
            let body = &line[start..find_comment(&line).unwrap_or(line.len())];
            if body.trim().is_empty() {
                continue;
            }
            if body.starts_with('-') {
                option(body.trim(), &mut parsed, &mut index).ok_or_else(bad)?;
                continue;
            }
            // `--hash` and the rest of a requirement's own options follow it.
            let end = [" --", "\t--"].iter().filter_map(|o| body.find(o)).min();
            let body = body[..end.unwrap_or(body.len())].trim_end();
            let found = match parse_pep508_spec(body) {
                Some(found) if found.source != PackageSource::Local || !is_path(body) => found,
                _ => bare(body).ok_or_else(bad)?,
            };
            // Only a requirement on one line has a place to point at.
            let whole = content.lines().nth(number).is_some_and(|raw| {
                raw.trim_start_matches('\u{feff}').get(..start + body.len())
                    == line.get(..start + body.len())
            });
            let bom = if number == 0 && content.starts_with('\u{feff}') {
                3
            } else {
                0
            };
            parsed
                .items
                .push(found.item(number, bom + start, whole, DependencyKind::Normal));
        }
        for item in &mut parsed.items {
            if item.source == PackageSource::Registry {
                item.registry.clone_from(&index);
            }
        }
        Ok(parsed)
    }
}

/// Lines with their number, a trailing `\` joining each to the next, as pip joins them:
/// a comment line inside is dropped.
fn logical_lines(content: &str) -> Vec<(usize, String)> {
    let content = content.strip_prefix('\u{feff}').unwrap_or(content);
    let mut out: Vec<(usize, String)> = Vec::new();
    let mut joined = false;
    for (number, line) in content.lines().enumerate() {
        let comment = line.trim_start().starts_with('#');
        let (text, continues) = match line.strip_suffix('\\') {
            Some(text) if !comment => (text, true),
            _ => (line, false),
        };
        match out.last_mut().filter(|_| joined) {
            Some((_, held)) if !comment => {
                held.push_str(text);
            }
            Some(_) => {}
            None => out.push((number, text.to_owned())),
        }
        joined = continues;
    }
    out
}

/// Read one option line. `None` when pip has no such option.
fn option(line: &str, parsed: &mut ParsedManifest, index: &mut Option<String>) -> Option<()> {
    let end = line.find([' ', '\t', '=']).unwrap_or(line.len());
    let (mut name, mut value) = (
        &line[..end],
        line[end..].trim_start_matches([' ', '\t', '=']),
    );
    // `-rbase.txt`
    if !name.starts_with("--") && name.len() > 2 {
        (name, value) = (line.get(..2)?, line.get(2..)?);
    }
    let value = value.trim().trim_matches(['"', '\'']);
    match name {
        "-r" | "--requirement" => parsed.includes.push(value.to_owned()),
        "-c" | "--constraint" => parsed.constraints.push(value.to_owned()),
        "-i" | "--index-url" | "--pypi-url" => *index = private_index(value),
        "--no-index" => *index = Some("a local directory".to_owned()),
        "-e" | "--editable" => parsed.items.extend(editable(value)),
        _ if VALUED.contains(&name) => {}
        _ if FLAGS.contains(&name) && value.is_empty() => {}
        _ => return None,
    }
    Some(())
}

/// `url` when it is an index other than PyPI's own, without any credential in it.
pub(crate) fn private_index(url: &str) -> Option<String> {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let authority = rest.split('/').next().unwrap_or_default();
    let host = authority.rsplit('@').next().unwrap_or_default();
    (!matches!(host, "pypi.org" | "pypi.python.org")).then(|| host.to_owned())
}

/// Whether a requirement line names a file or directory instead of a package.
fn is_path(body: &str) -> bool {
    !body.contains("://")
        && !body.contains(" @ ")
        && (body.starts_with(['.', '/', '~'])
            || body.contains(['/', '\\'])
            || [".whl", ".zip", ".tar.gz"]
                .iter()
                .any(|e| body.ends_with(e)))
}

/// A line that is only a path or a URL.
fn bare(body: &str) -> Option<Requirement<'_>> {
    let target = body.split(" ;").next().unwrap_or(body).trim();
    let source = url_source(target);
    if source == PackageSource::Local && !is_path(target) && !target.starts_with("file:") {
        return None;
    }
    Some(Requirement {
        name: url_name(target),
        constraint: "",
        offset: 0,
        source,
    })
}

/// Where code at `url` comes from.
pub(crate) fn url_source(url: &str) -> PackageSource {
    let scheme = url.split_once("://").map(|(scheme, _)| scheme);
    match scheme {
        None | Some("file") => PackageSource::Local,
        Some(scheme) if scheme.contains('+') || scheme == "git" => PackageSource::Git,
        Some(_) => PackageSource::Unidentified,
    }
}

/// What to call a dependency given as a URL: its `#egg=`, or its last part.
fn url_name(url: &str) -> String {
    let (url, fragment) = url.split_once('#').unwrap_or((url, ""));
    if let Some(egg) = fragment.split('&').find_map(|f| f.strip_prefix("egg=")) {
        return egg.split('[').next().unwrap_or(egg).to_owned();
    }
    let last = url.trim_end_matches('/').rsplit('/').next();
    last.unwrap_or(url).to_owned()
}

/// The dependency `--editable value` installs. `None` when `value` is a directory: this
/// project, or one beside it.
pub(crate) fn editable(value: &str) -> Option<Item> {
    let source = url_source(value);
    let name = url_name(value);
    let requirement = Requirement {
        name,
        constraint: "",
        offset: 0,
        source,
    };
    (source != PackageSource::Local).then(|| requirement.item(0, 0, false, DependencyKind::Normal))
}

/// Find the byte index of a line comment (`#` at start or after whitespace).
fn find_comment(line: &str) -> Option<usize> {
    let bytes = line.as_bytes();
    bytes.iter().enumerate().find_map(|(i, &b)| {
        (b == b'#' && (i == 0 || bytes[i - 1].is_ascii_whitespace())).then_some(i)
    })
}

/// One PEP 508 requirement.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Requirement<'a> {
    pub(crate) name: String,
    /// The version constraint as written, without parentheses or marker.
    pub(crate) constraint: &'a str,
    /// Where in the text the constraint starts.
    pub(crate) offset: usize,
    /// Local, git or unidentified for the `name @ URL` form.
    pub(crate) source: PackageSource,
}

impl Requirement<'_> {
    /// The dependency, for text at byte `column` of `line`. A span that is not `exact`
    /// is left empty, so nothing rewrites it.
    pub(crate) fn item(
        self,
        line: usize,
        column: usize,
        exact: bool,
        kind: DependencyKind,
    ) -> Item {
        let start = column + self.offset;
        Item {
            version_constraint: self.constraint.to_owned(),
            source: self.source,
            version_line: line,
            version_col_start: start,
            version_col_end: start + if exact { self.constraint.len() } else { 0 },
            registry: None,
            alias: None,
            locked_version: None,
            kind,
            name: self.name,
        }
    }
}

/// Parse a PEP 508 requirement, `None` when it is not one. Shared with `pyproject.toml`.
pub(crate) fn parse_pep508_spec(spec: &str) -> Option<Requirement<'_>> {
    let start = spec.len() - spec.trim_start().len();
    let named = &spec[start..];
    let name_len = named
        .find(|c: char| !(c.is_ascii_alphanumeric() || "-_.".contains(c)))
        .unwrap_or(named.len());
    let name = &named[..name_len];
    let ends = |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphanumeric());
    if !ends(name.chars().next()) || !ends(name.chars().next_back()) {
        return None;
    }
    let mut at = start + name_len;
    let skip_space = |at: usize| at + (spec[at..].len() - spec[at..].trim_start().len());
    at = skip_space(at);
    if spec[at..].starts_with('[') {
        at = skip_space(at + spec[at..].find(']')? + 1);
    }
    let found = |constraint, offset, source| {
        Some(Requirement {
            name: name.to_owned(),
            constraint,
            offset,
            source,
        })
    };
    let rest = &spec[at..];
    if let Some(url) = rest.strip_prefix('@') {
        let url = url.trim();
        return found("", spec.len(), url_source(url)).filter(|_| !url.is_empty());
    }
    let rest = rest.split(';').next().unwrap_or(rest).trim_end();
    // The parenthesized form, `flask (>=2.0)`, is what PEP 621 metadata round-trips into.
    let (inner, at) = match rest.strip_prefix('(') {
        Some(inner) => (inner.strip_suffix(')')?, at + 1),
        None => (rest, at),
    };
    let lead = inner.len() - inner.trim_start().len();
    let constraint = inner.trim();
    if constraint.is_empty() {
        return found("", spec.len(), PackageSource::Registry);
    }
    // `foo bar` is two words, not a version.
    constraint
        .starts_with(['<', '>', '=', '!', '~'])
        .then(|| found(constraint, at + lead, PackageSource::Registry))
        .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(content: &str) -> ParsedManifest {
        RequirementsTxtParser.parse(content).unwrap()
    }

    fn find<'a>(m: &'a ParsedManifest, name: &str) -> &'a Item {
        m.items
            .iter()
            .find(|i| i.name == name)
            .unwrap_or_else(|| panic!("missing {name}"))
    }

    fn sliced<'a>(content: &'a str, item: &Item) -> &'a str {
        let line = content.lines().nth(item.version_line).unwrap();
        &line[item.version_col_start..item.version_col_end]
    }

    #[test]
    fn parses_requirements_and_records_spans() {
        let content = "flask>=2.0\nrequests==2.28.1\ndjango>=3.2,<4.0\n";
        let m = parse(content);
        assert_eq!(find(&m, "flask").version_constraint, ">=2.0");
        assert_eq!(sliced(content, find(&m, "flask")), ">=2.0");
        assert_eq!(find(&m, "requests").version_constraint, "==2.28.1");
        assert_eq!(find(&m, "django").version_constraint, ">=3.2,<4.0");
        assert_eq!(sliced(content, find(&m, "django")), ">=3.2,<4.0");
    }

    #[test]
    fn strips_extras_and_markers() {
        let content = "celery[redis]>=5.0\nuvicorn==0.20 ; python_version >= \"3.8\"\n";
        let m = parse(content);
        assert_eq!(find(&m, "celery").version_constraint, ">=5.0");
        assert_eq!(sliced(content, find(&m, "celery")), ">=5.0");
        assert_eq!(find(&m, "uvicorn").version_constraint, "==0.20");
        assert_eq!(sliced(content, find(&m, "uvicorn")), "==0.20");
    }

    #[test]
    fn what_does_not_come_from_the_index_is_kept_and_marked() {
        let content = "# a comment\n-e .\n./local/pkg\ngit+https://example.com/x.git#egg=x\n-e git+ssh://git@example.com/y\nz @ https://example.com/z-1.0.whl\nw @ file:///w\nrequests==2.0  # dependable: disable-check\n";
        let m = parse(content);
        let read: Vec<_> = m
            .items
            .iter()
            .map(|i| (i.name.as_str(), i.source))
            .collect();
        assert_eq!(
            read,
            [
                ("pkg", PackageSource::Local),
                ("x", PackageSource::Git),
                ("y", PackageSource::Git),
                ("z", PackageSource::Unidentified),
                ("w", PackageSource::Local),
                ("requests", PackageSource::Registry),
            ]
        );
    }

    /// `pip-compile --generate-hashes` writes every requirement this way.
    #[test]
    fn hashes_and_continued_lines_belong_to_their_requirement() {
        let content = "\u{feff}flask==2.0 \\\n    --hash=sha256:aa \\\n    --hash=sha256:bb\nrequests==\\\n2.0\nurllib3==1.26 --hash=sha256:cc\n";
        let m = parse(content);
        assert_eq!(m.items.len(), 3);
        assert_eq!(sliced(content, find(&m, "flask")), "==2.0");
        assert_eq!(find(&m, "requests").version_constraint, "==2.0");
        assert!(!find(&m, "requests").is_rewritable());
        assert_eq!(sliced(content, find(&m, "urllib3")), "==1.26");
    }

    #[test]
    fn other_files_and_another_index_are_recorded() {
        let m = parse(
            "-r base.txt\n--requirement=dev.txt\n-cpins.txt\n--extra-index-url https://x.example/simple\nflask\n",
        );
        assert_eq!(m.includes, ["base.txt", "dev.txt"]);
        assert_eq!(m.constraints, ["pins.txt"]);
        assert_eq!(find(&m, "flask").registry, None);
        let m = parse("flask\n--index-url https://user:secret@pypi.corp.example/simple\n");
        assert_eq!(
            find(&m, "flask").registry.as_deref(),
            Some("pypi.corp.example")
        );
        let m = parse("-i https://pypi.org/simple\nflask\n");
        assert_eq!(find(&m, "flask").registry, None);
    }

    #[test]
    fn a_line_pip_would_refuse_is_an_error() {
        for content in [
            "flask 2.0\n",
            "<<<<<<< HEAD\n",
            "{{ name }}\n",
            "--nonsense\n",
            "flask[a==1\n",
        ] {
            assert!(RequirementsTxtParser.parse(content).is_err(), "{content}");
        }
    }

    #[test]
    fn bare_requirement_has_empty_constraint() {
        let content = "numpy\n";
        let m = parse(content);
        assert_eq!(find(&m, "numpy").version_constraint, "");
        assert!(find(&m, "numpy").is_checkable());
    }

    /// PEP 508 permits the specifier in parentheses. The parens used to land inside the
    /// constraint, producing `(>=2.0)` — which does not parse, so the dependency was
    /// misreported rather than checked.
    #[test]
    fn parenthesized_specifiers_are_unwrapped() {
        for (spec, name, constraint) in [
            ("flask (>=2.0)", "flask", ">=2.0"),
            ("requests[security] (>=2.0,<3)", "requests", ">=2.0,<3"),
            ("flask (>=2.0) ; python_version < \"3.8\"", "flask", ">=2.0"),
            ("flask ()", "flask", ""),
        ] {
            let found = parse_pep508_spec(spec).unwrap();
            assert_eq!((found.name.as_str(), found.constraint), (name, constraint));
            assert!(spec[found.offset..].starts_with(constraint));
        }
    }
}
