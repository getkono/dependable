//! Parser for Elixir `mix.exs`.
//!
//! `mix.exs` is an Elixir program, which nothing here runs. Its dependencies are read from
//! the text instead: from the `deps:` of `project`, and from each function and module
//! attribute of the same file that leads to, whatever branch it is in. A tuple anywhere else
//! is not a dependency, and neither is one in a comment or a string. Every part of the list has
//! to be accounted for: one taken from code outside the file, and one built by code this does
//! not follow, is a gap.
//!
//! An entry is `{:app, "requirement"}`, `{:app, options}` or `{:app, "requirement", options}`,
//! or `app: …` in a keyword list. `git:` and `github:` make it [`PackageSource::Git`],
//! `path:` and `in_umbrella:` [`PackageSource::Local`]. The byte range of a requirement that
//! is one literal (quotes excluded) is recorded for `fix`.
//!
//! Of the other options, `hex:` gives the published name where it differs from the app's, and
//! `organization:` or `repo:` a repository other than the public one. Where the value of one
//! is not a literal (`organization: @org`), or the options are not written out, which package
//! it is cannot be read, so the dependency is [`PackageSource::Unidentified`] and its name is
//! not looked up.

use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::rc::Rc;
use std::sync::OnceLock;

use regex::Regex;

use super::Parser;
use super::position::{line_starts, offset_to_line_col};
use crate::coverage::{Gap, GapKind};
use crate::error::ParseError;
use crate::item::{DependencyKind, Item, PackageSource};
use crate::manifest::{ManifestKind, ParsedManifest};

/// Parses `mix.exs`.
pub struct MixExsParser;

/// How deep strings may nest in each other through `#{…}`.
const MAX_DEPTH: usize = 64;

/// How many bytes of code may be looked at, over and over, on the way to the list.
const MAX_WORK: usize = 1 << 22;

/// The options Mix has for a dependency. A list with one of these describes a dependency, and
/// is not a list of them.
const OPTIONS: &[&str] = &[
    "app",
    "branch",
    "compile",
    "depth",
    "env",
    "git",
    "github",
    "hex",
    "in_umbrella",
    "manager",
    "only",
    "optional",
    "organization",
    "override",
    "path",
    "ref",
    "repo",
    "runtime",
    "sparse",
    "subdir",
    "submodules",
    "system_env",
    "tag",
    "targets",
    "warn_if_outdated",
];

/// A regular expression compiled once.
macro_rules! regex {
    ($pattern:expr) => {{
        static RE: OnceLock<Regex> = OnceLock::new();
        RE.get_or_init(|| Regex::new($pattern).expect("a valid pattern"))
    }};
}

/// Matches an option that says which package a dependency is, with its value where that is
/// one whole literal: not `@org`, `"a" <> b` or an interpolated string.
fn option_re() -> &'static Regex {
    regex!(r##"\b(hex|organization|repo):\s+(?:(?::(\w+)|:?"([^"#\\]+)")\s*(?:[,\]}#]|$))?"##)
}

/// What the options of one dependency say about which package it is.
#[derive(Default)]
struct Identity {
    /// The name it is published under, where that is not the app's.
    name: Option<String>,
    /// The repository it comes from, where that is not the public one.
    repository: Option<String>,
    /// One of them has a value that cannot be read, so the package is not known.
    unread: bool,
}

fn identity(options: &str) -> Identity {
    let mut identity = Identity::default();
    for caps in option_re().captures_iter(options) {
        let Some(value) = caps.get(2).or_else(|| caps.get(3)) else {
            identity.unread = true;
            continue;
        };
        let value = value.as_str();
        match &caps[1] {
            "hex" => identity.name = Some(value.to_owned()),
            // As `mix.lock` spells an organization's repository.
            "organization" => identity.repository = Some(format!("hexpm:{value}")),
            _ if value == "hexpm" => {}
            _ => identity.repository = Some(value.to_owned()),
        }
    }
    identity
}

impl Parser for MixExsParser {
    fn parse(&self, content: &str) -> Result<ParsedManifest, ParseError> {
        let source = Source::read(content)?;
        let mut read = Read {
            source: &source,
            starts: line_starts(content),
            found: Vec::new(),
            places: HashSet::new(),
            elsewhere: false,
            computed: false,
            variables: HashMap::new(),
            work: 0,
        };
        read.project();
        read.found.sort_by_key(|(at, _)| *at);
        let (elsewhere, computed) = (read.elsewhere, read.computed);
        let items = read.found.into_iter().map(|(_, item)| item).collect();
        let mut parsed = ParsedManifest::new(ManifestKind::MixExs, items);
        for (applies, why) in [
            (
                elsewhere,
                "takes dependencies from code outside this file, which this tool does not run",
            ),
            (
                computed,
                "builds a part of its dependency list with code this tool does not run",
            ),
        ] {
            if applies {
                parsed.gaps.push(Gap::new(GapKind::PartialTree, "", why));
            }
        }
        Ok(parsed)
    }
}

/// The text of a `mix.exs`, and what is needed to find a way through it. Every offset is
/// good for all three texts.
struct Source<'a> {
    text: &'a str,
    /// The text with comments blanked out.
    code: String,
    /// The same in ASCII, with the inside of every string filled in too, so a bracket or a
    /// word in it is one of the program's own.
    shape: String,
    /// The closing bracket of each opening one, and the other way around.
    pairs: HashMap<usize, usize>,
    /// The bodies of each function, one per clause.
    functions: HashMap<&'a str, Vec<Range<usize>>>,
    /// The parameters of each of those clauses, and its body.
    clauses: Vec<(Range<usize>, Range<usize>)>,
    /// The values given to each module attribute.
    attributes: HashMap<&'a str, Vec<Range<usize>>>,
    /// The parts of lines that are patterns, because of the `->`, `<-` or `when` at the end
    /// of each, in order.
    patterns: Vec<Range<usize>>,
}

/// What a variable of one function is given.
struct Variable {
    values: Vec<Range<usize>>,
    /// It is also given a value that is only a part of something, as a parameter is, or one
    /// that [`MAX_WORK`] left no room to look for.
    is_part: bool,
}

impl<'a> Source<'a> {
    fn read(text: &'a str) -> Result<Self, ParseError> {
        let malformed = |why: &str| ParseError::Structural(format!("mix.exs: {why}"));
        let (code, shape) = masked(text).ok_or_else(|| malformed("a quote is not closed"))?;
        let mut pairs = HashMap::new();
        let mut open: Vec<(usize, u8)> = Vec::new();
        for (at, byte) in shape.bytes().enumerate() {
            if matches!(byte, b')' | b']' | b'}') {
                let (from, _) = open
                    .pop()
                    .filter(|(_, wanted)| *wanted == byte)
                    .ok_or_else(|| malformed("the brackets do not match"))?;
                pairs.insert(from, at);
                pairs.insert(at, from);
            }
            match byte {
                b'(' => open.push((at, b')')),
                b'[' => open.push((at, b']')),
                b'{' => open.push((at, b'}')),
                _ => {}
            }
        }
        if !open.is_empty() {
            return Err(malformed("a bracket is not closed"));
        }
        let patterns = regex!(r"[\w \t,]*(->|<-|\bwhen\b)")
            .captures_iter(&shape)
            .filter_map(|caps| Some(caps.get(0)?.start()..caps.get(1)?.start()))
            .collect();
        let mut source = Self {
            text,
            code,
            shape,
            pairs,
            functions: HashMap::new(),
            clauses: Vec::new(),
            attributes: HashMap::new(),
            patterns,
        };
        source.find_functions();
        source.find_attributes();
        Ok(source)
    }

    fn find_functions(&mut self) {
        let shape = &self.shape;
        let headers: Vec<_> = regex!(r"(?m)(?:^|[;\s])defp?\s+([a-z_]\w*[?!]?)")
            .captures_iter(shape)
            .filter_map(|caps| Some((caps.get(0)?.start(), caps.get(1)?.range())))
            .collect();
        for (i, (_, name)) in headers.iter().enumerate() {
            let limit = headers.get(i + 1).map_or(shape.len(), |(next, _)| *next);
            // `do … end`, or `do: …` up to the end of whatever encloses it.
            let mut body = None;
            let mut blocks = 0usize;
            let mut end = limit;
            let mut one_line = false;
            for word in regex!(r"\b(?:do|fn|end)\b").find_iter(&shape[name.end..limit]) {
                let (from, to) = (name.end + word.start(), name.end + word.end());
                let is_key = shape[to..].starts_with(':');
                if matches!(shape.as_bytes()[from - 1], b'.' | b':' | b'@' | b'_') {
                    continue;
                }
                match (word.as_str(), body) {
                    ("do", None) => {
                        body = Some(to + usize::from(is_key));
                        one_line = is_key;
                    }
                    (_, None) => {}
                    _ if is_key => {}
                    ("end", _) if blocks == 0 => {
                        end = from;
                        break;
                    }
                    ("end", _) => blocks -= 1,
                    _ => blocks += 1,
                }
            }
            if let Some(start) = body {
                let statement = self.end_of_statement(start);
                if one_line && statement < end {
                    // A block goes on past its first line.
                    let block = regex!(r"\b(?:do|fn)\b").is_match(&shape[start..statement]);
                    end = match self.statements(start..end).first() {
                        Some(first) if block => first.end,
                        _ => statement,
                    };
                }
                self.clauses.push((name.end..start, start..end));
                let bodies = self.functions.entry(&self.text[name.clone()]).or_default();
                bodies.push(start..end);
            }
        }
    }

    /// Where the statement at `start` ends: before a line that starts with a word, unless the
    /// line above it goes on.
    fn end_of_statement(&self, start: usize) -> usize {
        let bytes = self.shape.as_bytes();
        let mut at = self.trimmed(start..bytes.len()).start;
        loop {
            at = self.end_of_line(at);
            let next = self.shape[at..].trim_start();
            if bytes.get(at) != Some(&b'\n')
                || next.starts_with(|c: char| c.is_ascii_alphabetic() || c == '@')
            {
                return at;
            }
            at = self.shape.len() - next.len();
        }
    }

    fn find_attributes(&mut self) {
        for caps in regex!(r"(?m)^[ \t]*@(\w+)[ \t]+\S").captures_iter(&self.shape) {
            let (Some(whole), Some(name)) = (caps.get(0), caps.get(1)) else {
                continue;
            };
            let start = whole.end() - 1;
            let value = start..self.end_of_line(start);
            let values = self.attributes.entry(&self.text[name.range()]);
            values.or_default().push(value);
        }
    }

    /// Where the expression at `start` ends: at the end of its line, unless a bracket or an
    /// operator carries it on.
    fn end_of_line(&self, start: usize) -> usize {
        let bytes = self.shape.as_bytes();
        let mut at = start;
        while at < bytes.len() {
            match bytes[at] {
                b'(' | b'[' | b'{' => at = self.pairs[&at],
                b')' | b']' | b'}' => break,
                b'\n'
                    if !self.shape[start..at].trim_end().ends_with(['+', ',', '='])
                        && !continues(&self.shape[at..]) =>
                {
                    break;
                }
                _ => {}
            }
            at += 1;
        }
        at
    }

    /// `range` without the blanks around it.
    fn trimmed(&self, range: Range<usize>) -> Range<usize> {
        let text = &self.shape[range.clone()];
        let start = range.start + (text.len() - text.trim_start().len());
        start..start + text.trim().len()
    }

    /// The parts of `range` between its own commas, without the blanks around each.
    fn split(&self, range: Range<usize>) -> Vec<Range<usize>> {
        let bytes = self.shape.as_bytes();
        let mut parts = Vec::new();
        let mut from = range.start;
        let mut at = range.start;
        while at < range.end {
            match bytes[at] {
                b'(' | b'[' | b'{' => at = self.pairs[&at],
                b',' => {
                    parts.push(self.trimmed(from..at));
                    from = at + 1;
                }
                _ => {}
            }
            at += 1;
        }
        parts.push(self.trimmed(from..range.end));
        parts.retain(|part| !part.is_empty());
        parts
    }

    /// `range` with the inside of every bracket and block in it blanked out, so what is left
    /// is its own. It ends early at a bracket or an `end` that closes something around it.
    fn surface(&self, range: Range<usize>) -> String {
        let bytes = self.shape.as_bytes();
        let mut surface = self.shape[range.clone()].to_owned().into_bytes();
        let mut blank = |from: usize, to: usize| {
            surface[from - range.start..to.min(range.end) - range.start].fill(b' ');
        };
        let is_word = |b: &u8| b.is_ascii_alphanumeric() || *b == b'_';
        let (mut blocks, mut inside) = (0usize, 0);
        let mut at = range.start;
        while at < range.end {
            match bytes[at] {
                b'(' | b'[' | b'{' => {
                    let close = self.pairs[&at];
                    blank(at + 1, close);
                    at = close;
                }
                b')' | b']' | b'}' => break,
                b if is_word(&b) => {
                    let end = at + bytes[at..].iter().take_while(|b| is_word(b)).count();
                    let is_own = bytes.get(end) != Some(&b':')
                        && (at == 0 || !matches!(bytes[at - 1], b'.' | b':' | b'@'));
                    match &self.shape[at..end] {
                        "do" | "fn" if is_own => {
                            if blocks == 0 {
                                inside = end;
                            }
                            blocks += 1;
                        }
                        "end" if is_own => {
                            if blocks == 0 {
                                break;
                            }
                            blocks -= 1;
                            if blocks == 0 {
                                blank(inside, at);
                            }
                        }
                        _ => {}
                    }
                    at = end - 1;
                }
                _ => {}
            }
            at += 1;
        }
        surface.truncate(at.min(range.end) - range.start);
        // Only ASCII was replaced, by ASCII.
        String::from_utf8(surface).unwrap_or_default()
    }

    /// The statements of `range`, without the blanks around each.
    fn statements(&self, range: Range<usize>) -> Vec<Range<usize>> {
        let surface = self.surface(range.clone());
        let mut statements = Vec::new();
        let mut from = 0;
        for (at, end) in surface.match_indices(['\n', ';']) {
            let before = surface[from..at].trim_end();
            // What an operator or a comma is at the end of goes on.
            let tail = &before[before.len().saturating_sub(4)..];
            let goes_on = regex!(r"(?:[-+*/=,|&<>.:]|\b(?:and|or|not|in|when))$").is_match(tail);
            if end == "\n" && (goes_on || continues(&surface[at..])) {
                continue;
            }
            statements.push(self.trimmed(range.start + from..range.start + at));
            from = at + 1;
        }
        statements.push(self.trimmed(range.start + from..range.start + surface.len()));
        statements.retain(|statement| !statement.is_empty());
        statements
    }

    /// The expressions `code` can give: the last of its statements, or of each branch.
    fn results(&self, code: Range<usize>) -> Vec<Range<usize>> {
        let surface = self.surface(code.clone());
        let mut sections = Vec::new();
        let mut from = 0;
        for word in regex!(r"\b(?:else|rescue|catch|after)\b").find_iter(&surface) {
            let before = surface[..word.start()].chars().next_back();
            if !surface[word.end()..].starts_with(':')
                && before.is_none_or(|c| c.is_whitespace() || c == ';')
            {
                sections.push(code.start + from..code.start + word.start());
                from = word.end();
            }
        }
        sections.push(code.start + from..code.start + surface.len());
        let mut results = Vec::new();
        for section in sections {
            let mut last = None;
            for statement in self.statements(section) {
                // `pattern -> …` starts another branch.
                if let Some(arrow) = self.surface(statement.clone()).find("->") {
                    results.extend(last.take());
                    last = Some(self.trimmed(statement.start + arrow + 2..statement.end));
                } else {
                    last = Some(statement);
                }
            }
            results.extend(last);
        }
        results.retain(|result| !result.is_empty());
        results
    }

    /// The value at `start`, up to the comma, the bracket or the line that ends it.
    fn value(&self, start: usize, limit: usize) -> Range<usize> {
        let surface = self.surface(start..limit);
        let end = start + surface.find(',').unwrap_or(surface.len());
        let first = self.statements(start..end).into_iter().next();
        first.unwrap_or(start..start)
    }

    /// The parameters and the body of the function around `at`.
    fn clause(&self, at: usize) -> Option<&(Range<usize>, Range<usize>)> {
        let next = self.clauses.partition_point(|(_, body)| body.end <= at);
        self.clauses.get(next).filter(|(head, _)| head.start <= at)
    }

    /// Whether what ends at `at` is in a pattern, by what follows it in its line.
    fn is_pattern(&self, at: usize) -> bool {
        let next = self.patterns.partition_point(|pattern| pattern.end < at);
        let pattern = self.patterns.get(next);
        pattern.is_some_and(|pattern| pattern.start <= at)
    }

    /// The variable `name` of the function `clause`, or of code that is in none. `None` where
    /// there is no such variable. How much is looked at for it is added to `work`.
    fn variable(
        &self,
        name: &str,
        clause: Option<&(Range<usize>, Range<usize>)>,
        work: &mut usize,
    ) -> Option<Variable> {
        let (from, body, end) = match clause {
            Some((head, body)) => (head.start, body.start, body.end),
            None => (0, 0, self.shape.len()),
        };
        *work += end - from;
        let shape = &self.shape[..end];
        let bytes = shape.as_bytes();
        let is_match = |rest: &str| {
            rest.starts_with('=') && !["==", "=~", "=>"].iter().any(|op| rest.starts_with(op))
        };
        let (mut values, mut is_part) = (Vec::new(), false);
        // Where the brackets around a pattern end.
        let mut pattern = from;
        for token in regex!(r"[\[({]|\b[a-z_]\w*[?!]?").find_iter(&shape[from..]) {
            let (start, stop) = (from + token.start(), from + token.end());
            if let Some(close) = self.pairs.get(&start) {
                let rest = shape.get(close + 1..).unwrap_or_default();
                if is_match(rest.trim_start()) || self.is_pattern(close + 1) {
                    pattern = pattern.max(*close);
                }
                continue;
            }
            if token.as_str() != name
                || (start > 0 && matches!(bytes[start - 1], b'.' | b':' | b'@' | b'^'))
                || matches!(bytes.get(stop), Some(b':' | b'('))
            {
                continue;
            }
            let rest = shape[stop..].trim_start();
            if start < body || start < pattern || self.is_pattern(stop) {
                is_part = true;
            } else if is_match(rest) {
                *work += rest.len();
                if *work > MAX_WORK {
                    is_part = true;
                    break;
                }
                let value = self.statements(end - rest.len() + 1..end);
                values.extend(value.into_iter().next());
            }
        }
        (is_part || !values.is_empty()).then_some(Variable { values, is_part })
    }

    /// The name and the value of `name: value`.
    fn keyword(&self, part: &Range<usize>) -> Option<(&'a str, Range<usize>)> {
        let caps =
            regex!(r#"^(?:(\w+[?!]?)|"([^"]*)"):(?:\s|$)"#).captures(&self.shape[part.clone()])?;
        let name = caps.get(1).or_else(|| caps.get(2))?;
        let name = &self.text[part.start + name.start()..part.start + name.end()];
        Some((name, self.trimmed(part.start + caps[0].len()..part.end)))
    }

    /// Whether `part`, the last of a list, is followed by `| rest`.
    fn has_tail(&self, part: &Range<usize>) -> bool {
        regex!(r"[^|]\|(?:[^|>]|$)").is_match(&self.surface(part.clone()))
    }

    /// Where the text of the string at `part` is, when it is all there is and says what it
    /// means: it has no escape in it and nothing is put into it.
    fn literal(&self, part: &Range<usize>) -> Option<Range<usize>> {
        let whole = regex!(r#"^"[^"]*"$"#).is_match(&self.shape[part.clone()]);
        let inside = part.start + 1..part.end.saturating_sub(1);
        (whole && !self.text[inside.clone()].contains(['\\', '#'])).then_some(inside)
    }
}

/// Whether `rest` starts with an operator, so it goes on with the line above it.
fn continues(rest: &str) -> bool {
    regex!(r"^\s*(?:\|\|?|\|>|\+\+|--|<>|&&|=|->|<-|\.|(?:and|or|when|in)\b)").is_match(rest)
}

/// `text` with its comments blanked out, and that with its strings filled in as well. `None`
/// where a string does not end.
fn masked(text: &str) -> Option<(String, String)> {
    let bytes = text.as_bytes();
    let mut code = bytes.to_vec();
    let mut shape: Vec<u8> = bytes
        .iter()
        .map(|b| if b.is_ascii() { *b } else { b'x' })
        .collect();
    let mut at = 0;
    while at < bytes.len() {
        let next = match bytes[at] {
            b'#' => {
                let line = bytes[at..].iter().position(|b| *b == b'\n');
                let end = line.map_or(bytes.len(), |line| at + line);
                code[at..end].fill(b' ');
                shape[at..end].fill(b' ');
                end
            }
            b'"' | b'\'' => {
                let (inside, end) = quoted(bytes, at, true, 0)?;
                shape[inside].fill(b'x');
                end
            }
            b'~' => match sigil(bytes, at, 0)? {
                Some(end) => {
                    shape[at + 1..end].fill(b'x');
                    end
                }
                None => at + 1,
            },
            b'?' => {
                let end = character(bytes, at);
                shape[at + 1..end].fill(b'x');
                end
            }
            _ => at + 1,
        };
        at = next;
    }
    // Only whole comments and the insides of strings were replaced, by ASCII.
    Some((
        String::from_utf8(code).ok()?,
        String::from_utf8(shape).ok()?,
    ))
}

/// The end of `?x`, a character, at `at`. A `?` that ends a name is only itself.
fn character(bytes: &[u8], at: usize) -> usize {
    let in_name = at > 0 && (bytes[at - 1].is_ascii_alphanumeric() || bytes[at - 1] == b'_');
    let length = match bytes.get(at + 1) {
        _ if in_name => 1,
        Some(b'\\') => 3,
        Some(_) => 2,
        None => 1,
    };
    (at + length).min(bytes.len())
}

/// The inside and the end of what the quote at `at` opens.
fn quoted(
    bytes: &[u8],
    at: usize,
    interpolates: bool,
    depth: usize,
) -> Option<(Range<usize>, usize)> {
    let quote = bytes[at];
    let triple = [quote; 3];
    let close = if bytes[at..].starts_with(&triple) {
        &triple[..]
    } else {
        &triple[..1]
    };
    let from = at + close.len();
    let end = closed_by(bytes, from, close, interpolates, depth)?;
    Some((from..end, end + close.len()))
}

/// The end of the sigil at `at`, and `Some(None)` where the `~` is not one.
fn sigil(bytes: &[u8], at: usize, depth: usize) -> Option<Option<usize>> {
    let letters = bytes[at + 1..]
        .iter()
        .take_while(|b| b.is_ascii_alphanumeric())
        .count();
    let open = at + 1 + letters;
    let interpolates = bytes.get(at + 1).is_some_and(u8::is_ascii_lowercase);
    let close = match bytes.get(open) {
        _ if letters == 0 => return Some(None),
        Some(b'"' | b'\'') => {
            let (_, end) = quoted(bytes, open, interpolates, depth)?;
            return Some(Some(end));
        }
        Some(b'(') => b')',
        Some(b'[') => b']',
        Some(b'{') => b'}',
        Some(b'<') => b'>',
        Some(same @ (b'/' | b'|')) => *same,
        _ => return Some(None),
    };
    let end = closed_by(bytes, open + 1, &[close], interpolates, depth)?;
    Some(Some(end + 1))
}

/// Where `close` ends what starts at `at`.
fn closed_by(
    bytes: &[u8],
    mut at: usize,
    close: &[u8],
    interpolates: bool,
    depth: usize,
) -> Option<usize> {
    if depth > MAX_DEPTH {
        return None;
    }
    while at < bytes.len() {
        if bytes[at..].starts_with(close) {
            return Some(at);
        }
        at = match bytes[at] {
            b'\\' => at + 2,
            b'#' if interpolates && bytes.get(at + 1) == Some(&b'{') => {
                interpolated(bytes, at + 2, depth + 1)?
            }
            _ => at + 1,
        };
    }
    None
}

/// The end of the code in `#{…}`, given where it starts.
fn interpolated(bytes: &[u8], mut at: usize, depth: usize) -> Option<usize> {
    let mut open = 1usize;
    while at < bytes.len() {
        at = match bytes[at] {
            b'"' | b'\'' => quoted(bytes, at, true, depth)?.1,
            b'~' => sigil(bytes, at, depth)?.unwrap_or(at + 1),
            b'?' => character(bytes, at),
            b'{' => {
                open += 1;
                at + 1
            }
            b'}' => {
                open -= 1;
                at + 1
            }
            _ => at + 1,
        };
        if open == 0 {
            return Some(at);
        }
    }
    None
}

/// What a piece of code is on the way to the list.
#[derive(Clone, Copy, PartialEq)]
enum Role {
    /// A function or an attribute that gives a part of the list.
    List,
    /// The same, for one that is only named in code that does, as a condition is.
    Named,
    /// An expression inside a piece that has been read.
    Expression,
}

/// The way from `project` to every dependency.
struct Read<'a> {
    source: &'a Source<'a>,
    starts: Vec<usize>,
    /// Each dependency, with where it is.
    found: Vec<(usize, Item)>,
    /// Where each of those is.
    places: HashSet<usize>,
    /// Some of the list comes from code that is not in this file.
    elsewhere: bool,
    /// Some of the list is built in a way that is not followed here.
    computed: bool,
    /// The variables looked for so far, by where the function each is in starts.
    variables: HashMap<(Option<usize>, &'a str), Option<Rc<Variable>>>,
    /// How much of [`MAX_WORK`] has been done.
    work: usize,
}

impl<'a> Read<'a> {
    fn project(&mut self) {
        let source = self.source;
        let bodies = |name| source.functions.get(name).into_iter().flatten().cloned();
        let mut lists = Vec::new();
        let mut is_whole = true;
        for body in bodies("project") {
            let given = self.lists(&body);
            is_whole &= !given.is_empty() || self.is_plain(&body);
            lists.extend(given);
        }
        if lists.is_empty() {
            lists.extend(bodies("deps"));
        }
        if lists.is_empty() && source.functions.is_empty() {
            // Not a project, but a piece of one.
            lists.push(0..source.shape.len());
        } else if lists.is_empty() && bodies("project").next().is_none() {
            is_whole = false;
        }
        self.computed |= !is_whole;

        let mut code: Vec<_> = lists.into_iter().map(|list| (list, Role::List)).collect();
        let (mut read, mut given) = (HashSet::new(), HashSet::new());
        while let Some((range, role)) = code.pop() {
            self.work += range.len();
            if self.work > MAX_WORK {
                self.computed = true;
                break;
            }
            let key = (range.start, range.end);
            if role != Role::Expression && read.insert(key) {
                let entries = self.entries(range.clone());
                let named = self.mentioned(range.clone(), &entries);
                code.extend(named.into_iter().map(|at| (at, Role::Named)));
            }
            if role != Role::Named && given.insert(key) {
                self.elsewhere |= role == Role::List && self.names_other_lists(&range);
                for result in source.results(range) {
                    self.give(result, &mut code);
                }
            }
        }
    }

    /// The values `deps:` has in the project that `body` gives, itself or through the
    /// functions and attributes it names.
    fn lists(&mut self, body: &Range<usize>) -> Vec<Range<usize>> {
        let source = self.source;
        let mut lists = Vec::new();
        let mut seen = HashSet::new();
        let mut code = vec![body.clone()];
        while let Some(piece) = code.pop() {
            if !seen.insert(piece.start) {
                continue;
            }
            let shape = &source.shape[piece.clone()];
            let (mut keys, mut others) = (Vec::new(), Vec::new());
            // `name: value` and `{:name, value}`.
            for caps in regex!(r#"(\w+)[?!]?"?:\s|\{\s*:"?(\w+)"?\s*,"#).captures_iter(shape) {
                let Some(name) = caps.get(1).or_else(|| caps.get(2)) else {
                    continue;
                };
                let value = piece.start + caps[0].len() + caps.get(0).map_or(0, |all| all.start());
                match &source.text[piece.start + name.start()..piece.start + name.end()] {
                    "do" | "else" => {}
                    "deps" => keys.push(value),
                    _ => others.push(value..self.end_of_value(value)),
                }
            }
            // `Keyword.put(…, :deps, …)`, and anything else done to it.
            for atom in regex!(r":deps\b(?:\s*,)?").find_iter(shape) {
                let before = shape[..atom.start()].trim_end();
                if !before.ends_with(['{', ':']) {
                    let after = piece.start + atom.end();
                    if !others.iter().any(|other| other.contains(&after)) {
                        self.computed = true;
                        keys.push(after);
                    }
                }
            }
            // `docs: [deps: …]` is another option of the same name, further in.
            keys.retain(|key| !others.iter().any(|other| other.contains(key)));
            for key in keys {
                let list = source.value(key, piece.end);
                others.push(key..list.end);
                lists.push(list);
            }
            others.sort_by_key(|other| (other.start, std::cmp::Reverse(other.end)));
            code.extend(self.mentioned(piece, &others));
        }
        lists
    }

    /// Whether `body` gives one list that is written out, so what is not in it is not there.
    fn is_plain(&self, body: &Range<usize>) -> bool {
        let source = self.source;
        let Some(last) = source.statements(body.clone()).pop() else {
            return false;
        };
        source.shape[last.clone()].starts_with('[')
            && source.pairs[&last.start] == last.end - 1
            && source
                .split(last.start + 1..last.end - 1)
                .iter()
                .all(|part| {
                    (source.keyword(part).is_some() && !source.has_tail(part))
                        || regex!(r"^\{\s*:\w+\s*,[^|]*$").is_match(&source.shape[part.clone()])
                })
    }

    /// Where the value at `start` ends: at the comma or the bracket after it.
    fn end_of_value(&self, start: usize) -> usize {
        let bytes = self.source.shape.as_bytes();
        let mut at = start;
        while at < bytes.len() && !matches!(bytes[at], b',' | b')' | b']' | b'}') {
            if matches!(bytes[at], b'(' | b'[' | b'{') {
                at = self.source.pairs[&at];
            }
            at += 1;
        }
        at.min(bytes.len())
    }

    /// The functions and attributes of this file that `code` names outside `entries`, which
    /// are in order.
    fn mentioned(&self, code: Range<usize>, entries: &[Range<usize>]) -> Vec<Range<usize>> {
        let source = self.source;
        let bytes = source.shape.as_bytes();
        let mut found = Vec::new();
        let mut entries = entries.iter().peekable();
        for word in regex!(r"@?\b[a-z_]\w*[?!]?").find_iter(&source.shape[code.clone()]) {
            let start = code.start + word.start();
            while entries.next_if(|entry| entry.end <= start).is_some() {}
            if entries.peek().is_some_and(|entry| entry.start <= start) {
                continue;
            }
            let before = start.checked_sub(1);
            let after = bytes.get(code.start + word.end());
            // `:deps`, `Other.deps` and `deps:` are something else.
            if before.is_some_and(|at| matches!(bytes[at], b'.' | b':')) || after == Some(&b':') {
                continue;
            }
            let named = match word.as_str().strip_prefix('@') {
                Some(attribute) => source.attributes.get(attribute),
                None => source.functions.get(word.as_str()),
            };
            found.extend(named.into_iter().flatten().cloned());
        }
        found
    }

    /// Whether `code` calls something in another module that is named for giving dependencies.
    fn names_other_lists(&self, code: &Range<usize>) -> bool {
        regex!(r"\b([A-Z]\w*)\.(?:[A-Z]\w*\.)*\w*dep\w*")
            .captures_iter(&self.source.shape[code.clone()])
            .any(|caps| &caps[1] != "Mix")
    }

    /// Account for `code`, one expression that gives a dependency or a list of them. What it
    /// takes them from goes in `next`, and what is not followed is a gap.
    fn give(&mut self, code: Range<usize>, next: &mut Vec<(Range<usize>, Role)>) {
        let source = self.source;
        let mut surface = source.surface(code.clone());
        let mut push = |range: Range<usize>| next.push((range, Role::Expression));

        if let Some(word) =
            regex!(r"^(?:if|unless|case|cond|with|for|try|receive)\b").find(&surface)
        {
            let (branches, end) = self.branches(&code, &surface, word.end());
            self.computed |= branches.is_empty();
            branches.into_iter().for_each(&mut push);
            if end == code.end {
                return;
            }
            // `if … end ++ …`: what the branch gives was just taken, and the rest goes on.
            surface.replace_range(..end - code.start, &"x".repeat(end - code.start));
        }

        // The loosest operator first.
        if let Some(sign) = regex!(r"[^=!<>~|&+*/^.:-]=(?:[^=~>]|$)").find(&surface) {
            return push(code.start + sign.start() + 2..code.end);
        }
        for operator in [
            regex!(r"\s\|\s"),
            regex!(r"\|\||\bor\b"),
            regex!(r"&&|\band\b"),
            regex!(r"\|>"),
            regex!(r"\+\+|--"),
        ] {
            let signs: Vec<_> = operator.find_iter(&surface).map(|m| m.range()).collect();
            if signs.is_empty() {
                continue;
            }
            let first = &surface[signs[0].clone()];
            if matches!(first, "&&" | "and") {
                // What is before the last of these is only given when it is nil or false.
                let last = signs[signs.len() - 1].end;
                return push(source.trimmed(code.start + last..code.start + surface.len()));
            }
            let is_pipe = first == "|>";
            let mut from = 0;
            let ends = signs.iter().map(|sign| (sign.start, sign.end));
            for (i, (end, start)) in ends.chain([(surface.len(), 0)]).enumerate() {
                let operand = source.trimmed(code.start + from..code.start + end);
                from = start;
                if is_pipe && i > 0 {
                    self.call(operand, true, next);
                } else {
                    next.push((operand, Role::Expression));
                }
            }
            return;
        }

        let is_whole = source.pairs.get(&code.start) == Some(&(code.end - 1));
        let inside = code.start + 1..code.end.saturating_sub(1);
        match source.shape.as_bytes()[code.start] {
            b'[' if is_whole => {
                for part in source.split(inside) {
                    if source.keyword(&part).is_none() {
                        push(part);
                    } else if !self.places.contains(&part.start) || source.has_tail(&part) {
                        self.computed = true;
                    }
                }
            }
            b'(' if is_whole => push(inside),
            b'{' if is_whole && self.places.contains(&code.start) => {}
            _ => self.call(code, false, next),
        }
    }

    /// What each branch of the `if`, `case` or the like at the start of `code` gives, and
    /// where it ends. `keyword` is how long that word is.
    fn branches(
        &self,
        code: &Range<usize>,
        surface: &str,
        keyword: usize,
    ) -> (Vec<Range<usize>>, usize) {
        let source = self.source;
        let inline = |parts: Vec<Range<usize>>| {
            let values = parts.iter().filter_map(|part| source.keyword(part));
            values
                .filter(|(name, _)| matches!(*name, "do" | "else"))
                .map(|(_, value)| value)
                .collect()
        };
        let key = regex!(r"\bdo:\s").find(surface).map(|key| key.start());
        let block = regex!(r"\bdo\s").find(surface).map(|word| word.end() - 1);
        if let Some(start) = block.filter(|block| key.is_none_or(|key| *block < key)) {
            let Some(end) = regex!(r"\bend\b").find_at(surface, start) else {
                return (Vec::new(), code.end);
            };
            let inside = code.start + start..code.start + end.start();
            return (source.results(inside), code.start + end.end());
        }
        if key.is_some() {
            return (inline(source.split(code.clone())), code.end);
        }
        match source.pairs.get(&(code.start + keyword)) {
            Some(close) => {
                let inside = code.start + keyword + 1..*close;
                (inline(source.split(inside)), close + 1)
            }
            None => (Vec::new(), code.end),
        }
    }

    /// The variable `name` of the function around `at`, looked for only the first time.
    fn variable(&mut self, name: &'a str, at: usize) -> Option<Rc<Variable>> {
        let source = self.source;
        let clause = source.clause(at);
        let key = (clause.map(|(head, _)| head.start), name);
        let work = &mut self.work;
        let look = || source.variable(name, clause, work).map(Rc::new);
        self.variables.entry(key).or_insert_with(look).clone()
    }

    /// Account for `code`, a name or a call, which is given what is before it when it is
    /// `piped`.
    fn call(&mut self, code: Range<usize>, piped: bool, next: &mut Vec<(Range<usize>, Role)>) {
        let source = self.source;
        let shape = &source.shape[code.clone()];
        let Some(name) = regex!(r"^@?[A-Za-z_][\w.]*[?!]?").find(shape) else {
            self.computed |= !code.is_empty();
            return;
        };
        let (name, rest) = (name.as_str(), code.start + name.end()..code.end);
        let after = &source.shape[rest.clone()];
        let is_call = source.pairs.get(&rest.start) == Some(&(code.end - 1));
        let arguments = if is_call {
            source.split(rest.start + 1..rest.end - 1)
        } else if after.is_empty() || after.starts_with(char::is_whitespace) {
            source.split(rest)
        } else {
            self.computed = true;
            return;
        };
        let is_bare = !is_call && arguments.is_empty();
        if let Some(attribute) = name.strip_prefix('@') {
            match source.attributes.get(attribute) {
                Some(values) => next.extend(values.iter().cloned().map(|at| (at, Role::List))),
                None => self.elsewhere = true,
            }
            self.computed |= !is_bare;
            return;
        }
        if let Some((module, function)) = name.split_once('.') {
            if module == "Mix" && function == "raise" {
                return;
            }
            if !matches!(module, "Enum" | "Keyword" | "List" | "Stream" | "Kernel") {
                self.elsewhere = true;
                return;
            }
            // These give what they are given, or less of it.
            let taken = match function {
                "concat" | "merge" | "flatten" => arguments.len(),
                "dedup" | "dedup_by" | "delete" | "drop" | "drop_while" | "filter" | "reject"
                | "reverse" | "shuffle" | "slice" | "sort" | "sort_by" | "take" | "take_while"
                | "to_list" | "uniq" | "uniq_by" | "wrap" => usize::from(!piped),
                _ => {
                    self.computed = true;
                    return;
                }
            };
            let taken = arguments.into_iter().take(taken);
            next.extend(taken.map(|at| (at, Role::Expression)));
            return;
        }
        if matches!(name, "nil" | "true" | "false" | "raise" | "throw") {
            return;
        }
        // These are Elixir's own, and change what they are given.
        if matches!(name, "elem" | "hd" | "put_elem" | "then" | "tl") {
            self.computed = true;
            return;
        }
        let variable = is_bare.then(|| self.variable(name, code.start)).flatten();
        let function = source.functions.get(name);
        self.elsewhere |= variable.is_none() && function.is_none();
        if let Some(variable) = variable {
            self.computed |= variable.is_part;
            next.extend(variable.values.iter().map(|at| (at.clone(), Role::List)));
        }
        let bodies = function.into_iter().flatten().cloned();
        next.extend(bodies.map(|at| (at, Role::List)));
    }

    /// Read every dependency written in `code`, and return where the tuples are.
    fn entries(&mut self, code: Range<usize>) -> Vec<Range<usize>> {
        let source = self.source;
        let bytes = source.shape.as_bytes();
        let mut tuples = Vec::new();
        let mut at = code.start;
        while at < code.end {
            let open = at;
            at += 1;
            match bytes[open] {
                b'{' if self.tuple(open) => {
                    at = source.pairs[&open];
                    tuples.push(open..at);
                }
                b'[' => self.keywords(open),
                _ => {}
            }
        }
        tuples
    }

    /// Read the tuple that opens at `open`. False when it is not a dependency.
    fn tuple(&mut self, open: usize) -> bool {
        let source = self.source;
        let close = source.pairs[&open];
        let Some(caps) =
            regex!(r#"^\{\s*:(?:(\w+)|"([^"]*)")\s*,"#).captures(&source.shape[open..])
        else {
            return false;
        };
        // `{:ok, x} -> …`, `{:ok, x} <- …` and `{:ok, x} = …` take a value apart.
        let after = source.shape[close + 1..].trim_start();
        if ["->", "<-", "when "]
            .iter()
            .any(|word| after.starts_with(word))
            || (after.starts_with('=') && !after.starts_with("=="))
        {
            return false;
        }
        let Some(name) = caps.get(1).or_else(|| caps.get(2)) else {
            return false;
        };
        let name = &source.text[open + name.start()..open + name.end()];
        let values = source.split(open + caps[0].len()..close);
        self.dependency(open, name, &values)
    }

    /// Read the `name: value` entries of the list that opens at `open`, unless they are the
    /// options of a dependency.
    fn keywords(&mut self, open: usize) {
        let source = self.source;
        let entries: Vec<_> = source
            .split(open + 1..source.pairs[&open])
            .into_iter()
            .filter_map(|part| Some((part.start, source.keyword(&part)?)))
            .collect();
        if entries.iter().any(|(_, (name, _))| OPTIONS.contains(name)) {
            return;
        }
        for (at, (name, value)) in entries {
            // As a requirement or a list of options. `[debug: true]` is neither.
            if source.shape[value.clone()].starts_with(['"', '[']) {
                self.dependency(at, name, &[value]);
            }
        }
    }

    /// The requirements that `name`, an attribute or a function of this file, can stand for.
    /// `None` when it can be anything else.
    fn named_requirement(&self, name: &str) -> Option<Vec<Range<usize>>> {
        let source = self.source;
        let values = match name.strip_prefix('@') {
            Some(name) => source.attributes.get(name),
            None => source
                .functions
                .get(name.strip_suffix("()").unwrap_or(name)),
        }?;
        let literal = |value: &Range<usize>| source.literal(&source.trimmed(value.clone()));
        values.iter().map(literal).collect()
    }

    /// Read the dependency at `at` on `app`, given what follows its name: a requirement,
    /// options, or both. False when that is neither.
    fn dependency(&mut self, at: usize, app: &str, values: &[Range<usize>]) -> bool {
        let source = self.source;
        let Some(first) = values.first() else {
            return false;
        };
        let shape = &source.shape[first.clone()];
        let mut unread = false;
        let mut requirement = None;
        let mut options = &values[1..];
        if shape.starts_with('[') || source.keyword(first).is_some() {
            options = values;
        } else if shape.starts_with('"') {
            requirement = source.literal(first).map(|at| (at, true));
        } else if shape.starts_with([':', '{', '%', '_']) || shape.as_bytes()[0].is_ascii_digit() {
            return false;
        } else if let Some(literals) = self.named_requirement(shape) {
            // Written elsewhere, where it may not be this dependency's alone.
            if let [literal] = &literals[..] {
                requirement = Some((literal.clone(), false));
            }
        } else if shape != "nil" && !shape.starts_with('~') {
            // It may as well be the options.
            unread = true;
        }

        let mut keys = Vec::new();
        for part in options {
            let listed = source.shape[part.clone()].starts_with('[')
                && source.pairs[&part.start] == part.end - 1;
            let parts = match listed {
                true => source.split(part.start + 1..part.end - 1),
                false => vec![part.clone()],
            };
            for part in parts {
                match source.keyword(&part) {
                    Some((key, _)) => keys.push(key),
                    None => unread = true,
                }
            }
        }
        let has = |names: &[&str]| keys.iter().any(|key| names.contains(key));
        let text = match (options.first(), options.last()) {
            (Some(first), Some(last)) => &source.code[first.start..last.end],
            _ => "",
        };
        let identity = identity(text);
        let is_git = has(&["git", "github"]);
        let is_local = has(&["path", "in_umbrella"]);

        let mut item = Item::locked(app, None);
        item.kind = DependencyKind::Normal;
        item.source = if is_git {
            PackageSource::Git
        } else if is_local {
            PackageSource::Local
        } else if unread || identity.unread {
            PackageSource::Unidentified
        } else {
            PackageSource::Registry
        };
        item.registry = identity.repository;
        if let Some(name) = identity.name.filter(|name| name != app) {
            item.name = name;
            item.alias = Some(app.to_owned());
        }
        let (place, length) = match &requirement {
            Some((text, true)) => (text.start, text.len()),
            _ => (at, 0),
        };
        let (line, start) = offset_to_line_col(&self.starts, place);
        item.version_line = line;
        item.version_col_start = start;
        item.version_col_end = start + length;
        if let Some((text, _)) = requirement {
            item.version_constraint = source.text[text].to_owned();
        }
        if self.places.insert(at) {
            self.found.push((at, item));
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(content: &str) -> ParsedManifest {
        MixExsParser.parse(content).unwrap()
    }

    fn sliced<'a>(content: &'a str, item: &Item) -> &'a str {
        let line = content.lines().nth(item.version_line).unwrap();
        &line[item.version_col_start..item.version_col_end]
    }

    #[test]
    fn parses_registry_deps_and_positions() {
        let content = "  defp deps do\n    [\n      {:phoenix, \"~> 1.7.10\"},\n      {:ecto_sql, \"~> 3.10\", only: :test},\n      {:jason, \">= 1.0.0\"}\n    ]\n  end\n";
        let m = parse(content);
        let names: Vec<&str> = m.items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, vec!["phoenix", "ecto_sql", "jason"]);

        let phoenix = m.items.iter().find(|i| i.name == "phoenix").unwrap();
        assert_eq!(phoenix.version_constraint, "~> 1.7.10");
        assert_eq!(sliced(content, phoenix), "~> 1.7.10"); // quotes excluded
        assert_eq!(phoenix.source, PackageSource::Registry);
    }

    #[test]
    fn options_say_which_package_and_which_repository() {
        let m = parse(
            r#"[
  {:my_ecto, "~> 3.0", only: [:dev, :test], hex: :ecto},
  {:quoted, "~> 1.0", [hex: "published"]},
  {:secret, "1.0.0",
    organization: "acme"},
  {:own, "1.0.0", repo: "acme"},
  {:plain, "1.0.0", repo: "hexpm", hex: :plain},
  {:last, "1.0.0"}
]
"#,
        );
        let read: Vec<_> = m
            .items
            .iter()
            .map(|i| (i.name.as_str(), i.alias.as_deref(), i.registry.as_deref()))
            .collect();
        assert_eq!(
            read,
            [
                ("ecto", Some("my_ecto"), None),
                ("published", Some("quoted"), None),
                ("secret", None, Some("hexpm:acme")),
                ("own", None, Some("acme")),
                ("plain", None, None),
                ("last", None, None),
            ]
        );
    }

    #[test]
    fn an_option_that_cannot_be_read_leaves_the_package_unidentified() {
        for option in [
            "organization: @org",
            "repo: repo()",
            "hex: @name",
            "[only: :dev, organization: @org]",
            r##"hex: "#{@prefix}_secret""##,
            r#"hex: "acme_" <> @name"#,
            "organization:\n      @org",
        ] {
            let m = parse(&format!(
                r#"[{{:secret, "1.0.0", {option}}}, {{:open, "1.0.0"}}]"#
            ));
            let read: Vec<_> = m
                .items
                .iter()
                .map(|i| (i.name.as_str(), i.source, i.is_checkable()))
                .collect();
            assert_eq!(
                read,
                [
                    ("secret", PackageSource::Unidentified, false),
                    ("open", PackageSource::Registry, true),
                ],
                "{option}"
            );
        }
    }

    /// `(declared name, requirement, source)` of each dependency.
    fn read(content: &str) -> Vec<(String, String, PackageSource)> {
        let row = |i: Item| (i.declared_name().to_owned(), i.version_constraint, i.source);
        parse(content).items.into_iter().map(row).collect()
    }

    fn names(content: &str) -> Vec<String> {
        read(content).into_iter().map(|(name, ..)| name).collect()
    }

    fn project(deps: &str) -> String {
        format!(
            "defmodule A.MixProject do\n  use Mix.Project\n\n  def project do\n    [app: :a, \
             version: \"0.1.0\", deps: deps()]\n  end\n\n  defp deps do\n    {deps}\n  end\nend\n"
        )
    }

    #[test]
    fn every_form_of_entry_gives_an_item() {
        let content = project(
            r#"[
      {:phoenix, "~> 1.7"},
      {:local, path: "../local"},
      {:remote, git: "https://example.com/r.git", tag: "v1"},
      {:forked, github: "org/repo"},
      {:both, "~> 1.0", github: "org/both"},
      {:listed, [github: "org/listed"]},
      {:sibling, in_umbrella: true},
      {:any, only: :dev},
      {:"quoted-app", ">= 0.0.0"},
      {:nested, "~> 2.0", system_env: [{"path", "x"}, {:git, "y"}]},
      {:computed, "~> " <> minor()},
      {:interpolated, "~> #{minor()}.0"},
      {:sigil, ~s(~> 1.0)},
      {:unknown, options()},
      {:unknown_options, "~> 1.0", options()}
    ]"#,
        );
        use PackageSource::{Git, Local, Registry, Unidentified};
        let row = |name: &str, version: &str, source| (name.to_owned(), version.to_owned(), source);
        assert_eq!(
            read(&content),
            [
                row("phoenix", "~> 1.7", Registry),
                row("local", "", Local),
                row("remote", "", Git),
                row("forked", "", Git),
                row("both", "~> 1.0", Git),
                row("listed", "", Git),
                row("sibling", "", Local),
                row("any", "", Registry),
                row("quoted-app", ">= 0.0.0", Registry),
                row("nested", "~> 2.0", Registry),
                row("computed", "", Registry),
                row("interpolated", "", Registry),
                row("sigil", "", Registry),
                row("unknown", "", Unidentified),
                row("unknown_options", "~> 1.0", Unidentified),
            ]
        );
        for item in &parse(&content).items {
            if item.is_rewritable() {
                assert_eq!(sliced(&content, item), item.version_constraint);
            }
        }
    }

    #[test]
    fn a_comment_or_an_unrelated_tuple_is_not_a_dependency() {
        let content = r##"
defmodule A.MixProject do
  use Mix.Project
  @moduledoc """
  Add `{:documented, "~> 1.0"}` to your deps. # {:heredoc, "1.0"}
  """

  def project do
    [
      app: :a,
      deps: deps(),
      docs: [deps: [ecto: "https://hexdocs.pm/ecto"], extras: [{:"README.md", [title: "A"]}]],
      description: "say \"{:described, \"1.0\"}\" # not a comment",
      aliases: [setup: ["deps.get"]]
    ]
  end

  defp check(?"), do: {:error, "message"}
  defp check(_), do: {:warning, "text"}

  defp deps do
    # {:commented, "~> 1.0"},
    case :os.type() do
      {:unix, "x"} -> []
      {:win32, _} -> []
    end ++
      [
        {:kept, "~> 1.0"}, # {:trailing, "~> 1.0"}
        {:hash, "~> 1.0", path: "a#b"}
      ]
  end
end
"##;
        assert_eq!(names(content), ["kept", "hash"]);
        assert!(parse(content).gaps.is_empty());
    }

    #[test]
    fn the_list_is_followed_through_functions_attributes_and_branches() {
        let content = r#"
defmodule A.MixProject do
  @version "~> 1.5"
  @shared [
    {:attribute, "~> 1.0"}
  ]
  def project, do: [app: :a, deps: dependencies(Mix.env()) ++ @shared]
  defp dependencies(:test), do: [{:clause, "~> 1.0"}]
  defp dependencies(_) do
    extra = if ci?(), do: [{:branch, "~> 1.0"}], else: []
    [{:versioned, @version}] ++ extra ++ dev_deps()
  end
  defp dev_deps, do: [keyword: "~> 1.0", options: [github: "a/b"]]
  defp ci?, do: System.get_env("CI") != nil
  defp unused, do: [{:unused, "~> 1.0"}]
end
"#;
        let m = parse(content);
        let read: Vec<_> = m
            .items
            .iter()
            .map(|i| (i.name.as_str(), i.version_constraint.as_str()))
            .collect();
        assert_eq!(
            read,
            [
                ("attribute", "~> 1.0"),
                ("clause", "~> 1.0"),
                ("branch", "~> 1.0"),
                ("versioned", "~> 1.5"),
                ("keyword", "~> 1.0"),
                ("options", ""),
            ]
        );
        assert!(m.gaps.is_empty(), "{:?}", m.gaps);
        assert!(!m.items[3].is_rewritable(), "the attribute may be shared");
    }

    #[test]
    fn a_requirement_a_function_gives_is_not_taken_for_options() {
        let content = r#"
  defp deps, do: [{:one, one()}, {:two, two()}, {:other, other()}]
  defp one, do: "~> 1.0"
  if Version.match?(System.version(), "~> 1.17") do
    defp two, do: "~> 1.0 or ~> 2.0"
  else
    defp two, do: "~> 1.0"
  end
  defp other, do: [organization: "acme"]
"#;
        let row = |name: &str, version: &str, source| (name.to_owned(), version.to_owned(), source);
        assert_eq!(
            read(content),
            [
                row("one", "~> 1.0", PackageSource::Registry),
                row("two", "", PackageSource::Registry),
                row("other", "", PackageSource::Unidentified),
            ]
        );
        assert!(parse(content).items.iter().all(|i| !i.is_rewritable()));

        let block = "defp deps, do: if ci?() do\n  a()\nelse\n  [{:b, nil}]\nend\ndefp a, do: [\n  {:a, nil}\n]\n++ [{:c, nil}]\n";
        assert_eq!(names(block), ["b", "a", "c"]);
    }

    #[test]
    fn a_list_from_other_code_is_a_gap() {
        for deps in [
            "Shared.deps()",
            "Shared.deps() ++ [{:a, \"1.0.0\"}]",
            "[{:a, \"1.0.0\"}] ++ Shared.deps(:dev)",
            "[{:a, \"1.0.0\"}] ++ @undefined",
            "if ci?(), do: Shared.deps(), else: []",
            "Enum.concat([{:a, \"1.0.0\"}], Shared.deps())",
            "imported()",
            "base = Shared.deps()\n    base ++ [{:a, \"1.0.0\"}]",
        ] {
            assert_eq!(parse(&project(deps)).gaps.len(), 1, "{deps}");
        }
        for deps in [
            "[]",
            "Enum.reject([{:a, \"1.0.0\"}], &is_nil/1)",
            "[{:a, \"1.0.0\"}] ++ if(x(), do: [], else: [])",
            "[{:a, path: root()}]\n  end\n  defp root do\n    Path.expand(\"..\")",
            "if env() == :dev, do: [], else: []\n  end\n  defp env do\n    Mix.env()",
        ] {
            assert!(parse(&project(deps)).gaps.is_empty(), "{deps}");
        }
        let whole = "defmodule A do\n  def project, do: Shared.project()\nend\n";
        assert_eq!(parse(whole).gaps.len(), 1);
        let none = "defmodule A do\n  def project, do: [app: :a]\nend\n";
        assert!(parse(none).gaps.is_empty());
    }

    /// A project whose functions are `functions`.
    fn module(functions: &str) -> String {
        format!("defmodule A.MixProject do\n  use Mix.Project\n{functions}\nend\n")
    }

    #[test]
    fn the_list_is_found_where_project_does_not_write_it() {
        let libs = "\n  defp libs, do: [{:plug, \"1.0.0\"}]";
        for project in [
            "def project, do: base()\n  defp base, do: [app: :a, deps: libs()]",
            "def project, do: [app: :a] ++ [{:deps, libs()}]",
            "def project, do: [{:app, :a}, {:deps, libs()}]",
            "def project, do: [\"app\": :a, \"deps\": libs()]",
            "def project, do: Keyword.merge(base(), docs: [deps: [ecto: \"url\"]])\n  \
             defp base, do: [deps: libs()]",
            "def project, do: @project\n  @project [app: :a, deps: [{:plug, \"1.0.0\"}]]",
            "def project do\n    list = libs()\n    [app: :a, deps: list]\n  end",
            "def project do\n    [app: :a, docs: docs(), deps: libs()]\n  end\n  \
             defp docs, do: [deps: [ecto: \"url\"]]",
        ] {
            let content = module(&format!("  {project}{libs}"));
            assert_eq!(names(&content), ["plug"], "{project}");
            assert!(parse(&content).gaps.is_empty(), "{project}");
        }
        for project in [
            "def project, do: [app: :a] ++ options()\n  defp options, do: [version: \"1\"]",
            "def project, do: Keyword.put([app: :a], :deps, libs())",
            "def project, do: [app: :a, docs: [deps: libs()]] ++ Shared.options()",
            "def project, do: project(Mix.env())\n  defp project(_), do: Shared.options()",
            "def project(:a), do: [deps: []]\n  def project(_), do: Shared.options()",
            "def project, do: [app: :a, version: \"1\" | base()]\n  defp base, do: [deps: libs()]",
            "def other, do: [app: :a]",
        ] {
            let content = module(&format!("  {project}{libs}"));
            assert_eq!(parse(&content).gaps.len(), 1, "{project}");
        }
        assert_eq!(parse(&module("  use Shared.Project")).gaps.len(), 1);
    }

    #[test]
    fn an_entry_whose_name_cannot_be_read_is_a_gap() {
        for deps in [
            "for app <- @apps, do: {app, \"~> 1.0\"}",
            "for app <- @apps do\n      {app, \"~> 1.0\"}\n    end",
            "Enum.map([:plug, :ecto], &{&1, \"~> 1.0\"})",
            "[:plug, :ecto] |> Enum.map(fn app -> {app, \"~> 1.0\"} end)",
            "[dep(:plug, \"~> 1.0\")]\n  end\n  defp dep(name, v) do\n    {name, v}",
            "[{:a, \"1.0.0\"}, {name(), \"1.0.0\"}]",
            "[{:a, \"1.0.0\"}, {:\"a#{x()}\", \"1.0.0\"} | tail()]",
            "[a: \"1.0.0\", b: version()]",
            "[:plug]",
            "[a: \"1.0.0\", b: \"1.0.0\" | tail()]",
            "for dep <- [{:a, \"1.0.0\"}], do: put_elem(dep, 0, name())",
        ] {
            let gaps = parse(&project(deps)).gaps;
            assert!(!gaps.is_empty(), "{deps}");
        }
        let named = "[dep(\"~> 1.0\")]\n  end\n  defp dep(v) do\n    {:plug, v}";
        assert_eq!(names(&project(named)), ["plug"]);
        assert!(parse(&project(named)).gaps.is_empty());
    }

    #[test]
    fn every_part_of_the_list_is_accounted_for() {
        for deps in [
            "[Shared.package(:plug), Shared.package(:ecto)]",
            "[{:a, \"1.0.0\"}, Shared.package(:ecto)]",
            "{deps, _} = Code.eval_file(\"deps.exs\")\n    deps",
            "[deps | _] = Shared.all()\n    deps",
            "%{list: deps} = Shared.all()\n    [{:a, \"1.0.0\"}] ++ deps",
            "deps = Shared.all()\n    deps",
            "deps =\n      if ci?() do\n        Shared.all()\n      end\n    deps",
            "case Shared.all() do\n      {:ok, deps} -> deps\n      _ -> []\n    end",
            "with {:ok, deps} <- Shared.all(), do: deps",
            "Shared.all() |> Enum.reject(&is_nil/1)",
            "[{:a, \"1.0.0\"}] |> Enum.concat(Shared.all())",
            "[{:a, \"1.0.0\"}] |> Shared.more()",
            "if ci?() do\n      Shared.all()\n    else\n      []\n    end",
            "if ci?(), do: [], else: Shared.all()",
            "case ci?() do\n      true ->\n        x = 1\n        Shared.all()\n      _ -> []\n    end",
            "@list ++ []\n  end\n  @list Shared.all()\n  def a do\n    []",
            "all([])\n  end\n  defp all(deps) do\n    deps",
            "[{:a, \"1.0.0\"}]\n    |> Enum.map(&rename/1)",
        ] {
            assert_eq!(parse(&project(deps)).gaps.len(), 1, "{deps}");
        }
        for deps in [
            "deps = [{:a, \"1.0.0\"}]\n    deps = if ci?(), do: deps ++ [{:b, nil}], else: deps\n    deps",
            "[{:a, \"1.0.0\"}, if(ci?(), do: {:b, nil})]\n    |> Enum.reject(&is_nil/1)",
            "[{:a, \"1.0.0\"}, b()] |> List.flatten()\n  end\n  defp b do\n    [{:b, nil}]",
            "[\n      {:a, \"1.0.0\"}\n      | @more\n    ]\n  end\n  @more [b: \"1.0.0\"]\n  def c do\n    []",
            "case ci?() do\n      true -> [{:a, \"1.0.0\"}]\n      _ ->\n        x = Shared.any()\n        [{:b, x}]\n    end",
            "@list\n  end\n  @list [{:a, \"1.0.0\"}]\n        ++ [{:b, \"1.0.0\"}]\n  def c do\n    []",
        ] {
            let content = project(deps);
            assert_eq!(names(&content), ["a", "b"], "{deps}");
            assert!(parse(&content).gaps.is_empty(), "{deps}");
        }
    }

    #[test]
    fn a_condition_before_and_gives_no_dependency() {
        for deps in [
            "[Mix.env() == :dev && {:jason, \"1.4.4\"}] |> Enum.filter(& &1)",
            "[System.get_env(\"X\") && {:jason, \"1.4.4\"}] |> Enum.filter(& &1)",
            "[(ci?() and Mix.env() == :dev and {:jason, \"1.4.4\"}) || nil]",
        ] {
            let content = project(deps);
            assert_eq!(names(&content), ["jason"], "{deps}");
            assert!(parse(&content).gaps.is_empty(), "{deps}");
        }
        for deps in [
            "[ci?() && Shared.package(:jason)]",
            "[ci?() and nil || Shared.package(:jason)]",
        ] {
            assert_eq!(parse(&project(deps)).gaps.len(), 1, "{deps}");
        }
    }

    #[test]
    fn looking_for_variables_ends_quickly() {
        let plug = "a = {:plug, \"1.0.0\"}\n";
        let start = std::time::Instant::now();
        // One name, however often it is there, is looked for once.
        let list = format!("{plug}[{}]", "a,".repeat(50_000));
        for content in [list.clone(), project(&list)] {
            assert_eq!(names(&content), ["plug"]);
            assert!(parse(&content).gaps.is_empty());
        }
        // Too many names, or too many values of one, are given up on.
        let others: String = (0..20_000).map(|i| format!("a{i},")).collect();
        for content in [
            format!("{plug}[a,{others}]"),
            format!("{}[a]", plug.repeat(20_000)),
        ] {
            assert!(!parse(&content).gaps.is_empty());
        }
        // Far more than it takes, and far less than a scan for each name would.
        assert!(start.elapsed().as_secs() < 60, "{:?}", start.elapsed());
    }

    #[test]
    fn text_that_is_not_elixir_is_an_error() {
        for bad in [
            "[{:a, \"1.0.0\"}",
            "[{:a, \"1.0.0\"]}",
            "[{:a, \"1.0.0}]",
            "~r/[",
        ] {
            assert!(MixExsParser.parse(bad).is_err(), "accepted {bad:?}");
        }
        // Neither a stack nor an index gives out.
        assert!(MixExsParser.parse(&"\"#{".repeat(100_000)).is_err());
        assert!(MixExsParser.parse(&"{:a,".repeat(100_000)).is_err());
        for end in [
            "?", "~", "?\\", "é ?é", "~a", "#", "deps:", "@a ", "def a do",
        ] {
            let _ = MixExsParser.parse(end);
        }
        let deep = format!("{}{}", "{:a,".repeat(20_000), "}".repeat(20_000));
        assert!(parse(&deep).items.is_empty());
        for (open, close) in [("[", "]"), ("(", ")"), ("if a do ", " end")] {
            let deep = format!("{}{}", open.repeat(20_000), close.repeat(20_000));
            let _ = MixExsParser.parse(&deep);
        }
    }
}
