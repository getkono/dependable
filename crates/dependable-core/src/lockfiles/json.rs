//! Strict reading of JSON lockfiles.

use serde_json::{Map, Value};

use crate::error::ParseError;

/// Parse a JSON document whose top level is an object. `format` names it in errors.
pub(crate) fn object(content: &str, format: &str) -> Result<Map<String, Value>, ParseError> {
    let content = content.strip_prefix('\u{feff}').unwrap_or(content);
    match serde_json::from_str(content) {
        Ok(Value::Object(map)) => Ok(map),
        Ok(_) => Err(ParseError::Structural(format!("{format} is not an object"))),
        Err(e) => Err(ParseError::Structural(format!("{format}: {e}"))),
    }
}

/// `value[key]` as a string.
pub(crate) fn text<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value.get(key)?.as_str()
}

/// The keys of the object at `value[key]`, or none.
pub(crate) fn entries<'a>(
    value: &'a Value,
    key: &str,
) -> impl Iterator<Item = (&'a String, &'a Value)> + use<'a> {
    value
        .get(key)
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
}

/// JSON with comments and trailing commas, as Bun writes it, turned into plain JSON.
pub(crate) fn strip_jsonc(content: &str) -> String {
    let mut out = String::with_capacity(content.len());
    let mut chars = content.chars().peekable();
    let mut comma: Option<usize> = None;
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                comma = None;
                out.push(c);
                while let Some(c) = chars.next() {
                    out.push(c);
                    match c {
                        '\\' => out.extend(chars.next()),
                        '"' => break,
                        _ => {}
                    }
                }
            }
            '/' if chars.peek() == Some(&'/') => {
                while chars.peek().is_some_and(|&c| c != '\n') {
                    chars.next();
                }
            }
            '/' if chars.peek() == Some(&'*') => {
                chars.next();
                let mut last = ' ';
                for c in chars.by_ref() {
                    if last == '*' && c == '/' {
                        break;
                    }
                    last = c;
                }
                out.push(' ');
            }
            ',' => {
                comma = Some(out.len());
                out.push(c);
            }
            '}' | ']' => {
                if let Some(at) = comma.take() {
                    out.replace_range(at..=at, " ");
                }
                out.push(c);
            }
            c => {
                if !c.is_whitespace() {
                    comma = None;
                }
                out.push(c);
            }
        }
    }
    out
}

/// The source string for an npm package fetched from the public registry.
pub(crate) const NPM_SOURCE: &str = "registry+https://registry.npmjs.org/";

/// Where an npm tarball URL came from, as [`LockedPackage::source`] spells it.
///
/// Yarn's host is an alias of npm's own registry. Any other host is kept, because the
/// package there need not be the one npm publishes under the same name.
///
/// [`LockedPackage::source`]: crate::lockfiles::LockedPackage::source
pub(crate) fn tarball_source(url: &str) -> String {
    let Some((scheme @ ("http" | "https"), rest)) = url.split_once("://") else {
        return url.to_owned();
    };
    // Userinfo is a credential, and this string is printed.
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = authority.rsplit('@').next().unwrap_or_default();
    match host {
        "registry.npmjs.org" | "registry.yarnpkg.com" => NPM_SOURCE.to_owned(),
        host => format!("registry+{scheme}://{host}/"),
    }
}
