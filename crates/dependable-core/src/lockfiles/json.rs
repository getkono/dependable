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

/// The entries of the object at `value[key]`, or none where there is no such key.
///
/// # Errors
/// When `value` or what is at `key` is not an object: whatever it lists was not read.
pub(crate) fn entries<'a>(
    value: &'a Value,
    key: &str,
) -> Result<impl Iterator<Item = (&'a String, &'a Value)> + use<'a>, ParseError> {
    let found = match value.as_object().map(|map| map.get(key)) {
        Some(None) => None,
        Some(Some(Value::Object(found))) => Some(found),
        _ => {
            return Err(ParseError::Structural(format!("`{key}` is not a map")));
        }
    };
    Ok(found.into_iter().flatten())
}

/// The names in each of `tables`, which are objects in `value`.
///
/// # Errors
/// As [`entries`].
pub(crate) fn names<'a>(value: &'a Value, tables: &[&str]) -> Result<Vec<&'a String>, ParseError> {
    let mut names = Vec::new();
    for table in tables {
        names.extend(entries(value, table)?.map(|(name, _)| name));
    }
    Ok(names)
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
/// Yarn's host is an alias of npm's own registry. Any other registry is kept, because the
/// package there need not be the one npm publishes under the same name. One host can serve
/// several, which are told apart by what comes before `/<name>/-/<file>`. A URL not laid out
/// that way gives its host alone.
///
/// [`LockedPackage::source`]: crate::lockfiles::LockedPackage::source
pub(crate) fn tarball_source(url: &str) -> String {
    let Some((scheme, host, path)) = web_address(url) else {
        return url.to_owned();
    };
    match host {
        "registry.npmjs.org" | "registry.yarnpkg.com" => NPM_SOURCE.to_owned(),
        host => {
            let registry = path
                .rsplit_once("/-/")
                .map(|(package, _)| match package.rsplit_once('/') {
                    // `@scope/name` is two segments, unless its slash is escaped.
                    Some((scope, _))
                        if scope.rsplit('/').next().unwrap_or(scope).starts_with('@') =>
                    {
                        scope.rsplit_once('/').map_or("", |(before, _)| before)
                    }
                    Some((before, _)) => before,
                    None => "",
                })
                .filter(|registry| !registry.is_empty() && !registry.contains('@'));
            match registry {
                Some(registry) => format!("registry+{scheme}://{host}{registry}/"),
                None => format!("registry+{scheme}://{host}/"),
            }
        }
    }
}

/// The scheme, host and path of an `http` or `https` URL.
///
/// Userinfo and the query are left out: either can be a credential, and what is made of
/// this is printed.
pub(crate) fn web_address(url: &str) -> Option<(&str, &str, &str)> {
    let (scheme @ ("http" | "https"), rest) = url.split_once("://")? else {
        return None;
    };
    let rest = rest.split(['?', '#']).next().unwrap_or_default();
    let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    Some((
        scheme,
        authority.rsplit('@').next().unwrap_or_default(),
        path,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tarball_names_the_registry_it_is_in_and_not_only_the_host() {
        for (url, source) in [
            ("https://registry.yarnpkg.com/a/-/a-1.0.0.tgz", NPM_SOURCE),
            (
                "https://u:p@nexus.corp/repository/npm-a/foo/-/foo-1.0.0.tgz?token=x",
                "registry+https://nexus.corp/repository/npm-a/",
            ),
            (
                "https://nexus.corp/repository/npm-a/@acme/foo/-/foo-1.0.0.tgz",
                "registry+https://nexus.corp/repository/npm-a/",
            ),
            (
                "https://nexus.corp/repository/npm-a/@acme%2ffoo/-/foo-1.0.0.tgz",
                "registry+https://nexus.corp/repository/npm-a/",
            ),
            (
                "https://npm.corp/@acme/foo/-/foo-1.0.0.tgz",
                "registry+https://npm.corp/",
            ),
            ("https://npm.corp/foo.tgz", "registry+https://npm.corp/"),
            ("file:foo.tgz", "file:foo.tgz"),
        ] {
            assert_eq!(tarball_source(url), source, "{url}");
        }
    }
}
