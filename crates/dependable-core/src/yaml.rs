//! Reading YAML into plain values.

use saphyr_parser::{Event, Parser, ScalarStyle};
use serde_json::{Map, Value};

use crate::error::ParseError;
use crate::parsers::json_scan::JsonStringValue;

/// Deeper than any real lockfile, and shallow enough that nothing walking the result
/// can exhaust the stack.
const MAX_DEPTH: usize = 64;

/// Every document in `content`. Scalars are strings exactly as written, so `1.10` is
/// not rounded to a number.
///
/// Aliases are an error: no package manager writes them, and expanding them is how a
/// small file becomes an enormous one.
pub(crate) fn documents(content: &str) -> Result<Vec<Value>, ParseError> {
    let malformed = |why: String| ParseError::Structural(format!("invalid YAML: {why}"));
    let mut documents = Vec::new();
    let mut open: Vec<Open> = Vec::new();
    for event in Parser::new_from_str(content.strip_prefix('\u{feff}').unwrap_or(content)) {
        let (event, span) = event.map_err(|e| malformed(e.to_string()))?;
        let value = match event {
            Event::Scalar(text, ..) => Value::String(text.into_owned()),
            Event::Alias(_) => {
                return Err(malformed(format!(
                    "line {} uses an alias, which is not supported",
                    span.start.line()
                )));
            }
            Event::SequenceStart(..) | Event::MappingStart(..) => {
                if open.len() == MAX_DEPTH {
                    return Err(malformed(format!("nested more than {MAX_DEPTH} levels")));
                }
                open.push(match event {
                    Event::SequenceStart(..) => Open::Sequence(Vec::new()),
                    _ => Open::Mapping(Map::new(), None),
                });
                continue;
            }
            Event::SequenceEnd | Event::MappingEnd => match open.pop() {
                Some(Open::Sequence(items)) => Value::Array(items),
                Some(Open::Mapping(map, _)) => Value::Object(map),
                None => continue,
            },
            _ => continue,
        };
        match open.last_mut() {
            None => documents.push(value),
            Some(Open::Sequence(items)) => items.push(value),
            Some(Open::Mapping(map, key @ None)) => {
                let Value::String(name) = value else {
                    return Err(malformed(format!(
                        "line {} uses a key that is not a string",
                        span.start.line()
                    )));
                };
                if map.contains_key(&name) {
                    return Err(malformed(format!(
                        "line {} repeats the key `{name}`",
                        span.start.line()
                    )));
                }
                *key = Some(name);
            }
            Some(Open::Mapping(map, key)) => {
                map.insert(key.take().unwrap_or_default(), value);
            }
        }
    }
    Ok(documents)
}

/// Every string value in the first document of a manifest, with its path and where its
/// text is, in document order.
pub(crate) fn strings(content: &str) -> Result<Vec<JsonStringValue>, ParseError> {
    // Refuses what the walk below would have to guess about.
    documents(content)?;
    let bom = if content.starts_with('\u{feff}') {
        3
    } else {
        0
    };
    let text = &content[bom..];
    // YAML also ends a line at a lone carriage return.
    let bytes = text.as_bytes();
    let starts: Vec<usize> = std::iter::once(0)
        .chain((1..=bytes.len()).filter(|&at| {
            bytes[at - 1] == b'\n' || (bytes[at - 1] == b'\r' && bytes.get(at) != Some(&b'\n'))
        }))
        .collect();
    let offset = |line: usize, column: usize| {
        let start = starts.get(line - 1).copied().unwrap_or(text.len());
        let rest = &text[start..];
        start
            + rest
                .char_indices()
                .nth(column)
                .map_or(rest.len(), |(at, _)| at)
    };
    let mut out = Vec::new();
    // The path to each open container's current value; the last part of a mapping's is
    // empty while its key is awaited.
    let mut path: Vec<Option<String>> = Vec::new();
    let mut sequences: Vec<Option<usize>> = Vec::new();
    for event in Parser::new_from_str(text) {
        let (event, span) =
            event.map_err(|e| ParseError::Structural(format!("invalid YAML: {e}")))?;
        match event {
            Event::DocumentEnd => break,
            Event::Scalar(value, style, ..) => {
                if let (Some(slot @ None), Some(None)) = (path.last_mut(), sequences.last()) {
                    *slot = Some(value.into_owned());
                    continue;
                }
                let quoted = matches!(style, ScalarStyle::SingleQuoted | ScalarStyle::DoubleQuoted);
                let start = offset(span.start.line(), span.start.col()) + usize::from(quoted);
                let verbatim = text
                    .get(start..)
                    .is_some_and(|rest| rest.starts_with(value.as_ref()));
                out.push(JsonStringValue {
                    path: path.iter().flatten().cloned().collect(),
                    content_start: bom + start,
                    content_end: bom + start + if verbatim { value.len() } else { 0 },
                    escaped: !verbatim,
                    value: value.into_owned(),
                });
            }
            Event::SequenceStart(..) => {
                path.push(Some("0".to_owned()));
                sequences.push(Some(0));
                continue;
            }
            Event::MappingStart(..) => {
                path.push(None);
                sequences.push(None);
                continue;
            }
            Event::SequenceEnd | Event::MappingEnd => {
                path.pop();
                sequences.pop();
            }
            _ => continue,
        }
        // A value is complete: on to the next key, or the next index.
        match (path.last_mut(), sequences.last_mut()) {
            (Some(slot), Some(None)) => *slot = None,
            (Some(slot), Some(Some(index))) => {
                *index += 1;
                *slot = Some(index.to_string());
            }
            _ => {}
        }
    }
    Ok(out)
}

enum Open {
    Sequence(Vec<Value>),
    /// The entries so far, and the key waiting for its value.
    Mapping(Map<String, Value>, Option<String>),
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn every_document_is_read_and_scalars_stay_as_written() {
        let read = documents("---\na: 1.10\n---\nb: {c: [x, 'y']}\nd:\n").unwrap();
        assert_eq!(
            read,
            [
                json!({"a": "1.10"}),
                json!({"b": {"c": ["x", "y"]}, "d": ""})
            ]
        );
    }

    #[test]
    fn a_lone_carriage_return_ends_a_line() {
        let text = "a: 1\rb: \"2\"\r\nc: 3";
        let found: Vec<_> = strings(text)
            .unwrap()
            .iter()
            .map(|s| text[s.content_start..s.content_end].to_owned())
            .collect();
        assert_eq!(found, ["1", "2", "3"]);
    }

    #[test]
    fn what_cannot_be_read_faithfully_is_an_error() {
        for bad in [
            "a: &x 1\nb: *x\n",
            "a: 1\na: 2\n",
            "a: [1\n",
            "? [a]\n: 1\n",
        ] {
            assert!(documents(bad).is_err(), "accepted {bad:?}");
        }
        assert!(documents(&"[".repeat(100_000)).is_err());
    }
}
