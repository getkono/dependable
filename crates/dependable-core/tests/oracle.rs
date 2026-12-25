//! Ranges and versions are judged as npm's `semver`, Python's `packaging` and
//! Go's `x/mod` judge them.
//!
//! The `.tsv` files are those libraries' own answers; the scripts beside them say how to
//! make them again.

use dependable_core::Ecosystem;
use dependable_core::semver::{compare_versions, npm, python};
use std::cmp::Ordering;

fn agree(wrong: &[String], asked: usize) {
    assert!(asked > 10_000, "only {asked} cases");
    let some: Vec<_> = wrong.iter().take(40).cloned().collect();
    assert!(
        wrong.is_empty(),
        "{} of {asked}:\n{}",
        wrong.len(),
        some.join("\n")
    );
}

#[test]
fn npm_ranges_match_npm() {
    let (mut wrong, mut asked) = (Vec::new(), 0);
    for line in include_str!("oracle/npm.tsv").lines() {
        let (text, answers) = line.split_once('\t').unwrap();
        let range = npm::Range::parse(text);
        if (answers == "invalid") != range.is_none() {
            wrong.push(format!("`{text}` valid: {}", range.is_some()));
        }
        let Some(range) = range.filter(|_| answers != "invalid") else {
            continue;
        };
        for answer in answers.split(' ') {
            let (expected, version) = answer.split_at(1);
            asked += 1;
            if range.contains(&version.parse().unwrap()) != (expected == "+") {
                wrong.push(format!("`{text}` {answer}"));
            }
        }
    }
    agree(&wrong, asked);
}

#[test]
fn python_specifiers_and_versions_match_packaging() {
    let (mut wrong, mut asked) = (Vec::new(), 0);
    for line in include_str!("oracle/python.tsv").lines() {
        let cells: Vec<&str> = line.split('\t').collect();
        if let ["order", a, expected, b] = cells[..] {
            asked += 1;
            let order = match compare_versions(Ecosystem::Python, a, b) {
                Some(Ordering::Less) => "<",
                Some(Ordering::Greater) => ">",
                Some(Ordering::Equal) => "=",
                None => "?",
            };
            if order != expected {
                wrong.push(format!("{a} {expected} {b}, not {order}"));
            }
            continue;
        }
        let [text, answers] = cells[..] else {
            panic!("{line}");
        };
        let constraint = python::Constraint::parse(text);
        if (answers == "invalid") != constraint.is_none() {
            wrong.push(format!("`{text}` valid: {}", constraint.is_some()));
        }
        let Some(constraint) = constraint.filter(|_| answers != "invalid") else {
            continue;
        };
        for answer in answers.split(' ') {
            let (expected, version) = answer.split_at(1);
            asked += 1;
            if constraint.contains(&version.parse().unwrap()) != (expected == "+") {
                wrong.push(format!("`{text}` {answer}"));
            }
        }
    }
    agree(&wrong, asked);
}

#[test]
fn go_versions_match_the_go_toolchain() {
    let (mut wrong, mut asked) = (Vec::new(), 0);
    for line in include_str!("oracle/go.tsv").lines() {
        let [a, expected, b] = line.split('\t').collect::<Vec<_>>()[..] else {
            panic!("{line}");
        };
        asked += 1;
        let order = match compare_versions(Ecosystem::Go, a, b) {
            Some(Ordering::Less) => "<",
            Some(Ordering::Greater) => ">",
            Some(Ordering::Equal) => "=",
            None => "?",
        };
        if order != expected {
            wrong.push(format!("{a} {expected} {b}, not {order}"));
        }
    }
    agree(&wrong, asked);
}
