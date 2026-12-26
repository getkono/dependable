//! No file, however damaged, may crash a run or point an edit at the wrong place.
//!
//! Every sample file is cut short, has pieces removed, doubled, swapped and replaced, and is
//! read again. `DEPENDABLE_DAMAGE_DIR` points this at another folder and
//! `DEPENDABLE_DAMAGE_ROUNDS` sets how many damaged copies of each file are tried.

use std::path::{Path, PathBuf};

use dependable_fetch::core::parsers::{
    package_swift_declares_nothing, package_swift_remote_binary_targets, parse, parse_project,
    position::line_starts, setup_declares_nothing,
};
use dependable_fetch::core::{LockfileKind, ManifestKind, parse_lockfile, parse_npmrc};

/// Characters that mean something to one of the formats, and some that mean nothing.
const PIECES: &[&str] = &[
    "\"",
    "'",
    "{",
    "}",
    "[",
    "]",
    "(",
    ")",
    "<",
    ">",
    "=",
    ":",
    ",",
    ";",
    "#",
    "//",
    "/*",
    "\\",
    "\n",
    "\r",
    "\t",
    "\0",
    "\u{feff}",
    "é",
    "漢",
    "🦀",
    "\u{202e}",
    "^",
    "~",
    "*",
    "||",
    "-",
    "@",
    "$",
    "${",
    "0",
    "99999999999999999999999",
    "..",
    "&a ",
    "*a",
    "<<",
    "|",
    "\\u12",
    "\\uD800",
    "%",
    "!",
    "\n\n",
    "    ",
    "]]",
    "[[",
    "\"\"\"",
];

struct Random(u64);

impl Random {
    fn below(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 % (limit.max(1) as u64)).unwrap()
    }

    /// A position in `text` that does not split a character.
    fn place(&mut self, text: &str) -> usize {
        let mut at = self.below(text.len() + 1);
        while !text.is_char_boundary(at) {
            at -= 1;
        }
        at
    }

    fn damage(&mut self, text: &str) -> String {
        let mut text = text.to_owned();
        for _ in 0..=self.below(3) {
            let (a, b) = (self.place(&text), self.place(&text));
            let near = (a..=(a + self.below(12)).min(text.len()))
                .rev()
                .find(|at| text.is_char_boundary(*at))
                .unwrap_or(a);
            match self.below(6) {
                0 => text.truncate(a),
                1 => text.replace_range(a..near, ""),
                2 => text.insert_str(a, PIECES[self.below(PIECES.len())]),
                3 => text.replace_range(a..near, PIECES[self.below(PIECES.len())]),
                4 => {
                    let copy = text[a..near].to_owned();
                    text.insert_str(b, &copy);
                }
                _ => {
                    let mut lines: Vec<&str> = text.split('\n').collect();
                    let (x, y) = (self.below(lines.len()), self.below(lines.len()));
                    lines.swap(x, y);
                    text = lines.join("\n");
                }
            }
        }
        text
    }
}

fn samples(dir: &Path, into: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        let path = entry.path();
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            samples(&path, into);
        } else if ManifestKind::detect(&path).is_some() || LockfileKind::detect(&path).is_some() {
            into.push(path);
        }
    }
}

/// Read `text` in every way a run would, and check that each version it reports is where it
/// says it is.
fn read(path: &Path, text: &str) {
    if let Some(kind) = LockfileKind::detect(path) {
        if let Ok(lock) = parse_lockfile(kind, text) {
            let chains = lock.chains();
            for package in 0..lock.packages.len() {
                let _ = chains.to(&lock, package);
            }
        }
        return;
    }
    let kind = ManifestKind::detect(path).unwrap();
    let _ = parse_project(kind, text);
    let _ = (parse_npmrc(text), setup_declares_nothing(text, Some(text)));
    let _ = package_swift_declares_nothing(text);
    let _ = package_swift_remote_binary_targets(text);
    let Ok(manifest) = parse(kind, text) else {
        return;
    };
    let starts = line_starts(text);
    for item in &manifest.items {
        let span = starts
            .get(item.version_line)
            .and_then(|line| text.get(line + item.version_col_start..line + item.version_col_end));
        assert!(
            span.is_some(),
            "{} has no such place: {item:?}",
            path.display()
        );
    }
}

#[test]
fn damaged_files_never_crash_and_never_misplace_a_version() {
    let own = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let dir = std::env::var_os("DEPENDABLE_DAMAGE_DIR").map_or(own, PathBuf::from);
    let rounds = std::env::var("DEPENDABLE_DAMAGE_ROUNDS")
        .map_or(400, |rounds| rounds.parse().expect("a number"));
    let mut files = Vec::new();
    samples(&dir, &mut files);
    files.sort();
    assert!(files.len() > 25, "only {} files", files.len());

    std::thread::scope(|scope| {
        let workers = std::thread::available_parallelism()
            .map_or(2, usize::from)
            .min(8);
        for worker in 0..workers {
            let files = &files;
            scope.spawn(move || {
                for (index, path) in files.iter().enumerate().skip(worker).step_by(workers) {
                    let Ok(text) = std::fs::read_to_string(path) else {
                        continue;
                    };
                    read(path, &text);
                    let mut random = Random(0x9E37_79B9 + index as u64);
                    for round in 0..rounds {
                        let damaged = random.damage(&text);
                        let outcome = std::panic::catch_unwind(|| read(path, &damaged));
                        assert!(
                            outcome.is_ok(),
                            "{} round {round}:\n{damaged:.2000}",
                            path.display()
                        );
                    }
                }
            });
        }
    });
}
