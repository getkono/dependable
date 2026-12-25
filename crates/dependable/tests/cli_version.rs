//! End-to-end: `dependable --version` names the release and the build it came from.

use std::process::Command;

fn run(flag: &str) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_dependable"))
        .arg(flag)
        .output()
        .expect("run dependable");
    assert!(output.status.success(), "{flag} failed");
    String::from_utf8(output.stdout).expect("utf-8 output")
}

#[test]
fn version_names_the_release_and_the_build() {
    let out = run("-V");
    let lines: Vec<&str> = out.lines().collect();

    // The release workflow and the Homebrew formula both look for exactly this.
    assert_eq!(
        lines[0],
        concat!("dependable ", env!("CARGO_PKG_VERSION")),
        "{out}"
    );
    let labels = ["commit:  ", "profile: ", "rustc:   ", "built:   "];
    assert_eq!(lines.len(), 1 + labels.len(), "{out}");
    for (line, label) in lines[1..].iter().zip(labels) {
        let value = line.strip_prefix(label);
        assert!(value.is_some_and(|v| !v.trim().is_empty()), "{out}");
    }
    assert!(lines[3].starts_with("rustc:   rustc "), "{out}");
    assert!(lines[4].ends_with('Z'), "{out}");
}

#[test]
fn both_spellings_agree() {
    assert_eq!(run("-V"), run("--version"));
}
