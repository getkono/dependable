//! Reader for `Package.swift` — which reads nothing, on purpose.
//!
//! `Package.swift` is not a manifest format. It is a Swift program whose output
//! happens to be a package description: dependencies are routinely assembled in
//! loops, appended behind `#if` conditionals, and built from variables and
//! functions defined elsewhere in the file. Extracting them with a regex does not
//! produce an *incomplete* list, it produces a *wrong* one — the entries it
//! happens to match, presented as the whole set — and `mix.exs`'s literal
//! `deps` list, which this crate does read, is not the same shape of file.
//!
//! So the parser declines. The dependency list comes from `Package.resolved`
//! instead ([`crate::lockfiles::swift_package_resolved_items`]), which is plain
//! JSON and records the full flattened pin set. That is the reason
//! [`crate::manifest::LockfileKind::is_dependency_source`] exists: a lockfile
//! that is the only honest record of what a project depends on has to be able to
//! *supply* items, not merely annotate them.
//!
//! SwiftPM writes no `Package.resolved` when there is nothing to pin, so a missing one
//! may mean a package without dependencies. [`package_swift_declares_nothing`] tells
//! that case apart without extracting anything.

use crate::error::ParseError;
use crate::manifest::ManifestKind;
use crate::manifest::ParsedManifest;
use crate::parsers::Parser;

/// Reads a `Package.swift` and returns no dependencies, deliberately.
pub struct PackageSwiftParser;

impl Parser for PackageSwiftParser {
    /// Always succeeds with an empty item list.
    ///
    /// Not an error: the file is a legitimate, correctly-formed Swift manifest, and
    /// failing here would be reported as "this file is broken" rather than "this
    /// file is a program". The dependencies arrive from `Package.resolved`, and the
    /// check that runs afterwards says what could not be established about them.
    fn parse(&self, _content: &str) -> Result<ParsedManifest, ParseError> {
        Ok(ParsedManifest {
            kind: ManifestKind::PackageSwift,
            items: Vec::new(),
            alternate_registries: Vec::new(),
            notices: Vec::new(),
            gaps: Vec::new(),
            includes: Vec::new(),
            constraints: Vec::new(),
            requires_python: None,
        })
    }
}

/// Whether a `Package.swift` with this `content` cannot declare a dependency.
///
/// This is not the list the parser declines to extract. It asks whether the text names
/// any of the ways to build one, wherever they appear and whatever surrounds them: a
/// comment or a string counts, because telling them apart from code would take a real
/// Swift parser. `true` therefore means there is nothing to resolve, and `false` only
/// that there may be.
///
/// What counts is `.package` or a call of `package`, `Package.Dependency` under any alias
/// of `Package`, and a `binaryTarget` that is not plainly a local one, since a remote one
/// downloads code that no resolution lists. `Target.Dependency` names what is already
/// declared, and does not count. Text without `PackageDescription`, which every manifest
/// imports, is not known to be a manifest and is never `true`.
#[must_use]
pub fn package_swift_declares_nothing(content: &str) -> bool {
    let (mut is_manifest, mut binary_target, mut url) = (false, false, false);
    let mut rest = content;
    while let Some(next) = rest.chars().next() {
        let word = leading_word(rest);
        if word.is_empty() {
            let before = &content[..content.len() - rest.len()];
            rest = &rest[next.len_utf8()..];
            if next == '.' && member_declares(before, rest) {
                return false;
            }
            continue;
        }
        rest = &rest[word.len()..];
        match word {
            "PackageDescription" => is_manifest = true,
            // `let package = Package(...)` is in every manifest, and is not a call.
            "package" if is_called(rest) => return false,
            // Passed around rather than called, it need not say `url` anywhere.
            "binaryTarget" if !is_called(rest) => return false,
            "binaryTarget" => binary_target = true,
            "url" => url = true,
            _ => {}
        }
    }
    is_manifest && !(binary_target && url)
}

/// Whether the member named at the start of `after`, the text following a `.`, is a way
/// to declare a dependency. `before` is the text ahead of that `.`.
///
/// A comment between the two is not looked through. Every declaration hidden that way
/// is still a call of `package`, or names its type.
fn member_declares(before: &str, after: &str) -> bool {
    let after = after.trim_start();
    let after = after.strip_prefix('`').unwrap_or(after);
    let member = leading_word(after);
    match member {
        "package" => true,
        // The spelling of tools version 3.
        "Package" => is_called(&after[member.len()..]),
        "Dependency" => before.trim_end().rsplit(|c| !is_word(c)).next() != Some("Target"),
        _ => false,
    }
}

/// Whether the name that `rest` follows is called. A comment in between is taken to hide
/// a call.
fn is_called(rest: &str) -> bool {
    let rest = rest.strip_prefix('`').unwrap_or(rest).trim_start();
    rest.starts_with('(') || rest.starts_with("/*")
}

/// The identifier `text` starts with, empty when it starts with something else.
fn leading_word(text: &str) -> &str {
    &text[..text.find(|c| !is_word(c)).unwrap_or(text.len())]
}

fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The motivating case: a loop and a conditional. Any text-level reader
    /// produces a confidently wrong answer here, which is worse than none.
    const MANIFEST: &str = r#"// swift-tools-version:5.9
import PackageDescription

var deps: [Package.Dependency] = [
    .package(url: "https://github.com/apple/swift-nio.git", from: "2.65.0"),
]
for extra in extraPackages {
    deps.append(.package(url: extra.url, from: extra.version))
}
#if canImport(Darwin)
deps.append(.package(url: "https://github.com/apple/swift-log.git", from: "1.5.0"))
#endif

let package = Package(name: "demo", dependencies: deps)
"#;

    #[test]
    fn reads_no_dependencies_from_an_executable_manifest() {
        let parsed = PackageSwiftParser.parse(MANIFEST).expect("never fails");
        assert!(
            parsed.items.is_empty(),
            "Package.swift must not be read as text"
        );
        assert_eq!(parsed.kind, ManifestKind::PackageSwift);
        // No notice here: the manifest-level statement a Swift run owes its reader
        // is about currency, and it is emitted per check rather than per parse, so
        // it reaches a caller that never had a `Package.swift` in hand.
        assert!(parsed.notices.is_empty());
    }

    #[test]
    fn even_nonsense_parses_rather_than_failing() {
        assert!(PackageSwiftParser.parse("").is_ok());
        assert!(PackageSwiftParser.parse("{{{ not swift").is_ok());
    }

    /// `Package.swift` as `swift package init` writes it, comments included, with
    /// `extra` in the target list.
    fn bare(extra: &str) -> String {
        format!(
            "// swift-tools-version: 6.0\n\
             // The swift-tools-version declares the minimum version of Swift required to build this package.\n\n\
             import PackageDescription\n\n\
             let package = Package(\n    name: \"A\",\n    products: [\n\
             \x20       // Products define the executables and libraries a package produces, making them visible to other packages.\n\
             \x20       .library(name: \"A\", targets: [\"A\"]),\n    ],\n    targets: [\n\
             \x20       // Targets are the basic building blocks of a package, defining a module or a test suite.\n\
             \x20       // Targets can depend on other targets in this package and products from dependencies.\n\
             \x20       .target(name: \"A\"),\n\
             \x20       .testTarget(name: \"ATests\", dependencies: [\"A\"]),\n        {extra}\n    ]\n)\n"
        )
    }

    #[test]
    fn a_manifest_that_names_no_way_to_declare_a_dependency_declares_nothing() {
        for manifest in [
            bare(""),
            bare("").replace('\n', "\r\n"),
            bare(".target(name: \"B\", dependencies: [Target.Dependency.target(name: \"A\")])"),
            bare(".binaryTarget(name: \"B\", path: \"B.xcframework\")"),
            bare(".binaryTarget(\n    name: \"B\",\n    path: \"B.xcframework\"\n)"),
            bare("// Nothing here is .packaged, and package.name is only a name."),
        ] {
            assert!(package_swift_declares_nothing(&manifest), "{manifest}");
        }
    }

    #[test]
    fn a_manifest_that_could_declare_a_dependency_does_not_declare_nothing() {
        assert!(!package_swift_declares_nothing(MANIFEST));
        for text in [
            ".package(url: \"https://example.com/b.git\", from: \"1.0.0\")",
            ".package(path: \"../B\")",
            "// .package(url: \"https://example.com/b.git\", from: \"1.0.0\")",
            "/* .package */",
            "\".package\"",
            ".\n        package(path: \"../B\")",
            ". package",
            ".`package`(path: \"../B\")",
            ". /* local */ package(path: \"../B\")",
            ". // local\n package(path: \"../B\")",
            ".package\u{301}",
            // Inside an extension of the type, the leading dot is not needed.
            "extension D { static func b() -> D { package(path: \"../B\") } }",
            "extension D { static func b() -> D { package /* local */ (path: \"../B\") } }",
            "let extra: [Package.Dependency] = []",
            "let extra: [Package\n    .Dependency] = []",
            "typealias P = Package; let extra: [P.Dependency] = []",
            "typealias MyTarget = Package; let extra: [MyTarget.Dependency] = []",
            // How a manifest of tools version 3 spells it.
            ".Package(url: \"https://example.com/b.git\", majorVersion: 1)",
        ] {
            assert!(!package_swift_declares_nothing(&bare(text)), "{text}");
        }
    }

    #[test]
    fn a_binary_target_that_may_be_remote_does_not_declare_nothing() {
        for text in [
            ".binaryTarget(name: \"B\", url: \"https://example.com/b.zip\", checksum: \"00\")",
            ".binaryTarget(\n    name: \"B\",\n    url: \"https://example.com/b.zip\",\n    checksum: \"00\"\n)",
            "Target.binaryTarget(name: \"B\", `url`: address, checksum: \"00\")",
            "// .binaryTarget(name: \"B\", url: \"https://example.com/b.zip\", checksum: \"00\")",
            // A reference takes its labels from a type that may spell none.
            "let remote: (String, String, String) -> Target = Target.binaryTarget",
        ] {
            assert!(!package_swift_declares_nothing(&bare(text)), "{text}");
        }
    }

    /// Text that is not a manifest at all proves nothing about the package.
    #[test]
    fn what_is_not_a_package_manifest_does_not_declare_nothing() {
        for text in ["", "// swift-tools-version:5.9\n", "{{{ not swift"] {
            assert!(!package_swift_declares_nothing(text), "{text}");
        }
    }
}
