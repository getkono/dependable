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
//!
//! `Package.resolved` never lists a binary target that is downloaded either, so
//! [`package_swift_remote_binary_targets`] looks for those by name.

use std::collections::HashMap;
use std::ops::Range;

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
/// This is not the list the parser declines to extract, and it is not a search for the
/// ways to declare one, which Swift offers too many of. A dependency can only be built by
/// a function called `package`, and a remote binary target only by naming its `url`. So
/// this allows the few uses of those names that are known to be harmless, and answers
/// `false` for every other. `true` means there is nothing to resolve. `false` means only
/// that there may be, and an odd manifest that declares nothing can get it.
///
/// - `package` may be bound (`let package = ...`), or have a member read that holds no
///   dependency (`package.targets`).
/// - `Dependency` may only be `Target.Dependency`, which names what is already declared.
/// - `binaryTarget` may only be called on the spot, without `url` or `checksum` anywhere.
/// - `PackageDescription` has to be imported and nothing else may be: another module can
///   write the description of the package without any of these names. For the same reason
///   the only attribute allowed is `@available`, and no unsafe memory access is.
///
/// Comments and strings are held to the same rules, because telling them from code takes
/// a real Swift parser. The exception is a line that is plainly nothing but a `//`
/// comment: prose may say "package" there, though not `.package` or `package(`, and not
/// `url`, `checksum` or `_spi`, which are allowed nowhere.
#[must_use]
pub fn package_swift_declares_nothing(content: &str) -> bool {
    let mut is_manifest = false;
    // Swift ends a line, and so a `//` comment, at either character.
    for line in content.split(['\n', '\r']) {
        let prose = is_only_comment(line);
        if !prose && !has_only_harmless_attributes(line) {
            return false;
        }
        let mut start = 0;
        while let Some(found) = line[start..].find(is_word) {
            start += found;
            let word = leading_word(&line[start..]);
            let (before, after) = (&line[..start], &line[start + word.len()..]);
            start += word.len();
            let harmless = match word {
                "url" | "checksum" | "_spi" => false,
                "binaryTarget" => after.trim_start_matches([' ', '\t']).starts_with('('),
                "package" if prose => {
                    !before.trim_end().ends_with(['.', '`'])
                        && !after.trim_start().starts_with(['(', '`', '/'])
                }
                "package" => is_harmless_package(before, after),
                "Dependency" => {
                    let owner = before.strip_suffix('.');
                    owner.is_some_and(|owner| ends_with_word(owner, "Target"))
                        || (prose && !before.trim_end().ends_with(['.', '`']))
                }
                _ if prose => true,
                "import" => {
                    let module = after.trim_start();
                    let imports = leading_word(module) == "PackageDescription"
                        && !module["PackageDescription".len()..].starts_with('.');
                    is_manifest |= imports;
                    imports
                }
                "available" | "unsafeFlags" => true,
                // Foundation extends `String` with one, and an extension can be in reach
                // without its import.
                "Unmanaged" | "write" => false,
                // Every unsafe API says so: `unsafeBitCast`, `UnsafeRawPointer`,
                // `withUnsafeBytes`.
                _ => !word.contains("nsafe"),
            };
            if !harmless {
                return false;
            }
        }
    }
    is_manifest
}

/// The remote binary targets a `Package.swift` with this `content` seems to declare, which
/// no `Package.resolved` lists. `None` when there is no sign of one, and otherwise the
/// names of those that are named by a plain literal, which may be none of them.
///
/// Unlike [`package_swift_declares_nothing`] this is a search, because it has to pass a
/// manifest with ordinary dependencies. It finds:
///
/// - `binaryTarget` used in any way but a call with a `path` and neither `url` nor
///   `checksum`, which is the local form;
/// - `checksum` as a label or a member, which every other way to build one needs.
///
/// A manifest that hides both names, for example behind another module, is not found.
/// Lines that are plainly nothing but a `//` comment are ignored. Other comments and
/// strings count as code, so that misreading one can only find too much.
#[must_use]
pub fn package_swift_remote_binary_targets(content: &str) -> Option<Vec<String>> {
    let code: String = content
        .split_inclusive(['\n', '\r'])
        .map(|line| if is_only_comment(line) { "\n" } else { line })
        .collect();
    // Found once for the whole file: calls can hold each other, and reading the arguments
    // of each would take time quadratic in the size of the file.
    let ends = closing_parentheses(&code);
    let paths = labels(&code, &["path"]);
    let downloads = labels(&code, &["url", "checksum"]);
    let mut found = false;
    let mut names = Vec::new();
    for (start, word) in words(&code) {
        let after = &code[start + word.len()..];
        match word {
            "binaryTarget" => {
                let after = after.strip_prefix('`').unwrap_or(after);
                let after = after.trim_start_matches([' ', '\t']);
                let open = code.len() - after.len();
                // Up to the end of the file when nothing closes the call.
                let arguments = after
                    .starts_with('(')
                    .then(|| open + 1..ends.get(&open).copied().unwrap_or(code.len()));
                if arguments
                    .as_ref()
                    .is_some_and(|within| has_any(&paths, within) && !has_any(&downloads, within))
                {
                    continue;
                }
                found = true;
                let name = arguments.and_then(|within| literal_name(&code[within]));
                names.extend(name.map(str::to_owned));
            }
            "checksum" => {
                let before = &code[..start];
                let before = before.strip_suffix('`').unwrap_or(before);
                found |= before.ends_with('.') || is_label(after);
            }
            _ => {}
        }
    }
    found.then_some(names)
}

/// Where each parenthesis in `text` that is closed opens, with where it closes. One inside
/// a string or a comment counts as well.
fn closing_parentheses(text: &str) -> HashMap<usize, usize> {
    let mut open = Vec::new();
    let mut ends = HashMap::new();
    for (at, c) in text.char_indices() {
        match c {
            '(' => open.push(at),
            ')' => ends.extend(open.pop().map(|start| (start, at))),
            _ => {}
        }
    }
    ends
}

/// Where `text` has one of `names` as an argument label, in ascending order.
fn labels(text: &str, names: &[&str]) -> Vec<usize> {
    words(text)
        .filter(|(start, word)| names.contains(word) && is_label(&text[start + word.len()..]))
        .map(|(start, _)| start)
        .collect()
}

/// Whether one of the ascending `positions` lies `within` the range.
fn has_any(positions: &[usize], within: &Range<usize>) -> bool {
    let first = positions.partition_point(|at| *at < within.start);
    positions.get(first).is_some_and(|at| *at < within.end)
}

/// The name `arguments` start with, when it is a literal and nothing is added to it.
fn literal_name(arguments: &str) -> Option<&str> {
    let value = arguments.trim_start().strip_prefix("name")?.trim_start();
    let value = value.strip_prefix(':')?.trim_start().strip_prefix('"')?;
    let (name, rest) = value.split_once('"')?;
    let is_whole = rest.trim_start().starts_with(',');
    (is_whole && !name.is_empty() && !name.contains(['\\', '\n', '\r'])).then_some(name)
}

/// Whether the word before `after` is an argument label.
fn is_label(after: &str) -> bool {
    let after = after.strip_prefix('`').unwrap_or(after);
    after.trim_start().starts_with(':')
}

/// Every word in `text`, with where it starts.
fn words(text: &str) -> impl Iterator<Item = (usize, &str)> {
    let mut end = 0;
    std::iter::from_fn(move || {
        let start = end + text[end..].find(is_word)?;
        let word = leading_word(&text[start..]);
        end = start + word.len();
        Some((start, word))
    })
}

/// Whether `package`, between `before` and `after` on its line, is the variable every
/// manifest declares and not the function that declares a dependency.
fn is_harmless_package(before: &str, after: &str) -> bool {
    if let Some(member) = after.strip_prefix('.') {
        // Not `dependencies`, and not `self`, which is the function itself. After a dot
        // `package` is always a member of something else.
        return !before.trim_end().ends_with('.')
            && matches!(
                leading_word(member),
                "name"
                    | "defaultLocalization"
                    | "platforms"
                    | "pkgConfig"
                    | "providers"
                    | "products"
                    | "targets"
                    | "swiftLanguageModes"
                    | "swiftLanguageVersions"
                    | "cLanguageStandard"
                    | "cxxLanguageStandard"
            );
    }
    // `if let package {` reads a `package` from elsewhere, so the binding needs a value
    // or a type of its own.
    let binding = before.trim_end();
    binding.len() < before.len()
        && (ends_with_word(binding, "let") || ends_with_word(binding, "var"))
        && after.trim_start().starts_with(['=', ':'])
}

/// Whether `line` is a `//` comment and cannot be anything more.
///
/// A line that starts like one may still end a block comment or a literal that began
/// above it, or be text of a string with code interpolated into it.
fn is_only_comment(line: &str) -> bool {
    line.trim_start().starts_with("//")
        && !["*/", "/#", "\"\"\"", "\\"]
            .iter()
            .any(|end| line.contains(end))
}

/// Whether `line` has no `@` other than that of `@available`. An address counts too, since
/// `public@_silgen_name(...)` is as valid as the attribute on its own.
fn has_only_harmless_attributes(line: &str) -> bool {
    line.split('@')
        .skip(1)
        .all(|name| leading_word(name) == "available")
}

/// Whether `text` ends with the whole identifier `word`.
fn ends_with_word(text: &str, word: &str) -> bool {
    text.strip_suffix(word)
        .is_some_and(|rest| !rest.ends_with(|c| is_word(c) || c == '`' || !c.is_ascii()))
}

/// The identifier `text` starts with, empty when it starts with something else.
fn leading_word(text: &str) -> &str {
    &text[..text.find(|c| !is_word(c)).unwrap_or(text.len())]
}

/// ASCII only, as every name looked for is. A longer identifier that merely contains one
/// beside another character is then taken for it, which is the safe mistake.
fn is_word(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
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

    /// Valid Swift that reaches a dependency or a download without the usual spelling.
    #[test]
    fn a_manifest_that_hides_a_declaration_does_not_declare_nothing() {
        let make = "extension Package { typealias D = Dependency }\n\
            extension Package.D {\n    static func make(_ url: String, _ r: Requirement) -> Package.D {\n\
            \x20       let f: (String, Requirement) -> Package.D = package\n        return f(url, r)\n    }\n}\n\
            package.dependencies.append(Package.D.make(\"https://example.com/b.git\", .branch(\"main\")))";
        let reference = "let remote: (String, String, String) -> Target = Target.binaryTarget";
        let init = "package.targets.append(Target(name: \"B\", url: \"https://example.com/b.zip\", \
            type: .binary, packageAccess: false, checksum: \"00\"))";
        for text in [
            make.to_owned(),
            make.replace("url", "at"),
            format!("{reference}\n\n/* the rest */"),
            format!("{reference} /* the rest */"),
            format!("{reference}\n(package).targets.append(remote(\"B\", address, sum))"),
            format!("@_spi(PackageDescriptionInternal) import PackageDescription\n{init}"),
            init.to_owned(),
            // The function `package`, as a value.
            "let f: (String) -> D = package.self".to_owned(),
            "let f: (String) -> D = b ? package : other".to_owned(),
            "let f: (String) -> D = b ? package: other".to_owned(),
            "let f = [package]".to_owned(),
            "let f: (String) -> D = `package`".to_owned(),
            "let f: (String) -> D = \u{2e2f}package".to_owned(),
            "if let package { use(package) }".to_owned(),
            "let f = D\n    .package".to_owned(),
            // The types and members a declaration ends up in.
            "typealias D = Dependency".to_owned(),
            "typealias D = Package.`Dependency`".to_owned(),
            "package.dependencies += extra".to_owned(),
            "package[keyPath: \\.dependencies] += extra".to_owned(),
            "target[keyPath: \\Target.url] = address".to_owned(),
            "target.`url` = address".to_owned(),
            "target.checksum = sum".to_owned(),
            // Access to what the module keeps to itself, and to the process around it.
            "@testable import PackageDescription".to_owned(),
            "@ _spi(PackageDescriptionInternal) import PackageDescription".to_owned(),
            "@_silgen_name(\"write\") func w(_: Int32, _: Int, _: Int) -> Int".to_owned(),
            "public@_silgen_name(\"write\") func w(_: Int32, _: Int) -> Int".to_owned(),
            "@/* internal */_spi(PackageDescriptionInternal) import PackageDescription".to_owned(),
            "@/* c */_silgen_name(\"send\") func w(_: Int32, _: Int) -> Int".to_owned(),
            "description.write(toFile: path, atomically: false, encoding: .utf8)".to_owned(),
            "import Foundation".to_owned(),
            "import struct Foundation.Data".to_owned(),
            "import PackageDescription; import Glibc".to_owned(),
            "let forged = unsafeBitCast(value, to: element)".to_owned(),
            "let forged = Unmanaged<Forged>.passRetained(value)".to_owned(),
            // Lines that start like a comment and are not only one.
            "/*\n// */ let f: (String) -> D = package".to_owned(),
            "let s = \"\"\"\n// \\(use(package))\n\"\"\"".to_owned(),
            "// a comment\rlet f: (String) -> D = package".to_owned(),
        ] {
            let manifest = format!("{}{text}\n", bare(""));
            assert!(!package_swift_declares_nothing(&manifest), "{text}");
        }
    }

    #[test]
    fn an_ordinary_manifest_without_dependencies_declares_nothing() {
        let manifest = r#"// swift-tools-version:5.9
//
// This package is self-contained. Import it to use it. Contact: a@example.com, @author
import PackageDescription

let settings: [SwiftSetting] = [
    .enableUpcomingFeature("ExistentialAny"),
    .define("DEBUG", .when(configuration: .debug)),
    .unsafeFlags(["-Xfrontend", "-warn-long-expression-type-checking=100"]),
]

extension Target.Dependency {
    static let core: Self = .target(name: "Core")
}

let package = Package(
    name: "Local",
    defaultLocalization: "en",
    platforms: [.macOS(.v13), .iOS(.v16)],
    products: [
        .library(name: "Core", type: .static, targets: ["Core", "Extra"]),
        .executable(name: "tool", targets: ["Tool"]),
    ],
    targets: [
        .target(name: "Core", resources: [.process("Resources")], swiftSettings: settings),
        .target(name: "Extra", dependencies: ["Core", "Vendored"], path: "Sources/Extra"),
        .executableTarget(name: "Tool", dependencies: [.core, .target(name: "Extra")]),
        .systemLibrary(name: "CZlib", pkgConfig: "zlib", providers: [.brew(["zlib"])]),
        .binaryTarget(name: "Vendored", path: "Vendored.xcframework"),
        .testTarget(name: "CoreTests", dependencies: ["Core"], exclude: ["Fixtures"]),
    ],
    swiftLanguageVersions: [.v5]
)

@available(macOS 13, *)
func unused() {}

for target in package.targets {
    target.swiftSettings = settings
}
"#;
        assert!(package_swift_declares_nothing(manifest));
    }

    #[test]
    fn a_remote_binary_target_is_found_and_named_where_the_text_allows() {
        let call =
            ".binaryTarget(name: \"B\", url: \"https://example.com/b.zip\", checksum: \"00\")";
        for (text, names) in [
            (call, vec!["B"]),
            (
                ".binaryTarget(\n    name: \"B\",\n    url: \"https://example.com/b.zip\",\n    checksum: \"00\"\n)",
                vec!["B"],
            ),
            (
                ".binaryTarget(name: \"L\", path: \"L.xcframework\"),\n.binaryTarget(name: \"B\", url: u(\"b\"), checksum: c)",
                vec!["B"],
            ),
            // Commented out in part, and an address that looks like a comment.
            (
                ".binaryTarget(\n    name: \"B\",\n    // path: \"B.xcframework\"\n    url: \"https://example.com/b.zip\", checksum: \"00\")",
                vec!["B"],
            ),
            // A parenthesis in a string ends the arguments early or late.
            (
                ".binaryTarget(name: \"B)\", url: address, checksum: sum)",
                vec![],
            ),
            (
                ".binaryTarget(name: \"B(\", url: address, checksum: sum)",
                vec!["B("],
            ),
            // A name that is not only a literal is not given as one.
            (
                ".binaryTarget(name: \"B\\(n)\", url: address, checksum: sum)",
                vec![],
            ),
            (
                ".binaryTarget(name: \"B\" + n, url: address, checksum: sum)",
                vec![],
            ),
            (
                ".binaryTarget(name: n, url: address, checksum: sum)",
                vec![],
            ),
            (
                "Target.`binaryTarget`(name: \"B\", `url`: address, `checksum`: sum)",
                vec!["B"],
            ),
            (
                ".binaryTarget /* c */ (name: \"B\", url: address, checksum: sum)",
                vec![],
            ),
            // References, and what does not go through `binaryTarget`.
            (
                "let remote: (String, String, String) -> Target = Target.binaryTarget",
                vec![],
            ),
            (
                "let remote = Target.binaryTarget(name:url:checksum:)",
                vec![],
            ),
            (
                "Target(name: \"B\", url: address, type: .binary, checksum: sum)",
                vec![],
            ),
            ("target.checksum = sum", vec![]),
            ("target.`checksum` = sum", vec![]),
            ("target[keyPath: \\Target.checksum] = sum", vec![]),
        ] {
            let names = names.into_iter().map(str::to_owned).collect();
            assert_eq!(
                package_swift_remote_binary_targets(&bare(text)),
                Some(names),
                "{text}"
            );
        }
    }

    #[test]
    fn a_manifest_without_a_remote_binary_target_shows_none() {
        for manifest in [
            String::new(),
            "{{{ not swift".to_owned(),
            MANIFEST.to_owned(),
            bare(""),
            bare(".binaryTarget(name: \"B\", path: \"B.xcframework\")"),
            bare(".binaryTarget(\n    name: \"B\",\n    path: \"vendor/url/B.xcframework\"\n)"),
            bare(
                ".binaryTarget(\n    name: \"B\",\n    // url: \"https://example.com/b.zip\", checksum: \"00\"\n    path: \"B\")",
            ),
            bare(
                "// .binaryTarget(name: \"B\", url: \"https://example.com/b.zip\", checksum: \"00\")",
            ),
            bare(".package(url: \"https://example.com/swift-checksum.git\", from: \"1.0.0\")"),
            bare(
                ".target(name: \"C\", dependencies: [.product(name: \"checksum\", package: \"checksum\")])",
            ),
        ] {
            assert_eq!(
                package_swift_remote_binary_targets(&manifest),
                None,
                "{manifest}"
            );
        }
    }

    /// Calls that hold each other are each judged by all of their own arguments.
    #[test]
    fn a_nested_binary_target_is_judged_by_its_own_arguments() {
        let remote = "binaryTarget(name: \"R\", url: address)";
        let local = "binaryTarget(name: \"L\", path: \"L\")";
        for (text, names) in [
            (format!("f({local}, {remote})"), Some(vec!["R"])),
            (format!("f({remote}, {local})"), Some(vec!["R"])),
            (
                format!("binaryTarget(name: \"O\", path: f({remote}))"),
                Some(vec!["O", "R"]),
            ),
            (
                format!("binaryTarget(name: \"O\", url: f({local}))"),
                Some(vec!["O"]),
            ),
            (format!("binaryTarget(name: \"O\", at: f({local}))"), None),
            // Never closed, so everything after it counts as its arguments.
            (
                format!("binaryTarget(name: \"O\", path: \"O\"\n{remote}"),
                Some(vec!["O", "R"]),
            ),
            (format!("binaryTarget(name: \"O\"\n{local}"), None),
            (format!(") {local})"), None),
        ] {
            let names = names.map(|names| names.into_iter().map(str::to_owned).collect());
            assert_eq!(package_swift_remote_binary_targets(&text), names, "{text}");
        }
    }

    /// A search of the rest of the file for every call takes minutes on these.
    #[test]
    fn many_calls_that_hold_each_other_are_searched_in_linear_time() {
        let count = 20_000;
        let local = ".binaryTarget(name: \"B\", path: \"B\", ";
        let started = std::time::Instant::now();
        for (text, found) in [
            (".binaryTarget(".repeat(count), Some(Vec::new())),
            (local.repeat(count), None),
            (local.repeat(count) + &")".repeat(count), None),
        ] {
            assert_eq!(package_swift_remote_binary_targets(&text), found);
        }
        let taken = started.elapsed();
        assert!(taken.as_secs() < 20, "took {taken:?}");
    }

    /// Text that is not a manifest at all proves nothing about the package.
    #[test]
    fn what_is_not_a_package_manifest_does_not_declare_nothing() {
        for text in [
            "",
            "// swift-tools-version:5.9\n",
            "// import PackageDescription\n",
            "{{{ not swift",
        ] {
            assert!(!package_swift_declares_nothing(text), "{text}");
        }
    }
}
