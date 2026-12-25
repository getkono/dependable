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
