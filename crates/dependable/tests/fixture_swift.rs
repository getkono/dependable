//! Offline read of the Swift fixture, plus the statements a Swift run owes its
//! reader.
//!
//! Swift is the one ecosystem here with no registry, so its results are shaped
//! differently from every other ecosystem's: `Package.resolved` supplies the
//! dependencies, OSV supplies the only verdict there is, and *currency is never
//! claimed*. These tests hold that shape in place — the failure mode this feature
//! exists to prevent is a clean-looking Swift run that quietly means nothing.

use std::path::{Path, PathBuf};
use std::process::Command;

use dependable_fetch::ManifestKind;
use dependable_fetch::core::{Item, PackageSource, lockfile_items, parse, swift_package_name};
use dependable_fetch::{Ecosystem, LockfileKind};
use tempfile::TempDir;

fn fixture(rel: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(rel)
}

/// The pins recorded by the `Package.resolved` at `rel`.
fn pins(rel: &str) -> Vec<Item> {
    let content = std::fs::read_to_string(fixture(rel)).expect("read the fixture");
    lockfile_items(LockfileKind::PackageResolved, &content)
        .expect("Package.resolved supplies items")
}

fn find<'a>(items: &'a [Item], name: &str) -> &'a Item {
    items
        .iter()
        .find(|item| item.name == name)
        .unwrap_or_else(|| panic!("no pin {name} in {:?}", names(items)))
}

fn names(items: &[Item]) -> Vec<&str> {
    items.iter().map(|item| item.name.as_str()).collect()
}

/// A `Package.swift` is a Swift program. The fixture deliberately assembles its
/// dependencies in a loop and behind a `#if`, which is what makes any text-level
/// reading of it wrong rather than merely partial.
#[test]
fn package_swift_declares_nothing_because_it_is_a_program() {
    let manifest = std::fs::read_to_string(fixture("sample-swift/Package.swift")).unwrap();
    assert!(manifest.contains("for (name, version) in extraPackages"));
    assert!(manifest.contains("#if canImport(Darwin)"));

    let parsed = parse(ManifestKind::PackageSwift, &manifest).expect("never fails");
    assert!(parsed.items.is_empty(), "Package.swift must not be read");
    assert_eq!(ManifestKind::PackageSwift.ecosystem(), Ecosystem::Swift);
    assert!(
        !Ecosystem::Swift.has_registry(),
        "the whole shape of this ecosystem follows from this"
    );
}

/// v3 (`originHash`, `"version": 3`) and v2 record the same pins in the same
/// shape, so a project resolved by either Xcode 15 or Swift 5.6 must read alike.
#[test]
fn v2_and_v3_package_resolved_yield_the_same_pins() {
    let v3 = pins("sample-swift/Package.resolved");
    let v2 = pins("sample-swift/legacy/Package.resolved");
    assert_eq!(v2, v3, "the format version must not change the answer");

    assert_eq!(
        names(&v3),
        [
            "github.com/apple/swift-crypto",
            "github.com/apple/swift-log",
            "github.com/apple/swift-nio",
            "github.com/apple/swift-atomics",
            "sample-helpers",
            "github.com/acme/swift-experimental",
        ],
        "every pin, in the order the file records them"
    );
}

/// `Package.resolved` records the flattened resolution. The fixture's
/// `Package.swift` declares swift-nio and never mentions swift-atomics, yet the
/// pin list holds both and marks neither apart — so nothing read from it may be
/// called a direct dependency. `list --format json` publishes that as a boolean a
/// machine reads, and `"direct": true` on a transitive pin is a claim the file
/// never made.
#[test]
fn no_pin_is_published_as_a_direct_dependency() {
    let manifest = std::fs::read_to_string(fixture("sample-swift/Package.swift")).unwrap();
    let code: String = manifest
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !code.contains("swift-atomics"),
        "the fixture's transitive pin must not be declared by its manifest"
    );

    for item in pins("sample-swift/Package.resolved") {
        assert!(
            !item.kind.is_direct(),
            "{}: a flattened resolution cannot say which pins are direct",
            item.name
        );
    }

    let output = run(&[
        "list",
        "--manifest",
        fixture("sample-swift/Package.swift").to_str().unwrap(),
        "--format",
        "json",
    ]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "stdout: {stdout}");
    assert!(
        stdout.contains("\"name\": \"github.com/apple/swift-atomics\""),
        "stdout: {stdout}"
    );
    assert!(
        !stdout.contains("\"direct\": true"),
        "no Swift pin may be published as direct; stdout: {stdout}"
    );
}

/// The names are what OSV keys `SwiftURL` advisories by. Scheme and `.git` left on
/// match nothing, and matching nothing is indistinguishable from being clean.
#[test]
fn a_pin_is_named_by_the_url_osv_keys_advisories_by() {
    let items = pins("sample-swift/Package.resolved");
    let nio = find(&items, "github.com/apple/swift-nio");
    assert_eq!(nio.locked_version.as_deref(), Some("2.65.0"));
    assert_eq!(
        swift_package_name("https://github.com/apple/swift-nio.git"),
        nio.name
    );
    assert_eq!(Ecosystem::Swift.osv_name(), "SwiftURL");
    assert_eq!(
        Ecosystem::Swift.package_url(&nio.name),
        "https://github.com/apple/swift-nio",
        "the repository, never an invented registry page"
    );
}

/// Every other fixture test slices the manifest at a dependency's recorded span
/// and asserts it round-trips. There is nothing to slice here, and that is the
/// assertion: a Swift version is written in `Package.resolved`, not in any file
/// this tool parsed, so nothing may point at it and `fix` can never rewrite it.
///
/// This holds for *every* pin, not only the checkable ones. The branch pin and the
/// local package carry `version_line: 0` like the rest, and a `has_position` that
/// stopped consulting `is_checkable` would hand them line 1 of `Package.swift` in
/// SARIF and in GitHub annotations. Skipping them here would leave that regression
/// to be caught by nothing.
#[test]
fn a_swift_dependency_has_no_position_and_is_never_rewritable() {
    for item in pins("sample-swift/Package.resolved") {
        if item.is_checkable() {
            assert_eq!(
                item.source,
                PackageSource::Locked,
                "{}: a checkable Swift pin got its version from the lockfile",
                item.name
            );
        }
        assert!(
            !item.has_position(),
            "{}: no span in Package.swift means nothing may point at one",
            item.name
        );
        assert!(
            !item.is_rewritable(),
            "{}: `fix` must never edit a Swift project",
            item.name
        );
        assert_eq!(item.version_line, 0);
        assert_eq!(item.version_col_start, item.version_col_end);
    }
}

/// A branch pin has no version to compare or to query, and a local package has no
/// registry in any ecosystem. Neither is `Undetermined`: both are states every
/// other ecosystem already reports the same way.
#[test]
fn a_branch_pin_and_a_local_package_report_what_they_always_did() {
    let items = pins("sample-swift/Package.resolved");

    let experimental = find(&items, "github.com/acme/swift-experimental");
    assert_eq!(experimental.source, PackageSource::Git);
    assert_eq!(experimental.version_constraint, "main");
    assert!(!experimental.is_checkable());

    let helpers = find(&items, "sample-helpers");
    assert_eq!(helpers.source, PackageSource::Local);
    assert!(!helpers.is_checkable());
}

fn run(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_dependable"))
        .args(args)
        // These assert on the text, never on its color.
        .env_remove("FORCE_COLOR")
        .env_remove("CLICOLOR_FORCE")
        .env("NO_COLOR", "1")
        .output()
        .expect("run dependable")
}

/// The requirement the issue calls the hard part: a Swift `check` that turns up no
/// advisories must not read as "all current". Hermetic — `--no-vuln` is the only
/// network this command would have used, since there is no registry to fetch from.
#[test]
fn check_says_out_loud_that_currency_was_never_established() {
    let manifest = fixture("sample-swift/Package.swift");
    let output = run(&[
        "check",
        "--manifest",
        manifest.to_str().unwrap(),
        "--no-vuln",
    ]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);

    assert!(
        output.status.success(),
        "expected exit 0; stderr: {stderr}\nstdout: {stdout}"
    );
    assert!(
        stderr.contains("Swift publishes no package registry"),
        "the limitation must be stated, not inferred; stderr: {stderr}"
    );
    assert!(
        stderr.contains("vulnerability scanning off"),
        "`--no-vuln` means no verdict at all, and the notice must not claim one ran; \
         stderr: {stderr}"
    );
    assert!(stderr.contains("`fix` cannot apply"), "stderr: {stderr}");
    assert!(
        !stdout.contains("up to date") || stdout.contains("undetermined"),
        "no dependency may be reported current; stdout: {stdout}"
    );
}

/// `list` reads no registry at all, so it is the command that shows a Swift
/// project is *found* — and it only can because `Package.resolved` supplies the
/// items its manifest declines to.
#[test]
fn list_surfaces_the_pins_a_package_swift_never_declared() {
    let manifest = fixture("sample-swift/Package.swift");
    let output = run(&["list", "--manifest", manifest.to_str().unwrap()]);
    let stdout = String::from_utf8_lossy(&output.stdout);

    assert!(output.status.success());
    assert!(
        stdout.contains("github.com/apple/swift-nio"),
        "stdout: {stdout}"
    );
    assert!(stdout.contains("2.65.0"), "stdout: {stdout}");
}

/// The consumer-visible half of the split, and the thing that falsifies a regression:
/// `list --format json` must call a Swift pin `"source": "locked"`, and must say
/// `"inherited": false` beside it.
///
/// It used to say `"inherited"`, which sends a consumer looking for the central
/// declaration to bump — a `[workspace.dependencies]` table, a `[versions]` alias, a
/// `<properties>` value. A Swift project has none: `Package.resolved` is the only
/// place the version is written, and `Package.swift` is a program nothing parses. The
/// two assertions are one fact stated twice on purpose, because they are computed
/// from the same field in two different functions (`source_token` and the `inherited`
/// flag) and either can drift back on its own.
#[test]
fn a_swift_pin_is_reported_as_locked_and_never_as_inherited() {
    let manifest = fixture("sample-swift/Package.swift");
    let output = run(&[
        "list",
        "--manifest",
        manifest.to_str().unwrap(),
        "--format",
        "json",
    ]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "list failed: {stderr}");

    let doc: serde_json::Value = serde_json::from_slice(&output.stdout).expect("valid JSON");
    let dependencies = doc["projects"][0]["dependencies"]
        .as_array()
        .unwrap_or_else(|| panic!("no dependencies in {doc}"))
        .clone();
    assert!(!dependencies.is_empty(), "{doc}");

    let nio = dependencies
        .iter()
        .find(|d| d["name"] == "github.com/apple/swift-nio")
        .unwrap_or_else(|| panic!("no swift-nio in {doc}"));
    assert_eq!(nio["constraint"], "2.65.0", "{nio}");
    assert_eq!(nio["source"], "locked", "{nio}");
    assert_eq!(
        nio["inherited"], false,
        "nothing declares it, so there is nowhere to go and bump it: {nio}"
    );

    for entry in &dependencies {
        assert_ne!(
            entry["source"], "inherited",
            "no Swift entry inherits from anything: {entry}"
        );
    }
}

/// `--no-lock-file` is documented as "do not report locked versions" — it suppresses
/// an *annotation*. A `Package.resolved` is not an annotation: it is the only
/// dependency list a Swift project has. Honouring the flag there turned
/// `list --no-lock-file` into a silent assertion that the project depends on nothing,
/// with no warning anywhere, which is the same inversion issue #85 exists to prevent.
#[test]
fn no_lock_file_does_not_empty_a_swift_dependency_list() {
    let manifest = fixture("sample-swift/Package.swift");
    let output = run(&[
        "list",
        "--manifest",
        manifest.to_str().unwrap(),
        "--no-lock-file",
    ]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(output.status.success(), "stderr: {stderr}");
    assert!(
        stdout.contains("github.com/apple/swift-nio"),
        "the pins are the dependency list, not an annotation on one; stdout: {stdout}"
    );
    assert!(
        !stdout.contains("(0 dependencies)"),
        "a Swift project must never be listed as depending on nothing; stdout: {stdout}"
    );
}

/// The same flag on the command that decides the exit code. `list` was taught that a
/// `Package.resolved` is the dependency list rather than an annotation on one; `check`
/// was not, so `--no-lock-file` handed the OSV scan an empty item list. A Swift project
/// with a known-vulnerable pin then reported clean and exited 0 — a silent security
/// false negative, and the exact inversion the flag's own help text disclaims.
#[test]
fn no_lock_file_does_not_empty_what_check_scans() {
    let manifest = fixture("sample-swift/Package.swift");
    let output = run(&[
        "check",
        "--manifest",
        manifest.to_str().unwrap(),
        "--no-lock-file",
        "--no-vuln",
    ]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(
        stdout.contains("github.com/apple/swift-nio"),
        "the pins are what `check` has to scan; stdout: {stdout}"
    );
    assert!(
        !stdout.contains("(0 dependencies)") && !stdout.contains("nothing to check"),
        "an empty scan of a resolved project is a false clean bill; stdout: {stdout}"
    );
    assert!(
        !stderr.contains("no dependency with a version to check was found here at all"),
        "there are four; stderr: {stderr}"
    );

    // The exit code is what a CI job acts on, and it was the part that silently
    // inverted: nothing scanned means nothing found means success.
    let gated = run(&[
        "check",
        "--manifest",
        manifest.to_str().unwrap(),
        "--no-lock-file",
        "--no-vuln",
        "--fail-on",
        "any",
    ]);
    assert_eq!(
        gated.status.code(),
        Some(1),
        "`--fail-on any` over four undetermined pins must fail exactly as it does without the flag"
    );

    // …and `--format json` must publish the same list, not a summary of nothing.
    let json = run(&[
        "check",
        "--manifest",
        manifest.to_str().unwrap(),
        "--no-lock-file",
        "--no-vuln",
        "--format",
        "json",
    ]);
    let doc: serde_json::Value =
        serde_json::from_slice(&json.stdout).expect("`check --format json` emits JSON");
    assert_eq!(doc["summary"]["total"], 6, "{doc}");
    assert_eq!(doc["summary"]["undetermined"], 4, "{doc}");
}

/// The other half of the same flag: for a lockfile that only *annotates* a list the
/// manifest already produced, `--no-lock-file` must still suppress it. Fixing Swift
/// by ignoring the flag everywhere would have taken this with it.
#[test]
fn no_lock_file_still_suppresses_an_annotating_lockfile() {
    let manifest = fixture("sample-rust/Cargo.toml");
    let with = run(&[
        "list",
        "--manifest",
        manifest.to_str().unwrap(),
        "--format",
        "json",
    ]);
    let without = run(&[
        "list",
        "--manifest",
        manifest.to_str().unwrap(),
        "--format",
        "json",
        "--no-lock-file",
    ]);
    let with = String::from_utf8_lossy(&with.stdout).into_owned();
    let without = String::from_utf8_lossy(&without.stdout).into_owned();

    assert!(
        with.contains("Cargo.lock") && with.contains("\"locked\": \"1.0.100\""),
        "the fixture must have a lockfile to suppress; stdout: {with}"
    );
    assert!(
        !without.contains("Cargo.lock") && !without.contains("\"locked\": \"1.0.100\""),
        "`--no-lock-file` must still ignore an annotating lockfile; stdout: {without}"
    );
}

/// It is still read, with its manifest or without one, so it is not reported as ignored.
#[test]
fn no_lock_file_does_not_report_package_resolved_as_ignored() {
    let resolved = fixture("sample-swift/Package.resolved");
    let alone = temp_dir("swift_resolved_alone");
    std::fs::copy(&resolved, alone.path().join("Package.resolved")).unwrap();
    for dir in [resolved.parent().unwrap(), alone.path()] {
        let output = run(&[
            "check",
            dir.to_str().unwrap(),
            "--no-lock-file",
            "--no-vuln",
        ]);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stdout.contains(" — Swift ("), "{stdout}{stderr}");
        assert!(!stderr.contains("was ignored"), "{stderr}");
    }
}

/// Switching Swift off has to switch it off. Without the checker-level opt-in this
/// key would parse, validate, and do nothing.
#[test]
fn a_disabled_swift_ecosystem_is_skipped() {
    let tmp = temp_dir("swift_disabled");
    let dir = tmp.path();
    let config = dir.join("dependable.toml");
    std::fs::write(&config, "[swift]\nenabled = false\n").unwrap();

    let manifest = fixture("sample-swift/Package.swift");
    let output = run(&[
        "check",
        "--manifest",
        manifest.to_str().unwrap(),
        "--config",
        config.to_str().unwrap(),
        "--no-vuln",
    ]);
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(output.status.success(), "stderr: {stderr}");
    assert!(
        stderr.contains("skipping") && stderr.contains("Swift"),
        "a disabled ecosystem is skipped, exactly as every other one is; stderr: {stderr}"
    );
    assert!(
        !stderr.contains("Swift publishes no package registry"),
        "nothing to say about an ecosystem that was not checked; stderr: {stderr}"
    );
}

/// The missing-`Package.resolved` notice used to print before the ecosystem gate
/// was consulted, so a project whose Swift checking was switched off was told how
/// to resolve a dependency list nobody had asked to read — and then skipped.
#[test]
fn a_disabled_swift_project_with_no_package_resolved_is_not_warned_about() {
    let (_tmp, dir) = scratch("swift_disabled_no_resolved");
    std::fs::copy(
        fixture("sample-swift/Package.swift"),
        dir.join("Package.swift"),
    )
    .unwrap();
    let config = dir.join("dependable.toml");
    std::fs::write(&config, "[swift]\nenabled = false\n").unwrap();

    let output = run(&[
        "check",
        "--manifest",
        dir.join("Package.swift").to_str().unwrap(),
        "--config",
        config.to_str().unwrap(),
        "--no-vuln",
        "--fail-on",
        "any",
    ]);
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(
        stderr.contains("skipping") && stderr.contains("Swift"),
        "stderr: {stderr}"
    );
    assert!(
        !stderr.contains("Package.resolved"),
        "a skipped project gets no lockfile advice; stderr: {stderr}"
    );
    assert!(
        output.status.success(),
        "a skipped project is not an unread one; stderr: {stderr}"
    );
}

/// `fix` used to end every run that rewrote nothing with "Everything is already up
/// to date." For a Swift project it rewrites nothing *by construction*, so that
/// line would be a flat claim of currency on the one ecosystem that can never
/// establish it.
#[test]
fn fix_never_claims_a_swift_project_is_up_to_date() {
    let manifest = fixture("sample-swift/Package.swift");
    let output = run(&["fix", "--manifest", manifest.to_str().unwrap(), "--dry-run"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(output.status.success(), "stderr: {stderr}");
    assert!(
        !stdout.contains("Everything is already up to date"),
        "\"we did not look\" must never be printed as \"we looked and found nothing\"; \
         stdout: {stdout}"
    );
    assert!(
        stdout.contains("could not be checked for a newer version"),
        "stdout: {stdout}"
    );
    // And the manifest is left exactly as it was.
    let before = std::fs::read_to_string(&manifest).unwrap();
    assert!(before.contains("for (name, version) in extraPackages"));
}

/// The same requirement in the state Apple actually advises a library package to
/// be in: a `Package.swift` with **no** `Package.resolved` beside it.
///
/// The test above cannot catch this one. `sample-swift/` has a `Package.resolved`
/// pinning four versioned packages, so `fix` counts four `Undetermined` rows and
/// takes the honest branch on the strength of that count alone. Delete the
/// resolved file and there is no list to read, so there are *no rows* — the
/// undetermined count is zero, and a run that read nothing at all used to fall
/// straight through to "Everything is already up to date."
#[test]
fn fix_never_claims_an_unread_swift_project_is_up_to_date() {
    let (_tmp, dir) = scratch("swift_fix_unread");
    std::fs::copy(
        fixture("sample-swift/Package.swift"),
        dir.join("Package.swift"),
    )
    .unwrap();
    assert!(
        !dir.join("Package.resolved").exists(),
        "the whole point of this case is the file that is not there"
    );

    let output = run(&[
        "fix",
        "--manifest",
        dir.join("Package.swift").to_str().unwrap(),
        "--dry-run",
    ]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(output.status.success(), "stderr: {stderr}");
    assert!(
        !stdout.contains("Everything is already up to date"),
        "nothing was read, so there is nothing to call up to date; stdout: {stdout}"
    );
    // Worded apart from the undetermined case on purpose: an undetermined
    // dependency was read and could not be checked, this one was never read.
    assert!(
        stdout.contains("The dependency list for 1 manifest could not be read"),
        "stdout: {stdout}"
    );
}

/// Live: the one verdict a Swift run can actually give. `SwiftURL` advisories are
/// keyed by the repository URL with no scheme and no `.git`, and getting that
/// wrong fails silently — it reports a vulnerable package as clean — so only a
/// real query proves the mapping. Ignored by default; `mise run test:live`.
#[test]
#[ignore = "queries api.osv.dev"]
fn live_osv_reports_a_known_vulnerable_swift_package() {
    let tmp = temp_dir("swift_live_osv");
    let dir = tmp.path();
    std::fs::write(dir.join("Package.swift"), "// swift-tools-version:5.9\n").unwrap();
    // Vapor 4.83.0 is affected by GHSA-r6r4-5pr8-gjcp (integer overflow in URI).
    std::fs::write(
        dir.join("Package.resolved"),
        r#"{
  "pins" : [
    {
      "identity" : "vapor",
      "kind" : "remoteSourceControl",
      "location" : "https://github.com/vapor/vapor.git",
      "state" : { "revision" : "0f1b6d", "version" : "4.83.0" }
    }
  ],
  "version" : 2
}"#,
    )
    .unwrap();

    let manifest = dir.join("Package.swift");
    let output = run(&[
        "check",
        "--manifest",
        manifest.to_str().unwrap(),
        "--format",
        "json",
    ]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(
        stdout.contains("\"VULN\""),
        "an advisory keyed by repository URL must match; stdout: {stdout}\nstderr: {stderr}"
    );
    assert!(stdout.contains("GHSA-r6r4-5pr8-gjcp"), "stdout: {stdout}");
}

/// A scratch directory with a `.git`, so the lockfile walk sees a repository
/// boundary exactly where a real checkout would put one.
///
/// The directory is fresh, no other test process can pick it, and it is named
/// after `name`. It is removed when the returned guard drops, so bind the guard
/// to a named variable (`_tmp`, not `_`) for the length of the test.
fn scratch(name: &str) -> (TempDir, PathBuf) {
    let tmp = temp_dir(name);
    let dir = tmp.path().to_path_buf();
    std::fs::create_dir_all(dir.join(".git")).expect("create the scratch repository");
    (tmp, dir)
}

/// A fresh directory under Cargo's per-target temp dir that no other test
/// process can pick, named after `name`; removed when the guard drops.
fn temp_dir(name: &str) -> TempDir {
    tempfile::Builder::new()
        .prefix(name)
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("create the scratch directory")
}

/// A nested SwiftPM package must never adopt an ancestor's `Package.resolved`.
///
/// The upward walk is right for the five lockfiles that *annotate* a list some
/// manifest declared — an unused pin costs nothing. It is wrong for the one that
/// **is** the list: the nested package here declares neither of the root's
/// dependencies, and adopting them reports the root's packages as its own. With
/// scanning on that attributes the root's advisories to a project that does not
/// have the dependency — a false positive on the one verdict Swift can give — and
/// in a SwiftPM monorepo it happens to every package not yet resolved.
#[test]
fn a_nested_package_does_not_adopt_an_ancestors_package_resolved() {
    let (_tmp, root) = scratch("swift_monorepo");
    let nested = root.join("Examples/Demo");
    std::fs::create_dir_all(&nested).unwrap();
    let manifest = std::fs::read_to_string(fixture("sample-swift/Package.swift")).unwrap();
    std::fs::write(root.join("Package.swift"), &manifest).unwrap();
    std::fs::copy(
        fixture("sample-swift/Package.resolved"),
        root.join("Package.resolved"),
    )
    .unwrap();
    std::fs::write(nested.join("Package.swift"), &manifest).unwrap();

    let output = run(&[
        "check",
        "--manifest",
        nested.join("Package.swift").to_str().unwrap(),
        "--no-vuln",
    ]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stdout.contains("github.com/apple/swift-nio"),
        "the nested package declares none of the root's dependencies; stdout: {stdout}"
    );
    assert!(
        stderr.contains("Package.resolved") && stderr.contains("is not here"),
        "and it must say the list is unknown rather than empty; stderr: {stderr}"
    );

    // The root itself is unaffected: its own Package.resolved sits beside it.
    let output = run(&[
        "check",
        "--manifest",
        root.join("Package.swift").to_str().unwrap(),
        "--no-vuln",
    ]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("github.com/apple/swift-nio"),
        "stdout: {stdout}"
    );
}

/// Apple advises library packages *not* to commit `Package.resolved`, so a Swift
/// project with none is the common state rather than an edge. Nothing about it may
/// read as "this project has no dependencies": `Package.swift` is a program this
/// tool declines to read, so the list was never seen, and `--fail-on any` — which
/// asks whether everything here is checked and current — must not answer yes.
#[test]
fn a_swift_project_with_no_package_resolved_says_so_and_fails_a_strict_gate() {
    let (_tmp, dir) = scratch("swift_no_resolved");
    std::fs::copy(
        fixture("sample-swift/Package.swift"),
        dir.join("Package.swift"),
    )
    .unwrap();
    let manifest = dir.join("Package.swift");

    let output = run(&[
        "check",
        "--manifest",
        manifest.to_str().unwrap(),
        "--no-vuln",
    ]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("is not here") && stderr.contains("`swift package resolve`"),
        "the cause must be named; stderr: {stderr}"
    );
    assert!(
        !stderr.contains("0 dependencies here"),
        "\"we could not look\" must not be phrased as a count of what is here; \
         stderr: {stderr}"
    );
    assert!(
        output.status.success(),
        "no gate was asked for; stderr: {stderr}"
    );

    let strict = run(&[
        "check",
        "--manifest",
        manifest.to_str().unwrap(),
        "--no-vuln",
        "--fail-on",
        "any",
    ]);
    assert!(
        !strict.status.success(),
        "exit 0 would assert that a list nobody read is clean; stdout: {}",
        String::from_utf8_lossy(&strict.stdout)
    );
}

/// The package SwiftPM writes no `Package.resolved` for, because it has nothing to pin.
const BARE: &str = "// swift-tools-version:6.0\nimport PackageDescription\n\
    let package = Package(name: \"A\", targets: [.target(name: \"A\")])\n";

/// `check` on a directory of these files, from inside it, with the default gate.
fn check_package(name: &str, files: &[(&str, &str)]) -> std::process::Output {
    let (_tmp, dir) = scratch(name);
    for (file, content) in files {
        std::fs::write(dir.join(file), content).unwrap();
    }
    std::process::Command::new(env!("CARGO_BIN_EXE_dependable"))
        .args(["check", "."])
        .current_dir(&dir)
        .output()
        .expect("run dependable")
}

#[test]
fn a_swift_package_without_dependencies_passes_without_a_package_resolved() {
    let output = check_package("swift_bare", &[("Package.swift", BARE)]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "{stdout}{stderr}");
    assert!(!stderr.contains("Package.resolved"), "{stderr}");
    assert!(
        !stdout.contains("unread") && !stdout.contains("NOT VERIFIED"),
        "{stdout}"
    );
}

/// The same answer from every command that reads the notices, and with the manifest
/// named without a directory.
#[test]
fn a_swift_package_without_dependencies_is_not_called_unread_anywhere() {
    let (_tmp, dir) = scratch("swift_bare_json");
    std::fs::write(dir.join("Package.swift"), BARE).unwrap();
    for command in ["check", "list"] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_dependable"))
            .args([command, "--manifest", "Package.swift", "--format", "json"])
            .current_dir(&dir)
            .output()
            .expect("run dependable");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(0), "{command}: {stderr}");
        let json: serde_json::Value = serde_json::from_slice(&output.stdout).expect("JSON");
        assert_eq!(json["summary"]["manifests_unread"], 0, "{command}: {json}");
        assert!(!stderr.contains("Package.resolved"), "{command}: {stderr}");
    }
}

#[test]
fn a_swift_package_that_may_declare_a_dependency_still_fails_without_a_package_resolved() {
    let looped = "// swift-tools-version:6.0\nimport PackageDescription\n\
        let package = Package(name: \"A\", targets: [.target(name: \"A\")])\n\
        for name in [\"b\", \"c\"] {\n    package.dependencies.append(\n        \
        .package(url: \"https://example.com/\\(name).git\", from: \"1.0.0\"))\n}\n";
    let conditional = format!(
        "{BARE}#if os(Linux)\npackage.dependencies.append(\
         .package(url: \"https://example.com/b.git\", from: \"1.0.0\"))\n#endif\n"
    );
    let commented =
        format!("{BARE}// .package(url: \"https://example.com/b.git\", from: \"1.0.0\")\n");
    let local = format!("{BARE}package.dependencies = [.package(path: \"../B\")]\n");
    let binary = format!(
        "{BARE}package.targets.append(.binaryTarget(\n    name: \"B\",\n    \
         url: \"https://example.com/b.zip\",\n    checksum: \"00\"))\n"
    );
    let reference = format!(
        "{BARE}let remote: (String, String, String) -> Target = Target.binaryTarget\n\n/* x */\n"
    );
    let extension = format!(
        "{BARE}extension Package {{ typealias D = Dependency }}\nextension Package.D {{\n    \
         static func make(_ url: String, _ r: Requirement) -> Package.D {{\n        \
         let f: (String, Requirement) -> Package.D = package; return f(url, r)\n    }}\n}}\n\
         package.dependencies.append(Package.D.make(\"https://example.com/b.git\", .branch(\"main\")))\n"
    );
    let internal = format!(
        "@_spi(PackageDescriptionInternal) {}package.targets.append(Target(name: \"B\", \
         url: \"https://example.com/b.zip\", type: .binary, packageAccess: false, checksum: \"00\"))\n",
        BARE.trim_start_matches("// swift-tools-version:6.0\n")
    );
    for (name, files) in [
        (
            "swift_reference",
            vec![("Package.swift", reference.as_str())],
        ),
        (
            "swift_extension",
            vec![("Package.swift", extension.as_str())],
        ),
        ("swift_internal", vec![("Package.swift", internal.as_str())]),
        ("swift_loop", vec![("Package.swift", looped)]),
        ("swift_if", vec![("Package.swift", conditional.as_str())]),
        ("swift_comment", vec![("Package.swift", commented.as_str())]),
        ("swift_local", vec![("Package.swift", local.as_str())]),
        ("swift_binary", vec![("Package.swift", binary.as_str())]),
        (
            "swift_sibling",
            vec![("Package.swift", BARE), ("Package@swift-5.9.swift", looped)],
        ),
    ] {
        let output = check_package(name, &files);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{name}: {stderr}");
        // The command only helps where there is something to pin, and the message says so.
        for part in [
            "`swift package resolve`",
            "writes no Package.resolved when nothing is pinned",
            "`[[acknowledge]]`",
            "never lists a remote `.binaryTarget(url:)`",
        ] {
            assert!(stderr.contains(part), "{name}, {part}: {stderr}");
        }
    }
}

#[test]
fn a_swift_package_with_a_local_binary_target_passes_without_a_package_resolved() {
    let manifest = format!(
        "{BARE}package.targets.append(.binaryTarget(name: \"B\", path: \"B.xcframework\"))\n"
    );
    let output = check_package("swift_local_binary", &[("Package.swift", &manifest)]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "{stderr}");
}

#[test]
fn a_missing_package_resolved_can_be_acknowledged() {
    let manifest = format!("{BARE}package.dependencies = [.package(path: \"../B\")]\n");
    let config = "[[acknowledge]]\npath = \"Package.resolved\"\nreason = \"local paths only\"\n";
    let output = check_package(
        "swift_acknowledged",
        &[("Package.swift", &manifest), (".dependable.toml", config)],
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "{stderr}");
}

/// An advisory service on loopback that knows of nothing against the one package
/// asked for, under either spelling of its address.
fn advisory_service() -> String {
    use std::io::{BufRead as _, BufReader, Read as _, Write as _};

    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let address = listener.local_addr().expect("address");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = BufReader::new(stream.expect("connection"));
            let (mut line, mut length) = (String::new(), 0);
            while stream.read_line(&mut line).expect("head") > 2 {
                if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = value.trim().parse().expect("length");
                }
                line.clear();
            }
            stream.read_exact(&mut vec![0; length]).expect("body");
            let body = r#"{"results":[{},{}]}"#;
            let _ = write!(
                stream.get_mut(),
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
                 content-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    format!("http://{address}/v1/querybatch")
}

/// `check_package` with `swift-log` pinned and the advisory service on loopback.
fn check_pinned(name: &str, files: &[(&str, &str)]) -> std::process::Output {
    let resolved = r#"{"pins": [{"identity": "swift-log", "kind": "remoteSourceControl",
        "location": "https://github.com/apple/swift-log.git",
        "state": {"revision": "00", "version": "1.6.2"}}], "version": 2}"#;
    let config = format!(
        "[vulnerability]\nosv_batch_url = \"{}\"\n",
        advisory_service()
    );
    let mut all = vec![
        ("Package.resolved", resolved),
        (".dependable.toml", &config),
    ];
    all.extend(files);
    check_package(name, &all)
}

/// A manifest with an ordinary dependency and `target` in its target list.
fn pinned_manifest(target: &str) -> String {
    format!(
        "// swift-tools-version:5.9\nimport PackageDescription\nlet package = Package(name: \"A\",\n  \
         dependencies: [.package(url: \"https://github.com/apple/swift-log.git\", from: \"1.6.0\")],\n  \
         targets: [{target}])\n"
    )
}

const REMOTE_BINARY: &str =
    ".binaryTarget(name: \"B\", url: \"https://example.com/b.zip\", checksum: \"00\")";

/// `Package.resolved` never lists a binary target, so reading it verifies none.
#[test]
fn a_remote_binary_target_is_not_verified_by_a_package_resolved() {
    let ordinary = pinned_manifest(".target(name: \"A\")");
    let remote = pinned_manifest(REMOTE_BINARY);
    for (name, files, path) in [
        (
            "swift_pinned_remote",
            vec![("Package.swift", remote.as_str())],
            "Package.swift",
        ),
        (
            "swift_pinned_remote_sibling",
            vec![
                ("Package.swift", ordinary.as_str()),
                ("Package@swift-5.9.swift", remote.as_str()),
            ],
            "Package@swift-5.9.swift",
        ),
    ] {
        let output = check_pinned(name, &files);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{name}: {stdout}{stderr}");
        assert!(stdout.contains("Verified 1 package"), "{name}: {stdout}");
        let gap = format!(
            "  {path}: seems to declare a remote `.binaryTarget(url:)` (\"B\"), \
             which Package.resolved never lists"
        );
        assert!(stderr.contains(&gap), "{name}: {stderr}");
    }
}

#[test]
fn a_pinned_swift_package_without_a_remote_binary_target_passes() {
    for (name, target) in [
        ("swift_pinned_ordinary", ".target(name: \"A\")"),
        (
            "swift_pinned_local_binary",
            ".binaryTarget(name: \"B\", path: \"B.xcframework\")",
        ),
    ] {
        let manifest = pinned_manifest(target);
        let files = [
            ("Package.swift", manifest.as_str()),
            ("Package@swift-5.9.swift", manifest.as_str()),
        ];
        let output = check_pinned(name, &files);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(0), "{name}: {stdout}{stderr}");
        assert!(stdout.contains("Verified 1 package"), "{name}: {stdout}");
    }
}

/// A manifest named by a directory cannot be read on any platform.
#[test]
fn a_swift_manifest_that_cannot_be_read_beside_a_package_resolved_is_a_gap() {
    let (_tmp, dir) = scratch("swift_pinned_unreadable");
    let manifest = pinned_manifest(".target(name: \"A\")");
    std::fs::write(dir.join("Package.swift"), manifest).unwrap();
    std::fs::write(
        dir.join("Package.resolved"),
        r#"{"pins": [], "version": 2}"#,
    )
    .unwrap();
    let check = || {
        let output = run(&["check", dir.to_str().unwrap()]);
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        (output.status.code(), stderr)
    };
    let (code, stderr) = check();
    assert_eq!(code, Some(0), "{stderr}");
    std::fs::create_dir(dir.join("Package@swift-5.9.swift")).unwrap();
    let (code, stderr) = check();
    assert_eq!(code, Some(2), "{stderr}");
    assert!(
        stderr.contains("  Package@swift-5.9.swift: could not be read"),
        "{stderr}"
    );
}

/// A half-written `Package.resolved` used to crash the process outright, and the
/// degradation waiting behind that crash was worse: a *prefix* of the pins,
/// presented as the whole dependency list, with the packages past the cut never
/// scanned and nothing said about it.
#[test]
fn a_truncated_package_resolved_is_reported_unread_rather_than_read_short() {
    let (_tmp, dir) = scratch("swift_truncated");
    std::fs::copy(
        fixture("sample-swift/Package.swift"),
        dir.join("Package.swift"),
    )
    .unwrap();
    let whole = std::fs::read_to_string(fixture("sample-swift/Package.resolved")).unwrap();
    // Past the first pin and into the second, so a partial scan would return a
    // plausible, and wrong, list.
    let cut = whole.find("swift-log").expect("the second pin") + 20;
    std::fs::write(dir.join("Package.resolved"), &whole[..cut]).unwrap();

    for command in [
        vec!["list", dir.to_str().unwrap()],
        vec![
            "check",
            "--manifest",
            dir.join("Package.swift").to_str().unwrap(),
            "--no-vuln",
        ],
    ] {
        let output = run(&command);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !stderr.contains("panicked"),
            "{command:?} must not crash; stderr: {stderr}"
        );
        assert!(
            !stdout.contains("swift-crypto"),
            "{command:?}: a prefix of the pins is not a dependency list; stdout: {stdout}"
        );
        assert!(
            stderr.contains("could not be parsed"),
            "{command:?}: and the file must be reported unread; stderr: {stderr}"
        );
    }
}

/// The machine-readable twin of the exit-code inversion, and the reason it matters:
/// a CI job that parses `--format json` never sees an exit code per manifest.
///
/// Two Swift projects — one with no `Package.resolved` at all, one with a genuinely
/// empty pin set — must not produce the same document. Every status count is a tally
/// of rows that *were* read, so both are zero either way; `manifests_unread` is the
/// only field that separates "we looked and there is nothing" from "we never looked".
#[test]
fn json_distinguishes_an_unread_dependency_list_from_an_empty_one() {
    let (_unread_tmp, unread) = scratch("swift_json_unread");
    std::fs::copy(
        fixture("sample-swift/Package.swift"),
        unread.join("Package.swift"),
    )
    .unwrap();

    let (_empty_tmp, empty) = scratch("swift_json_empty");
    std::fs::copy(
        fixture("sample-swift/Package.swift"),
        empty.join("Package.swift"),
    )
    .unwrap();
    std::fs::write(empty.join("Package.resolved"), r#"{"pins":[],"version":2}"#).unwrap();

    let document = |dir: &Path| {
        let output = run(&[
            "check",
            "--manifest",
            dir.join("Package.swift").to_str().unwrap(),
            "--no-vuln",
            "--format",
            "json",
        ]);
        serde_json::from_slice::<serde_json::Value>(&output.stdout).expect("a JSON document")
    };

    let unread = document(&unread);
    let empty = document(&empty);

    assert_ne!(
        unread, empty,
        "a project nothing was read from must not serialize as a clean one"
    );
    assert_eq!(unread["summary"]["manifests_unread"], 1);
    assert_eq!(empty["summary"]["manifests_unread"], 0);
    // The pinned shape is unchanged: every documented key keeps its name and value,
    // so a consumer that does not know about the new one is unaffected.
    for key in [
        "total",
        "vulnerable",
        "error",
        "undetermined",
        "up_to_date",
        "outdated",
    ] {
        assert_eq!(unread["summary"][key], 0, "{key}");
        assert_eq!(empty["summary"][key], 0, "{key}");
    }
    assert_eq!(unread["results"].as_array().unwrap().len(), 0);
}

/// The same distinction in SARIF, which has no summary object to carry a counter:
/// the unread manifest gets a `DEP003` result naming it, and the empty one gets the
/// empty `results` array it has earned. SARIF exists only in a build carrying the
/// `report` feature.
#[cfg(feature = "report")]
#[test]
fn sarif_reports_an_unread_dependency_list_as_a_finding() {
    let (_unread_tmp, unread_dir) = scratch("swift_sarif_unread");
    std::fs::copy(
        fixture("sample-swift/Package.swift"),
        unread_dir.join("Package.swift"),
    )
    .unwrap();

    let (_empty_tmp, empty) = scratch("swift_sarif_empty");
    std::fs::copy(
        fixture("sample-swift/Package.swift"),
        empty.join("Package.swift"),
    )
    .unwrap();
    std::fs::write(empty.join("Package.resolved"), r#"{"pins":[],"version":2}"#).unwrap();

    let results = |dir: &Path| {
        let output = run(&[
            "check",
            "--manifest",
            dir.join("Package.swift").to_str().unwrap(),
            "--no-vuln",
            "--format",
            "sarif",
        ]);
        let log: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("a SARIF document");
        log["runs"][0]["results"].as_array().cloned().unwrap()
    };

    let unread = results(&unread_dir);
    let empty = results(&empty);

    assert_eq!(
        empty.len(),
        0,
        "a resolved project with no pins genuinely has no findings"
    );
    let unread: Vec<_> = unread
        .iter()
        .filter(|r| !r["properties"]["dependencyListUnread"].is_null())
        .collect();
    assert_eq!(
        unread.len(),
        1,
        "an unread dependency list is a finding of its own: {unread:?}"
    );
    assert_eq!(unread[0]["ruleId"], "DEP003");
    assert_eq!(unread[0]["level"], "warning");
    assert!(
        unread[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            .as_str()
            .expect("a uri")
            .ends_with("Package.swift"),
        "the finding must name the manifest it is about: {unread:?}"
    );
    // No package was read, so none is named — and `region` is absent because the
    // missing information is a file that is not there, not a line in this one.
    assert!(unread[0]["properties"].get("package").is_none());
    assert!(
        unread[0]["locations"][0]["physicalLocation"]
            .get("region")
            .is_none()
    );

    // `properties.status` otherwise always holds a `DependencyStatus` token, so a
    // consumer switching on it exhaustively is doing the one safe thing with the
    // key. DEP003 must not put a word there that no status can produce; the fact
    // is about the manifest and gets its own key.
    assert!(
        unread[0]["properties"].get("status").is_none(),
        "DEP003 names no dependency, so it claims no dependency status: {unread:?}"
    );
    assert_eq!(unread[0]["properties"]["dependencyListUnread"], true);

    // The strings a Code Scanning alert renders verbatim. Wrapped string literals
    // without `\` continuations carried runs of 14-18 literal spaces into them.
    let text = |value: &serde_json::Value| value.as_str().expect("a string").to_owned();
    let rule = {
        let output = run(&[
            "check",
            "--manifest",
            unread_dir.join("Package.swift").to_str().unwrap(),
            "--no-vuln",
            "--format",
            "sarif",
        ]);
        let log: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("a SARIF document");
        log["runs"][0]["tool"]["driver"]["rules"][2].clone()
    };
    assert_eq!(rule["id"], "DEP003");
    for rendered in [
        text(&unread[0]["message"]["text"]),
        text(&rule["fullDescription"]["text"]),
        text(&rule["help"]["text"]),
    ] {
        assert!(
            !rendered.contains("  "),
            "a run of spaces renders verbatim in the alert: {rendered:?}"
        );
    }
}

/// An HTML report is frequently the only artifact a reviewer ever sees, so the fact
/// that a project's dependency list went unread has to be *in the document*.
///
/// It used to reach the page only as a run note, and `report --quiet` drops notes —
/// so the quiet artifact for a Swift project with no `Package.resolved` was
/// byte-for-byte the shape of a resolved, clean one, right down to §3 asserting
/// "This manifest declares no dependencies", which nothing had established.
/// The `report` subcommand exists only in a build carrying the `report` feature.
#[cfg(feature = "report")]
#[test]
fn a_quiet_html_report_still_says_the_dependency_list_went_unread() {
    let (_unread_tmp, unread_dir) = scratch("swift_html_unread");
    std::fs::copy(
        fixture("sample-swift/Package.swift"),
        unread_dir.join("Package.swift"),
    )
    .unwrap();

    let (_empty_tmp, empty_dir) = scratch("swift_html_empty");
    std::fs::copy(
        fixture("sample-swift/Package.swift"),
        empty_dir.join("Package.swift"),
    )
    .unwrap();
    std::fs::write(
        empty_dir.join("Package.resolved"),
        r#"{"pins":[],"version":2}"#,
    )
    .unwrap();

    let render = |dir: &Path| {
        let out = dir.join("report.html");
        let output = run(&[
            "report",
            "--manifest",
            dir.join("Package.swift").to_str().unwrap(),
            "--no-vuln",
            "--quiet",
            "--output",
            out.to_str().unwrap(),
        ]);
        assert!(
            output.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        // The templates wrap their prose, so the rendered document carries newlines
        // inside sentences. Collapse them, or an assertion about a phrase would be
        // an assertion about where a template happens to break its lines.
        std::fs::read_to_string(&out)
            .expect("the report was written")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    };

    let unread = render(&unread_dir);
    let empty = render(&empty_dir);

    assert!(
        unread.contains("no readable dependency list"),
        "the summary must carry the caveat structurally, not as a suppressible note"
    );
    assert!(
        unread.contains("could not be read"),
        "and the manifest's own section must say which project it is about"
    );
    assert!(
        !unread.contains("This manifest declares no dependencies"),
        "nothing established that; the file that would have said so was never read"
    );
    // §3's headings are what a reader skims, and a count is a claim. "(0
    // dependencies)" sat directly above the paragraph disclaiming it, so the
    // heading asserted exactly what the prose below denied.
    assert!(
        !unread.contains("Swift (0 dependencies)"),
        "the heading counted a list nobody read: {unread}"
    );
    assert!(
        unread.contains("Swift (dependency list unread)"),
        "the heading has to say the list went unread: {unread}"
    );

    // The other half: a project that really is resolved and really has no pins is
    // still reported exactly as before, with no caveat it has not earned.
    assert!(
        !empty.contains("no readable dependency list") && !empty.contains("could not be read"),
        "a resolved project with no pins has nothing to caveat"
    );
    assert!(empty.contains("This manifest declares no dependencies"));
    assert!(
        empty.contains("Swift (0 dependencies)"),
        "a resolved project with no pins really does declare none: {empty}"
    );
}

/// The same claim in the same words, in the output most runs actually look at.
/// `check`'s per-manifest heading counted the results it had, so a Swift project
/// with no readable `Package.resolved` was headed "(0 dependencies)" — a statement
/// about the project, made by a run that read nothing about it.
#[test]
fn the_check_heading_says_the_list_went_unread_rather_than_counting_zero() {
    let (_unread_tmp, unread_dir) = scratch("swift_check_heading_unread");
    std::fs::copy(
        fixture("sample-swift/Package.swift"),
        unread_dir.join("Package.swift"),
    )
    .unwrap();

    let (_empty_tmp, empty_dir) = scratch("swift_check_heading_empty");
    std::fs::copy(
        fixture("sample-swift/Package.swift"),
        empty_dir.join("Package.swift"),
    )
    .unwrap();
    std::fs::write(
        empty_dir.join("Package.resolved"),
        r#"{"pins":[],"version":2}"#,
    )
    .unwrap();

    let heading = |dir: &Path| {
        let output = run(&[
            "check",
            "--manifest",
            dir.join("Package.swift").to_str().unwrap(),
            "--no-vuln",
        ]);
        String::from_utf8_lossy(&output.stdout).into_owned()
    };

    let unread = heading(&unread_dir);
    assert!(
        !unread.contains("(0 dependencies)"),
        "nothing was counted because nothing was read: {unread}"
    );
    assert!(
        unread.contains("Swift (dependency list unread)"),
        "the heading has to say so: {unread}"
    );

    // And a project that really is resolved and really has no pins still counts.
    let empty = heading(&empty_dir);
    assert!(
        empty.contains("Swift (0 dependencies)"),
        "a resolved project with no pins declares none, and says so: {empty}"
    );
}

/// The same claim, in the same words, in the command whose entire job is to say
/// what a project declares. `list` counted the items it held, so a Swift project
/// with no readable `Package.resolved` was headed "(0 dependencies)" — an inventory
/// reporting an empty inventory for a list it never opened.
#[test]
fn the_list_heading_says_the_list_went_unread_rather_than_counting_zero() {
    let (_unread_tmp, unread_dir) = scratch("swift_list_heading_unread");
    std::fs::copy(
        fixture("sample-swift/Package.swift"),
        unread_dir.join("Package.swift"),
    )
    .unwrap();

    let (_empty_tmp, empty_dir) = scratch("swift_list_heading_empty");
    std::fs::copy(
        fixture("sample-swift/Package.swift"),
        empty_dir.join("Package.swift"),
    )
    .unwrap();
    std::fs::write(
        empty_dir.join("Package.resolved"),
        r#"{"pins":[],"version":2}"#,
    )
    .unwrap();

    let unread = run(&["list", unread_dir.to_str().unwrap()]);
    let empty = run(&["list", empty_dir.to_str().unwrap()]);
    assert!(unread.status.success(), "an unread list is not a failure");
    assert!(empty.status.success());

    let unread_out = String::from_utf8_lossy(&unread.stdout);
    assert!(
        !unread_out.contains("(0 dependencies)"),
        "nothing was counted because nothing was read: {unread_out}"
    );
    assert!(
        unread_out.contains("Swift (dependency list unread)"),
        "the heading has to say so, in check's words: {unread_out}"
    );
    // The heading *joins* the warning, it does not replace it: the reason the list
    // went unread is still named, and still on stderr where every `--format` sees it.
    let unread_err = String::from_utf8_lossy(&unread.stderr);
    assert!(
        unread_err.contains("warning:"),
        "the warning naming the cause must survive: {unread_err}"
    );

    // And a project that really is resolved and really has no pins still counts.
    let empty_out = String::from_utf8_lossy(&empty.stdout);
    assert!(
        empty_out.contains("Swift (0 dependencies)"),
        "a resolved project with no pins declares none, and says so: {empty_out}"
    );
}

/// The machine-readable half. Before this the two documents below differed in one
/// field only, `lockfile` — `null` against `"Package.resolved"` — and that field
/// answers a different question, since `--no-lock-file` produces the same `null`
/// for a project whose list was read perfectly well. Set it aside, as the
/// comparison below does, and no consumer of `list --format json` could tell a
/// project that declares nothing from one whose dependency list was never opened.
#[test]
fn list_json_distinguishes_an_unread_dependency_list_from_an_empty_one() {
    let (_unread_tmp, unread_dir) = scratch("swift_list_json_unread");
    std::fs::copy(
        fixture("sample-swift/Package.swift"),
        unread_dir.join("Package.swift"),
    )
    .unwrap();

    let (_empty_tmp, empty_dir) = scratch("swift_list_json_empty");
    std::fs::copy(
        fixture("sample-swift/Package.swift"),
        empty_dir.join("Package.swift"),
    )
    .unwrap();
    std::fs::write(
        empty_dir.join("Package.resolved"),
        r#"{"pins":[],"version":2}"#,
    )
    .unwrap();

    let document = |dir: &Path| {
        let output = run(&["list", dir.to_str().unwrap(), "--format", "json"]);
        assert!(
            output.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let mut doc: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("list emits JSON");
        // Every field that differs between the two runs for a reason other than
        // the one under test, removed so the comparison below discriminates on
        // `dependencies_unread` alone. `root` is a scratch path. `lockfile` is the
        // subtler one: it is `null` for the unread project only because there is no
        // `Package.resolved` there to name, so leaving it in would satisfy the
        // comparison whether or not `dependencies_unread` exists at all — which is
        // precisely the confusion this test exists to refute.
        let object = doc.as_object_mut().expect("an object");
        object.remove("root");
        for project in object["projects"].as_array_mut().expect("an array") {
            project
                .as_object_mut()
                .expect("an object")
                .remove("lockfile");
        }
        doc
    };

    let unread = document(&unread_dir);
    let empty = document(&empty_dir);
    assert_ne!(
        unread, empty,
        "an unread list and an empty one were indistinguishable, which is the defect"
    );

    assert_eq!(unread["projects"][0]["dependencies_unread"], true);
    assert_eq!(empty["projects"][0]["dependencies_unread"], false);

    // Both counts are still zero — which is exactly why the field has to exist.
    assert_eq!(unread["summary"]["dependencies"], 0);
    assert_eq!(empty["summary"]["dependencies"], 0);

    // The summary answers "was anything unread?" without iterating `projects`, under
    // the name `check --format json` gives the same count.
    assert_eq!(unread["summary"]["manifests_unread"], 1);
    assert_eq!(empty["summary"]["manifests_unread"], 0);

    // An added field stays within v1; a consumer pinning the version keeps working.
    assert_eq!(unread["schema"], "dependable.list/v1");
    assert_eq!(empty["schema"], "dependable.list/v1");
}

/// `list --format text` is one record per dependency and nothing else, so an
/// unread dependency list writes no record — by design, since a manifest-level line
/// or a sentinel name would break that contract. What carries the fact for this
/// format is the warning on stderr, and this pins that it is still there: without
/// it a `text` consumer would have no channel at all.
#[test]
fn list_text_writes_no_record_for_an_unread_list_and_warns_on_stderr() {
    let (_unread_tmp, unread_dir) = scratch("swift_list_text_unread");
    std::fs::copy(
        fixture("sample-swift/Package.swift"),
        unread_dir.join("Package.swift"),
    )
    .unwrap();

    let output = run(&["list", unread_dir.to_str().unwrap(), "--format", "text"]);
    assert!(output.status.success(), "an unread list is not a failure");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.is_empty(),
        "every line of `text` is a dependency, and there are none: {stdout}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("warning:") && stderr.contains("Package.swift"),
        "stderr is the channel `text` reports an unread list on: {stderr}"
    );
}
