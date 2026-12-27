//! `.dependable.toml` configuration, layered with `DEPENDABLE_*` env + CLI flags.
//!
//! Precedence (highest wins): CLI flags → env vars → config file → defaults.
//! CLI/env merging happens in [`crate::runner`]; this module loads the file and
//! supplies defaults.

use std::fmt;
use std::path::Path;

use figment::Figment;
use figment::providers::{Format as _, Serialized, Toml};
use serde::de::{self, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

use crate::cli::{FailOn, UnstableFilter};
use crate::gate::{AcceptEntry, AcknowledgeEntry};
#[cfg(feature = "report")]
use crate::report::policy::Policy;
use dependable_fetch::Ecosystem;

/// The full configuration, with sane defaults when the file is absent.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub global: GlobalConfig,
    #[serde(default)]
    pub rust: RustConfig,
    #[serde(default)]
    pub go: GoConfig,
    #[serde(default)]
    pub npm: NpmConfig,
    #[serde(default)]
    pub python: PythonConfig,
    #[serde(default)]
    pub php: PhpConfig,
    #[serde(default)]
    pub dart: DartConfig,
    #[serde(default)]
    pub csharp: CsharpConfig,
    #[serde(default)]
    pub elixir: ElixirConfig,
    #[serde(default)]
    pub jvm: JvmConfig,
    #[serde(default)]
    pub swift: SwiftConfig,
    #[serde(default)]
    pub vulnerability: VulnConfig,
    /// Gaps in coverage the project accepts, each with a reason.
    #[serde(default)]
    pub acknowledge: Vec<AcknowledgeEntry>,
    /// Advisories the project has decided to live with, each with a reason and expiry.
    #[serde(default)]
    pub accept: Vec<AcceptEntry>,
    /// CI gating rules. Empty by default, so policy gates nothing until a
    /// `[policy]` block is written.
    ///
    /// By construction this is the same value [`load_policy`] returns — same
    /// figment, same key — so there is one schema and no way for the two to
    /// disagree.
    ///
    /// Declared in every build, and typed as the policy schema only where the
    /// `report` feature can enforce it. `deny_unknown_fields` on this struct means an
    /// absent field is a *rejected* field: with the declaration behind the feature, a
    /// `--no-default-features` build failed to load any config carrying `[policy]` at
    /// all, exiting 2 on "unknown field: found `policy`" — and the warning path that
    /// exists precisely to say "this build cannot enforce your policy" was never
    /// reached. The feature gates what is done with the block, not whether it is a
    /// known key.
    #[cfg(feature = "report")]
    #[serde(default)]
    pub policy: Policy,
    /// The `[policy]` block, unread.
    ///
    /// See the `report` build's field above: the key stays known so the file still
    /// loads, and [`crate::runner`] warns that the gate is not enforced.
    #[cfg(not(feature = "report"))]
    #[serde(default)]
    pub policy: figment::value::Dict,
}

impl Config {
    /// Whether `ecosystem` is switched on.
    ///
    /// The one place the per-ecosystem `enabled` flags are read as a set rather
    /// than one at a time, so a question asked *before* a checker exists — should
    /// discovery warn that this project's manifests could not be read? — gets the
    /// same answer the checker would give.
    #[must_use]
    pub fn ecosystem_enabled(&self, ecosystem: Ecosystem) -> bool {
        match ecosystem {
            Ecosystem::Rust => self.rust.enabled,
            Ecosystem::Go => self.go.enabled,
            Ecosystem::Npm => self.npm.enabled,
            Ecosystem::Python => self.python.enabled,
            Ecosystem::Php => self.php.enabled,
            Ecosystem::Dart => self.dart.enabled,
            Ecosystem::CSharp => self.csharp.enabled,
            Ecosystem::Elixir => self.elixir.enabled,
            Ecosystem::Jvm => self.jvm.enabled,
            Ecosystem::Swift => self.swift.enabled,
            // `Ecosystem` is `#[non_exhaustive]`: a variant added there but not
            // configured here is on, which is what every ecosystem defaults to.
            _ => true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GlobalConfig {
    pub concurrency: usize,
    /// Deprecated and ignored: advisories from every source are always included. Kept
    /// so an existing file still loads, with a warning.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub include_ghsa: Option<bool>,
    pub lock_file: bool,
    /// `None` when the file does not say, so the strict default can be told apart from
    /// a choice.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fail_on: Option<FailOn>,
    pub unstable: UnstableFilter,
}

impl Default for GlobalConfig {
    fn default() -> Self {
        Self {
            concurrency: 20,
            include_ghsa: None,
            lock_file: true,
            fail_on: None,
            unstable: UnstableFilter::Exclude,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RustConfig {
    pub enabled: bool,
    pub registry: String,
}

impl Default for RustConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            registry: "https://index.crates.io".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GoConfig {
    pub enabled: bool,
    pub registry: String,
}

impl Default for GoConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            registry: "https://proxy.golang.org".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NpmConfig {
    pub enabled: bool,
    pub registry: String,
    /// JSR registry for Deno `jsr:` dependencies (npm-ecosystem sub-registry).
    pub jsr_registry: String,
}

impl Default for NpmConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            registry: "https://registry.npmjs.org".to_string(),
            jsr_registry: "https://jsr.io".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PythonConfig {
    pub enabled: bool,
    pub registry: String,
}

impl Default for PythonConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            registry: "https://pypi.org/pypi".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PhpConfig {
    pub enabled: bool,
    pub registry: String,
}

impl Default for PhpConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            registry: "https://repo.packagist.org".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DartConfig {
    pub enabled: bool,
    pub registry: String,
}

impl Default for DartConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            registry: "https://pub.dev".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CsharpConfig {
    pub enabled: bool,
    pub registry: String,
}

impl Default for CsharpConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            registry: "https://api.nuget.org".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ElixirConfig {
    pub enabled: bool,
    pub registry: String,
}

impl Default for ElixirConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            registry: "https://hex.pm".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct JvmConfig {
    pub enabled: bool,
    /// One Maven repository, or a list asked in order.
    pub registry: Repositories,
}

impl Default for JvmConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            // Any Maven repository serving the same `maven-metadata.xml` layout works
            // here: an Artifactory or Nexus mirror is the usual reason to change it.
            registry: Repositories(vec!["https://repo1.maven.org/maven2".to_string()]),
        }
    }
}

/// Repository URLs in the order they are asked, written as one string or a list of them.
///
/// Never empty: a list that names nothing is an error, since there would be nothing to ask.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct Repositories(Vec<String>);

impl Repositories {
    /// The URLs, in order.
    #[must_use]
    pub fn urls(&self) -> &[String] {
        &self.0
    }
}

impl<'de> Deserialize<'de> for Repositories {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct OneOrMore;

        impl<'de> Visitor<'de> for OneOrMore {
            type Value = Repositories;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a repository URL or a list of them")
            }

            fn visit_str<E: de::Error>(self, url: &str) -> Result<Repositories, E> {
                Ok(Repositories(vec![url.to_owned()]))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut list: A) -> Result<Repositories, A::Error> {
                let mut urls: Vec<String> = Vec::new();
                while let Some(url) = list.next_element::<String>()? {
                    if url.trim().is_empty() {
                        return Err(de::Error::custom("a repository in the list has no URL"));
                    }
                    urls.push(url);
                }
                if urls.is_empty() {
                    return Err(de::Error::custom("the list names no repository"));
                }
                Ok(Repositories(urls))
            }
        }

        deserializer.deserialize_any(OneOrMore)
    }
}

/// Swift, the one ecosystem with no `registry` key.
///
/// SwiftPM identifies a package by its git URL and discovers versions by
/// enumerating git tags; SE-0292 defines a registry API, but no dominant public
/// instance operates one. There is nothing to point at, so nothing is offered —
/// a URL here would only give a fetcher somewhere to send requests that cannot be
/// answered. `enabled` still means what it does everywhere else: a Swift project
/// reports what its `Package.resolved` pins and what OSV knows about them, or it
/// is skipped.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SwiftConfig {
    pub enabled: bool,
}

impl Default for SwiftConfig {
    fn default() -> Self {
        Self { enabled: true }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct VulnConfig {
    pub enabled: bool,
    pub osv_batch_url: String,
}

impl Default for VulnConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            osv_batch_url: "https://api.osv.dev/v1/querybatch".to_string(),
        }
    }
}

/// Load configuration: defaults overlaid with `path` (if present).
///
/// A missing file is not an error — defaults are used. That leniency is for the
/// unnamed default only: the CLI refuses a `--config` file that does not exist
/// before it gets here.
///
/// # Errors
/// A file that is present but cannot be read into the schema is an error. It used to
/// fall back to `Config::default()`, which silently reset `[global] fail_on` to `none`:
/// one mistyped value anywhere in the file disarmed the CI gate, and the run then
/// exited 0 with nothing on stderr to say why. Unknown keys are rejected for the same
/// reason — `fail-on` with a hyphen was accepted and dropped — matching `[policy]`,
/// which has always rejected its own typos.
pub fn load_config(path: &Path) -> Result<Config, Box<figment::Error>> {
    Figment::from(Serialized::defaults(Config::default()))
        .merge(Toml::file(path))
        .extract()
        // Boxed: `figment::Error` is 200-odd bytes, and this sits on the hot success
        // path of every subcommand.
        .map_err(Box::new)
}

/// Where a `[policy]` block came from — or why there is none.
///
/// Policy is loaded apart from [`load_config`] so that "no gate was declared" and
/// "a gate was declared" stay distinguishable: the merged [`Config`] fills an absent
/// `[policy]` with defaults, which reads the same as an empty one. A file that
/// cannot be read at all is not a third case here but an error from
/// [`load_policy`], as it is from [`load_config`]. `#[non_exhaustive]`: match with
/// a wildcard arm.
#[cfg(feature = "report")]
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum PolicySource {
    /// No `[policy]` table — the file is absent, or declares none. No gate.
    Absent,
    /// A `[policy]` table was found and is valid.
    Configured(Policy),
}

/// Load the `[policy]` block from `path`.
///
/// The distinction this draws is the whole point: a policy that *exists* is
/// either enforced or it is an error — it is never quietly dropped, which is the
/// difference between a gate that runs and one that only appears to.
///
/// - No `[policy]` table at all → [`PolicySource::Absent`]: no gate, exit code
///   unchanged. This is every existing user.
/// - A `[policy]` table that is present but invalid → `Err`: the caller must
///   fail the run rather than pretend a gate is in force.
/// - The file itself is unparseable → `Err`: a file that cannot be read may hold
///   a policy, so it cannot be reported as declaring none. The CLI never gets
///   here with such a file, because [`load_config`] has already rejected it.
///
/// # Errors
///
/// Returns the figment error when the file does not parse, or, naming the
/// offending key, when a `[policy]` table exists but does not deserialize. Boxed
/// because a `figment::Error` dwarfs the success value.
#[cfg(feature = "report")]
pub fn load_policy(path: &Path) -> Result<PolicySource, Box<figment::Error>> {
    match Figment::from(Toml::file(path)).find_value("policy") {
        // A missing file yields an empty provider, so "no such key" covers both
        // "no config" and "config without a [policy] block".
        Err(e) if e.missing() => Ok(PolicySource::Absent),
        // Anything else from `find_value` is the file failing to parse at all.
        Err(e) => Err(Box::new(e)),
        Ok(_) => Figment::from(Serialized::defaults(Config::default()))
            .merge(Toml::file(path))
            .extract_inner::<Policy>("policy")
            .map(PolicySource::Configured)
            .map_err(Box::new),
    }
}

/// Whether `path` declares a `[policy]` table at all.
///
/// Used only in builds without the `report` feature, where the policy types do
/// not exist: the CLI can still tell that a gate was *asked for* and say it is
/// being ignored, rather than passing silently.
#[cfg(not(feature = "report"))]
#[must_use]
pub fn has_policy_table(path: &Path) -> bool {
    Figment::from(Toml::file(path)).find_value("policy").is_ok()
}

#[cfg(test)]
mod schema_tests {
    use super::*;

    /// Writes `content` to a `dependable.toml` in a fresh scratch directory no
    /// other test process can pick, named after `name`.
    ///
    /// The directory is removed when the returned guard drops, so bind it to a
    /// named variable (`_tmp`, not `_`) for the length of the test.
    fn write(name: &str, content: &str) -> (tempfile::TempDir, std::path::PathBuf) {
        let tmp = tempfile::Builder::new()
            .prefix(&format!("dependable-config-schema-tests-{name}"))
            .tempdir()
            .expect("create the scratch directory");
        let path = tmp.path().join("dependable.toml");
        std::fs::write(&path, content).expect("write the config");
        (tmp, path)
    }

    /// `[policy]` is a known key in every build, enforced or not.
    ///
    /// `deny_unknown_fields` turns "not declared" into "rejected", so declaring the
    /// field only under the `report` feature made a `--no-default-features` build exit 2
    /// on any config carrying a policy block — including the configs the very warning
    /// about unenforced policies exists to serve.
    #[test]
    fn a_policy_block_loads_whether_or_not_this_build_enforces_it() {
        let (_tmp, path) = write("policy_present", "[policy]\nmax_cvss = 7.0\n");
        let config = load_config(&path).expect("a config carrying `[policy]` must load");
        // The rest of the file is still read, so this is not a blanket "ignore
        // everything" escape hatch.
        assert!(config.rust.enabled);
    }

    #[test]
    fn the_jvm_registry_is_one_url_or_an_ordered_list() {
        for (value, urls) in [
            (r#""https://a.example/m""#, &["https://a.example/m"][..]),
            (r#"["https://a.example/m"]"#, &["https://a.example/m"]),
            (
                r#"["https://b.example/m", "https://a.example/m"]"#,
                &["https://b.example/m", "https://a.example/m"],
            ),
        ] {
            let (_tmp, path) = write("jvm_list", &format!("[jvm]\nregistry = {value}\n"));
            let config = load_config(&path).expect(value);
            assert_eq!(config.jvm.registry.urls(), urls, "{value}");
        }
        let (_tmp, path) = write("jvm_default", "[jvm]\nenabled = true\n");
        assert_eq!(
            load_config(&path).expect("loads").jvm.registry.urls(),
            [Ecosystem::Jvm.default_registry()],
            "Google's repository is asked only where it is named"
        );
    }

    /// Nothing to ask must never read as nothing wrong.
    #[test]
    fn a_jvm_list_that_names_no_repository_is_an_error() {
        for value in [
            "[]",
            r#"["https://ci:hunter2@a.example/m", " "]"#,
            "[1]",
            "7",
        ] {
            let (_tmp, path) = write("jvm_empty", &format!("[jvm]\nregistry = {value}\n"));
            let error = load_config(&path).expect_err(value).to_string();
            assert!(error.contains("jvm.registry"), "{error}");
            assert!(!error.contains("hunter2"), "{error}");
        }
    }

    /// The other half of `deny_unknown_fields`: a key nothing declares is still a hard
    /// error, in both builds.
    #[test]
    fn an_undeclared_key_is_still_rejected() {
        let (_tmp, path) = write("unknown_key", "[nonsense]\nvalue = 1\n");
        assert!(load_config(&path).is_err());
    }
}

#[cfg(all(test, feature = "report"))]
mod tests {
    use std::collections::BTreeSet;
    use std::fs;
    use std::path::PathBuf;

    use dependable_fetch::core::result::Severity;
    use tempfile::TempDir;

    use super::*;

    /// A scratch directory of our own, so the tests never read the repository's
    /// real `.dependable.toml`, and one no other test process can pick, named
    /// after `name`.
    ///
    /// The directory is removed when the returned guard drops, so bind it to a
    /// named variable (`_tmp`, not `_`) for the length of the test.
    fn scratch(name: &str) -> (TempDir, PathBuf) {
        let tmp = tempfile::Builder::new()
            .prefix(&format!("dependable-config-tests-{name}"))
            .tempdir()
            .expect("create the scratch directory");
        let dir = tmp.path().to_path_buf();
        (tmp, dir)
    }

    fn write(name: &str, content: &str) -> (TempDir, PathBuf) {
        let (tmp, dir) = scratch(name);
        let path = dir.join("dependable.toml");
        fs::write(&path, content).expect("write the config");
        (tmp, path)
    }

    #[test]
    fn a_missing_file_declares_no_policy() {
        let (_tmp, dir) = scratch("missing");
        let path = dir.join("nope.toml");
        assert_eq!(load_policy(&path), Ok(PolicySource::Absent));
    }

    #[test]
    fn a_file_without_a_policy_block_declares_no_policy() {
        let (_tmp, path) = write("no_block", "[global]\nconcurrency = 4\n");
        assert_eq!(load_policy(&path), Ok(PolicySource::Absent));
    }

    #[test]
    fn an_unparseable_file_is_an_error_not_an_absent_policy() {
        let (_tmp, path) = write("broken", "this is not = = toml\n");
        assert!(
            load_policy(&path).is_err(),
            "expected an error, got {:?}",
            load_policy(&path)
        );
    }

    #[test]
    fn a_valid_policy_block_is_loaded() {
        let (_tmp, path) = write(
            "valid",
            "[policy]\nmax_cvss = 7.0\ndenied_packages = [{ name = \"left-pad\" }]\n",
        );

        let Ok(PolicySource::Configured(policy)) = load_policy(&path) else {
            panic!("expected a configured policy, got {:?}", load_policy(&path));
        };
        assert_eq!(policy.max_cvss, Some(7.0));
        assert_eq!(policy.denied_packages.len(), 1);
    }

    #[test]
    fn the_documented_license_keys_deserialize_rather_than_erroring() {
        // `Policy` denies unknown fields, so before `allowed_licenses` existed a
        // user copying the documented `[policy]` block got a hard parse error.
        // This test pins that case shut.
        let (_tmp, path) = write(
            "licenses",
            "[policy]\nallowed_licenses = [\"MIT\", \"Apache-2.0\"]\nunknown_licenses = \"fail\"\n",
        );

        let Ok(PolicySource::Configured(policy)) = load_policy(&path) else {
            panic!("expected a configured policy, got {:?}", load_policy(&path));
        };
        assert_eq!(policy.allowed_licenses, vec!["MIT", "Apache-2.0"]);
        assert!(policy.requires_licenses());
        assert_eq!(load_config(&path).expect("a valid config").policy, policy);
    }

    #[test]
    fn a_policy_that_exists_but_is_invalid_is_an_error() {
        // The hole this closes: `load_config` would swallow this into defaults,
        // leaving a gate that looks configured and enforces nothing.
        let (_tmp, path) = write("wrong_type", "[policy]\nmax_cvss = \"high\"\n");
        assert!(load_policy(&path).is_err());
        // `load_config` used to return `Policy::default()` here — the same silent
        // fallback, one layer down. It now refuses the file outright.
        assert!(load_config(&path).is_err());
    }

    /// One mistyped value used to reset the *whole* config to defaults, which meant
    /// `[global] fail_on` silently became `none` and the CI gate was disarmed — with
    /// nothing on stderr to say so.
    #[test]
    fn a_wrong_typed_value_does_not_silently_disarm_the_gate() {
        let (_tmp, path) = write(
            "wrong_typed_global",
            "[global]\nfail_on = \"vulnerable\"\nconcurrency = \"twenty\"\n",
        );
        assert!(
            load_config(&path).is_err(),
            "a bad value must not become defaults"
        );
    }

    /// `[policy]` has always rejected its own typos; `[global]` accepted and dropped
    /// them, so `fail-on` with a hyphen left the gate off and looked configured.
    #[test]
    fn an_unknown_key_is_rejected_rather_than_ignored() {
        for (name, body) in [
            ("hyphen_key", "[global]\nfail-on = \"vulnerable\"\n"),
            ("typo_key", "[global]\nconcurency = 4\n"),
            ("typo_table", "[globl]\nfail_on = \"any\"\n"),
            (
                "typo_rust",
                "[rust]\nregistery = \"https://example.test\"\n",
            ),
        ] {
            let (_tmp, path) = write(name, body);
            assert!(load_config(&path).is_err(), "{name} was accepted");
        }
    }

    /// A file that is simply absent is still not an error.
    #[test]
    fn a_missing_config_is_defaults() {
        let (_tmp, dir) = scratch("missing_config");
        let path = dir.join("nope.toml");
        let cfg = load_config(&path).expect("a missing file is not an error");
        assert_eq!(cfg.global.fail_on, None);
        assert_eq!(cfg.global.concurrency, 20);
    }

    #[test]
    fn a_mistyped_policy_key_is_an_error_that_names_the_key() {
        let (_tmp, path) = write("typo", "[policy]\nmax_cvvs = 7.0\n");
        let error = load_policy(&path)
            .expect_err("a typo is an error")
            .to_string();
        assert!(error.contains("max_cvvs"), "{error}");
    }

    #[test]
    fn an_unknown_severity_is_an_error_that_lists_the_bands() {
        let (_tmp, path) = write("band", "[policy]\nfail_on_severity = \"nope\"\n");
        let error = load_policy(&path)
            .expect_err("an unknown band is an error")
            .to_string();
        assert!(error.contains("nope"), "{error}");
        assert!(error.contains("critical"), "{error}");
    }

    #[test]
    fn the_config_field_and_load_policy_agree() {
        // One schema, one figment: the embedded field cannot drift from the
        // separately loaded one.
        let (_tmp, path) = write(
            "agree",
            "[policy]\nfail_on_severity = \"high\"\nmax_major_behind = 2\n",
        );

        let Ok(PolicySource::Configured(policy)) = load_policy(&path) else {
            panic!("expected a configured policy");
        };
        assert_eq!(load_config(&path).expect("a valid config").policy, policy);
        assert_eq!(policy.fail_on_severity, Some(Severity::High));
    }

    /// Read by nothing any more, so not worth a reader's time.
    const DEPRECATED: &str = "global.include_ghsa";

    /// The repository's own config, which README says lists every setting.
    fn documented() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../.dependable.toml")
    }

    /// Every setting [`Config`] accepts below `table`, asked of the schema itself: a table
    /// that denies unknown keys answers one with the keys it does know.
    fn accepted(table: &str, keys: &mut BTreeSet<String>) {
        let probes = if table.is_empty() {
            vec!["unknown = 1".to_owned()]
        } else {
            vec![
                format!("[{table}]\nunknown = 1"),
                format!("[[{table}]]\nunknown = 1"),
            ]
        };
        let known = probes.iter().find_map(|toml| {
            let probed: Result<Config, _> = Figment::from(Toml::string(toml)).extract();
            probed.err()?.into_iter().find_map(|e| match e.kind {
                figment::error::Kind::UnknownField(_, known) => Some(known),
                _ => None,
            })
        });
        let Some(known) = known else {
            keys.insert(table.to_owned());
            return;
        };
        for key in known {
            accepted(format!("{table}.{key}").trim_start_matches('.'), keys);
        }
    }

    /// The keys `value` sets at `at`, those of inline tables and of the tables in a list included.
    fn set_keys(at: &str, value: &toml_edit::Value, keys: &mut BTreeSet<String>) {
        let tables: Vec<_> = match value {
            toml_edit::Value::InlineTable(table) => vec![table],
            toml_edit::Value::Array(list) => {
                list.iter().filter_map(|v| v.as_inline_table()).collect()
            }
            _ => Vec::new(),
        };
        if tables.is_empty() {
            keys.insert(at.to_owned());
        }
        for (key, value) in tables.into_iter().flat_map(|table| table.iter()) {
            set_keys(&format!("{at}.{key}"), value, keys);
        }
    }

    #[test]
    fn the_documented_settings_are_the_ones_the_schema_accepts() {
        let mut known = BTreeSet::new();
        accepted("", &mut known);
        // The probe reached a nested table, a list of tables and a list inside a table.
        for key in [
            DEPRECATED,
            "accept.expires",
            "policy.denied_packages.name",
            "policy.minimum_versions.reason",
        ] {
            assert!(known.contains(key), "{key} is not in {known:?}");
        }
        known.remove(DEPRECATED);

        // Most of the file is commented out, so each line is read alone. Prose is not TOML.
        let mut shown = BTreeSet::new();
        let mut table = String::new();
        let text = fs::read_to_string(documented()).expect("read .dependable.toml");
        for line in text.lines() {
            let line = line.trim_start_matches(['#', ' ']);
            let Ok(parsed) = line.parse::<toml_edit::DocumentMut>() else {
                continue;
            };
            if line.starts_with('[') {
                table = line.trim_matches(['[', ']']).to_owned();
                continue;
            }
            for (key, item) in parsed.iter() {
                let value = item.as_value().expect("one line sets a value");
                set_keys(&format!("{table}.{key}"), value, &mut shown);
            }
        }
        assert_eq!(shown, known);
    }

    #[test]
    fn the_documented_values_are_the_defaults() {
        let shown = load_config(&documented()).expect("the documented config loads");
        assert_eq!(
            serde_json::to_value(shown).expect("serializes"),
            serde_json::to_value(Config::default()).expect("serializes")
        );
    }
}
