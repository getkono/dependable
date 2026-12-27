//! Command-line interface definition (clap derive).

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};

/// What `--version` prints after the name: the release, then the build `build.rs` recorded.
const VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    "\ncommit:  ",
    env!("DEPENDABLE_BUILD_COMMIT"),
    "\nprofile: ",
    env!("DEPENDABLE_BUILD_PROFILE"),
    "\nrustc:   ",
    env!("DEPENDABLE_BUILD_RUSTC"),
    "\nbuilt:   ",
    env!("DEPENDABLE_BUILD_BUILT"),
);

/// How many directories deep a command searches when `--depth` does not say.
pub const DEFAULT_DEPTH: usize = 64;

#[derive(Parser)]
#[command(
    name = "dependable",
    version = VERSION,
    about = "Check dependency versions and known vulnerabilities"
)]
pub struct Cli {
    /// The subcommand, or `None` for a bare `dependable`.
    ///
    /// Optional so that running `dependable` with no arguments can open the TUI.
    /// Making it optional is also what turns off clap's implicit
    /// `subcommand_required` + `arg_required_else_help`, so `main` reproduces the
    /// old help-and-exit behavior itself when the session is not interactive.
    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Subcommand)]
pub enum Command {
    /// Check dependencies against the registry and OSV.
    Check(CheckArgs),
    /// List the projects in a repository and the dependencies each declares.
    List(ListArgs),
    /// Render the workspace dependency tree (Rust; offline, from Cargo.lock).
    Tree(TreeArgs),
    /// Update versions in place to the latest compatible.
    Fix(FixArgs),
    /// Explore dependencies interactively (the default when run in a terminal).
    Tui(TuiArgs),
    /// Render a self-contained HTML dependency and vulnerability report.
    #[cfg(feature = "report")]
    Report(ReportArgs),
}

impl Cli {
    /// Whether verbose logging was requested on the chosen subcommand.
    #[must_use]
    pub fn verbose(&self) -> bool {
        match &self.command {
            Some(Command::Check(args)) => args.verbose,
            Some(Command::List(args)) => args.verbose,
            Some(Command::Tree(args)) => args.verbose,
            Some(Command::Fix(args)) => args.verbose,
            Some(Command::Tui(args)) => args.verbose,
            #[cfg(feature = "report")]
            Some(Command::Report(args)) => args.verbose,
            None => false,
        }
    }
}

#[derive(Args)]
pub struct CheckArgs {
    /// Project directory to scan (default: current directory).
    pub path: Option<PathBuf>,
    /// Check a single manifest file instead of discovering them.
    #[arg(long)]
    pub manifest: Option<PathBuf>,
    /// Only use manifests whose path, relative to the scanned directory, matches
    /// this glob (e.g. `crates/*/Cargo.toml`). Repeatable; a manifest matching
    /// any pattern is kept. `*` and `?` do not cross `/`, `**` does.
    #[arg(long, conflicts_with = "manifest")]
    pub manifest_glob: Vec<String>,
    /// Only use manifests belonging to this ecosystem. Repeatable; a manifest in
    /// any of the named ecosystems is kept.
    ///
    /// It narrows discovery and never widens it: naming an ecosystem that
    /// `.dependable.toml` has switched off does not switch it back on, and it
    /// registers no fetcher that was not already there.
    #[arg(long, value_enum, conflicts_with = "manifest")]
    pub ecosystem: Vec<EcosystemArg>,
    /// Config file path (default: `.dependable.toml`, skipped when absent). A file
    /// named here must exist: a missing one is an error, not a silent fallback.
    #[arg(long)]
    pub config: Option<PathBuf>,
    /// Pre-release filter: `exclude` (default), `include-always`, or
    /// `include-if-current`. Overrides `[global] unstable`.
    #[arg(long, value_enum)]
    pub unstable: Option<UnstableFilter>,
    /// Ignore lockfiles, checking declared constraints only. What an ignored one
    /// installs is not checked, so each is reported as not verified. A lockfile
    /// that *is* the dependency list rather than an annotation on one — SwiftPM's
    /// `Package.resolved` — is still read, or the project would be checked as
    /// though it had no dependencies at all. Cannot be used with a lockfile named
    /// by `--manifest`.
    #[arg(long)]
    pub no_lock_file: bool,

    /// Write the advisory data this run used to FILE, to check against again later.
    #[arg(long, value_name = "FILE", conflicts_with_all = ["snapshot", "no_vuln"])]
    pub save_snapshot: Option<PathBuf>,

    /// Take advisories from a saved snapshot instead of OSV. Anything the snapshot does
    /// not cover is reported as not verified.
    #[arg(long, value_name = "FILE", conflicts_with = "no_vuln")]
    pub snapshot: Option<PathBuf>,
    /// Skip vulnerability scanning.
    #[arg(long)]
    pub no_vuln: bool,
    /// Ignore the on-disk registry cache (always fetch fresh).
    #[arg(long)]
    pub no_cache: bool,
    /// Deprecated and ignored: GHSA advisories are always included.
    #[arg(long, hide = true)]
    pub include_ghsa: bool,
    /// Output format.
    #[arg(long, value_enum, default_value_t = CheckFormat::Table)]
    pub format: CheckFormat,
    /// What fails the run: a finding exits 1. Every value but `none` also exits 2 when
    /// anything could not be verified. The default is `vulnerable`, or `none` when
    /// vulnerability scanning is off. `[policy]` rules apply whatever this says, so `none`
    /// can still exit 1 or 2. Overrides `[global] fail_on`.
    #[arg(long, value_enum)]
    pub fail_on: Option<FailOn>,
    /// GitHub Actions annotations and job summary: `auto` (default, on under
    /// the runner), `always`, or `never`.
    #[arg(long, value_enum, default_value_t = AnnotationMode::Auto)]
    pub annotations: AnnotationMode,
    /// How many directories deep to search.
    #[arg(long, default_value_t = DEFAULT_DEPTH)]
    pub depth: usize,
    /// Max concurrent HTTP requests (overrides config).
    #[arg(long)]
    pub concurrency: Option<usize>,
    /// Only print errors.
    #[arg(short, long)]
    pub quiet: bool,
    /// Verbose logging (HTTP request details).
    #[arg(short, long)]
    pub verbose: bool,
}

#[derive(Args)]
pub struct ListArgs {
    /// Project directory to scan (default: current directory).
    pub path: Option<PathBuf>,
    /// List a single manifest file instead of discovering them.
    #[arg(long)]
    pub manifest: Option<PathBuf>,
    /// Only use manifests whose path, relative to the scanned directory, matches
    /// this glob (e.g. `crates/*/Cargo.toml`). Repeatable; a manifest matching
    /// any pattern is kept. `*` and `?` do not cross `/`, `**` does.
    #[arg(long, conflicts_with = "manifest")]
    pub manifest_glob: Vec<String>,
    /// Only use manifests belonging to this ecosystem. Repeatable; a manifest in
    /// any of the named ecosystems is kept.
    ///
    /// It narrows discovery and never widens it: naming an ecosystem that
    /// `.dependable.toml` has switched off does not switch it back on, and it
    /// registers no fetcher that was not already there.
    #[arg(long, value_enum, conflicts_with = "manifest")]
    pub ecosystem: Vec<EcosystemArg>,
    /// Config file path. `list` reads the per-ecosystem `enabled` flags from it, so
    /// that an ecosystem you have switched off is not warned about, and with
    /// `--features` or `--licenses` the registries to ask. Defaults to
    /// `.dependable.toml`, skipped when absent; a file named here must exist.
    #[arg(long)]
    pub config: Option<PathBuf>,
    /// Output format: `table` for reading, `json` for the full inventory, `text` for
    /// one tab-separated line per dependency.
    #[arg(long, value_enum, default_value_t = Format::Table)]
    pub format: Format,
    /// How many directories deep to search.
    #[arg(long, default_value_t = DEFAULT_DEPTH)]
    pub depth: usize,
    /// Ignore sibling lockfiles (do not report locked versions). A lockfile that
    /// *is* the dependency list rather than an annotation on one — SwiftPM's
    /// `Package.resolved` — is still read, or the project would list nothing.
    #[arg(long)]
    pub no_lock_file: bool,
    /// Show each crate's available feature flags (Rust only; fetches the
    /// crates.io sparse index, so this makes `list` hit the network).
    #[arg(long)]
    pub features: bool,
    /// Show the license each dependency's registry declares for the version in use
    /// (fetches package metadata, so this makes `list` hit the network). Available
    /// for crates.io, npm, PyPI, Packagist, and Hex; Go, JSR, NuGet, and pub.dev
    /// publish none. crates.io allows one request a second.
    #[arg(long)]
    pub licenses: bool,
    /// Verbose logging.
    #[arg(short, long)]
    pub verbose: bool,
}

#[derive(Args)]
pub struct TreeArgs {
    /// Project directory to analyze (default: current directory).
    pub path: Option<PathBuf>,
    /// Root the tree at a single crate instead of all workspace members. A crate
    /// that is not in the graph is an error.
    #[arg(short = 'p', long)]
    pub package: Option<String>,
    /// Invert the tree: show what depends on each root (downstream impact).
    #[arg(long)]
    pub invert: bool,
    /// Maximum depth to display (default: unlimited; `0` = roots only).
    #[arg(long)]
    pub depth: Option<usize>,
    /// Show every occurrence of a crate in full, instead of collapsing repeats
    /// to `(*)` and workspace members to `(see root)`.
    #[arg(long)]
    pub no_dedupe: bool,
    /// Output format.
    #[arg(long, value_enum, default_value_t = TreeFormat::Tree)]
    pub format: TreeFormat,
    /// Verbose logging.
    #[arg(short, long)]
    pub verbose: bool,
}

#[derive(Args)]
pub struct FixArgs {
    /// Project directory to update (default: current directory).
    pub path: Option<PathBuf>,
    /// Update a single manifest file instead of discovering them.
    #[arg(long)]
    pub manifest: Option<PathBuf>,
    /// Only use manifests whose path, relative to the scanned directory, matches
    /// this glob (e.g. `crates/*/Cargo.toml`). Repeatable; a manifest matching
    /// any pattern is kept. `*` and `?` do not cross `/`, `**` does.
    #[arg(long, conflicts_with = "manifest")]
    pub manifest_glob: Vec<String>,
    /// Only use manifests belonging to this ecosystem. Repeatable; a manifest in
    /// any of the named ecosystems is kept.
    ///
    /// It narrows discovery and never widens it: naming an ecosystem that
    /// `.dependable.toml` has switched off does not switch it back on, and it
    /// registers no fetcher that was not already there.
    #[arg(long, value_enum, conflicts_with = "manifest")]
    pub ecosystem: Vec<EcosystemArg>,
    /// Config file path (default: `.dependable.toml`, skipped when absent). A file
    /// named here must exist: a missing one is an error, not a silent fallback.
    #[arg(long)]
    pub config: Option<PathBuf>,
    /// Update all, including beyond the declared constraint.
    #[arg(long)]
    pub all: bool,
    /// Also rewrite `overrides` / `resolutions` entries — versions this manifest
    /// forces onto the resolved tree, often to hold a transitive dependency above
    /// a vulnerable release.
    #[arg(long)]
    pub overrides: bool,
    /// Print what would change without writing.
    #[arg(long)]
    pub dry_run: bool,
    /// Ignore the on-disk registry cache (always fetch fresh).
    #[arg(long)]
    pub no_cache: bool,
    /// Skip vulnerability scanning, so a vulnerable dependency is not upgraded for it.
    #[arg(long)]
    pub no_vuln: bool,
    /// How many directories deep to search.
    #[arg(long, default_value_t = DEFAULT_DEPTH)]
    pub depth: usize,
    /// Max concurrent HTTP requests (overrides config).
    #[arg(long)]
    pub concurrency: Option<usize>,
    /// Verbose logging (HTTP request details).
    #[arg(short, long)]
    pub verbose: bool,
}

#[derive(Debug, PartialEq, Args)]
pub struct TuiArgs {
    /// Project directory to explore (default: current directory).
    pub path: Option<PathBuf>,
    /// Config file path (default: `.dependable.toml`, skipped when absent). A file
    /// named here must exist: a missing one is an error, not a silent fallback.
    #[arg(long)]
    pub config: Option<PathBuf>,
    /// How many directories deep to search for manifests.
    #[arg(long, default_value_t = DEFAULT_DEPTH)]
    pub depth: usize,
    /// Verbose logging. Suppressed while the UI owns the screen.
    #[arg(short, long)]
    pub verbose: bool,
}

impl Default for TuiArgs {
    /// The same defaults clap applies, for a bare `dependable`.
    fn default() -> Self {
        Self {
            path: None,
            config: None,
            depth: DEFAULT_DEPTH,
            verbose: false,
        }
    }
}

/// Arguments for `dependable report`.
///
/// Deliberately narrower than [`CheckArgs`]: there is no `--format` (HTML *is*
/// the format; SARIF is `check --format sarif`) and no `--fail-on` (a report
/// describes what is there, and failing on what it finds is `check`'s job).
#[cfg(feature = "report")]
#[derive(Args)]
pub struct ReportArgs {
    /// Project directory to report on (default: current directory).
    pub path: Option<PathBuf>,
    /// Report on a single manifest file instead of discovering them.
    #[arg(long)]
    pub manifest: Option<PathBuf>,
    /// Config file path (default: `.dependable.toml`, skipped when absent). A file
    /// named here must exist: a missing one is an error, not a silent fallback.
    #[arg(long)]
    pub config: Option<PathBuf>,
    /// How many directories deep to search.
    #[arg(long, default_value_t = DEFAULT_DEPTH)]
    pub depth: usize,
    /// Skip vulnerability scanning.
    #[arg(long)]
    pub no_vuln: bool,
    /// Write the document here instead of stdout.
    #[arg(short, long)]
    pub output: Option<PathBuf>,
    /// Suppress the progress bar and leave run warnings out of the document.
    #[arg(short, long)]
    pub quiet: bool,
    /// Verbose logging.
    #[arg(short, long)]
    pub verbose: bool,
}

/// Output format for the `list` command.
#[derive(Copy, Clone, Debug, ValueEnum)]
pub enum Format {
    Table,
    Json,
    Text,
}

/// Output format for the `check` command.
///
/// Deliberately separate from [`Format`]: `check` can emit SARIF and `list`
/// cannot. Sharing one enum would make clap advertise `sarif` in `list --help`,
/// where it does nothing, and force an "unsupported" arm into the `list`
/// renderer.
#[derive(Copy, Clone, Debug, ValueEnum)]
pub enum CheckFormat {
    Table,
    Json,
    Text,
    /// SARIF v2.1.0, for the GitHub Security tab and IDE problem panes.
    #[cfg(feature = "report")]
    Sarif,
}

/// Output format for the `tree` command.
#[derive(Copy, Clone, Debug, ValueEnum)]
pub enum TreeFormat {
    /// cargo-tree-style ASCII tree (default).
    Tree,
    /// A JSON graph of nodes and edges (for tooling / IDEs).
    Json,
    /// Graphviz DOT for a visual graph (`… --format dot | dot -Tsvg`).
    Dot,
}

/// The result level that triggers a non-zero exit (for CI).
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FailOn {
    /// Nothing but a broken `[policy]` rule.
    None,
    /// A known advisory, or a dependency behind its latest release.
    Outdated,
    /// A known advisory.
    Vulnerable,
    /// A known advisory, even an accepted one, or a dependency that is not current, or has
    /// a notice such as "unmaintained" or "withdrawn" against it, or whose version could not
    /// be read.
    Any,
}

impl FailOn {
    /// Parse from an environment-variable string (`DEPENDABLE_FAIL_ON`).
    ///
    /// `None` means the value is not a level, not that nothing was set: the caller
    /// must treat it as an error, because falling back to a default would let a typo
    /// disarm the gate.
    #[must_use]
    pub fn from_env(value: &str) -> Option<Self> {
        match value.trim().to_lowercase().as_str() {
            "none" => Some(FailOn::None),
            "outdated" => Some(FailOn::Outdated),
            "vulnerable" => Some(FailOn::Vulnerable),
            "any" => Some(FailOn::Any),
            _ => None,
        }
    }
}

/// When to write GitHub Actions annotations and the job summary.
///
/// These are side channels on **stderr** and `GITHUB_STEP_SUMMARY`, not an
/// output format: they compose with every `--format`, so there is deliberately
/// no `CheckFormat::Github` variant to choose between them.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, ValueEnum)]
pub enum AnnotationMode {
    /// On exactly when `GITHUB_ACTIONS` is `true` (the default).
    #[default]
    Auto,
    /// Always on — how the behaviour is reproduced and debugged locally.
    Always,
    /// Off, including the job summary. The single off-switch for all GitHub
    /// side-channel output.
    Never,
}

/// Pre-release filtering mode, selectable via `--unstable` or `[global] unstable`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UnstableFilter {
    /// Hide pre-releases (default).
    #[default]
    Exclude,
    /// Always consider pre-releases.
    IncludeAlways,
    /// Consider pre-releases only when the current version is a pre-release.
    IncludeIfCurrent,
}

impl From<UnstableFilter> for dependable_fetch::UnstableFilter {
    fn from(value: UnstableFilter) -> Self {
        match value {
            UnstableFilter::Exclude => dependable_fetch::UnstableFilter::Exclude,
            UnstableFilter::IncludeAlways => dependable_fetch::UnstableFilter::IncludeAlways,
            UnstableFilter::IncludeIfCurrent => dependable_fetch::UnstableFilter::IncludeIfCurrent,
        }
    }
}

/// An ecosystem nameable on the command line via `--ecosystem`.
///
/// A CLI-local mirror of [`dependable_fetch::Ecosystem`]. `ValueEnum` is clap's
/// trait and `Ecosystem` is a foreign type here, so the orphan rule rules out
/// implementing one for the other; deriving `ValueEnum` upstream instead would
/// put clap into `dependable-core`, which is deliberately IO-free and
/// frontend-agnostic. The [`From`] impl below is the only bridge, and the unit
/// test beside it asserts that its image is exactly
/// [`Ecosystem::ALL`](dependable_fetch::Ecosystem::ALL) — the list the defining
/// crate keeps beside the exhaustive matches a new variant breaks.
///
/// The accepted spellings are the canonical lowercase names and nothing else.
/// Aliases (`kotlin`, `java`, `deno`, `nuget`) are deliberately absent: every
/// accepted string is a permanent compatibility surface, and an alias would
/// outlive the variant it names if an ecosystem later splits — `deno` would go
/// on meaning `Npm` after a Deno variant existed. Aliases are
/// additive and cheap to add later; they are not removable.
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
pub enum EcosystemArg {
    Rust,
    Go,
    Npm,
    Python,
    Php,
    Dart,
    // Spelled out because clap's default kebab-casing renders `CSharp` as
    // `c-sharp`, which is not a name anybody types. A `///` here would render
    // that reasoning beside the value in `--help`, where it is noise.
    #[value(name = "csharp")]
    CSharp,
    Elixir,
    Jvm,
    Swift,
}

impl From<EcosystemArg> for dependable_fetch::Ecosystem {
    fn from(value: EcosystemArg) -> Self {
        match value {
            EcosystemArg::Rust => dependable_fetch::Ecosystem::Rust,
            EcosystemArg::Go => dependable_fetch::Ecosystem::Go,
            EcosystemArg::Npm => dependable_fetch::Ecosystem::Npm,
            EcosystemArg::Python => dependable_fetch::Ecosystem::Python,
            EcosystemArg::Php => dependable_fetch::Ecosystem::Php,
            EcosystemArg::Dart => dependable_fetch::Ecosystem::Dart,
            EcosystemArg::CSharp => dependable_fetch::Ecosystem::CSharp,
            EcosystemArg::Elixir => dependable_fetch::Ecosystem::Elixir,
            EcosystemArg::Jvm => dependable_fetch::Ecosystem::Jvm,
            EcosystemArg::Swift => dependable_fetch::Ecosystem::Swift,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use clap::CommandFactory as _;
    use dependable_fetch::Ecosystem;

    #[test]
    fn every_visible_argument_has_help() {
        for command in Cli::command().get_subcommands() {
            for arg in command.get_arguments().filter(|arg| !arg.is_hide_set()) {
                assert!(
                    arg.get_help().is_some(),
                    "`{} {}` has no help",
                    command.get_name(),
                    arg.get_id()
                );
            }
        }
    }

    /// A bare `dependable` never reaches clap's defaults, so they are written twice.
    #[test]
    fn a_bare_invocation_opens_what_the_tui_subcommand_does() {
        let cli = Cli::parse_from(["dependable", "tui"]);
        let Some(Command::Tui(parsed)) = cli.command else {
            panic!("`tui` is the UI's subcommand");
        };
        assert_eq!(TuiArgs::default(), parsed);
    }

    /// Adding an ecosystem without adding its `--ecosystem` value would leave a
    /// supported ecosystem unfilterable, and — worse — leave `--ecosystem` unable
    /// to say so.
    ///
    /// The comparison is against [`Ecosystem::ALL`], not against a second list
    /// written here: a list local to this test would be updated by the same hand
    /// that forgot the variant, and would agree with itself for ever. `ALL` lives
    /// in `dependable-core` beside the exhaustive matches a new variant does not
    /// compile past, so it is the one list a new ecosystem cannot be added
    /// without meeting.
    #[test]
    fn every_ecosystem_can_be_named_on_the_command_line() {
        let nameable: Vec<Ecosystem> = EcosystemArg::value_variants()
            .iter()
            .map(|arg| Ecosystem::from(*arg))
            .collect();
        assert_eq!(nameable, Ecosystem::ALL.to_vec());
    }

    /// The one value whose derived spelling is wrong: clap kebab-cases `CSharp`
    /// to `c-sharp`. Asserted on the value clap advertises, not on the variant.
    #[test]
    fn csharp_is_spelled_the_way_it_is_typed() {
        let names: Vec<String> = EcosystemArg::value_variants()
            .iter()
            .map(|arg| {
                arg.to_possible_value()
                    .expect("no variant is skipped")
                    .get_name()
                    .to_owned()
            })
            .collect();
        assert_eq!(
            names,
            [
                "rust", "go", "npm", "python", "php", "dart", "csharp", "elixir", "jvm", "swift"
            ]
        );
    }
}
