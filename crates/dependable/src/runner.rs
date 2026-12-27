//! Orchestration: discover manifests, check each via `dependable-fetch`, render.
//!
//! All dependency-checking logic (parse → fetch → evaluate → OSV scan) lives in
//! [`dependable_fetch::Checker`]. This module owns only CLI concerns: config
//! layering, manifest discovery, progress UX, output rendering, and exit codes.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};

use anyhow::Context;
use dependable_fetch::core::{
    AlternateRegistryDecl, Coverage, Gap, GapKind, NpmrcConfig, PackageField, ProjectMeta,
    is_dotnet_project, lockfile_items, parse, parse_cargo_config, parse_npmrc, parse_project,
    parse_workspace, resolve_central_versions, resolve_workspace_inheritance,
};
use dependable_fetch::registries::publishes_metadata;
use dependable_fetch::{
    CheckError, Checker, DependencyStatus, Ecosystem, GoProxyFetcher, GraphSource, HexFetcher,
    Item, JsrFetcher, LockfileKind, ManifestCheck, ManifestKind, MavenCentralFetcher, NpmFetcher,
    NuGetFetcher, PackageSource, PackagistFetcher, ParseError, ProgressEvent, PubDevFetcher,
    PyPiFetcher, ScopedRegistry, Snapshot, TreeOptions, UnstableFilter, WorkspaceGraphOptions,
    build_client, build_workspace_graph, workspace_root_of, workspace_source,
};
use dependable_tui::{TuiError, TuiOptions};
use futures::{StreamExt, stream};
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use indicatif::{ProgressBar, ProgressStyle};
use owo_colors::Style;

use crate::cli::{
    CheckArgs, CheckFormat, DEFAULT_DEPTH, EcosystemArg, FailOn, FixArgs, Format, ListArgs,
    TreeArgs, TuiArgs,
};
use crate::config::{Config, GoConfig, load_config};
#[cfg(feature = "report")]
use crate::config::{PolicySource, load_policy};
use crate::fix;
use crate::gate::{AdvisoryData, Base, Exceptions, Verdict};
#[cfg(feature = "report")]
use crate::gate::{IncompleteRule, PolicyFinding, PolicyReport};
use crate::output::list::ProjectReport;
use crate::output::{self, ManifestReport, errln, outln, paint, path_text, printable};

/// Effective settings after layering CLI flags over env vars over config.
struct Settings {
    concurrency: usize,
    depth: usize,
    check_lockfile: bool,
    check_vuln: bool,
    /// Whether to collect each dependency's registry-declared license: for
    /// `[policy] allowed_licenses`, or `list --licenses`.
    licenses: bool,
    /// Look up the versions each dependency could move to. Only `fix` writes them.
    vet_upgrades: bool,
    cache: bool,
    fail_on: FailOn,
    unstable: UnstableFilter,
    registry: String,
    osv_url: String,
    /// Advisories come from this file instead of OSV.
    snapshot: Option<PathBuf>,
}

/// Read a `DEPENDABLE_*` switch by its **value**, not merely by its presence.
///
/// `std::env::var_os(..).is_some()` reads `DEPENDABLE_NO_VULN=0`, `=false`, and the
/// empty string an unset GitHub Actions expression expands to as "yes, turn the scan
/// off" — so a workflow writing `DEPENDABLE_NO_VULN: ${{ inputs.no-vuln }}` disabled
/// vulnerability scanning on every run, silently, whether or not the input was set. A
/// switch that cannot be spelled `off` is a switch that cannot be left alone.
///
/// Unset, empty, `0`, `false`, `no` and `off` are all off; anything else is on.
fn env_flag(name: &str) -> bool {
    flag_is_on(std::env::var(name).ok().as_deref())
}

/// [`env_flag`]'s decision, without the environment — the half that is testable.
fn flag_is_on(raw: Option<&str>) -> bool {
    raw.is_some_and(|raw| {
        !matches!(
            raw.trim().to_ascii_lowercase().as_str(),
            "" | "0" | "false" | "no" | "off"
        )
    })
}

/// `DEPENDABLE_CONCURRENCY`, read through [`env_override`] so a value that is not a
/// whole number is an error naming the variable rather than a silent fallback.
fn env_concurrency() -> anyhow::Result<Option<usize>> {
    env_override(
        "DEPENDABLE_CONCURRENCY",
        |raw| raw.parse::<usize>().ok(),
        "a non-negative whole number",
    )
}

/// The settings every command that looks something up shares: the config file's, with the
/// `DEPENDABLE_*` variables applied. Each command lays its own flags over them, so that a
/// variable cannot work in one and be ignored in the next.
///
/// # Errors
///
/// When `DEPENDABLE_CONCURRENCY` holds a value that cannot be understood.
fn base_settings(cfg: &Config) -> anyhow::Result<Settings> {
    Ok(Settings {
        concurrency: env_concurrency()?.unwrap_or(cfg.global.concurrency).max(1),
        depth: DEFAULT_DEPTH,
        check_lockfile: cfg.global.lock_file,
        check_vuln: cfg.vulnerability.enabled && !env_flag("DEPENDABLE_NO_VULN"),
        licenses: false,
        vet_upgrades: false,
        cache: !env_flag("DEPENDABLE_NO_CACHE"),
        fail_on: FailOn::None,
        unstable: cfg.global.unstable.into(),
        registry: cfg.rust.registry.clone(),
        osv_url: cfg.vulnerability.osv_batch_url.clone(),
        snapshot: None,
    })
}

/// Effective settings for `dependable check`: CLI, then `DEPENDABLE_*`, then config.
///
/// # Errors
///
/// When `DEPENDABLE_FAIL_ON` or `DEPENDABLE_CONCURRENCY` holds a value that cannot
/// be understood. Falling through to the config default instead would let a typo in
/// a workflow (`DEPENDABLE_FAIL_ON: vulnerabilities`) disarm the gate, silently.
fn resolve_check_settings(args: &CheckArgs, cfg: &Config) -> anyhow::Result<Settings> {
    let base = base_settings(cfg)?;
    let env_fail_on = env_override(
        "DEPENDABLE_FAIL_ON",
        FailOn::from_env,
        "a --fail-on level (none, outdated, vulnerable, any)",
    )?;
    let check_vuln = base.check_vuln && !args.no_vuln;
    let fail_on = match args.fail_on.or(env_fail_on).or(cfg.global.fail_on) {
        Some(chosen) => chosen,
        None if check_vuln => FailOn::Vulnerable,
        None => {
            // Nobody named a gate and the scan it would read is switched off. Saying so is
            // the whole of what this run can honestly do.
            errln!(
                "warning: vulnerability scanning is off, so nothing in this run is verified \
                 and no gate applies"
            );
            FailOn::None
        }
    };

    Ok(Settings {
        concurrency: args.concurrency.unwrap_or(base.concurrency).max(1),
        depth: args.depth,
        check_lockfile: base.check_lockfile && !args.no_lock_file,
        check_vuln,
        licenses: policy_requires_licenses(cfg),
        cache: base.cache && !args.no_cache,
        fail_on,
        unstable: args.unstable.map_or(base.unstable, Into::into),
        snapshot: args.snapshot.clone(),
        ..base
    })
}

/// Whether the config's `[policy]` block needs license data collected.
///
/// Always false in a build without the `report` feature, where the policy types
/// do not exist at all.
fn policy_requires_licenses(cfg: &Config) -> bool {
    #[cfg(feature = "report")]
    {
        cfg.policy.requires_licenses()
    }
    #[cfg(not(feature = "report"))]
    {
        let _ = cfg;
        false
    }
}

/// Adapts the library [`Checker`] to the CLI's per-manifest report shape.
struct Engine {
    checker: Checker,
    lockfiles: Lockfiles,
}

/// What [`Engine::check_all`] does with the lockfiles of a selection.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Lockfiles {
    /// Check everything they install.
    Scan,
    /// The user switched them off, so each one is a gap. One that *is* a dependency list
    /// is still checked ([`LockfileKind::is_dependency_source`]).
    Ignore,
    /// They are not this command's subject.
    Leave,
}

/// What checking a set of files produced.
struct Checked {
    reports: Vec<ManifestReport>,
    coverage: Coverage,
    /// The manifests left out because their ecosystem is switched off.
    skipped: Vec<PathBuf>,
}

impl Engine {
    fn new(
        settings: &Settings,
        cfg: &Config,
        project: &Project,
        show_progress: bool,
    ) -> anyhow::Result<Self> {
        // One HTTP client, shared (connection pool included) by every fetcher.
        let client = build_client().context("building HTTP client")?;
        let mut builder = Checker::builder()
            .http_client(client.clone())
            .rust_registry(settings.registry.clone(), None)
            .vulnerabilities(settings.check_vuln)
            // License collection costs at least a request per installed package, so it
            // rides on what will consume it.
            .licenses(settings.licenses)
            .vet_upgrades(settings.vet_upgrades)
            .osv_url(settings.osv_url.clone())
            .concurrency(settings.concurrency)
            .read_lockfiles(settings.check_lockfile)
            .unstable(settings.unstable)
            .disk_cache(settings.cache);
        if let Some(path) = &settings.snapshot {
            let text = std::fs::read_to_string(path)
                .with_context(|| format!("reading {}", path.display()))?;
            let snapshot = Snapshot::from_json(&text)
                .with_context(|| format!("reading {}", path.display()))?;
            builder = builder.advisory_snapshot(snapshot);
        }
        // Wire alternate Cargo registries (private index + auth token) resolved
        // from `$CARGO_HOME`, so a `registry = "..."` dependency is fetched from
        // and authenticated against its own index. Registries without an index URL
        // are skipped.
        for reg in cargo_alt_registries(project) {
            // A git index cannot be asked for one crate, so its crates stay unidentified.
            if let Some(index_url) = reg.index_url.filter(|url| url.starts_with("sparse+")) {
                builder = builder.rust_alt_registry(reg.name, index_url, reg.auth_token);
            }
        }
        // Register non-Rust ecosystem fetchers when enabled in config.
        if cfg.go.enabled {
            let go = GoEnv::read();
            // A proxy named in the config is a choice made for this tool.
            let proxy = go
                .get("GOPROXY")
                .filter(|_| cfg.go.registry == GoConfig::default().registry);
            // Go's own default for `GONOPROXY` is `GOPRIVATE`.
            let private = [go.get("GOPRIVATE"), go.get("GONOPROXY")];
            let private: Vec<&str> = private.iter().flatten().map(String::as_str).collect();
            builder = builder.registry(
                Ecosystem::Go,
                Arc::new(
                    GoProxyFetcher::with_proxy(client.clone(), cfg.go.registry.clone())
                        .with_go_env(proxy.as_deref(), &private),
                ),
            );
        }
        if cfg.npm.enabled {
            // Layer `.npmrc` on top of config: its `registry=` (if any) overrides
            // the configured default, and its `_authToken`s become bearer auth for
            // the default and per-scope private registries.
            let npmrc = npmrc_config(project);
            let registry = npmrc
                .default_registry
                .clone()
                .unwrap_or_else(|| cfg.npm.registry.clone());
            let default_token = npmrc.token_for(&registry).map(str::to_owned);
            let scopes = npmrc
                .scope_registries
                .iter()
                .map(|(scope, url)| {
                    let token = npmrc.token_for(url).map(str::to_owned);
                    (
                        scope.clone(),
                        ScopedRegistry {
                            registry: url.clone(),
                            token,
                        },
                    )
                })
                .collect();
            builder = builder
                .registry(
                    Ecosystem::Npm,
                    Arc::new(
                        NpmFetcher::with_registry(client.clone(), registry)
                            .with_auth(default_token, scopes),
                    ),
                )
                .jsr_registry(Arc::new(JsrFetcher::with_registry(
                    client.clone(),
                    cfg.npm.jsr_registry.clone(),
                )));
        }
        if cfg.python.enabled {
            builder = builder.registry(
                Ecosystem::Python,
                Arc::new(PyPiFetcher::with_registry(
                    client.clone(),
                    cfg.python.registry.clone(),
                )),
            );
        }
        if cfg.php.enabled {
            builder = builder.registry(
                Ecosystem::Php,
                Arc::new(PackagistFetcher::with_registry(
                    client.clone(),
                    cfg.php.registry.clone(),
                )),
            );
        }
        if cfg.dart.enabled {
            builder = builder.registry(
                Ecosystem::Dart,
                Arc::new(PubDevFetcher::with_registry(
                    client.clone(),
                    cfg.dart.registry.clone(),
                )),
            );
        }
        if cfg.csharp.enabled {
            builder = builder.registry(
                Ecosystem::CSharp,
                Arc::new(NuGetFetcher::with_registry(
                    client.clone(),
                    cfg.csharp.registry.clone(),
                )),
            );
        }
        if cfg.elixir.enabled {
            builder = builder.registry(
                Ecosystem::Elixir,
                Arc::new(HexFetcher::with_registry(
                    client.clone(),
                    cfg.elixir.registry.clone(),
                )),
            );
        }
        if cfg.jvm.enabled {
            builder = builder.registry(
                Ecosystem::Jvm,
                Arc::new(MavenCentralFetcher::with_registries(
                    client.clone(),
                    cfg.jvm.registry.urls(),
                )),
            );
        }
        // Swift has no fetcher to register — it has no registry — so enabling it is
        // an assertion rather than a registration. Same switch, same config key,
        // and without it `[swift] enabled = false` would do nothing at all.
        if cfg.swift.enabled {
            builder = builder.registryless(Ecosystem::Swift);
        }
        if show_progress {
            builder = builder.on_progress(progress_sink());
        }
        let checker = builder.build().context("building checker")?;
        Ok(Self {
            checker,
            lockfiles: if settings.check_lockfile {
                Lockfiles::Scan
            } else {
                Lockfiles::Ignore
            },
        })
    }
}

/// Turn what checking one manifest gave into its report, its ledger and the files it
/// includes, printing its warnings. The report is `None` when there are no results, and
/// the ledger then says why.
///
/// The one silent case is an ecosystem the config switched off, which is a choice and not
/// a gap.
fn describe(
    path: &Path,
    included_as: Option<ManifestKind>,
    outcome: Result<ManifestCheck, CheckError>,
    base: &Base,
) -> (Option<ManifestReport>, Coverage, Vec<PathBuf>) {
    // A manifest whose ecosystem is switched off is skipped, and a warning about its
    // lockfile is advice about a project nobody asked to check.
    let dependencies_unread = match outcome {
        Err(CheckError::UnsupportedEcosystem(_)) => false,
        _ => report_lockfile_notices(path),
    };
    let (kind, detail) = match outcome {
        Ok(check) => {
            for warning in &check.warnings {
                errln!("warning: {} — {}", path_text(path), printable(warning));
            }
            let report = ManifestReport {
                path: path.to_path_buf(),
                ecosystem: check.ecosystem,
                results: check.results,
                workspace_root: check.workspace_root,
                dependencies_unread,
                lockfile: check.lockfile,
                locked_packages: check.locked_packages,
                installed: check.installed,
            };
            let coverage = check.coverage.map_paths(|path| base.label(path));
            return (Some(report), coverage, check.includes);
        }
        Err(CheckError::UnsupportedEcosystem(eco)) => {
            errln!(
                "skipping {}: {} is not enabled or not yet supported",
                path_text(path),
                eco.display_name()
            );
            return (None, Coverage::new(), Vec::new());
        }
        Err(CheckError::Parse(ParseError::Unsupported(kind))) => (
            GapKind::UnsupportedFormat,
            format!("no parser for {kind:?}"),
        ),
        Err(CheckError::UnknownManifest(_)) => (
            GapKind::UnsupportedFormat,
            "this is not a manifest this tool recognizes".to_owned(),
        ),
        // A file another one names is a fact about the project. A path given on the
        // command line is not, and cannot be acknowledged.
        Err(CheckError::Io(e))
            if e.kind() == std::io::ErrorKind::NotFound && included_as.is_none() =>
        {
            (GapKind::PathMissing, "this file does not exist".to_owned())
        }
        Err(CheckError::Io(e)) => (GapKind::Unreadable, format!("could not be read: {e}")),
        Err(CheckError::Parse(e)) => (GapKind::Malformed, format!("could not be parsed: {e}")),
        Err(e) => (GapKind::RegistryUnavailable, e.to_string()),
    };
    let mut coverage = Coverage::new();
    let label = base.label(&path.to_string_lossy());
    coverage.record(Gap::new(kind, label, detail));
    (None, coverage, Vec::new())
}

/// How many files are checked at once. Their requests share one limit.
const FILES_AT_ONCE: usize = 8;

impl Engine {
    /// Check every manifest, then everything each lockfile installs.
    ///
    /// A lockfile is scanned when it was discovered or when it governs one of the
    /// manifests. What a manifest already reported is not repeated for its lockfile.
    async fn check_all(&self, found: &Selection, base: &Base) -> Checked {
        let mut out = Checked {
            reports: Vec::new(),
            coverage: Coverage::new(),
            skipped: Vec::new(),
        };
        let real = |path: &Path| std::fs::canonicalize(path).unwrap_or_else(|_| path.to_owned());
        // Each lockfile once, with the reports of the manifests it governs.
        let mut lockfiles: BTreeMap<PathBuf, (PathBuf, Vec<usize>)> = BTreeMap::new();
        let mut ledgers = Vec::new();
        for path in &found.lockfiles {
            lockfiles.insert(real(path), (path.clone(), Vec::new()));
        }
        let mut manifests: Vec<_> = found.manifests.iter().map(|m| (m.clone(), None)).collect();
        let mut listed: HashSet<PathBuf> = found.manifests.iter().map(|m| real(m)).collect();
        while !manifests.is_empty() {
            let mut included = Vec::new();
            // In order, however they finish.
            let mut checks = stream::iter(manifests)
                .map(|(manifest, included_as)| async move {
                    let outcome = match included_as {
                        Some(kind) => self.checker.check_path_as(&manifest, kind).await,
                        None => self.checker.check_path(&manifest).await,
                    };
                    (manifest, included_as, outcome)
                })
                .buffered(FILES_AT_ONCE);
            while let Some((manifest, included_as, outcome)) = checks.next().await {
                let (report, coverage, includes) = describe(&manifest, included_as, outcome, base);
                // A requirements file installs the ones it includes, whatever they are called
                // and wherever they are.
                for include in includes {
                    if listed.insert(real(&include)) {
                        included.push((include, Some(ManifestKind::RequirementsTxt)));
                    }
                }
                let Some(report) = report else {
                    if coverage.is_complete() {
                        out.skipped.push(manifest);
                    }
                    out.coverage.merge(coverage);
                    continue;
                };
                if let Some(path) = &report.lockfile {
                    let entry = lockfiles
                        .entry(real(path))
                        .or_insert_with(|| (path.clone(), Vec::new()));
                    entry.1.push(out.reports.len());
                }
                out.reports.push(report);
                ledgers.push(coverage);
            }
            drop(checks);
            manifests = included;
        }
        if self.lockfiles == Lockfiles::Ignore {
            for report in &out.reports {
                if let Some(path) =
                    governing_lockfile(&report.path, |path| lockfiles.contains_key(&real(path)))
                {
                    lockfiles.entry(real(&path)).or_insert((path, Vec::new()));
                }
            }
            for (path, _) in lockfiles.values().filter(|(path, _)| !is_list(path)) {
                out.coverage.record(ignored_lockfile(path, base));
            }
        }
        if self.lockfiles != Lockfiles::Leave {
            let mut scanned = Vec::new();
            let unchecked = lockfiles.values().filter(|(path, governed)| {
                if is_list(path) {
                    // Otherwise its manifest's dependencies were already checked there.
                    governed.is_empty()
                } else {
                    self.lockfiles == Lockfiles::Scan
                }
            });
            let mut checks = stream::iter(unchecked)
                .map(|(path, governed)| async move {
                    (path, governed, self.checker.check_lockfile(path).await)
                })
                .buffered(FILES_AT_ONCE);
            while let Some((path, governed, outcome)) = checks.next().await {
                let Ok(check) = outcome else {
                    // Its ecosystem is switched off.
                    continue;
                };
                for warning in &check.warnings {
                    errln!("warning: {} — {}", path_text(path), printable(warning));
                }
                let mut results = check.results;
                results.retain(|row| {
                    !governed.iter().any(|&i| {
                        out.reports[i].results.iter().any(|seen| {
                            seen.status == row.status
                                && seen.item.name == row.item.name
                                && seen.item.locked_version == row.item.locked_version
                        })
                    })
                });
                let coverage = check.coverage.map_paths(|path| base.label(path));
                for &i in governed {
                    ledgers[i].retain_gaps(|gap| {
                        let Some(package) = &gap.package else {
                            return true;
                        };
                        !coverage.gaps().iter().any(|own| {
                            own.kind == gap.kind
                                && own.package.as_ref().is_some_and(|known| {
                                    // A git dependency states no version in a manifest.
                                    known.name == package.name
                                        && (package.version.is_none()
                                            || known.version == package.version)
                                })
                        })
                    });
                }
                out.coverage.merge(coverage);
                scanned.push(ManifestReport {
                    path: path.clone(),
                    ecosystem: check.ecosystem,
                    results,
                    workspace_root: None,
                    dependencies_unread: false,
                    lockfile: None,
                    locked_packages: check.locked_packages,
                    installed: check.installed,
                });
            }
            out.reports.extend(scanned);
        }
        for ledger in ledgers {
            out.coverage.merge(ledger);
        }
        out
    }
}

/// Whether the lockfile at `path` is its project's dependency list, and not an annotation
/// on one.
fn is_list(path: &Path) -> bool {
    LockfileKind::detect(path).is_some_and(LockfileKind::is_dependency_source)
}

/// The lockfile that would govern `manifest`, for naming one that is not read. `None` when
/// there is none, or when `known` says the nearest one is accounted for already, which
/// saves parsing it once for every member of a workspace.
fn governing_lockfile(manifest: &Path, known: impl Fn(&Path) -> bool) -> Option<PathBuf> {
    let kind = ManifestKind::detect(manifest)?;
    // Absolute, since the search goes up from it.
    let dir = match manifest.parent()? {
        dir if dir.as_os_str().is_empty() => Path::new("."),
        dir => dir,
    };
    let absolute = std::fs::canonicalize(dir).ok()?.join(manifest.file_name()?);
    let (nearest, _) = dependable_fetch::locate_lockfile(&absolute, kind)?;
    if known(&nearest) {
        return None;
    }
    let content = std::fs::read_to_string(manifest).ok()?;
    match dependable_fetch::project_lock(manifest, kind, &content) {
        Ok(found) => found.map(|found| found.path),
        // It does not read, or leaves this project out, which no longer matters here.
        Err(_) => Some(nearest),
    }
}

/// The gap for a lockfile `--no-lock-file` or `[global] lock_file = false` leaves unread.
fn ignored_lockfile(path: &Path, base: &Base) -> Gap {
    let gap = Gap::new(
        GapKind::PartialTree,
        base.label(&path.to_string_lossy()),
        "this lockfile was ignored (`--no-lock-file` or `lock_file = false`), so what it \
         installs was not checked",
    );
    match LockfileKind::detect(path) {
        Some(kind) => gap.in_ecosystem(kind.manifest_kind().ecosystem()),
        None => gap,
    }
}

/// Warn about lockfiles that are present beside `manifest` but cannot be used —
/// or, for the one format that *is* the dependency list, absent altogether.
///
/// Without this a `bun.lockb` is silently skipped and every dependency is
/// reported unlocked, with nothing to tell the user that a lockfile they can
/// migrate is the reason.
///
/// Returns whether any notice means the project's dependency list itself went
/// unread, which the caller has to carry into the exit code: a run that knows
/// nothing about a project must not report it clean.
#[must_use]
fn report_lockfile_notices(manifest: &Path) -> bool {
    let Some(kind) = ManifestKind::detect(manifest) else {
        return false;
    };
    let mut unread = false;
    for notice in dependable_fetch::lockfile_notices(manifest, kind) {
        errln!("warning: {}", printable(&notice.to_string()));
        unread |= notice.dependency_list_unread;
    }
    unread
}

/// A progress sink that counts packages fetched while any manifest is being checked.
fn progress_sink() -> Arc<dyn Fn(ProgressEvent) + Send + Sync> {
    // The bar, and how many manifests are being fetched for.
    let state: Mutex<(Option<ProgressBar>, usize)> = Mutex::default();
    Arc::new(move |event| {
        let Ok(mut state) = state.lock() else { return };
        let (bar, active) = &mut *state;
        match event {
            ProgressEvent::Started { .. } => {
                *active += 1;
                bar.get_or_insert_with(|| {
                    let bar = ProgressBar::new_spinner();
                    if let Ok(style) = ProgressStyle::with_template("{spinner} fetched {pos}") {
                        bar.set_style(style);
                    }
                    bar
                });
            }
            ProgressEvent::Advanced { .. } => {
                if let Some(bar) = bar {
                    bar.inc(1);
                }
            }
            ProgressEvent::Finished => {
                *active = active.saturating_sub(1);
                if *active == 0
                    && let Some(bar) = bar.take()
                {
                    bar.finish_and_clear();
                }
            }
            _ => {}
        }
    })
}

/// Say that a setting which used to hide GitHub's advisories no longer does anything.
///
/// Accepted rather than rejected so an existing config keeps loading, and named out loud
/// because a file saying `include_ghsa = false` now means the opposite of what it says.
fn warn_include_ghsa(setting: &str) {
    errln!(
        "warning: {} is deprecated and has no effect; GHSA advisories are always included",
        printable(setting)
    );
}

/// The config file read when `--config` is not given.
const DEFAULT_CONFIG: &str = ".dependable.toml";

/// The project a command was pointed at: where it is, and which files govern it.
struct Project {
    /// The directory scanned, or the one holding the `--manifest` file.
    dir: PathBuf,
    /// The repository root above [`dir`](Self::dir), when there is one.
    repository: Option<PathBuf>,
}

impl Project {
    fn new(path: Option<&Path>, manifest: Option<&Path>) -> Self {
        let dir = match manifest {
            Some(manifest) => manifest
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map_or_else(|| PathBuf::from("."), Path::to_path_buf),
            None => path.map_or_else(|| PathBuf::from("."), Path::to_path_buf),
        };
        let repository = std::fs::canonicalize(&dir).ok().and_then(|dir| {
            dir.ancestors()
                .find(|dir| dir.join(".git").exists())
                .map(Path::to_path_buf)
        });
        Self { dir, repository }
    }

    /// The nearest file called `name`, from the scanned directory up to the repository
    /// root. Without a repository only the directory itself is looked in, so a scan of
    /// an unpacked archive never adopts a file from wherever it was unpacked.
    fn find(&self, name: &str) -> Option<PathBuf> {
        self.find_all(name).into_iter().next()
    }

    /// Every file [`find`](Self::find) would consider, the nearest first.
    fn find_all(&self, name: &str) -> Vec<PathBuf> {
        let mut found = vec![self.dir.join(name)];
        if let (Some(repository), Ok(dir)) = (&self.repository, std::fs::canonicalize(&self.dir)) {
            let above = dir.ancestors().skip(1);
            let above = above.take_while(|dir| dir.starts_with(repository));
            found.extend(above.map(|dir| dir.join(name)));
        }
        found.retain(|path| path.is_file());
        found
    }

    /// Whether the command was run from inside this project.
    fn is_current(&self) -> bool {
        let root = self
            .repository
            .clone()
            .or_else(|| std::fs::canonicalize(&self.dir).ok());
        let cwd = std::env::current_dir().and_then(std::fs::canonicalize);
        matches!((root, cwd), (Some(root), Ok(cwd)) if cwd.starts_with(&root))
    }

    /// What ledger paths are written relative to: the directory of the config that was
    /// found, so an `[[acknowledge]]` path reads relative to the file it is written in,
    /// else the repository root, else the scanned directory.
    fn base(&self, config: Option<&Path>) -> Base {
        let dir = config
            .and_then(Path::parent)
            .filter(|dir| !dir.as_os_str().is_empty())
            .or(self.repository.as_deref())
            .unwrap_or(&self.dir);
        Base::new(dir)
    }
}

/// The config a command runs under.
struct Loaded {
    /// The file it came from, when there was one.
    path: Option<PathBuf>,
    config: Config,
    base: Base,
}

/// Read the config governing `project`.
///
/// It is looked for beside what is being scanned, not beside wherever the command was
/// typed: `dependable check ../other` used to apply this directory's gates and
/// exceptions to another project.
///
/// Only the default may be missing. `--config` names a file, and a named file that is
/// not there is an error, or a moved config would silently take every gate with it.
fn read_config(named: Option<&Path>, project: &Project) -> anyhow::Result<Loaded> {
    let found = project.find(DEFAULT_CONFIG);
    let (path, base) = match named {
        Some(path) => {
            let meta =
                std::fs::metadata(path).with_context(|| format!("reading {}", path.display()))?;
            anyhow::ensure!(meta.is_file(), "reading {}: not a file", path.display());
            (Some(path.to_path_buf()), project.base(None))
        }
        None => {
            let base = project.base(found.as_deref());
            (found, base)
        }
    };
    let config = match &path {
        Some(path) => load_config(path).with_context(|| format!("reading {}", path.display()))?,
        None => Config::default(),
    };
    if let (Some(path), Some(_)) = (&path, config.global.include_ghsa) {
        warn_include_ghsa(&format!("`include_ghsa` in {}", path.display()));
    }
    if std::env::var_os("DEPENDABLE_INCLUDE_GHSA").is_some() {
        warn_include_ghsa("`DEPENDABLE_INCLUDE_GHSA`");
    }
    Ok(Loaded { path, config, base })
}

/// `dependable check`
pub async fn run_check(args: CheckArgs) -> anyhow::Result<ExitCode> {
    if args.no_lock_file
        && let Some(path) = &args.manifest
        && LockfileKind::detect(path).is_some()
    {
        anyhow::bail!(
            "`--no-lock-file` cannot be used with `--manifest {}`, which is a lockfile",
            path.display()
        );
    }
    let project = Project::new(args.path.as_deref(), args.manifest.as_deref());
    let Loaded {
        path: config,
        config: cfg,
        base,
    } = read_config(args.config.as_deref(), &project)?;
    let exceptions = Exceptions::new(&cfg.acknowledge, &cfg.accept)?;
    if args.include_ghsa {
        warn_include_ghsa("`--include-ghsa`");
    }
    let settings = resolve_check_settings(&args, &cfg)?;
    check_fail_on_is_enforceable(settings.fail_on, settings.check_vuln)?;
    // Both policy steps run before discovery, so a misconfigured gate costs a
    // parse rather than a full network check.
    #[cfg(feature = "report")]
    let policy = {
        let policy = resolve_policy(config.as_deref())?;
        if let Some(policy) = &policy {
            check_policy_is_enforceable(policy, settings.check_vuln)?;
        }
        policy
    };
    #[cfg(not(feature = "report"))]
    if let Some(config) = &config {
        warn_policy_ignored(config);
    }

    let ecosystems = requested_ecosystems(&args.ecosystem);
    let mut found = collect_manifests(
        args.manifest.as_deref(),
        args.path.as_deref(),
        settings.depth,
        &args.manifest_glob,
        &ecosystems,
        &|ecosystem| cfg.ecosystem_enabled(ecosystem),
    )?;
    let fail_on = settings.fail_on;
    let mut coverage = Coverage::new();
    for gap in std::mem::take(&mut found.gaps) {
        coverage.record(gap);
    }
    let mut coverage = coverage.map_paths(|path| base.label(path));
    let mut reports = Vec::new();
    let mut used = None;
    let nothing = found.manifests.is_empty() && found.lockfiles.is_empty();
    if nothing {
        report_no_manifests(&ecosystems);
    } else {
        let engine = Engine::new(&settings, &cfg, &project, !args.quiet)?;
        let checked = engine.check_all(&found, &base).await;
        coverage.merge(checked.coverage);
        reports = checked.reports;
        used = engine.checker.advisory_snapshot();
    }
    let mut verdict = Verdict::new(&reports, coverage, &exceptions);
    verdict.scan_off = !settings.check_vuln;
    if let Some(used) = &used {
        verdict.advisory_data = AdvisoryData::of(used, args.snapshot.is_some());
        if let Some(path) = &args.save_snapshot {
            std::fs::write(path, used.to_json()?)
                .with_context(|| format!("writing {}", path.display()))?;
        }
    } else if args.save_snapshot.is_some() {
        errln!("warning: nothing was looked up, so no snapshot was saved");
    }
    // Before anything is rendered: every output says what the policy decided.
    #[cfg(feature = "report")]
    let policy = policy.map(|policy| {
        let root = args.path.clone().unwrap_or_else(|| PathBuf::from("."));
        let outcome = evaluate_policy(&policy, build_report(root, &reports), &verdict, &base);
        // An empty advisory list from a package nobody could look up reads the same as
        // one from a clean package.
        let unscored = policy.requires_cvss() && !verdict.coverage.is_complete();
        verdict.policy = Some(policy_report(&policy, &outcome, unscored));
        (outcome, unscored)
    });

    // An empty selection still owes a machine-readable format a document. A person
    // wants the line `report_no_manifests` just printed instead.
    if !nothing || !matches!(args.format, CheckFormat::Table | CheckFormat::Text) {
        output::render(
            args.format,
            &reports,
            &verdict,
            (&base, &project.base(None)),
            args.quiet,
        )?;
    }
    // On stderr whatever the format, and under `--quiet`: what was not verified is the
    // reason a run fails, and an exit code nothing explains gets switched off.
    for line in verdict.lines() {
        errln!("{line}");
    }
    // Before the policy gate, so annotations are printed whether or not policy
    // short-circuits the run. `emit` returns `()` and never `Result`, so no
    // GitHub-integration failure can reach `main`'s error arm and turn a clean
    // run into exit 2.
    output::github::emit(&reports, &verdict, args.annotations);

    // `[policy]` composes with `--fail-on` rather than replacing it: they gate
    // different things (a rules gate over scores, names, and versions, versus a
    // freshness gate over statuses), both are opt-in, and both already exit 1.
    // OR-ing them is the only composition that cannot downgrade a failure the
    // user explicitly asked for.
    #[cfg(feature = "report")]
    if let Some((outcome, unscored)) = &policy {
        report_policy(outcome);
        if outcome.has_violations() {
            return Ok(ExitCode::from(1));
        }
        if *unscored {
            errln!(
                "error: `[policy]` gates on advisory severity, but part of this project was \
                 not verified"
            );
        }
        if *unscored || !outcome.unmeasured.is_empty() {
            // A finding still outranks what is missing.
            let found = verdict.exit_code(&reports, fail_on) == 1;
            return Ok(ExitCode::from(if found { 1 } else { 2 }));
        }
    }
    Ok(ExitCode::from(verdict.exit_code(&reports, fail_on)))
}

/// Assemble the neutral report model the policy engine consumes from the CLI's
/// per-manifest reports.
#[cfg(feature = "report")]
fn build_report(root: PathBuf, reports: &[ManifestReport]) -> crate::report::Report {
    let mut report = crate::report::Report::new(root);
    for manifest in reports {
        report.push(manifest.as_results());
    }
    report
}

/// Apply `policy` to `report`, leaving out what an exception already covers.
#[cfg(feature = "report")]
fn evaluate_policy(
    policy: &crate::report::policy::Policy,
    mut report: crate::report::Report,
    verdict: &Verdict,
    base: &Base,
) -> crate::report::policy::PolicyOutcome {
    // One decision, made in one place: an accepted advisory is accepted here too.
    for result in report.manifests.iter_mut().flat_map(|m| &mut m.results) {
        let package = result.item.name.clone();
        let accepted = |id: &str| verdict.acceptance(&package, id).is_some();
        result.advisories.retain(|advisory| !accepted(&advisory.id));
        result.current_vulnerabilities.retain(|id| !accepted(id));
    }
    let mut outcome = crate::report::policy::evaluate(&report, policy);
    outcome.unmeasured.retain(|missing| {
        let path = base.label(&missing.manifest.to_string_lossy());
        !verdict.coverage.acknowledged().iter().any(|(gap, _)| {
            gap.path == path
                && gap
                    .package
                    .as_ref()
                    .is_some_and(|p| p.name == missing.package)
        })
    });
    outcome
}

/// `outcome` as the outputs report it. `unscored` is a severity rule applied to a project
/// that was not verified in full, which is not a pass.
#[cfg(feature = "report")]
fn policy_report(
    policy: &crate::report::policy::Policy,
    outcome: &crate::report::policy::PolicyOutcome,
    unscored: bool,
) -> PolicyReport {
    use crate::report::policy::{Level, Rule};

    let severity_rules = [
        (Rule::MaxCvss, policy.max_cvss.is_some()),
        (Rule::FailOnSeverity, policy.fail_on_severity.is_some()),
    ];
    let mut out = PolicyReport {
        passed: !unscored && !outcome.has_violations() && outcome.unmeasured.is_empty(),
        evaluated: outcome.evaluated,
        incomplete: severity_rules
            .into_iter()
            .filter(|(_, set)| unscored && *set)
            .map(|(rule, _)| IncompleteRule {
                rule: rule.token(),
                message: "part of this project was not verified, so an advisory that breaks \
                          this rule may have been missed",
            })
            .collect(),
        ..PolicyReport::default()
    };
    for finding in &outcome.findings {
        let to = match finding.level {
            Level::Violation => &mut out.violations,
            _ => &mut out.warnings,
        };
        to.push(PolicyFinding {
            rule: finding.rule.token(),
            package: finding.package.clone(),
            version: finding.current.clone(),
            manifest: finding.manifest.clone(),
            ecosystem: finding.ecosystem,
            message: finding.explanation(),
            line: finding.line,
        });
    }
    for missing in &outcome.unmeasured {
        out.not_evaluated.push(PolicyFinding {
            rule: missing.rule.token(),
            package: missing.package.clone(),
            version: None,
            manifest: missing.manifest.clone(),
            ecosystem: missing.ecosystem,
            message: missing.why.clone(),
            line: missing.line,
        });
    }
    out
}

/// Print the policy's findings to **stderr**, always — `--quiet` included.
///
/// They are the reason for the exit code, so suppressing them would leave a
/// failing build with nothing to explain it; stderr keeps stdout machine-readable
/// for `--format json`/`text`.
#[cfg(feature = "report")]
fn report_policy(outcome: &crate::report::policy::PolicyOutcome) {
    use crate::report::policy::Level;

    for note in &outcome.notes {
        errln!("policy: {}", printable(note));
    }
    for finding in &outcome.findings {
        let level = match finding.level {
            Level::Violation => "policy violation",
            _ => "policy warning",
        };
        errln!("{level}: {}", printable(&finding.message()));
    }
    for missing in &outcome.unmeasured {
        errln!(
            "error: policy not evaluated: {} ({}): {}",
            printable(&missing.package),
            path_text(&missing.manifest),
            printable(&missing.why)
        );
    }
    let violations = outcome.violation_count();
    if violations > 0 {
        let plural = if violations == 1 { "" } else { "s" };
        errln!(
            "policy: {violations} violation{plural} across {} dependencies",
            outcome.evaluated
        );
    }
}

/// A CVSS rule needs vulnerability scanning to mean anything.
///
/// With scanning off every advisory list is empty, and an empty list is
/// indistinguishable from "nothing was found" — so the gate would pass
/// vacuously. Failing here, before any network access, is the only honest
/// answer: a gate is either enforceable or it is a configuration error.
///
/// # Errors
///
/// When the policy sets `max_cvss`/`fail_on_severity` and scanning is disabled.
#[cfg(feature = "report")]
fn check_policy_is_enforceable(
    policy: &crate::report::policy::Policy,
    check_vuln: bool,
) -> anyhow::Result<()> {
    if policy.requires_cvss() && !check_vuln {
        let key = if policy.max_cvss.is_some() {
            "max_cvss"
        } else {
            "fail_on_severity"
        };
        anyhow::bail!(
            "`[policy] {key}` requires vulnerability scanning, which is disabled; drop \
             `--no-vuln` (or re-enable `[vulnerability] enabled`), or remove the CVSS rule"
        );
    }
    Ok(())
}

/// `--fail-on vulnerable` needs vulnerability scanning to mean anything.
///
/// The whole content of that gate is the advisory lists, and with scanning off every one
/// of them is empty — indistinguishable from "nothing was found". No result is ever
/// `Vulnerable`, so the gate cannot fail, and the run exits 0 with nothing on stderr:
/// `[vulnerability] enabled = false` (or a stray `DEPENDABLE_NO_VULN`) silently disarms
/// the setting the shipped Action defaults to. This is
/// [`check_policy_is_enforceable`]'s rule applied to the other gate — a gate is either
/// enforceable or it is a configuration error — and the message keeps its shape.
///
/// `--fail-on any` is deliberately *not* covered. Its promise is not the advisory list:
/// it fails on every status that is not up to date, so it is refutable by the run that
/// was actually performed, and refusing it would reject the ordinary offline
/// `--no-vuln --fail-on any` freshness check. It is the narrower gate — the one whose
/// entire subject matter is the scan — that goes vacuous.
///
/// # Errors
///
/// When `--fail-on vulnerable` is armed and vulnerability scanning is disabled.
fn check_fail_on_is_enforceable(fail_on: FailOn, check_vuln: bool) -> anyhow::Result<()> {
    if fail_on == FailOn::Vulnerable && !check_vuln {
        anyhow::bail!(
            "`--fail-on vulnerable` requires vulnerability scanning, which is disabled; drop \
             `--no-vuln` (or re-enable `[vulnerability] enabled`), or gate on something else"
        );
    }
    Ok(())
}

/// The effective `[policy]` block: the config file's, with `DEPENDABLE_*`
/// overrides applied. `None` means nothing is gated.
///
/// As everywhere [`env_override`] reads the environment, a malformed override is an
/// error rather than a silently ignored value — the same reasoning as
/// [`crate::config::load_policy`]: an unenforced gate must never look enforced.
///
/// # Errors
///
/// When a `[policy]` table exists but is invalid, or an override is unusable. A
/// config file that does not parse at all is also an error, but `run_check` never
/// reaches this with one: [`read_config`] has already refused it.
#[cfg(feature = "report")]
fn resolve_policy(config: Option<&Path>) -> anyhow::Result<Option<crate::report::policy::Policy>> {
    use crate::report::policy::Policy;
    use dependable_fetch::core::result::Severity;

    // The kill switch, mirroring `DEPENDABLE_NO_VULN`: read by value, so `=0`, `=false`
    // and the empty string an unset workflow expression expands to leave the policy on.
    if env_flag("DEPENDABLE_NO_POLICY") {
        errln!("warning: DEPENDABLE_NO_POLICY is set, so `[policy]` was not applied");
        return Ok(None);
    }

    let mut policy = match config.map(|config| (config, load_policy(config))) {
        Some((_, Ok(PolicySource::Configured(policy)))) => policy,
        None | Some((_, Ok(PolicySource::Absent))) => Policy::default(),
        Some((config, Err(e))) => {
            return Err(anyhow::Error::new(*e).context(format!(
                "invalid `[policy]` in {} — a policy that is configured is enforced or it is an error",
                config.display()
            )));
        }
    };

    if let Some(score) = env_override(
        "DEPENDABLE_MAX_CVSS",
        |raw| raw.parse::<f64>().ok().filter(is_cvss_score),
        "a CVSS score between 0.0 and 10.0",
    )? {
        policy.max_cvss = Some(score);
    }
    if let Some(band) = env_override(
        "DEPENDABLE_FAIL_ON_SEVERITY",
        Severity::parse,
        "a severity band (none, low, medium, high, critical)",
    )? {
        policy.fail_on_severity = Some(band);
    }
    if let Some(behind) = env_override(
        "DEPENDABLE_MAX_MAJOR_BEHIND",
        |raw| raw.parse::<u64>().ok(),
        "a non-negative whole number",
    )? {
        policy.max_major_behind = Some(behind);
    }

    if let Some(score) = policy.max_cvss.filter(|s| !is_cvss_score(s)) {
        anyhow::bail!("`[policy] max_cvss = {score}` is outside the CVSS range 0.0 to 10.0");
    }

    // A policy that gates nothing is the same as no policy at all.
    Ok(policy.is_active().then_some(policy))
}

/// Whether `score` is a value CVSS can actually produce.
#[cfg(feature = "report")]
fn is_cvss_score(score: &f64) -> bool {
    (0.0..=10.0).contains(score)
}

/// Read one valued `DEPENDABLE_*` override, failing loudly on a value that
/// cannot be understood. An unset or empty variable overrides nothing.
///
/// Every valued variable goes through here — the `[policy]` overrides,
/// `DEPENDABLE_FAIL_ON`, and `DEPENDABLE_CONCURRENCY` — so none of them can fold a
/// typo into "nobody said" and let a lower layer's default take over.
fn env_override<T>(
    key: &str,
    parse: impl Fn(&str) -> Option<T>,
    expected: &str,
) -> anyhow::Result<Option<T>> {
    let Some(raw) = std::env::var_os(key) else {
        return Ok(None);
    };
    let raw = raw.to_string_lossy().trim().to_string();
    if raw.is_empty() {
        return Ok(None);
    }
    parse(&raw)
        .map(Some)
        .ok_or_else(|| anyhow::anyhow!("{key}={raw:?} is not {expected}"))
}

/// Say so when a `[policy]` block is present in a build that cannot enforce it.
///
/// Without the `report` feature the policy types do not exist, so the block can
/// only be detected, not read — but silence would look exactly like a gate that
/// passed.
#[cfg(not(feature = "report"))]
fn warn_policy_ignored(config: &Path) {
    if crate::config::has_policy_table(config) {
        errln!(
            "warning: {} declares `[policy]`, but this build has no `report` feature; the policy is not enforced",
            path_text(config)
        );
    }
}

/// Refuse a `--manifest` that is not one, for the commands that read nothing else. Passed
/// on, it would be left out of the result as though it held no dependencies.
///
/// # Errors
///
/// When the file is a lockfile, or its name is not a supported manifest's.
fn require_manifest(named: Option<&Path>) -> anyhow::Result<()> {
    let Some(path) = named else { return Ok(()) };
    if LockfileKind::detect(path).is_some() {
        anyhow::bail!(
            "{} is a lockfile; name the manifest it belongs to",
            path.display()
        );
    }
    anyhow::ensure!(
        ManifestKind::detect(path).is_some(),
        "{} is not a manifest this tool can read",
        path.display()
    );
    Ok(())
}

/// `dependable list`
///
/// Offline by default: every manifest is parsed, its declared identity read, and any
/// sibling lockfile applied. Only `--features` and `--licenses` touch the network.
pub async fn run_list(args: ListArgs) -> anyhow::Result<ExitCode> {
    require_manifest(args.manifest.as_deref())?;
    let root = args.path.clone().unwrap_or_else(|| PathBuf::from("."));
    // `list` needs no configuration to do its own work, but the unread-manifest
    // warnings discovery emits are advice to *enable* something — and telling
    // someone to enable an ecosystem they switched off is noise `check`, `fix`, and
    // `report` already know not to make.
    // Fallible for the same reason as every other command: the file decides which
    // ecosystems are on, so a config that cannot be read must not be silently
    // replaced by defaults that enable all of them.
    let project = Project::new(args.path.as_deref(), args.manifest.as_deref());
    let cfg = read_config(args.config.as_deref(), &project)?.config;
    let ecosystems = requested_ecosystems(&args.ecosystem);
    let Selection {
        manifests, gaps, ..
    } = collect_manifests(
        args.manifest.as_deref(),
        args.path.as_deref(),
        args.depth,
        &args.manifest_glob,
        &ecosystems,
        &|ecosystem| cfg.ecosystem_enabled(ecosystem),
    )?;
    // Discovery already printed the formats it recognises and cannot read. The rest is
    // what the inventory below would otherwise leave out without a word.
    let mut incomplete = false;
    for gap in &gaps {
        if gap.kind != GapKind::UnsupportedFormat {
            incomplete |= gap.kind != GapKind::DepthLimit;
            errln!(
                "warning: {}: {}",
                printable(&gap.path),
                printable(&gap.detail)
            );
        }
    }
    if manifests.is_empty() {
        report_no_manifests(&ecosystems);
        // An empty selection still owes a machine-readable format a document.
        // Exiting 0 with byte-empty stdout is what `list --ecosystem csharp
        // --format json | jq ...` sees in a per-ecosystem CI matrix, and `jq`
        // fails to parse nothing — on precisely the ecosystems exit 0 was chosen
        // to keep green. The stderr line above is not machine-readable.
        //
        // `table` and `text` keep returning early: a human handed an empty table
        // wants the stderr line, not a blank one.
        if matches!(args.format, Format::Json) {
            output::list::render(args.format, &[], &root)?;
        }
        return Ok(inventory_code(incomplete));
    }
    let mut reports = Vec::new();
    let mut paths = Vec::new();
    for manifest in &manifests {
        let Some(kind) = ManifestKind::detect(manifest) else {
            continue;
        };
        let dependencies_unread = report_lockfile_notices(manifest);
        let content = match std::fs::read_to_string(manifest) {
            Ok(content) => content,
            Err(e) => {
                errln!("error: reading {}: {e}", path_text(manifest));
                incomplete = true;
                continue;
            }
        };
        let mut parsed = match parse(kind, &content) {
            Ok(parsed) => parsed,
            Err(ParseError::Unsupported(_)) => {
                errln!(
                    "skipping {}: {} is not yet supported",
                    path_text(manifest),
                    kind.ecosystem().display_name()
                );
                continue;
            }
            Err(e) => {
                // The message quotes the file.
                errln!(
                    "error: parsing {}: {}",
                    path_text(manifest),
                    printable(&e.to_string())
                );
                incomplete = true;
                continue;
            }
        };

        // What the parser saw and declined to read. On stderr rather than in the
        // listing, so the same words reach a reader whichever `--format` they
        // chose, and no machine-readable document changes shape — the same place
        // `check` puts a manifest-level warning.
        for notice in &parsed.notices {
            errln!("warning: {} — {}", path_text(manifest), printable(notice));
        }

        // A member writing `dep.workspace = true` states no version of its own; the
        // constraint lives in the workspace root. Same resolution `check` and `fix` get,
        // so an inventory and a check never disagree about what a member depends on.
        //
        // Before the lockfile, and in that order for a reason: a lockfile can hold several
        // versions of one crate, and `pick_locked` chooses among them *by the declared
        // constraint*. Resolving second would hand it an empty constraint and pick the
        // highest — reporting `syn 2.0` locked against a member that inherits `syn = "1"`.
        let inherited = workspace_source(manifest, kind, &content)
            .map(|(_, declarations)| match kind {
                ManifestKind::Csproj => resolve_central_versions(&mut parsed.items, &declarations),
                _ => resolve_workspace_inheritance(&mut parsed.items, &declarations),
            })
            .unwrap_or_default();
        let lockfile = apply_lockfile(
            manifest,
            kind,
            &content,
            &root,
            !args.no_lock_file,
            &mut parsed.items,
        )
        .unwrap_or_else(|why| {
            errln!("warning: {}", printable(&why));
            incomplete = true;
            None
        });
        let meta = parse_project(kind, &content);
        let (version, version_inherited) = resolve_version(manifest, kind, &content, &meta);

        paths.push(manifest);
        reports.push(ProjectReport {
            relative: relative_to(&root, manifest),
            ecosystem: kind.ecosystem(),
            // A .NET project is named by its file, which the IO-free reader cannot see.
            name: meta.name.clone().or_else(|| csproj_name(manifest, kind)),
            version,
            version_inherited,
            role: meta.role,
            lockfile,
            dependencies_unread,
            inherited,
            items: parsed.items,
            features: BTreeMap::new(),
            licenses: BTreeMap::new(),
        });
    }

    if args.features || args.licenses {
        // One checker for every manifest, so a package several of them declare is asked
        // about once.
        let engine = Engine::new(&list_settings(&args, &cfg)?, &cfg, &project, false)?;
        for (path, report) in paths.iter().zip(&mut reports) {
            let features = args.features && report.ecosystem == Ecosystem::Rust;
            let licenses = args.licenses && publishes_metadata(report.ecosystem);
            if !features && !licenses {
                continue;
            }
            // Already read above, so what fails here is an ecosystem that is switched off.
            let Ok(check) = engine.checker.check_path(path).await else {
                continue;
            };
            if features {
                crate::features::fill(report, &check);
            }
            if licenses {
                crate::licenses::fill(report, &check);
            }
        }
    }

    output::list::render(args.format, &reports, &root)?;
    Ok(inventory_code(incomplete))
}

/// Settings for what `list` looks up: versions and licenses, and no advisories.
fn list_settings(args: &ListArgs, cfg: &Config) -> anyhow::Result<Settings> {
    Ok(Settings {
        depth: args.depth,
        check_lockfile: !args.no_lock_file,
        check_vuln: false,
        licenses: args.licenses,
        ..base_settings(cfg)?
    })
}

/// `list` prints everything it could read, and exits 2 when something could not be.
fn inventory_code(incomplete: bool) -> ExitCode {
    if incomplete {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    }
}

/// Fill in the locked versions from the lockfile governing `manifest`, returning its path
/// relative to `root`. A lockfile that would govern it and cannot be used is an error, in
/// words.
///
/// `annotations` is off under `--no-lock-file`. A `Package.resolved` is read regardless:
/// it is the dependency list, and without it a Swift project would seem to have none.
fn apply_lockfile(
    manifest: &Path,
    kind: ManifestKind,
    content: &str,
    root: &Path,
    annotations: bool,
    items: &mut Vec<Item>,
) -> Result<Option<PathBuf>, String> {
    if let Some((path, lock_kind)) = dependable_fetch::locate_lockfile(manifest, kind)
        && lock_kind.is_dependency_source()
    {
        let pins = std::fs::read_to_string(&path)
            .ok()
            .and_then(|content| lockfile_items(lock_kind, &content));
        return Ok(pins.map(|pins| {
            items.extend(pins);
            relative_to(root, &path)
        }));
    }
    if !annotations {
        return Ok(None);
    }
    let Some(found) = dependable_fetch::project_lock(manifest, kind, content)
        .map_err(|gap| format!("{}: {}", gap.path, gap.detail))?
    else {
        return Ok(None);
    };
    found.annotate(items, kind.ecosystem());
    // A lockfile above the manifest comes back absolute, whatever `root` looks like.
    let inside = std::fs::canonicalize(&found.path)
        .ok()
        .zip(std::fs::canonicalize(root).ok())
        .and_then(|(path, root)| path.strip_prefix(root).map(Path::to_path_buf).ok());
    Ok(Some(inside.unwrap_or(found.path)))
}

/// The manifest's version, resolving a Cargo `version.workspace = true` against the
/// `[workspace.package]` table governing it — its own, when the manifest is itself the
/// root. Returns the version and whether it was inherited.
fn resolve_version(
    manifest: &Path,
    kind: ManifestKind,
    content: &str,
    meta: &ProjectMeta,
) -> (Option<String>, bool) {
    match &meta.version {
        None => (None, false),
        Some(PackageField::Literal(version)) => (Some(version.clone()), false),
        Some(PackageField::Workspace) => {
            let inherited = workspace_package_defaults(manifest, kind, content)
                .and_then(|defaults| defaults.get("version").cloned());
            (inherited, true)
        }
        // A future inheritance form resolves to nothing rather than a wrong version.
        _ => (None, true),
    }
}

/// `[workspace.package]` from the `Cargo.toml` governing `manifest`.
///
/// [`workspace_root_of`] rather than `nearest_workspace_root`, because a Cargo root that
/// is also a package inherits from its **own** table: a single `Cargo.toml` holding both
/// `[workspace.package] version` and `[package] version.workspace = true` is legal, and a
/// walk that excludes the asking manifest never finds the table sitting in it. That is
/// already how the dependency inheritance a few lines up resolves, via `workspace_source`;
/// the scalar axis had no reason to disagree.
///
/// Reading the located root as a Cargo `[workspace]` table is this function's own
/// business: scalar inheritance (`version.workspace = true`) is a different axis from the
/// dependency inheritance the walk itself serves, and only Cargo has it.
fn workspace_package_defaults(
    manifest: &Path,
    kind: ManifestKind,
    content: &str,
) -> Option<BTreeMap<String, String>> {
    if kind != ManifestKind::CargoToml {
        return None;
    }
    let (_, root_kind, content) = workspace_root_of(manifest, kind, content)?;
    // Checked rather than assumed. Cargo's descriptor names one candidate today, so
    // this always holds — but pairing a kind with each candidate name is precisely
    // what makes a second candidate of another kind possible, and reading someone
    // else's file as a `[workspace.package]` table would answer with its contents
    // instead of declining. Every other caller now uses the kind the walk returned;
    // this one hard-codes Cargo because scalar inheritance is Cargo-only, so the
    // guard is how it says so.
    if root_kind != ManifestKind::CargoToml {
        return None;
    }
    Some(parse_workspace(&content)?.package_defaults)
}

/// A .NET project's name is its file stem. The files projects share have no name.
fn csproj_name(manifest: &Path, kind: ManifestKind) -> Option<String> {
    let name = manifest.file_name()?.to_str()?;
    (kind == ManifestKind::Csproj && is_dotnet_project(name))
        .then(|| {
            manifest
                .file_stem()
                .map(|stem| stem.to_string_lossy().into_owned())
        })
        .flatten()
}

/// `manifest` relative to the scanned `root`, falling back to the path as given.
fn relative_to(root: &Path, manifest: &Path) -> PathBuf {
    manifest
        .strip_prefix(root)
        .map_or_else(|_| manifest.to_path_buf(), Path::to_path_buf)
}

/// `dependable tui` (and a bare `dependable` in a terminal)
///
/// Builds the same fully-wired [`Checker`] the other commands use — every enabled
/// ecosystem, alternate registries, `.npmrc` auth — and hands it to the UI, which
/// only ever asks it about the one package on screen.
///
/// # Errors
/// Returns an error if the checker cannot be built or the terminal cannot be
/// configured.
pub async fn run_tui(args: TuiArgs) -> anyhow::Result<ExitCode> {
    let project = Project::new(args.path.as_deref(), None);
    let cfg = read_config(args.config.as_deref(), &project)?.config;
    let settings = base_settings(&cfg)?;
    // No progress bar: the UI draws its own screen.
    let engine = Engine::new(&settings, &cfg, &project, false)?;

    match dependable_tui::run(tui_options(args, &cfg), Arc::new(engine.checker)).await {
        // Whoever sent the signal knows why it stopped, and reads the code.
        Err(TuiError::Terminated(signal)) => {
            Ok(ExitCode::from(u8::try_from(128 + signal).unwrap_or(2)))
        }
        outcome => outcome
            .context("running the interactive UI")
            .map(|()| ExitCode::SUCCESS),
    }
}

/// What the UI explores: only the ecosystems the config leaves on, as every command does.
fn tui_options(args: TuiArgs, cfg: &Config) -> TuiOptions {
    TuiOptions {
        path: args.path.unwrap_or_else(|| PathBuf::from(".")),
        depth: args.depth,
        ecosystems: Ecosystem::ALL
            .into_iter()
            .filter(|ecosystem| cfg.ecosystem_enabled(*ecosystem))
            .collect(),
    }
}

/// `dependable tree`
///
/// Offline: builds the workspace dependency graph from `Cargo.lock` (or a
/// shallow fallback from manifests) and renders it. No network or async.
pub fn run_tree(args: TreeArgs) -> anyhow::Result<ExitCode> {
    let root = args.path.as_deref().unwrap_or_else(|| Path::new("."));
    let mut opts = WorkspaceGraphOptions::default();
    opts.package = args.package.clone();

    let built = build_workspace_graph(root, &opts).context("building the dependency graph")?;
    match built.source {
        GraphSource::Manifests => errln!(
            "warning: no Cargo.lock found — showing a shallow tree of direct \
             dependencies only. Run `cargo generate-lockfile` for the full \
             resolved graph."
        ),
        GraphSource::UnreadableLockfile => errln!(
            "warning: Cargo.lock is there but could not be read — showing a shallow \
             tree of direct dependencies only."
        ),
        _ => {}
    }

    let graph = if args.invert {
        built.graph.inverted()
    } else {
        built.graph
    };
    let tree_opts = TreeOptions {
        max_depth: args.depth,
        dedupe: !args.no_dedupe,
        collapse_roots: !args.no_dedupe,
    };
    // `inverted` keeps every node index, so the nested roots hold for either graph.
    output::tree::render(&graph, &built.nested_roots, args.format, &tree_opts)?;
    Ok(ExitCode::SUCCESS)
}

/// `dependable fix`
pub async fn run_fix(args: FixArgs) -> anyhow::Result<ExitCode> {
    require_manifest(args.manifest.as_deref())?;
    let project = Project::new(args.path.as_deref(), args.manifest.as_deref());
    let Loaded {
        config: cfg, base, ..
    } = read_config(args.config.as_deref(), &project)?;
    let base_settings = base_settings(&cfg)?;
    let settings = Settings {
        concurrency: args.concurrency.unwrap_or(base_settings.concurrency).max(1),
        depth: args.depth,
        // A vulnerable-but-current dependency is exactly the one worth upgrading.
        check_vuln: base_settings.check_vuln && !args.no_vuln,
        vet_upgrades: true,
        // `fix` writes to the user's manifests, so it must be able to refuse a cached
        // answer.
        cache: base_settings.cache && !args.no_cache,
        ..base_settings
    };
    let ecosystems = requested_ecosystems(&args.ecosystem);
    let mut found = collect_manifests(
        args.manifest.as_deref(),
        args.path.as_deref(),
        settings.depth,
        &args.manifest_glob,
        &ecosystems,
        &|ecosystem| cfg.ecosystem_enabled(ecosystem),
    )?;
    let mut coverage = Coverage::new();
    for gap in std::mem::take(&mut found.gaps) {
        coverage.record(gap);
    }
    let mut coverage = coverage.map_paths(|path| base.label(path));
    if found.manifests.is_empty() {
        report_no_manifests(&ecosystems);
        return Ok(fix_outcome(&coverage));
    }

    let mut engine = Engine::new(&settings, &cfg, &project, true)?;
    // Nothing in a lockfile is this command's to change.
    engine.lockfiles = Lockfiles::Leave;
    keep_one_path_per_file(&mut found.manifests);
    let checked = engine.check_all(&found, &base).await;
    coverage.merge(checked.coverage);

    let mut unchecked = 0;
    // Counted beside `unchecked`, not folded into it. `unchecked` is a tally of
    // rows, and a manifest whose dependency list went unread produces none — so a
    // Swift project with no `Package.resolved`, the state Apple advises library
    // packages to be in, left both this loop's counters at zero and reached the
    // clean closing line below with nothing having been read at all.
    let mut unread = 0;
    // Plan every manifest before writing any of them. Writing as it went left the tree
    // half-rewritten when a later manifest failed — and because the report was printed
    // *after* each write, the failing iteration also destroyed the record of what had
    // already changed.
    let mut planned = Vec::new();
    let mut inherited = 0usize;
    for report in &checked.reports {
        let manifest = report.path.as_path();
        inherited += report_inherited_skips(manifest, report);
        if report.dependencies_unread {
            unread += 1;
        }
        unchecked += report
            .results
            .iter()
            .filter(|result| result.status == DependencyStatus::Undetermined)
            .count();
        let plan = fix::plan(
            manifest,
            report.ecosystem,
            &report.results,
            args.all,
            args.overrides,
        )?;
        report_declined_fixes(manifest, &plan.declined);
        planned.push(plan);
    }

    let mut total = 0;
    for plan in &planned {
        if plan.records.is_empty() {
            continue;
        }
        if !args.dry_run {
            fix::commit(plan)?;
        }
        outln!(
            "{}{}",
            paint(&path_text(&plan.path), Style::new().bold()),
            if args.dry_run { " (dry run)" } else { "" }
        )?;
        for record in &plan.records {
            outln!(
                "  {} {} → {}",
                paint(&printable(&record.name), Style::new().cyan()),
                paint(&printable(&record.from), Style::new().dimmed()),
                paint(&printable(&record.to), Style::new().green())
            )?;
            total += 1;
        }
    }
    let declined: usize = planned.iter().map(|plan| plan.declined.len()).sum();
    // Every category this run emitted a note for, not just the constraint
    // declines. An inherited dependency is left behind in exactly the sense the
    // line below means, and counting only one of the two categories printed the
    // clean line on stdout directly over an inherited-skip note on stderr.
    let left_alone = declined + inherited;
    let failed = fix_failures(&coverage);
    if total == 0 && left_alone == 0 && unchecked == 0 && unread == 0 && failed == 0 {
        outln!("Everything is already up to date.")?;
    } else if total == 0 {
        // "Everything is already up to date" is only true when nothing was left
        // behind and everything was looked at. Saying it over an update this run
        // declined to write is the contradiction with `check` that this path
        // exists to remove; saying it where no version could be compared against
        // a registry — an ecosystem that publishes no registry at all, or an
        // entry whose version this manifest never states — turns "we did not
        // look" into "we looked and found nothing", which is the one thing a fix
        // run must never say.
        //
        // The reasons are worded apart because they are different facts: an
        // update left alone was found and declined, an undetermined dependency
        // *was* read and could not be checked, and an unread dependency list was
        // never read, so there is not even a list of dependencies to have failed
        // to check.
        //
        // The notes and warnings are on stderr and this line is on stdout, so it
        // says *where*: `dependable fix > fix.log` puts the summary in the log and
        // the notes on the terminal, and "see the notes above" would name nothing
        // the reader of either stream can find.
        let mut reasons: Vec<String> = Vec::new();
        if left_alone > 0 {
            reasons.push(format!(
                "{left_alone} available update{} left alone",
                if left_alone == 1 { "" } else { "s" }
            ));
        }
        if unchecked > 0 {
            reasons.push(format!(
                "{unchecked} dependenc{} could not be checked for a newer version",
                if unchecked == 1 { "y" } else { "ies" }
            ));
        }
        if unread > 0 {
            reasons.push(format!(
                "{} dependency list for {unread} manifest{} could not be read, so nothing \
                 in {} was checked",
                if reasons.is_empty() { "The" } else { "the" },
                if unread == 1 { "" } else { "s" },
                if unread == 1 { "it" } else { "them" }
            ));
        }
        if failed > 0 {
            reasons.push(format!(
                "{failed} lookup{} or file{} failed",
                if failed == 1 { "" } else { "s" },
                if failed == 1 { "" } else { "s" }
            ));
        }
        let why = match reasons.split_last() {
            Some((last, [])) => last.clone(),
            Some((last, rest)) => format!("{}, and {last}", rest.join(", ")),
            None => unreachable!("a run that rewrote nothing names at least one reason"),
        };
        outln!("Nothing to rewrite. {why}; see the notes on stderr.")?;
    } else if !args.dry_run {
        outln!(
            "\nUpdated {total} dependenc{}. Lockfiles are unchanged: run your package manager to \
             update them.",
            if total == 1 { "y" } else { "ies" }
        )?;
    }
    Ok(fix_outcome(&coverage))
}

/// Keep one path for each file, or the second write of a manifest reached through a symlink
/// would find it changed by the first and stop the run. The file's own path is kept where it
/// is among them.
fn keep_one_path_per_file(manifests: &mut Vec<PathBuf>) {
    let real = |path: &Path| std::fs::canonicalize(path).unwrap_or_else(|_| path.to_owned());
    let mut kept = HashSet::new();
    let mut keep = |path: &PathBuf| kept.insert(real(path));
    let (links, files): (Vec<_>, Vec<_>) = std::mem::take(manifests)
        .into_iter()
        .partition(|path| path.is_symlink());
    manifests.extend(files.into_iter().filter(&mut keep));
    manifests.extend(links.into_iter().filter(&mut keep));
    manifests.sort();
}

/// Whether a gap means `fix` was working from missing answers. A package with no exact
/// version, or an unsupported lockfile, does not stop a declared range being raised.
fn stops_fix(gap: &Gap) -> bool {
    matches!(
        gap.kind,
        GapKind::PathMissing
            | GapKind::Unreadable
            | GapKind::Malformed
            | GapKind::RegistryUnavailable
            | GapKind::AdvisoriesUnavailable
    )
}

fn fix_failures(coverage: &Coverage) -> usize {
    coverage.gaps().iter().filter(|gap| stops_fix(gap)).count()
}

/// Exit 2, naming each cause, when `fix` could not look everything up.
fn fix_outcome(coverage: &Coverage) -> ExitCode {
    for gap in coverage.gaps().iter().filter(|gap| stops_fix(gap)) {
        // The detail is about the package and does not repeat its name.
        let package = gap
            .package
            .as_ref()
            .map(|package| format!("{}: ", printable(&package.name)))
            .unwrap_or_default();
        errln!(
            "error: {}: {package}{}",
            printable(&gap.path),
            printable(&gap.detail)
        );
    }
    if fix_failures(coverage) == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    }
}

/// The directory `dependable report` reads template overrides from, relative to
/// the report root.
#[cfg(feature = "report")]
const TEMPLATE_DIR: &str = "dependable-templates";

/// Effective settings for `dependable report`, which has no gate: it exits 0 whatever it
/// finds, because gating a build is `check`'s job.
#[cfg(feature = "report")]
fn resolve_report_settings(
    args: &crate::cli::ReportArgs,
    cfg: &Config,
) -> anyhow::Result<Settings> {
    let base = base_settings(cfg)?;
    Ok(Settings {
        depth: args.depth,
        check_vuln: base.check_vuln && !args.no_vuln,
        ..base
    })
}

/// Say which upgrades this manifest cannot make, and where they can be made instead.
///
/// A member inheriting `dep.workspace = true` is reported as outdated by `check` and then
/// silently left alone by `fix`, because the version string is in the workspace root and
/// there is no line here to rewrite. Without this the two commands appear to contradict
/// each other, and nothing points at the file that can actually be changed.
///
/// `PackageSource::Inherited` and not merely "has no position": a
/// [`PackageSource::Locked`] entry is also skipped by `fix`, but there is no root
/// holding its version, so this note has no file to send the reader to. Swift is told
/// so once per project instead, by the check itself.
///
/// Returns how many it named, because the summary line has to know. These never
/// reach [`fix::plan`]'s declined list — the item is not rewritable, so the
/// planner drops it before any constraint is consulted — and a summary counting
/// only that list printed "Everything is already up to date." on stdout over the
/// note this function had just written to stderr.
#[must_use]
fn report_inherited_skips(manifest: &Path, report: &ManifestReport) -> usize {
    let Some(root) = &report.workspace_root else {
        return 0;
    };
    let mut names: Vec<&str> = report
        .results
        .iter()
        .filter(|result| {
            result.item.source == PackageSource::Inherited && result.status.has_update()
        })
        .map(|result| result.item.name.as_str())
        .collect();
    names.sort_unstable();
    names.dedup();
    if names.is_empty() {
        return 0;
    }
    errln!(
        "note: {} inherits {} from the workspace; upgrade {} in {}",
        path_text(manifest),
        printable(&names.join(", ")),
        if names.len() == 1 { "it" } else { "them" },
        path_text(root)
    );
    names.len()
}

/// Say which available updates this manifest's own constraints refused, and why.
///
/// The sibling of [`report_inherited_skips`], for the other way `fix` can decline
/// an upgrade `check` just reported: there the version string lives in another
/// file, here it lives in a constraint that a concrete version would not
/// reproduce — a wildcard, a dist-tag, a two-bound range. Both are silent skips,
/// and silence is what makes the two commands look like they disagree.
///
/// stderr, like its sibling: a note is not part of the record of what `fix`
/// changed, and piping stdout must not swallow it or mix it into that record.
fn report_declined_fixes(manifest: &Path, declined: &[fix::Declined]) {
    for item in declined {
        // A decline usually knows the release it would have written, and naming it
        // is half the note's value. [`fix::DeclineReason::NoTarget`] is the case
        // that does not, and an empty or invented version there would be worse
        // than an opening that claims less.
        let available = match &item.target {
            Some(target) => format!("{target} is available"),
            None => "an update was reported".to_string(),
        };
        errln!(
            "note: left {} = {} alone in {}: {}, but {}",
            printable(&item.name),
            printable(&item.constraint),
            path_text(manifest),
            printable(&available),
            item.reason.explain()
        );
    }
}

/// Read whole-template overrides from `<root>/dependable-templates/`.
///
/// The directory is taken literally — no ancestor search, no `$XDG_CONFIG_HOME`,
/// no `$HOME`. One discoverable, per-project place, and nothing outside the
/// repository can silently restyle a report.
///
/// Only files sitting directly in that directory and ending `.html` or `.css` are
/// considered, so a `README.md` left there is ignored rather than rejected. A
/// considered file whose name is not one of
/// [`crate::report::html::TEMPLATE_NAMES`] is a hard error naming the valid
/// set: an override with a typo that silently does nothing is the worst outcome
/// of the three.
///
/// # Errors
///
/// When the directory cannot be listed, a considered file cannot be read or is
/// not UTF-8, or a considered file is not a known template name.
#[cfg(feature = "report")]
fn load_template_overrides(root: &Path) -> anyhow::Result<BTreeMap<String, String>> {
    use crate::report::html::TEMPLATE_NAMES;

    let dir = root.join(TEMPLATE_DIR);
    if !dir.is_dir() {
        return Ok(BTreeMap::new());
    }
    let mut names: Vec<String> = Vec::new();
    for entry in std::fs::read_dir(&dir)
        .with_context(|| format!("reading template overrides from {}", dir.display()))?
    {
        let entry = entry.with_context(|| format!("listing {}", dir.display()))?;
        if !entry.file_type().is_ok_and(|kind| kind.is_file()) {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.ends_with(".html") || name.ends_with(".css") {
            names.push(name);
        }
    }
    // Sorted, so which of several bad names is reported first does not depend on
    // directory iteration order.
    names.sort();

    let mut overrides = BTreeMap::new();
    for name in names {
        anyhow::ensure!(
            TEMPLATE_NAMES.contains(&name.as_str()),
            "{}: `{name}` is not a template this report renders; valid names are: {}",
            dir.display(),
            TEMPLATE_NAMES.join(", ")
        );
        let path = dir.join(&name);
        let source = std::fs::read_to_string(&path)
            .with_context(|| format!("reading the template override {}", path.display()))?;
        overrides.insert(name, source);
    }
    Ok(overrides)
}

/// `dependable report`
///
/// Discovers manifests, checks each through the same [`Checker`] every other
/// command uses, and renders one self-contained HTML document. The document goes
/// to **stdout** unless `--output` names a file, which makes
/// `dependable report > report.html` the obvious idiom and keeps the command free
/// of filesystem side effects by default.
///
/// Manifest paths are stored relative to the report root, so no absolute machine
/// path lands in a document that gets emailed. (Pass an absolute root and you get
/// absolute paths — your choice.)
///
/// Exit codes: `0` when a document was rendered — finding vulnerabilities is this
/// command's job, not a failure — and `0` with a note on stderr when there is
/// nothing to report on. `2` for a template or IO failure, and when no document could
/// be made because nothing was read: a path that is missing, or a tree or a `--manifest`
/// that holds only what cannot be. The gaps are then on stderr.
/// `1` is reserved for the policy engine and is not raised here.
///
/// # Errors
///
/// When the checker cannot be built, a manifest cannot be checked, a template
/// override is unknown or malformed, or the output file cannot be written.
#[cfg(feature = "report")]
pub async fn run_report(args: crate::cli::ReportArgs) -> anyhow::Result<ExitCode> {
    let project = Project::new(args.path.as_deref(), args.manifest.as_deref());
    let Loaded {
        config: cfg, base, ..
    } = read_config(args.config.as_deref(), &project)?;
    let exceptions = Exceptions::new(&cfg.acknowledge, &cfg.accept)?;
    let settings = resolve_report_settings(&args, &cfg)?;
    let root = args.path.clone().unwrap_or_else(|| PathBuf::from("."));

    // Before discovery and before the network: a bad override must not cost a
    // full check first.
    let overrides = load_template_overrides(&root)?;

    // `report` has no `--manifest-glob`: it describes a repository as a whole.
    let mut found = collect_manifests(
        args.manifest.as_deref(),
        Some(&root),
        settings.depth,
        &[],
        &[],
        &|ecosystem| cfg.ecosystem_enabled(ecosystem),
    )?;
    let mut coverage = Coverage::new();
    for gap in std::mem::take(&mut found.gaps) {
        coverage.record(gap);
    }
    let mut coverage = coverage.map_paths(|path| base.label(path));
    if found.manifests.is_empty() && found.lockfiles.is_empty() {
        // `report` has no `--ecosystem`, so there is never a specific line to
        // print instead.
        report_no_manifests(&[]);
        // An empty folder has no dependencies to report on, and was looked at.
        if found.root_is_empty {
            return Ok(ExitCode::SUCCESS);
        }
        return Ok(no_document(&Verdict::new(&[], coverage, &exceptions)));
    }

    let mut notes: Vec<String> = Vec::new();

    let engine = Engine::new(&settings, &cfg, &project, !args.quiet)?;
    let mut report = crate::report::Report::new(root.clone());
    let checked = engine.check_all(&found, &base).await;
    coverage.merge(checked.coverage);
    let verdict = Verdict::new(&checked.reports, coverage, &exceptions);
    // Files were found, and none of them could be read.
    if checked.reports.is_empty() && !verdict.coverage.is_complete() {
        return Ok(no_document(&verdict));
    }
    report.unverified = verdict.unverified();
    for result in checked.reports {
        if result.locked_packages.is_none() {
            notes.extend(lockfile_notes(&result.path));
        }
        report.push(
            crate::report::ManifestResults::new(
                relative_to(&root, &result.path),
                result.ecosystem,
                result.results,
            )
            // Structural, not a note: `--quiet` suppresses the notes below, and a
            // report that omits this is indistinguishable from a clean one.
            .with_dependencies_unread(result.dependencies_unread)
            .with_locked_packages(result.locked_packages),
        );
    }
    for manifest in &checked.skipped {
        notes.push(format!(
            "Skipped {}: its ecosystem is not enabled or not yet supported.",
            relative_to(&root, manifest).display()
        ));
    }

    let mut options = crate::report::html::HtmlOptions::new()
        .with_title(format!("dependable report — {}", root.display()));
    options.scanned = settings.check_vuln;
    for (name, source) in overrides {
        options = options.with_override(name, source);
    }
    // Never suppressed by `--quiet`: without these the document reads as a clean one.
    if !settings.check_vuln {
        options = options.with_note(
            "Vulnerability scanning was disabled for this run, so the advisory sections are empty.",
        );
    }
    for line in verdict.lines() {
        errln!("{line}");
        options = options.with_note(line);
    }
    // A report is frequently the only artifact a reviewer sees, so a warning that
    // exists only on a CI console is a warning that does not exist.
    if !args.quiet {
        for note in notes {
            options = options.with_note(note);
        }
    }

    let document =
        crate::report::html::render(&report, &options).context("rendering the HTML report")?;

    match args.output {
        // `--output` does not create parent directories: silently materializing a
        // tree the user did not ask for is worse than saying the path is wrong.
        Some(path) => {
            std::fs::write(&path, document.as_bytes())
                .with_context(|| format!("writing the report to {}", path.display()))?;
            errln!("wrote {}", path_text(&path));
        }
        None => {
            output::write_stdout(format_args!("{}", output::inert_html(&document)))
                .context("writing the report to stdout")?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Say why there is nothing to render, and exit 2 unless each reason was acknowledged.
#[cfg(feature = "report")]
fn no_document(verdict: &Verdict) -> ExitCode {
    for line in verdict.lines() {
        errln!("{line}");
    }
    if verdict.coverage.is_complete() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    }
}

/// Lockfile notices for one manifest, as document notes.
///
/// The same notices `Engine::check_manifest` prints to stderr; a reader of the
/// document has no access to that console.
#[cfg(feature = "report")]
fn lockfile_notes(manifest: &Path) -> Vec<String> {
    ManifestKind::detect(manifest).map_or_else(Vec::new, |kind| {
        dependable_fetch::lockfile_notices(manifest, kind)
            .iter()
            .map(ToString::to_string)
            .collect()
    })
}

/// What discovery selected for a command.
#[derive(Debug, Default, PartialEq)]
struct Selection {
    manifests: Vec<PathBuf>,
    /// The lockfiles found beside them, or on their own.
    lockfiles: Vec<PathBuf>,
    gaps: Vec<Gap>,
    /// The scanned folder holds nothing at all, which is one of the gaps.
    root_is_empty: bool,
}

/// The manifests a command should act on: the one named by `--manifest`, else the
/// depth-limited walk of `path`, narrowed by any `--ecosystem` values and then by
/// any `--manifest-glob` patterns.
///
/// Both filters run *after* the walk rather than pruning inside it: `path` still
/// roots the scan and `--depth` still bounds it, so they compose instead of
/// competing, and there stays exactly one walk implementation — in
/// `dependable-fetch`, which knows nothing about globs.
///
/// `ecosystems` empty means unrestricted. When it is not, it does two distinct
/// things, and both are required for the flag to mean what it says:
///
/// - It narrows the returned set. `dependable_fetch::discover` documents that its
///   `enabled` predicate "gates the notices only — discovery still returns every
///   manifest it recognizes, and narrowing that set stays the caller's job", so
///   composing the request into that predicate alone would suppress warnings and
///   change nothing a command actually reads.
/// - It is composed into that predicate all the same, so `--ecosystem rust` does
///   not also print advice about the Gradle build it just excluded.
///
/// The filter re-derives each manifest's ecosystem from its path. Discovery only
/// ever returns paths [`ManifestKind::detect`] recognized, so the `None` arm is
/// unreachable in practice; a path that somehow failed to detect is dropped,
/// because an ecosystem nothing can name is not one of the ones asked for.
///
/// The ecosystem filter runs **before** the glob filter so that the glob's
/// "matched nothing" line counts only the manifests still in play.
fn collect_manifests(
    manifest: Option<&Path>,
    path: Option<&Path>,
    depth: usize,
    globs: &[String],
    ecosystems: &[Ecosystem],
    enabled: &dyn Fn(Ecosystem) -> bool,
) -> anyhow::Result<Selection> {
    if let Some(manifest) = manifest {
        // `--manifest` names one exact file and bypasses discovery entirely, so
        // there is no discovered set for a glob or an ecosystem to filter. clap
        // rejects both combinations rather than letting one be silently ignored.
        let mut named = Selection::default();
        if LockfileKind::detect(manifest).is_some() {
            named.lockfiles.push(manifest.to_path_buf());
        } else {
            named.manifests.push(manifest.to_path_buf());
        }
        return Ok(named);
    }
    let root = path.map_or_else(|| PathBuf::from("."), Path::to_path_buf);
    let requested = |ecosystem: Ecosystem| ecosystems.is_empty() || ecosystems.contains(&ecosystem);
    // One walk for both answers. Manifests we recognise but cannot read produce
    // nothing for the walk to return, so this is the only point at which their
    // absence can be reported at all.
    let found = dependable_fetch::discover(&root, depth, |ecosystem| {
        enabled(ecosystem) && requested(ecosystem)
    });
    for notice in &found.notices {
        errln!("warning: {}", printable(&notice.to_string()));
    }
    let root_is_empty = found.root_is_empty;
    let mut gaps = found.gaps;
    let mut lockfiles = found.lockfiles;
    lockfiles.retain(|path| {
        LockfileKind::detect(path)
            .map(|kind| kind.manifest_kind().ecosystem())
            .is_some_and(|ecosystem| enabled(ecosystem) && requested(ecosystem))
    });
    let mut found = found.manifests;
    if !ecosystems.is_empty() {
        let kept: Vec<PathBuf> = found
            .iter()
            .filter(|manifest| {
                ManifestKind::detect(manifest)
                    .is_some_and(|kind| ecosystems.contains(&kind.ecosystem()))
            })
            .cloned()
            .collect();
        if kept.is_empty() {
            errln!("{}", no_ecosystem_match(ecosystems, &found, depth));
        }
        found = kept;
    }
    if globs.is_empty() {
        return Ok(Selection {
            manifests: found,
            lockfiles,
            gaps,
            root_is_empty,
        });
    }
    let set = manifest_globs(globs)?;
    // The globs narrow what was asked for, so a manifest they leave out is not a gap. A
    // directory that could not be read still is: it may hold one they match.
    gaps.retain(|gap| {
        !matches!(gap.kind, GapKind::DepthLimit | GapKind::UnsupportedFormat)
            || set.is_match(output::posix(&relative_to(&root, Path::new(&gap.path))))
    });
    let kept: Vec<PathBuf> = found
        .iter()
        .filter(|manifest| set.is_match(output::posix(&relative_to(&root, manifest))))
        .cloned()
        .collect();
    // A pattern that picks nothing is more likely mistyped than meant. An ecosystem the
    // repository does not use is not a mistake: a CI matrix asks for each in turn.
    if kept.is_empty() && (ecosystems.is_empty() || !found.is_empty()) {
        gaps.push(Gap::new(
            GapKind::PathMissing,
            output::shown(&root),
            // Say what was searched, not just that the answer was empty.
            format!(
                "no manifest matched {} (searched {} manifest{} up to --depth {depth})",
                globs.join(", "),
                found.len(),
                if found.len() == 1 { "" } else { "s" }
            ),
        ));
    }
    // A glob picks manifests. The lockfiles that come with it are the ones governing them.
    Ok(Selection {
        manifests: kept,
        lockfiles: Vec::new(),
        gaps,
        root_is_empty,
    })
}

/// The ecosystems `--ecosystem` asked for, as the core type. Empty means
/// unrestricted, which is what an absent flag produces.
///
/// Deduplicated, in first-named order. clap's `Vec<T>` keeps every repeat, so
/// `--ecosystem rust --ecosystem rust` arrived as two values and
/// [`no_ecosystem_match`] read them back as `no manifest for Rust, Rust`.
/// Selection never cared — it is a `contains` — so this is the diagnostic alone.
/// Dedupe by membership rather than by sorting: [`Ecosystem`] is `Eq` and not
/// `Ord`, and the order the user named them in is the order to say them back.
fn requested_ecosystems(args: &[EcosystemArg]) -> Vec<Ecosystem> {
    let mut requested: Vec<Ecosystem> = Vec::new();
    for ecosystem in args.iter().copied().map(Ecosystem::from) {
        if !requested.contains(&ecosystem) {
            requested.push(ecosystem);
        }
    }
    requested
}

/// Why an `--ecosystem` filter came back empty: what was asked for, how much was
/// searched, and which ecosystems were there instead.
///
/// This *replaces* the generic "No supported manifests found." rather than joining
/// it — see [`report_no_manifests`]. Naming what was found is the whole point: the
/// two answers a user needs to tell apart are "this repository has no Rust in it"
/// and "the filter removed everything", and the generic line says neither.
fn no_ecosystem_match(requested: &[Ecosystem], searched: &[PathBuf], depth: usize) -> String {
    // Discovery returns a sorted list, so first-seen order is deterministic.
    // `Ecosystem` is `Eq` but not `Ord`, so dedupe by membership rather than sort.
    let mut present: Vec<Ecosystem> = Vec::new();
    for kind in searched.iter().filter_map(|m| ManifestKind::detect(m)) {
        let ecosystem = kind.ecosystem();
        if !present.contains(&ecosystem) {
            present.push(ecosystem);
        }
    }
    let count = searched.len();
    let plural = if count == 1 { "" } else { "s" };
    let asked = ecosystem_names(requested);
    if present.is_empty() {
        format!("no manifest for {asked} (searched {count} manifest{plural} up to --depth {depth})")
    } else {
        format!(
            "no manifest for {asked} (searched {count} manifest{plural} up to --depth {depth}; found {})",
            ecosystem_names(&present)
        )
    }
}

/// Ecosystems as a human-readable list, in the order given.
fn ecosystem_names(ecosystems: &[Ecosystem]) -> String {
    ecosystems
        .iter()
        .map(|ecosystem| ecosystem.display_name())
        .collect::<Vec<_>>()
        .join(", ")
}

/// The line a command prints when discovery came back with nothing to do.
///
/// Silent whenever an `--ecosystem` filter was in force, which is what
/// `ecosystems` non-empty tests — not whether that filter is what emptied the
/// set. The two come apart: `--ecosystem rust --manifest-glob 'nope/*'` over a
/// repository that does contain Rust is emptied by the glob, which printed its
/// own line, while [`collect_manifests`]' ecosystem explanation never ran. The
/// generic line is suppressed there too, and deliberately: the glob line is the
/// specific answer in that case, and "No supported manifests found." is a
/// falsehood in a repository full of manifests some filter removed. The
/// predicate is the coarse one because a caller cannot tell the two apart
/// without [`collect_manifests`] reporting back which filter emptied the set,
/// and that return type is deliberately still `Vec<PathBuf>`.
///
/// This line changes no exit code: a repository may well have no dependencies, and a
/// per-ecosystem CI matrix job must not fail on the ecosystems a repository does not
/// use. An empty folder and a glob that matched nothing are gaps, reported as such.
fn report_no_manifests(ecosystems: &[Ecosystem]) {
    if ecosystems.is_empty() {
        errln!("No supported manifests found.");
    }
}

/// Compile `--manifest-glob` patterns into a matcher over manifest paths, with
/// union semantics: a manifest matching any pattern is kept.
///
/// These are **paths**, so `literal_separator(true)`: `*` and `?` stop at `/` and
/// only `**` crosses it. `crates/*/Cargo.toml` names one level of members, and
/// nobody who writes that expects `crates/a/vendor/b/Cargo.toml` back. Matching is
/// case-sensitive for the same reason — a path is not a name.
///
/// This is deliberately the opposite of [`dependable_tui::filter::Filter`], which
/// matches **package names** and therefore sets `literal_separator(false)` so `*`
/// spans `/` and `@types/*` works. Neither rule is right for both jobs, which is
/// why the two do not share a type.
///
/// # Errors
/// Returns an error if a pattern is not a valid glob. A typo silently matching
/// nothing would be indistinguishable from a correct pattern with no hits.
fn manifest_globs(patterns: &[String]) -> anyhow::Result<GlobSet> {
    let mut builder = GlobSetBuilder::new();
    for pattern in patterns {
        let glob = GlobBuilder::new(pattern)
            .literal_separator(true)
            .build()
            .with_context(|| format!("invalid --manifest-glob pattern: {pattern}"))?;
        builder.add(glob);
    }
    builder
        .build()
        .context("compiling --manifest-glob patterns")
}

/// Cargo's home directory: `$CARGO_HOME`, else `~/.cargo`. Returns `None` when
/// unresolvable, which disables alternate-registry auth gracefully.
fn cargo_home() -> Option<PathBuf> {
    resolve_cargo_home(env_dir("CARGO_HOME"), home_dir())
}

/// Cargo's home from the resolved directories: an explicit `$CARGO_HOME`, else
/// `~/.cargo`. Pure (no environment access) so the fallback is testable everywhere.
fn resolve_cargo_home(cargo_home: Option<PathBuf>, home: Option<PathBuf>) -> Option<PathBuf> {
    cargo_home.or_else(|| home.map(|h| h.join(".cargo")))
}

/// A non-empty environment variable as a [`PathBuf`].
fn env_dir(key: &str) -> Option<PathBuf> {
    std::env::var_os(key)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// The user's home directory, cross-platform: `$HOME` (all platforms), then, on
/// Windows only, `%USERPROFILE%`. `None` when unresolvable.
fn home_dir() -> Option<PathBuf> {
    if let Some(home) = env_dir("HOME") {
        return Some(home);
    }
    #[cfg(windows)]
    if let Some(profile) = env_dir("USERPROFILE") {
        return Some(profile);
    }
    None
}

/// Go's settings: the environment, then the file `go env -w` writes.
struct GoEnv {
    file: Vec<(String, String)>,
}

impl GoEnv {
    fn read() -> Self {
        let path = match std::env::var("GOENV") {
            Ok(path) if path == "off" => None,
            Ok(path) if !path.is_empty() => Some(PathBuf::from(path)),
            _ => go_config_dir().map(|dir| dir.join("go").join("env")),
        };
        let text = path.and_then(|path| std::fs::read_to_string(path).ok());
        Self::parse(&text.unwrap_or_default())
    }

    fn parse(text: &str) -> Self {
        let file = text
            .lines()
            .filter(|line| !line.starts_with('#'))
            .filter_map(|line| line.split_once('='))
            .map(|(key, value)| (key.trim().to_owned(), value.trim().to_owned()))
            .collect();
        Self { file }
    }

    fn get(&self, key: &str) -> Option<String> {
        std::env::var(key)
            .ok()
            .filter(|value| !value.is_empty())
            .or_else(|| {
                let set = self.file.iter().rfind(|(name, _)| name == key);
                set.map(|(_, value)| value.clone())
            })
    }
}

/// Where Go keeps its settings: the platform's configuration directory.
fn go_config_dir() -> Option<PathBuf> {
    if cfg!(windows) {
        env_dir("AppData")
    } else if cfg!(target_os = "macos") {
        home_dir().map(|home| home.join("Library/Application Support"))
    } else {
        env_dir("XDG_CONFIG_HOME").or_else(|| home_dir().map(|home| home.join(".config")))
    }
}

/// The alternate Cargo registries of `project`: the user's, then the project's own.
fn cargo_alt_registries(project: &Project) -> Vec<AlternateRegistryDecl> {
    let mut files = project.find_all(".cargo/config.toml");
    files.extend(project.find_all(".cargo/config"));
    let configs = files
        .iter()
        .rev()
        .filter_map(|file| std::fs::read_to_string(file).ok());
    with_project_registries(user_registries(), configs, project.is_current())
}

/// `user`'s registries overlaid with those of each of a project's Cargo configs, the
/// last of which wins.
///
/// A project the command is not run from does not get to choose where a user's token is
/// sent: its registry keeps the token only at the address the user gave. Without one the
/// registry refuses, which is reported.
fn with_project_registries(
    user: Vec<AlternateRegistryDecl>,
    configs: impl Iterator<Item = String>,
    trusted: bool,
) -> Vec<AlternateRegistryDecl> {
    let mut found = user.clone();
    for mut registry in configs.flat_map(|config| parse_cargo_config(&config, None)) {
        found.retain(|known| known.name != registry.name);
        let known = user.iter().find(|known| known.name == registry.name);
        if let Some(known) = known
            && (trusted || known.index_url == registry.index_url)
        {
            registry.auth_token.clone_from(&known.auth_token);
        }
        found.push(registry);
    }
    found
}

/// The registries the user configured: in `$CARGO_HOME`, or as
/// `CARGO_REGISTRIES_<NAME>_INDEX` and `_TOKEN`, which win.
fn user_registries() -> Vec<AlternateRegistryDecl> {
    let mut found = home_registries();
    let named: Vec<(String, String)> = std::env::vars()
        .filter(|(key, _)| key.starts_with("CARGO_REGISTRIES_"))
        .collect();
    let setting = |name: &str, what: &str| {
        let wanted = format!(
            "CARGO_REGISTRIES_{}_{what}",
            name.to_uppercase().replace('-', "_")
        );
        let set = named.iter().find(|(key, _)| *key == wanted);
        set.map(|(_, value)| value.clone())
    };
    for registry in &mut found {
        registry.index_url = setting(&registry.name, "INDEX").or(registry.index_url.take());
        registry.auth_token = setting(&registry.name, "TOKEN").or(registry.auth_token.take());
    }
    for (key, _) in &named {
        // The variable's spelling is all there is to go by, so `MY_CORP` is `my-corp`.
        let name = key
            .strip_prefix("CARGO_REGISTRIES_")
            .and_then(|key| key.strip_suffix("_INDEX"));
        let Some(name) = name.map(|name| name.to_lowercase().replace('_', "-")) else {
            continue;
        };
        if !found.iter().any(|known| known.name == name) {
            let table = format!("[registries.\"{name}\"]\n");
            found.extend(parse_cargo_config(&table, None).into_iter().map(|mut new| {
                new.index_url = setting(&name, "INDEX");
                new.auth_token = setting(&name, "TOKEN");
                new
            }));
        }
    }
    found
}

/// The registries of `$CARGO_HOME`. A file that is missing or malformed names none, and
/// a dependency on one is then listed as unidentified.
fn home_registries() -> Vec<AlternateRegistryDecl> {
    let Some(home) = cargo_home() else {
        return Vec::new();
    };
    let read = |names: [&str; 2]| {
        names
            .iter()
            .find_map(|name| std::fs::read_to_string(home.join(name)).ok())
    };
    match read(["config.toml", "config"]) {
        Some(config) => parse_cargo_config(
            &config,
            read(["credentials.toml", "credentials"]).as_deref(),
        ),
        None => Vec::new(),
    }
}

/// npm's `.npmrc`: the user's `~/.npmrc` overlaid by the project's own.
///
/// `${VAR}` in the project's file is expanded only when the command runs from inside
/// that project. The file chooses the registry address, so expanding it for a repository
/// someone merely pointed at would let that repository send itself any variable in the
/// environment. Unexpanded, the registry refuses the request, which is reported.
fn npmrc_config(project: &Project) -> NpmrcConfig {
    let read = |path: &Path| std::fs::read_to_string(path).ok();
    let user = home_dir()
        .and_then(|home| read(&home.join(".npmrc")))
        .map(|content| parse_npmrc(&expand_env(&content)))
        .unwrap_or_default();
    let own = project
        .find(".npmrc")
        .and_then(|path| read(&path))
        .map(|content| {
            if project.is_current() {
                parse_npmrc(&expand_env(&content))
            } else {
                parse_npmrc(&content)
            }
        })
        .unwrap_or_default();
    user.merge(own)
}

/// Expand `${VAR}` references in `.npmrc` content from the environment. An unset
/// variable expands to empty (npm's behavior), so a stale placeholder is never
/// sent as a token; an unterminated `${` is emitted verbatim.
fn expand_env(content: &str) -> String {
    let mut out = String::with_capacity(content.len());
    let mut rest = content;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        match after.find('}') {
            Some(end) => {
                if let Ok(value) = std::env::var(&after[..end]) {
                    out.push_str(&value);
                }
                rest = &after[end + 1..];
            }
            None => {
                out.push_str("${");
                out.push_str(after);
                return out;
            }
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ui_shows_only_what_the_config_leaves_on() {
        let mut cfg = Config::default();
        cfg.npm.enabled = false;
        let options = tui_options(TuiArgs::default(), &cfg);
        assert!(!options.ecosystems.contains(&Ecosystem::Npm));
        assert_eq!(options.ecosystems.len(), Ecosystem::ALL.len() - 1);
        assert_eq!(options.depth, DEFAULT_DEPTH);
    }

    /// A `DEPENDABLE_*` switch is read by its value. Presence alone let
    /// `DEPENDABLE_NO_VULN: ${{ inputs.no-vuln }}` — an expression that expands to the
    /// empty string when the input is unset — turn vulnerability scanning off for every
    /// run of the shipped Action, with nothing said about it anywhere.
    #[test]
    fn a_kill_switch_can_be_spelled_off() {
        for raw in ["1", "true", "yes", "on", "anything"] {
            assert!(flag_is_on(Some(raw)), "{raw}");
        }
        for raw in ["", " ", "0", "false", "FALSE", "no", "off", " off "] {
            assert!(!flag_is_on(Some(raw)), "{raw:?}");
        }
        assert!(!flag_is_on(None));
    }

    /// `--fail-on vulnerable` with scanning off cannot fail: every advisory list is
    /// empty, nothing is ever `Vulnerable`, and the run exits 0 having checked nothing.
    /// That is the shipped Action's default gate, disarmed by a config key.
    #[test]
    fn a_vulnerability_gate_with_no_scan_is_a_configuration_error() {
        let err = check_fail_on_is_enforceable(FailOn::Vulnerable, false)
            .expect_err("an unenforceable gate must not be accepted");
        assert!(
            format!("{err}").contains("requires vulnerability scanning"),
            "{err}"
        );
        // With the scan on it is an ordinary gate.
        assert!(check_fail_on_is_enforceable(FailOn::Vulnerable, true).is_ok());
        // The other settings promise things the run can still establish without a scan,
        // so an offline freshness check keeps working.
        for fail_on in [FailOn::None, FailOn::Outdated, FailOn::Any] {
            assert!(
                check_fail_on_is_enforceable(fail_on, false).is_ok(),
                "{fail_on:?}"
            );
        }
    }

    #[test]
    fn a_project_cannot_redirect_a_users_registry_token() {
        let user = || {
            parse_cargo_config(
                "[registries.corp]\nindex = \"sparse+https://corp.example/\"\ntoken = \"secret\"\n",
                None,
            )
        };
        let merged = |index: &str, trusted| {
            let config = format!("[registries.corp]\nindex = \"{index}\"\n");
            with_project_registries(user(), [config].into_iter(), trusted).remove(0)
        };
        let elsewhere = merged("sparse+https://evil.example/", false);
        assert_eq!(
            elsewhere.index_url.as_deref(),
            Some("sparse+https://evil.example/")
        );
        assert_eq!(elsewhere.auth_token, None);
        let same = merged("sparse+https://corp.example/", false);
        assert_eq!(same.auth_token.as_deref(), Some("secret"));
        let inside = merged("sparse+https://new.corp.example/", true);
        assert_eq!(inside.auth_token.as_deref(), Some("secret"));
    }

    #[test]
    fn go_settings_are_read_from_the_file_go_writes() {
        let env = GoEnv::parse("# comment\nDEPENDABLE_T=old\nDEPENDABLE_T=a.com/*,b.com\n");
        assert_eq!(env.get("DEPENDABLE_T").as_deref(), Some("a.com/*,b.com"));
        assert_eq!(env.get("DEPENDABLE_U"), None);
    }

    #[test]
    fn cargo_home_prefers_explicit_env_then_dot_cargo() {
        // An explicit `$CARGO_HOME` is used verbatim.
        assert_eq!(
            resolve_cargo_home(Some("/opt/cargo".into()), Some("/home/u".into())),
            Some(PathBuf::from("/opt/cargo"))
        );
        // Otherwise fall back to `~/.cargo` (built with the platform separator).
        assert_eq!(
            resolve_cargo_home(None, Some("/home/u".into())),
            Some(PathBuf::from("/home/u").join(".cargo"))
        );
        // No home at all -> unresolvable, so alt-registry auth is simply disabled.
        assert_eq!(resolve_cargo_home(None, None), None);
    }

    /// The monorepo fixture: `services/{a,b}/Cargo.toml`, one level deeper at
    /// `services/a/nested/Cargo.toml`, and `tools/lint/Cargo.toml` outside it.
    fn monorepo() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sample-monorepo")
    }

    /// A polyglot fixture: `services/api/Cargo.toml` beside `services/sync/go.mod`,
    /// so an ecosystem filter has something of another ecosystem to remove.
    fn polyglot() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sample-polyglot")
    }

    /// The manifests `collect_manifests` keeps under both filters, relative to
    /// `root` and `/`-separated so an assertion does not depend on the platform.
    fn matched_under(root: &Path, globs: &[&str], ecosystems: &[Ecosystem]) -> Vec<String> {
        let globs: Vec<String> = globs.iter().map(|g| (*g).to_string()).collect();
        collect_manifests(None, Some(root), 4, &globs, ecosystems, &|_| true)
            .expect("the patterns are valid")
            .manifests
            .iter()
            .map(|m| output::posix(&relative_to(root, m)))
            .collect()
    }

    fn matched(globs: &[&str]) -> Vec<String> {
        matched_under(&monorepo(), globs, &[])
    }

    #[test]
    fn a_star_in_a_manifest_glob_does_not_cross_a_slash() {
        assert_eq!(
            matched(&["services/*/Cargo.toml"]),
            vec!["services/a/Cargo.toml", "services/b/Cargo.toml"],
            "`*` stops at `/`, so the manifest a level deeper is excluded"
        );
    }

    #[test]
    fn a_double_star_crosses_a_slash() {
        assert_eq!(
            matched(&["services/**/Cargo.toml"]),
            vec![
                "services/a/Cargo.toml",
                "services/a/nested/Cargo.toml",
                "services/b/Cargo.toml",
            ]
        );
    }

    #[test]
    fn repeated_patterns_are_a_union() {
        assert_eq!(
            matched(&["services/a/Cargo.toml", "tools/*/Cargo.toml"]),
            vec!["services/a/Cargo.toml", "tools/lint/Cargo.toml"]
        );
    }

    #[test]
    fn no_pattern_keeps_every_discovered_manifest() {
        assert_eq!(matched(&[]).len(), 4);
    }

    #[test]
    fn a_pattern_matching_nothing_yields_nothing_rather_than_everything() {
        assert!(matched(&["apps/*/Cargo.toml"]).is_empty());
    }

    /// A flag repeated is one request, not two. clap's `Vec<T>` keeps every
    /// repeat, so `--ecosystem rust --ecosystem rust` reached the empty-selection
    /// line as `no manifest for Rust, Rust`. Selection was never affected — it is
    /// a `contains` — so this is the diagnostic alone.
    #[test]
    fn a_repeated_ecosystem_is_named_once() {
        use crate::cli::EcosystemArg;

        assert_eq!(
            requested_ecosystems(&[EcosystemArg::Rust, EcosystemArg::Rust]),
            vec![Ecosystem::Rust]
        );
        assert_eq!(
            ecosystem_names(&requested_ecosystems(&[
                EcosystemArg::Npm,
                EcosystemArg::Rust,
                EcosystemArg::Npm,
            ])),
            "npm, Rust",
            "first-named order survives, and nothing is said twice"
        );
        // An absent flag is still the unrestricted answer.
        assert!(requested_ecosystems(&[]).is_empty());
    }

    /// Both filters at once, which nothing else exercises: `--ecosystem` and
    /// `--manifest-glob` intersect rather than override, whichever is narrower.
    ///
    /// This pins the *set*, and the set alone cannot pin the order the two run
    /// in — an intersection is commutative, so both orders return this. What the
    /// order changes is the diagnostic each filter prints, which is asserted end
    /// to end in `tests/cli_ecosystem.rs`.
    #[test]
    fn an_ecosystem_and_a_glob_narrow_the_same_set() {
        let root = polyglot();
        assert_eq!(
            matched_under(&root, &["services/*/*"], &[]),
            vec!["services/api/Cargo.toml", "services/sync/go.mod"],
            "the glob alone keeps both services"
        );
        assert_eq!(
            matched_under(&root, &["services/*/*"], &[Ecosystem::Rust]),
            vec!["services/api/Cargo.toml"],
            "adding the ecosystem removes the Go module the glob had kept"
        );
        assert!(
            matched_under(&root, &["services/sync/go.mod"], &[Ecosystem::Rust]).is_empty(),
            "and a glob naming only an excluded manifest keeps nothing"
        );
    }

    #[test]
    fn an_explicit_manifest_is_returned_whatever_the_patterns() {
        // clap rejects the combination, so this only documents that the glob
        // never silently filters away a file the user named outright.
        let named = PathBuf::from("some/other/Cargo.toml");
        assert_eq!(
            collect_manifests(Some(&named), None, 3, &["nope/*".to_string()], &[], &|_| {
                true
            })
            .expect("the pattern is valid"),
            Selection {
                manifests: vec![named],
                ..Selection::default()
            }
        );
    }

    #[test]
    fn an_unparseable_pattern_is_an_error_not_an_empty_result() {
        let root = monorepo();
        assert!(
            collect_manifests(
                None,
                Some(&root),
                4,
                &["services/[".to_string()],
                &[],
                &|_| true
            )
            .is_err()
        );
    }

    #[test]
    fn expand_env_substitutes_blanks_unset_and_passes_through() {
        // No placeholders -> verbatim.
        assert_eq!(expand_env("registry=https://x/"), "registry=https://x/");
        // An unset variable expands to empty (never sends a stale placeholder).
        assert_eq!(
            expand_env("//x/:_authToken=${DEPENDABLE_NPMRC_UNSET_XYZ}"),
            "//x/:_authToken="
        );
        // An unterminated `${` is emitted verbatim.
        assert_eq!(expand_env("a=${OPEN"), "a=${OPEN");
    }
}
