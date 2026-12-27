//! JSON output.

use dependable_fetch::PackageSource;
use dependable_fetch::osv::Advisory;
use serde::Serialize;

use super::{ManifestReport, Summary, current_display, inert_json};
use crate::gate::{Accepted, AdvisoryData, PolicyReport, Verdict};
use dependable_fetch::core::Gap;

#[derive(Serialize)]
struct Output<'a> {
    summary: SummaryDto,
    coverage: CoverageDto<'a>,
    /// What `[policy]` decided. Absent when no policy applied.
    #[serde(skip_serializing_if = "Option::is_none")]
    policy: Option<&'a PolicyReport>,
    /// Which advisory data was used; the same hash means the same data.
    #[serde(skip_serializing_if = "Option::is_none")]
    advisory_data: Option<&'a AdvisoryData>,
    /// Findings an `[[accept]]` entry covers. They are still in `results`.
    accepted: &'a [Accepted],
    /// Every lockfile scanned, and how many packages it installs. `results` holds the
    /// vulnerable ones.
    lockfiles: Vec<LockfileDto>,
    results: Vec<ResultDto<'a>>,
}

#[derive(Serialize)]
struct LockfileDto {
    path: String,
    ecosystem: &'static str,
    packages: usize,
}

/// What the run verified and what it did not. `complete` is false whenever anything is
/// unverified and unacknowledged, or vulnerability scanning was off, whatever `results`
/// says.
#[derive(Serialize)]
struct CoverageDto<'a> {
    complete: bool,
    /// Whether vulnerabilities were looked for at all.
    vulnerabilities_scanned: bool,
    verified_packages: usize,
    unverified: Vec<GapDto<'a>>,
    acknowledged: Vec<GapDto<'a>>,
}

#[derive(Serialize)]
struct GapDto<'a> {
    reason: &'static str,
    path: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    ecosystem: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    package: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<&'a str>,
    detail: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    acknowledged_because: Option<&'a str>,
}

fn gap_dto<'a>(gap: &'a Gap, because: Option<&'a str>) -> GapDto<'a> {
    GapDto {
        reason: gap.kind.token(),
        path: &gap.path,
        ecosystem: gap.ecosystem.map(|e| e.display_name()),
        package: gap.package.as_ref().map(|p| p.name.as_str()),
        version: gap.package.as_ref().and_then(|p| p.version.as_deref()),
        detail: &gap.detail,
        acknowledged_because: because,
    }
}

/// The `summary` object of the `check --format json` document.
///
/// `manifests` and `unique_packages` are additive: every other key keeps its
/// name, its type, and its per-declaration meaning, so a consumer pinned to the
/// documented shape is unaffected.
#[derive(Serialize)]
struct SummaryDto {
    manifests: usize,
    unique_packages: usize,
    total: usize,
    up_to_date: usize,
    patch_available: usize,
    update_available: usize,
    outdated: usize,
    vulnerable: usize,
    error: usize,
    /// Declarations whose currency could not be established — a POM deferring to
    /// its `<parent>`, an unresolved workspace inheritance, a declared version this
    /// run could not read. Additive, and deliberately not folded into `error`:
    /// nothing failed, nothing was asked.
    undetermined: usize,
    /// How many manifests had their dependency list go unread — a `Package.swift`
    /// that may declare dependencies, with no readable `Package.resolved` beside it.
    ///
    /// The key that separates "read nothing" from "genuinely empty". Every other
    /// count here tallies rows that were read, so a manifest nothing was read from
    /// contributes zero to all of them and its document is otherwise identical to a
    /// clean one's. Additive, like `manifests` and `unique_packages`: a consumer
    /// pinned to the documented shape is unaffected, and one that wants the
    /// distinction gates on `manifests_unread > 0`.
    manifests_unread: usize,
}

#[derive(Serialize)]
struct ResultDto<'a> {
    name: &'a str,
    ecosystem: &'static str,
    manifest: String,
    current: String,
    latest_compatible: Option<&'a str>,
    latest_available: Option<&'a str>,
    status: &'static str,
    kind: &'static str,
    vulnerabilities: &'a [String],
    /// Everything known about the version in use, notices such as "unmaintained"
    /// included. `vulnerabilities` names the ones that make it vulnerable.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    advisories: Vec<AdvisoryDto<'a>>,
    /// Why the version in use was withdrawn: yanked, retracted or deprecated.
    #[serde(skip_serializing_if = "Option::is_none")]
    withdrawn: Option<&'a str>,
    locked_at: Option<&'a str>,
    /// For a package no manifest declares: what pulls it in, outermost first.
    #[serde(skip_serializing_if = "<[String]>::is_empty")]
    via: &'a [String],
    /// The manifest that declared this constraint, when it was not `manifest` itself —
    /// a Cargo `dep.workspace = true` resolved against the workspace root. Absent
    /// otherwise, so a consumer pinned to the documented shape is unaffected, and absent
    /// in particular when the root declared nothing: naming a manifest as the source of a
    /// constraint it never supplied would be worse than saying nothing.
    #[serde(skip_serializing_if = "Option::is_none")]
    inherited_from: Option<String>,
}

#[derive(Serialize)]
struct AdvisoryDto<'a> {
    id: &'a str,
    category: &'static str,
    aliases: &'a [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    summary: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    severity: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cvss: Option<f64>,
    fixed_versions: &'a [String],
}

impl<'a> From<&'a Advisory> for AdvisoryDto<'a> {
    fn from(advisory: &'a Advisory) -> Self {
        Self {
            id: &advisory.id,
            category: advisory.category.token(),
            aliases: &advisory.aliases,
            summary: advisory.summary.as_deref(),
            severity: advisory.severity.band.map(|band| band.label()),
            cvss: advisory.severity.score,
            fixed_versions: &advisory.fixed_versions,
        }
    }
}

/// Serialize all reports as a single pretty JSON document to stdout.
///
/// # Errors
/// Returns an error if serialization fails.
pub fn render(reports: &[ManifestReport], verdict: &Verdict) -> anyhow::Result<()> {
    let summary = Summary::of(reports);
    let mut results = Vec::new();
    for report in reports {
        let manifest = super::shown(&report.path);
        let workspace_root = report
            .workspace_root
            .as_ref()
            .map(|root| root.display().to_string());
        for result in &report.results {
            results.push(ResultDto {
                name: &result.item.name,
                ecosystem: report.ecosystem.display_name(),
                manifest: manifest.clone(),
                current: current_display(result),
                latest_compatible: result.latest_compatible.as_deref(),
                latest_available: result.latest_available.as_deref(),
                status: result.status.token(),
                kind: result.item.kind.token(),
                vulnerabilities: &result.current_vulnerabilities,
                withdrawn: result.withdrawn.as_deref(),
                advisories: result.advisories.iter().map(AdvisoryDto::from).collect(),
                locked_at: result.item.locked_version.as_deref(),
                via: &result.via,
                // `Inherited` only. A `PackageSource::Locked` entry has no position
                // either, but its version came from a lockfile and no manifest
                // declares it, so naming the workspace root as the file to edit would
                // point a consumer at a declaration that is not there.
                inherited_from: (result.item.source == PackageSource::Inherited
                    && !result.item.version_constraint.is_empty())
                .then(|| workspace_root.clone())
                .flatten(),
            });
        }
    }

    let output = Output {
        summary: SummaryDto {
            manifests: summary.manifests,
            unique_packages: summary.unique_packages,
            total: summary.total,
            up_to_date: summary.up_to_date,
            patch_available: summary.patch_available,
            update_available: summary.update_available,
            outdated: summary.outdated,
            vulnerable: summary.vulnerable,
            error: summary.error,
            undetermined: summary.undetermined,
            manifests_unread: summary.manifests_unread,
        },
        coverage: CoverageDto {
            complete: verdict.coverage.is_complete() && !verdict.scan_off,
            vulnerabilities_scanned: !verdict.scan_off,
            verified_packages: verdict.coverage.verified(),
            unverified: verdict
                .coverage
                .gaps()
                .iter()
                .map(|gap| gap_dto(gap, None))
                .collect(),
            acknowledged: verdict
                .coverage
                .acknowledged()
                .iter()
                .map(|(gap, reason)| gap_dto(gap, Some(reason)))
                .collect(),
        },
        policy: verdict.policy.as_ref(),
        advisory_data: verdict.advisory_data.as_ref(),
        accepted: &verdict.accepted,
        lockfiles: reports
            .iter()
            .filter_map(|report| {
                Some(LockfileDto {
                    path: super::shown(&report.path),
                    ecosystem: report.ecosystem.display_name(),
                    packages: report.locked_packages?,
                })
            })
            .collect(),
        results,
    };
    outln!("{}", inert_json(&serde_json::to_string_pretty(&output)?))?;
    Ok(())
}
