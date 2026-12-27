//! Colored, TTY-aware table output (the default).

use dependable_fetch::osv::AdvisoryCategory;
use dependable_fetch::{CheckResult, DependencyStatus, Item};
use owo_colors::Style;

use super::{
    ManifestReport, Summary, current_display, kind_annotation, latest_display, notices, paint,
    printable, via_note,
};
use crate::gate::Verdict;

/// Render all reports as tables, with a combined totals line for multi-manifest runs.
///
/// # Errors
/// When stdout cannot be written.
pub fn render(reports: &[ManifestReport], verdict: &Verdict, quiet: bool) -> anyhow::Result<()> {
    // `--quiet` means "only the exit code matters" (CI use): print nothing.
    if quiet {
        return Ok(());
    }
    for (i, report) in reports.iter().enumerate() {
        if i > 0 {
            outln!()?;
        }
        render_one(report, verdict)?;
    }
    let summary = Summary::of(reports);
    if summary.manifests > 1 {
        outln!()?;
        // The scope of the rollup, said out loud: how many manifests it spans and
        // how many distinct packages they actually depend on. The totals that
        // follow stay per-declaration, because that is what there is to act on.
        outln!(
            "Overall ({}, {}) — {}",
            counted(summary.manifests, "manifest", "manifests"),
            counted(summary.unique_packages, "unique package", "unique packages"),
            totals(&summary)
        )?;
    }
    outln!()?;
    outln!("{}", coverage_line(verdict))?;
    Ok(())
}

/// The one line that says how much of the project the results above cover.
fn coverage_line(verdict: &Verdict) -> String {
    let coverage = &verdict.coverage;
    let mut line = if verdict.scan_off {
        "Vulnerability scanning was off, so nothing was compared with known advisories".to_owned()
    } else {
        format!(
            "Verified {} against known advisories",
            counted(coverage.verified(), "package", "packages")
        )
    };
    let open = coverage.gaps().len();
    if open > 0 {
        let open = format!("{open} NOT verified, listed on stderr");
        line.push_str("; ");
        line.push_str(&paint(&open, Style::new().yellow().bold()));
    }
    let acknowledged = coverage.acknowledged().len();
    if acknowledged > 0 {
        line.push_str(&format!("; {acknowledged} acknowledged as unverified"));
    }
    if let Some(policy) = verdict.policy.as_ref().filter(|policy| !policy.passed) {
        let broken = match policy.violations.len() {
            0 => "policy NOT evaluated in full, explained on stderr".to_owned(),
            n => {
                let broken = counted(n, "violation", "violations");
                format!("policy NOT met ({broken}), explained on stderr")
            }
        };
        line.push_str("; ");
        line.push_str(&paint(&broken, Style::new().red().bold()));
    }
    if let Some(data) = &verdict.advisory_data {
        line.push_str(&format!(
            "\nAdvisory data {} {}, sha256 {}",
            if data.replayed {
                "replayed from a snapshot of"
            } else {
                "fetched"
            },
            data.fetched_at,
            data.sha256
        ));
    }
    line
}

fn render_one(report: &ManifestReport, verdict: &Verdict) -> std::io::Result<()> {
    if let Some(packages) = report.locked_packages {
        return render_lockfile(report, packages);
    }
    let count = report.results.len();
    // "0 dependencies" is a count, and a count is a claim about the project. Where
    // the file that *is* the dependency list went unread there was nothing to
    // count, so the heading says that instead: a reader skimming headings must not
    // come away believing a project depends on nothing when nothing was read.
    let scope = if count == 0 && report.dependencies_unread {
        "dependency list unread".to_owned()
    } else {
        format!("{count} dependenc{}", if count == 1 { "y" } else { "ies" })
    };
    outln!(
        "{} — {} ({scope})",
        paint(&printable(&super::shown(&report.path)), Style::new().bold()),
        report.ecosystem.display_name(),
    )?;
    outln!()?;

    let rows: Vec<(String, String, String, &CheckResult)> = report
        .results
        .iter()
        .map(|r| {
            (
                printable(&package_cell(&r.item)),
                printable(&current_display(r)),
                printable(&latest_display(r)),
                r,
            )
        })
        .collect();

    let wp = width(rows.iter().map(|(n, _, _, _)| n.len()), "Package");
    let wc = width(rows.iter().map(|(_, c, _, _)| c.len()), "Current");
    let wl = width(rows.iter().map(|(_, _, l, _)| l.len()), "Latest");

    let header = format!(
        "{:<wp$}  {:<wc$}  {:<wl$}  Status",
        "Package", "Current", "Latest"
    );
    outln!("{}", paint(&header, Style::new().bold()))?;
    for (name, current, latest, result) in &rows {
        outln!(
            "{:<wp$}  {:<wc$}  {:<wl$}  {}",
            name,
            current,
            latest,
            status_cell(
                result,
                verdict.accepted_but_behind(result, report.ecosystem)
            )
        )?;
    }
    outln!()?;
    outln!("{}", totals(&Summary::of(std::slice::from_ref(report))))
}

/// A lockfile's rows are only its vulnerable packages, so the heading says how many
/// were looked at and each row says what pulls the package in.
fn render_lockfile(report: &ManifestReport, packages: usize) -> std::io::Result<()> {
    outln!(
        "{} — {} ({} installed)",
        paint(&printable(&super::shown(&report.path)), Style::new().bold()),
        report.ecosystem.display_name(),
        counted(packages, "package", "packages"),
    )?;
    for result in &report.results {
        outln!(
            "  {} {}  {}{}",
            printable(&result.item.name),
            printable(&current_display(result)),
            status_cell(result, None),
            via_note(result)
        )?;
    }
    Ok(())
}

/// The Package cell: the name, followed by its kind's label.
///
/// Every kind is labelled the way `list` labels it, from the same
/// [`kind_annotation`], so the two commands never spell one kind two ways and no
/// kind is special-cased: a forced version reads ` (override)` just as a dev
/// dependency reads ` (dev)`, and a normal dependency stays bare. Only the kind is
/// shown here, not `list`'s source labels: the Status column already names a
/// `local` or `git` source.
fn package_cell(item: &Item) -> String {
    format!("{}{}", item.name, kind_annotation(item.kind))
}

fn width(lengths: impl Iterator<Item = usize>, header: &str) -> usize {
    lengths
        .chain(std::iter::once(header.len()))
        .max()
        .unwrap_or(0)
}

/// How many advisory IDs a row lists before it counts the rest.
const LISTED: usize = 4;

/// `MALICIOUS package`, or how many vulnerabilities, and the IDs to look up.
fn vulnerable_text(result: &CheckResult) -> String {
    let ids = &result.current_vulnerabilities;
    let malicious = result
        .advisories
        .iter()
        .any(|advisory| advisory.category == AdvisoryCategory::Malicious);
    let what = if malicious {
        "MALICIOUS package".to_owned()
    } else {
        counted(ids.len(), "vulnerability", "vulnerabilities")
    };
    if ids.is_empty() {
        return what;
    }
    let shown: Vec<String> = ids.iter().take(LISTED).map(|id| printable(id)).collect();
    let more = match ids.len().saturating_sub(LISTED) {
        0 => String::new(),
        n => format!(" and {n} more"),
    };
    format!("{what}: {}{more}", shown.join(", "))
}

/// The status text, colored when stdout supports it. `behind` is how far behind a result
/// is whose advisories are all accepted.
fn status_cell(result: &CheckResult, behind: Option<DependencyStatus>) -> String {
    let text = match &result.status {
        DependencyStatus::Vulnerable => match behind {
            Some(behind) => format!("{}, {}", vulnerable_text(result), behind.label()),
            None => vulnerable_text(result),
        },
        DependencyStatus::Error(msg) => format!("error: {}", printable(msg)),
        // The advisory below says it.
        DependencyStatus::Notice => String::new(),
        other => other.label().to_string(),
    };
    let notes = notices(result).join(", ");
    let text = match (text.is_empty(), notes.is_empty()) {
        (true, _) => notes,
        (false, true) => text,
        (false, false) => format!("{text}, {notes}"),
    };
    let style = match &result.status {
        DependencyStatus::UpToDate => Style::new().green(),
        DependencyStatus::PatchAvailable
        | DependencyStatus::UpdateAvailable
        | DependencyStatus::Notice => Style::new().yellow(),
        DependencyStatus::Outdated | DependencyStatus::Error(_) => Style::new().red(),
        DependencyStatus::Vulnerable => Style::new().red().bold(),
        DependencyStatus::Local | DependencyStatus::Git => Style::new().dimmed(),
        // Not dimmed with the deliberately-skipped rows beside it: this one is a
        // gap in the report rather than a row there was nothing to say about, and
        // `--fail-on any` fails the build over it.
        DependencyStatus::Undetermined => Style::new().yellow(),
        _ => Style::new(),
    };
    paint(&text, style)
}

/// `n singular` / `n plural`, since English will not derive one from the other.
fn counted(count: usize, singular: &str, plural: &str) -> String {
    if count == 1 {
        format!("{count} {singular}")
    } else {
        format!("{count} {plural}")
    }
}

fn totals(summary: &Summary) -> String {
    let mut parts = Vec::new();
    if summary.up_to_date > 0 {
        parts.push(format!("{} up to date", summary.up_to_date));
    }
    if summary.patch_available > 0 {
        parts.push(format!("{} patch", summary.patch_available));
    }
    let updates = summary.update_available + summary.outdated;
    if updates > 0 {
        parts.push(format!("{updates} update"));
    }
    if summary.vulnerable > 0 {
        parts.push(format!("{} vulnerable", summary.vulnerable));
    }
    if summary.notices > 0 {
        parts.push(counted(summary.notices, "notice", "notices"));
    }
    if summary.error > 0 {
        parts.push(format!("{} error", summary.error));
    }
    // Counted separately from `skipped`: a path dependency was passed over on
    // purpose, an undetermined one is a version this run failed to read.
    if summary.undetermined > 0 {
        parts.push(format!("{} undetermined", summary.undetermined));
    }
    let skipped = summary.local + summary.git;
    if skipped > 0 {
        parts.push(format!("{skipped} skipped"));
    }
    if parts.is_empty() {
        parts.push("nothing to check".to_string());
    }
    format!("Totals: {}", parts.join(" · "))
}
