//! Machine-readable text output: one line per dependency.

use super::{
    ManifestReport, current_display, latest_display, notices, path_text, printable, via_note,
};
use crate::gate::Verdict;

/// Render each dependency as `STATUS name current latest manifest [ids]`, then each thing
/// that was not verified as `UNVERIFIED reason package path`, then each policy finding as
/// `POLICY-VIOLATION rule package path`. A `-` stands for a package or a path where the line
/// is about no single one.
///
/// # Errors
/// When stdout cannot be written.
pub fn render(reports: &[ManifestReport], verdict: &Verdict) -> anyhow::Result<()> {
    for report in reports {
        let manifest = super::shown(&report.path);
        for result in &report.results {
            let ids = if result.current_vulnerabilities.is_empty() {
                String::new()
            } else {
                format!(
                    "  [{}]",
                    printable(&result.current_vulnerabilities.join(","))
                )
            };
            let notices = notices(result);
            let notices = if notices.is_empty() {
                String::new()
            } else {
                format!("  [{}]", notices.join(","))
            };
            outln!(
                "{:<8} {} {} {} {}{}{}{}",
                result.status.token(),
                printable(&result.item.name),
                printable(&current_display(result)),
                printable(&latest_display(result)),
                printable(&manifest),
                ids,
                notices,
                via_note(result)
            )?;
        }
    }
    let coverage = &verdict.coverage;
    let open = coverage.gaps().iter().map(|gap| ("UNVERIFIED", gap));
    let acknowledged = coverage
        .acknowledged()
        .iter()
        .map(|(gap, _)| ("ACKNOWLEDGED", gap));
    for (tag, gap) in open.chain(acknowledged) {
        outln!(
            "{tag} {} {} {}",
            gap.kind.token(),
            gap.package
                .as_ref()
                .map_or_else(|| "-".to_owned(), |p| printable(&p.name)),
            printable(&gap.path)
        )?;
    }
    if verdict.scan_off {
        outln!("UNVERIFIED scanning-off - -")?;
    }
    if let Some(policy) = &verdict.policy {
        for (tag, findings) in [
            ("POLICY-VIOLATION", &policy.violations),
            ("POLICY-NOT-EVALUATED", &policy.not_evaluated),
            ("POLICY-WARNING", &policy.warnings),
        ] {
            for finding in findings {
                outln!(
                    "{tag} {} {} {}",
                    finding.rule,
                    printable(&finding.package),
                    path_text(&finding.manifest)
                )?;
            }
        }
        for incomplete in &policy.incomplete {
            outln!("POLICY-NOT-EVALUATED {} - -", incomplete.rule)?;
        }
    }
    Ok(())
}
