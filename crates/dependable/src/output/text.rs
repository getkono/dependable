//! Machine-readable text output: one line per dependency.

use super::{ManifestReport, current_display, latest_display, notices, printable, via_note};
use crate::gate::Verdict;

/// Render each dependency as `STATUS name current latest manifest [ids]`, then each thing
/// that was not verified as `UNVERIFIED reason package path`.
///
/// # Errors
/// Never fails; returns `Result` to match the renderer signature.
pub fn render(reports: &[ManifestReport], verdict: &Verdict) -> anyhow::Result<()> {
    for report in reports {
        let manifest = report.path.display().to_string();
        for result in &report.results {
            let ids = if result.current_vulnerabilities.is_empty() {
                String::new()
            } else {
                format!("  [{}]", result.current_vulnerabilities.join(","))
            };
            let notices = notices(result);
            let notices = if notices.is_empty() {
                String::new()
            } else {
                format!("  [{}]", notices.join(","))
            };
            println!(
                "{:<8} {} {} {} {}{}{}{}",
                result.status.token(),
                printable(&result.item.name),
                printable(&current_display(result)),
                printable(&latest_display(result)),
                printable(&manifest),
                ids,
                notices,
                via_note(result)
            );
        }
    }
    let coverage = &verdict.coverage;
    let open = coverage.gaps().iter().map(|gap| ("UNVERIFIED", gap));
    let acknowledged = coverage
        .acknowledged()
        .iter()
        .map(|(gap, _)| ("ACKNOWLEDGED", gap));
    for (tag, gap) in open.chain(acknowledged) {
        println!(
            "{tag} {} {} {}",
            gap.kind.token(),
            gap.package
                .as_ref()
                .map_or_else(|| "-".to_owned(), |p| printable(&p.name)),
            printable(&gap.path)
        );
    }
    Ok(())
}
