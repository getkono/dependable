//! SARIF v2.1.0 output: the CLI's reports and verdict, reshaped for
//! [`crate::report::sarif`], which owns the document itself.

use crate::gate::{Base, Unverified, Verdict};
use crate::report::Report;

use super::{ManifestReport, inert_json};

/// Render `reports` as a SARIF v2.1.0 log on stdout.
///
/// Every path is relative to `repository`, however the scan was pointed at it: that is
/// what a code-scanning service resolves them against. `base` is what the verdict's
/// paths are relative to.
///
/// # Errors
/// Returns an error if the log cannot be serialized.
pub fn render(
    reports: &[ManifestReport],
    verdict: &Verdict,
    base: &Base,
    repository: &Base,
) -> anyhow::Result<()> {
    outln!(
        "{}",
        inert_json(&crate::report::sarif::render(&report(
            reports, verdict, base, repository
        ))?)
    )?;
    Ok(())
}

fn report(reports: &[ManifestReport], verdict: &Verdict, base: &Base, repository: &Base) -> Report {
    let mut report = Report::new(".".into());
    for manifest in reports {
        let mut results = manifest.as_results();
        results.path = repository.label(&manifest.path.to_string_lossy()).into();
        report.push(results);
    }
    report.unverified = verdict
        .unverified()
        .into_iter()
        .map(|entry| Unverified {
            path: repository.label(&base.locate(&entry.path).to_string_lossy()),
            ..entry
        })
        .collect();
    report.accepted.clone_from(&verdict.accepted);
    report.scan_off = verdict.scan_off;
    report.policy.clone_from(&verdict.policy);
    if let Some(policy) = &mut report.policy {
        let findings = policy
            .violations
            .iter_mut()
            .chain(&mut policy.not_evaluated)
            .chain(&mut policy.warnings);
        for finding in findings {
            finding.manifest = repository.label(&finding.manifest.to_string_lossy()).into();
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use dependable_fetch::Ecosystem;
    use dependable_fetch::core::{Coverage, Gap, GapKind};

    use super::*;

    /// A scan of one folder, given as an absolute path, with its config inside it.
    #[test]
    fn every_path_is_relative_to_the_repository() {
        let root = tempfile::tempdir().unwrap();
        let app = root.path().join("apps/web");
        std::fs::create_dir_all(&app).unwrap();
        let manifest = ManifestReport {
            path: app.join("package.json"),
            ecosystem: Ecosystem::Npm,
            results: Vec::new(),
            workspace_root: None,
            dependencies_unread: false,
            lockfile: None,
            locked_packages: None,
            installed: Vec::new(),
        };
        let mut coverage = Coverage::new();
        coverage.record(Gap::new(GapKind::Malformed, "yarn.lock", "no"));
        let verdict = Verdict::new(&[], coverage, &crate::gate::Exceptions::default());

        let out = report(
            &[manifest],
            &verdict,
            &Base::new(&app),
            &Base::new(root.path()),
        );

        assert_eq!(
            out.manifests[0].path.to_string_lossy(),
            "apps/web/package.json"
        );
        assert_eq!(out.unverified[0].path, "apps/web/yarn.lock");
    }
}
