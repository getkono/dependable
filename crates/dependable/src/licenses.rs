//! License collection for `dependable list --licenses`.
//!
//! `list` is offline by construction: it renders parsed manifest data and nothing
//! else. A dependency's license is not in its manifest — it lives on the
//! registry's metadata endpoint — so showing it is opt-in and hits the network,
//! exactly as `--features` does.
//!
//! The lookups are the checker's, so `list` asks the registry each dependency comes
//! from, about the version in use, and never sends a private name anywhere else.

use dependable_fetch::ManifestCheck;

use crate::output::list::ProjectReport;

/// Fill in [`ProjectReport::licenses`] from what checking the same manifest found.
///
/// Matched by position, and by name in case the two disagree: a manifest can name two
/// packages alike that come from different registries.
pub fn fill(report: &mut ProjectReport, check: &ManifestCheck) {
    report.licenses = report
        .items
        .iter()
        .zip(&check.results)
        .enumerate()
        .filter(|(_, (item, result))| item.name == result.item.name)
        .filter_map(|(i, (_, result))| Some((i, result.license.clone()?)))
        .collect();
}
