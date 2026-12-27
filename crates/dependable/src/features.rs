//! Feature-flag collection for `dependable list --features`.
//!
//! Feature flags are not in a manifest — they are declared by each published
//! version on the crates.io sparse index — so showing them is opt-in and hits the
//! network, exactly as `--licenses` does.
//!
//! The lookups are the checker's, for the reasons [`crate::licenses`] gives. It fetches
//! each crate once however many manifests declare it.

use dependable_fetch::ManifestCheck;

use crate::output::list::ProjectReport;

/// Fill in [`ProjectReport::features`] from what checking the same manifest found.
/// Matched as [`crate::licenses::fill`] matches.
pub fn fill(report: &mut ProjectReport, check: &ManifestCheck) {
    report.features = check
        .features
        .iter()
        .filter(|(i, _)| {
            let own = report.items.get(**i).map(|item| &item.name);
            own.is_some() && own == check.results.get(**i).map(|result| &result.item.name)
        })
        .map(|(i, features)| (*i, features.clone()))
        .collect();
}
