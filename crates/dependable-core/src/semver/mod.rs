//! The version comparison engine (built on the `semver` crate).

pub mod checker;
pub mod composer;
pub mod dart;
pub mod elixir;
pub mod evaluate;
pub mod maven;
pub mod normalize;
pub mod npm;
pub mod nuget;
pub mod order;
pub mod pin;
pub mod python;

pub use checker::{Evaluation, check_version, check_version_for, to_version_req};
pub use evaluate::{Offered, evaluate, has_native_rules};
pub use normalize::{
    UnstableFilter, is_dialect_tag, is_prerelease, normalize_constraint,
    normalize_range_constraint, normalize_version, to_semver_constraint, try_to_semver_constraint,
};
pub use order::{compare_versions, has_version_order};
pub use pin::{declared_snapshot, exact_declared_version, exact_pin};
