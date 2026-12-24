//! Lockfile parsers. Every format becomes a [`ResolvedLockfile`].

use crate::error::ParseError;
use crate::item::Item;
use crate::manifest::LockfileKind;

pub mod bun_lock;
pub mod cargo_lock;
pub mod composer_lock;
pub mod dart_pubspec_lock;
mod json;
pub mod mix_lock;
pub mod package_lock;
pub mod pnpm_lock;
pub mod python_lock;
pub mod resolved;
pub mod swift_package_resolved;

pub use bun_lock::parse_bun_lock;
pub use cargo_lock::parse_cargo_lock;
pub use composer_lock::parse_composer_lock;
pub use dart_pubspec_lock::parse_dart_pubspec_lock;
pub use mix_lock::parse_mix_lock;
pub use package_lock::parse_package_lock;
pub use pnpm_lock::parse_pnpm_lock;
pub use python_lock::{parse_poetry_lock, parse_uv_lock};
pub use resolved::{Chains, Importer, LockedPackage, ResolvedLockfile, python_name};
pub use swift_package_resolved::{
    parse_swift_package_resolved, swift_package_name, swift_package_name_variants,
    swift_package_resolved_items,
};

/// Parse lockfile `content` as `kind`.
///
/// # Errors
/// When the content does not read in full. A partial answer is never returned: a package
/// dropped here would be one nobody checked.
pub fn parse_lockfile(kind: LockfileKind, content: &str) -> Result<ResolvedLockfile, ParseError> {
    match kind {
        LockfileKind::CargoLock => parse_cargo_lock(content),
        LockfileKind::PackageLockJson | LockfileKind::NpmShrinkwrap => parse_package_lock(content),
        LockfileKind::PnpmLock => parse_pnpm_lock(content),
        LockfileKind::BunLock => parse_bun_lock(content),
        LockfileKind::UvLock => parse_uv_lock(content),
        LockfileKind::PoetryLock => parse_poetry_lock(content),
        LockfileKind::ComposerLock => parse_composer_lock(content),
        LockfileKind::PubspecLock => parse_dart_pubspec_lock(content),
        LockfileKind::MixLock => parse_mix_lock(content),
        LockfileKind::PackageResolved => parse_swift_package_resolved(content),
    }
}

/// The dependency list a lockfile *is*, for the one format that is the only record of
/// one: `Package.swift` is a program, so `Package.resolved` is where a Swift project's
/// dependencies come from.
///
/// `None` for every other kind ([`LockfileKind::is_dependency_source`]), and when the
/// file does not read; [`parse_lockfile`] says why.
#[must_use]
pub fn lockfile_items(kind: LockfileKind, content: &str) -> Option<Vec<Item>> {
    match kind {
        LockfileKind::PackageResolved => swift_package_resolved_items(content),
        _ => None,
    }
}
