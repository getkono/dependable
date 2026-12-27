//! The high-level `dependable` library: parse a manifest, fetch registry versions
//! and OSV advisories, and report which dependencies are outdated or vulnerable.
//!
//! This crate is the recommended entry point for embedding `dependable` in another
//! tool (an IDE, a bot, a service). It re-exports the pure [`dependable_core`] data
//! model and adds the network + concurrency layer, so **depending on this crate
//! alone is sufficient**. The CLI binary is a thin wrapper over the same API.
//!
//! [`Checker`] is the entry point; [`CratesIoFetcher`]/[`OsvClient`] remain public
//! for callers who want to compose the low-level pieces by hand.
//!
//! [`Checker::check_manifest`] judges what a manifest declares;
//! [`Checker::check_lockfile`] scans every package a lockfile installs. What neither could
//! verify is in the result's [`coverage`](core::coverage), and a caller that ignores it
//! will report skipped packages as clean.
//!
//! # Example
//!
//! ```no_run
//! use dependable_fetch::{Checker, ManifestKind};
//!
//! # async fn run() -> Result<(), dependable_fetch::CheckError> {
//! // One checker, reused across manifests (shares the HTTP pool and caches).
//! let checker = Checker::new()?;
//!
//! // Check an in-memory manifest (e.g. an unsaved IDE buffer).
//! let manifest = std::fs::read_to_string("Cargo.toml")?;
//! let check = checker
//!     .check_manifest(ManifestKind::CargoToml, &manifest, None)
//!     .await?;
//!
//! for result in check.outdated() {
//!     println!("{}: {}", result.item.name, result.status.label());
//! }
//! # Ok(())
//! # }
//! ```

#![warn(missing_docs)]

use std::time::Duration;

pub mod cache;
pub mod check;
pub mod discover;
pub mod error;
mod go_work;
pub mod lock;
pub mod osv;
pub mod registries;
mod retry;
pub mod tree;

// High-level entry point (recommended for embedding).
pub use check::{
    CheckError, Checker, CheckerBuilder, InstalledPackage, ManifestCheck, ProgressEvent,
    UnreachableRegistry, evaluate_versions,
};

// Manifest discovery (filesystem; shared by every frontend).
pub use discover::{
    Discovered, LockfileNotice, discover, find_manifests, locate_lockfile, lockfile_notices,
    manifest_notices, nearest_workspace_root, workspace_declarations, workspace_root_of,
    workspace_source,
};
pub use lock::{ProjectLock, project_lock};

// Workspace dependency graph (offline; reads Cargo.lock / manifests).
pub use tree::{
    GraphSource, TreeError, WorkspaceGraph, WorkspaceGraphOptions, build_project_graph,
    build_workspace_graph,
};

// Low-level building blocks (compose-it-yourself).
pub use error::FetchError;
pub use osv::{Answer, OsvClient, OsvQuery, Snapshot};
pub use registries::npm::ScopedRegistry;
pub use registries::{
    CratesIoFetcher, FetchedVersions, GoProxyFetcher, HexFetcher, JsrFetcher, MavenCentralFetcher,
    NpmFetcher, NuGetFetcher, Owner, OwnerKind, PackageMetadata, PackagistFetcher, PubDevFetcher,
    PyPiFetcher, RegistryFetcher, Repository,
};

// Re-export the core types a consumer needs, so depending on `dependable-fetch`
// alone is sufficient. `core` is the escape hatch for everything else (lockfiles,
// parsers, `check_version`, ...).
pub use dependable_core as core;
pub use dependable_core::{
    BareVersion, CheckResult, DependencyGraph, DependencyKind, DependencyStatus, Ecosystem,
    ErrorOrigin, Evaluation, Item, LockfileKind, ManifestKind, Node, NodeKind, PackageSource,
    ParseError, ParsedManifest, PathPredicate, Placement, Tree, TreeNode, TreeOptions,
    UnstableFilter, Visit, Visitor, WalkOptions, WalkStats, WorkspaceDecl,
    resolve_central_versions, resolve_workspace_inheritance,
};

/// One-import convenience for consumers: `use dependable_fetch::prelude::*;`.
pub mod prelude {
    pub use crate::{
        CheckError, CheckResult, Checker, DependencyStatus, Ecosystem, ManifestCheck, ManifestKind,
        ProgressEvent,
    };
}

/// Build the shared HTTP client used by all fetchers.
///
/// rustls TLS that trusts the certificates the operating system does, gzip
/// decompression, a 10-second timeout, and a descriptive User-Agent. The connection
/// pool is shared by cloning the returned client.
///
/// # Errors
/// Returns an error if the TLS backend or client cannot be constructed.
pub fn build_client() -> Result<reqwest::Client, reqwest::Error> {
    reqwest::Client::builder()
        .user_agent(format!(
            "Dependable/{} ({})",
            env!("CARGO_PKG_VERSION"),
            std::env::consts::OS
        ))
        .timeout(Duration::from_secs(10))
        // Separate from the total timeout: a host that accepts the connection and then
        // stalls is a different failure from one that never answers at all, and without
        // this a black-holed address spends the entire request budget on the handshake.
        .connect_timeout(Duration::from_secs(5))
        .build()
}
