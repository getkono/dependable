//! Manifest parsers: one per [`ManifestKind`], each pure `&str` in, data out.
//!
//! The purity is the point — it is what lets every ecosystem be unit-tested
//! without mocking, and it is the first bar a candidate ecosystem has to clear
//! (see `docs/DESIGN.md`): a manifest that is a program rather than
//! data cannot be read here.

use crate::error::ParseError;
use crate::manifest::{ManifestKind, ParsedManifest};

pub mod cargo_package;
pub mod cargo_toml;
pub mod cargo_workspace;
pub mod composer_json;
pub mod csproj;
pub mod deno_json;
pub mod go_mod;
pub mod gradle_catalog;
pub mod json_scan;
pub mod mix_exs;
pub mod package_json;
pub mod package_swift;
pub mod pnpm_workspace;
pub mod pom_xml;
pub mod position;
pub mod project;
pub mod pubspec_yaml;
pub mod pyproject_toml;
pub mod requirements_txt;

pub use cargo_package::{
    AutoTargets, CargoPackageManifest, CargoTarget, CargoTargetKind, CfgDependencyTable,
    DependencySection, PackageField, parse_package_manifest,
};
pub use cargo_toml::{CargoTomlParser, parse_cargo_config};
pub use cargo_workspace::{
    WorkspaceDecl, parse_package_name, parse_workspace, resolve_workspace_inheritance,
    workspace_pointer,
};
pub use composer_json::ComposerJsonParser;
pub use csproj::{CsprojParser, resolve_central_versions};
pub use deno_json::DenoJsonParser;
pub use go_mod::{GoMod, GoModParser};
pub use gradle_catalog::GradleCatalogParser;
pub use mix_exs::MixExsParser;
pub use package_json::PackageJsonParser;
pub use package_swift::{
    PackageSwiftParser, package_swift_declares_nothing, package_swift_remote_binary_targets,
};
pub use pnpm_workspace::PnpmWorkspaceParser;
pub use pom_xml::PomXmlParser;
pub use project::{ProjectMeta, ProjectRole, parse_project};
pub use pubspec_yaml::PubspecYamlParser;
pub use pyproject_toml::{PyprojectTomlParser, setup_declares_nothing};
pub use requirements_txt::RequirementsTxtParser;

/// A pure manifest parser: `&str` in, structured data out, no side effects.
pub trait Parser {
    /// Parse manifest `content` into a [`ParsedManifest`].
    fn parse(&self, content: &str) -> Result<ParsedManifest, ParseError>;
}

/// Parse `content` for a given manifest `kind`, dispatching to the right parser.
pub fn parse(kind: ManifestKind, content: &str) -> Result<ParsedManifest, ParseError> {
    match kind {
        ManifestKind::CargoToml => CargoTomlParser.parse(content),
        ManifestKind::GoMod => GoModParser.parse(content),
        ManifestKind::PackageJson => PackageJsonParser.parse(content),
        ManifestKind::DenoJson => DenoJsonParser.parse(content),
        ManifestKind::PnpmWorkspaceYaml => PnpmWorkspaceParser.parse(content),
        ManifestKind::ComposerJson => ComposerJsonParser.parse(content),
        ManifestKind::RequirementsTxt => RequirementsTxtParser.parse(content),
        ManifestKind::PyprojectToml => PyprojectTomlParser.parse(content),
        ManifestKind::PubspecYaml => PubspecYamlParser.parse(content),
        ManifestKind::Csproj => CsprojParser.parse(content),
        ManifestKind::MixExs => MixExsParser.parse(content),
        ManifestKind::GradleVersionCatalog => GradleCatalogParser.parse(content),
        ManifestKind::PomXml => PomXmlParser.parse(content),
        ManifestKind::PackageSwift => PackageSwiftParser.parse(content),
    }
}
