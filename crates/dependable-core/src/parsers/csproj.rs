//! Parser for .NET project files: `*.csproj`, `*.fsproj`, `*.vbproj`, and the MSBuild
//! files they share (`Directory.Packages.props`, `Directory.Build.props`,
//! `Directory.Build.targets`).
//!
//! A read-only DOM walk (`roxmltree`) over every `<PackageReference>`,
//! `<PackageVersion>` and `<GlobalPackageReference>`. The name is in `Include` or
//! `Update`. The version is `VersionOverride`, else `Version`, each an attribute or a
//! child element. Its byte range is recorded for `fix`.
//!
//! A `$(Property)` is resolved when this file sets it in a `<PropertyGroup>` with no
//! condition, from what is set above it, as MSBuild does. Such a version is checked and
//! never rewritten, since it is not written on the line that uses it. A version that needs
//! anything else is kept as written, which no check takes for an exact one.
//!
//! A reference without a version is [`PackageSource::Inherited`]: its version is in the
//! `Directory.Packages.props` above it, which [`resolve_central_versions`] applies, unless
//! this file changes that version with a `<PackageVersion Update>`.

use std::collections::{HashMap, HashSet};
use std::ops::Range;

use roxmltree::Node;

use super::Parser;
use super::pom_xml::text_of;
use super::position::{line_starts, offset_to_line_col};
use crate::error::ParseError;
use crate::item::{DependencyKind, Item, PackageSource};
use crate::manifest::{ManifestKind, ParsedManifest};

/// Parses .NET project files and the MSBuild files they share.
pub struct CsprojParser;

/// How long a value may get from the properties in it. Each can double the one before.
const MAX_EXPANDED_LEN: usize = 4096;

impl Parser for CsprojParser {
    fn parse(&self, content: &str) -> Result<ParsedManifest, ParseError> {
        let doc = roxmltree::Document::parse(content)
            .map_err(|e| ParseError::Structural(e.to_string()))?;
        let starts = line_starts(content);
        let properties = read_properties(&doc);
        let entries: Vec<Entry> = doc
            .descendants()
            .flat_map(|node| read_entries(node, &properties))
            .collect();

        let mut items = Vec::new();
        for entry in &entries {
            if entry.version.is_some() {
                items.push(item(entry, &starts));
                continue;
            }
            // An `Update` installs nothing, so one without a version says nothing.
            if entry.updates || is_updated(entry, entry.element, &entries) {
                continue;
            }
            let mut found = vec![item(entry, &starts)];
            if entry.element != Element::PackageVersion {
                let central: Vec<Item> = updates_of(entry, Element::PackageVersion, &entries)
                    .map(|update| item(update, &starts))
                    .collect();
                let _ = resolve_central_versions(&mut found, &central);
                // In a build no update applies to, the version is still the central one.
                if !central.is_empty() && !is_updated(entry, Element::PackageVersion, &entries) {
                    found.push(item(entry, &starts));
                }
            }
            items.extend(found);
        }
        Ok(ParsedManifest::new(ManifestKind::Csproj, items))
    }
}

/// The elements that name a package.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Element {
    PackageReference,
    GlobalPackageReference,
    PackageVersion,
}

impl Element {
    /// The element called `name`. MSBuild ignores the case of an item's type.
    fn from_name(name: &str) -> Option<Self> {
        [
            ("PackageReference", Self::PackageReference),
            ("GlobalPackageReference", Self::GlobalPackageReference),
            ("PackageVersion", Self::PackageVersion),
        ]
        .into_iter()
        .find_map(|(known, element)| known.eq_ignore_ascii_case(name).then_some(element))
    }
}

/// The entries that give `entry`'s package a version with `<element Update>`. An `Update`
/// changes only items of its own type.
fn updates_of<'a>(
    entry: &'a Entry,
    element: Element,
    entries: &'a [Entry],
) -> impl Iterator<Item = &'a Entry> {
    entries.iter().filter(move |update| {
        update.updates
            && update.element == element
            && update.version.is_some()
            && update.name.eq_ignore_ascii_case(&entry.name)
    })
}

/// Whether an `<element Update>` gives `entry`'s package a version in every build.
fn is_updated(entry: &Entry, element: Element, entries: &[Entry]) -> bool {
    updates_of(entry, element, entries).any(|update| !update.conditional)
}

/// One package an element names.
struct Entry {
    element: Element,
    name: String,
    /// Whether [`name`](Self::name) is what the file says it is, and not an expression.
    named: bool,
    version: Option<Version>,
    /// Written with `Update`, which changes a reference made elsewhere.
    updates: bool,
    /// Whether some builds do not get this version from this element.
    conditional: bool,
}

/// A stated version, and where it is written.
#[derive(Clone, PartialEq)]
struct Version {
    value: String,
    span: Range<usize>,
}

/// The packages `node` names, or none when it is not one of the elements that do.
fn read_entries(node: Node<'_, '_>, properties: &HashMap<String, String>) -> Vec<Entry> {
    let Some(element) = Element::from_name(node.tag_name().name()) else {
        return Vec::new();
    };
    let updates = node.attribute("Include").is_none();
    let Some(names) = node
        .attribute("Include")
        .or_else(|| node.attribute("Update"))
    else {
        return Vec::new();
    };
    let expanded = expand(names, properties);
    let named = expanded.is_some();
    let names = expanded.unwrap_or_else(|| names.to_owned());
    let names: Vec<&str> = names
        .split(';')
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .collect();

    let mut versions: Vec<Option<Version>> = Vec::new();
    for version in stated_versions(node) {
        let version = version.map(|mut version| {
            // One version for several packages is no one package's to change.
            let computed = version.value.contains("$(");
            if computed || names.len() > 1 {
                version.span.end = version.span.start;
            }
            if computed && let Some(value) = expand(&version.value, properties) {
                version.value = value;
            }
            version
        });
        versions.push(version.filter(|version| !version.value.is_empty()));
    }
    let conditional = is_conditional(node) || versions.contains(&None);
    let entry = |name: &str, version: &Option<Version>| Entry {
        element,
        name: name.to_owned(),
        named,
        version: version.clone(),
        updates,
        conditional,
    };
    names
        .iter()
        .flat_map(|name| versions.iter().map(|version| entry(name, version)))
        .collect()
}

/// Every version `node` can get: its `VersionOverride`, else its `Version`. Each may be
/// set under conditions, and `None` stands for the build that meets none of them.
fn stated_versions(node: Node<'_, '_>) -> Vec<Option<Version>> {
    let mut found = Vec::new();
    for name in ["VersionOverride", "Version"] {
        for (version, conditional) in metadata(node, name) {
            found.push(Some(version));
            if !conditional {
                return found;
            }
        }
    }
    found.push(None);
    found
}

/// Item metadata, as an attribute or as child elements, each with whether it has a
/// condition of its own. MSBuild ignores the case of its name.
fn metadata(node: Node<'_, '_>, name: &str) -> Vec<(Version, bool)> {
    let attribute = node
        .attributes()
        .find(|attribute| attribute.name().eq_ignore_ascii_case(name));
    if let Some(attribute) = attribute {
        let (written, range) = (attribute.value(), attribute.range_value());
        let value = written.trim();
        let start = range.start + (written.len() - written.trim_start().len());
        // An escaped value is not the bytes it is written as, so it has no span.
        let span = if range.len() == written.len() {
            start..start + value.len()
        } else {
            range.start..range.start
        };
        let value = value.to_owned();
        return vec![(Version { value, span }, false)];
    }
    node.children()
        .filter(|child| child.is_element() && child.tag_name().name().eq_ignore_ascii_case(name))
        .filter_map(|element| {
            let text = text_of(element)?;
            let start = element.range().start;
            let version = Version {
                value: text.value,
                span: text.span.unwrap_or(start..start),
            };
            Some((version, element.attribute("Condition").is_some()))
        })
        .collect()
}

/// The properties this file gives one value whatever the build is, by lowercase name.
///
/// MSBuild sets them in document order and expands each value as it is set, so a value
/// takes only what is above it. Items come after all of them.
///
/// One set under a condition is left out, whatever else sets it: which value it gets is
/// not known here.
fn read_properties(doc: &roxmltree::Document<'_>) -> HashMap<String, String> {
    let mut properties = HashMap::new();
    let mut unknown = HashSet::new();
    for group in doc
        .descendants()
        .filter(|node| node.tag_name().name() == "PropertyGroup")
    {
        for property in group.children().filter(Node::is_element) {
            let name = property.tag_name().name().to_ascii_lowercase();
            if is_conditional(property) {
                properties.remove(&name);
                unknown.insert(name);
            } else if !unknown.contains(&name) {
                let value = text_of(property).map_or_else(String::new, |text| text.value);
                match expand(&value, &properties) {
                    Some(value) => properties.insert(name, value),
                    None => properties.remove(&name),
                };
            }
        }
    }
    properties
}

/// Whether `node` counts only in some builds.
fn is_conditional(node: Node<'_, '_>) -> bool {
    node.ancestors().any(|node| {
        node.attribute("Condition").is_some()
            || matches!(node.tag_name().name(), "When" | "Otherwise" | "Target")
    })
}

/// `value` with every `$(Property)` replaced. `None` when one is not in `properties`, or
/// when anything else MSBuild computes is left.
fn expand(value: &str, properties: &HashMap<String, String>) -> Option<String> {
    let mut out = String::new();
    let mut rest = value;
    while let Some(at) = rest.find("$(") {
        out.push_str(&rest[..at]);
        let inner = &rest[at + 2..];
        let end = inner.find(')')?;
        out.push_str(properties.get(&inner[..end].trim().to_ascii_lowercase())?);
        if out.len() > MAX_EXPANDED_LEN {
            return None;
        }
        rest = &inner[end + 1..];
    }
    out.push_str(rest);
    // `@(Item)` and `%(Metadata)`.
    (!out.contains("@(") && !out.contains("%(")).then_some(out)
}

fn item(entry: &Entry, starts: &[usize]) -> Item {
    let (line, start, width) = entry.version.as_ref().map_or((0, 0, 0), |version| {
        let (line, column) = offset_to_line_col(starts, version.span.start);
        (line, column, version.span.len())
    });
    Item {
        name: entry.name.clone(),
        version_constraint: entry
            .version
            .as_ref()
            .map(|version| version.value.clone())
            .unwrap_or_default(),
        source: match &entry.version {
            _ if !entry.named => PackageSource::Unidentified,
            Some(_) => PackageSource::Registry,
            None => PackageSource::Inherited,
        },
        version_line: line,
        version_col_start: start,
        version_col_end: start + width,
        registry: None,
        alias: None,
        locked_version: None,
        // `Directory.Packages.props` declares central versions with `PackageVersion`; a
        // project opts in by naming the package in a `PackageReference`. A
        // `GlobalPackageReference` puts it in every project.
        kind: match entry.element {
            Element::PackageReference | Element::GlobalPackageReference => DependencyKind::Normal,
            Element::PackageVersion => DependencyKind::Workspace,
        },
    }
}

/// Give each reference in `items` without a version the one `declarations`, the items of
/// the `Directory.Packages.props` above it, has for that package. Returns the names it
/// found one for.
///
/// NuGet ignores the case of a package name. Where the package has several versions there,
/// for different target frameworks, the reference is repeated for each: any of them can be
/// the one that is installed.
#[must_use]
pub fn resolve_central_versions(items: &mut Vec<Item>, declarations: &[Item]) -> Vec<String> {
    let mut resolved = Vec::new();
    let mut out = Vec::with_capacity(items.len());
    for item in items.drain(..) {
        let bare = item.source == PackageSource::Inherited
            && item.version_constraint.is_empty()
            && item.kind != DependencyKind::Workspace;
        let mut versions: Vec<&str> = Vec::new();
        for declaration in declarations.iter().filter(|declaration| {
            bare && declaration.kind == DependencyKind::Workspace
                && declaration.name.eq_ignore_ascii_case(&item.name)
        }) {
            let version = declaration.version_constraint.as_str();
            if !version.is_empty() && !versions.contains(&version) {
                versions.push(version);
            }
        }
        if versions.is_empty() {
            out.push(item);
            continue;
        }
        resolved.push(item.name.clone());
        out.extend(versions.into_iter().map(|version| Item {
            version_constraint: version.to_owned(),
            ..item.clone()
        }));
    }
    *items = out;
    resolved
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(content: &str) -> ParsedManifest {
        CsprojParser.parse(content).unwrap()
    }

    fn sliced<'a>(content: &'a str, item: &Item) -> &'a str {
        let line = content.lines().nth(item.version_line).unwrap();
        &line[item.version_col_start..item.version_col_end]
    }

    #[test]
    fn parses_package_references_with_positions() {
        let content = "<Project Sdk=\"Microsoft.NET.Sdk\">\n  <ItemGroup>\n    <PackageReference Include=\"Newtonsoft.Json\" Version=\"13.0.1\" />\n    <PackageReference Include=\"Serilog\" Version=\"[2.10.0,3.0.0)\" />\n  </ItemGroup>\n</Project>\n";
        let m = parse(content);
        assert_eq!(m.items.len(), 2);

        let json = m
            .items
            .iter()
            .find(|i| i.name == "Newtonsoft.Json")
            .unwrap();
        assert_eq!(json.version_constraint, "13.0.1");
        assert_eq!(sliced(content, json), "13.0.1"); // quotes excluded
        assert_eq!(json.source, PackageSource::Registry);

        let serilog = m.items.iter().find(|i| i.name == "Serilog").unwrap();
        assert_eq!(serilog.version_constraint, "[2.10.0,3.0.0)");
        assert_eq!(sliced(content, serilog), "[2.10.0,3.0.0)");
    }

    /// A central `PackageVersion` declares a version for the repository; only a
    /// `PackageReference` makes a project depend on the package.
    #[test]
    fn central_versions_and_references_differ_in_kind() {
        let content = "<Project>\n  <ItemGroup>\n    <PackageReference Include=\"Serilog\" Version=\"2.10.0\" />\n    <PackageVersion Include=\"xunit\" Version=\"2.6.1\" />\n  </ItemGroup>\n</Project>\n";
        let m = parse(content);
        let find = |name: &str| m.items.iter().find(|i| i.name == name).unwrap();
        assert_eq!(find("Serilog").kind, DependencyKind::Normal);
        assert_eq!(find("xunit").kind, DependencyKind::Workspace);
    }

    /// Each package as `name version source`, with the text its span covers.
    fn read(body: &str) -> Vec<String> {
        let content = format!("<Project>\n{body}\n</Project>\n");
        let parsed = parse(&content);
        let describe = |item: &Item| {
            let span = if item.has_position() {
                sliced(&content, item)
            } else {
                ""
            };
            format!(
                "{} {} {:?} [{span}]",
                item.name, item.version_constraint, item.source
            )
        };
        parsed.items.iter().map(describe).collect()
    }

    #[test]
    fn a_version_is_read_wherever_msbuild_takes_it_from() {
        assert_eq!(
            read(
                r#"<PackageReference Include="Element"><Version> 1.0.0 </Version></PackageReference>
                   <PackageReference Include="Override" VersionOverride="12.0.1" />
                   <PackageReference Include="Both" Version="1.0.0" VersionOverride="2.0.0" />
                   <PackageReference Include="Nested"><VersionOverride>3.0.0</VersionOverride></PackageReference>
                   <PackageReference Include="Lower" version="4.0.0" />
                   <GlobalPackageReference Include="Everywhere" Version="5.0.0" />
                   <PackageReference Include="Either">
                     <Version Condition="'$(X)' == '1'">6.0.0</Version>
                     <Version Condition="'$(X)' == '2'">7.0.0</Version>
                   </PackageReference>"#
            ),
            [
                "Element 1.0.0 Registry [1.0.0]",
                "Override 12.0.1 Registry [12.0.1]",
                "Both 2.0.0 Registry [2.0.0]",
                "Nested 3.0.0 Registry [3.0.0]",
                "Lower 4.0.0 Registry [4.0.0]",
                "Everywhere 5.0.0 Registry [5.0.0]",
                "Either 6.0.0 Registry [6.0.0]",
                "Either 7.0.0 Registry [7.0.0]",
                "Either  Inherited []",
            ]
        );
    }

    #[test]
    fn a_property_of_this_file_is_resolved_and_not_rewritten() {
        assert_eq!(
            read(
                r#"<PropertyGroup><Major>13</Major><JsonVersion>$(Major).0.1</JsonVersion></PropertyGroup>
                   <PackageReference Include="Json" Version="$(jsonversion)" />
                   <PackageReference Include="$(Major)Things" Version="[$(JsonVersion)]" />"#
            ),
            ["Json 13.0.1 Registry []", "13Things [13.0.1] Registry []"]
        );
    }

    #[test]
    fn a_version_this_file_does_not_settle_is_kept_as_written() {
        assert_eq!(
            read(
                r#"<PropertyGroup Condition="'$(OS)' == 'Unix'"><Os>1.0.0</Os></PropertyGroup>
                   <PropertyGroup><Os>2.0.0</Os><Loop>$(Loop)</Loop></PropertyGroup>
                   <Choose><When Condition="true"><PropertyGroup><Chosen>1.0.0</Chosen></PropertyGroup></When></Choose>
                   <PackageReference Include="Elsewhere" Version="$(JsonVersion)" />
                   <PackageReference Include="Conditional" Version="$(Os)" />
                   <PackageReference Include="Chosen" Version="$(Chosen)" />
                   <PackageReference Include="Loop" Version="$(Loop)" />
                   <PackageReference Include="Computed" Version="$([System.String]::Copy('1'))" />
                   <PackageReference Include="$(Name)" Version="1.0.0" />"#
            ),
            [
                "Elsewhere $(JsonVersion) Registry []",
                "Conditional $(Os) Registry []",
                "Chosen $(Chosen) Registry []",
                "Loop $(Loop) Registry []",
                "Computed $([System.String]::Copy('1')) Registry []",
                "$(Name) 1.0.0 Unidentified []",
            ]
        );
    }

    #[test]
    fn a_reference_without_a_version_is_kept_unless_this_file_updates_it() {
        assert_eq!(
            read(
                r#"<PackageReference Include="Managed" />
                   <PackageReference Include="Empty" Version="" />
                   <PackageReference Include="One; Two" Version="1.0.0" />
                   <PackageReference Include="Later" />
                   <PackageReference Update="later" Version="2.0.0" />
                   <PackageReference Include="Sometimes" />
                   <PackageReference Update="Sometimes" Version="3.0.0" Condition="'$(X)' == ''" />
                   <PackageReference Update="Managed" PrivateAssets="all" />
                   <PackageReference Remove="Gone" />"#
            ),
            [
                "Managed  Inherited []",
                "Empty  Inherited []",
                "One 1.0.0 Registry []",
                "Two 1.0.0 Registry []",
                "later 2.0.0 Registry [2.0.0]",
                "Sometimes  Inherited []",
                "Sometimes 3.0.0 Registry [3.0.0]",
            ]
        );
    }

    /// An `Update` changes only items of its own type. One for a central version supplies
    /// it, and leaves the reference in place.
    #[test]
    fn an_update_of_a_central_version_supplies_a_bare_reference() {
        assert_eq!(
            read(
                r#"<PackageReference Include="Json" />
                   <PackageVersion Update="json" Version="13.0.4" />
                   <PackageReference Include="Sometimes" />
                   <PackageVersion Update="Sometimes" Version="2.0.0" Condition="'$(X)' == ''" />
                   <PackageReference Include="Global" />
                   <GlobalPackageReference Update="Global" Version="3.0.0" />"#
            ),
            [
                "Json 13.0.4 Inherited []",
                "json 13.0.4 Registry [13.0.4]",
                "Sometimes 2.0.0 Inherited []",
                "Sometimes  Inherited []",
                "Sometimes 2.0.0 Registry [2.0.0]",
                "Global  Inherited []",
                "Global 3.0.0 Registry [3.0.0]",
            ]
        );
    }

    #[test]
    fn an_update_with_a_conditional_version_does_not_settle_a_bare_reference() {
        assert_eq!(
            read(
                r#"<PackageReference Include="Json" />
                   <PackageReference Update="Json">
                     <Version Condition="'$(X)' == '1'">1.0.0</Version>
                   </PackageReference>"#
            ),
            ["Json  Inherited []", "Json 1.0.0 Registry [1.0.0]"]
        );
    }

    #[test]
    fn a_property_takes_only_what_is_set_above_it() {
        assert_eq!(
            read(
                r#"<PackageReference Include="Json" Version="$(Json)" />
                   <PackageReference Include="Last" Version="$(A)" />
                   <PackageReference Include="Own" Version="$(Own)" />
                   <PackageReference Include="Early" Version="$(Early)" />
                   <PackageReference Include="Reset" Version="$(Reset)" />
                   <PropertyGroup>
                     <Early>$(A)</Early>
                     <Reset>$(Elsewhere)</Reset>
                     <A>13.0.1</A><Json>$(A)</Json><A>13.0.4</A>
                     <Own>1.0</Own><Own>$(Own).0</Own>
                     <Reset>2.0.0</Reset>
                   </PropertyGroup>"#
            ),
            [
                "Json 13.0.1 Registry []",
                "Last 13.0.4 Registry []",
                "Own 1.0.0 Registry []",
                "Early $(Early) Registry []",
                "Reset 2.0.0 Registry []",
            ]
        );
    }

    #[test]
    fn a_property_that_keeps_doubling_is_not_followed() {
        let doubled = "<A>$(A)$(A)</A>".repeat(64);
        assert_eq!(
            read(&format!(
                r#"<PropertyGroup><A>1</A>{doubled}</PropertyGroup>
                   <PackageReference Include="Json" Version="$(A)" />"#
            )),
            ["Json $(A) Registry []"]
        );
    }

    #[test]
    fn the_case_of_an_item_type_is_ignored() {
        assert_eq!(
            read(
                r#"<packagereference Include="Lower" Version="1.0.0" />
                   <GLOBALPACKAGEREFERENCE Include="Upper" Version="2.0.0" />
                   <packageVersion Include="Central" Version="3.0.0" />"#
            ),
            [
                "Lower 1.0.0 Registry [1.0.0]",
                "Upper 2.0.0 Registry [2.0.0]",
                "Central 3.0.0 Registry [3.0.0]",
            ]
        );
    }

    #[test]
    fn central_versions_fill_in_only_what_states_none() {
        let declarations = parse(
            r#"<Project>
              <PackageVersion Include="serilog" Version="2.10.0" />
              <PackageVersion Include="Split" Version="6.0.0" />
              <PackageVersion Include="Split" Version="8.0.0" />
              <PackageVersion Include="Own" Version="1.0.0" />
              <PackageVersion Include="Unset" />
            </Project>"#,
        )
        .items;
        let mut items = parse(
            r#"<Project>
              <PackageReference Include="Serilog" />
              <PackageReference Include="Split" />
              <PackageReference Include="Own" Version="$(Elsewhere)" />
              <PackageReference Include="Unset" />
              <PackageReference Include="Missing" />
            </Project>"#,
        )
        .items;
        let resolved = resolve_central_versions(&mut items, &declarations);
        assert_eq!(resolved, ["Serilog", "Split"]);
        let read: Vec<_> = items
            .iter()
            .map(|item| (item.name.as_str(), item.version_constraint.as_str()))
            .collect();
        assert_eq!(
            read,
            [
                ("Serilog", "2.10.0"),
                ("Split", "6.0.0"),
                ("Split", "8.0.0"),
                ("Own", "$(Elsewhere)"),
                ("Unset", ""),
                ("Missing", ""),
            ]
        );
        assert!(items.iter().all(|item| !item.is_rewritable()));
    }

    #[test]
    fn parses_central_package_versions() {
        let content = "<Project>\n  <ItemGroup>\n    <PackageVersion Include=\"xunit\" Version=\"2.6.1\" />\n  </ItemGroup>\n</Project>\n";
        let m = parse(content);
        let xunit = m.items.iter().find(|i| i.name == "xunit").unwrap();
        assert_eq!(xunit.version_constraint, "2.6.1");
        assert_eq!(sliced(content, xunit), "2.6.1");
    }
}
