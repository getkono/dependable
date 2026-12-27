//! Parser for a Maven POM (`pom.xml`).
//!
//! The declarative half of a Maven build. A read-only DOM walk (`roxmltree`) over
//! the `<dependencies>` element directly under `<project>`, taking the coordinate
//! from `<groupId>`/`<artifactId>` and the constraint from `<version>`. The exact
//! byte range of the version *text* is recorded for `fix` — the one difference
//! from [`csproj`](super::csproj), where a version is an attribute and the span
//! comes from `Attribute::range_value`.
//!
//! # `${property}`
//!
//! A version may name a property instead of stating one:
//!
//! ```xml
//! <properties>
//!   <okhttp.version>4.12.0</okhttp.version>
//! </properties>
//! <dependencies>
//!   <dependency>
//!     <groupId>com.squareup.okhttp3</groupId>
//!     <artifactId>okhttp</artifactId>
//!     <version>${okhttp.version}</version>
//!   </dependency>
//! </dependencies>
//! ```
//!
//! That is the same shape as a Gradle catalog's `version.ref`, and it is resolved
//! the same way and for the same reason: the literal is in **this** file, so the
//! resolution needs no IO and the span of the `<properties>` line is a real place
//! to rewrite. A property used by exactly one dependency carries that span; a
//! property several dependencies share carries none, because one line cannot be
//! rewritten to two different versions. Such a dependency is
//! [`PackageSource::Inherited`]: checked and scanned for advisories, never written
//! to. Only a version that is *entirely* one `${…}` is resolved — a composed value
//! like `1.${minor}` has no span that could be replaced with a version.
//!
//! # What is deliberately not resolved
//!
//! `<parent>` inheritance, `<dependencyManagement>`, and BOM imports are out of
//! scope: resolving any of them correctly can require fetching the parent POM from
//! a registry, which makes this a resolution engine rather than a parser. Maven's
//! other built-in properties (`${revision}`, `${project.artifactId}`, …) are not
//! `<properties>` entries and are likewise not resolved.
//!
//! The exceptions are `${project.groupId}` and `${project.version}`, the
//! project's own coordinate and version. Both are written in this file — under
//! `<project>`, or else under the `<parent>` element Maven inherits them from — so
//! they resolve with no IO, and the sibling-module idiom
//! `<groupId>${project.groupId}</groupId>` names the same coordinate the sibling's
//! own POM is named by (see `own_field`). A version read that way is checked but
//! never rewritten: its line is the project's own `<version>`, not the
//! dependency's.
//!
//! A coordinate this file does not state — `${project.groupId}` in a POM that
//! names a group in neither `<project>` nor `<parent>`, or a property declared in
//! a parent POM — is reported under that literal rather than dropped. Such an
//! entry is
//! [`PackageSource::Unidentified`]: nothing is fetched under a name this file never
//! spelled. Its `<version>` is read and reported all the same, because the two are
//! independent — a POM stating `<version>2.0.13</version>` beside
//! `${project.groupId}` states that version whatever else it leaves to Maven, and
//! blanking it would then have to be explained by a `<parent>` that is not involved.
//!
//! A dependency whose version those rules leave unknown is **reported anyway**, with
//! no constraint and no span — the shape a Cargo member's unresolved
//! `dep.workspace = true` already has, which the CLI renders as `(unresolved)` and
//! never fetches, fixes, or claims a status for. Dropping it instead would report a POM
//! that inherits half its versions as depending on only the other half. The
//! [`unreadable_manifests`](crate::manifest::ManifestKind::unreadable_manifests)
//! notice is the wrong surface for this: it is keyed on a file *name*, and a
//! `pom.xml` is perfectly readable — it is individual entries within one that are
//! not.
//!
//! # What is left out and recorded
//!
//! A `<profile>` applies in some builds only, and a plugin is code the build downloads and
//! runs. Neither is one of this project's dependencies as written, so neither is an item.
//! Neither is checked, so each one is a [`Gap`] of its own.

use std::collections::HashMap;
use std::ops::Range;

use super::Parser;
use super::position::{line_starts, offset_to_line_col};
use crate::coverage::{Gap, GapKind};
use crate::error::ParseError;
use crate::item::{DependencyKind, Item, PackageSource};
use crate::manifest::{ManifestKind, ParsedManifest};

/// How many `${a}` → `${b}` **hops** a property chain may take before it is given
/// up on, which also bounds a property that (illegally) refers to itself.
///
/// A hop is a step from one property to the next, so the longest chain that still
/// resolves is `MAX_PROPERTY_HOPS + 1` properties long: eight hops from `${p0}`
/// reach `p8`, and `p8` is read. [`terminal`] loops one more time than this number
/// for exactly that reason — the first read is not a hop.
const MAX_PROPERTY_HOPS: usize = 8;

type Node<'a> = roxmltree::Node<'a, 'a>;

/// Parses `pom.xml`.
pub struct PomXmlParser;

/// A version literal and where it is written, before it is known whether the
/// dependency that uses it may rewrite it.
pub(super) struct Located {
    pub(super) value: String,
    pub(super) span: Option<Range<usize>>,
}

/// Where one dependency's version comes from.
enum Source {
    /// Stated on the dependency itself.
    Literal(Located),
    /// Deferred to a `<properties>` entry, named here by the property the chain
    /// ends at — the one whose line a rewrite would have to touch.
    Property(String),
    /// Not knowable from this file alone: absent, a built-in property, a composed
    /// value, or a property this POM does not declare.
    Unknown,
}

/// One half of a `groupId:artifactId` coordinate: the text to report it under, and
/// whether that text is the resolved value or the literal this file could not
/// resolve.
struct Half {
    text: String,
    resolved: bool,
}

/// One `<dependency>`, read but not yet resolved.
struct Declared {
    name: String,
    version: Source,
    source: PackageSource,
    kind: DependencyKind,
}

impl Parser for PomXmlParser {
    fn parse(&self, content: &str) -> Result<ParsedManifest, ParseError> {
        let doc = roxmltree::Document::parse(content)
            .map_err(|e| ParseError::Structural(e.to_string()))?;
        let starts = line_starts(content);
        let project = doc.root_element();

        let properties = read_properties(project);
        let declared = read_dependencies(project, &properties);

        // A property used by exactly one thing in this document is that
        // dependency's own line to fix; one anything else also reads belongs to
        // none of them — see `count_property_refs`.
        let mut uses: HashMap<String, usize> = HashMap::new();
        count_property_refs(project, &properties, &mut uses);

        let items = declared
            .iter()
            .map(|entry| {
                // The version this entry reports, and whether the line it is written
                // on belongs to this entry alone. A `<properties>` value several
                // dependencies read is nobody's line to rewrite; a literal beside the
                // dependency is its own. Read for every entry, including one whose
                // coordinate did not resolve: a version stated in this file is
                // reported whether or not anything can be fetched under the name
                // beside it, because it *is* the version, and reporting nothing there
                // would then be explained by a `<parent>` that has nothing to do
                // with it.
                let (located, sole) = match &entry.version {
                    Source::Literal(version) => (Some(version), true),
                    Source::Property(name) => (
                        Some(&properties[name.as_str()]),
                        uses.get(name.as_str()).copied() == Some(1),
                    ),
                    Source::Unknown => (None, false),
                };
                let Some(located) = located else {
                    return unresolved(entry);
                };
                if sole {
                    item(entry, located, &starts)
                } else {
                    inherited(entry, &located.value)
                }
            })
            .collect();

        let conditional = profile_gaps(project, &properties);
        let plugins = plugin_gaps(project, &properties);
        let mut parsed = ParsedManifest::new(ManifestKind::PomXml, items);
        // Gaps may be printed grouped: a few by name, the rest as a count, and no reason.
        // These name every one, which is what acknowledging them takes.
        parsed.notices = listed(
            &conditional,
            "these dependencies are declared inside <profiles>, which apply to some builds only, \
             and they are not checked",
        )
        .into_iter()
        .chain(managed_notice(project))
        .chain(listed(
            &plugins,
            "these are Maven plugins, and plugins are not checked",
        ))
        .chain(unnameable_notice(&declared))
        .collect();
        parsed.gaps = conditional;
        parsed.gaps.extend(plugins);
        Ok(parsed)
    }
}

/// The Maven built-ins this file can answer from its own text, by the `<project>`
/// element each one reads.
///
/// `${project.groupId}` and `${project.version}` are the project's own coordinate
/// and version, which [`own_field`] reads the way Maven does: from `<project>`, or
/// else from the `<parent>` it inherits them from. Both are written in this file,
/// so resolving them needs no IO.
const BUILT_INS: [(&str, &str); 2] = [
    ("project.groupId", "groupId"),
    ("project.version", "version"),
];

/// Read `<properties>` into property name → stated value, together with the
/// [`BUILT_INS`] this file states.
///
/// The value is kept exactly as written, `${…}` and all: whether it is a literal or
/// another reference is [`terminal`]'s question, not this one's.
///
/// A built-in carries **no span**. Its value is written on the project's own
/// `<version>` (or `<groupId>`) line, which is the project's identity and not any
/// dependency's line to rewrite: `fix` bumping a sibling module declared as
/// `${project.version}` must not renumber the module doing the depending. A
/// `<properties>` entry spelled like a built-in is overridden by it, as Maven's own
/// `project.*` prefix reads the model rather than the property table.
fn read_properties<'a>(project: roxmltree::Node<'a, 'a>) -> HashMap<String, Located> {
    let mut out = HashMap::new();
    if let Some(table) = child(project, "properties") {
        for entry in table.children().filter(roxmltree::Node::is_element) {
            if let Some(located) = text_of(entry) {
                out.insert(entry.tag_name().name().to_owned(), located);
            }
        }
    }
    for (name, tag) in BUILT_INS {
        if let Some(located) = own_field(project, tag) {
            out.insert(
                name.to_owned(),
                Located {
                    value: located.value,
                    span: None,
                },
            );
        }
    }
    out
}

/// The project's own `<tag>` — `groupId` or `version` — as written, `${…}` and all:
/// stated under `<project>`, or else inherited from its `<parent>`.
///
/// Maven's inheritance rule for exactly these two fields: a module that omits them
/// takes its parent's, and the parent element states them right here in this file.
/// It is the one source for both readers of a POM's identity — this parser, when it
/// resolves `${project.groupId}` for a sibling module, and
/// [`project`](super::project), when it names the module itself — so a module and a
/// dependency on it spell the same coordinate.
pub(super) fn own_field(project: roxmltree::Node<'_, '_>, tag: &str) -> Option<Located> {
    child(project, tag).and_then(text_of).or_else(|| {
        child(project, "parent")
            .and_then(|parent| child(parent, tag))
            .and_then(text_of)
    })
}

/// Read the `<dependencies>` directly under `<project>`, in source order.
///
/// Only that one: `<dependencyManagement>` states versions for dependencies
/// declared elsewhere, `<build><plugins>` describes the build rather than the
/// artifact, and `<profiles>` applies conditionally. None of the three is a
/// dependency of this project as written, and none is skipped in silence: see
/// [`profile_gaps`], [`managed_notice`] and [`plugin_gaps`].
fn read_dependencies<'a>(
    project: roxmltree::Node<'a, 'a>,
    properties: &HashMap<String, Located>,
) -> Vec<Declared> {
    let mut out = Vec::new();
    let Some(list) = child(project, "dependencies") else {
        return out;
    };
    for node in list.children().filter(roxmltree::Node::is_element) {
        if node.tag_name().name() != "dependency" {
            continue;
        }
        // A `${…}` half is interpolated, since `${project.groupId}` aside, a group is
        // often a property. A half this file cannot resolve is reported under the
        // literal it states rather than dropped — see [`coordinate`].
        let group = coordinate(node, "groupId", properties);
        let artifact = coordinate(node, "artifactId", properties);
        // A `<dependency>` naming neither half states nothing at all: there is no
        // text to report it under, so there is nothing to report.
        if group.is_none() && artifact.is_none() {
            continue;
        }
        let known = group.as_ref().is_some_and(|half| half.resolved)
            && artifact.as_ref().is_some_and(|half| half.resolved);
        let name = format!(
            "{}:{}",
            group.map(|half| half.text).unwrap_or_default(),
            artifact.map(|half| half.text).unwrap_or_default(),
        );
        let scope = child(node, "scope")
            .and_then(text_of)
            .map(|located| located.value)
            .unwrap_or_default();
        out.push(Declared {
            name,
            // Read whatever the entry states, whether or not the coordinate beside it
            // resolved. The two are independent facts: forcing the version to
            // `Unknown` here discarded a `<version>2.0.13</version>` the reader can
            // see in their own file, and left its absence to be explained by
            // `<parent>` inheritance that was never involved.
            version: version_source(node, properties),
            // A `system` dependency is a jar at a path on this machine, not
            // something a registry has ever heard of. A coordinate this file cannot
            // state is not a name any registry could answer for either — a different
            // fact, and one with its own token, because `Local` would claim the
            // package has no registry rather than that this file could not say which
            // package it is.
            source: match (scope.as_str(), known) {
                ("system", _) => PackageSource::Local,
                (_, false) => PackageSource::Unidentified,
                _ => PackageSource::Registry,
            },
            kind: dependency_kind(node, &scope),
        });
    }
    out
}

/// Which section a `<dependency>` belongs to, read from `<scope>` and
/// `<optional>` rather than guessed.
///
/// `test` is the only scope that names a section [`DependencyKind`] has: `provided`
/// and `runtime` both describe a runtime dependency whose *provider* differs, which
/// is not the distinction this records.
fn dependency_kind(node: roxmltree::Node<'_, '_>, scope: &str) -> DependencyKind {
    if scope == "test" {
        return DependencyKind::Dev;
    }
    let optional = child(node, "optional")
        .and_then(text_of)
        .is_some_and(|located| located.value == "true");
    if optional {
        DependencyKind::Optional
    } else {
        DependencyKind::Normal
    }
}

/// Where a `<dependency>`'s version comes from, as far as this file can say.
fn version_source(node: roxmltree::Node<'_, '_>, properties: &HashMap<String, Located>) -> Source {
    // No `<version>` at all: supplied by `<dependencyManagement>` or a `<parent>`,
    // neither of which is read here.
    let Some(located) = child(node, "version").and_then(text_of) else {
        return Source::Unknown;
    };
    let Some(reference) = interpolation(&located.value) else {
        // A composed value (`1.${minor}`) states no version this file can rewrite.
        return if located.value.contains('$') {
            Source::Unknown
        } else {
            Source::Literal(located)
        };
    };
    match terminal(reference, properties) {
        Some(name) => Source::Property(name.to_owned()),
        None => Source::Unknown,
    }
}

/// The name of the property a `${…}` chain ends at — the one that states a literal.
///
/// `None` when the chain leaves this file, states nothing, or does not terminate.
fn terminal<'a>(start: &str, properties: &'a HashMap<String, Located>) -> Option<&'a str> {
    let mut name = start;
    // Inclusive: `MAX_PROPERTY_HOPS` hops means one more property read than hops
    // taken, since arriving at the first property costs no hop.
    for _ in 0..=MAX_PROPERTY_HOPS {
        let (key, located) = properties.get_key_value(name)?;
        match interpolation(&located.value) {
            Some(next) => name = next,
            None if located.value.contains('$') => return None,
            None => return Some(key.as_str()),
        }
    }
    None
}

/// The inner name of a value that is *entirely* one `${…}` reference.
fn interpolation(value: &str) -> Option<&str> {
    let inner = value.strip_prefix("${")?.strip_suffix('}')?;
    if inner.is_empty() || inner.contains(['$', '{', '}']) {
        return None;
    }
    Some(inner)
}

/// One half of a coordinate, with `${…}` resolved against `properties` where it can
/// be — and reported as written where it cannot.
///
/// `None` only when the element is absent or states nothing. An *unresolvable* half
/// (`${project.groupId}` in a POM that states a group nowhere, or a property
/// declared in a parent POM) still yields the literal text, because dropping the
/// dependency would report a POM as depending on fewer things than it declares —
/// the silent omission this parser exists to avoid, and an asymmetry with
/// `<version>`, which is reported unresolved rather than deleted.
fn coordinate(
    node: roxmltree::Node<'_, '_>,
    tag: &str,
    properties: &HashMap<String, Located>,
) -> Option<Half> {
    let located = child(node, tag).and_then(text_of)?;
    let resolved = match interpolation(&located.value) {
        Some(reference) => terminal(reference, properties)
            .map(|name| properties[name].value.clone())
            .map(|text| Half {
                text,
                resolved: true,
            }),
        None if located.value.contains('$') => None,
        None => Some(Half {
            text: located.value.clone(),
            resolved: true,
        }),
    };
    Some(resolved.unwrap_or(Half {
        text: located.value,
        resolved: false,
    }))
}

/// Count every `${…}` reference in the document, by the property its chain ends at.
///
/// The whole document, because sole ownership of a `<properties>` line is a fact
/// about that line and not about `<dependencies>`. A POM that states
/// `<lib.version>32.1.3-jre</lib.version>` and reads it from both the top-level
/// `guava` and a `<profiles>`-only `guava-gwt` has one line and two readers;
/// counting only the top-level list makes `guava` the sole reader, so `fix`
/// rewrites the `<properties>` line and silently moves `guava-gwt` with it — a
/// different artifact, never fetched, never validated, never named in the fix
/// record. `<dependencyManagement>` and a `<plugin>`'s `<version>` are the same
/// story. This is the `count_version_refs` rule of
/// [`gradle_catalog`](super::gradle_catalog), applied to the same defect.
///
/// A `<properties>` value that is *entirely* one `${…}` is a link in a chain
/// rather than a reader of it, and is skipped: the reference is counted against
/// the property the chain ends at when whoever started the chain is counted.
/// A composed value (`${core.version}-jre`) **is** a reader, and is counted.
fn count_property_refs(
    project: roxmltree::Node<'_, '_>,
    properties: &HashMap<String, Located>,
    uses: &mut HashMap<String, usize>,
) {
    let table = child(project, "properties");
    for node in project.descendants().filter(roxmltree::Node::is_text) {
        let Some(text) = node.text() else { continue };
        // A top-level `<properties>` entry's own value: a pure `${…}` is a chain
        // link, not a use of the property it names.
        let chain_link = table
            .is_some_and(|table| node.parent().and_then(|entry| entry.parent()) == Some(table))
            && interpolation(text.trim()).is_some();
        if chain_link {
            continue;
        }
        for reference in references(text) {
            if let Some(name) = terminal(reference, properties) {
                *uses.entry(name.to_owned()).or_default() += 1;
            }
        }
    }
}

/// Every `${…}` reference in a string, in order, by the name each names.
///
/// A version may compose one (`1.${minor}`) and a plugin configuration may hold
/// several, so this scans rather than matching the whole value the way
/// [`interpolation`] does.
fn references(value: &str) -> impl Iterator<Item = &str> {
    let mut rest = value;
    std::iter::from_fn(move || {
        loop {
            let start = rest.find("${")?;
            let after = &rest[start + 2..];
            let Some(end) = after.find('}') else {
                rest = "";
                return None;
            };
            let inner = &after[..end];
            rest = &after[end + 1..];
            if !inner.is_empty() && !inner.contains(['$', '{']) {
                return Some(inner);
            }
        }
    })
}

/// One gap per dependency declared inside a `<profile>`.
///
/// A profile applies on a condition this file does not settle (a JDK version, a property,
/// an operating system), so listing its dependencies would state as fact what holds only
/// sometimes. One gap for each, so that accepting one does not accept the next. A
/// `<dependencyManagement>` in a profile installs nothing, as outside of one.
fn profile_gaps(project: Node<'_>, properties: &HashMap<String, Located>) -> Vec<Gap> {
    profiles(project)
        .filter_map(|profile| child(profile, "dependencies"))
        .flat_map(|list| elements(list, "dependency"))
        .map(|node| {
            unchecked(
                node,
                properties,
                "",
                "is declared inside a <profile>, which applies to some builds only, so it is \
                 not checked",
            )
        })
        .collect()
}

/// One gap per plugin, in the `<build>` or `<reporting>` of the project or of a profile.
///
/// The rule Gradle's `[plugins]` have: a plugin runs in the build, and nothing here looks
/// it up. `<pluginManagement>` only configures plugins that are declared elsewhere.
fn plugin_gaps(project: Node<'_>, properties: &HashMap<String, Located>) -> Vec<Gap> {
    std::iter::once(project)
        .chain(profiles(project))
        .flat_map(|scope| [child(scope, "build"), child(scope, "reporting")])
        .flatten()
        .filter_map(|section| child(section, "plugins"))
        .flat_map(|list| elements(list, "plugin"))
        .map(|node| {
            unchecked(
                node,
                properties,
                // What Maven takes for a plugin that names no group.
                "org.apache.maven.plugins",
                "is a Maven plugin, and neither plugins nor what they depend on are checked",
            )
        })
        .collect()
}

/// The gap for a dependency or plugin that is recorded and not checked. `group` is the
/// `<groupId>` it has when it names none.
fn unchecked(node: Node<'_>, properties: &HashMap<String, Located>, group: &str, why: &str) -> Gap {
    let half = |tag| coordinate(node, tag, properties).map(|half| half.text);
    let name = format!(
        "{}:{}",
        half("groupId").unwrap_or_else(|| group.to_owned()),
        half("artifactId").unwrap_or_default(),
    );
    let version = match version_source(node, properties) {
        Source::Literal(version) => Some(version.value),
        Source::Property(property) => Some(properties[property.as_str()].value.clone()),
        Source::Unknown => None,
    };
    Gap::new(GapKind::UnidentifiedSource, "", why).for_package(name, version)
}

/// `lead`, then the packages `gaps` are about. `None` when there are none.
fn listed(gaps: &[Gap], lead: &str) -> Option<String> {
    let mut names: Vec<&str> = gaps
        .iter()
        .filter_map(|gap| Some(gap.package.as_ref()?.name.as_str()))
        .collect();
    names.sort_unstable();
    names.dedup();
    (!names.is_empty()).then(|| format!("{lead}: {}", names.join(", ")))
}

/// Each `<profile>` of the project.
fn profiles<'a>(project: Node<'a>) -> impl Iterator<Item = Node<'a>> {
    child(project, "profiles")
        .into_iter()
        .flat_map(|list| elements(list, "profile"))
}

/// Say that a `<dependencyManagement>` block was seen and its entries were not
/// listed.
///
/// `<dependencyManagement>` states versions for
/// dependencies declared elsewhere — in this file's own `<dependencies>`, or in
/// a child module — and declares none itself. An aggregator or BOM-style POM
/// keeps all of its versions there and nothing under `<project><dependencies>`,
/// so it would otherwise list as `(0 dependencies)` with nothing said.
fn managed_notice(project: roxmltree::Node<'_, '_>) -> Option<String> {
    let entries = child(project, "dependencyManagement")
        .and_then(|managed| child(managed, "dependencies"))?;
    let count = elements(entries, "dependency").count();
    if count == 0 {
        return None;
    }
    Some(format!(
        "{count} {} stated in <dependencyManagement> {} not listed: it states versions for dependencies declared elsewhere, and declares none of its own",
        if count == 1 { "version" } else { "versions" },
        if count == 1 { "is" } else { "are" },
    ))
}

/// The direct child elements of `node` named `tag`.
fn elements<'a>(node: Node<'a>, tag: &'static str) -> impl Iterator<Item = Node<'a>> {
    node.children()
        .filter(move |child| child.is_element() && child.tag_name().name() == tag)
}

/// Say that some entries name a coordinate this file cannot state, so nothing was
/// fetched for them however clearly they state a version.
///
/// An entry
/// that reports no status reads as an oversight unless the run says why. It is kept
/// apart from the check's own "this version comes from a `<parent>`" notice because
/// the two are different failures — here the *name* went unread, and the version may
/// be stated right there in the file, so borrowing the version story would tell the
/// reader two false things at once and point them at a parent POM that does not
/// exist.
fn unnameable_notice(declared: &[Declared]) -> Option<String> {
    let mut names: Vec<&str> = declared
        .iter()
        .filter(|entry| entry.source == PackageSource::Unidentified)
        .map(|entry| entry.name.as_str())
        .collect();
    names.sort_unstable();
    names.dedup();
    if names.is_empty() {
        return None;
    }
    let (subject, verb) = if names.len() == 1 {
        ("dependency names a coordinate", "does")
    } else {
        ("dependencies name coordinates", "do")
    };
    Some(format!(
        "{} {subject} this file {verb} not state — a `${{project.*}}` built-in, a \
         `<groupId>` left to a `<parent>`, or a property declared elsewhere — so \
         nothing was fetched for {}: {}",
        names.len(),
        if names.len() == 1 { "it" } else { "them" },
        names.join(", ")
    ))
}

/// The first direct child element named `tag`.
fn child<'a>(node: roxmltree::Node<'a, 'a>, tag: &str) -> Option<roxmltree::Node<'a, 'a>> {
    node.children()
        .find(|child| child.is_element() && child.tag_name().name() == tag)
}

/// An element's text content and the byte span of the text itself, trimmed of the
/// whitespace a pretty-printed POM puts around it.
///
/// **Every** text node is concatenated, because that is the value Maven reads.
/// `<version>1.0<!--patched--\>.0</version>` is one version, `1.0.0`, split in two
/// by a comment; taking only the first node would report `1.0` — a version the file
/// never states, then dutifully fetched and evaluated against. The span is the
/// separate question, and it is dropped wherever the source bytes and the value
/// cannot be the same bytes: a character reference (`1.0&#46;0`), a `CDATA`
/// section, or text interrupted like this. An empty element yields nothing: it
/// states no value, which is not the same as stating one this parser resolved.
///
/// A joined value with whitespace inside it yields nothing either. Only the ends of
/// the join are trimmed, so a value broken over lines around a comment keeps the
/// indentation between its halves — and that is neither a version this file states
/// nor one Maven would accept.
///
/// [`project`](super::project)'s POM reader shares this, rather than reading
/// `Node::text` itself: two readers of one element that disagree about what its text
/// *is* make a POM's own `<version>` and a dependency's `<version>` two different
/// rules, and `1.0<!-- c -->.0` then reads as `1.0.0` in one place and `1.0` in the
/// other.
pub(super) fn text_of(node: roxmltree::Node<'_, '_>) -> Option<Located> {
    let mut texts = node.children().filter(roxmltree::Node::is_text);
    let first = texts.next()?;
    let raw = first.text()?;
    let mut joined = raw.to_owned();
    let mut single = true;
    for rest in texts {
        single = false;
        joined.push_str(rest.text().unwrap_or_default());
    }
    let value = joined.trim();
    if value.is_empty() {
        return None;
    }
    // Concatenating across a comment splices whatever a pretty-printer put around
    // it into the middle of the value: a `<version>` broken over three lines joins
    // to `1.0\n        \n        .0`, which is no version anyone wrote and which
    // Maven itself would reject. Trimming the ends does not reach it, and stitching
    // the halves together would state a version the file does not. Refusing leaves
    // the dependency unresolved, which is what it is.
    if !single && value.chars().any(char::is_whitespace) {
        return None;
    }
    let range = first.range();
    let faithful = single && range.len() == raw.len();
    let start = range.start + (raw.len() - raw.trim_start().len());
    let len = value.len();
    Some(Located {
        value: value.to_owned(),
        span: faithful.then(|| start..start + len),
    })
}

/// An item pointing at the version literal that governs it, wherever in this file
/// that literal is written.
fn item(entry: &Declared, version: &Located, starts: &[usize]) -> Item {
    let Some(span) = &version.span else {
        return inherited(entry, &version.value);
    };
    let (line, col_start) = offset_to_line_col(starts, span.start);
    Item {
        name: entry.name.clone(),
        version_constraint: version.value.clone(),
        source: entry.source,
        version_line: line,
        version_col_start: col_start,
        version_col_end: col_start + span.len(),
        registry: None,
        alias: None,
        locked_version: None,
        kind: entry.kind,
    }
}

/// An item whose version is known but whose line is not this dependency's to
/// rewrite — a `<properties>` entry several dependencies share.
///
/// The entry's own source survives when it says something
/// [`Inherited`](PackageSource::Inherited) would contradict: a `<scope>system</scope>`
/// jar is [`Local`](PackageSource::Local) — there is no registry that has heard of
/// it — whether or not its version happened to need reconstructing. Only a registry
/// entry becomes `Inherited`, which is the case the variant describes.
fn inherited(entry: &Declared, version: &str) -> Item {
    Item {
        name: entry.name.clone(),
        version_constraint: version.to_owned(),
        source: match entry.source {
            PackageSource::Registry => PackageSource::Inherited,
            other => other,
        },
        version_line: 0,
        version_col_start: 0,
        version_col_end: 0,
        registry: None,
        alias: None,
        locked_version: None,
        kind: entry.kind,
    }
}

/// An item this file states no version for: it is reported, and nothing is claimed
/// about it.
fn unresolved(entry: &Declared) -> Item {
    inherited(entry, "")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(content: &str) -> ParsedManifest {
        PomXmlParser.parse(content).unwrap()
    }

    fn sliced<'a>(content: &'a str, item: &Item) -> &'a str {
        let line = content.lines().nth(item.version_line).unwrap();
        &line[item.version_col_start..item.version_col_end]
    }

    fn find<'a>(manifest: &'a ParsedManifest, name: &str) -> &'a Item {
        manifest
            .items
            .iter()
            .find(|item| item.name == name)
            .unwrap_or_else(|| panic!("no item {name}"))
    }

    /// Each gap's package and version, all of them about a package nothing looked up.
    fn gaps(manifest: &ParsedManifest) -> Vec<String> {
        manifest
            .gaps
            .iter()
            .map(|gap| {
                assert_eq!(gap.kind, GapKind::UnidentifiedSource);
                let package = gap.package.as_ref().expect("a package");
                let version = package.version.as_deref().unwrap_or("-");
                format!("{} {version}", package.name)
            })
            .collect()
    }

    fn pom(body: &str) -> String {
        format!(
            "<project xmlns=\"http://maven.apache.org/POM/4.0.0\">\n\
             {body}</project>\n"
        )
    }

    #[test]
    fn parses_literal_versions_with_positions() {
        let content = pom("  <dependencies>\n\
             \x20   <dependency>\n\
             \x20     <groupId>com.google.guava</groupId>\n\
             \x20     <artifactId>guava</artifactId>\n\
             \x20     <version>32.1.3-jre</version>\n\
             \x20   </dependency>\n\
             \x20 </dependencies>\n");
        let m = parse(&content);
        assert_eq!(m.kind, ManifestKind::PomXml);
        let guava = find(&m, "com.google.guava:guava");
        assert_eq!(guava.version_constraint, "32.1.3-jre");
        assert_eq!(sliced(&content, guava), "32.1.3-jre");
        assert_eq!(guava.source, PackageSource::Registry);
        assert!(guava.is_rewritable());
    }

    /// A property used once carries the `<properties>` line that governs it, so
    /// `fix` rewrites where the version is actually written.
    #[test]
    fn a_property_used_once_carries_the_line_that_states_it() {
        let content = pom("  <properties>\n\
             \x20   <okhttp.version>4.12.0</okhttp.version>\n\
             \x20 </properties>\n\
             \x20 <dependencies>\n\
             \x20   <dependency>\n\
             \x20     <groupId>com.squareup.okhttp3</groupId>\n\
             \x20     <artifactId>okhttp</artifactId>\n\
             \x20     <version>${okhttp.version}</version>\n\
             \x20   </dependency>\n\
             \x20 </dependencies>\n");
        let m = parse(&content);
        let okhttp = find(&m, "com.squareup.okhttp3:okhttp");
        assert_eq!(okhttp.version_constraint, "4.12.0");
        assert_eq!(sliced(&content, okhttp), "4.12.0");
        assert!(okhttp.is_rewritable());
    }

    /// One line cannot be rewritten to two different versions, so a shared property
    /// is resolved and checked but never written to.
    #[test]
    fn a_shared_property_is_resolved_but_never_rewritten() {
        let content = pom("  <properties>\n\
             \x20   <jackson.version>2.17.0</jackson.version>\n\
             \x20 </properties>\n\
             \x20 <dependencies>\n\
             \x20   <dependency>\n\
             \x20     <groupId>com.fasterxml.jackson.core</groupId>\n\
             \x20     <artifactId>jackson-core</artifactId>\n\
             \x20     <version>${jackson.version}</version>\n\
             \x20   </dependency>\n\
             \x20   <dependency>\n\
             \x20     <groupId>com.fasterxml.jackson.core</groupId>\n\
             \x20     <artifactId>jackson-databind</artifactId>\n\
             \x20     <version>${jackson.version}</version>\n\
             \x20   </dependency>\n\
             \x20 </dependencies>\n");
        let m = parse(&content);
        for artifact in ["jackson-core", "jackson-databind"] {
            let item = find(&m, &format!("com.fasterxml.jackson.core:{artifact}"));
            assert_eq!(item.version_constraint, "2.17.0", "{artifact}");
            assert_eq!(item.source, PackageSource::Inherited, "{artifact}");
            assert!(item.is_checkable(), "{artifact}");
            assert!(!item.is_rewritable(), "{artifact}");
        }
    }

    /// The required behaviour: a version this file cannot resolve is reported with
    /// no constraint rather than dropped, so the dependency list is never quietly
    /// short.
    #[test]
    fn an_unresolvable_version_is_reported_without_a_constraint() {
        let content = pom("  <parent>\n\
             \x20   <groupId>org.springframework.boot</groupId>\n\
             \x20   <artifactId>spring-boot-starter-parent</artifactId>\n\
             \x20   <version>3.2.5</version>\n\
             \x20 </parent>\n\
             \x20 <dependencies>\n\
             \x20   <dependency>\n\
             \x20     <groupId>org.springframework.boot</groupId>\n\
             \x20     <artifactId>spring-boot-starter-web</artifactId>\n\
             \x20   </dependency>\n\
             \x20   <dependency>\n\
             \x20     <groupId>org.example</groupId>\n\
             \x20     <artifactId>sibling</artifactId>\n\
             \x20     <version>${project.version}</version>\n\
             \x20   </dependency>\n\
             \x20   <dependency>\n\
             \x20     <groupId>org.example</groupId>\n\
             \x20     <artifactId>composed</artifactId>\n\
             \x20     <version>1.${minor}</version>\n\
             \x20   </dependency>\n\
             \x20 </dependencies>\n");
        let m = parse(&content);
        // The `<parent>` is not a dependency, and its version is not a managed
        // version for anything it does not state one for.
        let names: Vec<&str> = m.items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "org.springframework.boot:spring-boot-starter-web",
                "org.example:sibling",
                "org.example:composed",
            ]
        );
        // `${project.version}` is the project's own, which it inherits from the
        // `<parent>` this file states — read, checkable, and never written to.
        let sibling = find(&m, "org.example:sibling");
        assert_eq!(sibling.version_constraint, "3.2.5");
        assert_eq!(sibling.source, PackageSource::Inherited);
        assert!(sibling.is_checkable());
        assert!(!sibling.has_position());
        for item in m.items.iter().filter(|item| item.name != sibling.name) {
            assert!(item.version_constraint.is_empty(), "{item:?}");
            assert_eq!(item.source, PackageSource::Inherited, "{item:?}");
            assert!(!item.is_checkable(), "{item:?}");
            assert!(!item.has_position(), "{item:?}");
        }
    }

    /// Versions stated for dependencies declared elsewhere, for the build, or under
    /// a condition are not this project's dependencies.
    #[test]
    fn only_the_projects_own_dependencies_are_read() {
        let content = pom("  <dependencyManagement>\n\
             \x20   <dependencies>\n\
             \x20     <dependency>\n\
             \x20       <groupId>managed</groupId>\n\
             \x20       <artifactId>managed</artifactId>\n\
             \x20       <version>1.0.0</version>\n\
             \x20     </dependency>\n\
             \x20   </dependencies>\n\
             \x20 </dependencyManagement>\n\
             \x20 <build>\n\
             \x20   <plugins>\n\
             \x20     <plugin>\n\
             \x20       <dependencies>\n\
             \x20         <dependency>\n\
             \x20           <groupId>plugin</groupId>\n\
             \x20           <artifactId>plugin</artifactId>\n\
             \x20           <version>2.0.0</version>\n\
             \x20         </dependency>\n\
             \x20       </dependencies>\n\
             \x20     </plugin>\n\
             \x20   </plugins>\n\
             \x20 </build>\n\
             \x20 <dependencies>\n\
             \x20   <dependency>\n\
             \x20     <groupId>real</groupId>\n\
             \x20     <artifactId>real</artifactId>\n\
             \x20     <version>3.0.0</version>\n\
             \x20   </dependency>\n\
             \x20 </dependencies>\n");
        let m = parse(&content);
        let names: Vec<&str> = m.items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, vec!["real:real"]);
        assert_eq!(
            m.notices.len(),
            2,
            "each skipped element is announced: {:?}",
            m.notices
        );
        // The plugin's gap stands for what it depends on.
        assert_eq!(gaps(&m), ["org.apache.maven.plugins: -"]);
    }

    /// `<scope>` and `<optional>` are stated in the manifest, so they are read
    /// rather than guessed at from a file name.
    #[test]
    fn scope_and_optional_name_the_section() {
        let content = pom("  <dependencies>\n\
             \x20   <dependency>\n\
             \x20     <groupId>org.junit.jupiter</groupId>\n\
             \x20     <artifactId>junit-jupiter</artifactId>\n\
             \x20     <version>5.10.2</version>\n\
             \x20     <scope>test</scope>\n\
             \x20   </dependency>\n\
             \x20   <dependency>\n\
             \x20     <groupId>org.example</groupId>\n\
             \x20     <artifactId>extra</artifactId>\n\
             \x20     <version>1.0.0</version>\n\
             \x20     <optional>true</optional>\n\
             \x20   </dependency>\n\
             \x20   <dependency>\n\
             \x20     <groupId>org.example</groupId>\n\
             \x20     <artifactId>vendored</artifactId>\n\
             \x20     <version>1.0.0</version>\n\
             \x20     <scope>system</scope>\n\
             \x20     <systemPath>/opt/vendored.jar</systemPath>\n\
             \x20   </dependency>\n\
             \x20 </dependencies>\n");
        let m = parse(&content);
        assert_eq!(
            find(&m, "org.junit.jupiter:junit-jupiter").kind,
            DependencyKind::Dev
        );
        assert_eq!(find(&m, "org.example:extra").kind, DependencyKind::Optional);

        let vendored = find(&m, "org.example:vendored");
        assert_eq!(vendored.source, PackageSource::Local);
        assert!(!vendored.is_checkable(), "a system jar has no registry");
    }

    /// A property may name another; the span that governs is the one that finally
    /// states a literal.
    #[test]
    fn a_property_chain_resolves_to_the_line_that_states_a_literal() {
        let content = pom("  <properties>\n\
             \x20   <alias>real.version</alias>\n\
             \x20   <real.version>9.9.9</real.version>\n\
             \x20 </properties>\n\
             \x20 <dependencies>\n\
             \x20   <dependency>\n\
             \x20     <groupId>g</groupId>\n\
             \x20     <artifactId>a</artifactId>\n\
             \x20     <version>${alias}</version>\n\
             \x20   </dependency>\n\
             \x20 </dependencies>\n");
        // `<alias>` states a literal of its own, so it is the terminal property.
        let m = parse(&content);
        assert_eq!(find(&m, "g:a").version_constraint, "real.version");

        let chained = content.replace(
            "<alias>real.version</alias>",
            "<alias>${real.version}</alias>",
        );
        let m = parse(&chained);
        let item = find(&m, "g:a");
        assert_eq!(item.version_constraint, "9.9.9");
        assert_eq!(sliced(&chained, item), "9.9.9");
    }

    /// A cycle must terminate rather than spin, and states no version.
    #[test]
    fn a_property_cycle_resolves_to_nothing() {
        let content = pom("  <properties>\n\
             \x20   <a>${b}</a>\n\
             \x20   <b>${a}</b>\n\
             \x20 </properties>\n\
             \x20 <dependencies>\n\
             \x20   <dependency>\n\
             \x20     <groupId>g</groupId>\n\
             \x20     <artifactId>a</artifactId>\n\
             \x20     <version>${a}</version>\n\
             \x20   </dependency>\n\
             \x20 </dependencies>\n");
        let m = parse(&content);
        assert_eq!(find(&m, "g:a").version_constraint, "");
    }

    /// A group stated as a property still names a package. One that is not
    /// resolvable names nothing that could be looked up — but the dependency is
    /// still declared, so it is reported under the literal it states rather than
    /// deleted from the manifest's own list.
    #[test]
    fn a_coordinate_may_be_stated_by_property() {
        let content = pom("  <properties>\n\
             \x20   <group>org.example</group>\n\
             \x20 </properties>\n\
             \x20 <dependencies>\n\
             \x20   <dependency>\n\
             \x20     <groupId>${group}</groupId>\n\
             \x20     <artifactId>named</artifactId>\n\
             \x20     <version>1.0.0</version>\n\
             \x20   </dependency>\n\
             \x20   <dependency>\n\
             \x20     <groupId>${project.groupId}</groupId>\n\
             \x20     <artifactId>unnameable</artifactId>\n\
             \x20     <version>1.0.0</version>\n\
             \x20   </dependency>\n\
             \x20 </dependencies>\n");
        let m = parse(&content);
        let names: Vec<&str> = m.items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(
            names,
            vec!["org.example:named", "${project.groupId}:unnameable"]
        );
    }

    /// `${project.groupId}` is *the* idiom for a sibling module in a multi-module
    /// build, and a POM using it for two of its three dependencies must not list as
    /// depending on one. Where the POM states a group in neither `<project>` nor
    /// `<parent>`, it is reported under the literal it states, as
    /// [`PackageSource::Unidentified`] — never fetched, because no registry has heard
    /// of a package by that name — rather than dropped in silence.
    #[test]
    fn a_group_this_file_cannot_resolve_is_reported_not_dropped() {
        let content = pom("  <dependencies>\n\
             \x20   <dependency>\n\
             \x20     <groupId>${project.groupId}</groupId>\n\
             \x20     <artifactId>app-core</artifactId>\n\
             \x20     <version>${project.version}</version>\n\
             \x20   </dependency>\n\
             \x20   <dependency>\n\
             \x20     <groupId>org.slf4j</groupId>\n\
             \x20     <artifactId>slf4j-api</artifactId>\n\
             \x20     <version>2.0.13</version>\n\
             \x20   </dependency>\n\
             \x20 </dependencies>\n");
        let m = parse(&content);
        assert_eq!(m.items.len(), 2, "both dependencies are declared");
        let sibling = find(&m, "${project.groupId}:app-core");
        // `${project.version}` is a built-in too, so this entry states no version
        // either — the coordinate and the version are unread independently.
        assert_eq!(sibling.version_constraint, "");
        assert_eq!(sibling.source, PackageSource::Unidentified);
        assert!(
            !sibling.is_checkable(),
            "no coordinate, so nothing to fetch"
        );
        assert!(!sibling.is_rewritable());
        assert_eq!(find(&m, "org.slf4j:slf4j-api").version_constraint, "2.0.13");
        assert_eq!(
            m.notices.len(),
            1,
            "the reader is told why one of the two reports nothing: {:?}",
            m.notices
        );
        assert!(
            m.notices[0].contains("${project.groupId}:app-core"),
            "{:?}",
            m.notices
        );
    }

    /// `${project.groupId}` and `${project.version}` are the project's own, and a
    /// POM states them — under `<project>`, or under the `<parent>` it inherits them
    /// from. Resolved, the sibling idiom names a real coordinate; the version is
    /// checked but never rewritten, because the line it is written on is the
    /// project's own `<version>`, and `fix` must not renumber the module.
    #[test]
    fn the_projects_own_group_and_version_resolve_from_this_file() {
        let sibling_dep = "  <dependencies>\n\
             \x20   <dependency>\n\
             \x20     <groupId>${project.groupId}</groupId>\n\
             \x20     <artifactId>app-core</artifactId>\n\
             \x20     <version>${project.version}</version>\n\
             \x20   </dependency>\n\
             \x20 </dependencies>\n";
        let stated = pom(&format!(
            "  <groupId>org.own</groupId>\n  <artifactId>app-web</artifactId>\n  \
             <version>2.1.0</version>\n{sibling_dep}"
        ));
        let inherited_from_parent = pom(&format!(
            "  <parent>\n    <groupId>org.own</groupId>\n    \
             <artifactId>app-parent</artifactId>\n    <version>2.1.0</version>\n  \
             </parent>\n  <artifactId>app-web</artifactId>\n{sibling_dep}"
        ));
        // The project's own fields win over its parent's, as Maven's do.
        let overriding = pom(&format!(
            "  <parent>\n    <groupId>org.parent</groupId>\n    \
             <artifactId>app-parent</artifactId>\n    <version>9.9.9</version>\n  \
             </parent>\n  <groupId>org.own</groupId>\n  \
             <artifactId>app-web</artifactId>\n  <version>2.1.0</version>\n{sibling_dep}"
        ));
        for content in [&stated, &inherited_from_parent, &overriding] {
            let m = parse(content);
            let core = find(&m, "org.own:app-core");
            assert_eq!(core.version_constraint, "2.1.0", "{content}");
            assert_eq!(core.source, PackageSource::Inherited, "{content}");
            assert!(core.is_checkable(), "{content}");
            assert!(!core.is_rewritable(), "{content}");
            assert!(m.notices.is_empty(), "{:?}", m.notices);
        }

        // A CI-friendly `${revision}` version chains through to the property that
        // states it, and is still never this dependency's line: the project's own
        // `<version>` reads it too.
        let revision = pom(&format!(
            "  <properties>\n    <revision>3.0.0</revision>\n  </properties>\n  \
             <groupId>org.own</groupId>\n  <artifactId>app-web</artifactId>\n  \
             <version>${{revision}}</version>\n{sibling_dep}"
        ));
        let m = parse(&revision);
        let core = find(&m, "org.own:app-core");
        assert_eq!(core.version_constraint, "3.0.0");
        assert!(!core.is_rewritable());
    }

    /// Maven's `project.*` prefix reads the model, not the property table, so a
    /// `<properties>` entry spelled like a built-in never shadows the project's own
    /// `<groupId>` or `<version>`.
    #[test]
    fn a_property_spelled_like_a_built_in_is_overridden_by_the_project() {
        let content = pom(
            "  <properties>\n    <project.groupId>org.shadow</project.groupId>\n    \
             <project.version>0.0.1</project.version>\n  </properties>\n  \
             <groupId>org.own</groupId>\n  <artifactId>app-web</artifactId>\n  \
             <version>2.1.0</version>\n  <dependencies>\n    <dependency>\n      \
             <groupId>${project.groupId}</groupId>\n      \
             <artifactId>app-core</artifactId>\n      \
             <version>${project.version}</version>\n    </dependency>\n  \
             </dependencies>\n",
        );
        let m = parse(&content);
        assert!(
            m.items
                .iter()
                .all(|item| item.name != "org.shadow:app-core"),
            "{:?}",
            m.items
        );
        let core = find(&m, "org.own:app-core");
        assert_eq!(core.version_constraint, "2.1.0");
        assert_eq!(core.source, PackageSource::Inherited);
        assert!(!core.is_rewritable());
    }

    /// A coordinate this file cannot state and a version it can are independent
    /// facts, and the standard multi-module idiom states both at once. Blanking the
    /// version because the name did not resolve dropped a `2.0.13` written in plain
    /// sight, and the check then explained its absence with `<parent>` inheritance
    /// that is not involved.
    #[test]
    fn an_unnameable_coordinate_still_reports_the_version_it_states() {
        let content = pom("  <dependencies>\n\
             \x20   <dependency>\n\
             \x20     <groupId>${project.groupId}</groupId>\n\
             \x20     <artifactId>app-core</artifactId>\n\
             \x20     <version>2.0.13</version>\n\
             \x20   </dependency>\n\
             \x20 </dependencies>\n");
        let m = parse(&content);
        let sibling = find(&m, "${project.groupId}:app-core");
        assert_eq!(
            sibling.version_constraint, "2.0.13",
            "the version is written in this file and is reported"
        );
        assert_eq!(sibling.source, PackageSource::Unidentified);
        assert!(
            !sibling.is_checkable(),
            "no registry has heard of a package named by an unresolved `${{…}}`"
        );
        assert!(!sibling.is_rewritable());
        assert_eq!(m.notices.len(), 1, "{:?}", m.notices);
        assert!(
            m.notices[0].contains("app-core") && m.notices[0].contains("coordinate"),
            "the unread coordinate is the story, not a version borrowed elsewhere: {:?}",
            m.notices
        );
    }

    /// A `<groupId>` this file never states is the same omission by a shorter
    /// route: the artifact is named, so the entry is reported under what there is —
    /// and so is the version beside it, which the file states outright.
    /// A `<dependency>` naming neither half states nothing at all and is skipped.
    #[test]
    fn a_missing_coordinate_half_is_still_reported_under_the_other() {
        let content = pom("  <dependencies>\n\
             \x20   <dependency>\n\
             \x20     <artifactId>orphan</artifactId>\n\
             \x20     <version>1.0.0</version>\n\
             \x20   </dependency>\n\
             \x20   <dependency>\n\
             \x20     <version>2.0.0</version>\n\
             \x20   </dependency>\n\
             \x20 </dependencies>\n");
        let m = parse(&content);
        let names: Vec<&str> = m.items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, vec![":orphan"]);
        assert_eq!(
            m.items[0].version_constraint, "1.0.0",
            "the version is stated here; only the coordinate is not"
        );
        assert_eq!(m.items[0].source, PackageSource::Unidentified);
        assert!(!m.items[0].is_checkable());
        assert!(!m.items[0].is_rewritable());
    }

    /// A `system` jar is a file on this machine whatever shape its version takes.
    /// Reconstructing the version — here around a comment — must not relabel the
    /// entry as one a registry could answer for: `Inherited` is checkable, and the
    /// run would go and ask crates of a jar no registry has ever published.
    #[test]
    fn a_system_scoped_jar_stays_local_when_its_version_is_reconstructed() {
        let content = pom("  <dependencies>\n\
             \x20   <dependency>\n\
             \x20     <groupId>g</groupId>\n\
             \x20     <artifactId>cmtsys</artifactId>\n\
             \x20     <version>1.0<!--x-->.0</version>\n\
             \x20     <scope>system</scope>\n\
             \x20   </dependency>\n\
             \x20 </dependencies>\n");
        let m = parse(&content);
        let item = find(&m, "g:cmtsys");
        assert_eq!(item.version_constraint, "1.0.0");
        assert_eq!(item.source, PackageSource::Local);
        assert!(!item.is_checkable(), "a system jar has no registry to ask");
    }

    /// The same trick spread over lines splices the pretty-printer's indentation
    /// into the middle of the version. `1.0\n        \n        .0` is no version
    /// anyone wrote; stating it as the constraint would send it to the registry as
    /// if it were.
    #[test]
    fn a_version_split_across_lines_states_no_version() {
        let content = pom("  <dependencies>\n\
             \x20   <dependency>\n\
             \x20     <groupId>g</groupId>\n\
             \x20     <artifactId>a</artifactId>\n\
             \x20     <version>\n\
             \x20       1.0\n\
             \x20       <!--x-->\n\
             \x20       .0\n\
             \x20     </version>\n\
             \x20   </dependency>\n\
             \x20 </dependencies>\n");
        let m = parse(&content);
        let item = find(&m, "g:a");
        assert_eq!(item.version_constraint, "");
        assert!(!item.is_checkable());
    }

    /// Whitespace around a version is formatting, not part of it, and the span has
    /// to exclude it or `fix` would rewrite the indentation too.
    #[test]
    fn a_span_excludes_the_whitespace_around_the_text() {
        let content = pom("  <dependencies>\n\
             \x20   <dependency>\n\
             \x20     <groupId>g</groupId>\n\
             \x20     <artifactId>a</artifactId>\n\
             \x20     <version>\n\
             \x20       1.2.3\n\
             \x20     </version>\n\
             \x20   </dependency>\n\
             \x20 </dependencies>\n");
        let m = parse(&content);
        let item = find(&m, "g:a");
        assert_eq!(item.version_constraint, "1.2.3");
        assert_eq!(sliced(&content, item), "1.2.3");
    }

    /// An `<exclusions>` block names packages that must **not** be pulled in. Its
    /// coordinates are nested, and reading only direct children is what keeps them
    /// from being mistaken for the dependency's own.
    #[test]
    fn an_exclusion_is_not_a_dependency() {
        let content = pom("  <dependencies>\n\
             \x20   <dependency>\n\
             \x20     <groupId>org.example</groupId>\n\
             \x20     <artifactId>app</artifactId>\n\
             \x20     <version>1.0.0</version>\n\
             \x20     <exclusions>\n\
             \x20       <exclusion>\n\
             \x20         <groupId>commons-logging</groupId>\n\
             \x20         <artifactId>commons-logging</artifactId>\n\
             \x20       </exclusion>\n\
             \x20     </exclusions>\n\
             \x20   </dependency>\n\
             \x20 </dependencies>\n");
        let m = parse(&content);
        let names: Vec<&str> = m.items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, vec!["org.example:app"]);
        assert_eq!(sliced(&content, &m.items[0]), "1.0.0");
    }

    #[test]
    fn malformed_xml_is_a_structural_error() {
        assert!(PomXmlParser.parse("<project><dependencies>").is_err());
    }

    #[test]
    fn a_pom_without_dependencies_yields_none() {
        let m = parse(&pom("  <artifactId>solo</artifactId>\n"));
        assert!(m.items.is_empty());
        assert!(m.notices.is_empty());
    }

    /// A comment splits the version into two text nodes. Reading only the first
    /// states `1.0` — a version this file never declares, which would then be
    /// fetched and evaluated as if it were the real constraint.
    #[test]
    fn a_version_interrupted_by_a_comment_is_read_whole() {
        let content = pom("  <dependencies>\n\
             \x20   <dependency>\n\
             \x20     <groupId>g</groupId>\n\
             \x20     <artifactId>a</artifactId>\n\
             \x20     <version>1.0<!--patched-->.0</version>\n\
             \x20   </dependency>\n\
             \x20 </dependencies>\n");
        let m = parse(&content);
        let item = find(&m, "g:a");
        assert_eq!(
            item.version_constraint, "1.0.0",
            "every text node is the value Maven reads"
        );
        assert!(
            !item.is_rewritable(),
            "the source bytes are not the value's bytes, so there is nothing to rewrite"
        );
    }

    /// The sibling cases: an escaped character and a `CDATA` section both state the
    /// whole version, and neither offers bytes a rewrite could replace.
    #[test]
    fn an_escaped_or_wrapped_version_is_read_whole_and_never_rewritten() {
        for spelling in ["1.0&#46;0", "<![CDATA[1.0.0]]>"] {
            let content = pom(&format!(
                "  <dependencies>\n\
                 \x20   <dependency>\n\
                 \x20     <groupId>g</groupId>\n\
                 \x20     <artifactId>a</artifactId>\n\
                 \x20     <version>{spelling}</version>\n\
                 \x20   </dependency>\n\
                 \x20 </dependencies>\n"
            ));
            let m = parse(&content);
            let item = find(&m, "g:a");
            assert_eq!(item.version_constraint, "1.0.0", "{spelling}");
            assert!(!item.is_rewritable(), "{spelling}");
        }
    }

    /// A property the top-level list reads once but a `<profiles>` block reads too
    /// has two readers, not one. Rewriting its line would move an artifact that was
    /// never fetched, never validated, and never named in the fix record.
    #[test]
    fn a_property_a_profile_also_reads_is_not_one_dependencys_to_rewrite() {
        let content = pom("  <properties>\n\
             \x20   <lib.version>32.1.3-jre</lib.version>\n\
             \x20 </properties>\n\
             \x20 <dependencies>\n\
             \x20   <dependency>\n\
             \x20     <groupId>com.google.guava</groupId>\n\
             \x20     <artifactId>guava</artifactId>\n\
             \x20     <version>${lib.version}</version>\n\
             \x20   </dependency>\n\
             \x20 </dependencies>\n\
             \x20 <profiles>\n\
             \x20   <profile>\n\
             \x20     <id>gwt</id>\n\
             \x20     <dependencies>\n\
             \x20       <dependency>\n\
             \x20         <groupId>com.google.guava</groupId>\n\
             \x20         <artifactId>guava-gwt</artifactId>\n\
             \x20         <version>${lib.version}</version>\n\
             \x20       </dependency>\n\
             \x20     </dependencies>\n\
             \x20   </profile>\n\
             \x20 </profiles>\n");
        let m = parse(&content);
        let guava = find(&m, "com.google.guava:guava");
        assert_eq!(guava.version_constraint, "32.1.3-jre");
        assert!(
            guava.is_checkable(),
            "the version is known and worth checking"
        );
        assert!(
            !guava.is_rewritable(),
            "the profile reads the same line, and would move with it"
        );
    }

    /// The same rule for the other two readers a POM has, so no single reader is
    /// privileged: `<dependencyManagement>` and a build plugin's own version.
    #[test]
    fn a_property_read_elsewhere_in_the_document_is_never_rewritable() {
        let elsewhere = [
            "  <dependencyManagement>\n\
             \x20   <dependencies>\n\
             \x20     <dependency>\n\
             \x20       <groupId>g</groupId>\n\
             \x20       <artifactId>managed</artifactId>\n\
             \x20       <version>${lib.version}</version>\n\
             \x20     </dependency>\n\
             \x20   </dependencies>\n\
             \x20 </dependencyManagement>\n",
            "  <build>\n\
             \x20   <plugins>\n\
             \x20     <plugin>\n\
             \x20       <groupId>g</groupId>\n\
             \x20       <artifactId>plug</artifactId>\n\
             \x20       <version>${lib.version}</version>\n\
             \x20     </plugin>\n\
             \x20   </plugins>\n\
             \x20 </build>\n",
        ];
        for other in elsewhere {
            let content = pom(&format!(
                "  <properties>\n\
                 \x20   <lib.version>1.2.3</lib.version>\n\
                 \x20 </properties>\n\
                 {other}\
                 \x20 <dependencies>\n\
                 \x20   <dependency>\n\
                 \x20     <groupId>g</groupId>\n\
                 \x20     <artifactId>a</artifactId>\n\
                 \x20     <version>${{lib.version}}</version>\n\
                 \x20   </dependency>\n\
                 \x20 </dependencies>\n"
            ));
            let m = parse(&content);
            let item = find(&m, "g:a");
            assert_eq!(item.version_constraint, "1.2.3", "{other}");
            assert!(!item.is_rewritable(), "{other}");
        }
    }

    /// A composed `<properties>` value reads the property it names, so the line it
    /// names is shared; a value that is *only* a reference is a link in a chain and
    /// is not itself a reader, or no chained property could ever be rewritten.
    #[test]
    fn a_chain_link_is_not_a_reader_but_a_composed_value_is() {
        let chained = pom("  <properties>\n\
             \x20   <alias>${real.version}</alias>\n\
             \x20   <real.version>9.9.9</real.version>\n\
             \x20 </properties>\n\
             \x20 <dependencies>\n\
             \x20   <dependency>\n\
             \x20     <groupId>g</groupId>\n\
             \x20     <artifactId>a</artifactId>\n\
             \x20     <version>${alias}</version>\n\
             \x20   </dependency>\n\
             \x20 </dependencies>\n");
        assert!(
            find(&parse(&chained), "g:a").is_rewritable(),
            "one dependency, one chain, one line to rewrite"
        );

        // A second property composing the same line is a reader of it, so the line
        // is no longer any one dependency's to rewrite.
        let composed = chained
            .replace(
                "<version>${alias}</version>",
                "<version>${real.version}</version>",
            )
            .replace(
                "<alias>${real.version}</alias>",
                "<bundle.version>${real.version}-jre</bundle.version>",
            );
        let m = parse(&composed);
        let item = find(&m, "g:a");
        assert_eq!(item.version_constraint, "9.9.9");
        assert!(
            !item.is_rewritable(),
            "`<bundle.version>` composes the same line into a second value"
        );
    }

    /// Eight hops is what the constant says, so eight hops has to resolve.
    #[test]
    fn a_chain_resolves_up_to_the_documented_number_of_hops() {
        let chain = |hops: usize| {
            let mut properties = String::from("  <properties>\n");
            for hop in 0..hops {
                properties.push_str(&format!("    <p{hop}>${{p{}}}</p{hop}>\n", hop + 1));
            }
            properties.push_str(&format!("    <p{hops}>9.9.9</p{hops}>\n  </properties>\n"));
            let content = pom(&format!(
                "{properties}  <dependencies>\n\
                 \x20   <dependency>\n\
                 \x20     <groupId>g</groupId>\n\
                 \x20     <artifactId>a</artifactId>\n\
                 \x20     <version>${{p0}}</version>\n\
                 \x20   </dependency>\n\
                 \x20 </dependencies>\n"
            ));
            parse(&content).items[0].version_constraint.clone()
        };
        assert_eq!(chain(MAX_PROPERTY_HOPS), "9.9.9", "the documented limit");
        assert_eq!(
            chain(MAX_PROPERTY_HOPS + 1),
            "",
            "one hop past it states nothing, rather than spinning"
        );
    }

    /// Not parsing conditional dependencies is the decision; not *saying so* would
    /// leave a POM that declares all of them in a profile listing as empty.
    #[test]
    fn each_dependency_in_a_profile_is_a_gap() {
        let content = pom("  <profiles>\n\
             \x20   <profile>\n\
             \x20     <id>native</id>\n\
             \x20     <dependencies>\n\
             \x20       <dependency>\n\
             \x20         <groupId>g</groupId>\n\
             \x20         <artifactId>a</artifactId>\n\
             \x20         <version>1.0.0</version>\n\
             \x20       </dependency>\n\
             \x20       <dependency>\n\
             \x20         <groupId>g</groupId>\n\
             \x20         <artifactId>b</artifactId>\n\
             \x20         <version>2.0.0</version>\n\
             \x20       </dependency>\n\
             \x20     </dependencies>\n\
             \x20   </profile>\n\
             \x20 </profiles>\n");
        let m = parse(&content);
        assert!(m.items.is_empty(), "a profile dependency is conditional");
        assert_eq!(m.notices.len(), 1, "{:?}", m.notices);
        assert!(
            m.notices[0].contains("declared inside <profiles>")
                && m.notices[0].ends_with("not checked: g:a, g:b"),
            "{:?}",
            m.notices
        );
        assert_eq!(gaps(&m), ["g:a 1.0.0", "g:b 2.0.0"]);
    }

    /// A profile that declares no dependency of its own has nothing to announce.
    #[test]
    fn a_profile_without_dependencies_says_nothing() {
        let content = pom("  <profiles>\n\
             \x20   <profile>\n\
             \x20     <id>release</id>\n\
             \x20     <properties>\n\
             \x20       <skip.tests>true</skip.tests>\n\
             \x20     </properties>\n\
             \x20   </profile>\n\
             \x20 </profiles>\n");
        assert!(parse(&content).notices.is_empty());
    }

    /// A BOM-style POM keeps every version in `<dependencyManagement>` and
    /// declares nothing, so without a notice it would list as empty and read as
    /// complete.
    #[test]
    fn a_dependency_management_block_is_announced_in_its_own_words() {
        let content = pom("  <dependencyManagement>\n\
             \x20   <dependencies>\n\
             \x20     <dependency>\n\
             \x20       <groupId>g</groupId>\n\
             \x20       <artifactId>one</artifactId>\n\
             \x20       <version>1.0.0</version>\n\
             \x20     </dependency>\n\
             \x20     <dependency>\n\
             \x20       <groupId>g</groupId>\n\
             \x20       <artifactId>two</artifactId>\n\
             \x20       <version>2.0.0</version>\n\
             \x20     </dependency>\n\
             \x20   </dependencies>\n\
             \x20 </dependencyManagement>\n");
        let m = parse(&content);
        assert!(m.items.is_empty(), "a managed version is not a dependency");
        assert_eq!(m.notices.len(), 1, "{:?}", m.notices);
        assert!(
            m.notices[0].contains("2 versions stated in <dependencyManagement> are not listed")
                && m.notices[0].contains("declared elsewhere"),
            "{:?}",
            m.notices
        );
        assert!(!m.notices[0].contains("conditional"), "{:?}", m.notices);
    }

    /// A build plugin carries its own version, so the run says it did not look.
    #[test]
    fn build_plugins_are_announced_in_their_own_words() {
        let content = pom("  <build>\n\
             \x20   <plugins>\n\
             \x20     <plugin>\n\
             \x20       <groupId>org.apache.maven.plugins</groupId>\n\
             \x20       <artifactId>maven-surefire-plugin</artifactId>\n\
             \x20       <version>3.2.5</version>\n\
             \x20     </plugin>\n\
             \x20   </plugins>\n\
             \x20 </build>\n");
        let m = parse(&content);
        assert!(m.items.is_empty(), "a plugin is not a dependency");
        assert_eq!(m.notices.len(), 1, "{:?}", m.notices);
        assert!(
            m.notices[0].contains("Maven plugins")
                && m.notices[0].ends_with(": org.apache.maven.plugins:maven-surefire-plugin"),
            "{:?}",
            m.notices
        );
        assert_eq!(
            gaps(&m),
            ["org.apache.maven.plugins:maven-surefire-plugin 3.2.5"]
        );
    }

    /// Everywhere Maven runs a plugin from, with its name and version read as a
    /// dependency's are.
    #[test]
    fn plugins_of_a_profile_and_of_reporting_are_gaps_too() {
        let content = pom(
            "<groupId>org.example</groupId><version>1.0.0</version>
             <properties><jacoco>0.8.12</jacoco></properties>
             <reporting><plugins><plugin><artifactId>site</artifactId></plugin></plugins></reporting>
             <profiles><profile>
               <build><plugins><plugin>
                 <groupId>${project.groupId}</groupId><artifactId>own</artifactId>
                 <version>${jacoco}</version>
               </plugin></plugins></build>
               <dependencies><dependency>
                 <groupId>${elsewhere}</groupId><artifactId>a</artifactId>
               </dependency></dependencies>
               <dependencyManagement><dependencies><dependency>
                 <groupId>g</groupId><artifactId>managed</artifactId><version>1</version>
               </dependency></dependencies></dependencyManagement>
             </profile></profiles>",
        );
        assert_eq!(
            gaps(&parse(&content)),
            [
                "${elsewhere}:a -",
                "org.apache.maven.plugins:site -",
                "org.example:own 0.8.12",
            ]
        );
    }

    /// Each exclusion gets its own line, so the three reasons stay apart.
    #[test]
    fn every_excluded_element_is_announced_once() {
        let content = pom("  <dependencyManagement>\n\
             \x20   <dependencies>\n\
             \x20     <dependency>\n\
             \x20       <groupId>g</groupId>\n\
             \x20       <artifactId>managed</artifactId>\n\
             \x20       <version>1.0.0</version>\n\
             \x20     </dependency>\n\
             \x20   </dependencies>\n\
             \x20 </dependencyManagement>\n\
             \x20 <build>\n\
             \x20   <plugins>\n\
             \x20     <plugin>\n\
             \x20       <artifactId>plug</artifactId>\n\
             \x20     </plugin>\n\
             \x20     <plugin>\n\
             \x20       <artifactId>other</artifactId>\n\
             \x20     </plugin>\n\
             \x20   </plugins>\n\
             \x20 </build>\n\
             \x20 <profiles>\n\
             \x20   <profile>\n\
             \x20     <dependencies>\n\
             \x20       <dependency>\n\
             \x20         <groupId>g</groupId>\n\
             \x20         <artifactId>conditional</artifactId>\n\
             \x20         <version>1.0.0</version>\n\
             \x20       </dependency>\n\
             \x20     </dependencies>\n\
             \x20   </profile>\n\
             \x20 </profiles>\n");
        let m = parse(&content);
        assert_eq!(m.notices.len(), 3, "{:?}", m.notices);
        assert!(m.notices[0].contains("declared inside <profiles>"));
        assert!(m.notices[1].contains("1 version stated in <dependencyManagement> is not listed"));
        assert!(m.notices[2].contains("Maven plugins"));
    }

    /// An excluded element with nothing in it has nothing to announce, and a
    /// `<build>` that only manages plugins declares none.
    #[test]
    fn empty_excluded_elements_say_nothing() {
        let content = pom("  <dependencyManagement>\n\
             \x20   <dependencies/>\n\
             \x20 </dependencyManagement>\n\
             \x20 <build>\n\
             \x20   <plugins/>\n\
             \x20   <pluginManagement>\n\
             \x20     <plugins>\n\
             \x20       <plugin>\n\
             \x20         <artifactId>managed-plugin</artifactId>\n\
             \x20       </plugin>\n\
             \x20     </plugins>\n\
             \x20   </pluginManagement>\n\
             \x20 </build>\n");
        let m = parse(&content);
        assert!(m.notices.is_empty() && m.gaps.is_empty());
    }
}
