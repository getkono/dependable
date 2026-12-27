# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.0](https://github.com/getkono/dependable/compare/v0.2.0...v0.3.0) - 2026-12-27

### Added

- *(jvm)* ask more than one Maven repository

### Fixed

- *(fetch)* report what a locked Python build requirement brings in as unchecked ([#273](https://github.com/getkono/dependable/pull/273))
- *(fetch)* report a manifest without a lockfile as a partial tree ([#271](https://github.com/getkono/dependable/pull/271))
- name the latest for Composer partial pins and read `~1.2` to 2.0 ([#272](https://github.com/getkono/dependable/pull/272))
- *(core)* read a bare Composer version as exact ([#267](https://github.com/getkono/dependable/pull/267))
- *(core)* keep mix.exs gaps after `--` and in Enum.reverse tails ([#266](https://github.com/getkono/dependable/pull/266))
- *(core)* read quoted option keys of a mix.exs dependency ([#258](https://github.com/getkono/dependable/pull/258))
- *(cli)* make every output format complete, honest and safe to print ([#253](https://github.com/getkono/dependable/pull/253))
- *(core)* bound mix.exs variable lookup and report replaceable deps lists ([#250](https://github.com/getkono/dependable/pull/250))
- judge licenses by source and version in use, transitive packages included ([#246](https://github.com/getkono/dependable/pull/246))
- report dropped Dart, Elixir and Python entries and malformed lockfiles ([#244](https://github.com/getkono/dependable/pull/244))
- report dropped .NET, Maven and Deno dependencies and missing transitive lists ([#242](https://github.com/getkono/dependable/pull/242))
- *(fetch)* withhold private and non-registry packages from public lookups ([#236](https://github.com/getkono/dependable/pull/236))
- report files that were never read and stop following symlinks in tree ([#238](https://github.com/getkono/dependable/pull/238))
- *(fetch)* withhold a snapshot a private repository may supply ([#234](https://github.com/getkono/dependable/pull/234))
- *(tui)* keep names from private registries out of the package lookup ([#232](https://github.com/getkono/dependable/pull/232))
- *(swift)* report a remote binary target beside a Package.resolved ([#231](https://github.com/getkono/dependable/pull/231))
- *(core)* report Gradle libraries without a version and plugins as not verified ([#230](https://github.com/getkono/dependable/pull/230))
- *(swift)* pass a package that cannot declare a dependency
- treat exact Maven and NuGet versions that are not semver as exact

### Other

- add a security policy, ship licenses in the crates and correct help and settings docs ([#264](https://github.com/getkono/dependable/pull/264))
- gate and repair releases, pin and attest the supply chain, and test the action ([#256](https://github.com/getkono/dependable/pull/256))

## [0.2.0](https://github.com/getkono/dependable/compare/v0.1.3...v0.2.0) - 2026-12-25

### Added

- *(python)* [**breaking**] read requirements and pyproject files as pip, uv, Poetry, PDM, Hatch and pixi do
- [**breaking**] judge versions by each ecosystem's own rules and flag withdrawn releases
- [**breaking**] match advisories locally and cross-check them with OSV
- [**breaking**] scan everything a lockfile installs
- *(cli)* [**breaking**] gate on the coverage ledger, strict by default
- *(fetch)* report what discovery could not look at
- *(core)* add the coverage ledger
- *(cli)* certify --fail-on over the manifests whose registries answered ([#203](https://github.com/getkono/dependable/pull/203))
- mark a nested workspace's crate in the tree, JSON, and TUI ([#186](https://github.com/getkono/dependable/pull/186))
- *(cli)* label an override in check's default table ([#175](https://github.com/getkono/dependable/pull/175))
- *(swift)* Package.resolved reader + SwiftURL OSV scanning (no registry client) ([#97](https://github.com/getkono/dependable/pull/97))
- *(jvm)* pom.xml parser — literal versions and same-file properties only ([#95](https://github.com/getkono/dependable/pull/95))
- *(check)* name the registries that declined to answer ([#141](https://github.com/getkono/dependable/pull/141))
- *(cli)* filter discovery by ecosystem ([#116](https://github.com/getkono/dependable/pull/116))
- *(fetch)* [**breaking**] report a dependency pinned to an exact version rather than leaving it unknown ([#120](https://github.com/getkono/dependable/pull/120))
- *(jvm)* wire the JVM ecosystem end to end
- *(core)* report a manifest we recognise but cannot read
- *(core)* parse Gradle version catalogs
- *(core)* translate Maven versions and constraints to semver
- *(core)* tell a workspace-inherited dependency from a path one
- *(ci)* GitHub Actions integration (annotations + job summary + action)
- *(core)* carry the registry-declared license on CheckResult
- *(report)* HTML vulnerability reports via minijinja
- *(core)* advisory data model on CheckResult

### Fixed

- [**breaking**] fail on an empty folder and on a glob that matches nothing
- [**breaking**] never let fix write a bad version, and show unverified, withdrawn and accepted findings in every report
- *(rust)* [**breaking**] follow project registries, patches and code in folders named vendor or target
- *(npm)* [**breaking**] refuse half a manifest, and read catalogs, nested overrides and every YAML style
- *(report)* count the 0.x releases skipped when major_distance leaves 0.x ([#204](https://github.com/getkono/dependable/pull/204))
- *(core)* keep a Python pre-release of a < bound outside it ([#202](https://github.com/getkono/dependable/pull/202))
- *(tui)* compare a package lookup's versions in the ecosystem's own dialect ([#196](https://github.com/getkono/dependable/pull/196))
- *(core)* read a bare npm version as exact, as node-semver does ([#198](https://github.com/getkono/dependable/pull/198))
- *(core)* announce a POM's skipped <dependencyManagement> and <build><plugins> ([#194](https://github.com/getkono/dependable/pull/194))
- *(core)* treat a Gradle strictly version as a forced override ([#183](https://github.com/getkono/dependable/pull/183))
- *(core)* read only pixi pypi-dependencies, not conda [dependencies] ([#187](https://github.com/getkono/dependable/pull/187))
- *(core)* read a bare Dart version as exact, as pub does ([#184](https://github.com/getkono/dependable/pull/184))
- *(core)* report a nested overrides.<parent>["."] pin under the parent's name ([#182](https://github.com/getkono/dependable/pull/182))
- *(core)* inherit a POM's groupId and version from <parent> ([#179](https://github.com/getkono/dependable/pull/179))
- *(core)* read a full bare version as a pin where the ecosystem reads it exactly ([#178](https://github.com/getkono/dependable/pull/178))
- *(core)* keep the escape after a lone surrogate and anchor escaped JSON values at source offsets ([#177](https://github.com/getkono/dependable/pull/177))
- *(core)* read a bare NuGet Version as exact, not an inclusive minimum ([#169](https://github.com/getkono/dependable/pull/169))
- *(core)* never query an SE-0292 registry pin against SwiftURL ([#167](https://github.com/getkono/dependable/pull/167))
- *(core)* read a bare PEP 440 prefix wildcard as a prefix match, not a caret ([#166](https://github.com/getkono/dependable/pull/166))
- *(cli)* count unread manifests in list's summary and state text's silence ([#165](https://github.com/getkono/dependable/pull/165))
- *(core)* bound json_scan nesting depth and push the path in place ([#164](https://github.com/getkono/dependable/pull/164))
- *(cli)* head an unread dependency list as unread in list too ([#115](https://github.com/getkono/dependable/pull/115))
- *(cli)* let an override's forced version be advanced on purpose ([#122](https://github.com/getkono/dependable/pull/122))
- *(cli)* report the updates fix declined instead of claiming none exist ([#108](https://github.com/getkono/dependable/pull/108))
- *(tui)* [**breaking**] report a dependency with no known version as unknown ([#104](https://github.com/getkono/dependable/pull/104))
- stabilization pass — twelve correctness fixes across core, fetch, cli and report ([#99](https://github.com/getkono/dependable/pull/99))
- *(fetch)* choose among versions that translate alike by comparing them
- *(core)* read a Maven flavour off its whole trailing word run
- *(fetch)* bound the supersession walk, and ask who governs a subdirectory
- *(core)* read early-access, preview, and incubating builds as pre-releases
- *(jvm)* decide a Maven flavour from the published list, not from one word
- *(core)* read Maven's qualifiers as tokens, not as suffixes
- *(fetch)* resolve an unread build script against its build root
- *(core)* count every version.ref when deciding who owns a catalog line
- *(fetch)* resolve inheritance against a real ancestor, before the lockfile
- *(core)* gate a reported location on the position, not on the rewrite

### Other

- fix broken links in the API documentation, and show the README on crates.io
- replace the old documents with why, design and verification, and a short README
- check files side by side, and judge build requirements at what a build installs
- hold version rules to the answers of npm's semver and Python's packaging
- check the published crates on their MSRV in every pull request
- enforce missing_docs on dependable-core and dependable-fetch ([#205](https://github.com/getkono/dependable/pull/205))
- *(cli)* fail when a PackageSource variant has no list token or annotation decision ([#188](https://github.com/getkono/dependable/pull/188))
- *(core)* [**breaking**] mark WalkOptions and Tree #[non_exhaustive] and add WalkOptions builders ([#172](https://github.com/getkono/dependable/pull/172))
- *(core)* derive ALL_KINDS from the ManifestKind declaration ([#174](https://github.com/getkono/dependable/pull/174))
- *(fetch)* drive the workspace-root walk with a heterogeneous descriptor ([#170](https://github.com/getkono/dependable/pull/170))
- *(core)* split a lockfile-supplied version out of PackageSource::Inherited ([#103](https://github.com/getkono/dependable/pull/103))
- *(fix)* decline a wildcard only where a bare version is not a caret range ([#106](https://github.com/getkono/dependable/pull/106))
- [**breaking**] harden the workspace-root descriptor before a second ecosystem uses it ([#102](https://github.com/getkono/dependable/pull/102))
- Merge remote-tracking branch 'origin/master' into feat/82-gradle-version-catalogs
- Merge pull request #90 from getkono/refactor/83-generalize-workspace-inheritance
- *(core)* say why a catalog entry is a dependency, not a declaration
- *(core)* describe where a workspace root lives per manifest kind
- *(fix)* show a wildcard constraint is narrowed to a pin
- *(core)* refresh doc comments that still describe a Rust-only V1
- record the bar a new ecosystem has to clear
- describe how a workspace member's inherited version is handled
- record the shipped monorepo behaviour
- document license visibility and the allowlist policy
- record the vulnerability scan's extra OSV requests

## [0.1.3](https://github.com/getkono/dependable/compare/v0.1.2...v0.1.3) - 2026-08-29

### Added

- *(cli)* point a workspace member at its own tree in the forest
- *(core)* give each ecosystem its human-facing package pages
- *(fetch)* report lockfiles that are present but unreadable
- *(core)* parse bun.lock
- *(tui)* add the dependable-tui crate
- *(core)* rebuild resolved graphs from npm, Composer, and Mix lockfiles
- *(core)* read a Cargo manifest's build-time variation surface

### Fixed

- *(core)* do not point at a workspace member that has nothing to show
- *(core)* treat only source-less packages as workspace members
- *(core)* read target declarations the way Cargo tests for them
- *(core)* apply the edition-2015 auto-discovery rule
- *(core)* read every path a `build` array declares
- *(core)* declare the build script `build = true` names
- *(core)* distinguish an explicitly disabled build script from an absent one
- *(core)* count implicit features only where Cargo creates them
- *(core)* rewrite the deno specifier chain with `?`

### Other

- describe how a workspace member is shown once
- *(tui)* flatten rows through the shared walk
- *(core)* expand the dependency forest through one shared walk
- *(core)* allow a manifest to have several candidate lockfiles
- Merge pull request #67 from getkono/feat/list-project-inventory
