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
- *(cli)* make every output format complete, honest and safe to print ([#253](https://github.com/getkono/dependable/pull/253))
- judge licenses by source and version in use, transitive packages included ([#246](https://github.com/getkono/dependable/pull/246))
- report dropped .NET, Maven and Deno dependencies and missing transitive lists ([#242](https://github.com/getkono/dependable/pull/242))
- *(tui)* say the search is unfinished when asked for notices early ([#243](https://github.com/getkono/dependable/pull/243))
- *(tui)* harden links, show discovery gaps and always restore the terminal ([#239](https://github.com/getkono/dependable/pull/239))
- *(fetch)* withhold private and non-registry packages from public lookups ([#236](https://github.com/getkono/dependable/pull/236))
- report files that were never read and stop following symlinks in tree ([#238](https://github.com/getkono/dependable/pull/238))
- *(tui)* keep names from private registries out of the package lookup ([#232](https://github.com/getkono/dependable/pull/232))
- *(core)* report Gradle libraries without a version and plugins as not verified ([#230](https://github.com/getkono/dependable/pull/230))

### Other

- add a security policy, ship licenses in the crates and correct help and settings docs ([#264](https://github.com/getkono/dependable/pull/264))
- gate and repair releases, pin and attest the supply chain, and test the action ([#256](https://github.com/getkono/dependable/pull/256))

## [0.2.0](https://github.com/getkono/dependable/compare/v0.1.3...v0.2.0) - 2026-12-25

### Added

- [**breaking**] judge versions by each ecosystem's own rules and flag withdrawn releases
- [**breaking**] match advisories locally and cross-check them with OSV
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

### Fixed

- [**breaking**] never let fix write a bad version, and show unverified, withdrawn and accepted findings in every report
- *(tui)* compare a package lookup's versions in the ecosystem's own dialect ([#196](https://github.com/getkono/dependable/pull/196))
- *(core)* read a bare npm version as exact, as node-semver does ([#198](https://github.com/getkono/dependable/pull/198))
- *(core)* announce a POM's skipped <dependencyManagement> and <build><plugins> ([#194](https://github.com/getkono/dependable/pull/194))
- *(core)* treat a Gradle strictly version as a forced override ([#183](https://github.com/getkono/dependable/pull/183))
- *(core)* read only pixi pypi-dependencies, not conda [dependencies] ([#187](https://github.com/getkono/dependable/pull/187))
- *(core)* read a bare Dart version as exact, as pub does ([#184](https://github.com/getkono/dependable/pull/184))
- *(core)* read a full bare version as a pin where the ecosystem reads it exactly ([#178](https://github.com/getkono/dependable/pull/178))
- *(cli)* count unread manifests in list's summary and state text's silence ([#165](https://github.com/getkono/dependable/pull/165))
- *(cli)* head an unread dependency list as unread in list too ([#115](https://github.com/getkono/dependable/pull/115))
- *(cli)* let an override's forced version be advanced on purpose ([#122](https://github.com/getkono/dependable/pull/122))
- *(tui)* [**breaking**] report a dependency with no known version as unknown ([#104](https://github.com/getkono/dependable/pull/104))
- stabilization pass — twelve correctness fixes across core, fetch, cli and report ([#99](https://github.com/getkono/dependable/pull/99))
- *(fetch)* resolve an unread build script against its build root

### Other

- fix broken links in the API documentation, and show the README on crates.io
- replace the old documents with why, design and verification, and a short README
- check the published crates on their MSRV in every pull request
- *(core)* [**breaking**] mark WalkOptions and Tree #[non_exhaustive] and add WalkOptions builders ([#172](https://github.com/getkono/dependable/pull/172))
- cover the UnreadableLockfile fallback for a v1 package-lock.json ([#171](https://github.com/getkono/dependable/pull/171))
- *(core)* split a lockfile-supplied version out of PackageSource::Inherited ([#103](https://github.com/getkono/dependable/pull/103))

## [0.1.3](https://github.com/getkono/dependable/compare/v0.1.2...v0.1.3) - 2026-08-29

### Added

- *(tui)* point a workspace member at its own row instead of copying it
- *(tui)* spin while a lookup is in flight
- *(tui)* link a package to the pages that describe it
- *(fetch)* report lockfiles that are present but unreadable
- *(tui)* give the tree aligned columns
- *(tui)* add the header band
- *(tui)* highlight the row under the pointer
- *(tui)* support the mouse
- *(tui)* map pointer positions to rows
- *(tui)* render hyperlinks with OSC 8
- *(tui)* show structured owners and both publish dates
- *(tui)* add a capability-aware semantic theme
- *(fetch)* record per-version publish dates
- *(fetch)* model package owners as structured records
- *(cli)* launch the TUI from a bare invocation
- *(tui)* add the dependable-tui crate

### Fixed

- *(core)* do not point at a workspace member that has nothing to show
- *(tui)* offer the docs a registry does not publish metadata for
- *(tui)* keep a discovery notice across the swap to real projects
- *(tui)* read the spinner clock once per frame
- *(tui)* treat a URL a registry left blank as one it never published
- *(tui)* say why a package was not looked up, whatever its kind
- *(tui)* map a click to the row it landed on
- *(tui)* size the help overlay to its longest entry
- *(tui)* stop a link leaving its label behind the next frame
- *(tui)* let ordinary text keep the terminal's own foreground
- *(tui)* never show registry data for a local package

### Other

- *(tui)* flatten rows through the shared walk
- *(tui)* render the tree with a stateful widget
