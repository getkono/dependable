# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.0](https://github.com/getkono/dependable/compare/v0.2.0...v0.3.0) - 2026-12-27

### Added

- *(fetch)* report deprecated and unlisted NuGet releases ([#235](https://github.com/getkono/dependable/pull/235))
- *(jvm)* ask more than one Maven repository

### Fixed

- *(fetch)* refuse a requirement quote that does not open its TOML string ([#275](https://github.com/getkono/dependable/pull/275))
- *(fetch)* report what a locked Python build requirement brings in as unchecked ([#273](https://github.com/getkono/dependable/pull/273))
- *(fetch)* report a manifest without a lockfile as a partial tree ([#271](https://github.com/getkono/dependable/pull/271))
- *(core)* read a bare Composer version as exact ([#267](https://github.com/getkono/dependable/pull/267))
- *(fetch)* report a transitive crate replaced by local code as unverified ([#265](https://github.com/getkono/dependable/pull/265))
- *(core)* read quoted option keys of a mix.exs dependency ([#258](https://github.com/getkono/dependable/pull/258))
- *(fetch)* deny a public page for a version that may be private ([#257](https://github.com/getkono/dependable/pull/257))
- *(fetch)* report withdrawn releases, outages and rate limits as what they are ([#255](https://github.com/getkono/dependable/pull/255))
- *(cli)* make every output format complete, honest and safe to print ([#253](https://github.com/getkono/dependable/pull/253))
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
- *(fetch)* record what each check verified and what it could not
- *(cli)* certify --fail-on over the manifests whose registries answered ([#203](https://github.com/getkono/dependable/pull/203))
- mark a nested workspace's crate in the tree, JSON, and TUI ([#186](https://github.com/getkono/dependable/pull/186))
- *(cli)* label an override in check's default table ([#175](https://github.com/getkono/dependable/pull/175))
- *(swift)* Package.resolved reader + SwiftURL OSV scanning (no registry client) ([#97](https://github.com/getkono/dependable/pull/97))
- *(jvm)* pom.xml parser — literal versions and same-file properties only ([#95](https://github.com/getkono/dependable/pull/95))
- *(check)* name the registries that declined to answer ([#141](https://github.com/getkono/dependable/pull/141))
- *(cli)* filter discovery by ecosystem ([#116](https://github.com/getkono/dependable/pull/116))
- *(fetch)* [**breaking**] resolve a nested workspace's members against their own root ([#137](https://github.com/getkono/dependable/pull/137))
- *(fetch)* [**breaking**] report a dependency pinned to an exact version rather than leaving it unknown ([#120](https://github.com/getkono/dependable/pull/120))
- *(jvm)* wire the JVM ecosystem end to end
- *(core)* report a manifest we recognise but cannot read
- *(fetch)* fetch versions from Maven Central
- *(fetch)* resolve a member's inherited constraints in the Checker
- *(core)* tell a workspace-inherited dependency from a path one
- *(ci)* GitHub Actions integration (annotations + job summary + action)
- *(fetch)* collect registry-declared licenses as an opt-in check pass
- *(report)* HTML vulnerability reports via minijinja
- *(osv)* detailed advisory enrichment (CVSS, severity, fixed versions, refs)
- *(osv)* fetch full advisory records with computed CVSS scores

### Fixed

- *(list)* name a workspace's lockfile relative to the scanned folder
- [**breaking**] fail on an empty folder and on a glob that matches nothing
- [**breaking**] never let fix write a bad version, and show unverified, withdrawn and accepted findings in every report
- *(rust)* [**breaking**] follow project registries, patches and code in folders named vendor or target
- *(npm)* [**breaking**] refuse half a manifest, and read catalogs, nested overrides and every YAML style
- *(osv)* allow for OSV's slow answers and retry broken requests
- *(osv)* [**breaking**] report advisories from every source and read every page
- *(report)* count the 0.x releases skipped when major_distance leaves 0.x ([#204](https://github.com/getkono/dependable/pull/204))
- *(tui)* compare a package lookup's versions in the ecosystem's own dialect ([#196](https://github.com/getkono/dependable/pull/196))
- *(core)* read a bare npm version as exact, as node-semver does ([#198](https://github.com/getkono/dependable/pull/198))
- *(core)* announce a POM's skipped <dependencyManagement> and <build><plugins> ([#194](https://github.com/getkono/dependable/pull/194))
- *(core)* treat a Gradle strictly version as a forced override ([#183](https://github.com/getkono/dependable/pull/183))
- *(core)* read only pixi pypi-dependencies, not conda [dependencies] ([#187](https://github.com/getkono/dependable/pull/187))
- *(core)* read a bare Dart version as exact, as pub does ([#184](https://github.com/getkono/dependable/pull/184))
- *(fetch)* drop the request URL from FetchError::Http so credentials in it are never printed ([#181](https://github.com/getkono/dependable/pull/181))
- *(core)* read a full bare version as a pin where the ecosystem reads it exactly ([#178](https://github.com/getkono/dependable/pull/178))
- *(fetch)* key the disk cache by the registry each lookup queries ([#176](https://github.com/getkono/dependable/pull/176))
- *(core)* read a bare NuGet Version as exact, not an inclusive minimum ([#169](https://github.com/getkono/dependable/pull/169))
- *(core)* never query an SE-0292 registry pin against SwiftURL ([#167](https://github.com/getkono/dependable/pull/167))
- *(cli)* count unread manifests in list's summary and state text's silence ([#165](https://github.com/getkono/dependable/pull/165))
- *(cli)* head an unread dependency list as unread in list too ([#115](https://github.com/getkono/dependable/pull/115))
- *(cli)* let an override's forced version be advanced on purpose ([#122](https://github.com/getkono/dependable/pull/122))
- *(cli)* report the updates fix declined instead of claiming none exist ([#108](https://github.com/getkono/dependable/pull/108))
- *(tui)* [**breaking**] report a dependency with no known version as unknown ([#104](https://github.com/getkono/dependable/pull/104))
- stabilization pass — twelve correctness fixes across core, fetch, cli and report ([#99](https://github.com/getkono/dependable/pull/99))
- *(fetch)* let a scanned module reach the build root that declares it
- *(fetch)* choose among versions that translate alike by comparing them
- *(fetch)* bound the supersession walk, and ask who governs a subdirectory
- *(jvm)* decide a Maven flavour from the published list, not from one word
- *(fetch)* report the newest spelling when two versions translate alike
- *(fetch)* report the version the registry publishes, not its translation
- *(fetch)* resolve an unread build script against its build root
- *(fetch)* report a canonical root without the Windows verbatim prefix
- *(fetch)* resolve inheritance against a real ancestor, before the lockfile
- *(core)* gate a reported location on the position, not on the rewrite
- *(list)* fetch each crate's features once per run
- *(pypi)* resolve the license from PEP 639 and classifiers before free text

### Other

- fix broken links in the API documentation, and show the README on crates.io
- replace the old documents with why, design and verification, and a short README
- check files side by side, and judge build requirements at what a build installs
- check the published crates on their MSRV in every pull request
- enforce missing_docs on dependable-core and dependable-fetch ([#205](https://github.com/getkono/dependable/pull/205))
- *(fetch)* reattach check_path's doc comment to check_path ([#191](https://github.com/getkono/dependable/pull/191))
- *(fetch)* pin that a failing scoped npm registry is reported under its own root ([#185](https://github.com/getkono/dependable/pull/185))
- cover the UnreadableLockfile fallback for a v1 package-lock.json ([#171](https://github.com/getkono/dependable/pull/171))
- *(fetch)* drive the workspace-root walk with a heterogeneous descriptor ([#170](https://github.com/getkono/dependable/pull/170))
- *(core)* split a lockfile-supplied version out of PackageSource::Inherited ([#103](https://github.com/getkono/dependable/pull/103))
- *(fix)* decline a wildcard only where a bare version is not a caret range ([#106](https://github.com/getkono/dependable/pull/106))
- [**breaking**] harden the workspace-root descriptor before a second ecosystem uses it ([#102](https://github.com/getkono/dependable/pull/102))
- *(fetch)* resolve workspace roots from the manifest-kind descriptor
- *(core)* refresh doc comments that still describe a Rust-only V1
- record the bar a new ecosystem has to clear
- compare workspace roots after the same normalization the code applies
- describe how a workspace member's inherited version is handled
- record the shipped monorepo behaviour
- *(fetch)* assert one registry request across manifests sharing a package
- document license visibility and the allowlist policy
- record the vulnerability scan's extra OSV requests

## [0.1.3](https://github.com/getkono/dependable/compare/v0.1.2...v0.1.3) - 2026-08-29

### Added

- *(fetch)* report lockfiles that are present but unreadable
- *(core)* parse bun.lock
- *(fetch)* record per-version publish dates
- *(fetch)* model package owners as structured records
- *(cli)* launch the TUI from a bare invocation
- *(tui)* add the dependable-tui crate
- *(fetch)* read public package metadata from registries
- *(fetch)* build resolved graphs for npm, PHP, and Elixir projects
- *(core)* record which section declared each dependency

### Fixed

- *(fetch)* fall back to the manifest when a lockfile root has no edges

### Other

- *(core)* expand the dependency forest through one shared walk
- *(core)* allow a manifest to have several candidate lockfiles
- *(fetch)* add live smoke tests for package metadata
- *(fetch)* move manifest discovery into the library
