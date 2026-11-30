# dependable

> Status: Alpha - API is aggressively being stabilized.

A fast, open-source CLI and Rust library for checking dependency versions and known
vulnerabilities — no API key, no cloud backend, a single static binary.

## Installation

```sh
# Homebrew (macOS / Linux)
brew install getkono/tap/dependable

# aqua
aqua g -i getkono/dependable

# Cargo (from source; needs Rust 1.88 or newer)
cargo install --locked --git https://github.com/getkono/dependable dependable

# From a clone
mise run install
```

Or download a prebuilt binary for your platform from the
[latest release](https://github.com/getkono/dependable/releases/latest).

## Supported languages

| Language | Manifest(s) | Registry | Lockfile | Status |
| --- | --- | --- | --- | --- |
| Rust | `Cargo.toml` | crates.io | `Cargo.lock` | ✅ Stable |
| JavaScript / TypeScript | `package.json` | npm | `package-lock.json`, `bun.lock` | ✅ Stable |
| Python | `requirements*.txt`, `pyproject.toml`, `pixi.toml` | PyPI | — | ✅ Stable |
| Go | `go.mod` | Go proxy | — | 🧪 Experimental |
| Deno / JSR | `deno.json(c)` | JSR | — | 🧪 Experimental |
| pnpm | `pnpm-workspace.yaml` | npm | — | 🧪 Experimental |
| PHP | `composer.json` | Packagist | `composer.lock` | 🧪 Experimental |
| Dart / Flutter | `pubspec.yaml` | pub.dev | `pubspec.lock` | 🧪 Experimental |
| C# / .NET | `*.csproj`, `Directory.Packages.props` | NuGet | — | 🧪 Experimental |
| Elixir | `mix.exs` | Hex | `mix.lock` | 🧪 Experimental |
| Kotlin / Java | `gradle/libs.versions.toml`, `pom.xml` | Maven Central | — | 🧪 Experimental |
| Swift | `Package.swift` (never read) | — none exists | `Package.resolved` | 🧪 Experimental |

For pixi (`pixi.toml`, or `[tool.pixi]` in a `pyproject.toml`), only
`[pypi-dependencies]` are read. pixi's `[dependencies]` are **conda** packages, resolved
from a conda channel with conda matchspecs rather than PEP 440 specifiers; PyPI does
not host them, or hosts an unrelated project under the same name, so they are not
checked at all rather than checked against the wrong registry.

Kotlin / Java coverage is the **declarative** half of a JVM build. For Gradle that is
the version catalog: a build script (`build.gradle`, `build.gradle.kts`) is a program,
and reading one means running your build — so a build script found without a catalog
beside it is reported as unread rather than silently skipped, and a handful of catalog
entries never gets presented as a whole dependency list.

A Maven `pom.xml` is data throughout, so its `<dependencies>` are read directly, with
`${property}` resolved against the `<properties>` of the same file. What a POM defers
to its `<parent>`, to `<dependencyManagement>`, or to an imported BOM is **not**
resolved — doing so correctly can mean fetching the parent POM from a registry, which
is a resolution engine rather than a parser. Those dependencies are still listed, with
no version and nothing claimed about them, so a POM that inherits some of its versions
is never presented as depending on only the rest. The elements a POM holds that are not
its own dependencies — `<profiles>` (conditional), `<dependencyManagement>` (versions for
dependencies declared elsewhere), and `<build><plugins>` (the build, not the artifact) —
are not listed, and each one present is announced on stderr with its own reason, so a
POM that keeps everything there never lists as an empty, complete-looking project.

**Swift is vulnerability-only, and says so.** SwiftPM identifies a package by its git
URL and discovers versions by enumerating git tags. SE-0292 defines a registry API, but
no dominant public instance operates one — so there is nothing to ask "is a newer
version available?", and `dependable` never pretends otherwise. A Swift dependency is
reported `undetermined`: scanned against OSV's `SwiftURL` advisories, and **never**
compared for currency. Every Swift manifest carries a warning saying so, because a
Swift run that turns up no advisories otherwise reads exactly like a clean, up-to-date
one. `--fix` cannot apply to a Swift project.

`Package.swift` is executable Swift, and unlike `mix.exs` it cannot be read as text
honestly — dependencies are routinely assembled in loops, behind conditionals, and from
variables, so a text-level reader returns a *wrong* list rather than a short one. It is
never read. `Package.resolved` is plain JSON carrying the full flattened pin set, and it
is where every Swift dependency comes from: the one lockfile here that is the dependency
list rather than an annotation on one. SwiftPM records the *flattened* resolution there
and does not mark which pins are direct, so a Swift project lists its transitive
dependencies alongside its direct ones — which is more than every other ecosystem shows,
not less. Because the file cannot say which is which, no pin is reported as a direct
dependency: `list` marks every one `(indirect)`, and `--format json` gives it
`"direct": false`.

Being the dependency list rather than an annotation on one has two more consequences.
A `Package.resolved` counts only in the manifest's own directory — a nested package in
a monorepo never adopts the root's pins, which would report the root's dependencies,
and the root's advisories, against a package that has neither. And a `Package.swift`
with no readable `Package.resolved` beside it — a missing one (Apple advises library
packages not to commit theirs) or a malformed one — is reported as *unknown*, never as
zero dependencies: a warning names the cause, and `--fail-on any` exits non-zero,
because nothing was established about that project at all.

One limitation remains, and it is worth stating. OSV matches its `SwiftURL` keys
case-sensitively while a git forge does not, and real keys are mixed-case
(`github.com/weichsel/ZIPFoundation`). `dependable` lowercases the host, keeps the
repository path exactly as `Package.resolved` wrote it, and additionally queries the
all-lowercase spelling. That covers every direction but one: a `Package.resolved`
recording a lowercase spelling of a repository whose advisory is keyed under mixed case
matches nothing, and the package reports clean. Recovering the canonical casing needs
the forge, not the file.

### Lockfiles

A lockfile is what turns "the manifest allows `^19.0.0`" into "you are actually
running 19.0.0", so it is what the resolved dependency tree and the age column
are built from. Where the Lockfile column above reads `—`, versions come from the
manifest's constraints instead and the tree shows only directly declared
dependencies.

| Lockfile | Locked versions | Resolved tree |
| --- | --- | --- |
| `Cargo.lock` | ✅ | ✅ |
| `package-lock.json` | ✅ | ✅ |
| `bun.lock` | ✅ | ✅ |
| `composer.lock` | ✅ | ✅ |
| `mix.lock` | ✅ | ✅ |
| `pubspec.lock` | ✅ | ✕ — records versions but not which package required which |
| `Package.resolved` | ✅ | ✕ — records pins but not which package required which |

Not read: `yarn.lock`, `pnpm-lock.yaml`, `deno.lock`, `go.sum`, `uv.lock`,
`poetry.lock`, `Pipfile.lock`, `packages.lock.json`.

**Bun.** Only the text format, `bun.lock`, is supported. The older binary
`bun.lockb` cannot be read; when one is found, `dependable` says so and tells you
to run `bun install --save-text-lockfile` to migrate, rather than silently
reporting your dependencies as unlocked. A project with both is read from
`package-lock.json`.

**Status legend:**

- **✅ Stable** — maintainer-tested and used in anger.
- **🧪 Experimental** — implemented but not battle-tested by the maintainer; please
  [open an issue](https://github.com/getkono/dependable/issues) if you hit a rough edge.
- **🚧 Planned** — tracked, not yet shipped.

V2 reporting features and other deferred work are tracked as GitHub issues; see
[`docs/SCOPE.md`](docs/SCOPE.md) for the finalized scope and deferral plan.

### Not yet supported

Two languages come up often enough to answer here. Each is absent for a different
reason:

- **Gradle build scripts and `pom.xml`** — the JVM's declarative half ships (see the
  table above); the rest does not. A `build.gradle.kts` is a program, and its ground
  truth needs `./gradlew dependencies` — a JVM daemon executing your build. `pom.xml` is
  data and is readable in principle, but its versions are frequently `${properties}`
  inherited through a parent chain, which is a resolution step of its own.
- **C / C++** — there is no canonical registry (vcpkg is a git repository of ports whose
  versions are pinned by one baseline commit), vcpkg's `version-string` scheme is
  unordered by design, and OSV publishes no advisory data for vcpkg or ConanCenter. This
  one is declined rather than deferred.

[`docs/ECOSYSTEM-CANDIDATES.md`](docs/ECOSYSTEM-CANDIDATES.md) gives the full reasoning,
the bar an ecosystem has to clear, what would change these answers, and the languages
that would clear it today but have no demand signal yet — Ruby among them. If you want
one of those, [open an issue](https://github.com/getkono/dependable/issues) with the
`ecosystem` label.

## How it fits alongside your other tools

`dependable` **complements** Dependabot and Renovate rather than replacing them: they
own scheduled auto-update PRs, while `dependable` is the fast, on-demand check + `fix`
+ CI gate you run locally or in a pipeline — one tool that flags **outdated and
vulnerable** dependencies across the ecosystems it supports, with no cloud backend and
no API key. See [`docs/INTEGRATIONS.md`](docs/INTEGRATIONS.md) for the full positioning
against existing dev tools.

## Privacy

`dependable` collects **no telemetry** — no analytics, no usage tracking, no
phone-home of any kind. The only network requests it makes are to the package
registries and the [OSV](https://osv.dev) vulnerability database required to check
your dependencies. No API key, no account, no cloud backend. This stance holds for
both V1 and V2 (decision D9 in [`docs/SCOPE.md`](docs/SCOPE.md)).

## Prerequisites

- [rustup](https://rustup.rs) — `rust-toolchain.toml` builds on the latest stable. The
  published crates' MSRV is `rust-version` in `Cargo.toml`, which `mise run msrv:check`
  (CI's `MSRV` job) builds on.
- [mise](https://mise.jdx.dev) — task runner; also installs `hk` and `cargo-llvm-cov`.

```bash
mise install        # install hk + cargo-llvm-cov from mise.toml
mise run build
mise run install    # install the dependable binary into ~/.cargo/bin
```

## Usage

```bash
dependable                        # explore dependencies interactively (TUI)
dependable check [PATH]           # check a project (default: current dir)
dependable check . --format json  # machine-readable output (also: text)
dependable check . --fail-on vulnerable   # exit non-zero for CI
dependable check . --annotations always   # GitHub Actions annotations + job summary
dependable check . --manifest-glob 'services/*/Cargo.toml'  # one slice of a monorepo
dependable check . --ecosystem rust               # one ecosystem of a polyglot repo
dependable list .                 # every project and what it declares (offline)
dependable tree .                 # render the dependency tree (Rust)
dependable fix . --dry-run        # preview in-place upgrades
dependable report . > report.html # a self-contained HTML report
```

## Interactive UI

Run `dependable` in a terminal and it opens a browser over your dependency graph:
every project in the repository, expanded to whatever depth you care to descend,
with each package's public metadata beside it.

```
dependable  ~/src/dependable   7 packages
┌ dependencies — 3 of 8 ────────────────────────────┐┌ details ────────────────────────────────┐
│  NAME                VERSION      AGE    STATUS   ││regex                                    │
│v Cargo.toml                                       ││   resolved  1.12.4                      │
│  v dependable-core   0.1.2               workspace││                                         │
│    v regex           1.12.4       1y     update   ││   registry  crates.io/crates/regex      │
│      v aho-corasick  1.1.4                        ││                                         │
│          memchr      2.8.2                        ││     latest  1.13.1                      │
│        regex-automat 0.4.18                       ││     status  update available            │
│      serde           1.0.228                      ││ advisories  none known                  │
│      toml_edit       0.22.27                      ││                                         │
│                                                   ││ repository  github.com/rust-lang/regex  │
│                                                   ││   homepage  not published               │
│                                                   ││       docs  docs.rs/regex/1.12.4        │
└───────────────────────────────────────────────────┘└─────────────────────────────────────────┘
press / to search, ? for help
```

A workspace member that another member depends on is shown as a pointer, `↗ …
(see root)`, at its own row near the top rather than copied into every tree that
reaches it; pressing the expand key on one jumps to that row. Press `?` for the
keys. `/` searches by glob — `serde*`, `@types/*`,
`{tokio,hyper}*` — and opens the tree along every path that matches, so a package
buried six levels down is one query away.

Every URL in the detail pane is a link: the package's page on its registry, that
exact version, the repository, the homepage, the documentation, each owner's
profile, and every advisory's OSV entry. Terminals that understand OSC 8 make
them clickable; `o` opens the selected package's link anywhere else.

The registry and version pages are derived from the package's name rather than
fetched, so they are on screen before anything has been looked up. Where an
ecosystem builds documentation for everything it hosts — docs.rs, HexDocs,
pub.dev — that page is offered too, whether or not the package declared one.

The mouse works too: click a row to select it, click its marker to open it, drag
the divider between the panes, and scroll with the wheel.

The tree is built offline from your lockfiles, so it appears instantly; the
network is touched only for the package you actually select. Resolved transitive
graphs are available for **Rust, npm, PHP, and Elixir**; other ecosystems show
their directly declared dependencies and say why.

Piped or in CI, a bare `dependable` prints help and exits 2 exactly as before —
the UI only starts when there is a terminal on both ends. `dependable tui` is the
explicit form.

`check` parses every `Cargo.toml` it finds, reads `Cargo.lock`, fetches versions
from the crates.io sparse index, classifies each dependency, and scans
[OSV](https://osv.dev) for known vulnerabilities:

```
Cargo.toml — Rust (5 dependencies)

Package  Current  Latest   Status
serde    1.0.100  1.0.228  patch available
tokio    1.20.0   1.52.3   3 vulnerabilities
time     0.2.7    0.3.51   1 vulnerability
```

### Network cost of the vulnerability scan

With vulnerability scanning on (the default), `check` first asks OSV about every
dependency in one batch, and then issues **one additional `POST /v1/query` per
distinct vulnerable package version** to pull each advisory's full record —
severity vector, fixing versions, published dates, links. A clean run pays nothing
extra: with no vulnerable versions there is nothing to enrich. Those records are
what give the CVSS policy gate a score to compare and the HTML report something to
show. `--no-vuln` (or `[vulnerability] enabled = false`) skips the scan entirely
and restores the previous behaviour.

### Monorepos and workspaces

`check`, `fix`, and `list` walk every manifest under the path you give them, and
a repository with many members shares most of its dependencies. Each distinct
package is looked up **once per run**, whichever manifests declare it: one
request to the registry and one entry in the vulnerability scan, then the same
answer applied to each manifest, against that manifest's own declared
constraint. What each manifest says about a package stays its own — which is why
`fix` still rewrites the right line in the right file.

A multi-manifest run ends with a rollup that says how far it reached:

```
Overall (4 manifests, 37 unique packages) — Totals: 30 up to date · 5 patch · 2 update
```

The status counts are per *declaration*, not per package: a crate that is
outdated in three members counts three times, because it is three edits to make,
and because `--fail-on` gates one result at a time. `unique_packages` is the
deduplicated number, and sits beside them. `--format json` carries both in its
`summary` object.

To work on part of a repository, filter discovery with `--manifest-glob`:

```bash
dependable check . --manifest-glob 'services/*/Cargo.toml'
dependable check . --manifest-glob 'services/**/Cargo.toml' --depth 5
dependable fix . --manifest-glob 'crates/*/Cargo.toml' --dry-run
```

Patterns match each manifest's path relative to the directory being scanned,
written with `/` on every platform. `*` and `?` stop at `/` — `services/*/Cargo.toml`
does not reach `services/a/vendor/b/Cargo.toml` — and `**` crosses it. The flag is
repeatable and a manifest matching any pattern is kept. It composes with `--depth`,
which still bounds the walk (and defaults to 3, so a deeper pattern needs a bigger
number; `dependable` tells you when a pattern matched none of what it searched). It
conflicts with `--manifest`, which names one file and skips discovery altogether.

It is available on `fix` for a reason: without it, `dependable fix` would rewrite
manifests that the matching `dependable check` deliberately left out.

To work on part of a *polyglot* repository, filter by ecosystem instead:

```bash
dependable check . --ecosystem rust
dependable list . --ecosystem npm --ecosystem rust --format json
dependable fix . --ecosystem rust --dry-run
```

`--ecosystem` narrows discovery to the manifests belonging to the ecosystems you
name — `rust`, `go`, `npm`, `python`, `php`, `dart`, `csharp`, `elixir`, `jvm`, `swift`. It
names the *ecosystem*, not a filename, so `--ecosystem npm` covers `package.json`,
`deno.json`, and `pnpm-workspace.yaml` alike. The flag is repeatable and a manifest
in any named ecosystem is kept, it is available on `check`, `list`, and `fix` for
the same reason `--manifest-glob` is, and it conflicts with `--manifest`. When it
selects nothing, `dependable` says which ecosystems it searched and which it found
instead, and still exits 0 — an unused ecosystem must not fail a per-ecosystem CI
matrix job. `list --format json` prints a valid `dependable.list/v1` document with
zero projects in that case, and `check --format json` / `--format sarif` print a
document with zero results, so a shard that pipes into `jq` or uploads SARIF gets
something to parse rather than empty output.

It only ever **narrows** a run. Naming an ecosystem that `.dependable.toml` has
switched off does not switch it back on: `check --ecosystem jvm` under
`[jvm] enabled = false` discovers the manifests and then reports them as skipped,
exactly as it does without the flag.

#### Inherited versions

A Cargo workspace declares shared versions once, at the root, and members opt in by
name:

```toml
# Cargo.toml
[workspace.dependencies]
serde = { version = "1.0.100", features = ["derive"] }

# crates/app/Cargo.toml
[dependencies]
serde.workspace = true
```

`check`, `fix`, and `list` all read the root, so `crates/app` reports `serde` at
`1.0.100` — including when you scan the member on its own with
`--manifest crates/app/Cargo.toml`, or with a `--manifest-glob` the root does not
match — the root is found by walking up from the member, stopping at the repository
boundary.

The crate is therefore reported once per manifest that declares it: at the root, and
at each member that opts in. That is one entry per place a reader has to look, and it
is how the status counts already work — `unique_packages` is the deduplicated number
beside them.

**`fix` rewrites an inherited version only at the root**, which is Cargo's own model:
the version string is not in the member's file, so there is no line there to change,
and running `fix` on a member leaves it byte-identical. For the same reason, SARIF
results and GitHub annotations for an inherited dependency name the member's file
without a line — the file is where the dependency is used, and no line in it is the
version. If the root declares a crate by `path` or `git`, the member inherits that
instead, and there is no registry version to check. A member's own `path` entry always
wins over a root declaration of the same name, exactly as Cargo resolves it.

`check --format json` names the manifest a constraint came from in `inherited_from`, on
the results that have one — an absolute, symlink-resolved path, because the root is found
by walking up rather than by anything the caller spelled, and a relative answer would be
relative to a directory the caller never named. A dependency the root turns out not to
declare gets no attribution at all, and a warning saying so.

### Forced versions (overrides and resolutions)

An npm-family `package.json` can force a version onto the *resolved* tree, past
whatever the packages in it asked for: npm's `overrides`, Yarn's `resolutions`,
and `pnpm.overrides` — including npm's nested form (`"overrides": { "parent":
{ "child": "…" } }`) and pnpm's scoped keys (`"foo@2>bar"`, which forces a version
onto **bar**). A Gradle version catalog (`gradle/libs.versions.toml`) can too:
a `strictly` rich version (`junit = { strictly = "5.10.0" }`) is Gradle's forced
version, and the usual shape of a JVM security pin, as is the `!!` shorthand
for it in a version string (`junit = "5.10.0!!"`); a rewrite under `--overrides`
keeps the `!!`. Its `require` and `prefer`
forms are not forced — a floor and a soft preference — and are treated as
ordinary constraints. Those are the only entries any parser tags as a forced
version, so **`package.json` and a Gradle catalog's `strictly` versions are
what this section's guarantee covers.**

Other ecosystems have forcing mechanisms of their own. None of them is covered:
Cargo's `[patch]` and `[replace]`, Composer's `replace` and `conflict`, and
`pnpm-workspace.yaml`'s `overrides:` (only its `catalog:` and `catalogs:` maps are
read) are absent from every parser. They are safe because nothing looks at them,
not because anything protects them.

A forced version is usually there for a reason — most often a security pin,
holding a transitive dependency above a vulnerable release — and the tool cannot
tell that from a compatibility pin that has outlived its cause. So for the
entries it does recognise, **`fix` never rewrites one by default**, `--all`
included. It says so instead:

```
$ dependable fix .
note: left lodash = ^1.0.0 alone in package.json: 1.9.0 is available, but an override
      forces this version onto the resolved tree; pass --overrides to advance it
Nothing to rewrite. 1 available update left alone; see the notes on stderr.
```

That note is the point: a stale pin used to be skipped in silence, so a manifest
whose only outdated entry was an override was reported by `check` and then
answered by `fix` with "Everything is already up to date."

`check` says so before you ever run `fix`: its default table labels a forced
version in the Package column, in the same words `list` uses, and
`--format json` carries it as `"kind": "override"`.

```
Package            Current  Latest   Status
express            ^4.21.2  4.21.2   up to date
lodash (override)  1.0.0    4.17.21  outdated
```

The label is not special to overrides: the `check` table labels every dependency
kind the way `dependable list` does (` (dev)`, ` (build)`, ` (optional)`,
` (peer)`, ` (declared)`, ` (indirect)`, ` (override)`), and leaves a normal
dependency bare.

`--overrides` is how you say yes:

```bash
dependable fix . --overrides             # advance forced versions within the range the tool reads
dependable fix . --overrides --all       # …and beyond it, like --all everywhere else
dependable fix . --overrides --dry-run   # see it first; nothing is written
```

"Within the range the tool reads" is the boundary for a forced version spelled as
a range: `"overrides": { "lodash": "^1.0.0" }` is advanced to `1.9.0` by
`--overrides` alone. A forced version that names one release is a pin first, and
`fix` treats it like any other pin. That covers an explicit `"=1.0.0"` in every
ecosystem, and a full bare `"1.0.0"` wherever the ecosystem reads a bare version
as exact, as npm does (`Ecosystem::bare_version` records it). So
`"overrides": { "lodash": "1.0.0" }` gets the pin note under plain
`--overrides`. Only `--overrides --all` moves it, and then to the newest
release (`2.0.0`), because `--all` is what lifts a pin. The checker reads a bare
npm version as exact too, so it reports no compatible release beyond the pin
([issue #155](https://github.com/getkono/dependable/issues/155)).

Before you reach for it, check *why* each pin is there. `--overrides` is the
destructive flag in this command, and here is what it cannot work out for you:

- **Which release the pin was chosen for.** A forced version carries no record of
  its reason, so whether the pin has outlived it is a question only the author can
  answer.
- **Whether the release it advances to is any safer.**
  `CheckResult::all_vulnerabilities` is declared but nothing populates it yet, so
  advisories are only known for the version currently declared. A pin can be moved
  from one vulnerable release to another with no signal at all.
- **Which direction the pin points.** A pnpm override can hold a package *below* a
  release — a regression, a breaking change — and advancing that one walks straight
  into what it was written to avoid.
- **Whether the upper bound was the point.** For a compatibility pin it usually is,
  and raising it is the whole of the damage.

`--dry-run` prints every rewrite it would make without touching a file.

Constraint rules still apply on top: `--overrides` lifts the rule about the kind
of entry, not the rules about what a constraint means. An override written as a
wildcard (`"resolutions": { "lodash": "1.x" }`) is still left alone and still
reported, because pinning an npm wildcard to one release changes what the entry
admits. An override written as a `$name` reference to another entry is never
rewritten either — the version it names lives in the entry it points at.

## Project inventory (`list`)

`dependable list` answers "what lives in this repository" — every manifest it
discovers, what that manifest calls itself, and what it declares — without touching
the network. `--format json` emits it as one self-describing document, which is the
form to hand to a script or an agent:

```bash
dependable list                    # human-readable, one block per project
dependable list --format json      # the full inventory
dependable list --format text      # one tab-separated record per dependency
dependable list --no-lock-file     # skip lockfiles (no locked versions)
dependable list --licenses         # add each dependency's declared license
```

```json
{
  "schema": "dependable.list/v1",
  "root": ".",
  "summary": {
    "projects": 4,
    "dependencies": 53,
    "manifests_unread": 0,
    "by_ecosystem": { "Rust": 4 }
  },
  "projects": [
    {
      "name": "dependable-core",
      "version": "0.1.2",
      "version_inherited": true,
      "ecosystem": "Rust",
      "role": "package",
      "manifest": "crates/dependable-core/Cargo.toml",
      "lockfile": "Cargo.lock",
      "dependencies_unread": false,
      "dependencies": [
        {
          "name": "serde",
          "constraint": "1",
          "kind": "normal",
          "direct": true,
          "source": "inherited",
          "locked": "1.0.228",
          "registry": null,
          "inherited": true,
          "license": "MIT OR Apache-2.0"
        }
      ]
    }
  ]
}
```

Each dependency's `kind` is the section that declared it — `normal`, `dev`, `build`,
`optional`, `peer`, `workspace` (a central declaration such as Cargo's
`[workspace.dependencies]`, a pnpm catalog, or a NuGet `PackageVersion`), or
`indirect` (a `go.mod` requirement marked `// indirect`). The last two are not
dependencies of the package itself, which is what `direct` says outright. A manifest
that declares only central versions — a virtual Cargo workspace root,
`pnpm-workspace.yaml`, `Directory.Packages.props` — has `"role": "workspace"` and no
name of its own.

`dependencies_unread` says whether the file that *is* that project's dependency list
went unread, so an empty `dependencies` array says nothing about it — today only a
`Package.swift` with no readable `Package.resolved` beside it. `lockfile: null` is not
the same question, since `--no-lock-file` produces that too, and a `Package.resolved`
that records no pins leaves `dependencies_unread` false because the project really
does declare nothing. `summary.manifests_unread` counts the projects with
`dependencies_unread` true — the same name `check --format json` gives the same count —
so "was anything here unread?" needs no pass over `projects`. The table output heads
such a project `(dependency list unread)` in place of a count, in the same words
`check` uses.

`--format text` writes one record per dependency and nothing else, so a project whose
dependency list went unread writes no line at all — the same as one that declares
nothing. That is deliberate: a manifest-level record or a placeholder name would break
the rule that every line is a dependency. The warning on stderr, printed under every
`--format`, is where `text` reports an unread list; a script that has to tell the two
apart reads `--format json`.

Values a single manifest cannot supply are resolved from the repository and marked as
such: `version_inherited` for a Cargo `version.workspace = true`, `inherited` for a
constraint taken from `[workspace.dependencies]`, and `lockfile` for the lockfile that
supplied the locked versions — a workspace keeps one at its root, above its members.

A dependency's `source` is today `registry`, `jsr`, `git`, `local` (a `path` entry),
`inherited`, or `locked`, plus `unknown` for anything this list does not name. That
list is open, not closed: a new ecosystem may add a token to it within
`dependable.list/v1`. What that version pins is what a consumer may rely on remaining
true — no field is removed, renamed, or retyped without a new version — and not the
token sets inside those fields, nor a promise that no field is ever *added*. A key you
never read cannot break you, and bumping the version for one would break every
consumer pinning `v1` in order to protect none of them. Match the tokens you care
about and let the rest fall through to a default; `unknown` is why exhaustive matching
on `source` was never safe. `inherited` means the version is declared elsewhere in a
manifest — a Cargo `dep.workspace = true` resolved against the workspace root, a
Gradle `[versions]` alias, a shared Maven `<properties>` value — and such a dependency
is checked wherever it is used and rewritten only where it is declared; see
[Monorepos and workspaces](#monorepos-and-workspaces). An `inherited` entry whose
version could not be found is the exception: a Cargo `dep.workspace = true` with no
workspace root, or no matching `[workspace.dependencies]` entry, in reach, or a Maven
dependency whose version comes from a parent POM or an imported BOM this tool does not
read. It keeps the `inherited` source but has no `constraint`, is never checked or
rewritten, and `check` reports it `undetermined`. `locked` means the version came
from a lockfile and no manifest declares it at all, which today is a SwiftPM
`Package.resolved` pin: it is checked and scanned like any other, but there is no
declaration anywhere to point at or to rewrite, so `inherited` stays `false` for it.

`license` appears only with `--licenses`, which — together with `--features` — is
the one thing in `list` that touches the network: a license is published by the
registry, not written in the manifest, so it costs one metadata request per
dependency. `--features` costs one index request per *distinct* crate in the
repository, however many members declare it. It is available for
crates.io, npm, PyPI, Packagist, and Hex; the Go module proxy, JSR, NuGet, and
pub.dev publish no metadata this tool can read, and are left blank rather than
guessed at. `--licenses` uses the default registry URLs, because `list` reads no
config file.

Only *declared* dependencies are listed. The full resolved graph, transitive
dependencies included, is what `tree` renders.

## Dependency tree (`tree`)

`dependable tree` renders the workspace's dependency graph in the style of
`cargo tree`, distinguishing **in-workspace crates** (bold cyan, tagged
`(workspace)`) from **external** ones — so you can see how crates relate and, with
`--invert`, what a change to one crate affects downstream. It is **Rust-only and
fully offline**: the resolved graph is read straight from `Cargo.lock` (no network).

```bash
dependable tree                    # forest of all workspace members
dependable tree -p my-crate        # root at a single crate
dependable tree --invert -p my-lib # who depends on my-lib (downstream impact)
dependable tree --depth 1          # roots + their direct dependencies
dependable tree --format json      # nodes + edges, for tooling / IDEs
dependable tree --format dot | dot -Tsvg > deps.svg   # visual graph
```

In `--format json`, a node's `version` is `null` when no version was read for it,
and the `ascii` and `dot` renderers drop the `vX.Y.Z` suffix for the same node.
A shallow tree — built from manifests, with no `Cargo.lock` to resolve against —
still reports each **workspace member's** declared version, because a member is
not resolved against anything and what its manifest declares is what the crate
is. A **dependency** is `null` there, because a manifest usually declares a
constraint rather than a resolution — with one exception: a constraint that
admits exactly one release (`serde = "=1.0.200"`, a PEP 440 `==2.28.1`, a NuGet
`[1.2.3]`, a bare Gradle, Hex, pubspec, or npm version) has already resolved it,
and the version reported is the one the manifest spells, not a normalized form of
it. Whether a bare version is a pin is decided by the ecosystem's constraint
translator, not the string's shape: Cargo and Python read `1.2.3` as a range, and
NuGet reads it as a lower bound. It
is also `null` where the spelling itself is not a version the comparison engine
can read as written — a two-segment `4.12`, a four-segment `1.2.3.4`, a Maven
`6.4.4.Final` — because reporting one of those would put a string downstream that
every consumer reads as no version at all. A git or path dependency is always
`null`, whatever version sits beside it. A version is never the empty string: a
blank one in a lockfile is read as no version at all.

```
my-app v0.1.0 (workspace)
├── gitdep v0.3.0 (git)
├── my-lib v0.1.0 (workspace) (see root)
└── serde v1.0.228
    └── serde_derive v1.0.228

my-lib v0.1.0 (workspace)
└── serde v1.0.228 (*)
```

Every workspace member is a root of the forest, so each one's dependencies are
shown **once**, at its own tree. Reached under another member it is a pointer,
`(see root)`, rather than a second copy — otherwise a workspace of any size
buries itself in repeats. Crates repeated elsewhere collapse to `(*)`.
`--no-dedupe` turns both off and expands every occurrence in place.

A crate inside a **nested, independent workspace** — a `fuzz/` or `examples/`
tree with a `[workspace]` of its own — is a workspace crate too, but not this
workspace's: its `version.workspace = true` is resolved against that nested root.
`tree` tags it `(workspace: fuzz)` instead of `(workspace)`, naming the root, and
`--format json` gives every node a `nested_root` key holding that directory
(relative to the scanned root, `/`-separated), or `null` for a node no nested
root governs. The interactive UI tags such a crate `nested` and names its root in
the detail pane.

```
a v1.0.0 (workspace)

a-fuzz v0.0.0 (workspace: fuzz)
```

The tree is the **resolved union graph** from `Cargo.lock`: unlike
`cargo tree --edges` it does not distinguish normal/dev/build edges or feature
activation. When no `Cargo.lock` is present, `tree` prints a warning and falls
back to a shallow graph of each member plus its direct declared dependencies.

## HTML report (`report`)

`dependable report` renders **one self-contained HTML document** — inline CSS,
inline SVG charts, no external stylesheet, script, font, or image — so it opens
offline from a single file and survives being emailed or dropped into a CI
artifact. It goes to stdout by default:

```bash
dependable report . > report.html      # the obvious idiom
dependable report . -o report.html     # write the file directly
dependable report . --no-vuln          # skip the vulnerability scan
dependable report . --manifest Cargo.toml --depth 1
```

Five sections: an executive summary, a vulnerability detail table (one row per
dependency and advisory), a dependency status table per manifest, an advisory
timeline ordered by publication date, and an ecosystem breakdown — a pie chart
with a real table of the same figures beneath it, because the chart is decoration
and the table is the data. Manifest paths are stored relative to the report root,
so no absolute machine path lands in a document you share. Warnings the run would
otherwise leave only on a console — a skipped ecosystem, an unreadable lockfile,
vulnerability scanning being off — are carried into the document itself.

Every value in the document is HTML-escaped, advisory links are restricted to
`http`/`https` in Rust before they reach an `href`, and an advisory's Markdown
description is shown escaped and pre-wrapped rather than rendered.

To restyle it, drop replacements into `dependable-templates/` in the project root.
Any of these eight names can be replaced wholesale: `report.html`, `styles.css`,
`macros.html`, `summary.html`, `vulnerabilities.html`, `dependencies.html`,
`timeline.html`, `ecosystems.html`. A file with an unrecognized name, or one that
fails to parse, is a hard error naming the problem — there is no silent fall back
to the built-in.

`report` exits `0` whether or not it finds vulnerabilities: describing them is the
command's job. Use `check --fail-on` or a `[policy]` block to gate a build.

## License policy (`[policy] allowed_licenses`)

A `[policy]` block in `.dependable.toml` gates a build. Listing SPDX identifiers
in `allowed_licenses` turns on license collection for `check` automatically and
fails the run on a dependency whose declared license falls outside the list:

```toml
[policy]
allowed_licenses = ["MIT", "Apache-2.0", "BSD-3-Clause"]
unknown_licenses = "warn"   # ignore | warn | fail
```

**An empty `allowed_licenses` is inert.** With no entry the license rule does not
run at all — `unknown_licenses` included — so a project that has not asked for
license policy never sees a license finding.

`unknown_licenses` governs the dependencies whose license could not be *measured*:
none was published, or what was published is not a readable SPDX expression. It
defaults to `warn`, because four of the nine registries publish no metadata at all
and PyPI's license field is free text — failing on every unknown would make the
rule unusable. What it never does is silently pass. A license that *was* read and
is not on the list is always a violation, whatever this is set to. If you set an
allowlist and no license data comes back at all, the run says so once rather than
leaving you with an unexplained wall of warnings.

The expression evaluator understands atoms, `OR`, `AND`, `WITH`, parentheses, and
the legacy crates.io `MIT/Apache-2.0` slash, case-insensitively. Four limits are
worth knowing:

- **`AND` is a conjunction.** `(MIT OR Apache-2.0) AND Unicode-DFS-2016` is a
  violation under `["MIT", "Apache-2.0"]`: there is no way to take the package
  without also taking `Unicode-DFS-2016`.
- **`WITH` is satisfied by the base license.** `Apache-2.0 WITH LLVM-exception`
  passes on a plain `Apache-2.0` entry, because an SPDX exception only ever grants
  *additional* permission. Naming the whole `A WITH B` pair works too. This is
  more permissive than `cargo-deny`, which requires the exception to be listed.
- **`+` is part of the identifier.** `GPL-2.0+` matches only an entry written
  `GPL-2.0+`, never `GPL-2.0` — "or later" can pull in GPL-3.0.
- **There is no identifier registry.** dependable knows your allowlist and nothing
  else, so an identifier that parses but is not listed is a violation whether it is
  real SPDX or a typo. `GPL-2.0` is not treated as `GPL-2.0-only`, and no
  compatibility or copyleft reasoning is performed.

Anything that is not an expression at all — `MIT License`, a pasted license body,
an unbalanced parenthesis — is reported as unreadable under `unknown_licenses`
rather than being reinterpreted.

## Use as a library

`dependable-fetch` is the high-level library: depend on it alone to scan a
`Cargo.toml` and report outdated or vulnerable dependencies. The `dependable` CLI
is a thin wrapper over the same `Checker` API, so the library and the CLI share one
implementation.

```toml
[dependencies]
dependable-fetch = "0.1"
tokio = { version = "1", features = ["rt-multi-thread", "macros"] }
```

```rust
use dependable_fetch::{Checker, ManifestKind};

# async fn run() -> Result<(), dependable_fetch::CheckError> {
// Build once and reuse — clones share the HTTP pool and the version/OSV caches.
let checker = Checker::new()?;

// check_manifest takes content (ideal for in-memory / unsaved editor buffers);
// check_path(path) reads a manifest + its sibling lockfile off disk.
let manifest = std::fs::read_to_string("Cargo.toml")?;
let check = checker
    .check_manifest(ManifestKind::CargoToml, &manifest, None)
    .await?;

for result in check.outdated() {
    println!("{}: {}", result.item.name, result.status.label());
}
# Ok(())
# }
```

Only direct registry dependencies are checked (local/git/workspace deps are
skipped and transitive deps are never fetched), and the public API is
forward-compatible: enums are `#[non_exhaustive]` and the registry layer routes
per ecosystem, so future registries (npm, PyPI, Go, …) are additive.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | The run completed and no armed gate was tripped. |
| `1` | A gate was tripped: `--fail-on` matched, or a `[policy]` rule was violated. |
| `2` | The tool could not do the job — a config it cannot read, a policy it cannot enforce, or **a gate it cannot answer**. |

That last case matters for CI. If you arm `--fail-on` (or a `[policy]` severity
rule) and the run cannot establish what the gate needs — the vulnerability scan did
not complete, or a registry never answered — `dependable` exits `2` and says so,
rather than exiting `0`. A gate that reports success on the run it could not perform
is worse than no gate at all. With no gate armed, an unreachable registry is still
reported per dependency and the run exits `0`, because nothing was promised.

A registry that *did* answer is a different thing. A package it reports as
non-existent — an unpublished internal package, one served by a registry this run
does not route to, a deleted package — is a permanent per-dependency fact, not a
failure of the run: it appears in the table and in `--format json`, the run says on
stderr how many were skipped, and the exit code is `0`. The same goes for a
dependency whose declared version this run could not read, which is reported
`undetermined`: `--fail-on vulnerable` promises something about vulnerabilities and
`--fail-on outdated` something about staleness, and neither is a promise that every
constraint was parseable. `--fail-on any` is that promise, and it fails on both.

Arming a gate the run cannot enforce is a configuration error, caught before any
network access: `--fail-on vulnerable` with vulnerability scanning switched off
(`--no-vuln`, or `[vulnerability] enabled = false`) exits `2`, as a `[policy]`
severity rule already did. Every advisory list would be empty and the gate could
never fail — a gate is either enforceable or it is a mistake.

The refusal names the registries that declined, not just the fact that one did:

```console
$ dependable check --fail-on vulnerable
error: cannot honour --fail-on: the Go registry did not answer
```

```console
$ dependable check --fail-on vulnerable
error: cannot honour --fail-on: the Go and npm registries did not answer
```

A run reaches more than one registry — a polyglot repository has one per ecosystem,
a `deno.json` reaches npm and JSR, and a `Cargo.toml` reaches crates.io alongside any
alternate registry its dependencies name — so a registry that is not the ecosystem's
default one is named beside it (`the npm (jsr.io) registry did not answer`). This line
prints only the host and port, never the configured URL, because a registry root may
carry credentials and the line lands in CI job output. Where host and port cannot be
recovered with confidence — a root whose path contains an `@`, which an ordinary Nexus
npm proxy path does — the reduction says *less* rather than guessing, and the line falls
back to the bare ecosystem name (`the npm registry did not answer`), indistinguishable
from a fetcher that names no root at all. (The per-dependency error text in the table is
a separate matter: it carries whatever the HTTP client put in its message.)

A registry that answered `404` (or, for a Go proxy, `410`) *answered*: a private,
internal or deleted package is a per-dependency fact, reported in the table and noted
on stderr, and it does not make a gate unanswerable.

### Certifying the manifests whose registries answered

By default the refusal is all or nothing: one registry declining anywhere exits `2`,
even when every other manifest was checked against registries that answered every
request. `--certify-answered` opts out of that for `--fail-on vulnerable` and
`--fail-on outdated`:

```console
$ dependable check --fail-on vulnerable --certify-answered
warning: services/api/go.mod is not certified: the Go registry did not answer
```

- **The unit is the manifest.** A manifest any of whose registries declined is left
  uncertified *in full* — a `Cargo.toml` whose alternate registry timed out while
  crates.io answered, or a `deno.json` whose JSR imports failed while its npm imports
  resolved, is named on stderr as a whole, because nothing in a pass/fail verdict
  shows which of a manifest's dependencies went where.
- **Exit `0` then means less.** No dependency anywhere matched the gate, and every
  manifest *not* named in a `… is not certified` line had every registry answer. It no
  longer means every dependency in the run was evaluated. The line prints under
  `--quiet` too, because it is the part of the result a pass gives up.
- **A finding still fails.** A vulnerability or stale dependency the answered half of
  an uncertified manifest established exits `1`; only passing over that manifest was
  in doubt.
- **Nothing certified is still a refusal.** When no manifest had every registry answer,
  the run exits `2` exactly as without the flag. So does a certified manifest whose
  own vulnerability scan did not complete or whose constraints could not be read.

The flag has no effect under `--fail-on none` or `--fail-on any`, and none on a
`[policy]` severity rule, which still refuses the whole run.

`.dependable.toml` is validated: an unknown key or a wrong-typed value is an error,
not a silent fallback to defaults. One mistyped character used to reset
`[global] fail_on` to `none` and disarm the gate with nothing on stderr.

## Development

| Command              | Description                                  |
| -------------------- | -------------------------------------------- |
| `mise run build`     | Build the workspace                          |
| `mise run test`      | Run tests (live network tests are skipped)   |
| `mise run test:live` | Run live crates.io + OSV smoke tests         |
| `mise run fmt`       | Format the workspace                         |
| `mise run lint`      | Clippy with warnings as errors               |
| `mise run coverage`  | Coverage report (informational)              |
| `mise run ci`        | Format check + lint + test (the CI gate)     |

## Workspace

- **`dependable-core`** — pure, IO-free parsing + version logic (`&str` → data).
- **`dependable-fetch`** — the high-level library: `Checker` ties parsing to async
  registry + OSV fetching and caching. The public end-to-end entry point for other
  tools; re-exports the core types so consumers need only this crate.
- **`dependable-report`** — HTML, SARIF, and the `[policy]` engine, over the finished
  report model. A library only.
- **`dependable-tui`** — the interactive terminal UI (ratatui), driving `dependable-fetch`.
- **`dependable`** — the CLI binary; a thin wrapper over the crates above.

## Git Hooks

Managed by [hk](https://hk.jdx.dev) (run `mise run hooks` once after cloning). The
pre-commit hook auto-fixes formatting and linting on staged files; the pre-push
hook runs format/lint checks plus the test suite and coverage.

## CI/CD

Any CI system can use `--fail-on` and `--format json`. On GitHub Actions there
is a composite action that installs the released binary and runs the check:

```yaml
- uses: actions/checkout@v4
- uses: getkono/dependable/.github/actions/dependable-check@v0.1.4
  with:
    fail-on: vulnerable
```

It annotates the pull request — one `error` per vulnerable dependency, `warning`
per outdated one, `notice` per one that could not be checked, each attached to
the manifest line that declares it (to the manifest alone when the version lives
elsewhere, as an inherited one does) — and appends a summary table to the job
summary. See
[`.github/actions/dependable-check`](.github/actions/dependable-check/README.md)
for inputs, outputs, and permissions.

The same thing without the action, from any `dependable` on the runner:

```yaml
- run: dependable check . --fail-on vulnerable
```

`--annotations` chooses when: `auto` (the default) turns them on exactly when
`GITHUB_ACTIONS` is `true`, `always` reproduces them locally, `never` silences
both the annotations and the job summary. Annotations go to **stderr**, so
`--format json` and `--format sarif` still put a single valid document on
stdout.

This repository's own GitHub Actions workflow runs format checks, linting, and
tests on pushes to `master` and on pull requests, plus a coverage job that uploads
an `lcov.info` artifact.

## License

Licensed under either of [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE) at your option.
