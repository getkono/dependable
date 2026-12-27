# Design

## Crates

| Crate | Does | Must not |
| --- | --- | --- |
| `dependable-core` | Parses manifests and lockfiles, orders versions, holds the data model | Read files, use the network, or be async |
| `dependable-fetch` | Discovery, registries, the advisory engine, `Checker` | Print, or decide exit codes |
| `dependable-tui` | The terminal UI | Do its own IO: it goes through `dependable-fetch` |
| `dependable` | The command line: config, gates, output formats, `fix`, reports | Hold logic another program would want |

## One run

1. **Discover** manifests and lockfiles under the path, skipping installed packages. Files
   that are recognized but cannot be read become gaps here.
2. **Resolve.** A lockfile lists every installed package and which version each project got.
   A manifest uses only the lockfile that belongs to it.
3. **Fetch** the versions of declared packages from their registries, each once per run.
4. **Match** every installed package against advisories.
5. **Judge.** Findings and gaps go through your acknowledgements into one verdict. Every
   output format and the exit code read that verdict, so they cannot disagree.

## Gaps

A gap is a file or package that was not verified, with a reason. It is data
(`dependable_core::coverage`), not a log line. When adding a code path that skips something,
record a gap. A gap that describes the project can be acknowledged. One that describes a
failed run cannot, or the next outage would pass.

Symlinks to directories are not followed, by discovery or by `tree`, so a loop ends and a scan
stays in the repository. Discovery does look behind each one: if it finds a file the walk would
have read, and does not reach by another path, the link is a gap naming the nearest such file. A
directory there that cannot be listed is a gap, and so is a target of more than 4096
directories, where the search stops. A link that leads nowhere is not.

A lockfile that was switched off is a gap for each file, since what it installs was not
checked. It stands in for the gap each manifest it governs would have for having none.

In a Gradle catalog, a library without a version of its own is listed and is a gap. So is each
`[plugins]` entry: plugins run in the build, but the Plugin Portal they come from is not
queried. Each is its own gap, so accepting one does not accept the next. Maven plugins, and
dependencies inside a `<profile>`, follow the same rule.

.NET, Maven, Gradle, Deno and `requirements.txt` have no lockfile that is read here. A manifest
of theirs that installs anything is a `partial-tree` gap, because its transitive dependencies
were never seen, however exact its own versions are. So is a Cargo, npm, Python, PHP, Dart or
Elixir manifest that no lockfile covers. A manifest that installs nothing is not, and neither is
one whose unreadable lockfile is a gap already. The gap is about what judges
those dependencies, so `--no-vuln` leaves it out unless `allowed_licenses` is set.

No Python lockfile records what a `[build-system]` requirement brings in, so a `pyproject.toml`
with one is a `partial-tree` gap even when its lockfile was read. It is one gap naming each such
requirement. A requirement is left out of it when the project also depends on that package, from
the same place and with any extras the requirement names, and the locked version fits it. The
project has to declare it, since `poetry.lock` does not tell its direct dependencies from the rest.

A .NET reference without a version takes the one in the nearest `Directory.Packages.props`
above it, or each of them where that file has several. A `<PackageVersion Update>` in the
project itself comes first. A `$(Property)` is resolved only when the same file sets it without
a condition, from the values set above it. A reference still without an exact version is a gap.
A `packages.lock.json` belongs to the project beside it and to no other.

A Deno import from a URL is listed under the name it is imported by and is a gap, since a URL
does not say which published package it serves. An `importMap` file is not read, which is a gap
naming it. Relative, `node:` and `file:` imports bring in nothing.

## Advisories

For each installed package the engine asks OSV for the advisories filed under its name,
fetches the records it does not have, and applies their ranges itself using the ecosystem's
own version order. It also asks OSV whether that exact version is affected. Any difference
is a gap naming the package, because one of the two is wrong.

Only the repository's own packages are asked about, so nothing large is downloaded.
Records are cached by ID and reused only while OSV reports the same modification time.
Advisories for one issue in several databases are merged by alias.

**Snapshots.** `--save-snapshot` writes the packages asked about, the answers and every
record. The hash printed after each run covers exactly that. `--snapshot` replays it with no
advisory requests and refuses packages it does not cover. Registry lookups still happen.

**No local order.** Maven, NuGet and Composer version order is not implemented here, so for
those OSV's answer is used without a second opinion. That is one reason they are
experimental.

## Registries

**Withdrawn releases** are reported as each registry words it: yanked (crates.io, PyPI, JSR),
deprecated (npm, NuGet, Go), unlisted (NuGet), retracted (Go, pub.dev), discontinued
(pub.dev), retired (Hex) or abandoned (Packagist). Every package a lockfile holds is looked up
for this, not only the declared ones, so its registry must answer. A Composer package whose
tagged releases are all abandoned is reported where a branch of it is installed too.

**An empty version list is an error**, never an answer, and is not cached. A proxy whose
upstream is down serves one for a package that exists. A Go module without tags is asked for
its latest commit instead, and a Composer package without tags for its branches. An npm
package that lists nothing because it was unpublished is not in the registry.

**Retries.** A rate limit, a server error, and a connection or answer that breaks off are
tried up to four times. An answer that arrives whole and cannot be read is not. A server that
sends `Retry-After` is not asked again any sooner, and one that asks for more than a minute
altogether is not asked again at all. Waits are lengthened at random by up to a quarter. An
answer over 128 MiB is refused.

## Licenses

Looked up only for `[policy] allowed_licenses` and `list --licenses`. Each package is asked
about where its versions come from, and one its lockfile takes from elsewhere is not asked
about at all, for the reasons under [Privacy](#privacy). Its license is then unknown, and so is
that of a crate a `[patch]` replaced with local code, where the manifest declares it or a
published crate depends on it. If only path dependencies depend on it, `Cargo.lock` shows it as
one more of them, and it is exempt as they are. An answer is kept by registry, name and version,
so two packages that share a name never share a license.

The version in use is what counts, since a package can change its license. crates.io, npm and
Packagist state one for each version, and PyPI on each release's own page. Hex keeps one for
the package, which is that of the release published last, so any other version is unknown.

Requests are retried like any other, and one that still fails is a gap. Those to the crates.io
web API are at least a second apart, which its crawler policy asks for.

## Several Maven repositories

`[jvm] registry` may be a list, asked in order for each package.

- **The first that lists the version in use serves the package**, and its versions are what
  updates are computed from. No later one is asked.
- **"No such package" moves on to the next.** A timeout, a refusal, an error status or an
  unreadable answer does not. It ends the lookup, and the package is a gap naming that
  repository. It may be the one that serves the package, so a later answer would prove
  nothing.
- **Having the package without the version moves on only between public repositories.** Maven
  Central and Google's hold stale copies of each other's packages. Gradle moves on from any
  repository. Here a private one ends the lookup, on either side, and the package is a gap:
  the same name there may be another publisher's package.
- **No repository has the package, or none that may be asked has the version:** a gap. No
  update is offered, since it is not known whose versions would be one.
- **A range** is a gap anyway, as it names no version in use. It is compared with the first
  repository, under the same rules, that has something it allows.
- **A snapshot** is a gap too. It is compared with the first repository, under the same rules,
  that has it or something as new. Where that is not the snapshot itself, a private repository
  later in the list may be its source, so its advisories are not looked up. See
  [Privacy](#privacy).
- An empty list is an error. A repeated address counts once. A list of one is the same as the
  plain form.

The cache keeps answers for each list, in its order, apart, and within one list those of each
repository.

## Privacy

Package names go to their registry and to OSV. Packages from a private registry, a git
repository or a local path are never sent to OSV, nor are names routed elsewhere by
`.npmrc`, Cargo config, a Python index or `GOPRIVATE`. They are listed as not verified. A
scanned project's own `.npmrc` cannot read your environment unless you run from inside it.

A dependency that its lockfile takes from a private registry or a git repository is not looked
up on the default registry either, so no updates are shown for it. The same goes for a
`mix.exs` dependency whose `organization:`, `repo:` or `hex:` is not a literal, or whose
options as a whole are not (`@opts`), since which package it is cannot be read.

PDM and Rye ask every index for every package, so with a private one in `pyproject.toml` any
package may come from there, and none is looked up as a public one. PDM's `include_packages`
and `exclude_packages` are followed: a package they keep to PyPI is verified as usual.

A `jsr:` dependency is looked up on JSR only. No advisories are published for JSR, and npm can
have another package of the same name, so it is always listed as not verified. A run with one
exits 2 until it is acknowledged.

**Limitation:** the one default registry configured for an ecosystem is assumed to be a mirror
of the public one, so the names of its packages are sent to OSV even if it is private. That is
`registry` in any ecosystem's section, such as `[npm]` or `[jvm]`, and a plain `registry=` in
`.npmrc`. Names routed one by one, as by an npm scope, are still withheld.

In a list of Maven repositories, each is judged by its own address. Maven Central and Google's
repository are public, unless the address has credentials, a port or another path, and every
other is private. The repository that answered decides:

- A package from a private one is never sent to OSV.
- When the list has a private one, a name that no repository has, or that one failed to answer
  for, may be private, so it is not sent either. Nor is one whose version may be in a private
  repository, because the search for it stopped there.
- A snapshot is not sent, and neither are the newer versions offered for it, when a private
  repository is listed after the public one it is compared with and no public one before the
  private one is known to list that snapshot. The newer versions are still shown, and `fix`
  does not write them, as they were not checked for vulnerabilities.
- Each name goes to the repositories in order until one answers for it. A public repository
  listed before a private one is therefore asked about private names. List private ones first.

## Adding an ecosystem

It needs all of these:

- a manifest that is data, not a program;
- a registry that lists a package's versions;
- a lockfile, or a manifest that pins everything, since otherwise nothing has an exact
  version;
- an OSV ecosystem with real advisories in it.

It is marked stable only when it also has its own version order here, checked against the
ecosystem's own implementation, and has been compared with another scanner on real projects
([VERIFICATION.md](VERIFICATION.md)).

Swift has no registry. Gradle scripts and `Package.swift` are programs. C and C++ have
neither a common registry nor advisories in OSV.
