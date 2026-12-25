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

## Several Maven repositories

`[jvm] registry` may be a list, asked in order for each package.

- **The first that has the package serves it**, as in Gradle, and no later one is asked.
- **Only "no such package" moves on to the next.** A timeout, a refusal, an error status or an
  unreadable answer ends the lookup, and the package is a gap naming that repository. It may be
  the one that serves the package, so a later answer would prove nothing.
- **No repository has it:** a gap, as with one.
- **The first that has the package lacks the declared version:** a gap, and the others are not
  asked. Gradle would go on to look for an exact version in them. That could be another
  publisher's package under the same name, so it is not taken as verified. Put the repository
  that has the version first.
- An empty list is an error. A repeated address counts once. A list of one is the same as the
  plain form.

The cache keeps answers for each list, in its order, apart.

## Privacy

Package names go to their registry and to OSV. Packages from a private registry, a git
repository or a local path are never sent to OSV, nor are names routed elsewhere by
`.npmrc`, Cargo config, a Python index or `GOPRIVATE`. They are listed as not verified. A
scanned project's own `.npmrc` cannot read your environment unless you run from inside it.

A single registry set in `.dependable.toml` is taken for a mirror of the public one, so its
names do go to OSV. In a list of Maven repositories, each is judged by its own address. Maven
Central and Google's repository are public, unless the address has credentials, a port or
another path, and every other is private. The repository that answered decides:

- A package from a private one is never sent to OSV.
- When the list has a private one, a name that no repository has, or that one failed to answer
  for, may be private, so it is not sent either.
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
