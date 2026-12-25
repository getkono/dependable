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

## Privacy

Package names go to their registry and to OSV. Packages from a private registry, a git
repository or a local path are never sent to OSV, nor are names routed elsewhere by
`.npmrc`, Cargo config, a Python index or `GOPRIVATE`. They are listed as not verified. A
scanned project's own `.npmrc` cannot read your environment unless you run from inside it.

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
