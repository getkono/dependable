# dependable

Checks a repository's dependencies for known vulnerabilities, withdrawn releases and
updates, and says what it could not check.

> Exit 0 means every package in every supported manifest and lockfile was identified, given
> an exact version, and compared with advisory data fetched or replayed in this run.
> Anything else is listed, and fails unless you acknowledged it.

It is one binary for every language in the repository, with no account, API key or
telemetry. It works beside Dependabot and Renovate, not instead of them:
[why it exists](docs/WHY.md), [how it works](docs/DESIGN.md), and
[what has been verified](docs/VERIFICATION.md).

## Install

```sh
brew install getkono/tap/dependable        # macOS and Linux
cargo install --locked dependable          # needs Rust 1.88 or newer
```

Or download a binary for Linux, macOS or Windows from the
[latest release](https://github.com/getkono/dependable/releases/latest). For releases after
v0.2.0, `gh` can check that this repository built it:

```sh
gh attestation verify dependable-x86_64-unknown-linux-musl.tar.gz \
  --repo getkono/dependable \
  --signer-workflow getkono/dependable/.github/workflows/release-plz.yml
```

HTTPS uses the certificates the operating system trusts. A minimal container needs its
`ca-certificates` package.

## Use

```sh
dependable                      # browse the dependency tree in the terminal
dependable check                # check this repository
dependable fix --dry-run        # show the updates it would write
dependable report -o deps.html  # one self-contained HTML page
dependable list                 # every project and what it declares, offline
dependable tree                 # the resolved tree (Rust), offline
```

```
$ dependable check
./Cargo.toml — Rust (2 dependencies)

Package  Current  Latest   Status
serde    1.0.230  1.0.230  up to date
time     0.2.7    0.3.55   1 vulnerability: RUSTSEC-2020-0071

Totals: 1 up to date · 1 vulnerable

./Cargo.lock — Rust (19 packages installed)

Verified 19 packages against known advisories
Advisory data fetched 2026-12-25T01:08:44Z, sha256 ec8822933bb107a0…
```

Everything a lockfile installs is checked, not only what you declared, and an indirect
finding shows which dependency brought it in.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Everything was verified and nothing was found |
| `1` | A known vulnerability or malicious package, or a broken `[policy]` rule |
| `2` | Something could not be verified, or the tool could not run |

These are `check`'s. `report` exits 0 once it has written its page, whatever is on it, and 2
when it read nothing to write about. `list`, `tree` and `fix` exit 2 when what you named could
not be read or is not there.

Being out of date does not fail a run, and neither do unmaintained or withdrawn packages,
which are printed. `--fail-on` changes that:

| `--fail-on` | Fails on |
| --- | --- |
| `vulnerable` | Vulnerabilities and gaps. The default |
| `outdated` | Also anything behind its latest release |
| `any` | Also unmaintained and withdrawn packages |
| `none` | Nothing. `[policy]` rules still apply |

## Supported

| Language | Manifests | Lockfiles | Status |
| --- | --- | --- | --- |
| Rust | `Cargo.toml` | `Cargo.lock` | Stable |
| JavaScript, TypeScript | `package.json`, `pnpm-workspace.yaml` | `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `bun.lock` | Stable |
| Python | `pyproject.toml`, `requirements*.txt`, `pixi.toml` | `uv.lock`, `poetry.lock` | Stable |
| Go | `go.mod`, `go.work` | `go.mod` pins every version | Stable |
| Deno, JSR | `deno.json`, `deno.jsonc` | none | Experimental |
| PHP | `composer.json` | `composer.lock` | Experimental |
| Dart, Flutter | `pubspec.yaml` | `pubspec.lock` | Experimental |
| C#, .NET | `*.csproj`, `*.fsproj`, `*.vbproj`, `Directory.Packages.props`, `Directory.Build.props`, `Directory.Build.targets` | none | Experimental |
| Elixir | `mix.exs` | `mix.lock` | Experimental |
| Kotlin, Java | `gradle/libs.versions.toml`, `pom.xml` | none | Experimental |
| Swift | none, `Package.swift` is a program | `Package.resolved` | Experimental, vulnerabilities only |

*Stable* means compared with other scanners on real projects. *Experimental* means it has
tests and nothing more.

**`yarn.lock` is not supported**, as new projects rarely use it. Neither are `bun.lockb`,
`Pipfile`, `pdm.lock`, `packages.config`, `packages.lock.json` or Gradle build scripts. Each is reported by name and fails the run,
so it is never mistaken for a clean result.

In a Gradle catalog, each plugin and each library whose version comes from a platform (BOM)
is reported as not verified. So is each plugin in a `pom.xml`, each dependency inside a Maven
`<profile>`, each .NET package whose version is set outside its project file and
`Directory.Packages.props`, and each Deno import from a URL. Acknowledge them by the name
printed.

A `jsr:` dependency is always reported as not verified, as no advisories are published for
JSR, so a run that has one exits 2 until you acknowledge it. Its updates are still shown.

**.NET, Maven, Gradle, Deno and `requirements.txt` projects exit 2 until you acknowledge
them.** No lockfile is read for these, so what your dependencies bring in is not known, even
where every version is exact. What you declare is still checked. One entry for each manifest
accepts that:

```toml
[[acknowledge]]
path = "pom.xml"
reason = "Transitive dependencies are scanned elsewhere"
```

A Cargo, npm, Python, PHP, Dart or Elixir manifest without a lockfile is reported as not
verified, since what its dependencies bring in is not known. So is each version range in it,
which is not an exact version. Commit a lockfile, or acknowledge them. A lockfile you switch
off, with `--no-lock-file` or `lock_file = false`, is reported as not verified too.

**A Python project with a `[build-system]` table usually exits 2 until you acknowledge it**,
even with a lockfile. `uv.lock` and `poetry.lock` do not record what a build requirement such
as `hatchling` brings in, so those packages are not checked. The requirement itself still is.
One entry covers every build requirement in the file:

```toml
[[acknowledge]]
path = "pyproject.toml"
reason = "Build tools are reviewed separately"
```

A build requirement that is also a dependency of the project needs no entry, as long as the
locked version is one the build accepts.

Symlinks to folders are not followed. One that leads to a manifest or lockfile outside what is
scanned is reported as not verified: scan its target separately, or acknowledge it.

## Configure

`.dependable.toml` in the repository being checked. Every key is optional, and an unknown
one is an error. [`.dependable.toml`](.dependable.toml) here lists them all.

```toml
# A gap you accept. It stops failing the run and is still printed as not verified.
[[acknowledge]]
path = "android/build.gradle.kts"
reason = "Reviewed by hand each release"

# A gap about one package. The path is the one the tool prints.
[[acknowledge]]
path = "Cargo.lock"
package = "internal-fork"
reason = "Our own git fork"

# An advisory you accept, until a date. After it, the run fails again.
[[accept]]
advisory = "GHSA-xxxx-xxxx-xxxx"
package = "left-pad"
reason = "Only used in the build"
expires = "2027-03-01"

[policy]
max_cvss = 7.0
max_major_behind = 2
allowed_licenses = ["MIT", "Apache-2.0"]
denied_packages = [{ ecosystem = "npm", name = "left-pad" }]
```

An acknowledgement names one exact path, so a new gap fails again. Failures of the run
itself, such as an advisory service that is down, cannot be acknowledged.

A `[policy]` rule whose data is missing is not met. By default an advisory with no score, or
a package whose licence cannot be read, counts as a violation. Set `unrated_advisories` or
`unknown_licenses` to `"warn"` or `"ignore"` to change that. `max_cvss` and
`fail_on_severity` are not met either while part of the project is not verified: JSON lists
them in `policy.incomplete`.

`allowed_licenses` covers everything a lockfile installs, each judged on the version in use.
Your own path dependencies are exempt. Go, NuGet, pub.dev, JSR and Maven licences cannot be
read, and neither can those of private registries or git repositories, so all of these are
unknown. Hex states only the licence of the release published last. crates.io allows one
request a second, so expect about a second for each crate.

Environment variables override the file, and flags override both:

| Variable | Effect |
| --- | --- |
| `DEPENDABLE_CONCURRENCY` | `[global] concurrency` |
| `DEPENDABLE_NO_VULN` | Switches vulnerability scanning off |
| `DEPENDABLE_NO_CACHE` | Ignores cached registry answers |
| `DEPENDABLE_FAIL_ON` | `[global] fail_on` |
| `DEPENDABLE_NO_POLICY` | Switches `[policy]` off, the three below included |
| `DEPENDABLE_MAX_CVSS` | `[policy] max_cvss` |
| `DEPENDABLE_FAIL_ON_SEVERITY` | `[policy] fail_on_severity` |
| `DEPENDABLE_MAX_MAJOR_BEHIND` | `[policy] max_major_behind` |

The first three apply to every command that looks something up, the others to `check`. The last
three work without a `[policy]` in the file. A `NO_` variable does nothing when it is empty,
`0`, `false`, `no` or `off`. A value that cannot be read is an error.

Switching vulnerability scanning off does not fail a run, and every format says it was off: in
JSON, `coverage.complete` is then `false`.

### Android and other Maven repositories

Only Maven Central is asked by default. `androidx` and other Android libraries are on
Google's repository, so name both, in the order Gradle has them:

```toml
[jvm]
registry = ["https://dl.google.com/dl/android/maven2", "https://repo1.maven.org/maven2"]
```

Each package comes from the first repository that lists the version you use. Between these two
the order does not matter for that: each has old copies of some of the other's packages, and
is passed over where it lacks the version. Where both list it, the first also decides which
versions updates are computed from. If one fails to answer, the package is not
verified, whatever a later one would say.

In a list, any other repository counts as private: its packages are not looked up in advisory
data and are listed as not verified. A repository after it never hears their names, and one
before it does, so **list your own first**.

A single `registry = "URL"` is assumed to be a mirror of the public registry, for the JVM and
every other ecosystem, so the names of its packages **are sent to OSV even if it is private**.

### Part of a repository

```sh
dependable check --manifest-glob 'services/*/Cargo.toml'   # `**` crosses folders
dependable check --ecosystem rust --ecosystem npm
```

A glob that matches nothing fails. An ecosystem the repository does not use does not, so a
CI matrix can ask for each in turn.

### Repeatable runs

Each run prints when its advisory data was fetched, and a hash of it.

```sh
dependable check --save-snapshot advisories.json
dependable check --snapshot advisories.json     # the same advisories, no OSV requests
```

## CI

```yaml
- uses: actions/checkout@v7
- uses: getkono/dependable/.github/actions/dependable-check@v0.2.0
```

It annotates the pull request and writes a job summary.
[Its inputs and outputs](.github/actions/dependable-check/README.md). Anywhere else, run
`dependable check`. `--format` gives `json`, `text` or `sarif`, the last for
[GitHub's Security tab](.github/actions/dependable-check/README.md#findings-in-the-security-tab). Each of them reports broken `[policy]` rules too.

## Updating

`dependable fix` rewrites versions in manifests, within the range each allows. `--all` goes
to the newest release. It changes no lockfile: run your package manager afterwards.

It never writes a version that is vulnerable, that could not be checked, or that is not
newer. It leaves alone what it cannot change safely, and says why: upper limits, multi-part
ranges, requirements with hashes, and forced versions (`overrides`, `resolutions`) unless
you pass `--overrides`. A forced version is often a security pin, so check why it is there.

## As a library

```toml
[dependencies]
dependable-fetch = "0.2"
```

`Checker::check_manifest` takes file contents, so it works on unsaved editor buffers.
`Checker::check_path` and `check_lockfile` read files.
[API documentation](https://docs.rs/dependable-fetch).

## Contribute

[How to build, test and send a change](CONTRIBUTING.md), and
[how a release is made, and finished when it stops halfway](docs/RELEASING.md).

Report a vulnerability in `dependable` itself [in private](SECURITY.md), not in an issue.

Licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
