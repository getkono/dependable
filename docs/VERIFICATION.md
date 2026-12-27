# What has been verified

Checks made on 2026-12-25 for v0.2.0, on Linux, against live services. Rust, npm, Python and
Go are marked stable on the strength of them. No other ecosystem was checked this way.

## Against other tools

The same lockfiles were given to `dependable` and to other scanners. An advisory counts as
the same when any of its aliases match.

| Compared with | On | They found | We missed |
| --- | --- | --- | --- |
| `osv-scanner` 2.8.1 | 238 lockfiles and `go.mod` files in 22 repositories | 2,214 | 77, explained below |
| `cargo audit` 0.23.0 | 15 `Cargo.lock` files | 203 | 0 |
| `npm audit` | npm's own lockfile | 101 | 0 |
| `pnpm audit` | 5 lockfiles | 290 | 0 |
| `pip-audit` | 4 `uv.lock` files | 168 | 0 |
| `govulncheck -scan=module` | 5 Go projects | 112 | 0 |

- **The 77** are in one old npm test fixture whose lockfile gives a URL where the
  version should be. We list its 217 packages as not verified and exit 2.
- **We found nothing extra** that a tool covering the same ground did not. `osv-scanner` did
  not report the Go standard library, which `govulncheck` confirmed: 53, 21, 6, 6 and 21
  advisories, the same as ours at the same Go version.
- The number of installed packages matched `osv-scanner` in every lockfile, apart from how
  the project itself, linked folders and that kind of old npm file are counted.
- Every yanked crate `cargo audit` reported was reported.

The projects: cargo, npm, deno, django, express, fastapi, flask, gin, Home Assistant, hugo,
kubernetes, material-ui, poetry, prometheus, ripgrep, svelte, terraform, tokio, uv and vite,
and two of the maintainer's own. Django, express and tokio commit no lockfile, so they only
exercised manifests and correctly came out as not verified.

## Version rules

Generated cases, compared with each ecosystem's own library. The answers are in
`crates/dependable-core/tests/oracle` and every test run repeats the comparison.

| Compared with | Cases | Differences |
| --- | --- | --- |
| npm's `semver` 7.8.0 | 37,464 | 0 |
| Python's `packaging` 26.4 | about 34,700 | 0 |
| Go's `golang.org/x/mod` 0.44.0 | 12,000 | 0 |

`semver` 7.8.6 also rejects a number after a wildcard, as in `1.x.1`. We accept it, as every
earlier version does.

## Failures

- **24 broken services**: OSV or a registry returning errors, rate limits, empty, cut-off or
  wrong content, dropping the connection, or never answering. All exit 2.
- **Broken input**: a wrong path, an empty folder, a mistyped glob, truncated or too-new
  lockfiles, a lockfile out of step with its manifest. All exit 2.
- **A damaged cache** is ignored and fetched again.
- **Damaged files**: tens of millions of randomly damaged manifests and lockfiles, with no
  crash and no version reported in the wrong place. A smaller round runs with the tests.

## Known limits

- **It is as complete as OSV.** A vulnerability nobody has published is not found.
- **`yarn.lock`, `bun.lockb`, `Pipfile`, `pdm.lock` and `setup.py` with dependencies** are
  not read. Each is reported by name and fails the run.
- **Conda packages** are reported as not verified.
- **PEP 723 scripts** (dependencies inside a `.py` file) are not looked for.
- **`--extra-index-url`** is treated as an addition to PyPI, so those names are sent to OSV.
- **An index set in one requirements file** does not carry over to files it includes.
- **Folders starting with a dot** are skipped, as are installed packages (`node_modules`) and
  build output. Files git ignores are not.
- **CVSS v4 vectors** are shown but not scored. Such an advisory counts as unrated in
  `[policy]`, which fails by default.
- **A Go project's standard library** is judged at the version in `go.mod`, the oldest it
  allows. Your toolchain may be newer.
- **A `go.mod` below Go 1.17** lists only part of the tree and is reported as partial.
- **An unavailable registry** is retried for each package, so a large repository can take
  minutes to fail, and longer where the registry asks for a pause each time.
