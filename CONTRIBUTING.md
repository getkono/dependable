# Contributing

Found a vulnerability in `dependable`? [Report it in private](SECURITY.md).

## Set up

Needs [rustup](https://rustup.rs) and [mise](https://mise.jdx.dev).

```sh
mise install && mise run hooks   # once
mise run ci                      # format, lint, package contents and every offline test
mise run test:live               # against the real registries and OSV
```

## What a change has to keep

- **Exit 0 means everything was verified.** Code that skips or cannot read something records a
  `Gap`. It never only logs.
- `dependable-core` does no IO and has no async code. Network and files belong in
  `dependable-fetch`.
- A fix comes with a test that fails without it. A test that needs the network is `#[ignore]`d.
- A new or changed setting is listed in [`.dependable.toml`](.dependable.toml), with its default.

[`docs/WHY.md`](docs/WHY.md) says what this tool is for and what it is not. Read it before you
propose a feature. [`docs/DESIGN.md`](docs/DESIGN.md) says how it works.

## Dependencies

A compromised release is usually found within days, so nothing is used until it has been out for
7 days. Cargo ([`.cargo/config.toml`](.cargo/config.toml)), mise and Dependabot skip newer
versions. `mise run deps:age` checks every locked crate, pinned action and tool in `mise.toml`, in CI
and before each release.

A security fix that cannot wait is added to
[`.github/release-age-exemptions`](.github/release-age-exemptions) with its reason, and locked with:

```sh
CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE=allow cargo update some-crate --precise 1.2.3
```

## Commits

Commit messages follow [Conventional Commits](https://www.conventionalcommits.org) (`feat:`,
`fix:`, `docs:`, `chore:`), and CI checks them. The changelogs are generated from them, so do not
edit a changelog by hand.

## License

Unless you say otherwise, what you contribute is licensed under both [MIT](LICENSE-MIT) and
[Apache-2.0](LICENSE-APACHE), as the project is, with no further terms.
