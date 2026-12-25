# dependable

Open-source CLI and Rust library that checks dependencies for known vulnerabilities,
withdrawn releases and updates. [`README.md`](README.md) lists the supported ecosystems and
their maturity, [`docs/WHY.md`](docs/WHY.md) says what this is for and is not,
[`docs/DESIGN.md`](docs/DESIGN.md) how it works, and
[`docs/VERIFICATION.md`](docs/VERIFICATION.md) what has been checked.

**The rule everything serves:** exit 0 means everything was verified. Code that skips,
drops or fails to read something records a `Gap` (`dependable_core::coverage`). It never
only logs, and never assumes the thing was fine.

## Workspace

- **`dependable-core`** — pure and **IO-free**: takes `&str`, returns plain data. **No
  filesystem, no network, no async.**
- **`dependable-fetch`** — the library other programs use: discovery, registries, the
  advisory engine and the `Checker`. Re-exports `dependable-core`.
- **`dependable-tui`** — the terminal UI (ratatui). Does no IO of its own. Its `App` state
  machine is free of ratatui too, so it is testable without a terminal.
- **`dependable`** — the CLI: config, gates, output, `fix`, exit codes. HTML, SARIF and the
  `[policy]` engine live in `src/report/`, behind the default `report` feature.

Four crates, published in dependency order: core → fetch → tui → dependable.

## Quality

Validate changes before committing:

```bash
mise run test         # correctness (cargo test --workspace)
mise run test:color   # the same suite with terminal color forced on
mise run fmt:check    # formatting
mise run lint         # clippy -D warnings
mise run coverage     # coverage (informational, no threshold)
mise run msrv:check   # builds on the declared MSRV (`rust-version`)
```

## Tooling

- **mise** runs tasks (`mise.toml`) and installs `hk` + `cargo-llvm-cov`.
- **hk** (`hk.pkl`) runs git hooks: pre-commit fixes, pre-push checks + tests.
- The Rust toolchain is owned by **`rust-toolchain.toml`** (not mise).

## Conventions

- Keep `dependable-core` free of IO and async — that invariant is what makes it
  unit-testable without mocking. Network/filesystem concerns live in `dependable-fetch`.
- Libraries use typed errors (`thiserror`); the binary may use `anyhow`.
- All `pub` items get doc comments. Mark fallible/important return types `#[must_use]`.
- Network-dependent tests are `#[ignore]`d and run via `mise run test:live`, so the
  default `mise run test` stays hermetic for CI.
- Conventional-commit messages (`feat:`, `fix:`, `chore:`, `docs:`).
