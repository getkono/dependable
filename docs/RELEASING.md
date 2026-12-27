# Releasing

Merging the release pull request that release-plz keeps open is the whole release.
[`release-plz.yml`](../.github/workflows/release-plz.yml) then:

1. runs `ci.yml` on the merged commit, and stops if any job fails;
2. publishes the four crates to crates.io and tags the commit `vX.Y.Z`;
3. creates a **draft** GitHub Release with the changelog entry;
4. builds the five archives from the tag;
5. attests them, uploads them with their checksums, downloads all 10 files again and checks
   them, then publishes the draft;
6. updates the Homebrew formula.

Until step 5 is done nobody sees the release, and `latest` still means the one before.
Everything before a failed step stays done, and the run is red.

## Finishing a release that stopped

Fix the cause if there is one, then use the first of these that applies:

- **"Re-run failed jobs"** on the failed run. It continues where it stopped.
- **Push anything to `master`.** Every run finishes the version in `Cargo.toml`.
- **`gh workflow run release-plz.yml -f version=X.Y.Z`**, when `master` has moved on to
  another version or CI fails there. It publishes no crate, so it does not wait for CI.

Each run compares the registry, the tag and the release, and does what is missing:

| State | What the run does |
| --- | --- |
| Some crates published | Publishes the rest. Re-run the failed run, so that all of them come from one commit. |
| Published, no tag | Tags the commit that the published crate says it was made from. |
| Tagged, no release | Creates the draft, then builds and uploads. |
| Draft, with or without files | Builds again, replaces the files and publishes. |
| Published, files missing | Builds again and adds what is missing. Archives that have their checksum are kept. |
| Complete, Homebrew behind | Nothing on a push. Naming the version updates the formula. |

An older version finished this way does not become the latest, and leaves Homebrew alone. This
is checked just before each of the two, so it also holds for "Re-run failed jobs" on an old run.

Runs go one at a time. The others wait, up to 100, and none replaces another.

These need a person:

- **"could not create the tag."** GitHub can refuse the workflow a tag on a commit whose
  workflow files differ from those on `master`. The error prints the commands to push it.
- **"more than one release", or a file that does not belong.** Delete the drafts, which
  nobody has downloaded, and re-run.
- **Files missing from an immutable release.** They cannot be added. Release the next version.
- **A bad release.** `cargo yank` each crate and release the next version. A published version
  is never replaced.

## Checking a release

```sh
gh attestation verify dependable-x86_64-unknown-linux-musl.tar.gz \
  --repo getkono/dependable \
  --signer-workflow getkono/dependable/.github/workflows/release-plz.yml
```

The attestation names the commit the workflow ran at. That is the tagged commit, except for a
release finished by a later run, whose log shows the tag it built.

Then run the action against the new release, and raise the default version in
[`action-test.yml`](../.github/workflows/action-test.yml):

```sh
gh workflow run action-test.yml -f version=vX.Y.Z
```

## What it relies on

- Trusted Publishing on crates.io names this repository and the file `release-plz.yml`, so
  the file cannot be renamed. A new crate's first version is published by hand.
- `HOMEBREW_TAP_TOKEN` can push to `getkono/homebrew-tap`.
