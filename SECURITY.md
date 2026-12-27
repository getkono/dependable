# Security

## Supported versions

Only the [latest release](https://github.com/getkono/dependable/releases/latest) gets fixes. A
fix is a new release: older ones are not patched.

## Report a vulnerability

[Report it in private](https://github.com/getkono/dependable/security/advisories/new), not in
an issue or a pull request. If GitHub does not offer you that form, open an issue that asks for
a private contact and says nothing else.

Say which version you ran (`dependable --version`), what you ran it on, and what happened.

Examples of what to report in private:

- the name of a private package, or a token, sent to a public service
- a manifest, lockfile or registry answer that runs a command, writes outside the project, or
  sends control sequences to the terminal
- a release file or crate that does not match its source

A run that exits 0 on something it never verified is the most serious ordinary bug here. Report
it in private if others could use it to hide a vulnerable package. Otherwise
[open an issue](https://github.com/getkono/dependable/issues/new).

A vulnerability in a dependency that `dependable` found in *your* project belongs to that
dependency's maintainers.
