# Why this exists

Dependabot tells you about vulnerable dependencies on your default branch, some time after
they get there, from GitHub's advisories. `dependable` answers a different question, on any
working copy, before you push:

> What is installed here, is any of it known to be bad, and what could not be checked?

The last part is the reason to build it. Most scanners print "0 vulnerabilities" both when
everything was checked and when half of it was skipped.

## The guarantee

> Exit 0 means every package in every supported manifest and lockfile was identified, given
> an exact version, and compared with advisory data fetched or replayed in this run.
> Anything else is listed, and fails unless you acknowledged it.

It covers what was asked for: `--manifest-glob`, `--ecosystem` and a switched-off ecosystem
narrow the question, and the guarantee narrows with it. `--fail-on none` and `--no-vuln`
switch it off, and the run says so.

## What it adds to the tools you have

- **Every source OSV merges**: GitHub's advisories, RustSec, PyPA, the Go vulnerability
  database and malicious-package reports, in one pass over every language in the repository.
- **Withdrawn and abandoned packages**: yanked, retracted, deprecated and unmaintained
  releases, which are not vulnerabilities and which advisory alerts leave out.
- **A second opinion on every answer.** Versions are matched locally and compared with OSV's
  own verdict. If the two differ, the run fails.
- **Runs you can repeat.** The advisory data of a run can be saved, hashed and replayed.

## What it will not do

- **Open pull requests or run on a schedule.** Dependabot and Renovate do that well. Keep
  them.
- **Decide whether vulnerable code is reachable.** Everything installed is reported.
  `govulncheck` answers that question for Go.
- **Scan containers, system packages or licences in depth.** Use Trivy, Grype or
  `cargo-deny`.
- **Run your build.** A manifest that is a program is reported as not verified, never
  executed and never guessed at.
- **Host anything.** No account, API key, telemetry or server.

## Undecided

Whether to mark advisories in CISA's catalogue of vulnerabilities known to be exploited.
Everything known is reported already, so this would only change what you fix first.
